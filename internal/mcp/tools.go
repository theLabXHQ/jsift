package mcp

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"runtime/debug"
	"strings"
	"time"

	"github.com/theLabXHQ/jsift/cli"
	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/report"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/theLabXHQ/jsift/core/verify"
)

// Limits on what one tool call returns: the result goes into a model's
// context.
const (
	maxFindings  = 500
	maxEndpoints = 2000
	maxErrors    = 20
)

// Scan settings: the CLI defaults.
const (
	fetchTimeout  = 20 * time.Second
	fetchRate     = 5
	maxSize       = 25 << 20
	verifyTimeout = 10 * time.Second
)

var kindNames = []string{string(detect.Secret), string(detect.Review), string(detect.Suspicious), string(detect.PublicByDesign), "intel"}

type tool struct {
	Name        string         `json:"name"`
	Title       string         `json:"title,omitempty"`
	Description string         `json:"description"`
	InputSchema map[string]any `json:"inputSchema"`
	Annotations map[string]any `json:"annotations,omitempty"`

	heavy bool // runs a scan: one at a time
	run   func(context.Context, json.RawMessage) (string, error)
}

func obj(props map[string]any, required ...string) map[string]any {
	s := map[string]any{"type": "object", "properties": props, "additionalProperties": false}
	if len(required) > 0 {
		s["required"] = required
	}
	return s
}

var targetsSchema = map[string]any{
	"type":        "array",
	"items":       map[string]any{"type": "string"},
	"minItems":    1,
	"description": "Local files or directories (scripts, pages, source maps, archives, binaries, git repositories, HAR/Burp exports), or http(s) URLs of scripts or pages (a page's inline and external scripts are read; no crawling).",
}

var tools = []*tool{
	{
		Name:  "scan",
		Title: "Scan for secrets",
		Description: "Scan files, directories and URLs for secrets: live credentials, private keys, tokens, leaked build env, " +
			"plus review items, generic suspicious matches and recon intel. Returns JSON: findings sorted by risk score, highest first " +
			"(score 0-100 with its reasons, detector, kind, severity, source, line, secret, verification, note), at most 500, with the number omitted. " +
			"Secrets are REDACTED by default because this result goes into the model's context; set show_secrets only " +
			"when the full value is needed.",
		InputSchema: obj(map[string]any{
			"targets": targetsSchema,
			"verify": map[string]any{"type": "boolean", "default": false,
				"description": "Check each found credential with a read-only request to its provider (identity and what it can reach for live keys). Sends the secrets to the providers: only on targets you are authorised to test."},
			"min_severity": map[string]any{"type": "string", "enum": []string{"info", "low", "medium", "high", "critical"}, "default": "info",
				"description": "Lowest severity to return. info includes recon intel and dropped candidates (placeholders, test keys); low leaves them out."},
			"min_confidence": map[string]any{"type": "string", "enum": []string{"low", "medium", "high"}, "default": "low",
				"description": "Lowest confidence that the value is a credential at all: high (a provider's own format, or a key the provider confirmed live), medium (a key whose power depends on the account), low (a generic match or recon intel)."},
			"min_score": map[string]any{"type": "integer", "minimum": 0, "maximum": 100, "default": 0,
				"description": "Lowest risk score (0-100) to return: 90+ is live or critical, 40+ a likely real credential, under 15 dropped or revoked."},
			"kinds": map[string]any{"type": "array", "items": map[string]any{"type": "string", "enum": kindNames},
				"description": "Only these finding kinds (default: all)."},
			"show_secrets": map[string]any{"type": "boolean", "default": false,
				"description": "Return secrets in full instead of redacted. They then enter the model's context."},
		}, "targets"),
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": true},
		heavy:       true,
		run:         scanTool,
	},
	{
		Name:  "endpoints",
		Title: "List API endpoints",
		Description: "Scan files, directories and URLs and list the API endpoints and app routes the code names, one per line " +
			"as \"METHOD URL [params]\" or \"ROUTE /path\" (the same lines as jsift -o endpoints), for a fuzzer or proxy. " +
			"Credentials inside endpoint URLs are redacted.",
		InputSchema: obj(map[string]any{"targets": targetsSchema}, "targets"),
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": true},
		heavy:       true,
		run:         endpointsTool,
	},
	{
		Name:        "list_detectors",
		Title:       "List detectors",
		Description: "List jsift's detectors as JSON: id, name, kind, default severity and verify provider (empty when not verified). filter keeps those whose id, name or provider contains it (case-insensitive).",
		InputSchema: obj(map[string]any{"filter": map[string]any{"type": "string", "description": "Substring of the id, name or provider."}}),
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
		run:         listTool,
	},
	{
		Name:        "explain",
		Title:       "Explain a detector",
		Description: "Explain one detector by id: name, kind, severity, provider documentation URL, what to check for review and public-by-design findings, and whether and how --verify checks it (provider, request, opt-in class) or why not.",
		InputSchema: obj(map[string]any{"id": map[string]any{"type": "string", "description": "Detector id, e.g. from a scan finding or list_detectors."}}, "id"),
		Annotations: map[string]any{"readOnlyHint": true, "openWorldHint": false},
		run:         explainTool,
	},
}

func toolList() []*tool { return tools }

func toolByName(name string) *tool {
	for _, t := range tools {
		if t.Name == name {
			return t
		}
	}
	return nil
}

func init() {
	for _, t := range tools {
		run := t.run
		t.run = func(ctx context.Context, args json.RawMessage) (text string, err error) {
			defer func() {
				if r := recover(); r != nil {
					text, err = "", fmt.Errorf("internal error: %v\n%s", r, debug.Stack())
				}
			}()
			return run(ctx, args)
		}
	}
}

// decode reads tool arguments strictly, so a misspelt parameter is an
// error the agent sees rather than a silently ignored option.
func decode(args json.RawMessage, v any) error {
	if len(bytes.TrimSpace(args)) == 0 || string(args) == "null" {
		args = json.RawMessage("{}")
	}
	d := json.NewDecoder(bytes.NewReader(args))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return fmt.Errorf("invalid arguments: %v", err)
	}
	return nil
}

func jsonText(v any) (string, error) {
	b, err := json.MarshalIndent(v, "", " ")
	return string(b), err
}

// runScan runs the CLI's scan pipeline: engine, dropped candidates kept as
// info, optional verification, then the .jsiftignore of the working
// directory.
func runScan(ctx context.Context, targets []string, showSecrets, doVerify bool) ([]finding.Finding, report.Summary, error) {
	if len(targets) == 0 {
		return nil, report.Summary{}, errors.New("targets: give at least one path or URL")
	}
	for _, t := range targets {
		if strings.TrimSpace(t) == "-" {
			return nil, report.Summary{}, errors.New(`targets: "-" (stdin) is not available: stdin carries the protocol`)
		}
	}
	ts, err := cli.Collect(targets, nil, "", "", nil)
	if err != nil {
		return nil, report.Summary{}, err
	}
	if len(ts) == 0 {
		return nil, report.Summary{}, errors.New("nothing to scan")
	}
	sup, err := cli.NewSuppressor(".jsiftignore", false, nil)
	if err != nil {
		return nil, report.Summary{}, err
	}
	eng := cli.NewEngine(cli.Config{
		Scan:       scan.Options{ShowSecrets: showSecrets, KeepDropped: true, Intel: true},
		Fetcher:    cli.NewFetcher(fetchTimeout, maxSize, fetchRate, http.Header{}),
		Maps:       true,
		MapGuess:   true,
		ChunkDepth: 2,
		MaxSize:    maxSize,
	})
	eng.Run(ctx, ts)
	if err := ctx.Err(); err != nil {
		return nil, report.Summary{}, err
	}
	all, dropped, sum := eng.Results()
	for _, f := range dropped {
		f.Kind, f.Severity = "suspicious", "info"
		all = append(all, f)
	}
	if doVerify {
		cli.VerifyFindings(ctx, verifyTimeout, nil, all)
	}
	all, sum.Suppressed = sup.Filter(all)
	finding.SetScores(all)
	finding.SetConfidence(all)
	return all, sum, nil
}

type outVerification struct {
	Status   string `json:"status"`
	Reason   string `json:"reason,omitempty"`
	Identity string `json:"identity,omitempty"`
	Access   string `json:"access,omitempty"`
}

type outFinding struct {
	Detector     string           `json:"detector"`
	Name         string           `json:"name"`
	Kind         string           `json:"kind"`
	Severity     string           `json:"severity"`
	Score        int              `json:"score"`
	ScoreReasons []string         `json:"score_reasons,omitempty"`
	Confidence   string           `json:"confidence,omitempty"`
	Source       string           `json:"source"`
	Line         int              `json:"line,omitempty"`
	Original     string           `json:"original,omitempty"` // file:line from a source map
	Key          string           `json:"key,omitempty"`      // the name the value is assigned to
	Secret       string           `json:"secret"`
	AlsoIn       int              `json:"also_in,omitempty"` // other places with the same value
	Verification *outVerification `json:"verification,omitempty"`
	Note         string           `json:"note,omitempty"`
	Dropped      string           `json:"dropped,omitempty"`
}

func scanTool(ctx context.Context, args json.RawMessage) (string, error) {
	var a struct {
		Targets     []string `json:"targets"`
		Verify      bool     `json:"verify"`
		MinSeverity string   `json:"min_severity"`
		MinScore    int      `json:"min_score"`
		MinConf     string   `json:"min_confidence"`
		Kinds       []string `json:"kinds"`
		ShowSecrets bool     `json:"show_secrets"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	if a.MinSeverity == "" {
		a.MinSeverity = "info"
	}
	minRank := detect.Severity(a.MinSeverity).Rank()
	if minRank == 0 {
		return "", fmt.Errorf("min_severity %q: want info, low, medium, high or critical", a.MinSeverity)
	}
	if a.MinScore < 0 || a.MinScore > 100 {
		return "", fmt.Errorf("min_score %d: want 0 to 100", a.MinScore)
	}
	if a.MinConf == "" {
		a.MinConf = finding.Low
	}
	minConf := finding.ConfidenceRank(a.MinConf)
	if minConf == 0 {
		return "", fmt.Errorf("min_confidence %q: want low, medium or high", a.MinConf)
	}
	kinds := map[string]bool{}
	for _, k := range a.Kinds {
		ok := false
		for _, n := range kindNames {
			ok = ok || n == k
		}
		if !ok {
			return "", fmt.Errorf("kinds %q: want %s", k, strings.Join(kindNames, ", "))
		}
		kinds[k] = true
	}
	all, sum, err := runScan(ctx, a.Targets, a.ShowSecrets, a.Verify)
	if err != nil {
		return "", err
	}
	var fs []finding.Finding
	for _, f := range all {
		if detect.Severity(f.Severity).Rank() < minRank || (len(kinds) > 0 && !kinds[f.Kind]) || f.Score < a.MinScore || finding.ConfidenceRank(f.Confidence) < minConf {
			continue
		}
		fs = append(fs, f)
	}
	finding.SortByScore(fs)
	res := struct {
		Sources    int          `json:"sources"`
		Total      int          `json:"findings_total"`
		Omitted    int          `json:"omitted,omitempty"`
		Secrets    string       `json:"secrets"`
		Verified   bool         `json:"verified"`
		Suppressed int          `json:"suppressed,omitempty"`
		Errors     []string     `json:"errors,omitempty"`
		Findings   []outFinding `json:"findings"`
		Notice     string       `json:"notice,omitempty"`
	}{Sources: sum.Sources, Total: len(fs), Verified: a.Verify, Suppressed: sum.Suppressed, Secrets: "redacted", Findings: []outFinding{}}
	if a.ShowSecrets {
		res.Secrets = "shown in full"
	}
	res.Errors = sum.Errors
	if len(res.Errors) > maxErrors {
		res.Errors = append(res.Errors[:maxErrors:maxErrors], fmt.Sprintf("… %d more errors", len(sum.Errors)-maxErrors))
	}
	if len(fs) > maxFindings {
		res.Omitted = len(fs) - maxFindings
		res.Notice = fmt.Sprintf("%d findings omitted (lowest score first): narrow with min_score, min_severity, kinds or fewer targets", res.Omitted)
		fs = fs[:maxFindings]
	}
	for _, f := range fs {
		o := outFinding{
			Detector: f.Detector, Name: f.Name, Kind: f.Kind, Severity: f.Severity, Score: f.Score, ScoreReasons: f.ScoreReasons, Confidence: f.Confidence,
			Source: f.Location.Source, Line: f.Location.Line, Key: f.Context.Key,
			Secret: f.Secret, AlsoIn: len(f.Also), Note: f.Note, Dropped: f.Dropped,
		}
		if og := f.Location.Original; og != nil {
			o.Original = fmt.Sprintf("%s:%d", og.File, og.Line)
		}
		if v := f.Verification; v != nil {
			o.Verification = &outVerification{v.Status, v.Reason, v.Identity, v.Access}
		}
		res.Findings = append(res.Findings, o)
	}
	return jsonText(res)
}

func endpointsTool(ctx context.Context, args json.RawMessage) (string, error) {
	var a struct {
		Targets []string `json:"targets"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	all, sum, err := runScan(ctx, a.Targets, false, false)
	if err != nil {
		return "", err
	}
	// The endpoints writer prefers the raw value; without it, it takes
	// the reported one, where credentials in URLs are redacted.
	for i := range all {
		all[i].Value = ""
	}
	var buf bytes.Buffer
	if err := report.Endpoints(&buf, all); err != nil {
		return "", err
	}
	out := strings.TrimRight(buf.String(), "\n")
	lines := strings.Split(out, "\n")
	if out == "" {
		lines = nil
	}
	if len(lines) > maxEndpoints {
		out = strings.Join(lines[:maxEndpoints], "\n") + fmt.Sprintf("\n# %d more endpoints omitted", len(lines)-maxEndpoints)
	}
	head := fmt.Sprintf("# %d endpoints from %d sources", len(lines), sum.Sources)
	if len(sum.Errors) > 0 {
		head += fmt.Sprintf(" (%d errors, first: %s)", len(sum.Errors), sum.Errors[0])
	}
	if out == "" {
		return head, nil
	}
	return head + "\n" + out, nil
}

type verifyInfo struct {
	Provider string `json:"provider"`
	Request  string `json:"request,omitempty"`
	When     string `json:"when"`
	Pair     string `json:"needs_detector,omitempty"`
}

func verifyOf(id string) (*verifyInfo, string) {
	v, why := verify.For(id)
	if v == nil {
		return nil, why
	}
	vi := &verifyInfo{Provider: v.Provider, Pair: v.PairDetector, When: "with verify"}
	if e := v.Endpoint; e.Host != "" {
		vi.Request = strings.TrimSpace(e.Method + " https://" + e.Host + e.Path)
	}
	switch {
	case v.OptInClass == "metered":
		vi.When = "with verify; each check spends one request of the key's quota"
	case v.OptInClass == "hosts":
		vi.When = "with verify; the check goes to the host found next to the key (often the target's own server)"
	case v.OptIn:
		vi.When = "only when the provider is named in --verify-only (CLI): " + v.OptInReason
	}
	return vi, ""
}

func listTool(_ context.Context, args json.RawMessage) (string, error) {
	var a struct {
		Filter string `json:"filter"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	type row struct {
		ID       string `json:"id"`
		Name     string `json:"name"`
		Kind     string `json:"kind"`
		Severity string `json:"severity"`
		Verify   string `json:"verify,omitempty"`
	}
	q := strings.ToLower(strings.TrimSpace(a.Filter))
	rows := []row{}
	for _, d := range detect.All() {
		r := row{ID: d.ID, Name: d.Name, Kind: string(d.Kind), Severity: string(d.Severity)}
		if v, _ := verify.For(d.ID); v != nil {
			r.Verify = v.Provider
		}
		if q != "" && !strings.Contains(strings.ToLower(r.ID+"\x00"+r.Name+"\x00"+r.Verify), q) {
			continue
		}
		rows = append(rows, r)
	}
	return jsonText(map[string]any{"count": len(rows), "detectors": rows})
}

func explainTool(_ context.Context, args json.RawMessage) (string, error) {
	var a struct {
		ID string `json:"id"`
	}
	if err := decode(args, &a); err != nil {
		return "", err
	}
	id := strings.TrimSpace(a.ID)
	for _, d := range detect.All() {
		if d.ID != id {
			continue
		}
		res := map[string]any{
			"id": d.ID, "name": d.Name, "kind": d.Kind, "severity": d.Severity,
		}
		if d.Source != "" {
			res["source_doc"] = d.Source
		}
		if d.CheckNote != "" {
			res["check"] = d.CheckNote
		}
		if d.Checksum != nil {
			res["offline_checksum"] = true
		}
		if vi, why := verifyOf(d.ID); vi != nil {
			res["verified"] = true
			res["verification"] = vi
		} else {
			res["verified"] = false
			res["not_verified_because"] = why
		}
		return jsonText(res)
	}
	return "", fmt.Errorf("unknown detector %q: see list_detectors", id)
}
