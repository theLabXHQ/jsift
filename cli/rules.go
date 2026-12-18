package cli

import (
	"fmt"
	"net/url"
	"os"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/theLabXHQ/jsift/core/verify"
)

// RuleFile is the --rules format:
//
//	rules:
//	  - id: acme-live-token
//	    name: ACME internal API token
//	    regex: 'acme_(?:live|test)_[A-Za-z0-9]{32}'   # (?P<secret>…) narrows the match
//	    keywords: [acme_live_, acme_test_]
//	    kind: secret            # secret, review, suspicious, public-by-design
//	    severity: high          # critical, high, medium, low, info
//	    context: [acme]         # optional: key/path/call must contain one of these
//	    boundary: true          # default true: no letters/digits/_/- around the token
//	    redact: [10, 4]
//	    note: Rotate in the ACME console.
//	    examples:               # JS that must produce this finding (required)
//	      - 'const k = "acme_live_0123456789abcdefghijABCDEFGHIJkl"'
//	    not_match:              # values that must not (optional)
//	      - acme_live_short
//	    verify:                 # optional: one read-only request, run with --verify
//	      url: https://api.acme.example/v1/me   # https; {secret} allowed in the query only
//	      method: GET           # GET or HEAD
//	      headers: {Authorization: "Bearer {secret}"}
//	      live: [200]           # status codes meaning live (default 200)
//	      revoked: [401, 403]   # status codes meaning revoked (default 401)
//	      live_body: '"id"\s*:' # optional: the body must match this for live
//	      identity: [login, org.name, "header:X-Scopes"]
type RuleFile struct {
	Rules []Rule `yaml:"rules"`
}

// Rule is one user detector.
type Rule struct {
	ID       string      `yaml:"id"`
	Name     string      `yaml:"name"`
	Regex    string      `yaml:"regex"`
	Keywords []string    `yaml:"keywords"`
	Kind     string      `yaml:"kind"`
	Severity string      `yaml:"severity"`
	Context  []string    `yaml:"context"`
	Boundary *bool       `yaml:"boundary"`
	Redact   []int       `yaml:"redact"`
	Note     string      `yaml:"note"`
	Examples []string    `yaml:"examples"`
	NotMatch []string    `yaml:"not_match"`
	Verify   *RuleVerify `yaml:"verify"`
}

// RuleVerify is a user rule's read-only check.
type RuleVerify struct {
	URL      string            `yaml:"url"`
	Method   string            `yaml:"method"`
	Headers  map[string]string `yaml:"headers"`
	Live     []int             `yaml:"live"`
	Revoked  []int             `yaml:"revoked"`
	LiveBody string            `yaml:"live_body"`
	Identity []string          `yaml:"identity"`
}

var ruleID = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{1,63}$`)

// LoadRules reads, validates and self-tests a rule file, then registers its
// detectors. A rule whose examples do not match (or whose not_match values
// do) is an error: rules carry their own tests, like built-in detectors.
func LoadRules(path string) ([]*detect.Detector, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var rf RuleFile
	dec := yaml.NewDecoder(strings.NewReader(string(b)))
	dec.KnownFields(true)
	if err := dec.Decode(&rf); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(rf.Rules) == 0 {
		return nil, fmt.Errorf("%s: no rules", path)
	}
	var out []*detect.Detector
	var vs []*verify.Verifier
	for i, r := range rf.Rules {
		d, err := r.detector()
		if err != nil {
			return nil, fmt.Errorf("%s: rule %d (%s): %w", path, i+1, r.ID, err)
		}
		if old := detect.ByID(d.ID); old != nil {
			if old.Source != "user rule" {
				return nil, fmt.Errorf("%s: rule %q: id already used by a built-in detector", path, d.ID)
			}
			detect.Unregister(d.ID) // the same rule loaded again
			verify.Unregister(d.ID)
		}
		if err := selfTest(d); err != nil {
			return nil, fmt.Errorf("%s: rule %q: %w", path, d.ID, err)
		}
		var vr *verify.Verifier
		if r.Verify != nil {
			if vr, err = r.Verify.verifier(d.ID); err != nil {
				return nil, fmt.Errorf("%s: rule %q: verify: %w", path, d.ID, err)
			}
		}
		out = append(out, d)
		vs = append(vs, vr)
	}
	for _, v := range vs {
		if v != nil {
			verify.Register(v)
		}
	}
	detect.Register(out...)
	return out, nil
}

func (r Rule) detector() (*detect.Detector, error) {
	if !ruleID.MatchString(r.ID) {
		return nil, fmt.Errorf("id must be lower case letters, digits, . _ -")
	}
	if r.Regex == "" {
		return nil, fmt.Errorf("regex is required")
	}
	if len(r.Examples) == 0 {
		return nil, fmt.Errorf("at least one example is required")
	}
	core := r.Regex
	if !strings.Contains(core, "(?P<secret>") {
		core = "(?P<secret>" + core + ")"
	}
	if r.Boundary == nil || *r.Boundary {
		core = `(?:^|[^A-Za-z0-9_\-])` + core + `(?:$|[^A-Za-z0-9_\-])`
	}
	re, err := regexp.Compile(core)
	if err != nil {
		return nil, fmt.Errorf("regex: %w", err)
	}
	kind := detect.Kind(r.Kind)
	switch kind {
	case "":
		kind = detect.Secret
	case detect.Secret, detect.Review, detect.Suspicious, detect.PublicByDesign:
	default:
		return nil, fmt.Errorf("kind %q: want secret, review, suspicious or public-by-design", r.Kind)
	}
	sev := detect.Severity(r.Severity)
	if sev == "" {
		sev = detect.High
	}
	if sev.Rank() == 0 {
		return nil, fmt.Errorf("severity %q unknown", r.Severity)
	}
	d := &detect.Detector{
		ID: r.ID, Name: r.Name, Kind: kind, Severity: sev, Keywords: r.Keywords,
		CheckNote: r.Note, Source: "user rule", NotMatch: r.NotMatch,
	}
	if d.Name == "" {
		d.Name = r.ID
	}
	if len(r.Redact) == 2 {
		d.Redact = [2]int{r.Redact[0], r.Redact[1]}
	}
	ctx := r.Context
	d.Match = func(in detect.Input) []detect.Span {
		if len(ctx) > 0 && !in.Raw {
			c := strings.ToLower(in.Key + " " + in.Path + " " + in.Call)
			hit := false
			for _, w := range ctx {
				if strings.Contains(c, strings.ToLower(w)) {
					hit = true
					break
				}
			}
			if !hit {
				return nil
			}
		} else if len(ctx) > 0 {
			return nil
		}
		var out []detect.Span
		idx := re.SubexpIndex("secret")
		for _, m := range re.FindAllStringSubmatchIndex(in.Value, -1) {
			st, en := m[2*idx], m[2*idx+1]
			if st >= 0 {
				out = append(out, detect.Span{Start: st, End: en, Secret: in.Value[st:en]})
			}
		}
		return out
	}
	for _, ex := range r.Examples {
		d.Examples = append(d.Examples, detect.Example{JS: ex})
	}
	return d, nil
}

// selfTest runs the rule's examples and not_match values.
func selfTest(d *detect.Detector) error {
	d.Prepare()
	only := []*detect.Detector{d}
	for _, ex := range d.Examples {
		res := scan.Scan([]byte(ex.JS), "example.js", scan.Options{Detectors: only, KeepDropped: true})
		found := false
		for _, f := range append(res.Findings, res.Dropped...) {
			if f.Detector == d.ID {
				found = true
				if f.Dropped != "" {
					return fmt.Errorf("example %q is dropped as %s; use a realistic value", ex.JS, f.Dropped)
				}
			}
		}
		if !found {
			return fmt.Errorf("example does not match: %s", ex.JS)
		}
	}
	for _, nm := range d.NotMatch {
		res := scan.Scan([]byte(fmt.Sprintf("var notMatch = %q;", nm)), "not_match.js", scan.Options{Detectors: only})
		if len(res.Findings) > 0 {
			return fmt.Errorf("not_match value matches: %s", nm)
		}
	}
	return nil
}

// verifier builds the check. It stays read-only and pinned: https, one
// host, GET or HEAD, the secret only in headers (or the query when the
// url names {secret}), never in the host or path.
func (rv *RuleVerify) verifier(id string) (*verify.Verifier, error) {
	u, err := url.Parse(strings.ReplaceAll(rv.URL, "{secret}", "SECRET"))
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
		return nil, fmt.Errorf("url must be https://host/path")
	}
	if strings.Contains(u.Host, "SECRET") || strings.Contains(u.Path, "SECRET") {
		return nil, fmt.Errorf("{secret} may appear in the query or headers, not the host or path")
	}
	method := strings.ToUpper(rv.Method)
	if method == "" {
		method = "GET"
	}
	if method != "GET" && method != "HEAD" {
		return nil, fmt.Errorf("method must be GET or HEAD (checks are read-only)")
	}
	inURL := strings.Contains(rv.URL, "{secret}")
	inHdr := false
	for k, v := range rv.Headers {
		if strings.Contains(k, "{secret}") {
			return nil, fmt.Errorf("{secret} in a header name")
		}
		inHdr = inHdr || strings.Contains(v, "{secret}")
	}
	if !inURL && !inHdr {
		return nil, fmt.Errorf("the request never sends {secret}")
	}
	var body *regexp.Regexp
	if rv.LiveBody != "" {
		if body, err = regexp.Compile(rv.LiveBody); err != nil {
			return nil, fmt.Errorf("live_body: %w", err)
		}
	}
	live, revoked := rv.Live, rv.Revoked
	if len(live) == 0 {
		live = []int{200}
	}
	if len(revoked) == 0 {
		revoked = []int{401}
	}
	has := func(xs []int, n int) bool {
		for _, x := range xs {
			if x == n {
				return true
			}
		}
		return false
	}
	raw, hdrs := rv.URL, rv.Headers
	return &verify.Verifier{
		Detector: id, Provider: id,
		Endpoint: verify.Endpoint{Method: method, Host: u.Host, Path: u.Path, SecretInURL: inURL},
		Build: func(in verify.Input) (verify.Request, error) {
			h := map[string]string{}
			for k, v := range hdrs {
				h[k] = strings.ReplaceAll(v, "{secret}", in.Secret)
			}
			return verify.Request{Method: method, URL: strings.ReplaceAll(raw, "{secret}", url.QueryEscape(in.Secret)), Header: h}, nil
		},
		Interpret: func(r verify.Response) (verify.Status, string) {
			switch {
			case has(live, r.Status) && (body == nil || body.Match(r.Body)):
				return verify.Live, ""
			case has(live, r.Status):
				return verify.Unknown, "live status but the body does not match live_body"
			case has(revoked, r.Status):
				return verify.Revoked, fmt.Sprintf("HTTP %d", r.Status)
			case r.Status == 429:
				return verify.Unknown, "rate limited"
			}
			return verify.Unknown, fmt.Sprintf("HTTP %d", r.Status)
		},
		IdentityFields: rv.Identity,
	}, nil
}
