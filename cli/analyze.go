package cli

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/theLabXHQ/jsift/core/verify"
)

// AnalyzeUsage is printed for `jsift analyze -h`.
const AnalyzeUsage = `jsift analyze - say what a key is, who it acts as and what it reaches

USAGE
  jsift analyze [flags] secret ...
  jsift analyze [flags] --from report.jsonl
  jsift analyze [flags] -              (one secret per line on stdin)

A key on its own, with no file around it: analyze names its format, scores
it, asks the provider whether it still works, and prints who it acts as
and what it can reach from that same answer. With --no-verify nothing
leaves the machine.

FLAGS
`

// AnalyzeOptions are the flags of jsift analyze.
type AnalyzeOptions struct {
	NoVerify bool
	Metered  bool
	Hosts    bool
	JSON     bool
	Timeout  time.Duration
	From     string
}

// analysis is one analysed secret.
type analysis struct {
	Secret     string                `json:"secret"`
	Detector   string                `json:"detector,omitempty"`
	Name       string                `json:"name,omitempty"`
	Kind       string                `json:"kind,omitempty"`
	Severity   string                `json:"severity,omitempty"`
	Score      int                   `json:"score"`
	Confidence string                `json:"confidence,omitempty"`
	Note       string                `json:"note,omitempty"`
	Shape      bool                  `json:"shape_only,omitempty"`
	Check      string                `json:"check,omitempty"`
	NoCheck    string                `json:"no_check,omitempty"`
	Revocable  string                `json:"revocable,omitempty"`
	Verify     *finding.Verification `json:"verification,omitempty"`
	Dropped    string                `json:"dropped,omitempty"`
}

// Analyze runs the analyze subcommand.
func Analyze(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o AnalyzeOptions
	fs := flag.NewFlagSet("analyze", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, AnalyzeUsage); fs.PrintDefaults() }
	fs.BoolVar(&o.NoVerify, "no-verify", false, "name the format only; make no request")
	fs.BoolVar(&o.Metered, "metered", false, "allow checks that spend one request of the key's quota")
	fs.BoolVar(&o.Hosts, "hosts", false, "allow checks against a host found next to the key")
	fs.BoolVar(&o.JSON, "json", false, "write one JSON object per secret")
	fs.DurationVar(&o.Timeout, "timeout", 15*time.Second, "verification timeout")
	fs.StringVar(&o.From, "from", "", "read the secrets of a jsift JSONL report (not one written with --redact)")
	if err := fs.Parse(argv); err != nil {
		return 2
	}

	args := fs.Args()
	// "-": plain secrets on stdin, one per line (--from - reads a report).
	for i, a := range args {
		if a != "-" {
			continue
		}
		b, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
		if err != nil {
			fmt.Fprintf(stderr, "jsift analyze: stdin: %v\n", err)
			return 1
		}
		args = append(args[:i:i], args[i+1:]...)
		for _, line := range strings.Split(string(b), "\n") {
			if line = strings.TrimSpace(line); line != "" {
				args = append(args, line)
			}
		}
		break
	}
	leaks, err := revokeInputs(args, o.From, "", stdin)
	if err != nil {
		fmt.Fprintf(stderr, "jsift analyze: %v\n", err)
		return 1
	}
	var secrets []string
	for _, l := range leaks {
		secrets = append(secrets, l.value)
	}
	if len(secrets) == 0 {
		fmt.Fprint(stderr, AnalyzeUsage)
		fs.PrintDefaults()
		return 2
	}

	out := make([]analysis, 0, len(secrets))
	for _, s := range secrets {
		out = append(out, analyzeOne(s, o))
	}
	if o.JSON {
		enc := json.NewEncoder(stdout)
		for _, a := range out {
			if err := enc.Encode(a); err != nil {
				fmt.Fprintf(stderr, "jsift analyze: %v\n", err)
				return 1
			}
		}
		return 0
	}
	for i, a := range out {
		if i > 0 {
			fmt.Fprintln(stdout)
		}
		printAnalysis(stdout, a)
	}
	return 0
}

// analyzeOne identifies a secret, scores it, and asks the provider.
func analyzeOne(secret string, o AnalyzeOptions) analysis {
	a := analysis{Secret: redactValue(secret)}
	eng := NewEngine(Config{Scan: scan.Options{ShowSecrets: true, KeepDropped: true, Intel: false}, Concurrency: 1})
	eng.Run(context.Background(), []Target{{Name: "analyze.env", Data: []byte("token = \"" + secret + "\"\n"), HasData: true}})
	found, dropped, _ := eng.Results()
	found = append(found, dropped...)

	var hit *finding.Finding
	for i := range found {
		f := &found[i]
		if f.Value != secret {
			continue
		}
		if hit == nil || (isShapeDetector(hit.Detector) && !isShapeDetector(f.Detector)) {
			hit = f
		}
	}
	if hit == nil {
		a.NoCheck = "no detector claims this value"
		return a
	}
	one := []finding.Finding{*hit}
	finding.SetScores(one)
	finding.SetConfidence(one)
	hit = &one[0]

	a.Detector, a.Name, a.Kind = hit.Detector, hit.Name, hit.Kind
	a.Severity, a.Score, a.Confidence = hit.Severity, hit.Score, hit.Confidence
	a.Note, a.Dropped, a.Shape = hit.Note, hit.Dropped, isShapeDetector(hit.Detector)
	if r := revokerFor(hit.Detector); r != nil {
		a.Revocable = "jsift revoke can kill this key (" + r.method + " " + r.url + ")"
	}

	v, why := verify.For(hit.Detector)
	if v == nil {
		a.NoCheck = why
		return a
	}
	a.Check = v.Endpoint.Method + " https://" + v.Endpoint.Host + v.Endpoint.Path
	if v.OptIn && v.OptInClass == "metered" && !o.Metered {
		a.NoCheck = "the check is billed to the account: pass --metered. " + v.OptInReason
		return a
	}
	if v.OptIn && v.OptInClass == "hosts" && !o.Hosts {
		a.NoCheck = "the check goes to a host found next to the key: pass --hosts"
		return a
	}
	if v.OptIn && v.OptInClass == "" {
		a.NoCheck = "the check needs naming on the command line: " + v.OptInReason
		return a
	}
	if o.NoVerify {
		a.NoCheck = "--no-verify: nothing was sent"
		return a
	}
	vf := NewVerifier(o.Timeout, []string{hit.Detector})
	vf.Classes = map[string]bool{}
	if o.Metered {
		vf.Classes["metered"] = true
	}
	if o.Hosts {
		vf.Classes["hosts"] = true
	}
	ctx, cancel := context.WithTimeout(context.Background(), o.Timeout+5*time.Second)
	defer cancel()
	vf.Run(ctx, one)
	a.Verify = one[0].Verification
	return a
}

// printAnalysis writes one analysis as text.
func printAnalysis(w io.Writer, a analysis) {
	head := a.Secret
	if a.Detector != "" {
		head += "  " + a.Detector
	}
	fmt.Fprintln(w, head)
	row := func(k, v string) {
		if v != "" {
			fmt.Fprintf(w, "  %-9s %s\n", k, v)
		}
	}
	row("name", a.Name)
	if a.Kind != "" {
		line := fmt.Sprintf("%s, %s, risk %d", a.Kind, a.Severity, a.Score)
		if a.Confidence != "" {
			line += ", " + a.Confidence + " confidence"
		}
		row("rated", line)
	}
	if a.Shape {
		row("shape", "recognised by shape alone; a provider name beside it would say more")
	}
	if a.Dropped != "" {
		row("dropped", a.Dropped)
	}
	if a.Verify != nil {
		s := a.Verify.Status
		if a.Verify.Reason != "" {
			s += ": " + a.Verify.Reason
		}
		row("status", s)
		row("identity", a.Verify.Identity)
		row("access", a.Verify.Access)
	}
	row("check", a.Check)
	row("unchecked", a.NoCheck)
	row("revoke", a.Revocable)
	row("note", a.Note)
}
