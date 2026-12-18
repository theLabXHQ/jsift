package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/theLabXHQ/jsift/core/scan"
)

// RevokeUsage is printed for `jsift revoke -h`.
const RevokeUsage = `jsift revoke - ask the provider to kill a leaked key

USAGE
  jsift revoke [flags] secret ...
  jsift revoke [flags] --from report.jsonl

Nothing is sent without --confirm: by default each secret is matched to
its detector and the exact request that would revoke it is printed, with
the provider's documentation for it. Revocation is final - the key stops
working for everyone, including the service that was using it.

Only formats whose provider documents a revocation the key can perform on
itself are listed; for everything else, rotate the key in the provider's
console. jsift revoke --list prints the formats it covers.

FLAGS
`

// revoker is one documented self-revocation: a request the leaked key
// makes against its own provider to kill itself.
type revoker struct {
	detectors []string // jsift detector IDs this applies to
	provider  string
	method    string
	url       string   // {secret} is substituted
	headers   []string // name, value pairs; {secret} is substituted
	body      string   // {secret} is substituted; sets form content type
	doc       string   // the provider's documentation for the call
	// ok reports whether the provider's answer means the key is gone.
	ok func(status int, body []byte) (bool, string)
}

// emptyOrNoContent: the documented success answers of a plain DELETE or
// POST that returns nothing.
func emptyOrNoContent(status int, _ []byte) (bool, string) {
	if status == 200 || status == 204 {
		return true, ""
	}
	return false, fmt.Sprintf("HTTP %d", status)
}

// slackOK: Slack answers 200 with {"ok":false,"error":...} on failure.
func slackOK(status int, body []byte) (bool, string) {
	var r struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if status != 200 || json.Unmarshal(body, &r) != nil {
		return false, fmt.Sprintf("HTTP %d", status)
	}
	if r.OK {
		return true, ""
	}
	return false, "Slack: " + r.Error
}

// revokers: every entry was read from the provider's own documentation.
// Keep them in that spirit: a documented call, no redirects, no guessing.
var revokers = []revoker{
	{
		detectors: []string{"slack-token"},
		provider:  "Slack", method: "POST",
		url:     "https://slack.com/api/auth.revoke",
		headers: []string{"Authorization", "Bearer {secret}", "Content-Type", "application/x-www-form-urlencoded"},
		doc:     "https://docs.slack.dev/reference/methods/auth.revoke",
		ok:      slackOK,
	},
	{
		detectors: []string{"gitlab-token"},
		provider:  "GitLab", method: "DELETE",
		url:     "https://gitlab.com/api/v4/personal_access_tokens/self",
		headers: []string{"PRIVATE-TOKEN", "{secret}"},
		doc:     "https://docs.gitlab.com/api/personal_access_tokens/#self-revoke",
		ok:      emptyOrNoContent,
	},
	{
		detectors: []string{"dropbox-token"},
		provider:  "Dropbox", method: "POST",
		url:     "https://api.dropboxapi.com/2/auth/token/revoke",
		headers: []string{"Authorization", "Bearer {secret}"},
		doc:     "https://www.dropbox.com/developers/documentation/http/documentation#auth-token-revoke",
		ok:      emptyOrNoContent,
	},
	{
		detectors: []string{"fastlypersonaltoken-key"},
		provider:  "Fastly", method: "DELETE",
		url:     "https://api.fastly.com/tokens/self",
		headers: []string{"Fastly-Key", "{secret}", "Accept", "application/json"},
		doc:     "https://www.fastly.com/documentation/reference/api/auth-tokens/user/",
		ok:      emptyOrNoContent,
	},
	{
		detectors: []string{"google-oauth-access-token", "google-oauth-refresh-token"},
		provider:  "Google OAuth", method: "POST",
		url:     "https://oauth2.googleapis.com/revoke",
		headers: []string{"Content-Type", "application/x-www-form-urlencoded"},
		body:    "token={secret}",
		doc:     "https://developers.google.com/identity/protocols/oauth2/web-server#tokenrevoke",
		ok:      emptyOrNoContent,
	},
}

func revokerFor(detector string) *revoker {
	for i := range revokers {
		for _, d := range revokers[i].detectors {
			if d == detector {
				return &revokers[i]
			}
		}
	}
	return nil
}

// Revoke is the `jsift revoke` command.
func Revoke(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var (
		confirm  bool
		from     string
		list     bool
		detector string
		timeout  time.Duration
	)
	fs := flag.NewFlagSet("jsift revoke", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, RevokeUsage)
		fs.PrintDefaults()
	}
	fs.BoolVar(&confirm, "confirm", false, "actually send the request (without this, the request is only printed)")
	fs.StringVar(&from, "from", "", "read secrets from a jsift JSONL report written without --redact (\"-\" for stdin)")
	fs.BoolVar(&list, "list", false, "list the formats a key can revoke by itself and exit")
	fs.StringVar(&detector, "detector", "", "the format of the secrets given as arguments (see --list), for a value whose format only a name beside it would reveal")
	fs.DurationVar(&timeout, "timeout", 15*time.Second, "timeout per request")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	if list {
		printRevokers(stdout)
		return 0
	}
	secrets, err := revokeInputs(fs.Args(), from, detector, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "jsift revoke:", err)
		return 2
	}
	if len(secrets) == 0 {
		fs.Usage()
		return 2
	}

	code := 0
	for _, in := range secrets {
		s := in.value
		det := in.detector
		if det == "" {
			det = detectorOf(s)
		}
		r := revokerFor(det)
		if r == nil {
			what := det
			if what == "" {
				what = "no format jsift recognises"
			}
			hint := ""
			if det == "" || isShapeDetector(det) {
				hint = "; name it with --detector if you know the provider"
			}
			fmt.Fprintf(stdout, "%s  %s: no documented self-revocation, rotate it in the provider's console%s\n", redactValue(s), what, hint)
			code = 1
			continue
		}
		req := fmt.Sprintf("%s %s", r.method, r.url)
		if !confirm {
			fmt.Fprintf(stdout, "%s  %s (%s)\n  would send: %s\n", redactValue(s), r.provider, det, req)
			for i := 0; i+1 < len(r.headers); i += 2 {
				fmt.Fprintf(stdout, "    %s: %s\n", r.headers[i], strings.ReplaceAll(r.headers[i+1], "{secret}", redactValue(s)))
			}
			if r.body != "" {
				fmt.Fprintf(stdout, "    body: %s\n", strings.ReplaceAll(r.body, "{secret}", redactValue(s)))
			}
			fmt.Fprintf(stdout, "  docs: %s\n  nothing was sent: add --confirm to revoke\n", r.doc)
			continue
		}
		done, why := sendRevoke(context.Background(), timeout, r, s)
		switch {
		case done:
			fmt.Fprintf(stdout, "%s  %s: revoked\n", redactValue(s), r.provider)
		default:
			fmt.Fprintf(stdout, "%s  %s: not revoked (%s)\n", redactValue(s), r.provider, why)
			code = 1
		}
	}
	return code
}

func printRevokers(w io.Writer) {
	var lines []string
	for _, r := range revokers {
		for _, d := range r.detectors {
			lines = append(lines, fmt.Sprintf("%-28s %-14s %s %s", d, r.provider, r.method, r.url))
		}
	}
	sort.Strings(lines)
	for _, l := range lines {
		fmt.Fprintln(w, l)
	}
}

// leaked is one secret to revoke, with the format it was reported as.
type leaked struct {
	value    string
	detector string // from the report, or --detector; "" means: work it out
}

// revokeInputs gathers the secrets from the arguments or a report.
func revokeInputs(args []string, from, detector string, stdin io.Reader) ([]leaked, error) {
	seen := map[string]bool{}
	var out []leaked
	add := func(s, det string) {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, leaked{s, det})
		}
	}
	if detector != "" && revokerFor(detector) == nil {
		return nil, fmt.Errorf("--detector %q: no documented self-revocation (see --list)", detector)
	}
	for _, a := range args {
		add(a, detector)
	}
	if from == "" {
		return out, nil
	}
	var rd io.Reader = stdin
	if from != "-" {
		f, err := os.Open(from)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		rd = f
	}
	sc := bufio.NewScanner(rd)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	for sc.Scan() {
		var f struct {
			Secret   string `json:"secret"`
			Detector string `json:"detector"`
			Dropped  string `json:"dropped"`
		}
		if json.Unmarshal(sc.Bytes(), &f) != nil || f.Dropped != "" {
			continue
		}
		if strings.Contains(f.Secret, "…") {
			return nil, fmt.Errorf("%s holds redacted secrets: write the report without --redact", from)
		}
		add(f.Secret, f.Detector)
	}
	return out, sc.Err()
}

// detectorOf names the format of one value by running it through the
// normal pipeline as a key-value line, so the same checksums and gates
// apply as in a scan.
func detectorOf(secret string) string {
	eng := NewEngine(Config{Scan: scan.Options{ShowSecrets: true, Intel: false}, Concurrency: 1})
	body := []byte("token = \"" + secret + "\"\n")
	eng.Run(context.Background(), []Target{{Name: "revoke.env", Data: body, HasData: true}})
	found, _, _ := eng.Results()
	for _, f := range found {
		if f.Value == secret && revokerFor(f.Detector) != nil {
			return f.Detector
		}
	}
	for _, f := range found {
		if f.Value == secret {
			return f.Detector
		}
	}
	return ""
}

// isShapeDetector: the value was only recognised by its shape, so a
// provider name beside it would have told more.
func isShapeDetector(det string) bool {
	switch det {
	case "generic-secret", "prefixed-token", "hardcoded-password", "jwt":
		return true
	}
	return false
}

// redactValue shows the ends of a value, never the middle.
func redactValue(s string) string {
	if len(s) <= 12 {
		return strings.Repeat("*", len(s))
	}
	return s[:6] + "…" + s[len(s)-4:]
}

// sendRevoke makes the one documented request. Redirects are refused: a
// write must not be replayed against another host.
func sendRevoke(ctx context.Context, timeout time.Duration, r *revoker, secret string) (bool, string) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	target := strings.ReplaceAll(r.url, "{secret}", url.QueryEscape(secret))
	var body io.Reader
	if r.body != "" {
		body = strings.NewReader(strings.ReplaceAll(r.body, "{secret}", url.QueryEscape(secret)))
	}
	req, err := http.NewRequestWithContext(ctx, r.method, target, body)
	if err != nil {
		return false, err.Error()
	}
	for i := 0; i+1 < len(r.headers); i += 2 {
		req.Header.Set(r.headers[i], strings.ReplaceAll(r.headers[i+1], "{secret}", secret))
	}
	req.Header.Set("User-Agent", "jsift revoke")
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return fmt.Errorf("the provider redirected the revocation; nothing was followed")
		},
	}
	resp, err := client.Do(req)
	if err != nil {
		return false, err.Error()
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	return r.ok(resp.StatusCode, b)
}
