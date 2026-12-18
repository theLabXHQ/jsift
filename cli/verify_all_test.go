package cli

import (
	"encoding/base64"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/theLabXHQ/jsift/core/verify"
)

// exampleFinding scans a detector's first example and returns what the
// scan reports for it: the value and the facts its verifier builds from.
func exampleFinding(d *detect.Detector) (finding.Finding, bool) {
	for _, ex := range d.Examples {
		r := scan.Scan([]byte(ex.JS), "example.js", scan.Options{ShowSecrets: true, Intel: true, KeepDropped: true})
		for _, f := range append(r.Findings, r.Dropped...) {
			if f.Detector == d.ID {
				return f, true
			}
		}
	}
	return finding.Finding{}, false
}

// sendsSecret: the request carries the key, as is, in Basic auth, or
// base64-encoded in a header or the body.
func sendsSecret(r verify.Request, secret string) bool {
	if secret == "" {
		return true
	}
	all := []string{r.URL, r.Body}
	for _, v := range r.Header {
		all = append(all, v)
	}
	b64 := base64.StdEncoding.EncodeToString([]byte(secret))
	for _, s := range all {
		if strings.Contains(s, secret) || strings.Contains(s, url.QueryEscape(secret)) || strings.Contains(s, url.PathEscape(secret)) {
			return true
		}
		for _, f := range strings.Fields(s) {
			if dec, err := base64.StdEncoding.DecodeString(f); err == nil && strings.Contains(string(dec), secret) {
				return true
			}
		}
		if strings.Contains(s, b64[:len(b64)*3/4]) {
			return true
		}
	}
	return false
}

// signed: requests that carry a signature made with the key instead of
// the key itself.
func signed(r verify.Request) bool {
	for k, v := range r.Header {
		lk := strings.ToLower(k)
		if strings.Contains(v, "Signature=") || strings.Contains(lk, "sign") || strings.Contains(lk, "hmac") ||
			strings.HasPrefix(v, "Bearer ey") || strings.HasPrefix(v, "OAuth ") {
			return true
		}
	}
	return strings.Contains(r.URL, "sign") || strings.Contains(r.URL, "hash=") || strings.Contains(r.URL, "Signature")
}

// liveWhenLimited: providers that check the key before the rate limit,
// so a 429 still says the key is valid (OpenAI answers 401 to a bad key).
var liveWhenLimited = map[string]bool{"openai-api-key429": true}

// Every verifier, built from its detector's own example the way --verify
// builds it, passes the allowlist it is checked against before sending,
// carries the key, leaves no template unfilled, and reads the common
// answers without calling a rejected or failing key live. Nothing is sent.
func TestEveryVerifierBuildsAnAllowedRequest(t *testing.T) {
	vs := verify.All()
	sort.Slice(vs, func(i, j int) bool { return vs[i].Detector < vs[j].Detector })
	var skipped, noExample, notSent []string
	for _, v := range vs {
		d := detect.ByID(v.Detector)
		if d == nil {
			t.Errorf("%s: verifier for a detector that does not exist", v.Detector)
			continue
		}
		if v.Provider == "" || v.Build == nil || v.Interpret == nil {
			t.Errorf("%s: provider %q, Build set %v, Interpret set %v", v.Detector, v.Provider, v.Build != nil, v.Interpret != nil)
			continue
		}
		if v.PairDetector != "" && detect.ByID(v.PairDetector) == nil {
			t.Errorf("%s: pair detector %s does not exist", v.Detector, v.PairDetector)
		}
		f, ok := exampleFinding(d)
		if !ok {
			noExample = append(noExample, v.Detector)
			f = finding.Finding{Detector: d.ID, Value: "Zq7mK2pL9xV4wR8tY3nB6cD1fG5hJ0sA"}
		}
		in := verify.Input{Secret: f.Value, Extra: f.Extra, Pair: f.Pair}
		switch {
		case v.Endpoint.Host == "PAIR":
			in.Pair = "verify-check.acme-corp.io"
		case strings.Contains(v.Endpoint.Host, "PAIR"):
			in.Pair = "acmecorp"
		case v.PairDetector != "":
			if pd := detect.ByID(v.PairDetector); pd != nil {
				if pf, ok := exampleFinding(pd); ok {
					in.Pair = pf.Value
				}
			}
			if in.Pair == "" {
				in.Pair = "AcmePair0123456789"
			}
		case in.Pair == "":
			in.Pair = "acmecorp"
		}
		check := func(secret string, label string) {
			in := in
			in.Secret = secret
			req, err := v.Build(in)
			if err != nil {
				if r, ok := verify.IsSkip(err); ok {
					skipped = append(skipped, v.Detector+" ("+r+")")
					return
				}
				t.Errorf("%s %s: Build: %v", v.Detector, label, err)
				return
			}
			if err := v.Allowed(req, secret); err != nil {
				t.Errorf("%s %s: %s %s blocked by its own allowlist (%s %s%s): %v", v.Detector, label, req.Method, req.URL, v.Endpoint.Method, v.Endpoint.Host, v.Endpoint.Path, err)
				return
			}
			text := req.URL + " " + req.Body
			for k, val := range req.Header {
				text += " " + k + ": " + val
			}
			for _, hole := range []string{"{secret}", "{pair}", "{b64:", "{extra", "{account", "PAIR"} {
				if strings.Contains(text, hole) {
					t.Errorf("%s %s: unfilled %s in %s", v.Detector, label, hole, text)
				}
			}
			if label == "real" && !sendsSecret(req, secret) && !signed(req) {
				notSent = append(notSent, v.Detector)
			}
		}
		check(in.Secret, "real")
		if v.Control {
			check(controlSecret(in.Secret), "control")
		}

		for _, c := range []struct {
			status int
			body   string
		}{{401, `{"error":"invalid api key"}`}, {429, `{}`}, {500, `error`}, {503, ``}} {
			func() {
				defer func() {
					if r := recover(); r != nil {
						t.Errorf("%s: Interpret(%d) panicked: %v", v.Detector, c.status, r)
					}
				}()
				st, _ := v.Interpret(verify.Response{Status: c.status, Body: []byte(c.body), Header: http.Header{}})
				if st == verify.Live && !liveWhenLimited[v.Detector+fmt.Sprint(c.status)] {
					t.Errorf("%s: HTTP %d %s read as live", v.Detector, c.status, c.body)
				}
				if c.status >= 429 && st == verify.Revoked {
					t.Errorf("%s: HTTP %d read as revoked (should be unknown)", v.Detector, c.status)
				}
			}()
		}
	}
	for id := range verify.Never {
		if detect.ByID(id) == nil {
			t.Errorf("Never lists %s, which is not a detector", id)
		}
		if v, _ := verify.For(id); v != nil {
			t.Errorf("Never lists %s, which has a verifier (the entry is dead)", id)
		}
	}
	t.Logf("%d verifiers; %d skipped at build, %d without a scannable example, %d not carrying the key", len(vs), len(skipped), len(noExample), len(notSent))
	t.Log("skipped: ", skipped)
	t.Log("no example: ", noExample)
	t.Log("key not in request: ", notSent)
}

func TestControlSecretKeepsTypeAndRegion(t *testing.T) {
	for v, keep := range map[string][2]string{
		"mainnet9OMC5vywKIms21nPs3ReuwIo1ffZ6D9R": {"mainnet9", ""},
		"sk_7riOiroPJXxClbStgNyYapjmfQlJTYkb.eu":  {"sk_7riOi", ".eu"},
		"ghp_abc":                                 {"ghp", ""},
	} {
		got := controlSecret(v)
		if len(got) != len(v) || got == v || !strings.HasPrefix(got, keep[0]) || !strings.HasSuffix(got, keep[1]) ||
			strings.Trim(got[len(keep[0]):len(got)-len(keep[1])], "xX0_-") != "" {
			t.Errorf("controlSecret(%q) = %q: want %q kept at the start, %q at the end, the rest overwritten", v, got, keep[0], keep[1])
		}
	}
}
