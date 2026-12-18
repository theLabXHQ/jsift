// Package verify describes how to check, with one read-only request to the
// provider's own API, whether a found credential is live. It builds
// requests and interprets responses; it never sends anything itself, so the
// CLI and a browser extension can share it. The sender must call
// Allowed before every request.
//
// Rules: never a write call, never the target site, one
// attempt per distinct secret, the secret in a header (never a URL query,
// except where the provider allows nothing else), no redirects.
package verify

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"strings"
)

// Status of a verification.
type Status string

const (
	Live    Status = "live"
	Revoked Status = "revoked" // only on an authoritative rejection
	Unknown Status = "unknown" // timeout, 429, 5xx, ambiguous answers
	Skipped Status = "skipped" // not attempted; Reason says why
)

// Endpoint is the only request a verifier may make.
type Endpoint struct {
	Method string
	Host   string
	Path   string // exact path, or a prefix when it ends with "/"
	// SecretInURL allows the secret in the path or query (Telegram,
	// Mapbox), where the provider offers no header.
	SecretInURL bool
	// ReadOnlyPost marks a POST reviewed as read-only: a token exchange or
	// a query that changes nothing.
	ReadOnlyPost bool
}

// Request to send.
type Request struct {
	Method string
	URL    string
	Header map[string]string
	Body   string
}

// Response received.
type Response struct {
	Status int
	Body   []byte
	Header http.Header
}

// Input for building a request.
type Input struct {
	Secret string
	Extra  map[string]string // detector facts (e.g. aws_account)
	Pair   string            // the sibling secret when the verifier needs one
}

// Verifier checks one detector's secrets.
type Verifier struct {
	Detector string
	Provider string // short name for --verify-only
	Endpoint Endpoint
	// PairDetector names the detector whose value is needed too (AWS secret key).
	PairDetector string
	// OptIn verifiers run only when named in --verify-only.
	OptIn       bool
	OptInReason string
	// OptInClass groups opt-in verifiers a flag can enable at once:
	// "metered" (each check spends one request of the key's quota) and
	// "hosts" (the check goes to a host found next to the key, often the
	// target's own server).
	OptInClass string
	Build      func(in Input) (Request, error)
	Interpret  func(r Response) (Status, string)
	// IdentityFields name the response fields that say who a live key
	// acts as (user rules; built-ins use identityFields).
	IdentityFields []string
	// Control: a live answer is confirmed with the same request carrying a
	// made-up key; if that is "live" too, the endpoint does not check keys
	// and the result is unknown. Used for generated checks.
	Control bool
}

// Never lists detectors that are not verified, with the reason.
var Never = map[string]string{
	"hcaptcha-secret":                 "the only check is a siteverify call, which rejects the made-up response before the secret",
	"infisical-token":                 "the host may be self-hosted",
	"oneapi-relay-key":                "the gateway is self-hosted: the key works only against its own base URL",
	"nexus-npm-token":                 "Nexus Repository is self-hosted: the token works only against its own registry",
	"slack-webhook":                   "the only check is sending a message",
	"discord-webhook":                 "the only check is sending a message",
	"webhook-signing-secret":          "no API; testing would mean forging webhooks to the target",
	"sentry-dsn":                      "public by design; the only check is submitting an event",
	"pypi-token":                      "the only check is an upload attempt",
	"google-api-key":                  "every check is a per-API, possibly billable call; review its restrictions instead",
	"private-key":                     "no provider to ask",
	"jwk-private-key":                 "no provider to ask",
	"jwt":                             "the issuer is the target site",
	"connection-string":               "connecting to the host would touch the target's infrastructure",
	"url-basic-auth":                  "the host is the target's infrastructure",
	"generic-secret":                  "provider unknown",
	"env-leak":                        "provider unknown",
	"cloudinary-url":                  "no documented read-only endpoint",
	"azure-storage-connection-string": "the check would touch the target's storage account",
	"recaptcha-key":                   "public by design",
	"supabase-publishable-key":        "public by design",
	"clerk-publishable-key":           "public by design",
	"stripe-publishable-key":          "public by design",
	"posthog-project-key":             "public by design",
	"mapbox-public-token":             "public by design",
	"signing-secret":                  "a signing key has no provider to ask",
	"password-compare":                "the password guards the target's own feature",
	"hardcoded-password":              "logging in to the target is out of scope for verification",
	"prefixed-token":                  "provider unknown",
	"env-fallback-secret":             "a default key has no provider to ask",
	"otp-secret-call":                 "an OTP seed has no provider to ask",
	"sourcegraph-token":               "the Sourcegraph host may be self-hosted",
	"aws-bedrock-api-key":             "no documented read-only check yet",
	"paseto-token":                    "the issuer is the target",
	"paserk-secret-key":               "no provider to ask",
	"cognito-identity-pool":           "checking means requesting AWS credentials from the pool; do it by hand if in scope",
	"google-oauth-client-secret":      "a check needs an authorization code exchange",
	"google-oauth-client-id":          "public by design",
	"azure-sas-url":                   "the check would touch the target's storage account; permissions and expiry are read offline",
	"azure-ad-client-secret":          "a check issues a token for the target's tenant",
	"newrelic-browser-key":            "public by design",
	"newrelic-insert-key":             "insert keys can only write",
	"datadog-client-token":            "public by design",
	"statsig-client-key":              "public by design",
	"paystack-public-key":             "public by design",
	"flutterwave-public-key":          "public by design",
	"razorpay-key-id":                 "public by design",
	"braintree-tokenization-key":      "public by design",
	"square-application-id":           "public by design",
	"onepassword-service-account":     "no documented read-only check yet",
	"mongodb-atlas-sa":                "needs the client ID",
	"bitbucket-token":                 "needs the username",
	"planetscale-token":               "needs the organization",
	"atlassian-api-token":             "needs the account email",
	"braintree-access-token":          "no documented read-only check yet",
	"statsig-secret-key":              "no documented read-only check yet",
	"docker-hub-token":                "no documented read-only check yet",
	"perplexity-api-key":              "no documented read-only check yet",

	// Probed with a syntactically valid made-up key and rejected
	// for the reason given, so no check was written.
	"ai71-api-key":           "the provider's API host does not answer: its edge reports no origin",
	"blockprotocol-api-key":  "the documented endpoint answers 200 to an unauthenticated caller, so a rejection says nothing",
	"branch-io-key":          "the app check needs the Branch key and the app ID together, so a rejection would not say which of the two is wrong",
	"cfxre-server-key":       "the key-master path redirects whatever the key is",
	"fauna-secret":           "the API host no longer resolves",
	"gitter-access-token":    "the API host no longer resolves",
	"heartland-api-key":      "no read-only endpoint confirmed in the provider's documentation",
	"infracost-api-token":    "the only reachable endpoint is a health probe that answers without a key",
	"ionic-api-token":        "the documented path answers a 404 wrapped in a 401, so a rejection says nothing",
	"iterative-studio-token": "the Studio API host moved; no read-only check confirmed",
	"openvsx-token":          "no documented read-only call takes the token alone",
	"pubnub-key":             "the subscribe host did not answer in time",
	"railway-token":          "the GraphQL API answers 200 with an error body whatever the token is",
	"warpstream-api-key":     "the documented path redirects to a login page whatever the key is",
	"wundergraph-cosmo-key":  "the only reachable endpoint is a health probe that answers without a key",
	"xata-api-key":           "the API host no longer resolves",
	"yandex-cloud-api-key":   "the resource-manager API takes an IAM token; an API key is accepted only by the service it was issued for",
}

var registry = map[string]*Verifier{}

// Register adds a verifier. A reason recorded in Never for the same
// detector no longer holds and is dropped.
func Register(vs ...*Verifier) {
	for _, v := range vs {
		registry[v.Detector] = v
		delete(Never, v.Detector)
	}
}

// noCheck records why detectors are not verified. A detector that has a
// check, or already a specific reason, keeps it; a generic reason is
// replaced by a specific one.
func noCheck(why string, ids ...string) {
	for _, id := range ids {
		if _, has := registry[id]; has {
			continue
		}
		if old, has := Never[id]; has && !placeholderReason(old) {
			continue
		}
		Never[id] = why
	}
}

// noChecks records one reason per detector, as noCheck does.
func noChecks(reasons map[string]string) {
	for id, why := range reasons {
		noCheck(why, id)
	}
}

// probedNoChecks records what a probe of the provider showed; it replaces
// any earlier reason, but never a check.
func probedNoChecks(reasons map[string]string) {
	for id, why := range reasons {
		if _, has := registry[id]; !has {
			Never[id] = why
		}
	}
}

// Unregister removes a detector's verifier (a user rule loaded again).
func Unregister(detector string) { delete(registry, detector) }

// For returns the verifier of a detector, or nil and the reason there is none.
func For(detector string) (*Verifier, string) {
	if v, ok := registry[detector]; ok {
		return v, ""
	}
	if r, ok := Never[detector]; ok {
		return nil, r
	}
	return nil, "no read-only check for this detector"
}

// All returns every verifier.
func All() []*Verifier {
	out := make([]*Verifier, 0, len(registry))
	for _, v := range registry {
		out = append(out, v)
	}
	return out
}

// ErrNotAllowed is returned when a request is outside the endpoint allowlist.
var ErrNotAllowed = errors.New("request not on the verifier's allowlist")

// Allowed checks a built request against the verifier's endpoint: https,
// exact host, method, path, and no secret in the URL unless permitted.
func (v *Verifier) Allowed(r Request, secret string) error {
	u, err := url.Parse(r.URL)
	if err != nil {
		return err
	}
	ep := v.Endpoint
	if u.Scheme != "https" || !hostMatches(ep.Host, u.Host) || r.Method != ep.Method || u.User != nil {
		return ErrNotAllowed
	}
	if strings.HasSuffix(ep.Path, "/") {
		if !strings.HasPrefix(u.Path, ep.Path) {
			return ErrNotAllowed
		}
	} else if u.Path != ep.Path && !(ep.SecretInURL && strings.Contains(ep.Path, "{secret}") && pathMatches(ep.Path, u.Path, secret)) {
		return ErrNotAllowed
	}
	if !ep.SecretInURL && secret != "" && strings.Contains(r.URL, secret) {
		return ErrNotAllowed
	}
	if r.Method != "GET" && r.Method != "HEAD" && !readOnlyPost[ep.Host+ep.Path] && !(ep.ReadOnlyPost && r.Method == "POST") {
		// a GraphQL endpoint also takes mutations: only the exact query
		if body, ok := readOnlyQuery[ep.Host+ep.Path]; !ok || r.Body != body {
			return ErrNotAllowed
		}
	}
	return nil
}

// hostMatches: the pinned host, or for per-account checks the pattern with
// PAIR standing for one DNS label of letters, digits and hyphens.
func hostMatches(pattern, host string) bool {
	if pattern == "PAIR" {
		return validHost(host) // a self-hosted service (the "hosts" class)
	}
	i := strings.Index(pattern, "PAIR")
	if i < 0 {
		return host == pattern
	}
	pre, suf := pattern[:i], pattern[i+4:]
	if len(host) <= len(pre)+len(suf) || !strings.HasPrefix(host, pre) || !strings.HasSuffix(host, suf) {
		return false
	}
	return dnsLabel(host[len(pre) : len(host)-len(suf)])
}

// validHost: a host name with an optional port, nothing else.
func validHost(s string) bool {
	h, port, hasPort := strings.Cut(s, ":")
	if hasPort {
		if port == "" || len(port) > 5 || strings.Trim(port, "0123456789") != "" {
			return false
		}
	}
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.HasSuffix(h, ".") {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if !dnsLabel(l) {
			return false
		}
	}
	return true
}

func dnsLabel(s string) bool {
	if s == "" || len(s) > 63 || s[0] == '-' {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// readOnlyQuery: POST endpoints allowed for one exact body only.
var readOnlyQuery = map[string]string{
	"api.linear.app/graphql": `{"query":"{ viewer { id } }"}`,
}

// readOnlyPost lists the POST endpoints that are read-only by contract.
var readOnlyPost = map[string]bool{
	"slack.com/api/auth.test": true,
	"sts.amazonaws.com/":      true,
}

func pathMatches(pattern, path, secret string) bool {
	return strings.Replace(pattern, "{secret}", secret, 1) == path
}

// ---- interpretation helpers ----

// ByStatus maps common HTTP codes: 200 live, 401 revoked, 429/5xx unknown.
func ByStatus(r Response) (Status, string) {
	switch {
	case r.Status == 200:
		return Live, ""
	case r.Status == 401:
		return Revoked, "HTTP 401"
	case r.Status == 429:
		return Unknown, "rate limited"
	case r.Status >= 500:
		return Unknown, "provider error"
	}
	return Unknown, "HTTP " + itoa(r.Status)
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}

func jsonField(body []byte, path ...string) (any, bool) {
	var v any
	if json.Unmarshal(body, &v) != nil {
		return nil, false
	}
	for _, p := range path {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok = m[p]
		if !ok {
			return nil, false
		}
	}
	return v, true
}

func bearer(url string, extra ...string) func(Input) (Request, error) {
	return func(in Input) (Request, error) {
		h := map[string]string{"Authorization": "Bearer " + in.Secret}
		for i := 0; i+1 < len(extra); i += 2 {
			h[extra[i]] = extra[i+1]
		}
		return Request{Method: "GET", URL: url, Header: h}, nil
	}
}
