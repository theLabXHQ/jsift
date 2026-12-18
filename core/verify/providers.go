package verify

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
	"time"
)

func init() {
	Register(
		&Verifier{
			Detector: "github-token", Provider: "github",
			Endpoint:  Endpoint{Method: "GET", Host: "api.github.com", Path: "/user"},
			Build:     bearer("https://api.github.com/user", "Accept", "application/vnd.github+json"),
			Interpret: github,
		},
		&Verifier{
			Detector: "github-fine-grained-token", Provider: "github",
			Endpoint:  Endpoint{Method: "GET", Host: "api.github.com", Path: "/user"},
			Build:     bearer("https://api.github.com/user", "Accept", "application/vnd.github+json"),
			Interpret: github,
		},
		&Verifier{
			Detector: "gitlab-token", Provider: "gitlab",
			Endpoint: Endpoint{Method: "GET", Host: "gitlab.com", Path: "/api/v4/user"},
			Build: func(in Input) (Request, error) {
				return Request{Method: "GET", URL: "https://gitlab.com/api/v4/user", Header: map[string]string{"PRIVATE-TOKEN": in.Secret}}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 401 {
					return Unknown, "not valid on gitlab.com (may belong to a self-hosted GitLab)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "npm-token", Provider: "npm",
			Endpoint: Endpoint{Method: "GET", Host: "registry.npmjs.org", Path: "/-/whoami"},
			Build:    bearer("https://registry.npmjs.org/-/whoami"),
			Interpret: func(r Response) (Status, string) {
				if r.Status == 403 {
					return Unknown, "HTTP 403 (may be an IP allowlist)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "slack-token", Provider: "slack",
			Endpoint: Endpoint{Method: "POST", Host: "slack.com", Path: "/api/auth.test"},
			Build: func(in Input) (Request, error) {
				return Request{Method: "POST", URL: "https://slack.com/api/auth.test", Header: map[string]string{
					"Authorization": "Bearer " + in.Secret, "Content-Type": "application/x-www-form-urlencoded"}}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status != 200 {
					return ByStatus(r)
				}
				if ok, _ := jsonField(r.Body, "ok"); ok == true {
					team, _ := jsonField(r.Body, "team")
					s, _ := team.(string)
					return Live, strings.TrimSpace("workspace " + s)
				}
				e, _ := jsonField(r.Body, "error")
				es, _ := e.(string)
				switch es {
				case "invalid_auth", "token_revoked", "account_inactive", "token_expired", "not_authed":
					return Revoked, es
				}
				return Unknown, es
			},
		},
		&Verifier{
			Detector: "stripe-secret-key", Provider: "stripe",
			Endpoint: Endpoint{Method: "GET", Host: "api.stripe.com", Path: "/v1/balance"},
			Build: func(in Input) (Request, error) {
				if strings.Contains(in.Secret, "_test_") {
					return Request{}, errSkip("test key")
				}
				return bearer("https://api.stripe.com/v1/balance")(in)
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 403 {
					return Live, "restricted key without balance permission"
				}
				if r.Status == 401 {
					// sk_live_ is shared by Clerk, WorkOS and others; only
					// modern Stripe keys (100+ chars) are authoritative
					return Unknown, "Stripe rejected it: revoked, or a key of another provider using sk_live_"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "square-token", Provider: "square",
			Endpoint: Endpoint{Method: "GET", Host: "connect.squareup.com", Path: "/v2/merchants/me"},
			Build: func(in Input) (Request, error) {
				if strings.HasPrefix(in.Secret, "sq0csp-") {
					return Request{}, errSkip("OAuth client secret: no read-only check")
				}
				return bearer("https://connect.squareup.com/v2/merchants/me", "Square-Version", "2024-01-18")(in)
			},
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "openai-api-key", Provider: "openai",
			Endpoint: Endpoint{Method: "GET", Host: "api.openai.com", Path: "/v1/models"},
			Build:    bearer("https://api.openai.com/v1/models"),
			Interpret: func(r Response) (Status, string) {
				if r.Status == 429 {
					return Live, "valid, but rate-limited or out of quota"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "anthropic-api-key", Provider: "anthropic",
			Endpoint: Endpoint{Method: "GET", Host: "api.anthropic.com", Path: "/v1/models"},
			Build: func(in Input) (Request, error) {
				return Request{Method: "GET", URL: "https://api.anthropic.com/v1/models", Header: map[string]string{
					"x-api-key": in.Secret, "anthropic-version": "2023-06-01"}}, nil
			},
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "huggingface-token", Provider: "huggingface",
			Endpoint:  Endpoint{Method: "GET", Host: "huggingface.co", Path: "/api/whoami-v2"},
			Build:     bearer("https://huggingface.co/api/whoami-v2"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "sendgrid-api-key", Provider: "sendgrid",
			Endpoint: Endpoint{Method: "GET", Host: "api.sendgrid.com", Path: "/v3/scopes"},
			Build:    bearer("https://api.sendgrid.com/v3/scopes"),
			Interpret: func(r Response) (Status, string) {
				if r.Status == 403 {
					return Unknown, "HTTP 403 (key may lack the scopes permission)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "mailgun-api-key", Provider: "mailgun",
			Endpoint: Endpoint{Method: "GET", Host: "api.mailgun.net", Path: "/v3/domains"},
			Build: func(in Input) (Request, error) {
				auth := base64.StdEncoding.EncodeToString([]byte("api:" + in.Secret))
				return Request{Method: "GET", URL: "https://api.mailgun.net/v3/domains", Header: map[string]string{"Authorization": "Basic " + auth}}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 401 {
					return Unknown, "not valid in the US region (may be an EU key)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "digitalocean-token", Provider: "digitalocean",
			Endpoint:  Endpoint{Method: "GET", Host: "api.digitalocean.com", Path: "/v2/account"},
			Build:     bearer("https://api.digitalocean.com/v2/account"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "telegram-bot-token", Provider: "telegram",
			Endpoint: Endpoint{Method: "GET", Host: "api.telegram.org", Path: "/bot{secret}/getMe", SecretInURL: true},
			Build: func(in Input) (Request, error) {
				return Request{Method: "GET", URL: "https://api.telegram.org/bot" + in.Secret + "/getMe"}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 200 {
					if ok, _ := jsonField(r.Body, "ok"); ok == true {
						u, _ := jsonField(r.Body, "result", "username")
						s, _ := u.(string)
						return Live, strings.TrimSpace("bot " + s)
					}
				}
				if r.Status == 404 {
					return Revoked, "HTTP 404"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "discord-bot-token", Provider: "discord",
			Endpoint: Endpoint{Method: "GET", Host: "discord.com", Path: "/api/v10/users/@me"},
			Build: func(in Input) (Request, error) {
				return Request{Method: "GET", URL: "https://discord.com/api/v10/users/@me", Header: map[string]string{"Authorization": "Bot " + in.Secret}}, nil
			},
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "mapbox-secret-token", Provider: "mapbox",
			Endpoint: Endpoint{Method: "GET", Host: "api.mapbox.com", Path: "/tokens/v2", SecretInURL: true},
			Build: func(in Input) (Request, error) {
				return Request{Method: "GET", URL: "https://api.mapbox.com/tokens/v2?access_token=" + in.Secret}, nil
			},
			Interpret: func(r Response) (Status, string) {
				c, _ := jsonField(r.Body, "code")
				switch c {
				case "TokenValid":
					return Live, ""
				case "TokenInvalid", "TokenExpired", "TokenRevoked", "TokenMalformed":
					return Revoked, c.(string)
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "doppler-token", Provider: "doppler",
			Endpoint:  Endpoint{Method: "GET", Host: "api.doppler.com", Path: "/v3/me"},
			Build:     bearer("https://api.doppler.com/v3/me"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "posthog-personal-key", Provider: "posthog",
			Endpoint: Endpoint{Method: "GET", Host: "us.posthog.com", Path: "/api/users/@me/"},
			Build:    bearer("https://us.posthog.com/api/users/@me/"),
			Interpret: func(r Response) (Status, string) {
				if r.Status == 401 {
					return Unknown, "not valid on the US cloud (may be EU or self-hosted)"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "launchdarkly-key", Provider: "launchdarkly",
			Endpoint: Endpoint{Method: "GET", Host: "app.launchdarkly.com", Path: "/api/v2/caller-identity"},
			Build: func(in Input) (Request, error) {
				if !strings.HasPrefix(in.Secret, "api-") {
					return Request{}, errSkip("SDK keys do not work on the REST API")
				}
				return Request{Method: "GET", URL: "https://app.launchdarkly.com/api/v2/caller-identity", Header: map[string]string{"Authorization": in.Secret}}, nil
			},
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "supabase-access-token", Provider: "supabase",
			Endpoint:  Endpoint{Method: "GET", Host: "api.supabase.com", Path: "/v1/projects"},
			Build:     bearer("https://api.supabase.com/v1/projects"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "aws-access-key-id", Provider: "aws",
			Endpoint:     Endpoint{Method: "POST", Host: "sts.amazonaws.com", Path: "/"},
			PairDetector: "aws-secret-access-key",
			OptIn:        true,
			OptInReason:  "AWS checks can trigger canary tokens and may be logged; name aws in --verify-only to run them",
			Build:        awsSTS,
			Interpret: func(r Response) (Status, string) {
				body := string(r.Body)
				switch {
				case r.Status == 200 && strings.Contains(body, "<Arn>"):
					arn := between(body, "<Arn>", "</Arn>")
					return Live, arn
				case strings.Contains(body, "InvalidClientTokenId"):
					return Revoked, "InvalidClientTokenId"
				case strings.Contains(body, "SignatureDoesNotMatch"):
					return Unknown, "SignatureDoesNotMatch (key ID exists; the paired secret may be wrong)"
				}
				return ByStatus(r)
			},
		},
	)
}

func github(r Response) (Status, string) {
	if r.Status == 200 {
		login, _ := jsonField(r.Body, "login")
		s, _ := login.(string)
		return Live, strings.TrimSpace("user " + s)
	}
	if r.Status == 403 {
		return Unknown, "HTTP 403 (rate limit or token type without /user access)"
	}
	return ByStatus(r)
}

type skipErr string

func (e skipErr) Error() string { return string(e) }

func errSkip(reason string) error { return skipErr(reason) }

// IsSkip reports whether a Build error means "skip, with this reason".
func IsSkip(err error) (string, bool) {
	var s skipErr
	if errors.As(err, &s) {
		return string(s), true
	}
	return "", false
}

func between(s, a, b string) string {
	i := strings.Index(s, a)
	if i < 0 {
		return ""
	}
	s = s[i+len(a):]
	if j := strings.Index(s, b); j >= 0 {
		return s[:j]
	}
	return ""
}

// now is replaced in tests.
var now = time.Now

// awsSTS builds a SigV4-signed sts:GetCallerIdentity request.
func awsSTS(in Input) (Request, error) {
	if in.Pair == "" {
		return Request{}, errSkip("no secret access key found next to the key ID")
	}
	if strings.HasPrefix(in.Secret, "ASIA") {
		return Request{}, errSkip("temporary credentials need a session token")
	}
	const (
		host    = "sts.amazonaws.com"
		region  = "us-east-1"
		service = "sts"
		body    = "Action=GetCallerIdentity&Version=2011-06-15"
		ctype   = "application/x-www-form-urlencoded; charset=utf-8"
	)
	t := now().UTC()
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	payloadHash := sha256hex(body)
	canonHeaders := "content-type:" + ctype + "\nhost:" + host + "\nx-amz-date:" + amzDate + "\n"
	signed := "content-type;host;x-amz-date"
	canonReq := "POST\n/\n\n" + canonHeaders + "\n" + signed + "\n" + payloadHash
	scope := day + "/" + region + "/" + service + "/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256hex(canonReq)
	k := hmacSHA256([]byte("AWS4"+in.Pair), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, service)
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	auth := "AWS4-HMAC-SHA256 Credential=" + in.Secret + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig
	return Request{Method: "POST", URL: "https://" + host + "/", Body: body, Header: map[string]string{
		"Content-Type": ctype, "X-Amz-Date": amzDate, "Authorization": auth,
	}}, nil
}

func sha256hex(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}
