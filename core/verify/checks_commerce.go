package verify

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"net/url"
	"strings"
	"time"
)

// Checks for the detectors of core/detect/providers_commerce.go: one read-only
// request each, on the provider's own host, as its documentation shows.

func init() {
	Register(
		&Verifier{
			Detector: "godaddy-api-key", Provider: "godaddy",
			Endpoint: Endpoint{Method: "GET", Host: "api.godaddy.com", Path: "/v1/domains"},
			Build: func(in Input) (Request, error) {
				return Request{Method: "GET", URL: "https://api.godaddy.com/v1/domains?limit=1", Header: map[string]string{
					"Authorization": "sso-key " + in.Secret, "Accept": "application/json"}}, nil
			},
			Interpret: godaddyStatus,
		},
		&Verifier{
			Detector: "godaddy-api-secret", Provider: "godaddy",
			Endpoint: Endpoint{Method: "GET", Host: "api.godaddy.com", Path: "/v1/domains"},
			Build: func(in Input) (Request, error) {
				if in.Pair == "" {
					return Request{}, errSkip("needs the GoDaddy key (GODADDY_KEY) next to the secret; none found")
				}
				return Request{Method: "GET", URL: "https://api.godaddy.com/v1/domains?limit=1", Header: map[string]string{
					"Authorization": "sso-key " + in.Pair + ":" + in.Secret, "Accept": "application/json"}}, nil
			},
			Interpret: godaddyStatus,
		},
		&Verifier{
			Detector: "godaddy-pat", Provider: "godaddy",
			Endpoint:  Endpoint{Method: "GET", Host: "api.godaddy.com", Path: "/v1/domains"},
			Build:     bearer("https://api.godaddy.com/v1/domains?limit=1", "Accept", "application/json"),
			Interpret: godaddyStatus,
		},
		&Verifier{
			Detector: "lemonsqueezy-api-key", Provider: "lemonsqueezy",
			Endpoint:  Endpoint{Method: "GET", Host: "api.lemonsqueezy.com", Path: "/v1/users/me"},
			Build:     bearer("https://api.lemonsqueezy.com/v1/users/me", "Accept", "application/vnd.api+json", "Content-Type", "application/vnd.api+json"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "workos-api-key", Provider: "workos",
			Endpoint: Endpoint{Method: "GET", Host: "api.workos.com", Path: "/organizations"},
			Build:    bearer("https://api.workos.com/organizations?limit=1"),
			Interpret: func(r Response) (Status, string) {
				// documented: 401 no or invalid key, 403 valid key without
				// permission for the request
				if r.Status == 403 {
					return Live, "valid key without permission to list organizations"
				}
				return ByStatus(r)
			},
		},
		&Verifier{
			Detector: "clerk-secret-key", Provider: "clerk",
			Endpoint:  Endpoint{Method: "GET", Host: "api.clerk.com", Path: "/v1/users"},
			Build:     bearer("https://api.clerk.com/v1/users?limit=1"),
			Interpret: ByStatus,
		},
		&Verifier{
			Detector: "gcp-service-account", Provider: "gcp",
			Endpoint:  Endpoint{Method: "POST", Host: "oauth2.googleapis.com", Path: "/token", ReadOnlyPost: true},
			Build:     gcpServiceAccountToken,
			Interpret: gcpTokenStatus,
		},
	)
	for _, c := range []simpleCheck{
		// Basic key_id:key_secret; a list of payments reads only
		{"razorpay-key-secret", "razorpay", "https://api.razorpay.com/v1/payments?count=1", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
		// the admin user is the registry name; /v2/ answers 200 when the
		// credentials are accepted
		{"azure-container-registry-password", "azurecontainerregistry", "https://{pair}.azurecr.io/v2/", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
		// Get Service Statistics needs an admin key: a query key gets 403
		{"azure-search-api-key", "azuresearch", "https://{pair}.search.windows.net/servicestats?api-version=2024-07-01", []string{"api-key", "{secret}"}},
	} {
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
	probedNoChecks(map[string]string{
		"azure-batch-account-key":    "a Batch request is signed with the key (Shared Key) for the account's own regional host; no simple read-only check",
		"azure-cosmosdb-key":         "a Cosmos DB request is signed with the key for the target's account host",
		"azure-functions-key":        "the only check is calling the target's own function",
		"connection-string-keyvalue": "connecting to the host would touch the target's infrastructure",
		"connection-string-jdbc":     "connecting to the host would touch the target's infrastructure",
	})
}

// godaddyStatus: GoDaddy answers 401 for an unknown key, and also for a
// key of its test environment (OTE) used on production.
func godaddyStatus(r Response) (Status, string) {
	switch r.Status {
	case 401:
		return Unknown, "rejected on production: revoked, or a test-environment (OTE) key"
	case 403:
		return Unknown, "HTTP 403: the key may be valid for an account not allowed to use the Domains API"
	}
	return ByStatus(r)
}

// gcpServiceAccountToken builds the documented service-account token
// exchange: a JWT signed with the private key, sent to the token endpoint
// (it issues a short-lived token and changes nothing).
// https://developers.google.com/identity/protocols/oauth2/service-account#httprest
func gcpServiceAccountToken(in Input) (Request, error) {
	email := in.Extra["client_email"]
	if email == "" {
		return Request{}, errSkip("needs the client_email of the key file")
	}
	pemText := strings.NewReplacer(`\\n`, "\n", `\n`, "\n", `\\r`, "", `\r`, "").Replace(in.Secret)
	blk, _ := pem.Decode([]byte(pemText))
	if blk == nil {
		return Request{}, errSkip("the private key does not decode")
	}
	var key *rsa.PrivateKey
	if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
		key, _ = k.(*rsa.PrivateKey)
	} else if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
		key = k
	}
	if key == nil {
		return Request{}, errSkip("not an RSA private key")
	}
	aud := "https://oauth2.googleapis.com/token"
	now := time.Now().Unix()
	hdr := map[string]string{"alg": "RS256", "typ": "JWT"}
	if kid := in.Extra["private_key_id"]; kid != "" {
		hdr["kid"] = kid
	}
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(map[string]any{
		"iss": email, "scope": "https://www.googleapis.com/auth/cloud-platform.read-only",
		"aud": aud, "iat": now, "exp": now + 600,
	})
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(h) + "." + enc.EncodeToString(c)
	sum := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
	if err != nil {
		return Request{}, errSkip("signing failed")
	}
	body := "grant_type=" + url.QueryEscape("urn:ietf:params:oauth:grant-type:jwt-bearer") + "&assertion=" + signing + "." + enc.EncodeToString(sig)
	return Request{Method: "POST", URL: aud, Header: map[string]string{"Content-Type": "application/x-www-form-urlencoded"}, Body: body}, nil
}

func gcpTokenStatus(r Response) (Status, string) {
	if r.Status == 200 {
		return Live, "the key file issued an access token"
	}
	if r.Status == 400 {
		d, _ := jsonField(r.Body, "error_description")
		s, _ := d.(string)
		ls := strings.ToLower(s)
		if strings.Contains(ls, "invalid jwt signature") || strings.Contains(ls, "account not found") || strings.Contains(ls, "disabled") {
			return Revoked, s
		}
		return Unknown, strings.TrimSpace("HTTP 400 " + s)
	}
	return ByStatus(r)
}
