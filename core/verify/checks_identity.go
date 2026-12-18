package verify

import (
	"bytes"
	"crypto/hmac"
	"crypto/sha1"
	"encoding/base64"
	"encoding/hex"
	"net/url"
	"strings"
)

// Identity, IAM and cloud checks (core/detect/providers_identity.go). Each is
// the provider's documented token exchange or read call. Companion values
// arrive packed in the pair, one per line, in the detector's order; a
// check whose companions were not all found is skipped. Two-part rules
// apply: a rejection cannot tell a dead secret from a wrong companion, so
// it reads as unknown.

// pairOf splits a packed pair into n non-empty parts.
func pairOf(in Input, n int, what string) ([]string, error) {
	p := strings.Split(in.Pair, "\n")
	if in.Pair == "" || len(p) != n {
		return nil, errSkip("needs " + what + " next to the secret; not all found")
	}
	for _, s := range p {
		if s == "" {
			return nil, errSkip("needs " + what + " next to the secret; not all found")
		}
	}
	return p, nil
}

// pairedStatus: 200 live; a rejection is unknown (secret or companion wrong).
func pairedStatus(r Response) (Status, string) {
	switch r.Status {
	case 400, 401, 403:
		return Unknown, "rejected: the secret or a value found next to it is wrong"
	}
	return ByStatus(r)
}

func basic(a, b string) string {
	return "Basic " + base64.StdEncoding.EncodeToString([]byte(a+":"+b))
}

const formCT = "application/x-www-form-urlencoded"

func init() {
	Never["bitwarden-sm-access-token"] = "Bitwarden documents no API check for Secrets Manager access tokens (only the bws CLI)"
	Never["oci-api-signing-key-config"] = "a check must be signed with the private key, which the profile only names"

	// IBM Cloud: exchange the API key for an IAM token.
	ibm := postCheck{simpleCheck{"ibm-cloud-api-key", "ibmcloud", "https://iam.cloud.ibm.com/identity/token",
		[]string{"Content-Type", formCT, "Accept", "application/json"}},
		"grant_type=urn%3Aibm%3Aparams%3Aoauth%3Agrant-type%3Aapikey&apikey={secret}"}
	if v := ibm.verifierWith("POST", ibm.body); v != nil {
		v.Control = true
		v.Interpret = func(r Response) (Status, string) {
			if r.Status == 400 && bytes.Contains(r.Body, []byte("BXNIM0415E")) {
				return Revoked, "API key not found"
			}
			return ByStatus(r)
		}
		Register(v)
	}

	// Snowflake: the account host found next to the token.
	sf := simpleCheck{"snowflake-programmatic-access-token", "snowflake", "https://{pair}.snowflakecomputing.com/api/v2/databases",
		[]string{"Authorization", "Bearer {secret}", "X-Snowflake-Authorization-Token-Type", "PROGRAMMATIC_ACCESS_TOKEN", "Accept", "application/json"}}
	if v := sf.verifier(); v != nil {
		v.Control = true
		Register(v)
	}

	Register(
		// Bitwarden: client credentials; organization keys use the
		// api.organization scope, personal keys api.
		&Verifier{
			Detector: "bitwarden-api-client-secret", Provider: "bitwarden", Control: true,
			Endpoint: Endpoint{Method: "POST", Host: "identity.bitwarden.com", Path: "/connect/token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 1, "the client_id (organization.… or user.…)")
				if err != nil {
					return Request{}, err
				}
				scope := "api"
				if strings.HasPrefix(p[0], "organization.") {
					scope = "api.organization"
				}
				body := "grant_type=client_credentials&scope=" + scope + "&client_id=" + url.QueryEscape(p[0]) +
					"&client_secret=" + url.QueryEscape(in.Secret)
				return Request{Method: "POST", URL: "https://identity.bitwarden.com/connect/token",
					Header: map[string]string{"Content-Type": formCT, "Accept": "application/json"}, Body: body}, nil
			},
			Interpret: pairedStatus,
		},
		// OneLogin: client credentials at the tenant's subdomain.
		&Verifier{
			Detector: "onelogin-api-client-secret", Provider: "onelogin", Control: true,
			Endpoint: Endpoint{Method: "POST", Host: "PAIR.onelogin.com", Path: "/auth/oauth2/v2/token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 2, "the OneLogin subdomain and client_id")
				if err != nil {
					return Request{}, err
				}
				if !dnsLabel(p[0]) {
					return Request{}, errSkip("the subdomain found next to the secret is not a host label")
				}
				return Request{Method: "POST", URL: "https://" + p[0] + ".onelogin.com/auth/oauth2/v2/token",
					Header: map[string]string{"Content-Type": "application/json", "Authorization": basic(p[1], in.Secret)},
					Body:   `{"grant_type":"client_credentials"}`}, nil
			},
			Interpret: pairedStatus,
		},
		// PingOne: client credentials at the environment's token endpoint.
		&Verifier{
			Detector: "pingone-worker-client-secret", Provider: "pingone", Control: true,
			Endpoint: Endpoint{Method: "POST", Host: "auth.pingone.PAIR", Path: "/", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 3, "the PingOne region, environment ID and client_id")
				if err != nil {
					return Request{}, err
				}
				switch p[0] {
				case "com", "eu", "asia", "ca":
				default:
					return Request{}, errSkip("unknown PingOne region")
				}
				if !dnsLabel(p[1]) {
					return Request{}, errSkip("the environment ID is not a UUID")
				}
				return Request{Method: "POST", URL: "https://auth.pingone." + p[0] + "/" + p[1] + "/as/token",
					Header: map[string]string{"Content-Type": formCT, "Authorization": basic(p[2], in.Secret)},
					Body:   "grant_type=client_credentials"}, nil
			},
			Interpret: pairedStatus,
		},
		// Jamf Pro (Jamf Cloud only; a self-hosted server is not checked).
		&Verifier{
			Detector: "jamf-pro-api-client-secret", Provider: "jamf", Control: true,
			Endpoint: Endpoint{Method: "POST", Host: "PAIR.jamfcloud.com", Path: "/api/v1/oauth/token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 2, "the jamfcloud.com instance and client_id")
				if err != nil {
					return Request{}, err
				}
				if !dnsLabel(p[0]) {
					return Request{}, errSkip("the instance found next to the secret is not a host label")
				}
				return Request{Method: "POST", URL: "https://" + p[0] + ".jamfcloud.com/api/v1/oauth/token",
					Header: map[string]string{"Content-Type": formCT, "Accept": "application/json"},
					Body:   "grant_type=client_credentials&client_id=" + url.QueryEscape(p[1]) + "&client_secret=" + url.QueryEscape(in.Secret)}, nil
			},
			Interpret: pairedStatus,
		},
		// Duo: /auth/v2/check exists to test keys and signatures; signed
		// with the documented v2 (HMAC-SHA1) scheme.
		&Verifier{
			Detector: "duo-api-secret-key", Provider: "duo", Control: true,
			Endpoint: Endpoint{Method: "GET", Host: "api-PAIR.duosecurity.com", Path: "/auth/v2/check"},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 2, "the Duo API host and integration key")
				if err != nil {
					return Request{}, err
				}
				if !dnsLabel(p[0]) {
					return Request{}, errSkip("the API host found next to the key is not a host label")
				}
				host := "api-" + strings.ToLower(p[0]) + ".duosecurity.com"
				const path = "/auth/v2/check"
				date := now().UTC().Format("Mon, 02 Jan 2006 15:04:05 -0000")
				m := hmac.New(sha1.New, []byte(in.Secret))
				m.Write([]byte(date + "\nGET\n" + host + "\n" + path + "\n"))
				sig := hex.EncodeToString(m.Sum(nil))
				return Request{Method: "GET", URL: "https://" + host + path,
					Header: map[string]string{"Date": date, "Authorization": basic(p[1], sig)}}, nil
			},
			Interpret: func(r Response) (Status, string) {
				if r.Status == 403 && bytes.Contains(r.Body, []byte("40301")) {
					return Unknown, "integration not permitted on the Auth API (an Admin API or other integration?)"
				}
				return pairedStatus(r)
			},
		},
		// Zoom: account credentials grant.
		&Verifier{
			Detector: "zoom-s2s-client-secret", Provider: "zoom", Control: true,
			Endpoint: Endpoint{Method: "POST", Host: "zoom.us", Path: "/oauth/token", ReadOnlyPost: true},
			Build: func(in Input) (Request, error) {
				p, err := pairOf(in, 2, "the Zoom account_id and client_id")
				if err != nil {
					return Request{}, err
				}
				return Request{Method: "POST", URL: "https://zoom.us/oauth/token",
					Header: map[string]string{"Content-Type": formCT, "Authorization": basic(p[1], in.Secret)},
					Body:   "grant_type=account_credentials&account_id=" + url.QueryEscape(p[0])}, nil
			},
			Interpret: pairedStatus,
		},
		// DigitalOcean Spaces: S3 ListBuckets, SigV4, at the region found
		// next to the key.
		&Verifier{
			Detector: "digitalocean-spaces-secret-key", Provider: "dospaces", Control: true,
			Endpoint: Endpoint{Method: "GET", Host: "PAIR.digitaloceanspaces.com", Path: "/"},
			Build:    spacesList,
			Interpret: func(r Response) (Status, string) {
				switch {
				case r.Status == 200:
					return Live, ""
				case bytes.Contains(r.Body, []byte("InvalidAccessKeyId")):
					return Unknown, "the access key found next to the secret is unknown"
				case bytes.Contains(r.Body, []byte("SignatureDoesNotMatch")):
					return Unknown, "SignatureDoesNotMatch: the secret does not belong to the access key found next to it, or is revoked"
				}
				return pairedStatus(r)
			},
		},
	)
}

// spacesList signs an S3 ListBuckets request (SigV4, service s3).
func spacesList(in Input) (Request, error) {
	p, err := pairOf(in, 2, "the Spaces region and access key")
	if err != nil {
		return Request{}, err
	}
	region, akid := p[0], p[1]
	if !dnsLabel(region) {
		return Request{}, errSkip("the region found next to the key is not a host label")
	}
	host := region + ".digitaloceanspaces.com"
	t := now().UTC()
	amzDate := t.Format("20060102T150405Z")
	day := t.Format("20060102")
	empty := sha256hex("")
	canonHeaders := "host:" + host + "\nx-amz-content-sha256:" + empty + "\nx-amz-date:" + amzDate + "\n"
	signed := "host;x-amz-content-sha256;x-amz-date"
	canonReq := "GET\n/\n\n" + canonHeaders + "\n" + signed + "\n" + empty
	scope := day + "/" + region + "/s3/aws4_request"
	toSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + scope + "\n" + sha256hex(canonReq)
	k := hmacSHA256([]byte("AWS4"+in.Secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, "s3")
	k = hmacSHA256(k, "aws4_request")
	sig := hex.EncodeToString(hmacSHA256(k, toSign))
	return Request{Method: "GET", URL: "https://" + host + "/", Header: map[string]string{
		"X-Amz-Date": amzDate, "X-Amz-Content-Sha256": empty,
		"Authorization": "AWS4-HMAC-SHA256 Credential=" + akid + "/" + scope + ", SignedHeaders=" + signed + ", Signature=" + sig,
	}}, nil
}
