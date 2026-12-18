package detect

import (
	"regexp"
	"strings"
)

// Companion values of the providers_b2b_named.go keys whose documented check needs a
// second value: Acuity's numeric user ID, Aircall's API ID, the Crisp
// token identifier and the Vonage API key (each the Basic auth user), and
// the account subdomain of BambooHR and Zendesk.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"acuity-api-key", []string{"acuity_user_id", "acuity_userid", "acuityuserid", "acuity-user-id", "user_id", "userid", "user-id"},
			`[=:"'\s]\s*["']?([0-9]{3,12})\b`},
		{"aircall-api-token", []string{"api_id", "apiid", "api-id"}, `[=:"'\s]\s*["']?([0-9a-f]{32})\b`},
		{"crisp-api-token", []string{"identifier", "token_id", "tokenid", "token-id"},
			`[=:"'\s]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`},
		{"vonage-api-secret", []string{"api_key", "apikey", "api-key"}, `[=:"'\s]\s*["']?([0-9a-f]{8})\b`},
	}...)
	return true
}()

// g2SubdomainPairs: the account's subdomain, from a config key naming it,
// from the provider's URL, or (BambooHR) from the gateway path, nearest
// first in that order of trust. Provider subdomains that are not an
// account (api, www ...) are skipped.
var g2SubdomainPairs = map[string][]*regexp.Regexp{
	"bamboohr-api-key": {
		regexp.MustCompile(`(?i:bamboo_?hr_subdomain|bamboo_subdomain|bamboohr_domain|bamboohr_company|company_?domain|subdomain)["']?\s*[:=]\s*["']?([A-Za-z0-9][A-Za-z0-9-]{0,62})\b`),
		regexp.MustCompile(`gateway\.php/([A-Za-z0-9][A-Za-z0-9-]{0,62})/`),
		regexp.MustCompile(`\b([A-Za-z0-9][A-Za-z0-9-]{0,62})\.bamboohr\.com\b`),
	},
	"zendesk-oauth-token": {
		regexp.MustCompile(`(?i:zendesk_subdomain|zendesk_domain|zd_subdomain|subdomain)["']?\s*[:=]\s*["']?([A-Za-z0-9][A-Za-z0-9-]{0,62})\b`),
		regexp.MustCompile(`\b([A-Za-z0-9][A-Za-z0-9-]{0,62})\.zendesk\.com\b`),
	},
}

var g2NotAccount = map[string]bool{"www": true, "api": true, "app": true, "developer": true, "developers": true,
	"support": true, "help": true, "status": true, "static": true, "cdn": true, "assets": true, "marketplace": true}

func init() {
	for id, res := range g2SubdomainPairs {
		d := ByID(id)
		if d == nil {
			continue
		}
		d.Pair = func(src []byte, at int, secret string) string {
			lo, hi := max(at-pairWindow, 0), min(at+pairWindow, len(src))
			if lo >= hi {
				return ""
			}
			win := src[lo:hi]
			for _, re := range res {
				best, dist := "", -1
				for _, m := range re.FindAllSubmatchIndex(win, -1) {
					if len(m) < 4 || m[2] < 0 {
						continue
					}
					v := strings.ToLower(string(win[m[2]:m[3]]))
					if g2NotAccount[v] || v == strings.ToLower(secret) {
						continue
					}
					dd := lo + m[2] - at
					if dd < 0 {
						dd = -dd
					}
					if dist < 0 || dd < dist {
						best, dist = v, dd
					}
				}
				if best != "" {
					return best
				}
			}
			return ""
		}
	}
}
