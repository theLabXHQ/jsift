package verify

import (
	"bytes"
	"encoding/json"
	"strings"
)

// Checks for the detectors of core/detect/providers_ai_agents.go and providers_ai_agents_named.go (AI
// agent platforms, security SaaS and regional providers): one read-only
// GET each, on the provider's own host, as its documentation or official
// SDK shows.

var h2Checks = []simpleCheck{
	{"botpress-personal-access-token", "botpress", "https://api.botpress.cloud/v1/admin/account/me", []string{"Authorization", "Bearer {secret}"}},
	{"factory-api-key", "factory", "https://api.factory.ai/api/cli/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"payjp-secret-key", "payjp", "https://api.pay.jp/v1/accounts", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"letta-api-key", "letta", "https://api.letta.com/v1/agents/?limit=1", []string{"Authorization", "Bearer {secret}"}},
	{"ragie-api-key", "ragie", "https://api.ragie.ai/documents?page_size=1", []string{"Authorization", "Bearer {secret}"}},
	{"bland-ai-api-key", "bland", "https://api.bland.ai/v1/me", []string{"authorization", "{secret}"}},
	{"semgrep-api-token", "semgrep", "https://semgrep.dev/api/v1/deployments", []string{"Authorization", "Bearer {secret}"}},
	{"gitguardian-api-key", "gitguardian", "https://api.gitguardian.com/v1/api_tokens/self", []string{"Authorization", "Token {secret}"}},
	{"greynoise-api-key", "greynoise", "https://api.greynoise.io/ping", []string{"key", "{secret}"}},
	{"hibp-api-key", "hibp", "https://haveibeenpwned.com/api/v3/subscription/status", []string{"hibp-api-key", "{secret}", "User-Agent", "jsift verify (security scan)"}},
	{"fofa-api-key", "fofa", "https://fofa.info/api/v1/info/my?key={secret}", []string{}},
	{"spur-api-token", "spur", "https://api.spur.us/status", []string{"Token", "{secret}"}},
	{"kakao-admin-key", "kakao", "https://kapi.kakao.com/v1/user/ids?limit=1", []string{"Authorization", "KakaoAK {secret}"}},
	{"ipinfo-access-token", "ipinfo", "https://ipinfo.io/8.8.8.8/json", []string{"Authorization", "Bearer {secret}"}},
}

// h2Paired: the companion found next to the secret (core/detect/providers_ai_agents_pairs.go):
// the HackerOne token identifier (the Basic auth user), the WeCom corp ID,
// the DingTalk AppKey. WeCom and DingTalk only document the secret as a
// query parameter of gettoken, which returns the app's current token
// (DingTalk renews its lifetime); the token itself is never kept.
var h2Paired = []simpleCheck{
	{"hackerone-api-token", "hackerone", "https://api.hackerone.com/v1/me/organizations", []string{"Authorization", "Basic {b64:{pair}:{secret}}", "Accept", "application/json"}},
	{"wecom-corp-secret", "wecom", "https://qyapi.weixin.qq.com/cgi-bin/gettoken?corpid={pair}&corpsecret={secret}", []string{}},
	{"dingtalk-app-secret", "dingtalk", "https://oapi.dingtalk.com/gettoken?appkey={pair}&appsecret={secret}", []string{}},
}

var h2Metered = map[string]string{
	"ipinfo-access-token": "each check spends one lookup of the IPinfo plan",
}

// h2Elsewhere: a rejection that may only mean the key belongs to another
// region or kind of the provider.
var h2Elsewhere = map[string]string{
	"semgrep-api-token":   "rejected by the Web API: revoked, or a CI agent token without the Web API scope",
	"bland-ai-api-key":    "rejected by api.bland.ai: revoked, or a key of a regional or enterprise host",
	"kakao-admin-key":     "rejected by the user list: revoked, or another kind of app key (REST, JavaScript, native)",
	"letta-api-key":       "rejected by Letta Cloud: revoked, or a key of a self-hosted Letta server",
	"factory-api-key":     "rejected by api.factory.ai: revoked, or a key of a dedicated deployment",
	"gitguardian-api-key": "rejected by the US API: revoked, or a key of the EU (api.eu1.gitguardian.com) or a self-hosted instance",
	"hackerone-api-token": "rejected: revoked, a wrong identifier next to it, or a hacker token (it reads /v1/hackers/, not organizations)",
}

// errcodeOf: the errcode of a WeCom / DingTalk answer (they answer 200).
func errcodeOf(body []byte) (int, bool) {
	var b struct {
		Errcode *int `json:"errcode"`
	}
	if json.Unmarshal(body, &b) != nil || b.Errcode == nil {
		return 0, false
	}
	return *b.Errcode, true
}

// h2Interpret: documented answers that need the status and the body.
var h2Interpret = map[string]func(Response) (Status, string){
	// errors come back as 200 {"error":true,"errmsg":"[-700] ..."}
	"fofa-api-key": func(r Response) (Status, string) {
		if r.Status == 200 {
			var b struct {
				Error  bool   `json:"error"`
				Errmsg string `json:"errmsg"`
			}
			if json.Unmarshal(r.Body, &b) != nil {
				return Unknown, "unexpected answer"
			}
			if b.Error && strings.Contains(b.Errmsg, "-700") {
				return Revoked, "FOFA: account invalid (-700)"
			}
			if b.Error {
				return Unknown, "FOFA answered an error"
			}
			return Live, ""
		}
		if r.Status == 401 || r.Status == 403 {
			return Unknown, "rejected by fofa.info: revoked, or a key that also needs the account email (older API)"
		}
		return ByStatus(r)
	},
	// 401: invalid, rotated, deleted, or no Context API permission;
	// 403: revoked or the account disabled
	"spur-api-token": func(r Response) (Status, string) {
		switch r.Status {
		case 401:
			return Unknown, "HTTP 401: revoked, or a token without the Context API permission (feeds only)"
		case 403:
			return Revoked, "HTTP 403: the token is revoked or the account disabled"
		}
		return ByStatus(r)
	},
	// an unknown token is 403 "Unknown token"
	"ipinfo-access-token": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("Unknown token")) {
			return Revoked, "HTTP 403: unknown token"
		}
		return ByStatus(r)
	},
	// 200 with errcode: 0 ok, 40001 / 40091 a bad secret, 40013 a bad
	// corp ID (the companion)
	"wecom-corp-secret": func(r Response) (Status, string) {
		if r.Status != 200 {
			return ByStatus(r)
		}
		code, ok := errcodeOf(r.Body)
		switch {
		case !ok:
			return Unknown, "unexpected answer"
		case code == 0 && bytes.Contains(r.Body, []byte(`"access_token"`)):
			return Live, ""
		case code == 40001 || code == 40091:
			return Revoked, "WeCom errcode " + itoa(code) + ": the secret is not valid for this corp ID"
		case code == 40013:
			return Unknown, "WeCom errcode 40013: the corp ID found next to the secret is wrong"
		}
		return Unknown, "WeCom errcode " + itoa(code)
	},
	// 200 with errcode: 0 ok, 40089 (documented) / 40096 "invalid appkey
	// or appsecret": either of the two may be wrong
	"dingtalk-app-secret": func(r Response) (Status, string) {
		if r.Status != 200 {
			return ByStatus(r)
		}
		code, ok := errcodeOf(r.Body)
		switch {
		case !ok:
			return Unknown, "unexpected answer"
		case code == 0 && bytes.Contains(r.Body, []byte(`"access_token"`)):
			return Live, ""
		case code == 40089 || code == 40096:
			return Unknown, "DingTalk errcode " + itoa(code) + ": the AppKey or the secret is wrong (revoked, or a wrong AppKey next to it)"
		}
		return Unknown, "DingTalk errcode " + itoa(code)
	},
}

func init() {
	identityFields["botpress-personal-access-token"] = []string{"account.email", "account.displayName"}
	identityFields["factory-api-key"] = []string{"userId", "orgId"}
	identityFields["payjp-secret-key"] = []string{"id", "email"}
	identityFields["semgrep-api-token"] = []string{"deployments[].slug"}
	identityFields["gitguardian-api-key"] = []string{"name", "type", "scopes[]"}
	identityFields["greynoise-api-key"] = []string{"plan", "expiration"}
	identityFields["hibp-api-key"] = []string{"SubscriptionName", "SubscribedUntil"}
	identityFields["fofa-api-key"] = []string{"email", "username"}
	identityFields["spur-api-token"] = []string{"serviceTier"}
	identityFields["hackerone-api-token"] = []string{"data[].attributes.handle"}

	register := func(v *Verifier, id string) {
		v.Control = true
		if why, ok := h2Elsewhere[id]; ok {
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, why
				}
				return ByStatus(r)
			}
		}
		if f, ok := h2Interpret[id]; ok {
			v.Interpret = f
		}
		if why, ok := h2Metered[id]; ok {
			v.OptIn, v.OptInClass = true, "metered"
			v.OptInReason = why
		}
		Register(v)
	}
	for _, c := range append(append([]simpleCheck{}, h2Checks...), h2Paired...) {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			register(v, c.detector)
		}
	}
	noCheck("no documented read-only GET check, or one that needs a companion value (ID, host or signature)",
		"checkout-nas-secret-key", "coreweave-api-access-token", "requesty-api-key", "supermemory-api-key", "crewai-enterprise-token", "agno-api-key",
		"relevance-ai-api-key", "dust-api-key", "rime-api-key", "marqo-cloud-api-key", "contextual-ai-api-key",
		"anchor-browser-api-key", "kernel-api-key", "codeium-windsurf-service-key", "tabnine-enterprise-token",
		"v0-api-key", "hunyuan-api-key", "iflytek-spark-api-secret", "lingyiwanwu-api-key", "reka-api-key",
		"writer-api-key", "orca-security-api-token", "intruder-api-token", "bugcrowd-api-token", "leakix-api-key",
		"netlas-api-key", "recorded-future-api-token", "flare-api-key", "socradar-api-key", "yoco-secret-key",
		"tap-payments-secret-key", "hyperpay-access-token", "naver-developers-client-secret",
		"channel-io-access-secret", "freee-client-secret", "kaspi-shop-api-token", "mend-user-key")
	noCheck("the key only mints a token through a POST exchange", "watsonx-api-key", "checkmarx-one-api-key",
		"prisma-cloud-secret-key", "mpesa-daraja-secret")
	noCheck("needs the app key or access key ID next to it, and the check differs per NHN Cloud service", "nhn-cloud-secret-key")
	noCheck("requests are HMAC-signed with the key ID", "veracode-api-key-secret", "huawei-cloud-secret-access-key",
		"tencent-cloud-secret-key", "grabpay-partner-secret")
	noCheck("a signing secret has no provider to ask", "wechat-pay-api-key")
	noCheck("the host is per application (the token endpoint URL)", "vespa-cloud-data-plane-token")
	noCheck("the tenant subdomain is per company", "smarthr-access-token")
	noCheck("public by design; the check would only show the key is live", "checkout-nas-public-key")
}
