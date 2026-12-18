package detect

import (
	"regexp"
	"strings"
)

// DevOps, self-hosted and framework credentials: deployment servers,
// hypervisors, workflow engines, identity providers, cluster join tokens
// and the framework keys that sign cookies and view state. Formats are
// taken from each product's documentation (Source). Formats without a
// prefix of their own are only reported under a key that names the
// product.

func init() {
	for _, d := range devopsDetectors() {
		Register(d)
	}
}

// devopsCtx turns a p3 that requires a context word into one whose
// keyword gate passes on that word in the key, path or call, so the
// detector does not run on every string.
func devopsCtx(d p3) *Detector {
	det := d.build()
	det.Keywords = append(append([]string(nil), d.ctx...), d.kw...)
	det.CtxKeywords = true
	return det
}

var (
	devopsOctopusRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(?P<secret>API-[A-Z0-9]{25,40})(?:$|[^A-Za-z0-9_\-])`)
	devopsPVERe     = regexp.MustCompile(`PVEAPIToken=(?P<secret>[A-Za-z0-9._\-]{1,64}@[A-Za-z0-9._\-]{1,64}![A-Za-z0-9._\-]{1,64}=` + uuidRe + `)(?:$|[^0-9A-Za-z_\-])`)
	devopsK3sRe     = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(?P<secret>K10[0-9a-f]{64}::[A-Za-z0-9._\-]{1,64}(?::[A-Za-z0-9._\-]{8,128})?)(?:$|[^A-Za-z0-9._:\-])`)
	devopsMKElemRe  = regexp.MustCompile(`(?i)<machineKey\b[^>]{0,1000}>`)
	devopsMKAttrRe  = regexp.MustCompile(`(?i)\b(validationKey|decryptionKey)\s*=\s*["']([^"']{0,300})["']`)
	devopsHexRe     = regexp.MustCompile(`^[0-9A-Fa-f]+$`)
	devopsKubeRe    = regexp.MustCompile(`(?m)^[ \t-]*user:[ \t]*\r?\n(?:[ \t]+[A-Za-z0-9_\-]+:[^\n]*\r?\n){0,8}?[ \t]+token:[ \t]*["']?(?P<secret>[A-Za-z0-9._~+/=:\-]{20}[A-Za-z0-9._~+/=:\-]*)["']?[ \t]*\r?$`)
	devopsHex32Re   = regexp.MustCompile(`^\s*(?P<secret>[0-9a-f]{32})\s*$`)
	devopsHexLongRe = regexp.MustCompile(`^\s*(?P<secret>[0-9a-fA-F]{64,256})\s*$`)
)

// devopsOctopus: an Octopus Deploy API key, "API-" then upper-case
// letters and digits. The body must have both and look generated, so
// "API-GATEWAY-…" names and constants do not fire.
func devopsOctopus(in Input) []Span {
	if !strings.Contains(in.Value, "API-") {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(devopsOctopusRe, in.Value) {
		body := sp.Secret[4:]
		if !strings.ContainsAny(body, "0123456789") || strings.Trim(body, "0123456789") == "" || Entropy(body) < 3.5 {
			continue
		}
		out = append(out, sp)
	}
	return out
}

// devopsPVE: a Proxmox VE API token as sent: PVEAPIToken=USER@REALM!TOKENID=UUID.
// The secret is the whole "USER@REALM!TOKENID=UUID", which is what the
// Authorization header carries.
func devopsPVE(in Input) []Span {
	if !strings.Contains(in.Value, "PVEAPIToken=") {
		return nil
	}
	return regexSpans(devopsPVERe, in.Value)
}

// devopsK3s: a K3s join token in its secure form, K10<CA hash>::<credentials>.
func devopsK3s(in Input) []Span {
	if !strings.Contains(in.Value, "K10") {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(devopsK3sRe, in.Value) {
		cred := sp.Secret[strings.Index(sp.Secret, "::")+2:]
		pass := cred
		if i := strings.LastIndexByte(cred, ':'); i >= 0 {
			pass = cred[i+1:]
		}
		if len(pass) < 8 || Entropy(pass) < 3.0 {
			continue
		}
		out = append(out, sp)
	}
	return out
}

// devopsMachineKeyLen: the key lengths the machineKey schema allows, in
// hex characters (DES 16, MD5/AES-128 32, SHA1 40, 3DES/AES-192 48,
// AES-256/HMACSHA256 64, HMACSHA384 96, HMACSHA512 128).
func devopsMachineKeyLen(n int) bool {
	switch n {
	case 16, 32, 40, 48, 64, 96, 128:
		return true
	}
	return false
}

func devopsMachineKeyValue(v string) bool {
	return devopsMachineKeyLen(len(v)) && devopsHexRe.MatchString(v) && Entropy(v) >= 3.0
}

// devopsMachineKey: validationKey / decryptionKey of an ASP.NET
// <machineKey> element (web.config), or a value under a key of that name
// (appsettings, environment). AutoGenerate / IsolateApps values are the
// framework generating its own key and are skipped.
func devopsMachineKey(in Input) []Span {
	var out []Span
	low := in.Lower()
	if strings.Contains(low, "<machinekey") {
		for _, el := range devopsMKElemRe.FindAllStringIndex(in.Value, -1) {
			elem := in.Value[el[0]:el[1]]
			for _, m := range devopsMKAttrRe.FindAllStringSubmatchIndex(elem, -1) {
				v := elem[m[4]:m[5]]
				if !devopsMachineKeyValue(v) {
					continue
				}
				out = append(out, Span{Start: el[0] + m[4], End: el[0] + m[5], Secret: v,
					Extra: map[string]string{"attribute": elem[m[2]:m[3]]}})
			}
		}
		return out
	}
	// appsettings / environment: MachineKey:ValidationKey,
	// MACHINE_KEY_DECRYPTION_KEY; or the bare attribute name (a
	// web.config attribute read on its own)
	k := strings.ToLower(in.Key)
	if !ctxHas(in, []string{"validationkey", "decryptionkey", "validation_key", "decryption_key"}, []string{"machinekey", "machine_key"}) &&
		k != "validationkey" && k != "decryptionkey" {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if !devopsMachineKeyValue(v) {
		return nil
	}
	i := strings.Index(in.Value, v)
	return []Span{{Start: i, End: i + len(v), Secret: v}}
}

// devopsKubeToken: the token of a kubeconfig user entry (users[].user.token):
// a static token or a service-account JWT, found in the file's text since
// the key "token" alone says nothing.
func devopsKubeToken(in Input) []Span {
	if !strings.Contains(in.Value, "user:") {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(devopsKubeRe, in.Value) {
		if tokenish(sp.Secret) {
			out = append(out, sp)
		}
	}
	return out
}

func devopsWholeHex(re *regexp.Regexp, in Input) []Span {
	var out []Span
	for _, sp := range regexSpans(re, in.Value) {
		if Entropy(sp.Secret) >= 3.0 {
			out = append(out, sp)
		}
	}
	return out
}

// devopsRailsMaster: RAILS_MASTER_KEY or the content of config/master.key
// (32 hex characters) under a key that names it.
func devopsRailsMaster(in Input) []Span {
	if !ctxHas(in, []string{"rails_master_key", "rails-master-key", "railsmasterkey", "master.key"}, nil) && !ctxHas(in, []string{"rails"}, []string{"master"}) {
		return nil
	}
	return devopsWholeHex(devopsHex32Re, in)
}

// devopsRailsSKB: secret_key_base (bin/rails secret: 128 hex characters).
func devopsRailsSKB(in Input) []Span {
	if !ctxHas(in, []string{"secret_key_base", "secretkeybase", "secret-key-base"}, nil) {
		return nil
	}
	return devopsWholeHex(devopsHexLongRe, in)
}

func devopsDetectors() []*Detector {
	octo := "API-" + fake(7101, 27, aUp)
	pve := "deploy@pve!ci=" + uuidOf(7102)
	k3s := "K10" + fake(7103, 64, aHex) + "::server:" + fake(7104, 32, aHex)
	vkey := strings.ToUpper(fake(7105, 128, aHex))
	dkey := strings.ToUpper(fake(7106, 64, aHex))
	vkey2 := fake(7121, 64, aHex)
	kube := fake(7107, 40, aB62)
	skb := fake(7108, 128, aHex)
	master := fake(7109, 32, aHex)
	n8n := "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + fake(7110, 120, aB64U) + "." + fake(7111, 43, aB64U)
	authentik := fake(7112, 60, aB62)
	coder := fake(7113, 10, aB62) + "-" + fake(7114, 22, aB62)
	consul := uuidOf(7115)
	bstack := fake(7116, 20, aB62)
	pveSecret := uuidOf(7117)

	return []*Detector{
		{
			ID: "octopus-deploy-api-key", Name: "Octopus Deploy API key", Kind: Secret, Severity: Critical,
			Keywords: []string{"api-"}, Match: devopsOctopus, Redact: [2]int{4, 4},
			CheckNote: "Acts as its user on the Octopus server: deployments, runbooks and project variables (often secrets); a deployment runs code on the targets.",
			Source:    "https://octopus.com/docs/api/authentication/create-an-api-key",
			Examples:  []Example{{JS: `var h={"X-Octopus-ApiKey":"` + octo + `"};`, Want: octo}},
			NotMatch:  []string{"API-GATEWAY-SERVICE-ENDPOINT-CONFIG", "API-" + strings.Repeat("A", 27)},
		},
		{
			ID: "proxmox-api-token", Name: "Proxmox VE API token", Kind: Secret, Severity: Critical,
			Keywords: []string{"pveapitoken="}, Match: devopsPVE, Redact: [2]int{0, 4},
			CheckNote: "USER@REALM!TOKENID=SECRET: hypervisor API access with the token's privileges (VM consoles, disks, backups).",
			Source:    "https://pve.proxmox.com/wiki/Proxmox_VE_API",
			Examples:  []Example{{JS: `var h={Authorization:"PVEAPIToken=` + pve + `"};`, Want: pve}},
			NotMatch:  []string{"PVEAPIToken=USER@REALM!TOKENID=UUID"},
		},
		devopsCtx(p3{id: "proxmox-api-token-secret", name: "Proxmox VE API token secret", kind: Secret, sev: High,
			core: uuidRe, whole: true, ctx: []string{"proxmox", "pve_", "pve-", "pm_api"}, ctx2: []string{"secret", "token"},
			ex: pveSecret, js: `var cfg={pm_api_token_secret:"` + pveSecret + `"};`, not: []string{uuidOf(7118)},
			note: "The secret half of a Proxmox VE API token; with the token ID (user@realm!name) and the host it opens the hypervisor API.",
			src:  "https://pve.proxmox.com/wiki/User_Management#pveum_tokens"}),
		{
			ID: "k3s-join-token", Name: "K3s join token", Kind: Secret, Severity: Critical,
			Keywords: []string{"k10"}, Match: devopsK3s, Redact: [2]int{6, 4},
			CheckNote: "Joins a server or agent node to the K3s cluster; a server token also decrypts the datastore's bootstrap data. Not checked: joining is not read-only.",
			Source:    "https://docs.k3s.io/cli/token",
			Examples:  []Example{{JS: `var a="K3S_TOKEN=` + k3s + `";`, Want: k3s}},
			NotMatch:  []string{"K10" + strings.Repeat("0", 64) + "::server:" + strings.Repeat("a", 32)},
		},
		{
			ID: "aspnet-machine-key", Name: "ASP.NET machineKey (validationKey / decryptionKey)", Kind: Secret, Severity: Critical,
			Keywords: []string{"machinekey", "validationkey", "decryptionkey", "validation_key", "decryption_key"}, CtxKeywords: true,
			Match: devopsMachineKey, Redact: [2]int{4, 4},
			CheckNote: "Signs (validationKey) and encrypts (decryptionKey) ViewState and forms-authentication tickets: with it a forged __VIEWSTATE is deserialised by the server, which is remote code execution; tickets can be forged too. Offline: no provider to ask.",
			Source:    "https://learn.microsoft.com/en-us/previous-versions/dotnet/netframework-4.0/w8h3skw9(v=vs.100)",
			Examples: []Example{
				{JS: `var x='<machineKey validationKey="` + vkey + `" decryptionKey="` + dkey + `" validation="HMACSHA512" decryption="AES" />';`, Want: vkey},
				{JS: `var x='<machineKey validationKey="` + vkey + `" decryptionKey="` + dkey + `" validation="HMACSHA512" decryption="AES" />';`, Want: dkey},
				{JS: `var c={"MachineKey:ValidationKey":"` + vkey2 + `"};`, Want: vkey2},
			},
			NotMatch: []string{`<machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" />`},
		},
		{
			ID: "kubeconfig-user-token", Name: "Kubernetes kubeconfig user token", Kind: Secret, Severity: Critical,
			Keywords: []string{"token:"}, Match: devopsKubeToken, Redact: [2]int{4, 4},
			CheckNote: "The bearer token of a kubeconfig user (static token or service-account token): API access to the cluster named in the same file, with whatever that identity is bound to.",
			Source:    "https://kubernetes.io/docs/concepts/configuration/organize-cluster-access-kubeconfig/",
			Examples:  []Example{{JS: "var k=`users:\n- name: ci\n  user:\n    token: " + kube + "\n`;", Want: kube}},
			NotMatch:  []string{"users:\n- name: ci\n  user:\n    token: REPLACE_WITH_YOUR_TOKEN_HERE\n"},
		},
		{
			ID: "rails-secret-key-base", Name: "Ruby on Rails secret_key_base", Kind: Secret, Severity: High,
			Keywords: []string{"secret_key_base", "secretkeybase", "secret-key-base"}, CtxKeywords: true,
			Match: devopsRailsSKB, Redact: [2]int{4, 4},
			CheckNote: "Derives the keys that sign and encrypt Rails cookies: sessions can be forged (and, where a Marshal cookie serializer is still used, deserialised into code execution). Offline: no provider to ask.",
			Source:    "https://guides.rubyonrails.org/security.html#custom-credentials",
			Examples:  []Example{{JS: `var e={SECRET_KEY_BASE:"` + skb + `"};`, Want: skb}},
			NotMatch:  []string{strings.Repeat("0", 128)},
		},
		{
			ID: "rails-master-key", Name: "Ruby on Rails master key", Kind: Secret, Severity: Critical,
			Keywords: []string{"rails_master_key", "rails-master-key", "railsmasterkey", "master.key", "rails"}, CtxKeywords: true,
			Match: devopsRailsMaster, Redact: [2]int{2, 2},
			CheckNote: "Decrypts config/credentials.yml.enc: every credential the application stores there, and its secret_key_base. Offline: no provider to ask.",
			Source:    "https://guides.rubyonrails.org/security.html#custom-credentials",
			Examples:  []Example{{JS: `var e={RAILS_MASTER_KEY:"` + master + `"};`, Want: master}},
			NotMatch:  []string{strings.Repeat("ab", 16)},
		},
		devopsCtx(p3{id: "n8n-api-key", name: "n8n API key", kind: Secret, sev: Critical,
			core: `[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}\.[A-Za-z0-9_\-]{20,}|[A-Za-z0-9_\-]{30,256}`, whole: true, check: tokenish,
			ctx: []string{"n8n"}, ctx2: keyWords, ex: n8n, js: `var o={"X-N8N-API-KEY":"` + n8n + `"};`,
			note: "The n8n public API as its user: workflows and the credentials they use; a workflow with an Execute Command node runs commands on a self-hosted instance.",
			src:  "https://docs.n8n.io/api/authentication/"}),
		devopsCtx(p3{id: "authentik-api-token", name: "authentik API token", kind: Secret, sev: Critical,
			core: `[A-Za-z0-9]{40,128}`, whole: true, check: tokenBody,
			ctx: []string{"authentik"}, ctx2: keyWords, ex: authentik, js: `var cfg={AUTHENTIK_TOKEN:"` + authentik + `"};`,
			note: "Bearer token for the authentik API with its user's permissions; an admin's token controls the identity provider (users, flows, applications).",
			src:  "https://api.goauthentik.io/authentication/"}),
		devopsCtx(p3{id: "coder-session-token", name: "Coder session / API token", kind: Secret, sev: High,
			core: `[A-Za-z0-9]{10}-[A-Za-z0-9]{22}`, whole: true, check: tokenish,
			ctx: []string{"coder_session", "coder-session", "codersession", "coder_token", "coder_api", "coder_agent_token"},
			ex:  coder, js: `var e={CODER_SESSION_TOKEN:"` + coder + `"};`,
			note: "Acts as its Coder user: shells into that user's workspaces and, for an owner, the deployment's templates.",
			src:  "https://coder.com/docs/reference/api/authentication"}),
		devopsCtx(p3{id: "consul-acl-token", name: "HashiCorp Consul ACL token", kind: Secret, sev: High,
			core: uuidRe, whole: true, ctx: []string{"consul"}, ctx2: keyWords,
			ex: consul, js: `var e={CONSUL_HTTP_TOKEN:"` + consul + `"};`, not: []string{uuidOf(7119)},
			note: "A Consul ACL SecretID: reads (or writes) the KV store, service catalogue and intentions as its policies allow.",
			src:  "https://developer.hashicorp.com/consul/api-docs/acl/tokens"}),
		devopsCtx(p3{id: "browserstack-access-key", name: "BrowserStack access key", kind: Secret, sev: High,
			core: `[A-Za-z0-9]{20}`, whole: true, check: tokenish,
			ctx: []string{"browserstack"}, ctx2: []string{"key", "access", "token"},
			ex: bstack, js: `var e={BROWSERSTACK_USERNAME:"ci_` + strings.ToLower(fake(7120, 6, aB62)) + `",BROWSERSTACK_ACCESS_KEY:"` + bstack + `"};`,
			note: "With the username: the account's test sessions (screenshots, videos, logs of staging sites) and Local tunnels that reach internal hosts.",
			src:  "https://www.browserstack.com/docs/automate/api-reference/selenium/authentication"}),
	}
}

// Companion values: the server address for self-hosted checks, the
// username for BrowserStack.
var _ = func() bool {
	addr := `https?://([A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{2,5})?)`
	near := func(ws ...string) []string {
		return append(ws, "_addr", "_url", "_host", "base_url", "baseurl", "endpoint", "server")
	}
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"octopus-deploy-api-key", near("octopus"), addr},
		{"proxmox-api-token", near("proxmox", "pve", "pm_api"), addr},
		{"n8n-api-key", near("n8n"), addr},
		{"authentik-api-token", near("authentik"), addr},
		{"coder-session-token", near("coder"), addr},
		{"consul-acl-token", near("consul"), addr},
		{"kubeconfig-user-token", []string{"server"}, addr},
		{"browserstack-access-key", []string{"browserstack_user", "browserstack.user", "browserstackuser", "browserstack-user"}, `[=:"'\s]\s*["']?([A-Za-z0-9_.\-]{3,64})\b`},
	}...)
	return true
}()
