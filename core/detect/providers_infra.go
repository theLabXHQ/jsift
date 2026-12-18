package detect

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash/crc32"
	"regexp"
	"strings"
)

// Infrastructure sweep (2026): credentials a pentester meets after a
// foothold or in internal repositories and CI: self-hosted DevOps, network
// and monitoring appliances, data platforms, message brokers, EDR and
// scanner consoles, secrets managers. Formats with a documented prefix or
// structure (NetBox v2, Headscale, NetBird, Cloudflare Tunnel tokens,
// Keeper Secrets Manager, Argo CD JWTs, Kafka JAAS, Redis ACLs, Tenable
// X-ApiKeys, Jupyter URLs, Elastic encoded API keys) get their own
// pattern here; keys with no documented shape are the ctx-gated rows of
// providers_infra_named.go. Self-hosted checks go to the host found next to the key.

func init() {
	for _, d := range e2Detectors() {
		Register(d)
	}
	for _, d := range e2Keyed() {
		Register(d)
	}
}

// e2Seed hands out the example seeds of this file (11700-12099; the
// tests use 12100-12199).
var e2SeedN uint32 = 11699

func e2Seed() uint32 {
	e2SeedN++
	if e2SeedN > 12099 {
		panic("providers_infra: example seeds exhausted")
	}
	return e2SeedN
}

var (
	e2TunnelRe  = regexp.MustCompile(`eyJhIjoi[A-Za-z0-9+/]{60,800}={0,2}`)
	e2KSMRe     = regexp.MustCompile(`(?:ewog|eyJ)[A-Za-z0-9+/]{100,}={0,2}`)
	e2UUIDWhole = regexp.MustCompile(`^` + uuidRe + `$`)
	e2Hex32     = regexp.MustCompile(`^[0-9a-f]{32}$`)
	e2ESHdr     = regexp.MustCompile(`ApiKey\s+(?P<secret>[A-Za-z0-9+/]{40,200}={0,2})(?:[^A-Za-z0-9+/=]|$)`)
	e2ESWhole   = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9+/]{40,200}={0,2})\s*$`)
	e2ESPart    = regexp.MustCompile(`^[A-Za-z0-9_\-]{20}:[A-Za-z0-9_\-]{22,64}$`)
	e2Jupyter   = regexp.MustCompile(`https?://[^\s"'<>?#]{1,300}\?(?:[^\s"'<>#]*&)?token=([0-9a-f]{48})(?:[^0-9A-Za-z]|$)`)
	e2JAAS      = regexp.MustCompile(`(?:PlainLoginModule|ScramLoginModule)\s+required\b([^;]{0,600}?)\bpassword\s*=\s*"([^"\s]{3,200})"`)
	e2JAASUser  = regexp.MustCompile(`\busername\s*=\s*"([^"\s]{1,200})"`)
	e2RedisConf = regexp.MustCompile(`(?im)^[ \t]*(?:requirepass|masterauth)[ \t]+"?([^\s"#]{4,200})"?[ \t]*$`)
	e2RedisSet  = regexp.MustCompile(`(?i)(?:\bconfig[ \t]+set[ \t]+|--)(?:requirepass|masterauth)[ \t]+["']?([^\s"']{4,200})`)
	e2RedisACL  = regexp.MustCompile(`(?im)(?:^[ \t]*user|\bacl[ \t]+setuser)[ \t]+[^\s>]+(?:[ \t]+[^\s>]\S*)*?[ \t]+>(\S{4,200})`)
	e2RancherRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_\-])(?P<secret>token-[` + e2RancherA + `]{5}:[` + e2RancherA + `]{54})(?:[^A-Za-z0-9_\-]|$)`)
	e2RancherSK = regexp.MustCompile(`^\s*(?P<secret>[` + e2RancherA + `]{54})\s*$`)
)

// e2RancherA: the alphabet of Rancher token keys (wrangler randomtoken,
// 54 characters) and of the Kubernetes GenerateName suffix of the token
// name ("token-" + 5): no vowels, no 0/1/3.
const e2RancherA = "bcdfghjklmnpqrstvwxz2456789"

// e2Rancher: a Rancher API token "token-xxxxx:<54-char key>" anywhere; the
// bare 54-character secret key only when the key, path or call names
// Rancher.
func e2Rancher(in Input) []Span {
	var out []Span
	for _, m := range e2RancherRe.FindAllStringSubmatchIndex(in.Value, -1) {
		s := in.Value[m[2]:m[3]]
		if e2RancherMixed(s[12:]) {
			out = append(out, Span{Start: m[2], End: m[3], Secret: s})
		}
	}
	if len(out) > 0 || !ctxHas(in, []string{"rancher", "cattle_token", "cattle-token"}, keyWords) {
		return out
	}
	if m := e2RancherSK.FindStringSubmatchIndex(in.Value); m != nil && e2RancherMixed(in.Value[m[2]:m[3]]) {
		out = append(out, Span{Start: m[2], End: m[3], Secret: in.Value[m[2]:m[3]]})
	}
	return out
}

// e2RancherMixed: a random key from that alphabet holds both digits and
// letters and does not repeat one character.
func e2RancherMixed(s string) bool {
	return strings.ContainsAny(s, "2456789") && strings.ContainsAny(s, "bcdfghjklmnpqrstvwxz") && Entropy(s) >= 3.5
}

// e2WithCRC62 appends the 6-character base62 CRC32 of body (NetBird PATs,
// like GitHub tokens) to prefix+body, for examples.
func e2WithCRC62(prefix, body string) string {
	v := crc32.ChecksumIEEE([]byte(body))
	var b []byte
	for ; v > 0; v /= 62 {
		b = append([]byte{base62Alphabet[v%62]}, b...)
	}
	return prefix + body + fmt.Sprintf("%06s", string(b))
}

// e2Tunnel: a cloudflared tunnel token, base64 of {"a":account,"s":secret,
// "t":tunnel ID} (cloudflared connection.TunnelToken).
func e2Tunnel(in Input) []Span {
	if !strings.Contains(in.Value, "eyJhIjoi") {
		return nil
	}
	var out []Span
	for _, m := range e2TunnelRe.FindAllStringIndex(in.Value, -1) {
		s := in.Value[m[0]:m[1]]
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			b, err = base64.RawStdEncoding.DecodeString(strings.TrimRight(s, "="))
		}
		if err != nil {
			continue
		}
		var t struct {
			A string `json:"a"`
			S string `json:"s"`
			T string `json:"t"`
		}
		// the value begins with the base64 of {"a":" and nothing else
		// does: a token with that marker whose JSON does not hold an
		// account tag, a tunnel UUID and a 32-byte secret is a truncated
		// or made-up one, listed with the reason
		const notTunnel = "a Cloudflare tunnel token is base64 JSON holding the account tag, the tunnel UUID and a 32-byte secret; this one does not hold all three"
		if json.Unmarshal(b, &t) != nil || !e2Hex32.MatchString(t.A) || !e2UUIDWhole.MatchString(t.T) {
			out = append(out, Span{Start: m[0], End: m[1], Secret: s, Dropped: notTunnel})
			continue
		}
		sec, err := base64.StdEncoding.DecodeString(t.S)
		if err != nil || len(sec) < 32 {
			out = append(out, Span{Start: m[0], End: m[1], Secret: s,
				Extra: map[string]string{"account_tag": t.A, "tunnel_id": t.T}, Dropped: notTunnel})
			continue
		}
		out = append(out, Span{Start: m[0], End: m[1], Secret: s, Extra: map[string]string{"account_tag": t.A, "tunnel_id": t.T}})
	}
	return out
}

// e2KSM: a Keeper Secrets Manager device config (KSM_CONFIG), base64 JSON
// holding the client ID, the device private key and the app key.
func e2KSM(in Input) []Span {
	var out []Span
	for _, m := range e2KSMRe.FindAllStringIndex(in.Value, -1) {
		s := in.Value[m[0]:m[1]]
		b, err := base64.StdEncoding.DecodeString(s)
		if err != nil {
			continue
		}
		var c map[string]any
		if json.Unmarshal(b, &c) != nil {
			continue
		}
		id, _ := c["clientId"].(string)
		pk, _ := c["privateKey"].(string)
		if len(id) < 20 || len(pk) < 40 {
			continue
		}
		sp := Span{Start: m[0], End: m[1], Secret: s, Extra: map[string]string{}}
		if h, ok := c["hostname"].(string); ok && len(h) < 100 {
			sp.Extra["hostname"] = h
		}
		out = append(out, sp)
	}
	return out
}

// e2ESKey: base64 of "<20-char id>:<api key>", the encoded form Elastic
// returns for an API key.
func e2ESKey(s string) bool {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		return false
	}
	p := string(b)
	return e2ESPart.MatchString(p) && tokenish(p[21:])
}

var e2ESCtx = []string{"elastic", "kibana", "es_api", "esapi", "logstash", "filebeat", "metricbeat"}

// e2Elastic: an encoded Elastic API key after the "ApiKey" scheme, or as
// the whole value of a key that names Elasticsearch.
func e2Elastic(in Input) []Span {
	var spans []Span
	if strings.Contains(in.Value, "ApiKey") {
		spans = regexSpans(e2ESHdr, in.Value)
	}
	if len(spans) == 0 && ctxHas(in, e2ESCtx, keyWords) {
		spans = regexSpans(e2ESWhole, in.Value)
	}
	out := spans[:0]
	for _, sp := range spans {
		if !e2ESKey(sp.Secret) {
			// Elastic encodes an API key as base64 of "<20-char id>:<key>";
			// a value under that name or header that does not decode to
			// one is not an API key, and says so
			sp.Dropped = "an Elastic API key is base64 of a 20-character id, a colon and the key; this value does not decode to that"
		}
		out = append(out, sp)
	}
	return out
}

// e2JupyterURL: a Jupyter server URL with its 48-hex login token.
func e2JupyterURL(in Input) []Span {
	if !strings.Contains(in.Value, "token=") {
		return nil
	}
	var out []Span
	for _, m := range e2Jupyter.FindAllStringSubmatchIndex(in.Value, -1) {
		u := strings.ToLower(in.Value[m[0]:m[2]])
		if !containsAnyWord(u, []string{"jupyter", ":8888", ":8889", "/lab?", "/lab/", "/tree?", "/tree/", "/notebooks", "/nbclassic", "/user/"}) {
			continue
		}
		v := in.Value[m[2]:m[3]]
		if Entropy(v) < 3.3 {
			continue
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: v})
	}
	return out
}

// e2Placeholder: a templated or documented placeholder, not a password.
func e2Placeholder(s string) bool {
	l := strings.ToLower(s)
	return strings.Contains(s, "${") || strings.Contains(s, "{{") || strings.HasPrefix(s, "<") || strings.HasPrefix(s, "%") ||
		strings.HasPrefix(s, "$") || l == "foobared" || strings.Trim(l, "x*.") == ""
}

// e2Kafka: the password of a Kafka SASL PLAIN/SCRAM JAAS config.
func e2Kafka(in Input) []Span {
	var out []Span
	for _, m := range e2JAAS.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[4]:m[5]]
		if e2Placeholder(v) || e2Junk(v, "password") {
			continue
		}
		sp := Span{Start: m[4], End: m[5], Secret: v, Extra: map[string]string{}}
		lo, hi := m[0], min(m[1]+400, len(in.Value))
		if end := strings.IndexByte(in.Value[m[1]:hi], ';'); end >= 0 {
			hi = m[1] + end
		}
		if u := e2JAASUser.FindStringSubmatch(in.Value[lo:hi]); u != nil {
			sp.Extra["username"] = u[1]
		}
		out = append(out, sp)
	}
	return out
}

// e2Redis: requirepass / masterauth lines, CONFIG SET and ACL user rules
// (">password") of Redis and Valkey.
func e2Redis(in Input) []Span {
	var out []Span
	for _, re := range []*regexp.Regexp{e2RedisConf, e2RedisSet, e2RedisACL} {
		for _, m := range re.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[2]:m[3]]
			if e2Placeholder(v) || e2Junk(v, "requirepass") {
				continue // also the config template's "masterauth <master-password>" lines
			}
			out = append(out, Span{Start: m[2], End: m[3], Secret: v})
		}
	}
	return out
}

func e2Detectors() []*Detector {
	hex := func(n int) string { return fake(e2Seed(), n, aHex) }
	b62 := func(n int) string { return fake(e2Seed(), n, aB62) }
	b64u := func(n int) string { return fake(e2Seed(), n, aB64U) }
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tail := func(i int) func(string) bool {
		return func(s string) bool { return tokenBody(s[i:]) }
	}

	nbt := "nbt_" + b62(12) + "." + b62(40)
	hsAPI := "hskey-api-" + hex(12) + "-" + hex(64)
	hsAuth := "hskey-auth-" + hex(12) + "-" + hex(64)
	nbp := e2WithCRC62("nbp_", b62(30))
	rancher := "token-" + fake(e2Seed(), 5, e2RancherA) + ":" + fake(e2Seed(), 54, e2RancherA)
	boundary := "at_" + b62(10) + "_s1" + fake(e2Seed(), 120, aB58)
	tunnel := b64(`{"a":"` + hex(32) + `","s":"` + b64(b62(32)) + `","t":"` + uuidOf(e2Seed()) + `"}`)
	ksmTok := "US:" + b64u(43)
	ksmCfg := b64(`{"hostname":"keepersecurity.com","clientId":"` + b64(b62(64)) + `","privateKey":"` + b64(b62(138)) +
		`","serverPublicKeyId":"10","appKey":"` + b64(b62(32)) + `"}`)
	argo := makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"argocd","sub":"ci:apiKey","nbf":1730000000,"iat":1730000000,"jti":"`+uuidOf(e2Seed())+`"}`)
	esKey := b64(b64u(20) + ":" + b62(22))
	jup := hex(48)
	tenAccess, tenSecret := hex(64), hex(64)
	kafkaPw := b62(24)
	redisPw := b62(28)

	ds := []p3{
		// ---- network source of truth, overlay VPNs ----
		{id: "netbox-v2-api-token", name: "NetBox v2 API token", kind: Secret, sev: High,
			kw: []string{"nbt_"}, lit: "nbt_", core: `nbt_[A-Za-z0-9]{12}\.[A-Za-z0-9]{40}`, check: tail(17), strict: true,
			ex: nbt, redact: [2]int{4, 4}, not: []string{"nbt_" + strings.Repeat("a", 12) + "." + strings.Repeat("b", 40)},
			note: "API access as the token's user to the network source of truth: every device, IP prefix, VLAN, circuit and (with write) the data automation pushes to the network.",
			src:  "https://github.com/netbox-community/netbox/blob/main/netbox/users/constants.py"},
		{id: "headscale-api-key", name: "Headscale API key", kind: Secret, sev: Critical,
			kw: []string{"hskey-api-"}, lit: "hskey-api-", core: `hskey-api-[A-Za-z0-9_\-]{12}-[A-Za-z0-9_\-]{32,64}`,
			check: func(s string) bool { return Entropy(s[23:]) >= 3.0 }, strict: true,
			ex: hsAPI, redact: [2]int{10, 4}, not: []string{"hskey-api-" + strings.Repeat("0", 12) + "-" + strings.Repeat("0", 64)},
			note: "Admin API of the Headscale control server: lists and moves nodes, mints pre-auth keys (join the tailnet) and edits its ACL policy.",
			src:  "https://github.com/juanfont/headscale/blob/main/hscontrol/db/secret.go"},
		{id: "headscale-preauth-key", name: "Headscale pre-auth key", kind: Secret, sev: High,
			kw: []string{"hskey-auth-"}, lit: "hskey-auth-", core: `hskey-auth-[A-Za-z0-9_\-]{12}-[A-Za-z0-9_\-]{32,64}`,
			check: func(s string) bool { return Entropy(s[24:]) >= 3.0 }, strict: true,
			ex: hsAuth, redact: [2]int{11, 4}, not: []string{"hskey-auth-" + strings.Repeat("0", 12) + "-" + strings.Repeat("0", 64)},
			note: "Registers a machine into the Headscale tailnet as the key's user: a network foothold on every host the ACLs let that user reach.",
			src:  "https://github.com/juanfont/headscale/blob/main/hscontrol/db/preauth_keys.go"},
		{id: "netbird-pat", name: "NetBird personal access token", kind: Secret, sev: High,
			kw: []string{"nbp_"}, lit: "nbp_", core: `nbp_[A-Za-z0-9]{36}`, check: tail(4), sum: crc32Base62, strict: true,
			ex: nbp, redact: [2]int{4, 4}, not: []string{"nbp_" + strings.Repeat("A", 36), "nbp_processAllNetworkBufferPoolsNowOK"},
			note: "Management API of the NetBird network as the user: peers, setup keys (enrol new peers), groups and access policies.",
			src:  "https://github.com/netbirdio/netbird/blob/main/management/server/types/personal_access_token.go"},
		{id: "boundary-auth-token", name: "HashiCorp Boundary auth token", kind: Secret, sev: High,
			kw: []string{"_s1"}, lit: "at_", core: `at_[A-Za-z0-9]{10}_s1[1-9A-HJ-NP-Za-km-z]{60,1000}`,
			check: func(s string) bool { return tokenish(s[16:]) && Entropy(s[16:]) >= 4.5 },
			ex:    boundary, redact: [2]int{16, 4}, not: []string{"at_" + strings.Repeat("A", 10) + "_s1" + strings.Repeat("1", 90)},
			note: "Connects through Boundary to the targets the user may reach (brokered SSH, database and Kubernetes sessions with injected credentials).",
			src:  "https://github.com/hashicorp/boundary/blob/main/internal/authtoken/authtoken.go"},
		{id: "rancher-api-token", name: "Rancher API key (bearer token / secret key)", kind: Secret, sev: Critical,
			kw: []string{"token-", "rancher", "cattle_token", "cattle-token"}, match: e2Rancher,
			ex: rancher, redact: [2]int{12, 4}, not: []string{"token-" + strings.Repeat("b", 5) + ":" + strings.Repeat("b", 54), "token-ghost:" + strings.Repeat("rhythms", 7) + "bcdfg"},
			note: "Acts as the user on the Rancher API: every managed cluster's kubeconfig, workloads and secrets the user can reach (often cluster-admin on many clusters).",
			src:  "https://github.com/rancher/wrangler/blob/main/pkg/randomtoken/token.go"},
		{id: "cloudflare-tunnel-token", name: "Cloudflare Tunnel token", kind: Secret, sev: Critical,
			kw: []string{"eyjhijoi"}, lit: "eyJhIjoi", match: e2Tunnel,
			ex: tunnel, redact: [2]int{8, 4}, not: []string{b64(`{"a":"` + strings.Repeat("0", 32) + `","s":"x","t":"y"}`)},
			note: "Runs a connector for the tunnel (cloudflared tunnel run --token): the attacker's host joins as an origin and receives a share of the tunnel's traffic to internal services.",
			src:  "https://github.com/cloudflare/cloudflared/blob/master/connection/connection.go"},

		// ---- secrets managers ----
		{id: "keeper-ksm-one-time-token", name: "Keeper Secrets Manager one-time access token", kind: Secret, sev: High,
			kw:   []string{"us:", "eu:", "au:", "gov:", "jp:", "ca:", "il5:"},
			core: `(?:US|EU|AU|GOV|JP|CA|IL5):[A-Za-z0-9_\-]{43}`, check: func(s string) bool {
				t := s[strings.IndexByte(s, ':')+1:]
				return tokenBody(t) && Entropy(t) >= 4.0
			}, strict: true,
			ex: ksmTok, redact: [2]int{3, 4}, not: []string{"US:" + strings.Repeat("a", 43), "CA:thisIsTheNameOfSomeLongCamelCaseIdentifier"},
			note: "Binds a new device to the Secrets Manager application on first use: from then on it reads every record and file shared with that application.",
			src:  "https://docs.keeper.io/en/keeperpam/secrets-manager/about/one-time-token"},
		{id: "keeper-ksm-config", name: "Keeper Secrets Manager device config (KSM_CONFIG)", kind: Secret, sev: Critical,
			kw: []string{"ewog", "eyj"}, match: e2KSM,
			ex: ksmCfg, redact: [2]int{4, 4},
			note: "An initialised KSM device (client ID, device private key, app key): reads every record, password and file shared with the application.",
			src:  "https://docs.keeper.io/en/keeperpam/secrets-manager/about/secrets-manager-configuration"},

		// ---- CI/CD, observability ----
		{id: "argocd-api-token", name: "Argo CD API / session token", kind: Secret, sev: Critical,
			kw: []string{"eyj"}, core: c3JWT, check: func(s string) bool {
				_, c, ok := JWTParts(s)
				return ok && c["iss"] == "argocd"
			},
			ex:   argo,
			not:  []string{makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"iss":"argo-workflows","sub":"ci","iat":1730000000}`)},
			note: "Acts as the account on the Argo CD API: applications and their manifests, cluster and repository credentials, and syncs (deploys) with the account's RBAC.",
			src:  "https://github.com/argoproj/argo-cd/blob/master/util/session/sessionmanager.go"},
		{id: "elastic-api-key-encoded", name: "Elasticsearch encoded API key", kind: Secret, sev: High,
			kw: append([]string{"apikey"}, e2ESCtx...), match: e2Elastic,
			ex: esKey, js: `fetch(es+"/_search",{headers:{Authorization:"ApiKey ` + esKey + `"}})`, redact: [2]int{4, 4},
			not:  []string{`var h={Authorization:"ApiKey ` + b64(strings.Repeat("a", 20)+":"+strings.Repeat("b", 22)) + `"};`},
			note: "Queries the cluster with the key's role descriptors: index data (logs often hold tokens and PII) and, for a broad key, cluster settings and other keys.",
			src:  "https://www.elastic.co/docs/api/doc/elasticsearch/operation/operation-security-create-api-key"},
		{id: "jupyter-server-token-url", name: "Jupyter server URL with login token", kind: Secret, sev: High,
			kw: []string{"token="}, lit: "token=", match: e2JupyterURL,
			ex: jup, js: `var u="http://127.0.0.1:8888/lab?token=` + jup + `";`, redact: [2]int{4, 4},
			not:  []string{`var u="https://example.com/download?token=` + jup + `";`},
			note: "Logs in to the notebook server: kernels and the terminal run code as the server's user (often with cloud or data-warehouse credentials loaded).",
			src:  "https://github.com/jupyter-server/jupyter_server/blob/main/jupyter_server/auth/identity.py"},
		{id: "tenable-io-api-keys", name: "Tenable X-ApiKeys header (access + secret key)", kind: Secret, sev: High,
			kw: []string{"secretkey"}, lit: "secretKey", raw: true,
			core:  `accessKey\s*=\s*[0-9a-f]{64}\s*;\s*secretKey\s*=\s*(?P<secret>[0-9a-f]{64})`,
			check: b1Rand, ex: tenSecret, js: `var h={"X-ApiKeys":"accessKey=` + tenAccess + `; secretKey=` + tenSecret + `;"};`, redact: [2]int{4, 4},
			not:  []string{`var h={"X-ApiKeys":"accessKey=` + strings.Repeat("0", 64) + `; secretKey=` + strings.Repeat("0", 64) + `;"};`},
			note: "Tenable Vulnerability Management (or Nessus) API as the user: every scan result (the organization's open vulnerabilities, a target list), scanner credentials and policies.",
			src:  "https://developer.tenable.com/docs/authorization"},

		// ---- brokers and data stores ----
		{id: "kafka-sasl-jaas-password", name: "Kafka SASL PLAIN/SCRAM JAAS password", kind: Secret, sev: High,
			kw: []string{"loginmodule"}, match: e2Kafka,
			ex: kafkaPw, js: `var jaas='org.apache.kafka.common.security.plain.PlainLoginModule required username="orders-svc" password="` + kafkaPw + `";';`, redact: [2]int{2, 2},
			not:  []string{`var jaas='org.apache.kafka.common.security.scram.ScramLoginModule required username="app" password="${KAFKA_PASSWORD}";';`},
			note: "With the username: produces to and consumes from the topics the principal's ACLs allow (event streams often carry PII and internal tokens).",
			src:  "https://kafka.apache.org/documentation/#security_sasl_plain_clientconfig"},
		{id: "redis-acl-password", name: "Redis / Valkey password (requirepass, masterauth, ACL user)", kind: Secret, sev: High,
			kw: []string{"requirepass", "masterauth", "setuser", "+@", "allcommands", "~*"}, match: e2Redis,
			ex: redisPw, js: `var conf="requirepass ` + redisPw + `";`, redact: [2]int{2, 2},
			not:  []string{`var conf="# requirepass foobared";`, `var conf="requirepass ${REDIS_PASSWORD}";`, `var conf="masterauth repl-password";`},
			note: "Full access to the Redis server as that user: read and write every key (sessions, caches, queues) and, for the default user, CONFIG/MODULE abuse to write files or load code.",
			src:  "https://redis.io/docs/latest/operate/oss_and_stack/management/security/acl/"},
	}
	out := make([]*Detector, 0, len(ds))
	for _, d := range ds {
		det := d.build()
		if d.id == "rancher-api-token" {
			// "rancher" in the key name opens the bare secret-key form
			det.CtxKeywords = true
		}
		out = append(out, det)
	}
	return out
}

// Companion values for core/verify/checks_infra.go: the service address next to
// a self-hosted key, and the second half of two-part keys.
var _ = func() bool {
	addr := `https?://([A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{2,5})?)`
	near := func(ws ...string) []string {
		return append(ws, "_addr", "_url", "_host", "base_url", "baseurl", "endpoint", "server")
	}
	hex64 := `[=:"'\s]\s*["']?([0-9a-f]{64})\b`
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"netbox-v2-api-token", near("netbox"), addr},
		{"netbox-api-token", near("netbox"), addr},
		{"headscale-api-key", near("headscale"), addr},
		{"argocd-api-token", near("argocd", "argo_cd", "argo-cd"), addr},
		{"elastic-api-key-encoded", near("elastic", "elasticsearch"), addr},
		{"rancher-api-token", near("rancher", "cattle"), addr},
		{"forgejo-access-token", near("forgejo"), addr},
		{"woodpecker-api-token", near("woodpecker"), addr},
		{"drone-api-token", near("drone"), addr},
		{"gocd-access-token", near("gocd"), addr},
		{"bamboo-personal-access-token", near("bamboo"), addr},
		{"graylog-access-token", near("graylog"), addr},
		{"nagios-xi-api-key", near("nagios"), addr},
		{"fortigate-api-key", near("fortigate", "fortios", "fgt"), addr},
		{"panos-api-key", near("pan_os", "pan-os", "panos_", "palo"), addr},
		{"sentinelone-api-token", near("sentinelone", "sentinel_one", "s1_"), addr},
		{"nomad-acl-token", near("nomad"), addr},
		{"pulsar-auth-token", near("pulsar", "webserviceurl", "web_service_url"), addr},
		{"mlflow-tracking-token", near("mlflow", "tracking_uri"), addr},
		{"tyk-gateway-secret", near("tyk"), addr},
		{"tyk-dashboard-api-key", near("tyk"), addr},
		{"onepassword-connect-token", near("op_connect", "connect_host", "onepassword"), addr},
		{"boundary-auth-token", []string{"boundary_addr", "boundary-addr", "boundaryaddr", "boundary_url"}, addr},
		{"tenable-io-api-keys", []string{"accesskey", "access_key", "access-key"}, hex64},
		{"tenable-secret-key", []string{"accesskey", "access_key", "access-key"}, hex64},
		{"backblaze-b2-application-key", []string{"b2_key_id", "b2_application_key_id", "application_key_id", "applicationkeyid", "b2keyid", "b2_account_id", "key_id", "keyid"},
			`[=:"'\s]\s*["']?([0-9a-fA-F]{12,32})\b`},
	}...)
	return true
}()
