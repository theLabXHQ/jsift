package detect

import (
	"net/url"
	"regexp"
	"strings"
)

// SaaS keys with a documented prefix (Hex,
// Browser Use, Luma, Modal), webhook URLs (Slack workflow
// triggers, Mattermost incoming hooks), Windows and Ansible artefacts
// (Group Policy cpassword, unattend.xml passwords, schtasks / net use
// command lines, Ansible Vault envelopes), JWTs named by their claims
// (Auth0 Management API) and keys with no shape of their own, reported
// only under a key, path or call that names the provider. Formats come
// from each provider's documentation (Source).

func init() {
	for _, d := range b1Detectors() {
		Register(d)
	}
}

// Companion values the providers' checks need.
var _ = func() bool {
	user := `[=:"'\s]\s*["']?([A-Za-z0-9_.@+\-]{3,64})\b`
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		// the access token ID (a UUID) is the Basic auth user
		{"mux-token-secret", []string{"mux_token_id", "muxtokenid", "mux-token-id", "tokenid", "token_id", "mux"}, `\b([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`},
		// the account username is the Basic auth user
		{"clicksend-api-key", []string{"clicksend_user", "clicksenduser", "clicksend-user", "clicksend_username"}, user},
		// x-apideck-app-id
		{"apideck-api-key", []string{"apideck_app_id", "apideckappid", "apideck-app-id", "x-apideck-app-id", "apideck_appid"}, `[=:"'\s]\s*["']?([A-Za-z0-9_\-]{8,64})\b`},
		// the app ID (cli_…) goes with the app secret
		{"lark-app-secret", nil, `\b(cli_[a-zA-Z0-9]{16})\b`},
	}...)
	return true
}()

var (
	b1SlackWFRe = regexp.MustCompile(`https://hooks\.slack\.com/(?:triggers|workflows)/T[A-Z0-9]{6,12}(?:/[A-Za-z0-9]{4,40}){2,3}`)
	// Mattermost IDs are 26 characters of z-base-32 (no 0, 2, l, v)
	b1MMHookRe = regexp.MustCompile(`https?://[A-Za-z0-9][A-Za-z0-9.\-]{0,252}(?::[0-9]{2,5})?(?:/[A-Za-z0-9._~\-]+)*/hooks/[a-km-uw-z13-9]{26}(?:$|[^A-Za-z0-9])`)
	b1IntentRe = regexp.MustCompile(`(?:^|[^A-Za-z0-9_])(?P<secret>(?:pi|seti)_[A-Za-z0-9]{14,40}_secret_[A-Za-z0-9]{10,40})(?:$|[^A-Za-z0-9_])`)
	b1JWTRe    = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`)

	b1CpassRe     = regexp.MustCompile(`(?i)\bcpassword\s*=\s*["'](?P<secret>[A-Za-z0-9+/]{8,}={0,2})["']`)
	b1CpassWhole  = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9+/]{8,}={0,2})\s*$`)
	b1UnattendRe  = regexp.MustCompile(`(?is)<(AdministratorPassword|Password)>\s*<Value>([^<]{1,512})</Value>\s*<PlainText>\s*(true|false)\s*</PlainText>`)
	b1UnattendRe2 = regexp.MustCompile(`(?is)<(AdministratorPassword|Password)>\s*<PlainText>\s*(true|false)\s*</PlainText>\s*<Value>([^<]{1,512})</Value>`)
	b1SchtasksRe  = regexp.MustCompile(`(?i)\bschtasks(?:\.exe)?\b[^\r\n]*?\s/rp\s+("[^"\r\n]+"|'[^'\r\n]+'|[^\s"']+)`)
	b1NetUseRe    = regexp.MustCompile(`(?i)(?:^|[\s"'&|;(])net(?:\.exe)?\s+use\s+([^\r\n&|"']*)`)
	b1VaultRe     = regexp.MustCompile(`\$ANSIBLE_VAULT;1\.[12];AES256(?:;[A-Za-z0-9_.\-]+)?[ \t]*\r?\n[ \t]*(?P<secret>[0-9a-f]{32,80})`)
	b1ZuliprcRe   = regexp.MustCompile(`(?m)^[ \t]*key[ \t]*=[ \t]*(?P<secret>[A-Za-z0-9]{32})[ \t]*\r?$`)
	b1Zulip32     = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9]{32})\s*$`)
)

// b1Prefixed: the body after a documented prefix looks generated.
func b1Prefixed(n int) func(string) bool {
	return func(s string) bool { return len(s) > n && tokenish(s[n:]) }
}

// b1Rand: a fixed-alphabet value (hex, UUID) that is not a repeated or
// sequential placeholder.
func b1Rand(s string) bool { return Entropy(s) >= 3.0 }

// b1SlackWorkflow: a Slack Workflow Builder webhook URL (triggers/, or the
// legacy workflows/). The last segment is the secret part.
func b1SlackWorkflow(in Input) []Span {
	if !strings.Contains(in.Value, "hooks.slack.com/") {
		return nil
	}
	var out []Span
	for _, m := range b1SlackWFRe.FindAllStringIndex(in.Value, -1) {
		u := in.Value[m[0]:m[1]]
		last := u[strings.LastIndexByte(u, '/')+1:]
		if len(last) < 20 || !tokenish(last) {
			continue
		}
		out = append(out, Span{Start: m[0], End: m[1], Secret: u})
	}
	return out
}

// b1MattermostHook: https://<server>/hooks/<26-character id>.
func b1MattermostHook(in Input) []Span {
	if !strings.Contains(in.Value, "/hooks/") {
		return nil
	}
	var out []Span
	for _, m := range b1MMHookRe.FindAllStringIndex(in.Value, -1) {
		u := in.Value[m[0]:m[1]]
		u = strings.TrimRightFunc(u, func(r rune) bool {
			return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9')
		})
		id := u[len(u)-26:]
		if strings.Contains(u, "hooks.zapier.com") || Entropy(id) < 3.0 {
			continue
		}
		h, _ := url.Parse(u)
		ex := map[string]string{}
		if h != nil {
			ex["host"] = h.Host
		}
		out = append(out, Span{Start: m[0], End: m[0] + len(u), Secret: u, Extra: ex})
	}
	return out
}

// b1Auth0Mgmt: a JWT issued by an Auth0 tenant for its Management API
// (aud https://<tenant>/api/v2/).
func b1Auth0Mgmt(in Input) []Span {
	if !strings.Contains(in.Value, "eyJ") {
		return nil
	}
	var out []Span
	for _, m := range b1JWTRe.FindAllStringIndex(in.Value, -1) {
		tok := in.Value[m[0]:m[1]]
		_, claims, ok := JWTParts(tok)
		if !ok {
			continue
		}
		iss, _ := claims["iss"].(string)
		if !strings.HasPrefix(iss, "https://") || !strings.Contains(iss, ".auth0.com/") {
			continue
		}
		aud := false
		switch a := claims["aud"].(type) {
		case string:
			aud = strings.HasSuffix(a, "/api/v2/")
		case []any:
			for _, x := range a {
				if s, _ := x.(string); strings.HasSuffix(s, "/api/v2/") {
					aud = true
				}
			}
		}
		if !aud {
			continue
		}
		ex := map[string]string{"tenant": strings.TrimSuffix(strings.TrimPrefix(iss, "https://"), "/")}
		if sc, _ := claims["scope"].(string); sc != "" {
			if len(sc) > 200 {
				sc = sc[:200] + "…"
			}
			ex["scope"] = sc
		}
		out = append(out, Span{Start: m[0], End: m[1], Secret: tok, Extra: ex})
	}
	return out
}

// b1Cpassword: the cpassword attribute of a Group Policy Preferences file
// (Groups.xml, Services.xml, ScheduledTasks.xml, DataSources.xml, …).
func b1Cpassword(in Input) []Span {
	if strings.EqualFold(in.Key, "cpassword") {
		return regexSpans(b1CpassWhole, in.Value)
	}
	if !strings.Contains(strings.ToLower(in.Value), "cpassword") {
		return nil
	}
	return regexSpans(b1CpassRe, in.Value)
}

// b1Unattend: <Password>/<AdministratorPassword> of an unattend.xml
// (AutoLogon, UserAccounts, LocalAccounts) with its <PlainText> flag.
func b1Unattend(in Input) []Span {
	if !strings.Contains(in.Value, "PlainText>") {
		return nil
	}
	var out []Span
	add := func(el, val, plain string, st int) {
		v := strings.TrimSpace(val)
		if v == "" || v == "*SENSITIVE*DATA*DELETED*" {
			return
		}
		i := st + strings.Index(val, v)
		ex := map[string]string{"element": el, "plaintext": strings.ToLower(plain)}
		out = append(out, Span{Start: i, End: i + len(v), Secret: v, Extra: ex})
	}
	for _, m := range b1UnattendRe.FindAllStringSubmatchIndex(in.Value, -1) {
		add(in.Value[m[2]:m[3]], in.Value[m[4]:m[5]], in.Value[m[6]:m[7]], m[4])
	}
	for _, m := range b1UnattendRe2.FindAllStringSubmatchIndex(in.Value, -1) {
		add(in.Value[m[2]:m[3]], in.Value[m[6]:m[7]], in.Value[m[4]:m[5]], m[6])
	}
	return out
}

// b1CmdValue: a literal password argument, not a prompt (*) or a variable.
func b1CmdValue(v string) bool {
	if len(v) < 4 || v == "*" || strings.ContainsAny(v, "%$<>{}") {
		return false
	}
	low := strings.ToLower(v)
	for _, p := range []string{"password", "passwd", "your", "changeme", "xxxx"} {
		if strings.Contains(low, p) {
			return false
		}
	}
	return true
}

// b1WinCommand: the password argument of schtasks (/rp) and of net use
// (the positional argument after the share).
func b1WinCommand(in Input) []Span {
	low := strings.ToLower(in.Value)
	var out []Span
	if strings.Contains(low, "schtasks") {
		for _, m := range b1SchtasksRe.FindAllStringSubmatchIndex(in.Value, -1) {
			st, en := m[2], m[3]
			v := in.Value[st:en]
			if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
				st, en, v = st+1, en-1, v[1:len(v)-1]
			}
			if b1CmdValue(v) {
				out = append(out, Span{Start: st, End: en, Secret: v, Extra: map[string]string{"command": "schtasks /rp"}})
			}
		}
	}
	if strings.Contains(low, "net") && strings.Contains(low, "use") {
		for _, m := range b1NetUseRe.FindAllStringSubmatchIndex(in.Value, -1) {
			args := in.Value[m[2]:m[3]]
			if !strings.Contains(args, `\\`) {
				continue
			}
			pos, share := m[2], false
			for _, f := range strings.Fields(args) {
				at := pos + strings.Index(in.Value[pos:], f)
				pos = at + len(f)
				switch {
				case strings.HasPrefix(f, `\\`):
					share = true
				case strings.HasPrefix(f, "/"), len(f) == 2 && f[1] == ':':
				case share && b1CmdValue(f):
					out = append(out, Span{Start: at, End: at + len(f), Secret: f, Extra: map[string]string{"command": "net use"}})
				}
				if len(out) > 0 && out[len(out)-1].Start == at {
					break
				}
			}
		}
	}
	return out
}

// b1Vault: an Ansible Vault envelope. The first ciphertext line names it;
// the envelope is encrypted, not a live secret, but its password can be
// attacked offline.
func b1Vault(in Input) []Span {
	if !strings.Contains(in.Value, "$ANSIBLE_VAULT;") {
		return nil
	}
	var out []Span
	for _, m := range b1VaultRe.FindAllStringSubmatchIndex(in.Value, -1) {
		hdr := in.Value[m[0]:m[1]]
		ex := map[string]string{"format": strings.TrimSpace(strings.SplitN(hdr, "\n", 2)[0])}
		out = append(out, Span{Start: m[2], End: m[3], Secret: in.Value[m[2]:m[3]], Extra: ex})
	}
	return out
}

// b1Zulip: a Zulip API key under a Zulip name, or the key= line of a
// zuliprc ([api] section with email= or site=).
func b1Zulip(in Input) []Span {
	var out []Span
	if ctxHas(in, []string{"zulip"}, []string{"key"}) {
		out = regexSpans(b1Zulip32, in.Value)
	} else if strings.Contains(in.Value, "[api]") && (strings.Contains(in.Value, "email=") || strings.Contains(in.Value, "email =") || strings.Contains(in.Value, "site=")) {
		out = regexSpans(b1ZuliprcRe, in.Value)
	}
	keep := out[:0]
	for _, sp := range out {
		if tokenish(sp.Secret) {
			keep = append(keep, sp)
		}
	}
	return keep
}

func b1Detectors() []*Detector {
	// ---- documented prefixes ----
	hexTok := "hxtp_" + fake(7500, 64, aB62)
	buKey := "bu_" + fake(7502, 40, aB64U)
	lumaKey := "luma-api-" + fake(7503, 48, aB64U)
	modalSecret := "as-" + fake(7504, 22, aB62)
	modalID := "ak-" + fake(7505, 22, aB62)

	hex := (p3{id: "hex-api-token", name: "Hex API token (personal or workspace)", kind: Secret, sev: High,
		kw: []string{"hxtp_", "hxtw_"}, core: `hxt[pw]_[A-Za-z0-9]{20,128}`, check: b1Prefixed(5), strict: true,
		ex: hexTok, js: `fetch("https://app.hex.tech/api/v1/projects",{headers:{Authorization:"Bearer ` + hexTok + `"}})`,
		not:  []string{"hxtp_" + strings.Repeat("a", 40)},
		note: "Acts on the Hex workspace: projects, runs and data connections (personal tokens as their user, workspace tokens as the workspace).",
		src:  "https://learn.hex.tech/docs/api/api-overview"}).build()
	bu := (p3{id: "browser-use-api-key", name: "Browser Use Cloud API key", kind: Secret, sev: High,
		kw: []string{"bu_"}, core: `bu_[A-Za-z0-9_\-]{24,128}`, check: b1Prefixed(3), strict: true,
		ex: buKey, js: `var h={"X-Browser-Use-API-Key":"` + buKey + `"};`,
		not:  []string{"bu_your_key_here", "bu_" + strings.Repeat("x", 30)},
		note: "Runs cloud browser agent sessions billed to the account and reads earlier sessions' results.",
		src:  "https://docs.browser-use.com/cloud/api-reference"}).build()
	luma := (p3{id: "luma-agents-api-key", name: "Luma AI API key", kind: Secret, sev: High,
		kw: []string{"luma-api-"}, core: `luma-api-[A-Za-z0-9_\-]{20,128}`, check: b1Prefixed(9), strict: true,
		ex: lumaKey, js: `var h={Authorization:"Bearer ` + lumaKey + `"};`,
		note: "Generations billed to the account's credits, and its earlier outputs.",
		src:  "https://docs.agents.lumalabs.ai/guides/faq"}).build()
	modal := commerceCtx(p3{id: "modal-token-secret", name: "Modal token secret", kind: Secret, sev: Critical,
		core: `as-[A-Za-z0-9]{16,64}`, whole: true, check: b1Prefixed(3),
		ctx: []string{"modal_token_secret", "modaltokensecret", "modal-token-secret", "token_secret", "modal"}, ctx2: []string{"secret"},
		ex: modalSecret, js: `var e={MODAL_TOKEN_ID:"` + modalID + `",MODAL_TOKEN_SECRET:"` + modalSecret + `"};`,
		note: "With the token ID (ak-…): full access to the Modal account: deploy and run functions on its GPUs, read its Secrets.",
		src:  "https://modal.com/docs/reference/cli/token"})

	// ---- webhook URLs ----
	slackWF := "https://hooks.slack.com/triggers/T" + fake(7506, 10, aUp) + "/" + fake(7507, 13, "0123456789") + "/" + fake(7508, 32, aHex)
	mmHook := "https://chat.acme-corp.io/hooks/" + fake(7509, 26, "ybndrfg8ejkmcpqxot1uwisza345h769")

	// ---- Stripe intent client secret ----
	intent := "pi_" + fake(7510, 24, aB62) + "_secret_" + fake(7511, 25, aB62)

	// ---- Firebase Cloud Messaging legacy server key ----
	fcm := "AAAA" + fake(7512, 7, aB64U) + ":APA91b" + fake(7513, 134, aB64U)

	// ---- Auth0 Management API token ----
	a0 := makeJWT(`{"alg":"RS256","typ":"JWT","kid":"`+fake(7514, 22, aB64U)+`"}`,
		`{"iss":"https://acme-prod.us.auth0.com/","sub":"`+fake(7515, 32, aB62)+`@clients","aud":"https://acme-prod.us.auth0.com/api/v2/","iat":1730000000,"exp":2045000000,"scope":"read:users update:users read:clients","gty":"client-credentials","azp":"`+fake(7515, 32, aB62)+`"}`)
	a0Other := makeJWT(`{"alg":"RS256","typ":"JWT"}`, `{"iss":"https://acme-prod.us.auth0.com/","aud":"https://api.acme.io/","iat":1730000000,"exp":2045000000,"sub":"`+fake(7516, 24, aB62)+`"}`)

	// ---- Windows / Ansible ----
	cpass := fake(7517, 43, aB64S)
	unPlain := fake(7518, 14, aB62)
	unEnc := fake(7519, 64, aB64S) + "="
	schPw := fake(7520, 14, aB62) + "!"
	netPw := fake(7521, 14, aB62)
	vaultLine := fake(7522, 80, aHex)

	// ---- named by context ----
	boxSecret, boxToken := fake(7530, 32, aB62), fake(7531, 32, aB62)
	dsSecret := uuidOf(7532)
	hygraph := makeJWT(`{"alg":"RS256","typ":"JWT","kid":"gcms-main-production"}`, `{"version":3,"iat":1730000000,"aud":["https://api-eu-central-1.hygraph.com/v2/`+fake(7534, 25, aLow)+`/master"],"iss":"https://management.hygraph.com/","sub":"`+uuidOf(7535)+`","jti":"`+fake(7536, 25, aLow)+`"}`)
	cmTok := fake(7537, 43, aB64U)
	lambdaKey := "secret_" + strings.ToLower(fake(7538, 8, aLow)) + "_" + fake(7539, 32, aHex) + "." + fake(7540, 32, aB62)
	muxSecret, muxID := fake(7541, 75, aB64S), uuidOf(7542)
	zulipKey := fake(7545, 32, aB62)
	csKey := strings.ToUpper(uuidOf(7546))
	apideckKey := "sk_live_" + fake(7547, 40, aB62)
	btKey := "sk-" + fake(7548, 48, aB62)
	htKey := uuidOf(7549)
	gleanTok := fake(7550, 44, aB64U)
	tursoAPI := makeJWT(`{"alg":"RS256","typ":"JWT"}`, `{"iat":1730000000,"jti":"`+uuidOf(7552)+`"}`)
	tursoDB := makeJWT(`{"alg":"EdDSA","typ":"JWT"}`, `{"a":"rw","iat":1730000000,"id":"`+uuidOf(7553)+`"}`)
	pendoKey := uuidOf(7555) + ".us"
	ccPw := fake(7556, 44, aB64S)
	larkSecret, larkID := fake(7557, 32, aB62), "cli_"+fake(7558, 16, aLow)
	polySecret := fake(7559, 43, aB64U) + "="
	qsTok := fake(7560, 120, aB64S) + "="
	qsSig := "sig_" + fake(7561, 28, aB62)
	dcPat := fake(7562, 44, aB64S)
	sfxTok := fake(7563, 22, aB64U)
	abKey := fake(7564, 32, aHex)
	ghSecret := fake(7565, 40, aHex)

	keyed := []*Detector{
		commerceCtx(p3{id: "box-client-secret", name: "Box app client secret", kind: Secret, sev: High,
			core: `[A-Za-z0-9]{32}`, whole: true, check: tokenish,
			ctx: []string{"box_client", "boxclient", "box-client", "boxappsettings"}, ctx2: []string{"secret"},
			ex: boxSecret, js: `var cfg={boxAppSettings:{clientID:"` + strings.ToLower(fake(7566, 32, aLow)) + `",clientSecret:"` + boxSecret + `"}};`,
			note: "With the client ID (and, for server auth, the enterprise ID or the JWT key) it mints tokens for the app's Box enterprise: its files and users.",
			src:  "https://developer.box.com/guides/authentication/"}),
		commerceCtx(p3{id: "box-access-token", name: "Box developer / access token", kind: Secret, sev: High,
			core: `[A-Za-z0-9]{32}`, whole: true, check: tokenish,
			ctx: []string{"box_developer", "boxdeveloper", "box-developer", "box_access_token", "boxaccesstoken", "box-access-token", "box_api_token", "box_oauth_token"},
			ex:  boxToken, js: `var BOX_DEVELOPER_TOKEN="` + boxToken + `";`,
			note: "Bearer token on the Box API as its user (files, folders, collaborations). Developer tokens last 60 minutes.",
			src:  "https://developer.box.com/guides/authentication/tokens/developer-tokens"}),
		commerceCtx(p3{id: "docusign-secret-key", name: "DocuSign integration secret key", kind: Secret, sev: High,
			core: uuidRe, whole: true, check: b1Rand, ctx: []string{"docusign"}, ctx2: []string{"secret"},
			ex: dsSecret, js: `var DOCUSIGN_SECRET_KEY="` + dsSecret + `";`, not: []string{uuidOf(7567)},
			note: "With the integration key (client ID) it completes OAuth grants for the DocuSign app: envelopes and templates of the users who consent.",
			src:  "https://developers.docusign.com/platform/auth/"}),
		commerceCtx(p3{id: "hygraph-token", name: "Hygraph (GraphCMS) permanent auth token", kind: Secret, sev: High,
			core: `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`, whole: true, check: jwtShaped, checkDrop: jwtDropReason,
			ctx: []string{"hygraph", "graphcms"}, ex: hygraph, js: `var HYGRAPH_TOKEN="` + hygraph + `";`, redact: [2]int{10, 4},
			note: "Reads the project's content stages (drafts too); with mutation permissions it edits published content.",
			src:  "https://hygraph.com/docs/api-reference/basics/authorization"}),
		commerceCtx(p3{id: "codemagic-api-token", name: "Codemagic API token", kind: Secret, sev: High,
			core: `[A-Za-z0-9_\-]{20,128}`, whole: true, check: tokenish, ctx: []string{"codemagic", "cm_api_token"},
			ex: cmTok, js: `var CM_API_TOKEN="` + cmTok + `";`,
			note: "Personal token of a Codemagic user: start builds, read build logs, artifacts and environment variables (code-signing material).",
			src:  "https://docs.codemagic.io/rest-api/codemagic-rest-api/"}),
		commerceCtx(p3{id: "lambda-cloud-api-key", name: "Lambda Cloud API key", kind: Secret, sev: High,
			core: `[A-Za-z0-9_.\-]{20,200}`, whole: true, check: tokenish,
			ctx: []string{"lambdalabs", "lambda_labs", "lambda-labs", "lambdacloud", "lambda_cloud", "lambda-cloud", "cloud.lambda"}, ctx2: keyWords,
			ex: lambdaKey, js: `var LAMBDA_CLOUD_API_KEY="` + lambdaKey + `";`, redact: [2]int{7, 4},
			note: "Launches and terminates GPU instances billed to the account, and manages the SSH keys that open them.",
			src:  "https://docs.lambda.com/api/cloud"}),
		commerceCtx(p3{id: "mux-token-secret", name: "Mux access token secret", kind: Secret, sev: High,
			core: `[A-Za-z0-9+/]{60,90}={0,2}`, whole: true, check: tokenish, ctx: []string{"mux"}, ctx2: []string{"secret"},
			ex: muxSecret, js: `var e={MUX_TOKEN_ID:"` + muxID + `",MUX_TOKEN_SECRET:"` + muxSecret + `"};`,
			note: "With the token ID (a UUID): the environment's video assets, live streams and signing keys.",
			src:  "https://www.mux.com/docs/core/make-api-requests"}),
		{
			ID: "zulip-api-key", Name: "Zulip API key", Kind: Secret, Severity: High,
			Keywords: []string{"zulip", "[api]"}, CtxKeywords: true, Match: b1Zulip, Redact: [2]int{4, 4},
			CheckNote: "With the bot's or user's email and the realm URL: reads the streams and direct messages it can see and posts as it.",
			Source:    "https://zulip.com/api/api-keys",
			Examples: []Example{
				{JS: `var ZULIP_API_KEY="` + zulipKey + `";`, Want: zulipKey},
				{JS: "var rc=`[api]\nemail=ci-bot@acme.zulipchat.com\nkey=" + zulipKey + "\nsite=https://acme.zulipchat.com\n`;", Want: zulipKey},
			},
			NotMatch: []string{"[api]\nemail=bot@example.com\nkey=" + strings.Repeat("a", 32) + "\n"},
		},
		commerceCtx(p3{id: "clicksend-api-key", name: "ClickSend API key", kind: Secret, sev: High,
			core: uuidRe + `|[A-Za-z0-9\-]{20,64}`, whole: true, check: tokenish, ctx: []string{"clicksend"}, ctx2: []string{"key", "token", "pass"},
			ex: csKey, js: `var e={CLICKSEND_USERNAME:"ops@acme.io",CLICKSEND_API_KEY:"` + csKey + `"};`,
			note: "With the username: send SMS, voice and post as the account (spends its credit) and read message history.",
			src:  "https://developers.clicksend.com/docs/"}),
		commerceCtx(p3{id: "apideck-api-key", name: "Apideck API key", kind: Secret, sev: Critical,
			core: `sk_(?:live|test)_[A-Za-z0-9_\-]{16,128}|[A-Za-z0-9_\-]{32,128}`, whole: true, check: tokenish, ctx: []string{"apideck"},
			ctx2: keyWords, ex: apideckKey, js: `var APIDECK_API_KEY="` + apideckKey + `";`, redact: [2]int{8, 4},
			note: "With the app ID: Unify API calls for every consumer of the app (their connected CRM, accounting and HRIS) and the Vault's connections.",
			src:  "https://developers.apideck.com/guides/authentication"}),
		commerceCtx(p3{id: "braintrust-api-key", name: "Braintrust API key", kind: Secret, sev: High,
			core: `sk-[A-Za-z0-9_\-]{20,128}|[A-Za-z0-9_\-]{32,128}`, whole: true, check: tokenish, ctx: []string{"braintrust"}, ctx2: keyWords,
			ex: btKey, js: `var BRAINTRUST_API_KEY="` + btKey + `";`,
			note: "The organization's projects, logs of prompts and responses, datasets; through the AI proxy, model calls billed to the provider keys stored there.",
			src:  "https://www.braintrust.dev/docs/reference/api/ApiKeys"}),
		commerceCtx(p3{id: "hightouch-api-key", name: "Hightouch API key", kind: Secret, sev: High,
			core: uuidRe + `|[A-Za-z0-9_\-]{24,128}`, whole: true, check: b1Rand, ctx: []string{"hightouch"}, ctx2: keyWords,
			ex: htKey, js: `var HIGHTOUCH_API_KEY="` + htKey + `";`, not: []string{uuidOf(7568)},
			note: "The workspace's syncs, models and sources: trigger syncs that write warehouse data into destinations.",
			src:  "https://hightouch.com/docs/developer-tools/api-guide"}),
		commerceCtx(p3{id: "glean-api-token", name: "Glean API token", kind: Secret, sev: High,
			core: `[A-Za-z0-9_+/=\-]{20,200}`, whole: true, check: tokenish, ctx: []string{"glean"}, ctx2: keyWords,
			ex: gleanTok, js: `var GLEAN_API_TOKEN="` + gleanTok + `";`,
			note: "Searches the company's indexed documents as the token's user (a global token can act as any user with X-Glean-ActAs).",
			src:  "https://developers.glean.com/api-info/client/authentication/glean-issued"}),
		commerceCtx(p3{id: "turso-api-token", name: "Turso platform API token", kind: Secret, sev: High,
			core: `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`, whole: true, check: jwtShaped, checkDrop: jwtDropReason,
			ctx: []string{"turso"}, ctx2: []string{"api_token", "apitoken", "api-token", "platform"}, redact: [2]int{10, 4},
			ex: tursoAPI, js: `var TURSO_API_TOKEN="` + tursoAPI + `";`,
			note: "The Platform API as its user: create and delete databases, mint their auth tokens.",
			src:  "https://docs.turso.tech/api-reference/authentication"}),
		commerceCtx(p3{id: "turso-database-token", name: "Turso database auth token", kind: Secret, sev: High,
			core: `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`, whole: true, check: jwtShaped, checkDrop: jwtDropReason,
			ctx: []string{"turso", "libsql"}, ctx2: []string{"auth_token", "authtoken", "auth-token", "db_token", "dbtoken", "database_token"}, redact: [2]int{10, 4},
			ex: tursoDB, js: `var TURSO_AUTH_TOKEN="` + tursoDB + `";`,
			note: "Queries the database it was minted for (read-write unless it carries a read-only claim).",
			src:  "https://docs.turso.tech/sdk/authorization"}),
		commerceCtx(p3{id: "pendo-integration-key", name: "Pendo integration key", kind: Secret, sev: High,
			core: `[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?:\.[a-z]{2,3})?`, whole: true, check: b1Rand,
			ctx: []string{"pendo"}, ctx2: []string{"integration", "x-pendo"},
			ex: pendoKey, js: `var h={"x-pendo-integration-key":"` + pendoKey + `"};`,
			note: "The subscription's Engage API: visitors, accounts, metadata and guides (not the public snippet API key).",
			src:  "https://engageapi.pendo.io/"}),
		commerceCtx(p3{id: "aws-codecommit-git-password", name: "AWS CodeCommit HTTPS Git password", kind: Secret, sev: High,
			core: `[A-Za-z0-9+/=]{40,60}`, whole: true, check: tokenish, ctx: []string{"codecommit"}, ctx2: []string{"password", "pass", "secret"},
			ex: ccPw, js: `var CODECOMMIT_GIT_PASSWORD="` + ccPw + `";`,
			note: "With its user name (<iam-user>-at-<account>): clone and push the repositories that IAM user can reach.",
			src:  "https://docs.aws.amazon.com/codecommit/latest/userguide/setting-up-gc.html"}),
		commerceCtx(p3{id: "lark-app-secret", name: "Lark / Feishu app secret", kind: Secret, sev: High,
			core: `[A-Za-z0-9]{32}`, whole: true, check: tokenish, ctx: []string{"lark", "feishu"}, ctx2: []string{"app_secret", "appsecret", "app-secret"},
			ex: larkSecret, js: `var cfg={LARK_APP_ID:"` + larkID + `",LARK_APP_SECRET:"` + larkSecret + `"};`,
			note: "With the app ID (cli_…) it mints tenant access tokens: the app's permissions over the tenant's messages, documents and contacts.",
			src:  "https://open.larksuite.com/document/ukTMukTMukTM/ukDNz4SO0MjL5QzM/auth-v3/auth/tenant_access_token_internal"}),
		commerceCtx(p3{id: "polymarket-clob-api-secret", name: "Polymarket CLOB API secret / passphrase", kind: Secret, sev: High,
			core: `[A-Za-z0-9_+/=\-]{32,100}`, whole: true, check: tokenish,
			ctx: []string{"polymarket", "clob_", "clob-", "poly_api", "poly_secret", "poly_passphrase"}, ctx2: []string{"secret", "passphrase"},
			ex: polySecret, js: `var POLYMARKET_API_SECRET="` + polySecret + `";`,
			note: "With the API key and passphrase (L2 credentials): places and cancels orders and reads the account's trades.",
			src:  "https://docs.polymarket.com/developers/CLOB/authentication"}),
		commerceCtx(p3{id: "upstash-qstash-token", name: "Upstash QStash token", kind: Secret, sev: High,
			core: `[A-Za-z0-9+/=_\-]{40,400}`, whole: true, check: tokenish, ctx: []string{"qstash"}, ctx2: []string{"token"},
			ex: qsTok, js: `var QSTASH_TOKEN="` + qsTok + `";`,
			note: "Publishes messages that QStash delivers to any URL, reads and edits schedules, queues and the signing keys.",
			src:  "https://upstash.com/docs/qstash/api/authentication"}),
		commerceCtx(p3{id: "upstash-qstash-signing-key", name: "Upstash QStash signing key", kind: Secret, sev: Medium,
			core: `sig_[A-Za-z0-9]{20,64}`, whole: true, check: b1Prefixed(4), ctx: []string{"qstash"}, ctx2: []string{"signing"},
			ex: qsSig, js: `var QSTASH_CURRENT_SIGNING_KEY="` + qsSig + `";`,
			note: "Signs QStash deliveries: whoever has it can forge requests the receiving endpoint accepts as coming from QStash.",
			src:  "https://upstash.com/docs/qstash/howto/signature"}),
		commerceCtx(p3{id: "atlassian-datacenter-pat", name: "Jira / Confluence / Bitbucket Data Center personal access token", kind: Secret, sev: Critical,
			core: `[A-Za-z0-9+/]{40,64}={0,2}`, whole: true,
			check: func(s string) bool {
				return tokenish(s) && !strings.HasPrefix(s, "ATATT") && !strings.HasPrefix(s, "ATCTT")
			},
			ctx: []string{"jira", "confluence", "bitbucket"}, ctx2: []string{"_pat", "pat_", "-pat", "pat-", "personal_access", "personalaccess", "personal-access"},
			ex: dcPat, js: `var JIRA_PAT="` + dcPat + `";`,
			note: "Bearer token on the self-hosted server as its user: issues, pages or repositories it can read (and write).",
			src:  "https://confluence.atlassian.com/enterprise/using-personal-access-tokens-1026032365.html"}),
		commerceCtx(p3{id: "splunk-observability-token", name: "Splunk Observability (SignalFx) access token", kind: Secret, sev: High,
			core: `[A-Za-z0-9_\-]{22}`, whole: true, check: tokenish,
			ctx: []string{"signalfx", "sfx_", "sfx-", "splunk_observability", "splunk-observability", "splunkobservability", "splunk_o11y", "x-sf-token"}, ctx2: keyWords,
			ex: sfxTok, js: `var SIGNALFX_ACCESS_TOKEN="` + sfxTok + `";`,
			note: "An org token ingests metrics and traces (pollutes dashboards and alerts); an API-scoped one reads the organization's data.",
			src:  "https://docs.splunk.com/observability/en/admin/authentication/authentication-tokens/org-tokens.html"}),
		commerceCtx(p3{id: "airbrake-project-key", name: "Airbrake project key", kind: Secret, sev: Low,
			core: `[0-9a-f]{32}`, whole: true, check: b1Rand, ctx: []string{"airbrake"}, ctx2: []string{"project_key", "projectkey", "project-key"},
			ex: abKey, js: `var AIRBRAKE_PROJECT_KEY="` + abKey + `";`,
			note: "Notifier key: sends errors and deploys into the project (noise and fake deploys); it does not read data.",
			src:  "https://docs.airbrake.io/docs/devops-tools/api/"}),
		commerceCtx(p3{id: "github-oauth-client-secret", name: "GitHub OAuth App / GitHub App client secret", kind: Secret, sev: High,
			core: `[0-9a-f]{40}`, whole: true, check: b1Rand, ctx: []string{"github", "gh_"}, ctx2: []string{"client_secret", "clientsecret", "client-secret"},
			ex: ghSecret, js: `var GITHUB_CLIENT_SECRET="` + ghSecret + `";`,
			note: "With the client ID: exchanges intercepted authorization codes for user tokens and checks, resets or revokes the app's tokens.",
			src:  "https://docs.github.com/en/rest/apps/oauth-applications"}),
	}
	keyed[1].NotMatch = []string{`var mailbox_token="` + fake(7569, 32, aB62) + `";`}

	out := []*Detector{
		hex, bu, luma, modal,
		{
			ID: "slack-workflow-webhook", Name: "Slack Workflow Builder webhook URL", Kind: Secret, Severity: High,
			Keywords: []string{"hooks.slack.com/triggers/", "hooks.slack.com/workflows/"}, Match: b1SlackWorkflow, Redact: [2]int{40, 4},
			CheckNote: "Starts the workflow with the variables it is sent: messages posted to the workflow's channels as the workflow, and any steps it runs.",
			Source:    "https://slack.com/help/articles/360041352714",
			Examples:  []Example{{JS: `fetch("` + slackWF + `",{method:"POST",body:JSON.stringify(v)})`, Want: slackWF}},
			NotMatch:  []string{"https://hooks.slack.com/triggers/T00000000/0000000000/xxxxxxxxxxxxxxxxxxxxxxxx"},
		},
		{
			ID: "mattermost-incoming-webhook", Name: "Mattermost incoming webhook URL", Kind: Secret, Severity: Medium,
			Keywords: []string{"/hooks/"}, Match: b1MattermostHook, Redact: [2]int{0, 4},
			CheckNote: "Posts to the hook's channel (and, if the server allows overrides, under any user name and icon): phishing inside the team.",
			Source:    "https://developers.mattermost.com/integrate/webhooks/incoming/",
			Examples:  []Example{{JS: `axios.post("` + mmHook + `",{text:msg})`, Want: mmHook}},
			NotMatch:  []string{"https://hooks.zapier.com/hooks/catch/1234567/abc12de/", "https://chat.example.com/hooks/xxx-generatedkey-xxx"},
		},
		(p3{id: "stripe-intent-client-secret", name: "Stripe PaymentIntent / SetupIntent client secret", kind: Review, sev: Low,
			kw: []string{"_secret_"}, core: `(?:pi|seti)_[A-Za-z0-9]{14,40}_secret_[A-Za-z0-9]{10,40}`,
			match: func(in Input) []Span { return regexSpans(b1IntentRe, in.Value) },
			ex:    intent, js: `stripe.confirmCardPayment("` + intent + `",{payment_method:pm})`, redact: [2]int{6, 4},
			note: "Completes or reads one payment from the frontend. Stripe says it should only reach that payment's customer: found in a bundle or log, it exposes that payment's status and amount.",
			src:  "https://docs.stripe.com/api/payment_intents/object#payment_intent_object-client_secret"}).build(),
		(p3{id: "fcm-legacy-server-key", name: "Firebase Cloud Messaging legacy server key", kind: Secret, sev: Low,
			kw: []string{"apa91b"}, core: `AAAA[A-Za-z0-9_\-]{7}:APA91b[A-Za-z0-9_\-]{134}`, check: func(s string) bool { return tokenish(s[18:]) },
			ex: fcm, js: `var h={Authorization:"key=` + fcm + `"};`, redact: [2]int{12, 4},
			note: "Sent push notifications to every user of the app through the legacy FCM HTTP API, which Google shut down in 2024: the key is dead there, but tells which Firebase project it was.",
			src:  "https://firebase.google.com/docs/cloud-messaging/migrate-v1"}).build(),
		{
			ID: "auth0-management-api-token", Name: "Auth0 Management API token", Kind: Secret, Severity: Critical,
			Keywords: []string{"eyj"}, Match: b1Auth0Mgmt, Redact: [2]int{10, 4},
			CheckNote: "Calls the tenant's Management API with the scopes it carries (read:users, update:users, create:clients …): users, applications and connections of the whole tenant, until it expires.",
			Source:    "https://auth0.com/docs/secure/tokens/access-tokens/management-api-access-tokens",
			Examples:  []Example{{JS: `var t="` + a0 + `";`, Want: a0}},
			NotMatch:  []string{a0Other},
		},
		{
			ID: "gpp-cpassword", Name: "Group Policy Preferences cpassword", Kind: Secret, Severity: Critical,
			Keywords: []string{"cpassword"}, CtxKeywords: true, Match: b1Cpassword, Redact: [2]int{4, 4},
			CheckNote: "AES-256 with the key Microsoft published in MS-GPPREF: anyone decrypts it offline. Usually a local administrator or service account password pushed to every machine in scope of the GPO.",
			Source:    "https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-gppref/2c15cbf0-f086-4c74-8b70-1f2fa45dd4be",
			Examples:  []Example{{JS: `var x='<Properties action="U" newName="" fullName="" description="" cpassword="` + cpass + `" changeLogon="0" userName="Administrator (built-in)"/>';`, Want: cpass}},
			NotMatch:  []string{`<Properties action="U" cpassword="" userName="Administrator (built-in)"/>`},
		},
		{
			ID: "windows-unattend-password", Name: "Windows unattend.xml password", Kind: Secret, Severity: Critical,
			Keywords: []string{"plaintext>"}, Match: b1Unattend, Redact: [2]int{2, 2},
			CheckNote: "AutoLogon / administrator / local account password from an answer file. PlainText=false only base64-encodes it (UTF-16 with the element name appended): not encrypted.",
			Source:    "https://learn.microsoft.com/en-us/windows-hardware/customize/desktop/unattend/microsoft-windows-shell-setup-autologon-password",
			Examples: []Example{
				{JS: "var u=`<AutoLogon><Password><Value>" + unPlain + "</Value><PlainText>true</PlainText></Password><Enabled>true</Enabled></AutoLogon>`;", Want: unPlain},
				{JS: "var u=`<UserAccounts><AdministratorPassword><Value>" + unEnc + "</Value><PlainText>false</PlainText></AdministratorPassword></UserAccounts>`;", Want: unEnc},
			},
			NotMatch: []string{"<Password><Value>*SENSITIVE*DATA*DELETED*</Value><PlainText>true</PlainText></Password>"},
		},
		{
			ID: "windows-command-password", Name: "Password on a Windows command line (schtasks /rp, net use)", Kind: Secret, Severity: High,
			Keywords: []string{"schtasks", "net use", "net.exe use"}, Match: b1WinCommand, Redact: [2]int{2, 2},
			CheckNote: "The account's password in a script: a scheduled task's run-as user, or the user of a mapped share.",
			Source:    "https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create",
			Examples: []Example{
				{JS: `var c='schtasks /create /tn Backup /tr C:\\backup.cmd /sc daily /ru CORP\\svc_backup /rp ` + schPw + `';`, Want: schPw},
				{JS: `var c='net use Z: \\\\fs01\\share ` + netPw + ` /user:CORP\\svc_files /persistent:no';`, Want: netPw},
			},
			NotMatch: []string{`schtasks /create /tn x /tr y /ru CORP\svc /rp *`, `net use Z: \\fs01\share /user:CORP\svc %PASSWORD%`, `net use Z: \\fs01\share`},
		},
		{
			ID: "ansible-vault-envelope", Name: "Ansible Vault encrypted value", Kind: Review, Severity: Medium,
			Keywords: []string{"$ansible_vault;"}, Match: b1Vault, Redact: [2]int{8, 4},
			CheckNote: "Encrypted, not a live secret: the vault password can be attacked offline (ansible2john, hashcat mode 16900). Check whether the vault password file is committed too.",
			Source:    "https://docs.ansible.com/ansible/latest/vault_guide/vault_using_encrypted_content.html",
			Examples:  []Example{{JS: "var v=`db_password: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  " + vaultLine + "\n  " + fake(7523, 80, aHex) + "\n`;", Want: vaultLine}},
			NotMatch:  []string{"$ANSIBLE_VAULT;1.1;AES256"},
		},
	}
	return append(out, keyed...)
}
