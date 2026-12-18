package detect

import (
	"regexp"
	"strings"
)

// Commerce, identity and cloud credentials without a prefix of their own
// (or with one shared by other providers): GoDaddy, Lemon Squeezy, WorkOS,
// the Razorpay key secret, legacy-format Azure keys, whole Google Cloud
// service-account JSON and key=value connection strings (ADO.NET, ODBC,
// JDBC). Formats come from each provider's documentation (Source). A
// value with no distinctive shape is only reported under a key, path or
// call that names the provider.

func init() {
	for _, d := range commerceDetectors() {
		Register(d)
	}
}

// commerceCtx: a p3 gated on a context word; the keyword gate passes on
// that word in the key, path or call, so it does not run on every string.
func commerceCtx(d p3) *Detector {
	det := d.build()
	det.Keywords = append(append([]string(nil), d.ctx...), d.kw...)
	det.CtxKeywords = true
	return det
}

// Companion values the providers' checks need.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		// GODADDY_KEY next to GODADDY_SECRET: the check sends both
		{"godaddy-api-secret", []string{"godaddy_key", "godaddy_api_key", "godaddy_apikey", "godaddykey", "godaddyapikey", "godaddy-key", "godaddy-api-key"}, `\b([A-Za-z0-9_]{12,64})\b`},
		// the key ID (rzp_live_/rzp_test_) is the Basic auth user
		{"razorpay-key-secret", nil, `\b(rzp_(?:live|test)_[A-Za-z0-9]{14})\b`},
		// the registry name is the admin user and the login server's label
		{"azure-container-registry-password", nil, `\b([a-z0-9]{5,50})\.azurecr\.io\b`},
		// the search service name is the endpoint's label
		{"azure-search-api-key", nil, `\b([a-z0-9][a-z0-9\-]{0,58}[a-z0-9])\.search\.windows\.net\b`},
	}...)
	return true
}()

var (
	gdSSORe = regexp.MustCompile(`sso-key\s+(?P<secret>[A-Za-z0-9_\-]{8,64}:[A-Za-z0-9_\-]{8,64})(?:$|[^A-Za-z0-9_\-])`)

	cosmosConnRe = regexp.MustCompile(`AccountEndpoint=https://([a-z0-9][a-z0-9\-]{1,48})\.documents\.azure\.(?:com|cn|us)(?::443)?/?;\s*AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)`)
	b64Key88Re   = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9+/]{86}==)\s*$`)
	funcURLRe    = regexp.MustCompile(`https://([a-z0-9][a-z0-9\-]{0,59})\.azurewebsites\.net/api/[^\s?"'#<>]*\?(?:[^\s"'#<>]*?&)?code=(?P<secret>[A-Za-z0-9_\-]{40,100}={0,2})`)
	funcKeyRe    = regexp.MustCompile(`^\s*(?P<secret>[A-Za-z0-9_\-]{40,100}={0,2})\s*$`)

	gcpSATypeRe = regexp.MustCompile(`\\?"type\\?"\s*:\s*\\?"service_account\\?"`)
	gcpSAKeyRe  = regexp.MustCompile(`\\?"private_key\\?"\s*:\s*\\?"(?P<secret>-----BEGIN [A-Z ]{0,20}PRIVATE KEY-----[^"]+?-----END [A-Z ]{0,20}PRIVATE KEY-----)`)
	gcpSAMailRe = regexp.MustCompile(`\\?"client_email\\?"\s*:\s*\\?"([^"\\\s]{1,200}@[^"\\\s]{1,200})`)
	gcpSAProjRe = regexp.MustCompile(`\\?"project_id\\?"\s*:\s*\\?"([^"\\\s]{1,100})`)
	gcpSAKidRe  = regexp.MustCompile(`\\?"private_key_id\\?"\s*:\s*\\?"([0-9a-f]{20,64})`)
	gcpSATokRe  = regexp.MustCompile(`\\?"token_uri\\?"\s*:\s*\\?"(https://[^"\\\s]{1,200})`)

	// a password key of a key=value connection string (ADO.NET, ODBC)
	connKVPassRe = regexp.MustCompile(`(?i)(?:^|[;"'\s{(])(password|pwd)\s*=\s*(\{(?:[^}]|\}\})*\}|"[^"\r\n]*"|'[^'\r\n]*'|[^;"'\r\n]*)`)
	jdbcRe       = regexp.MustCompile(`(?i)jdbc:([a-z0-9]+)(?::[a-z0-9]+)*:[^\s"'<>\x60]{4,1000}`)
	jdbcPassRe   = regexp.MustCompile(`(?i)[;?&:]password=([^;&\s"'<>\x60)]+)`)
	jdbcUserRe   = regexp.MustCompile(`(?i)[;?&:](?:user|username|user id|userid)=([^;&\s"'<>\x60)]+)`)
	jdbcOraRe    = regexp.MustCompile(`(?i)^jdbc:oracle:(?:thin|oci8?):([A-Za-z0-9_$#.\-]{1,64})/([^@\s"'<>/\x60]{3,128})@`)
	jdbcHostRe   = regexp.MustCompile(`//([A-Za-z0-9.\-]+)`)
)

func commerceDetectors() []*Detector {
	// ---- GoDaddy ----
	gdKey, gdSecret := fake(7300, 34, aB62), fake(7301, 22, aB62)
	gdSSO := &Detector{
		ID: "godaddy-api-key", Name: "GoDaddy API key and secret (sso-key)", Kind: Secret, Severity: Critical,
		Keywords: []string{"sso-key"},
		Match:    godaddySSO,
		Redact:   [2]int{4, 4},
		Source:   "https://developer.godaddy.com/docs/api-users/auth",
		Examples: []Example{{`fetch(u,{headers:{Authorization:"sso-key ` + gdKey + `:` + gdSecret + `"}})`, gdKey + ":" + gdSecret}},
		NotMatch: []string{`Authorization: sso-key ${GODADDY_KEY}:${GODADDY_SECRET}`, `sso-key <API_KEY>:<API_SECRET>`},
	}
	gdSecretDet := commerceCtx(p3{id: "godaddy-api-secret", name: "GoDaddy API secret (Classic Developer Key)", kind: Secret, sev: Critical,
		core: `[A-Za-z0-9_\-]{12,64}`, whole: true, ctx: []string{"godaddy"}, ctx2: []string{"secret"}, check: tokenish,
		ex: fake(7302, 22, aB62), not: []string{fake(7303, 22, aB62)},
		note: "The secret is used with the GoDaddy key (GODADDY_KEY) in Authorization: sso-key KEY:SECRET; together they control the account's domains and DNS.",
		src:  "https://developer.godaddy.com/docs/api-users/auth"})
	gdPAT := commerceCtx(p3{id: "godaddy-pat", name: "GoDaddy personal access token", kind: Secret, sev: Critical,
		core: `[A-Za-z0-9._\-]{20,1000}`, whole: true, ctx: []string{"godaddy"}, ctx2: []string{"pat", "token"}, check: tokenish,
		ex: fake(7304, 48, aB64U), not: []string{fake(7305, 48, aB64U)},
		note: "GoDaddy documents no prefix for PATs: this is reported only under a GoDaddy PAT/token name.",
		src:  "https://developer.godaddy.com/docs/api-users/auth"})

	// ---- Lemon Squeezy (API keys are JWTs; named by context only) ----
	lsJWT := makeJWT(`{"typ":"JWT","alg":"RS256"}`, `{"aud":"`+fake(7310, 40, aHex)+`","jti":"`+fake(7311, 80, aHex)+`","iat":1730000000,"nbf":1730000000,"exp":2045000000,"sub":"`+fake(7312, 7, "123456789")+`","scopes":[]}`)
	lemon := commerceCtx(p3{id: "lemonsqueezy-api-key", name: "Lemon Squeezy API key", kind: Secret, sev: High,
		core: `eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{16,}`, whole: true,
		ctx: []string{"lemonsqueezy", "lemon_squeezy", "lemon-squeezy", "lemon squeezy"}, check: jwtShaped, checkDrop: jwtDropReason,
		ex: lsJWT, redact: [2]int{10, 4},
		note: "A JWT named for Lemon Squeezy: the API key of a store (orders, customers, refunds, discounts). Valid for a year.",
		src:  "https://docs.lemonsqueezy.com/api/getting-started/requests"})
	lemon.Examples = append(lemon.Examples, Example{JS: `lemonSqueezySetup({apiKey:"` + lsJWT + `"});`, Want: lsJWT})

	// ---- WorkOS (sk_ shared with Stripe and others: named by context) ----
	woKey := "sk_test_" + fake(7320, 92, aB62)
	workos := commerceCtx(p3{id: "workos-api-key", name: "WorkOS API key", kind: Secret, sev: Critical,
		core: `sk_[A-Za-z0-9_\-]{16,200}={0,2}`, whole: true, ctx: []string{"workos"}, check: func(s string) bool { return tokenish(s[3:]) },
		ex: woKey, redact: [2]int{8, 4},
		note: "WorkOS API keys can make any API request of their environment: SSO connections, Directory Sync and user management of every customer organization.",
		src:  "https://workos.com/docs/reference/api-keys"})
	workos.Examples = append(workos.Examples, Example{JS: `const workos=new WorkOS("` + woKey + `");`, Want: woKey})
	workos.NotMatch = []string{`var stripe_key="sk_live_` + fake(7321, 99, aB62) + `";`}

	// ---- Clerk secret key (sk_live_/sk_test_ shared with Stripe: named by context) ----
	ckKey := "sk_live_" + fake(7322, 42, aB62)
	clerk := commerceCtx(p3{id: "clerk-secret-key", name: "Clerk secret key", kind: Secret, sev: Critical,
		core: `sk_(?:live|test)_[A-Za-z0-9]{20,100}`, whole: true, ctx: []string{"clerk"}, check: func(s string) bool { return tokenish(s[8:]) },
		ex: ckKey, redact: [2]int{12, 4},
		note: "Clerk secret keys call the Backend API: read and change every user, session and organization of the instance, and mint sign-in tokens.",
		src:  "https://clerk.com/docs/guides/development/clerk-environment-variables"})
	clerk.Examples = append(clerk.Examples, Example{JS: `CLERK_SECRET_KEY="` + ckKey + `"`, Want: ckKey})
	clerk.NotMatch = []string{`var stripe_key="sk_live_` + fake(7323, 99, aB62) + `";`}

	// ---- Razorpay key secret (pairs with the public key ID) ----
	rzSecret, rzID := fake(7330, 24, aB62), "rzp_live_"+fake(7331, 14, aB62)
	razor := commerceCtx(p3{id: "razorpay-key-secret", name: "Razorpay key secret", kind: Secret, sev: Critical,
		core: `[A-Za-z0-9]{20,40}`, whole: true, ctx: []string{"razorpay", "rzp"}, ctx2: []string{"secret"}, check: tokenish,
		ex: rzSecret, js: `var rzp=new Razorpay({key_id:"` + rzID + `",key_secret:"` + rzSecret + `"});`,
		not:  []string{rzSecret},
		note: "With the key ID (rzp_live_/rzp_test_) it authenticates every Razorpay API call: payments, refunds, payouts.",
		src:  "https://razorpay.com/docs/api/authentication/"})
	razor.Examples = append(razor.Examples, Example{JS: `var RAZORPAY_KEY_SECRET="` + rzSecret + `";`, Want: rzSecret})

	// ---- Azure legacy keys (no signature; the identifiable formats are
	// azure-identifiable-key's) ----
	batchKey := fake(7340, 86, aB64S) + "=="
	batch := commerceCtx(p3{id: "azure-batch-account-key", name: "Azure Batch account key", kind: Secret, sev: Critical,
		core: `[A-Za-z0-9+/]{86}==`, whole: true, ctx: []string{"batch"}, ctx2: []string{"key"}, check: notIdentifiable,
		ex: batchKey, redact: [2]int{4, 4},
		note: "Shared key of a Batch account: it creates pools, jobs and tasks (code execution on the account's nodes).",
		src:  "https://learn.microsoft.com/en-us/azure/batch/security-best-practices"})
	batch.Examples = append(batch.Examples, Example{JS: `var AZURE_BATCH_ACCESS_KEY="` + batchKey + `";`, Want: batchKey})

	acrPw := fake(7350, 32, aB64S)
	acr := commerceCtx(p3{id: "azure-container-registry-password", name: "Azure Container Registry admin password", kind: Secret, sev: High,
		core: `[A-Za-z0-9+/=]{32,52}`, whole: true, ctx: []string{"acr", "azurecr", "containerregistry", "container_registry"}, ctx2: []string{"password", "pwd", "passwd"},
		check: func(s string) bool { return tokenish(s) && notIdentifiable(s) },
		ex:    acrPw, redact: [2]int{4, 4},
		note: "The registry's admin user (its name) with this password has push and pull on every repository.",
		src:  "https://learn.microsoft.com/en-us/azure/container-registry/container-registry-authentication"})
	acr.Examples = append(acr.Examples, Example{JS: `var cfg={server:"acmeprod.azurecr.io",username:"acmeprod",acrPassword:"` + acrPw + `"};`, Want: acrPw})

	cosmosKey := fake(7360, 86, aB64S) + "=="
	cosmosKey2 := fake(7361, 86, aB64S) + "=="
	cosmos := &Detector{
		ID: "azure-cosmosdb-key", Name: "Azure Cosmos DB account key", Kind: Secret, Severity: Critical,
		Keywords: []string{"documents.azure", "cosmos"}, CtxKeywords: true,
		Match:  cosmosKeyMatch,
		Redact: [2]int{4, 4},
		Source: "https://learn.microsoft.com/en-us/azure/cosmos-db/database-security#primary-keys",
		Examples: []Example{
			{`var cs="AccountEndpoint=https://acme-orders.documents.azure.com:443/;AccountKey=` + cosmosKey + `;"`, cosmosKey},
			{`var COSMOS_KEY="` + cosmosKey2 + `";`, cosmosKey2},
		},
		NotMatch: []string{`var a="` + cosmosKey2 + `";`},
	}

	fnKey := fake(7370, 54, aB64U) + "=="
	fnKey2 := fake(7371, 43, aB64U) + "="
	functions := &Detector{
		ID: "azure-functions-key", Name: "Azure Functions access key", Kind: Secret, Severity: High,
		Keywords: []string{"azurewebsites.net", "functions-key", "functions_key", "functionskey", "function_key", "functionkey", "azurefunction", "azure_function"}, CtxKeywords: true,
		Match:     functionsKeyMatch,
		Redact:    [2]int{4, 4},
		CheckNote: "A function key runs one function; a host key runs every function of the app; the master key (_master) also reaches the runtime admin API.",
		Source:    "https://learn.microsoft.com/en-us/azure/azure-functions/function-keys-how-to",
		Examples: []Example{
			{`fetch("https://acme-api.azurewebsites.net/api/orders?code=` + fnKey + `")`, fnKey},
			{`fetch(u,{headers:{"x-functions-key":"` + fnKey2 + `"}})`, fnKey2},
		},
		NotMatch: []string{`fetch("https://acme-api.azurewebsites.net/api/orders?code=` + strings.Repeat("A", 40) + `")`},
	}

	searchKey := fake(7380, 52, aB62)
	search := commerceCtx(p3{id: "azure-search-api-key", name: "Azure AI Search API key (admin or query)", kind: Secret, sev: High,
		core: `[A-Za-z0-9]{52}|[0-9A-F]{32}`, whole: true,
		ctx:   []string{"azure_search", "azuresearch", "azure-search", "search_admin", "searchadmin", "search-admin", "search_service", "searchservice", "cognitive_search", "cognitivesearch", "ai_search", "aisearch"},
		check: func(s string) bool { return tokenish(s) && notIdentifiable(s) },
		ex:    searchKey, redact: [2]int{4, 4},
		note: "Admin keys read and write every index of the service; query keys read documents. Both look the same: check the service's Keys page.",
		src:  "https://learn.microsoft.com/en-us/azure/search/search-security-api-keys"})
	search.Examples = append(search.Examples, Example{JS: `var AZURE_SEARCH_ADMIN_KEY="` + searchKey + `";`, Want: searchKey})

	// ---- Google Cloud service-account key file ----
	saPEM := "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC" + fake(7390, 64, aB64S) + "\\n" + fake(7391, 64, aB64S) + "\\n" + fake(7392, 40, aB64S) + "==\\n-----END PRIVATE KEY-----"
	saJSON := `{"type":"service_account","project_id":"acme-ingest-` + fake(7393, 4, "0123456789") + `","private_key_id":"` + fake(7394, 40, aHex) +
		`","private_key":"` + saPEM + `\\n","client_email":"ingest@acme-ingest-` + fake(7393, 4, "0123456789") + `.iam.gserviceaccount.com","client_id":"1` + fake(7395, 20, "0123456789") +
		`","token_uri":"https://oauth2.googleapis.com/token"}`
	gcpSA := &Detector{
		ID: "gcp-service-account", Name: "Google Cloud service-account key (JSON)", Kind: Secret, Severity: Critical,
		Match:    gcpServiceAccount,
		Keywords: []string{"service_account"}, // the matcher needs it in the text
		Redact:   [2]int{36, 0},
		Source:   "https://cloud.google.com/iam/docs/keys-create-delete",
		Examples: []Example{{`var creds='` + strings.ReplaceAll(saJSON, `\`, `\\`) + `';`, saPEM}},
		NotMatch: []string{`{"type":"authorized_user","client_id":"x","client_secret":"y","refresh_token":"z"}`},
	}

	// ---- key=value connection strings ----
	adoPw, odbcPw, jdbcPw, oraPw := fake(7396, 20, aB62), fake(7397, 18, aB62), fake(7398, 20, aB62), fake(7399, 16, aB62)
	connKV := &Detector{
		ID: "connection-string-keyvalue", Name: "Connection string with password (ADO.NET / ODBC)", Kind: Secret, Severity: Critical,
		Keywords: []string{"password", "pwd"},
		Match:    connKeyValue,
		Redact:   [2]int{2, 2},
		Source:   "https://learn.microsoft.com/en-us/dotnet/framework/data/adonet/connection-string-syntax",
		Examples: []Example{
			{`var cs="Server=tcp:acme-sql.database.windows.net,1433;Initial Catalog=orders;User ID=appsvc;Password=` + adoPw + `;Encrypt=True;"`, adoPw},
			{`var cs="Driver={ODBC Driver 18 for SQL Server};Server=db01.acme.internal;Database=crm;UID=report;PWD={` + odbcPw + `};"`, odbcPw},
		},
		NotMatch: []string{
			`var cs="Server=myServerAddress;Database=myDataBase;User Id=myUsername;Password=myPassword;"`,
			`var cs="Server=db;User Id=sa;Password=${DB_PASSWORD};"`,
			`var cs="Data Source=db;User ID=sa;Password={0};"`,
			`fetch("https://acme.io/login?user=a&password=` + adoPw + `")`,
		},
	}
	jdbc := &Detector{
		ID: "connection-string-jdbc", Name: "JDBC URL with password", Kind: Secret, Severity: Critical,
		Keywords: []string{"jdbc:"},
		Match:    jdbcMatch,
		Redact:   [2]int{2, 2},
		Source:   "https://learn.microsoft.com/en-us/sql/connect/jdbc/building-the-connection-url",
		Examples: []Example{
			{`var u="jdbc:sqlserver://db01.acme.internal:1433;databaseName=orders;user=appsvc;password=` + jdbcPw + `;encrypt=true"`, jdbcPw},
			{`var u="jdbc:oracle:thin:scott/` + oraPw + `@//ora.acme.internal:1521/ORCL"`, oraPw},
		},
		NotMatch: []string{`var u="jdbc:postgresql://db/app?user=app&password=${PGPASSWORD}"`, `var u="jdbc:mysql://db/app?user=root&password=password"`},
	}

	return []*Detector{gdSSO, gdSecretDet, gdPAT, lemon, workos, clerk, razor, batch, acr, cosmos, functions, search, gcpSA, connKV, jdbc}
}

// jwtShaped: a JWT whose header and claims decode.
func jwtShaped(s string) bool {
	_, _, ok := JWTParts(s)
	return ok
}

// notIdentifiable: not a checksum-valid identifiable Azure key (reported
// by azure-identifiable-key with its service).
func notIdentifiable(s string) bool {
	_, ok := azureIdentifiable(s)
	return !ok
}

// godaddySSO: Authorization: sso-key KEY:SECRET. Both parts must look
// generated, so templates and documentation placeholders do not fire.
func godaddySSO(in Input) []Span {
	if !strings.Contains(in.Lower(), "sso-key") {
		return nil
	}
	var out []Span
	for _, sp := range regexSpans(gdSSORe, in.Value) {
		k, s, _ := strings.Cut(sp.Secret, ":")
		if !tokenish(k) || !tokenish(s) {
			continue
		}
		sp.Extra = map[string]string{"key": k}
		out = append(out, sp)
	}
	return out
}

var (
	cosmosCtx  = []string{"cosmos"}
	cosmosCtx2 = []string{"key"}
)

// cosmosKeyMatch: AccountEndpoint=https://ACCOUNT.documents.azure.com…;
// AccountKey=KEY, or an 88-character key under a Cosmos key name.
func cosmosKeyMatch(in Input) []Span {
	var out []Span
	if strings.Contains(in.Value, "AccountEndpoint=") {
		for _, m := range cosmosConnRe.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[4]:m[5]]
			if !notIdentifiable(v) {
				continue
			}
			out = append(out, Span{Start: m[4], End: m[5], Secret: v, Extra: map[string]string{"account": in.Value[m[2]:m[3]]}})
		}
		return out
	}
	if !ctxHas(in, cosmosCtx, cosmosCtx2) {
		return nil
	}
	for _, sp := range regexSpans(b64Key88Re, in.Value) {
		if notIdentifiable(sp.Secret) {
			out = append(out, sp)
		}
	}
	return out
}

var functionsCtx = []string{"functions-key", "functions_key", "functionskey", "function_key", "functionkey", "azurefunction", "azure_function"}

// functionsKeyMatch: the code= parameter of a function URL on
// azurewebsites.net, or a key under an x-functions-key style name.
func functionsKeyMatch(in Input) []Span {
	var out []Span
	if strings.Contains(in.Value, ".azurewebsites.net/api/") {
		for _, m := range funcURLRe.FindAllStringSubmatchIndex(in.Value, -1) {
			v := in.Value[m[4]:m[5]]
			if !tokenish(strings.TrimRight(v, "=")) || !notIdentifiable(v) {
				continue
			}
			out = append(out, Span{Start: m[4], End: m[5], Secret: v, Extra: map[string]string{"app": in.Value[m[2]:m[3]]}})
		}
		return out
	}
	if !ctxHas(in, functionsCtx, nil) {
		return nil
	}
	for _, sp := range regexSpans(funcKeyRe, in.Value) {
		if tokenish(strings.TrimRight(sp.Secret, "=")) && notIdentifiable(sp.Secret) {
			out = append(out, sp)
		}
	}
	return out
}

// gcpServiceAccount: a service-account key file ("type":
// "service_account") held in one string or text: a JSON file read as
// text, an environment variable or a JS string holding the JSON. The
// credential is the private key; the finding names the account and
// project. (A key file parsed as an object literal yields one string per
// member; those are seen by private-key only.)
func gcpServiceAccount(in Input) []Span {
	if !strings.Contains(in.Value, "service_account") {
		return nil
	}
	var out []Span
	for _, tm := range gcpSATypeRe.FindAllStringIndex(in.Value, -1) {
		lo, hi := max(tm[0]-12000, 0), min(tm[1]+12000, len(in.Value))
		win := in.Value[lo:hi]
		at := tm[0] - lo
		km := nearest(gcpSAKeyRe, win, at)
		mm := nearest(gcpSAMailRe, win, at)
		if km == nil || mm == nil {
			continue
		}
		if !pemBodyReal(win[km[2]:km[3]]) {
			continue
		}
		sp := Span{Start: lo + km[2], End: lo + km[3], Secret: win[km[2]:km[3]], Extra: map[string]string{"client_email": win[mm[2]:mm[3]]}}
		if pm := nearest(gcpSAProjRe, win, at); pm != nil {
			sp.Extra["project_id"] = win[pm[2]:pm[3]]
		}
		if im := nearest(gcpSAKidRe, win, at); im != nil {
			sp.Extra["private_key_id"] = win[im[2]:im[3]]
		}
		if tu := nearest(gcpSATokRe, win, at); tu != nil {
			sp.Extra["token_uri"] = win[tu[2]:tu[3]]
		}
		dup := false
		for _, o := range out {
			dup = dup || o.Start == sp.Start
		}
		if !dup {
			out = append(out, sp)
		}
	}
	return out
}

// pemBodyReal: the PEM between its armour lines is base64 of a real key
// (at least 200 characters once escaped line breaks are removed), not a
// placeholder such as "..." or a concatenated variable.
func pemBodyReal(pem string) bool {
	i := strings.Index(pem, "-----BEGIN")
	if i < 0 {
		return false
	}
	body := pem[i+10:]
	if j := strings.Index(body, "-----"); j >= 0 {
		body = body[j+5:]
	}
	if j := strings.Index(body, "-----END"); j >= 0 {
		body = body[:j]
	}
	n := 0
	for k := 0; k < len(body); k++ {
		c := body[k]
		switch {
		case c == '\\' && k+1 < len(body) && (body[k+1] == 'n' || body[k+1] == 'r'):
			k++
		case c == '\\', c == '\n', c == '\r', c == ' ', c == '\t':
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/', c == '=':
			n++
		default:
			return false
		}
	}
	return n >= 200
}

// nearest returns the submatch indexes of re's match closest to at.
func nearest(re *regexp.Regexp, s string, at int) []int {
	var best []int
	bd := -1
	for _, m := range re.FindAllStringSubmatchIndex(s, -1) {
		d := m[0] - at
		if d < 0 {
			d = -d
		}
		if bd < 0 || d < bd {
			best, bd = m, d
		}
	}
	return best
}

// connection string keys that name the server (one is required)
var connHostKeys = map[string]bool{
	"server": true, "data source": true, "datasource": true, "host": true, "hostname": true,
	"address": true, "addr": true, "network address": true, "dsn": true, "driver": true, "dbq": true,
}

// connKeyValue: Password=/Pwd= in an ADO.NET or ODBC connection string,
// "key=value;" pairs that also name the server. The value may be quoted
// or, in ODBC, braced.
func connKeyValue(in Input) []Span {
	low := in.Lower()
	if !strings.Contains(low, "=") || strings.Contains(low, "jdbc:") {
		return nil
	}
	var out []Span
	for _, m := range connKVPassRe.FindAllStringSubmatchIndex(in.Value, -1) {
		vs, ve := m[4], m[5]
		raw := in.Value[vs:ve]
		pw := strings.TrimSpace(raw)
		if len(pw) >= 2 && (pw[0] == '{' && pw[len(pw)-1] == '}' || pw[0] == '"' && pw[len(pw)-1] == '"' || pw[0] == '\'' && pw[len(pw)-1] == '\'') {
			pw = pw[1 : len(pw)-1]
		}
		quoted := pw != strings.TrimSpace(raw)
		if !quoted {
			// libpq-style "password=x port=5432" or code ("password, port=p")
			// is not this form: an unquoted value ends at a space before
			// another key, and a comma-separated tail is an argument list.
			if k := strings.IndexAny(pw, " \t"); k >= 0 && strings.Contains(pw[k:], "=") {
				pw = pw[:k]
			}
			pw = strings.TrimRight(pw, ",")
		}
		if len(pw) < 3 || connPlaceholder(pw) || connIdent(pw) {
			continue
		}
		seg := connSegment(in.Value, m[2], ve)
		if !strings.Contains(seg, ";") {
			continue // ADO.NET and ODBC separate keys with ';'
		}
		keys := connKeys(seg)
		host := ""
		for k, v := range keys {
			if connHostKeys[k] && k != "driver" {
				host = v
			}
		}
		_, hasDriver := keys["driver"]
		if host == "" && !hasDriver {
			continue
		}
		st := strings.Index(in.Value[vs:ve], pw)
		if st < 0 {
			continue
		}
		sp := Span{Start: vs + st, End: vs + st + len(pw), Secret: pw, Extra: map[string]string{"host": host}}
		for _, uk := range []string{"user id", "userid", "uid", "user", "username"} {
			if u := keys[uk]; u != "" {
				sp.Extra["user"] = u
				break
			}
		}
		for _, dk := range []string{"initial catalog", "database", "dbname"} {
			if d := keys[dk]; d != "" {
				sp.Extra["database"] = d
				break
			}
		}
		form := "ado.net"
		if hasDriver || keys["dsn"] != "" || keys["uid"] != "" || keys["pwd"] != "" {
			form = "odbc"
		}
		sp.Extra["form"] = form
		out = append(out, sp)
	}
	return out
}

// connSegment: the connection string around a match, up to a quote or a
// line break on either side.
func connSegment(v string, s, e int) string {
	lo := s
	for lo > 0 && s-lo < 1024 && v[lo-1] != '\n' && v[lo-1] != '"' && v[lo-1] != '\'' && v[lo-1] != '`' {
		lo--
	}
	hi := e
	for hi < len(v) && hi-e < 1024 && v[hi] != '\n' && v[hi] != '"' && v[hi] != '\'' && v[hi] != '`' {
		hi++
	}
	return v[lo:hi]
}

// connKeys parses "key=value;" pairs (lower-case keys).
func connKeys(seg string) map[string]string {
	out := map[string]string{}
	depth := 0
	start := 0
	add := func(p string) {
		k, v, ok := strings.Cut(p, "=")
		if !ok {
			return
		}
		k = strings.ToLower(strings.TrimSpace(k))
		if i := strings.LastIndexAny(k, " \t"); i >= 0 && !connHostKeys[k] && k != "user id" && k != "initial catalog" {
			k = k[i+1:] // "export DB=Server": keep the last word
		}
		out[k] = strings.Trim(strings.TrimSpace(v), "{}")
	}
	for i := 0; i < len(seg); i++ {
		switch seg[i] {
		case '{':
			depth++
		case '}':
			if depth > 0 {
				depth--
			}
		case ';':
			if depth == 0 {
				add(seg[start:i])
				start = i + 1
			}
		}
	}
	add(seg[start:])
	return out
}

// connPlaceholder: a template, a reference or a documentation value.
func connPlaceholder(pw string) bool {
	if isPlaceholderPassword(pw) || NotLiteral(pw) {
		return true
	}
	if strings.ContainsAny(pw[:1], "$%@{[") || strings.Trim(pw, "*x.") == "" {
		return true // $VAR, %VAR%, @param, {0}, ****
	}
	l := strings.NewReplacer("0", "o", "@", "a", "$", "s", "1", "i").Replace(strings.ToLower(pw))
	// myPassword, Passw0rd, LDAP_Password: the word is the value
	return strings.HasPrefix(l, "my") && strings.Contains(l, "pass") || strings.Contains(l, "password") || strings.Contains(l, "passwd")
}

// jdbcMatch: password= in a JDBC URL's properties (SQL Server
// ";password=", PostgreSQL/MySQL "?password="/"&password=") and the
// Oracle thin form user/password@. The userinfo form (//user:pass@) is
// connection-string's.
func jdbcMatch(in Input) []Span {
	var out []Span
	for _, m := range jdbcRe.FindAllStringSubmatchIndex(in.Value, -1) {
		u := in.Value[m[0]:m[1]]
		extra := map[string]string{"subprotocol": strings.ToLower(in.Value[m[2]:m[3]])}
		if h := jdbcHostRe.FindStringSubmatch(u); h != nil {
			extra["host"] = h[1]
		}
		if o := jdbcOraRe.FindStringSubmatchIndex(u); o != nil {
			pw := u[o[4]:o[5]]
			if !connPlaceholder(pw) {
				ex := map[string]string{"subprotocol": "oracle", "user": u[o[2]:o[3]]}
				if h := jdbcHostRe.FindStringSubmatch(u[o[5]:]); h != nil {
					ex["host"] = h[1]
				}
				out = append(out, Span{Start: m[0] + o[4], End: m[0] + o[5], Secret: pw, Extra: ex})
			}
			continue
		}
		pm := jdbcPassRe.FindStringSubmatchIndex(u)
		if pm == nil {
			continue
		}
		pw := u[pm[2]:pm[3]]
		if len(pw) < 3 || connPlaceholder(pw) || connIdent(pw) {
			continue
		}
		if um := jdbcUserRe.FindStringSubmatch(u); um != nil {
			extra["user"] = um[1]
		}
		out = append(out, Span{Start: m[0] + pm[2], End: m[0] + pm[3], Secret: pw, Extra: extra})
	}
	return out
}

// connIdent: a value that is a program identifier or literal (None, nil,
// password, os.Getenv), not a password.
func connIdent(s string) bool {
	switch strings.ToLower(s) {
	case "none", "null", "nil", "undefined", "true", "false", "password", "passwd", "pass", "pwd", "secret":
		return true
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == '_' || c == '.' || c >= '0' && c <= '9' && i > 0) {
			return false
		}
	}
	// letters, digits, dots, underscores only: an identifier when it has a dot
	// or underscore or no digit (os.environ, db_pass, password)
	return strings.ContainsAny(s, "._") || !strings.ContainsAny(s, "0123456789")
}
