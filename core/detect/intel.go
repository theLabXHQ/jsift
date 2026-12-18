package detect

import (
	"net"
	"regexp"
	"strconv"
	"strings"
)

// Recon intelligence (kind "intel", reported at info; --kinds and
// --min-severity leave it out): not credentials, but what an assessment
// looks for next.
// Cloud buckets to test for public listing or writes, Firebase databases
// to read, internal hosts and private addresses that map the network,
// AWS ARNs and account IDs, wallet addresses and e-mail addresses.

// Intel is the kind of recon findings.
const Intel Kind = "intel"

var (
	bucketRe   = regexp.MustCompile(`(?i)(?:\b[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]\.s3(?:[.\-](?:dualstack\.)?[a-z0-9\-]+)?\.amazonaws\.com(?:\.cn)?\b|\bs3(?:[.\-][a-z0-9\-]+)?\.amazonaws\.com(?:\.cn)?/[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]\b|\bs3://[a-z0-9][a-z0-9.\-]{1,61}[a-z0-9]\b|\bgs://[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]\b|\bstorage\.(?:googleapis|cloud\.google)\.com/[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]\b|\b[a-z0-9][a-z0-9._\-]{1,61}[a-z0-9]\.storage\.googleapis\.com\b|\b[a-z0-9]{3,24}\.(?:blob|dfs|file)\.core\.windows\.net(?:/[a-z0-9][a-z0-9\-]{2,62})?\b|\b[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]\.[a-z]{3}[0-9]\.(?:cdn\.)?digitaloceanspaces\.com\b|\b[a-z0-9][a-z0-9\-]{1,61}[a-z0-9]\.r2\.(?:cloudflarestorage\.com|dev)\b|\b[a-z0-9\-]+\.oss-[a-z0-9\-]+\.aliyuncs\.com\b)`)
	firebaseRe = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9\-]{2,62}(?:\.firebaseio\.com|-default-rtdb\.[a-z0-9\-]+\.firebasedatabase\.app|\.firebasedatabase\.app|\.appspot\.com|\.firebasestorage\.app)\b`)
	privIPRe   = regexp.MustCompile(`(?:^|[^\d.])((?:10|127|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7]))(?:\.\d{1,3}){1,3})(?::\d{2,5})?(?:[^\d.]|$)`)
	intHostRe  = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+(?:internal|corp|intranet|lan|localdomain|private|home\.arpa|svc\.cluster\.local|svc|cluster\.local|consul|ec2\.internal|compute\.internal)\b`)
	arnRe      = regexp.MustCompile(`\barn:aws(?:-cn|-us-gov|-iso[a-z\-]*)?:[a-z0-9\-]+:[a-z0-9\-]*:(\d{12}):[A-Za-z0-9_/:.+=,@*\-]{1,256}`)
	ethAddrRe  = regexp.MustCompile(`\b0x[a-fA-F0-9]{40}\b`)
	emailRe    = regexp.MustCompile(`\b[A-Za-z0-9][A-Za-z0-9._%+\-]{0,63}@[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9\-]{0,62}[A-Za-z0-9])?)*\.[A-Za-z]{2,24}\b`)
)

func intelSpans(re *regexp.Regexp, group int, keep func(string) bool) func(Input) []Span {
	return func(in Input) []Span {
		var out []Span
		for _, m := range re.FindAllStringSubmatchIndex(in.Value, -1) {
			st, en := m[0], m[1]
			if group > 0 && m[2*group] >= 0 {
				st, en = m[2*group], m[2*group+1]
			}
			v := in.Value[st:en]
			if keep != nil && !keep(v) {
				continue
			}
			out = append(out, Span{Start: st, End: en, Secret: v})
		}
		return out
	}
}

// emailSpans runs emailRe only around each "@": a local part is at most
// 64 characters, so the window starts 66 before it (two characters of
// context keep the word boundary right), and ends 260 after. Running the
// regex over whole files tried every position and was among the costliest
// intel steps.
func emailSpans(v string) []Span {
	var out []Span
	last := -1 // end of the previous kept match
	for from := 0; from < len(v); {
		j := strings.IndexByte(v[from:], '@')
		if j < 0 {
			break
		}
		at := from + j
		from = at + 1
		if !mailAround(v, at) {
			continue // "@param", "@babel/core", "a @ b": no address can hold this "@"
		}
		lo, hi := max(0, at-66), min(len(v), at+260)
		for _, m := range emailRe.FindAllStringIndex(v[lo:hi], -1) {
			st, en := lo+m[0], lo+m[1]
			if st > at || en <= at || st < last {
				continue // another "@"'s match, or one already kept
			}
			if mv := v[st:en]; realMail(mv) {
				out = append(out, Span{Start: st, End: en, Secret: mv})
			}
			last = en
		}
	}
	return out
}

// mailAround reports whether an address could contain the "@" at at:
// emailRe needs a local-part character before it, a letter or digit after
// it, and a dot in the domain that follows. It never rejects what the
// regex would accept, and it turns away most of the "@" in code (JSDoc
// tags, decorators, scoped package names) before the regex runs.
func mailAround(v string, at int) bool {
	if at == 0 || at+1 >= len(v) || !mailLocal(v[at-1]) || !alnumByte(v[at+1]) {
		return false
	}
	for i := at + 1; i < len(v) && i < at+260; i++ {
		c := v[i]
		if c == '.' {
			return true
		}
		if !alnumByte(c) && c != '-' {
			return false
		}
	}
	return false
}

func alnumByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}

func mailLocal(c byte) bool {
	return alnumByte(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-'
}

// placeholderHost: documentation names, not anyone's infrastructure.
func placeholderHost(v string) bool {
	l := strings.ToLower(v)
	for _, w := range []string{"example", "placeholder", ".invalid", "dummy", "your-", "yourbucket", "my-bucket", "mybucket", "bucket-name", "bucketname", "<", "{", "xxx", "foo", "test-bucket", "sample"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func privateIP(v string) bool {
	host := v
	if i := strings.IndexByte(v, ':'); i >= 0 {
		host = v[:i]
	}
	ip := net.ParseIP(host)
	if ip == nil || strings.Count(host, ".") != 3 {
		return false
	}
	switch host {
	case "127.0.0.1", "10.0.0.0", "192.168.0.0", "172.16.0.0", "169.254.169.254":
		return host == "169.254.169.254" // the metadata service is worth knowing; loopback is not
	}
	return !strings.HasPrefix(host, "127.")
}

func btcAddress(v string) bool {
	p, ok := b58check(v, b58Bitcoin)
	return ok && len(p) == 21 && (p[0] == 0x00 || p[0] == 0x05)
}

func tronAddress(v string) bool {
	p, ok := b58check(v, b58Bitcoin)
	return ok && len(p) == 21 && p[0] == 0x41
}

func segwitAddress(v string) bool {
	hrp, data, ok := bech32Data(v)
	return ok && (hrp == "bc" || hrp == "ltc" || hrp == "tb") && len(data) >= 20
}

// ethAddress: skip zero, repeated and counting addresses (0x000…dead,
// 0x1111…, contract placeholders).
func ethAddress(v string) bool {
	h := strings.ToLower(v[2:])
	if strings.Count(h, "0") > 20 || strings.Trim(h, string(h[0])) == "" {
		return false
	}
	return Entropy(h) >= 3.0
}

var noiseMail = regexp.MustCompile(`(?i)@(?:example(?:\.[a-z]{2,})+|[a-z0-9.\-]+\.(?:invalid|example)|test\.com|domain\.(?:com|tld)|email\.com|mail\.com|sentry\.io|users\.noreply\.github\.com|noreply\.github\.com|localhost)$|^(?:noreply|no-reply|donotreply|user|username|name|email|you|your\.?name|john\.?doe|jane\.?doe|foo|bar|test|admin)@|\.(?:png|jpe?g|gif|svg|webp|js|css|map|ts|json)$|^[0-9a-f]{20,}@`)

var (
	btcWordRe    = regexp.MustCompile(`^[13][a-km-zA-HJ-NP-Z1-9]{25,34}$`)
	bech32WordRe = regexp.MustCompile(`(?i)^(?:bc|ltc|tb)1[ac-hj-np-z02-9]{11,71}$`)
	tronWordRe   = regexp.MustCompile(`^T[1-9A-HJ-NP-Za-km-z]{33}$`)
)

// walletWords finds Bitcoin, SegWit and Tron addresses in one pass. Their
// patterns are whole \b-bounded words, so only words of a fitting length
// are tested; a keyword gate cannot help here ("1", "3" and "t" are in
// nearly every string, and the gate's windows then cover all of it).
func walletWords(v string) []Span {
	var out []Span
	isWord := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_'
	}
	for i := 0; i < len(v); {
		if !isWord(v[i]) {
			i++
			continue
		}
		j := i
		for j < len(v) && isWord(v[j]) {
			j++
		}
		if n := j - i; n >= 14 && n <= 76 {
			w := v[i:j]
			switch c := w[0]; {
			case (c == '1' || c == '3') && n <= 35 && btcWordRe.MatchString(w) && btcAddress(w),
				(c == 'b' || c == 'B' || c == 'l' || c == 'L' || c == 't' || c == 'T') && bech32WordRe.MatchString(w) && segwitAddress(w),
				c == 'T' && n == 34 && tronWordRe.MatchString(w) && tronAddress(w):
				out = append(out, Span{Start: i, End: j, Secret: w})
			}
		}
		i = j
	}
	return out
}

func realMail(v string) bool { return !noiseMail.MatchString(v) && !strings.Contains(v, "..") }

// internalHost: the match is a host and not a property access. Several of
// the suffixes that name an internal network - private, svc, lan, corp -
// are ordinary words a program uses as a property name, and minified code
// names its variables with one letter, so H.private, i.private and
// n.private were all reported as internal hosts. A label of one character
// is that case: a host's labels are words, and a single letter before the
// suffix is a minifier's variable.
func internalHost(v string) bool {
	if placeholderHost(v) || strings.Count(v, ".") < 1 {
		return false
	}
	for _, label := range strings.Split(v, ".") {
		if len(label) < 2 {
			return false
		}
	}
	return true
}

func init() {
	Register(
		&Detector{
			ID: "cloud-storage-bucket", Source: "https://docs.aws.amazon.com/AmazonS3/latest/userguide/access-bucket-intro.html", Name: "Cloud storage bucket", Kind: Intel, Severity: Info,
			Keywords: []string{"amazonaws.com", "s3://", "gs://", "storage.googleapis", "storage.cloud.google", "core.windows.net", "digitaloceanspaces", "r2.cloudflarestorage", "r2.dev", "aliyuncs.com"},
			Match: intelSpans(bucketRe, 0, func(v string) bool {
				return !placeholderHost(v) && !strings.Contains(strings.ToLower(v), "s3.amazonaws.com/doc")
			}),
			CheckNote: "Test it unauthenticated: aws s3 ls s3://<bucket> --no-sign-request (listing), a PUT of a harmless object (write), " +
				"and for GCS/Azure the public list URL. Bucket names also reveal environments and naming schemes.",
			Examples: []Example{{`var u="https://acme-prod-uploads.s3.eu-west-1.amazonaws.com/avatars/1.png"`, "acme-prod-uploads.s3.eu-west-1.amazonaws.com"},
				{`const backup="gs://acme-db-backups/2024/"`, "gs://acme-db-backups"}},
			NotMatch: []string{"https://my-bucket.s3.amazonaws.com/key"},
		},
		&Detector{
			ID: "firebase-database", Source: "https://firebase.google.com/docs/database/security", Name: "Firebase database or storage bucket", Kind: Intel, Severity: Info,
			Keywords:  []string{"firebaseio.com", "firebasedatabase.app", "appspot.com", "firebasestorage.app"},
			Match:     intelSpans(firebaseRe, 0, func(v string) bool { return !placeholderHost(v) && !strings.HasPrefix(strings.ToLower(v), "www.") }),
			CheckNote: "Read https://<db>.firebaseio.com/.json without auth and list the storage bucket: open rules are a common data leak.",
			Examples:  []Example{{`const c={databaseURL:"https://acme-shop-7f3a1.firebaseio.com"}`, "acme-shop-7f3a1.firebaseio.com"}},
			NotMatch:  []string{"https://your-project.firebaseio.com"},
		},
		&Detector{
			ID: "internal-address", Source: "https://www.rfc-editor.org/rfc/rfc1918", Name: "Private IP address or internal host", Kind: Intel, Severity: Info,
			Keywords: []string{"10.", "192.168.", "172.", "169.254.", "100.", ".internal", ".corp", ".intranet", ".lan", ".localdomain", ".private", ".svc", ".cluster.local", ".consul", "home.arpa"},
			Match: func(in Input) []Span {
				out := intelSpans(privIPRe, 1, privateIP)(in)
				return append(out, intelSpans(intHostRe, 0, internalHost)(in)...)
			},
			CheckNote: "Internal addressing: a map of hosts to aim at once inside, or through SSRF.",
			Refine:    internalAddressRefine,
			Examples:  []Example{{`const api="http://10.20.4.17:8080/v1"`, "10.20.4.17"}, {`const db="pg-main.prod.internal"`, "pg-main.prod.internal"}},
			NotMatch:  []string{"version 10.2", "127.0.0.1"},
		},
		&Detector{
			ID: "aws-arn", Source: "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html", Name: "AWS ARN (with account ID)", Kind: Intel, Severity: Info,
			Keywords: []string{"arn:aws"},
			Match: intelSpans(arnRe, 0, func(v string) bool {
				return !strings.Contains(v, ":123456789012:") && !strings.Contains(v, ":000000000000:")
			}),
			CheckNote: "Account IDs and role names feed role-assumption attempts (sts:AssumeRole on misconfigured trust policies) and resource enumeration.",
			Examples:  []Example{{`roleArn: "arn:aws:iam::418295710364:role/ci-deployer"`, "arn:aws:iam::418295710364:role/ci-deployer"}},
			NotMatch:  []string{"arn:aws:iam::123456789012:role/x"},
		},
		&Detector{
			ID: "crypto-wallet-address", Source: "https://github.com/bitcoin/bips/blob/master/bip-0173.mediawiki", Name: "Cryptocurrency wallet address", Kind: Intel, Severity: Info,
			Match: func(in Input) []Span {
				out := walletWords(in.Value)
				if strings.Contains(in.Value, "0x") && (in.Key != "" && walletName.MatchString(in.Key)) {
					out = append(out, intelSpans(ethAddrRe, 0, ethAddress)(in)...)
				}
				return out
			},
			CheckNote: "A public address (receiving money, not spending it): ties the code to a wallet whose history is public on chain.",
			Examples:  []Example{{`donate: "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"`, "bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq"}, {`const wallet="0x8ba1f109551bD432803012645Ac136ddd64DBA72"`, "0x8ba1f109551bD432803012645Ac136ddd64DBA72"}},
		},
		&Detector{
			ID: "api-endpoint", Source: "https://github.com/BishopFox/jsluice", Name: "API endpoint", Kind: Intel, Severity: Info,
			Match:     apiEndpoint,
			CheckNote: "Attack surface from the client: try the endpoint without the session, with another user's IDs (IDOR), other HTTP methods and the paths next to it.",
			Examples: []Example{{`fetch("/api/v2/admin/users?role=all")`, "/api/v2/admin/users?role=all"},
				{`const cfg={apiBaseUrl:"https://staging-api.acme-corp.io/v1"}`, "https://staging-api.acme-corp.io/v1"},
				{`const routes=[{path:"/admin/impersonate",component:X}]`, "/admin/impersonate"}},
			NotMatch: []string{"https://fonts.googleapis.com/css?family=Roboto"},
		},
		&Detector{
			// Matched over the whole script by core/scan (bundle.Routes), not
			// per string: a route is a key or list entry of a manifest. The
			// keyword only keeps the per-string pass from running it.
			ID: "app-route", Source: "https://nextjs.org/docs/pages/building-your-application/routing", Name: "Application route (build manifest)", Kind: Intel, Severity: Info,
			Keywords:  []string{"__BUILD_MANIFEST"},
			CheckNote: "A page the build ships, listed in the framework's route manifest whether or not any link points at it: open it without a session or as another role ([id] and :param segments take other users' IDs).",
			Examples: []Example{{`self.__BUILD_MANIFEST={"/admin/users/[id]":["static/chunks/pages/admin/users/[id]-1a2b3c.js"],sortedPages:["/_app","/admin/users/[id]"]};`, "/admin/users/[id]"},
				{`self.__MIDDLEWARE_MATCHERS=[{regexp:"^/internal(?:/.*)?$",originalSource:"/internal/:path*"}];`, "/internal/:path*"}},
			NotMatch: []string{`var m={"/admin":[1,2]};`},
		},
		&Detector{
			ID: "email-address", Source: "https://www.rfc-editor.org/rfc/rfc5322", Name: "E-mail address", Kind: Intel, Severity: Info,
			Keywords: []string{"@"},
			Match: func(in Input) []Span {
				var out []Span
				for _, sp := range emailSpans(in.Value) {
					if sp.Start > 0 && strings.ContainsRune(":/", rune(in.Value[sp.Start-1])) {
						continue // user:password@host in a URL, not a mailbox
					}
					out = append(out, sp)
				}
				return out
			},
			CheckNote: "People and service accounts tied to the target: phishing and password-spraying lists, and the address format of the organisation.",
			Examples:  []Example{{`const support="ops.team@acme-industries.io"`, "ops.team@acme-industries.io"}},
			NotMatch:  []string{"user@example.com", "logo@2x.png"},
		},
	)
}

var (
	absURL    = regexp.MustCompile(`^(?:https?|wss?)://[A-Za-z0-9\-._~%]+(?::\d{2,5})?(?:/[^\s"'<>]*)?$`)
	relPath   = regexp.MustCompile(`^/[A-Za-z0-9_\-.~%]+(?:/[A-Za-z0-9_\-.~%:{}$]*)*(?:\?[^\s"'<>]*)?$`)
	urlKey    = regexp.MustCompile(`(?i)(?:url|uri|endpoint|base_?url|baseurl|api_?url|api_?base|api_?host|host|server|graphql|websocket|socket|gateway|origin)$`)
	publicWeb = regexp.MustCompile(`(?i)^(?:https?|wss?)://(?:[a-z0-9\-]+\.)*(?:w3\.org|schema\.org|googleapis\.com|gstatic\.com|google-analytics\.com|googletagmanager\.com|cdnjs\.cloudflare\.com|unpkg\.com|jsdelivr\.net|github\.com|githubusercontent\.com|npmjs\.(?:com|org)|mozilla\.org|facebook\.(?:com|net)|twitter\.com|youtube\.com|example\.(?:com|org|net)|localhost|reactjs\.org|vuejs\.org|angular\.io|wikipedia\.org|apple\.com|microsoft\.com|sentry\.io|fonts\.|reddit\.com|youtu\.be|linkedin\.com|instagram\.com|patreon\.com|mastodon\.[a-z]+|discord\.gg|t\.me|medium\.com|stackoverflow\.com|opencollective\.com|tidelift\.com|x\.com|opensea\.io|mths\.be)`)
)

var sensitiveRoute = regexp.MustCompile(`(?i)/(?:admin|administrator|internal|debug|dev|staff|manage|management|backoffice|back-office|console|config|settings/system|superuser|root|ops|support-tools|impersonat|sudo|audit|metrics|actuator|graphiql|playground|swagger|api-docs)\b`)

var apiHost = regexp.MustCompile(`(?i)^[a-z]+://[^/]*(?:api|staging|stage|stg|dev|test|qa|uat|internal|admin|backend|gateway|gw|graphql|auth|sso|corp|intranet|private|beta|preprod|sandbox)[^/]*`)

// hasPath: an absolute URL with at least one path segment that is not a
// page of documentation.
// bareHostOnly: the URL is a scheme and one label, with no dot, no port
// and no path - nothing that says a host was ever there.
func bareHostOnly(u string) bool {
	i := strings.Index(u, "://")
	if i < 0 {
		return false
	}
	host := u[i+3:]
	if j := strings.IndexAny(host, "/?#"); j >= 0 {
		if strings.Trim(host[j:], "/") != "" {
			return false // it has a path or a query
		}
		host = host[:j]
	}
	if at := strings.LastIndexByte(host, '@'); at >= 0 {
		host = host[at+1:]
	}
	return !strings.ContainsAny(host, ".:")
}

func hasPath(u string) bool {
	i := strings.Index(u, "://")
	rest := u[i+3:]
	j := strings.IndexByte(rest, '/')
	if j < 0 {
		return false
	}
	p := strings.Trim(rest[j:], "/")
	if p == "" {
		return false
	}
	l := strings.ToLower(p)
	for _, d := range []string{"docs", "doc/", "licenses", "license", "blog", "wiki", "issues", "pull/", "readme", "demo", "guide", "en-us", "fonts/"} {
		if strings.HasPrefix(l, d) {
			return false
		}
	}
	return true
}

// apiEndpoint: a URL or path the code sends requests to (the argument of
// fetch, axios, $.ajax, XMLHttpRequest.open) or keeps under a URL-named
// key: the attack surface a bundle reveals, internal and staging hosts
// included.
func apiEndpoint(in Input) []Span {
	if in.Raw || in.Tail {
		return nil // a tail is reported within the whole: "/users/{id}/roles", not "/roles"
	}
	v := strings.TrimSpace(in.Value)
	if placeholderHost(v) {
		return nil // checked before run-time parts become {id}
	}
	if strings.Contains(v, hole) {
		// built at run time: `/api/users/${id}` or base + "/users"
		if v = holePath(v); v == "" {
			return nil
		}
	}
	if len(v) < 4 || len(v) > 512 {
		return nil
	}
	isURL, isPath := absURL.MatchString(v), relPath.MatchString(v)
	if !isURL && !isPath {
		return nil
	}
	if (isURL && publicWeb.MatchString(v)) || assetPathRe.MatchString(strings.SplitN(v, "?", 2)[0]) {
		return nil
	}
	if isURL && bareHostOnly(v) {
		// "https://a", "http://n": a minifier's one-letter variable where
		// the host was concatenated, and the run-time part did not survive.
		// A real dotless host (http://localhost:3000/api, http://api/v1)
		// carries a port or a path to say it is one.
		return nil
	}
	sent := in.Call != "" && requestCallRe.MatchString(in.Call)
	named := in.Key != "" && urlKey.MatchString(in.Key)
	// a client route to a privileged page: {path: "/admin/users"}
	if !sent && !named && isPath && strings.EqualFold(in.Key, "path") && sensitiveRoute.MatchString(v) {
		return []Span{{Start: 0, End: len(in.Value), Secret: v, Extra: endpointExtra(in, v)}}
	}
	if !sent && !named {
		return nil
	}
	if isPath && !sent && strings.Count(v, "/") < 2 {
		return nil // "/" + one word under a url key: a route name, too vague
	}
	if isURL && !sent && !apiHost.MatchString(v) && !hasPath(v) {
		return nil // a project's home page under "url"/"homepage", not an endpoint
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: v, Extra: endpointExtra(in, v)}}
}

// hole is jsstr.Hole: a part of a recovered string not known statically.
const hole = "\x00"

// holePath writes the run-time parts of an endpoint as placeholders,
// {id}, {id2}, ... A leading run-time part followed by "/" is an unknown
// base (`${API}/users`): the path is kept on its own. Anything else that
// starts at run time, or a host built at run time, gives "".
func holePath(v string) string {
	if strings.HasPrefix(v, hole) {
		v = strings.TrimLeft(v, hole)
		if !strings.HasPrefix(v, "/") || strings.HasPrefix(v, "//") {
			return ""
		}
	}
	if !strings.Contains(v, hole) {
		return v
	}
	var b strings.Builder
	n := 0
	for i := 0; i < len(v); i++ {
		if v[i] != hole[0] {
			b.WriteByte(v[i])
			continue
		}
		for i+1 < len(v) && v[i+1] == hole[0] {
			i++
		}
		n++
		if n == 1 {
			b.WriteString("{id}")
		} else {
			b.WriteString("{id" + strconv.Itoa(n) + "}")
		}
	}
	return b.String()
}

// endpointExtra: what the request call says about the endpoint, for
// authorization testing: "method" (POST, PUT ...) and "params" (the
// query parameter names of the URL, then the body field names).
func endpointExtra(in Input, v string) map[string]string {
	var params []string
	seen := map[string]bool{}
	addParam := func(p string) {
		if p != "" && !seen[p] && len(params) < 64 {
			seen[p] = true
			params = append(params, p)
		}
	}
	if i := strings.IndexByte(v, '?'); i >= 0 {
		q := v[i+1:]
		if j := strings.IndexByte(q, '#'); j >= 0 {
			q = q[:j]
		}
		for _, kv := range strings.Split(q, "&") {
			name, _, _ := strings.Cut(kv, "=")
			if paramName.MatchString(name) {
				addParam(name)
			}
		}
	}
	for _, k := range in.Body {
		if paramName.MatchString(k) {
			addParam(k)
		}
	}
	method := in.Method
	if method == "" && strings.HasSuffix(in.Call, ".open") && in.Arg == 2 && len(in.Siblings) > 0 {
		method = strings.ToUpper(in.Siblings[0]) // xhr.open("PUT", url) seen without the call's AST
		if !httpMethod[method] {
			method = ""
		}
	}
	if method == "" && len(params) == 0 {
		return nil
	}
	ex := map[string]string{}
	if method != "" {
		ex["method"] = method
	}
	if len(params) > 0 {
		ex["params"] = strings.Join(params, ",")
	}
	return ex
}

var (
	paramName  = regexp.MustCompile(`^[A-Za-z0-9_.\-\[\]{}$]{1,100}$`)
	httpMethod = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true, "HEAD": true, "OPTIONS": true}
)

var (
	requestCallRe = regexp.MustCompile(`(?i)(?:^|\.)(?:fetch|axios|ajax|request|post|put|patch|get|delete|del|head|send|open|got|ky|superagent|\$http|getJSON|sendBeacon|EventSource|WebSocket|io|connect|create)$|^new (?:WebSocket|EventSource|URL|Request)$`)
	assetPathRe   = regexp.MustCompile(`(?i)\.(?:m?js|cjs|css|map|png|jpe?g|gif|svg|webp|ico|woff2?|ttf|eot|mp4|webm|mp3|wav|pdf|html?)$`)
)

// walletName: keys that hold a wallet address (an 0x hex of 40 is also a
// contract, a hash prefix or an ID, so it needs the name).
var walletName = regexp.MustCompile(`(?i)wallet|address|addr|recipient|receiver|payee|owner|donat|treasury|beneficiary|account`)

// internalAddressRefine says what the address found actually is, rather
// than naming the metadata service on every private host.
func internalAddressRefine(_ Input, sp Span) (Kind, Severity, string) {
	v := sp.Secret
	switch {
	case strings.HasPrefix(v, "169.254.169."):
		return Intel, Low, "Cloud instance metadata service: an SSRF that reaches it hands over the instance's role credentials."
	case strings.HasSuffix(v, ".svc") || strings.Contains(v, ".svc.cluster.local"):
		return Intel, Info, "Kubernetes in-cluster service name: it resolves only from inside the cluster, so it maps the workloads next to this one."
	case strings.HasSuffix(v, ".consul"):
		return Intel, Info, "Consul service name: the catalogue it comes from lists the rest of the mesh."
	}
	return Intel, Info, "Internal addressing: a map of hosts to aim at once inside, or through SSRF."
}
