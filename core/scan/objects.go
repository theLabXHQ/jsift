package scan

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Object-shape detectors: leaked build env objects and private JWKs.
// They are registered as detectors (for listing and docs) but run on
// object literals rather than strings.

func init() {
	detect.Register(envLeakDetector, jwkDetector)
}

var envLeakDetector = &detect.Detector{
	ID: "env-leak", Name: "Server environment variable in client bundle", Kind: detect.Secret, Severity: detect.High,
	Redact: [2]int{3, 3},
	Source: "https://vite.dev/guide/env-and-mode, https://create-react-app.dev/docs/adding-custom-environment-variables/",
	Examples: []detect.Example{
		{JS: `var e={NODE_ENV:"production",PUBLIC_URL:"",FAST_REFRESH:!0,REACT_APP_API:"https://api.acme.io",DATABASE_PASSWORD:"Zk29xLw0pQe81mNv"}`, Want: "Zk29xLw0pQe81mNv"},
		{JS: `const env={BASE_URL:"/",MODE:"production",DEV:!1,PROD:!0,SSR:!1,VITE_API:"x",STRIPE_SECRET:"sk9Q2mWx81LpZr0aKd"}`, Want: "sk9Q2mWx81LpZr0aKd"},
	},
}

var jwkDetector = &detect.Detector{
	ID: "jwk-private-key", Name: "Private JSON Web Key", Kind: detect.Secret, Severity: detect.Critical,
	Redact: [2]int{4, 0},
	Source: "https://www.rfc-editor.org/rfc/rfc7517",
	Examples: []detect.Example{
		{JS: `const key={kty:"EC",crv:"P-256",x:"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",y:"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",d:"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"}`, Want: "jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI"},
	},
}

// framework describes how a bundler inlines env and which names are public.
type framework struct {
	name     string
	markers  []string // keys that identify the env object (all must be present)
	builtins []string // keys the framework itself adds
	public   []string // prefixes that are public by design
}

var frameworks = []framework{
	{"Create React App", []string{"NODE_ENV", "PUBLIC_URL"}, []string{"NODE_ENV", "PUBLIC_URL", "FAST_REFRESH", "WDS_SOCKET_HOST", "WDS_SOCKET_PATH", "WDS_SOCKET_PORT"}, []string{"REACT_APP_"}},
	{"Vite", []string{"BASE_URL", "MODE", "DEV", "PROD"}, []string{"BASE_URL", "MODE", "DEV", "PROD", "SSR"}, []string{"VITE_"}},
	{"Vue CLI", []string{"NODE_ENV", "BASE_URL"}, []string{"NODE_ENV", "BASE_URL"}, []string{"VUE_APP_"}},
}

// knownPublicPrefixes covers frameworks whose env shape we do not match
// exactly but whose public prefix is a convention.
var knownPublicPrefixes = []string{"NEXT_PUBLIC_", "NUXT_PUBLIC_", "NUXT_ENV_", "GATSBY_", "EXPO_PUBLIC_", "PUBLIC_", "REACT_APP_", "VITE_", "VUE_APP_", "STORYBOOK_"}

// harmless env names that are often inlined and are not secrets.
var harmlessEnv = map[string]bool{
	"NODE_ENV": true, "BABEL_ENV": true, "DEBUG": true, "TZ": true, "LANG": true, "CI": true,
	"VERCEL_ENV": true, "VERCEL_URL": true, "VERCEL_GIT_COMMIT_SHA": true, "VERCEL_GIT_COMMIT_REF": true,
	"NETLIFY": true, "CONTEXT": true, "DEPLOY_URL": true, "URL": true, "BUILD_ID": true, "VERSION": true,
	"APP_VERSION": true, "COMMIT_SHA": true, "GIT_SHA": true, "BRANCH": true, "ENV": true, "ENVIRONMENT": true,
	"HOSTNAME": true, "PORT": true, "HOST": true, "PWD": true, "SHELL": true, "TERM": true, "SHLVL": true, "_": true,
	"PATH": true, "HOME": true, "USER": true, "LOGNAME": true, "TMPDIR": true, "TEMP": true, "TMP": true, "EDITOR": true,
	"GITHUB_ACTIONS": true, "RUNNER_OS": true, "RUNNER_ARCH": true, "GITHUB_REF": true, "GITHUB_SHA": true, "GITHUB_REPOSITORY": true, "GITHUB_WORKFLOW": true, "GITHUB_RUN_ID": true,
	"COLORTERM": true, "TERM_PROGRAM": true, "OLDPWD": true, "LC_ALL": true, "XDG_CONFIG_HOME": true, "XDG_DATA_HOME": true,
	"XDG_CACHE_HOME": true, "XDG_RUNTIME_DIR": true, "APPDATA": true, "LOCALAPPDATA": true, "USERPROFILE": true,
}

func hasAll(keys map[string]bool, want []string) bool {
	for _, w := range want {
		if !keys[w] {
			return false
		}
	}
	return true
}

func hasPrefix(k string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func (s *scanner) objectDetectors(o jsstr.Object) {
	keys := map[string]bool{}
	for _, k := range o.Keys {
		keys[k] = true
	}
	if looksLikeJWK(keys) {
		s.jwkCheck(o)
		return
	}

	// Which env shape is this?
	var fw *framework
	for i := range frameworks {
		if hasAll(keys, frameworks[i].markers) {
			fw = &frameworks[i]
			break
		}
	}
	dump := keys["PATH"] && (keys["HOME"] || keys["USER"] || keys["SHELL"] || anyPrefix(o.Keys, "npm_"))
	if !dump {
		// CI environment dumped into the build (GitHub Actions, GitLab, CircleCI...)
		ci := 0
		for _, k := range o.Keys {
			if k == "CI" || k == "GITLAB_CI" || k == "CIRCLECI" || k == "BUILDKITE" || k == "JENKINS_URL" ||
				strings.HasPrefix(k, "GITHUB_") || strings.HasPrefix(k, "RUNNER_") || strings.HasPrefix(k, "npm_") || k == "HOME" || k == "PATH" {
				ci++
			}
		}
		dump = ci >= 3
	}
	if fw == nil && !dump {
		return
	}
	shape := "process.env dump"
	if fw != nil {
		shape = fw.name + " env object"
	}
	if dump {
		shape = "full process.env dump (JSON.stringify(process.env) or DefinePlugin)"
	}

	for _, k := range o.Keys {
		if harmlessEnv[k] || hasPrefix(k, knownPublicPrefixes) {
			continue
		}
		if fw != nil && !dump && contains(fw.builtins, k) {
			continue
		}
		if strings.HasPrefix(k, "npm_") || strings.HasPrefix(k, "__") {
			continue
		}
		v, ok := o.Values[k]
		if !ok || v.Value == "" {
			continue
		}
		kind, sev := detect.Suspicious, detect.Low
		note := "Environment variable without a public prefix inlined into the client bundle (" + shape + "). Check whether it was meant to be server-only."
		credential := detect.LooksRandom(v.Value) || secretName(k)
		if dump && !credential {
			continue // a dump of ordinary variables: the dump itself is not a secret
		}
		if credential {
			kind, sev = detect.Secret, detect.High
			note = "Server-only environment variable leaked into the client bundle (" + shape + "): the name has no public prefix and the value looks like a credential. Rotate it."
		}
		if dump {
			sev = detect.High
			if kind == detect.Secret {
				sev = detect.Critical
			}
		}
		s.objectFinding(envLeakDetector, o, v, kind, sev, note, map[string]string{"env": k, "shape": shape})
	}
}

// jwkCheck reports a JWK with private material: d (RSA, EC, OKP private
// part) or k (a symmetric oct key, which is the secret itself).
// looksLikeJWK: the object is a JSON Web Key. kty says so outright, and
// an object that leaves it out is still one when its members are a key's:
// the RSA public pair (n and e), an elliptic curve point (crv with x), or
// three of the RSA private values. A key written without kty - const
// rsa = {e, n, d, p, q, dp, dq, qi} - was read as no key at all, so its
// private exponent was reported nowhere.
func looksLikeJWK(keys map[string]bool) bool {
	if keys["kty"] {
		return true
	}
	priv := 0
	for _, k := range []string{"d", "p", "q", "dp", "dq", "qi"} {
		if keys[k] {
			priv++
		}
	}
	// a public member has to be there too: minified code assigns
	// single-letter variables in a comma list, which reads as an object
	// whose keys are d, p, q and the rest of the alphabet
	switch {
	case keys["n"] && keys["e"] && priv > 0:
		return true
	case keys["crv"] && keys["x"] && priv > 0:
		return true
	}
	return false
}

// jwkMemberValue: a JWK member is base64url of the key material. A value
// with a dot, a slash or a space in it is something else under the same
// one-letter name.
var jwkMemberValue = regexp.MustCompile(`^[A-Za-z0-9_\-]{16,}$`)

func (s *scanner) jwkCheck(o jsstr.Object) {
	kty := o.Values["kty"].Value
	n := len(s.found)
	if d, ok := o.Values["d"]; ok && jwkMemberValue.MatchString(d.Value) {
		s.objectFinding(jwkDetector, o, d, detect.Secret, detect.Critical,
			"Private JWK (has the private exponent d): anyone can sign or decrypt as the key owner.", map[string]string{"kty": kty})
	} else if k, ok := o.Values["k"]; ok && (strings.EqualFold(kty, "oct") || kty == "") && jwkMemberValue.MatchString(k.Value) {
		s.objectFinding(jwkDetector, o, k, detect.Secret, detect.High,
			"Symmetric JWK (kty oct): k is the shared HMAC or AES key itself.", map[string]string{"kty": kty})
	}
	if len(s.found) > n {
		// The value is d or k alone; the JWT proof at the end of the run
		// also needs the public members (n and e of an RSA key) and the
		// kid. Pair is never serialised.
		s.found[n].Pair = jwkPublic(o)
	}
}

// jwkPublic is the JSON of a JWK's public members, for the JWT proof.
func jwkPublic(o jsstr.Object) string {
	m := map[string]string{}
	for _, k := range []string{"kty", "crv", "n", "e", "x", "y", "kid", "alg"} {
		if v := o.Values[k].Value; v != "" {
			m[k] = v
		}
	}
	b, _ := json.Marshal(m)
	return string(b)
}

// jwkFromPaths finds JWKs among strings that carry object paths (JSON
// files, JSON inside strings), where no parsed object exists: the strings
// of one object share a parent path, and a repeated key starts the next
// element of an array.
func (s *scanner) jwkFromPaths(strs []jsstr.Str) {
	type group struct {
		o jsstr.Object
	}
	cur := map[string]*group{}
	var all []*group
	for _, x := range strs {
		if x.Key == "" || len(x.Key) > 3 {
			continue // JWK members: kty, d, k, n, e, x, y, crv, kid, alg, use, p, q, dp, dq, qi
		}
		parent := ""
		if i := strings.LastIndexByte(x.Path, '.'); i >= 0 {
			parent = x.Path[:i]
		}
		g := cur[parent]
		if g == nil || g.o.Values[x.Key].Value != "" {
			g = &group{o: jsstr.Object{Values: map[string]jsstr.Str{}, Path: parent, Start: x.Start}}
			cur[parent] = g
			all = append(all, g)
		}
		g.o.Keys = append(g.o.Keys, x.Key)
		g.o.Values[x.Key] = x
	}
	for _, g := range all {
		keys := map[string]bool{}
		for _, k := range g.o.Keys {
			keys[k] = true
		}
		if looksLikeJWK(keys) {
			s.jwkCheck(g.o)
		}
	}
}

func (s *scanner) objectFinding(d *detect.Detector, o jsstr.Object, v jsstr.Str, kind detect.Kind, sev detect.Severity, note string, extra map[string]string) {
	if reason := placeholderEnv(v.Value); reason != "" {
		return
	}
	f := finding.Finding{
		Schema:   finding.SchemaVersion,
		Detector: d.ID,
		Name:     d.Name,
		Kind:     string(kind),
		Severity: string(sev),
		Note:     note,
		Value:    v.Value,
		Extra:    extra,
		Context:  finding.Context{Key: v.Key, Path: joinPath(o.Path, v.Key)},
		Chain:    v.Chain,
		Location: finding.Location{Source: s.source, Offset: v.Start},
	}
	str := v
	f.Location.Offset, f.Location.Exact = secretOffset(s.src, &str, detect.Span{Start: 0, End: len(v.Value), Secret: v.Value})
	s.finish(&f, d)
	s.found = append(s.found, f)
}

func placeholderEnv(v string) string {
	switch strings.ToLower(v) {
	case "true", "false", "0", "1", "undefined", "null", "production", "development", "test", "staging":
		return "flag"
	}
	return ""
}

func secretName(k string) bool {
	l := strings.ToLower(k)
	for _, w := range []string{"secret", "password", "passwd", "token", "private", "api_key", "apikey", "credential", "auth", "_key", "dsn", "database_url", "db_url", "connection"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

func anyPrefix(keys []string, p string) bool {
	for _, k := range keys {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}
