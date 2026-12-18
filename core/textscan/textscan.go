// Package textscan extracts candidate values with their context from
// non-JavaScript text: JSON, YAML, env/properties/ini/toml files, XML,
// source code in other languages, and prose. The values feed the same
// detectors as recovered JS strings. Pure code, no I/O.
package textscan

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"path"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Format of a text file.
type Format string

const (
	JSON     Format = "json"
	YAML     Format = "yaml"
	KeyValue Format = "keyvalue" // .env, .properties, .ini, .toml, .tfvars, .npmrc, .netrc, shell
	XML      Format = "xml"
	Code     Format = "code" // other programming languages
	Prose    Format = "prose"
)

// Detect picks a format from the file name (and a peek at the content).
func Detect(name string, content []byte) Format {
	base := strings.ToLower(path.Base(strings.ReplaceAll(name, "\\", "/")))
	ext := path.Ext(base)
	if (ext == ".config" || ext == ".conf" || ext == ".cfg" || ext == "") && looksXML(content) {
		return XML // web.config, app.config, .plist without extension
	}
	switch {
	case ext == ".json" || ext == ".ipynb" || ext == ".jsonc" || ext == ".webmanifest" || base == "composer.lock":
		return JSON
	case ext == ".yaml" || ext == ".yml":
		return YAML
	case ext == ".env" || strings.HasPrefix(base, ".env") ||
		base == ".dev.vars" || strings.HasPrefix(base, ".dev.vars.") || ext == ".properties" || ext == ".ini" || ext == ".cfg" ||
		ext == ".conf" || ext == ".toml" || ext == ".tfvars" || ext == ".hcl" || ext == ".tf" || base == ".npmrc" || base == ".netrc" ||
		base == ".pypirc" || base == ".gitconfig" || base == ".git-credentials" || ext == ".sh" || ext == ".bash" || ext == ".zsh" ||
		ext == ".config" || base == "dockerfile" || ext == ".dockerfile" || base == "makefile" || ext == ".mk":
		return KeyValue
	case ext == ".xml" || ext == ".plist" || ext == ".csproj" || ext == ".svg" || ext == ".xaml":
		return XML
	case ext == ".md" || ext == ".txt" || ext == ".rst" || ext == ".adoc" || ext == ".log" || ext == ".csv":
		return Prose
	}
	t := bytes.TrimSpace(content)
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') && json.Valid(t) {
		return JSON
	}
	return Code
}

func looksXML(content []byte) bool {
	t := bytes.TrimSpace(content)
	return bytes.HasPrefix(t, []byte("<?xml")) || bytes.HasPrefix(t, []byte("<configuration")) || bytes.HasPrefix(t, []byte("<plist"))
}

// Extract returns the candidate values of a text file with their context.
// Offsets point into content when known.
func Extract(name string, content []byte) []jsstr.Str {
	var out []jsstr.Str
	switch Detect(name, content) {
	case JSON:
		out = fromJSON(content)
		if out == nil { // not valid JSON after all
			out = fromCode(content)
		}
	case YAML:
		out = fromYAML(content)
		out = append(out, fromKeyValue(content)...) // also covers broken YAML
	case KeyValue:
		out = fromKeyValue(content)
		if strings.HasSuffix(strings.ToLower(name), ".properties") {
			// Java properties escape "=" ":" and blanks in values
			// (key=abc\=\=); the place stays the written one
			for i := range out {
				out[i].Value = propertiesUnescape(out[i].Value)
			}
		}
		out = append(out, fromCode(content)...)
	case XML:
		out = fromXML(content)
	case Code:
		out = fromCode(content)
		if !knownLanguage(name) {
			// extensionless or unknown text: key = value lines are data;
			// in a programming language they are expressions
			out = append(out, fromKeyValue(content)...)
		}
	case Prose:
		out = fromProse(content)
	}
	if f := Detect(name, content); f == Prose || f == Code || f == KeyValue {
		out = append(out, jsonLines(content)...)
	}
	out = append(out, inlinePairs(content)...)
	out = append(out, ByteArrays(string(content))...)
	out = append(out, Decoded(string(content))...)
	if t := bytes.TrimSpace(content); len(t) > 0 && (t[0] == '[' || t[0] == '{') {
		out = append(out, dereferenced(string(t))...) // Remix/RR7 .data, SvelteKit __data.json
	}
	return expand(out)
}

// sqlPassPrefix: IDENTIFIED BY, IDENTIFIED WITH plugin BY, (CREATE|ALTER)
// (USER|ROLE) name [WITH] [LOGIN …] [ENCRYPTED] PASSWORD, PASSWORD =.
const sqlPassPrefix = `\b(?:IDENTIFIED\s+(?:WITH\s+\w+\s+)?BY|(?:USER|ROLE)\s+[^;'"\n]{1,80}?\s(?:ENCRYPTED\s+|UNENCRYPTED\s+)?PASSWORD|WITH\s+(?:ENCRYPTED\s+|UNENCRYPTED\s+)?PASSWORD|LOGIN\s+PASSWORD\s*=|PASSWORD\s*=)`

// callWrap: one or two wrapper calls between a credential name and its
// quoted value. A config writes the secret through a constructor or a
// helper - password = Some("x"), secretKey = createSecretKey(Buffer.from(
// "x")), token = Base64.decode("x") - and a pattern that demanded the
// quote right after the separator read the call's own name as the value,
// so the real one was never offered to a detector.
const callWrap = `(?:(?:new\s+)?[A-Za-z_][A-Za-z0-9_.]{0,40}\(\s*(?:[A-Za-z_][A-Za-z0-9_.]{0,40}\(\s*)?)?`

// namedPair: a key whose name says secret, token or key, then a value.
// A quote may be escaped: a header or a JSON document quoted inside
// another string reads oauth_consumer_key=\"X\", and a pattern that
// allowed only a bare quote saw no pair there at all.
var namedPair = regexp.MustCompile(`(?i)(?:^|[^A-Za-z0-9_.\-])([A-Za-z_][A-Za-z0-9_.\-]{0,40}?(?:secret|token|key|passkey|credential)s?)(?:\\?["'])?[ \t]*(?:=>|:|=)[ \t]*` + callWrap + `(?:\\{1,2}?["'\x60]|["'\x60])?([A-Za-z0-9+/=_\-.~]{12,256})`)

var (
	// key:value / key=value pairs inside a line, several per line
	pairRe = regexp.MustCompile(`(?i)(?:^|[\s,;/{(\[|&?=-])((?:db_?|user_?|admin_?|api_?|app_?|client_?|[a-z0-9]{1,12}_?|[a-z0-9]{1,12}_[a-z0-9]{1,12}_)?(?:pw|pwd|pass|passwd|password|passphrase|pswrd|psw|passw|pa?ss?(?:wd|wrd|word|wod)|secret|token|api[_-]?key|access[_-]?key|auth))(?:\\?["'])?[ \t]*:?[:=][ \t]*` + callWrap + `(?:\\{1,2}?["']|["'])?([^\s,;/"'<>)\]}|&\\]{3,128})`)
	// key value with a space (user master password X)
	spacePair = regexp.MustCompile(`(?im)(?:^\s*|\b(?:user(?:name)?|login|machine|id)\s+\S+\s+)(password|passwd|pwd|passphrase)\s+([^\s:=,;"'<>]{4,128})`)
	// prose: "the password is X"
	proseIs = regexp.MustCompile(`(?i)\b(password|passwd|pwd|passphrase|pin)\s+(?:is|was|=)\s+["'“]?([^\s"'”<>,;]{6,64})`)
	// env lookups with a literal default (Python, Ruby, PHP)
	envDefault      = regexp.MustCompile(`(?:os\.(?:environ\.get|getenv)|ENV\.fetch|getenv|env)\(\s*["']([A-Za-z_][\w]*)["']\s*(?:,\s*["']([^"'\n]{1,256})["']\s*\)|\)\s*(?:or|\|\||\?:|\?\?)\s*["']([^"'\n]{1,256})["'])`)
	envIndexDefault = regexp.MustCompile(`(?:os\.environ|ENV)\[\s*["']([A-Za-z_][\w]*)["']\s*\]\s*(?:\|\||or)\s*["']([^"'\n]{1,256})["']`)
	// PHP constants: define('PASSWORD', '...')
	phpDefine = regexp.MustCompile(`define\(\s*["']([A-Za-z_][\w]*)["']\s*,\s*["']([^"'\n]{1,256})["']`)
	// curl/wget/httpie basic auth: -u "user:pass", --user user:pass
	// UPPER_SNAKE env assignments anywhere in a line (docker -e, CI logs,
	// compose lists): MYSQL_ROOT_PASSWORD=v
	envAssign = regexp.MustCompile(`(?:^|[\s"'\[,;(])([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_(?:PASSWORD|PASSWD|PWD|PASS|SECRET|TOKEN|KEY|APIKEY|SEC))[ \t]*[:=][ \t]*["']?([^\s"'$]{3,256})`)
	// SQL: CREATE USER u WITH PASSWORD 'v', IDENTIFIED BY 'v', PASSWORD = 'v'
	sqlPassword   = regexp.MustCompile(`(?i)` + sqlPassPrefix + `\s*'([^'\n]{3,128})'`)
	sqlPasswordDQ = regexp.MustCompile(`(?i)` + sqlPassPrefix + `\s*"([^"\n]{3,128})"`)
	// an HTTP auth header written inside a string or a log line
	headerLine = regexp.MustCompile(`(?i)\b((?:proxy-)?authorization|x-api-key|x-auth-token|x-access-token|private-token|api-key|access[_-]token|auth[_-]token|x-token|apikey)\s*:\s*(?:(?:bearer|token)\s+)?([A-Za-z0-9._~+/\-]{8,512}=*)`)
	// shell parameter expansion with a literal default: ${DB_PASSWORD:-v}
	shellDefault = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*):?[-=]([^}\s"'$]{3,256})\}`)
	// .pgpass: host:port:database:user:password
	pgpassLine = regexp.MustCompile(`(?m)^[A-Za-z0-9_.\-*]+:(?:\d{2,5}|\*):[^:\s]+:[^:\s]+:([^\s]{4,128})\s*$`)
	// command-line password options; -p only next to a user option
	cliPassword = regexp.MustCompile(`(?:^|[\s"'\[,])(?:--?(?:[a-z]+-)*(?:password|passwd|pass|secret|token|api-key|apikey|access-key|private-key)|/p(?:assword)?:)(?:\s+|=)["']?([^\s"',\]]{4,128})`)
	cliShortP   = regexp.MustCompile(`(?:^|\s)-p(?:\s+|=)?["']?([^\s"'-][^\s"']{3,127})`)
	cliUser     = regexp.MustCompile(`(?:^|\s)(?:-u|-U|--user(?:name)?|-l)(?:\s+|=)\S|\b(?:sshpass|mysql|mysqldump|psexec|mysqladmin)\b`)
	// PowerShell, libcurl, here-strings fed to password tools
	secureString = regexp.MustCompile(`(?i)ConvertTo-SecureString\s+(?:-String\s+)?["']([^"'\n]{4,128})["']\s+-AsPlainText`)
	curlOpt      = regexp.MustCompile(`CURLOPT_(?:PASSWORD|USERPWD|KEYPASSWD|PROXYPASSWORD|PROXYUSERPWD|XOAUTH2_BEARER|TLSAUTH_PASSWORD)\s*,\s*["']([^"'\n]{4,256})["']`)
	hereString   = regexp.MustCompile(`\b(?:passwd|chpasswd|htpasswd|openssl\s+passwd|docker\s+login|kinit|vault\s+login|sshpass)\b[^\n]*?(?:<<<|--password-stdin\s*<<<)\s*["']?([^"'\s]{4,128})`)
	// a password announced on its own line: "use the following password:\n\nX"
	passwordNext = regexp.MustCompile(`(?i)\b(?:password|passphrase|api key|token)\b[^\n=]{0,80}[:.]?[ \t]*\r?\n(?:[ \t]*\r?\n)?[ \t]*([A-Za-z0-9!@#$%^&*_+.\-]{8,64})[ \t]*\r?\n`)
	curlUser     = regexp.MustCompile(`(?:^|\s)(?:-u|-U|--user|--proxy-user|--http-user)\s*=?\s*["']?([^:"'\s]{1,64}):([^"'\s]{3,128})["']?`)
)

// inlinePairs finds credentials written as pairs inside lines and in
// command-line basic-auth options.
// inlinePairs runs the pair patterns on the lines that can hold one (a
// cheap keyword test first: the patterns have no literal prefix, so
// running them over a whole large file is slow). The line after a keyword
// line is included for "password:\n\nX".
func inlinePairs(content []byte) []jsstr.Str {
	text := string(content)
	if len(text) > 4<<20 {
		return nil
	}
	if len(text) < 4096 {
		return pairsIn(text, 0)
	}
	var out []jsstr.Str
	lines := lineSpans(text)
	for i := 0; i < len(lines); i++ {
		if !pairLine(text[lines[i][0]:lines[i][1]]) {
			continue
		}
		j := i
		for j+1 < len(lines) && j < i+3 && (j < i+2 || pairLine(text[lines[j+1][0]:lines[j+1][1]])) {
			j++
		}
		for j+1 < len(lines) && pairLine(text[lines[j+1][0]:lines[j+1][1]]) {
			j++
		}
		st, end := lines[i][0], lines[j][1]
		if end < len(text) {
			end++ // keep the newline
		}
		out = append(out, pairsIn(text[st:end], st)...)
		i = j
	}
	return out
}

var pairWords = []string{"pass", "pw", "pwd", "secret", "token", "key", "auth", "env", "define", "-u", "--user", "${", "securestring", "curlopt", "<<<", "cred", "identified by"}

func anyIn(low string, ws ...string) bool {
	for _, w := range ws {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// specialPairHint: the literal each special pattern needs.
func specialPairHint(re *regexp.Regexp, text, low string) bool {
	switch re {
	case pgpassLine:
		return strings.Count(text, ":") >= 4
	case secureString:
		return strings.Contains(low, "securestring")
	case curlOpt:
		return strings.Contains(text, "CURLOPT_")
	case hereString:
		return strings.Contains(text, "<<<")
	}
	return anyIn(low, "password", "identified")
}

// PairCandidate: cheap test that text may hold a key = value pair worth
// the pair patterns (a name word and an assignment character).
func PairCandidate(text string) bool {
	return strings.ContainsAny(text, ":=") && pairLine(text)
}

func pairLine(l string) bool {
	if strings.Count(l, ":") >= 4 {
		return true // .pgpass
	}
	low := strings.ToLower(l)
	for _, w := range pairWords {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// modulePath: a relative import, not a value ("./pw", "../lib/key.js").
var modulePath = regexp.MustCompile(`^\.{1,2}/`)

// envVarName: the name of the variable a secret is read from, which a
// wrapper call holds in the place a literal would be (API_TOKEN,
// DJANGO_SECRET_KEY). No provider's credential is spelt this way.
var envVarName = regexp.MustCompile(`^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$`)

// callArg: the shape of a thing written in a call's argument list that is
// not a literal - a keyword argument (max_length=100, required=True), a
// scoped or dotted constant (Token::SEMICOLON, SNMPSetting.V3_PASSPHRASE),
// a count, or the name of a constant or environment variable (PGPASSWORD,
// RSA). Reading through a wrapper call reaches these, and a credential is
// never spelt this way.
var (
	kwArg      = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)
	dottedName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*\.[A-Za-z_][A-Za-z0-9_]*$`)
)

func callArg(v string) bool {
	if kwNamed(v) || strings.Contains(v, "::") || dottedName.MatchString(v) {
		return true
	}
	upper, digit := false, false
	for i := 0; i < len(v); i++ {
		switch c := v[i]; {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	if !digit && upper && len(v) <= 14 {
		return true // a constant's name: RSA, NFKC, ActiveStorage, PGPASSWORD
	}
	return digitsOnly(v)
}

// kwNamed: a keyword argument, name=value. Base64 padding wears the same
// shape, so a run of = that is padding - at the end on a length base64 can
// carry, or before a JWT's separator - is part of the value instead:
// Zm9vYmFyYmF6cXV1eA== and eyJ0eXAiOiJKV1QifQ==.eyJzdWIiOiIxIn0= are
// values, label= and max_length=100 are arguments' names.
func kwNamed(v string) bool {
	i := strings.IndexByte(v, '=')
	if i <= 0 || !kwArg.MatchString(v) {
		return false
	}
	j := i
	for j < len(v) && v[j] == '=' {
		j++
	}
	if j == len(v) { // a trailing run of =: padding on a length base64 can carry
		return len(v)%4 != 0 || j-i > 2
	}
	return v[j] != '.' // padding then a separator: a JWT segment, not name=value
}

// digitsOnly: a count or a size, not a secret (db.String(255)).
func digitsOnly(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < '0' || v[i] > '9' {
			return false
		}
	}
	return v != ""
}

// throughCall: whether the value sits inside a call's parentheses, which is
// where callArg's shapes live. Only a value read through a wrapper is held
// to that stricter test, so every pair read without one is unchanged.
func throughCall(text string, at int) bool {
	for j := at - 1; j >= 0; j-- {
		switch text[j] {
		case '"', '\'', '`', '\\', ' ', '\t':
		default:
			return text[j] == '('
		}
	}
	return false
}

// loudKey: a name that says credential on its own, so a value shaped
// id:secret under it is worth taking apart.
func loudKey(k string) bool {
	l := strings.ToLower(k)
	for _, w := range []string{"secret", "token", "password", "passwd", "credential", "apikey", "api_key", "api-key", "accesskey", "access_key", "auth", "privatekey", "private_key", "private-key"} {
		if strings.Contains(l, w) {
			return true
		}
	}
	return false
}

// colonHalves: exactly one colon, both sides long enough to be an ID and a
// secret, and neither a URL, a port, a time or a path.
func colonHalves(v string, i int) bool {
	if strings.Count(v, ":") != 1 || i < 2 || len(v)-i-1 < 8 || len(v) > 300 {
		return false
	}
	if strings.ContainsAny(v, " \t/\\@") || strings.Contains(v, "//") {
		return false
	}
	for _, half := range [2]string{v[:i], v[i+1:]} {
		if half == "" || !isWord(half) {
			return false
		}
	}
	return true
}

// isWord: letters, digits and the characters a credential uses.
func isWord(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_' || c == '-' || c == '.' || c == '+' || c == '=' || c == '~') {
			return false
		}
	}
	return true
}

// pairsIn applies the pair patterns to text, which starts at base in the
// file.
func pairsIn(text string, base int) []jsstr.Str {
	out := pairsAt(text)
	if base != 0 {
		for i := range out {
			if out[i].Start >= 0 {
				out[i].Start += base
				out[i].End += base
			}
		}
	}
	return out
}

func pairsAt(text string) []jsstr.Str {
	low := strings.ToLower(text)
	var out []jsstr.Str
	var add func(k, v string, at int)
	add = func(k, v string, at int) {
		v = strings.TrimRight(v, ".")
		if v == "" || modulePath.MatchString(v) || envVarName.MatchString(v) {
			// password = require("./pw"), token = getenv("API_TOKEN"):
			// a wrapper call may hold the module or the variable the
			// secret is read from, and neither is the secret
			return
		}
		if callArg(v) && throughCall(text, at) {
			// password = forms.CharField(label='Password'): reading
			// through a wrapper reaches the call's own arguments, and
			// an argument's name or a count is not the value
			return
		}
		out = append(out, jsstr.Str{Value: v, Key: k, Path: k, Start: at - 1, End: at + len(v) + 1, Chain: []string{"pair"}})
		// an id:secret value under a credential name: offer the secret half
		// too. A colon in the value made the whole pair unreadable, so a
		// token written "1234567:AAG…" was reported nowhere at all.
		if i := strings.IndexByte(v, ':'); i > 0 && loudKey(k) && colonHalves(v, i) {
			if a, b := v[:i], v[i+1:]; len(b) >= len(a) {
				add(k, b, at+i+1)
			} else {
				add(k, a, at)
			}
		}
	}
	if strings.ContainsAny(text, ":=") && anyIn(low, "pw", "pass", "pwd", "secret", "token", "key", "auth") {
		for _, m := range pairMatches(text) {
			if m[5] < len(text) && text[m[5]] == '/' {
				continue // cut at a slash: a fragment of base64 or a path, not the value
			}
			k, v := text[m[2]:m[3]], text[m[4]:m[5]]
			if m[2] >= 2 && text[m[2]-2:m[2]] == "${" {
				continue // ${NAME:+...}, ${NAME:-v}: shell expansion, read by shellDefault
			}
			quoted := m[4] > 0 && (text[m[4]-1] == '"' || text[m[4]-1] == '\'')
			if !quoted && (bareIdent.MatchString(v) || exprAfter.MatchString(text[m[5]:min(len(text), m[5]+4)])) {
				continue // code: Password = envNamespace + "...", pass = cond ? a : b
			}
			if k == "PASS" && strings.HasPrefix(v, "Test") {
				continue // go test output: --- PASS: TestX
			}
			add(k, v, m[4])
		}
	}
	if anyIn(low, "pass", "pwd") {
		for _, m := range spacePair.FindAllStringSubmatchIndex(text, -1) {
			add(text[m[2]:m[3]], text[m[4]:m[5]], m[4])
		}
	}
	// any secret-named key in logs, prose and command lines: SecretKey: x,
	// consumer_key = "x", :security_token=>"x", --env=LastFM.ApiKey=x.
	// The detectors judge the value; this only supplies the name.
	if anyIn(low, "secret", "token", "key", "credential") {
		for _, m := range namedPair.FindAllStringSubmatchIndex(text, -1) {
			k, v := text[m[2]:m[3]], text[m[4]:m[5]]
			if pairRe.MatchString(text[max(0, m[0]-1):m[5]]) || bareIdent.MatchString(v) {
				continue // the password pattern took it, or an identifier
			}
			add(k, v, m[4])
		}
	}
	if anyIn(low, "-u", "user") {
		for _, m := range curlUser.FindAllStringSubmatchIndex(text, -1) {
			add("password", text[m[4]:m[5]], m[4])
		}
	}
	if anyIn(low, "env") {
		for _, m := range envDefault.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			vs, ve := m[4], m[5]
			if vs < 0 {
				vs, ve = m[6], m[7]
			}
			out = append(out, jsstr.Str{Value: text[vs:ve], Key: name, Path: name, Call: "env-fallback:" + name, Start: vs - 1, End: ve + 1, Chain: []string{"env-default"}})
		}
	}
	if anyIn(low, "env") {
		for _, m := range envIndexDefault.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			out = append(out, jsstr.Str{Value: text[m[4]:m[5]], Key: name, Path: name, Call: "env-fallback:" + name, Start: m[4] - 1, End: m[5] + 1, Chain: []string{"env-default"}})
		}
	}
	if anyIn(low, "pass", "pwd", "pin") {
		for _, m := range proseIs.FindAllStringSubmatchIndex(text, -1) {
			add("password", strings.TrimRight(text[m[4]:m[5]], ".!?"), m[4])
		}
	}
	if anyIn(low, "define(") {
		for _, m := range phpDefine.FindAllStringSubmatchIndex(text, -1) {
			add(text[m[2]:m[3]], text[m[4]:m[5]], m[4])
		}
	}
	if anyIn(low, "${") {
		for _, m := range shellDefault.FindAllStringSubmatchIndex(text, -1) {
			name := text[m[2]:m[3]]
			out = append(out, jsstr.Str{Value: text[m[4]:m[5]], Key: name, Path: name, Call: "env-fallback:" + name, Start: m[4] - 1, End: m[5] + 1, Chain: []string{"env-default"}})
		}
	}
	if anyIn(low, "pass", "pwd", "secret", "token", "key", "sec") {
		for _, m := range envAssign.FindAllStringSubmatchIndex(text, -1) {
			add(text[m[2]:m[3]], text[m[4]:m[5]], m[4])
		}
	}
	// every name headerLine takes holds one of these (it is
	// case-insensitive, so they are looked for in low)
	if strings.Contains(low, ":") && anyIn(low, "authorization", "api-key", "apikey", "-token", "_token") {
		for _, m := range headerLine.FindAllStringSubmatchIndex(text, -1) {
			add(text[m[2]:m[3]], text[m[4]:m[5]], m[4])
		}
	}
	for _, re := range []*regexp.Regexp{pgpassLine, secureString, curlOpt, hereString, sqlPassword, sqlPasswordDQ} {
		if !specialPairHint(re, text, low) {
			continue
		}
		for _, m := range re.FindAllStringSubmatchIndex(text, -1) {
			add("password", text[m[2]:m[3]], m[2])
		}
	}
	// cliPassword is case-sensitive: its option names hold one of these
	// lower-case words as written, after a "-" or as "/p"
	if (strings.Contains(text, "-") && anyIn(text, "pass", "secret", "token", "api-key", "apikey", "access-key", "private-key")) || strings.Contains(text, "/p") {
		for _, m := range cliPassword.FindAllStringSubmatchIndex(text, -1) {
			k := strings.TrimLeft(strings.Fields(text[m[0]:m[2]])[0], "-/")
			k = strings.TrimRight(strings.SplitN(k, "=", 2)[0], ":")
			if k == "p" {
				k = "password"
			}
			add(k, text[m[2]:m[3]], m[2])
		}
	}
	for _, line := range lineSpans(text) {
		l := text[line[0]:line[1]]
		if !strings.Contains(l, "-p") || !cliUser.MatchString(l) {
			continue
		}
		for _, m := range cliShortP.FindAllStringSubmatchIndex(l, -1) {
			if v := l[m[2]:m[3]]; !allDigitsColon(v) {
				add("password", v, line[0]+m[2])
			}
		}
	}
	if anyIn(low, "password", "passphrase", "api key", "token") {
		for _, m := range passwordNext.FindAllStringSubmatchIndex(text, -1) {
			add("password", text[m[2]:m[3]], m[2])
		}
	}
	return out
}

func lineSpans(text string) [][2]int {
	var out [][2]int
	st := 0
	for i := 0; i <= len(text); i++ {
		if i == len(text) || text[i] == '\n' {
			out = append(out, [2]int{st, i})
			st = i + 1
		}
	}
	return out
}

func allDigitsColon(v string) bool {
	for i := 0; i < len(v); i++ {
		if (v[i] < '0' || v[i] > '9') && v[i] != ':' {
			return false
		}
	}
	return true
}

var (
	bareIdent = regexp.MustCompile(`^[A-Za-z_$][A-Za-z_$.]*[?!]?$`)
	exprAfter = regexp.MustCompile(`^\s*(?:[+?(.]|\|\||&&)`)
)

// Pairs exposes the inline-pair extractor for text found elsewhere (HTML
// comments).
func Pairs(text string) []jsstr.Str { return inlinePairs([]byte(text)) }

var languageExts = map[string]bool{".go": true, ".py": true, ".java": true, ".rb": true, ".php": true, ".cs": true,
	".kt": true, ".kts": true, ".swift": true, ".rs": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true,
	".scala": true, ".groovy": true, ".dart": true, ".lua": true, ".pl": true, ".m": true, ".r": true, ".ex": true, ".exs": true,
	".erl": true, ".hs": true, ".fs": true, ".vb": true, ".clj": true, ".jl": true, ".zig": true, ".nim": true}

func knownLanguage(name string) bool {
	return languageExts[strings.ToLower(path.Ext(strings.ReplaceAll(name, "\\", "/")))]
}

// expand derives extra candidates: KEY=value strings (compose environment
// lists, ADO.NET connection strings) and base64(user:pass) auth values.
func expand(in []jsstr.Str) []jsstr.Str {
	for i := range in {
		if genericKey(in[i].Key) {
			if p := parentKey(in[i].Path); p != "" {
				in[i].Key = p
			}
		}
	}
	out := in
	for _, s := range in {
		if strings.Contains(s.Value, "\n") && strings.Count(s.Value, "=") >= 1 && len(s.Value) < 1<<16 {
			// a config file inside a string (Go raw strings, heredocs)
			for _, n := range fromKeyValue([]byte(s.Value)) {
				n.Start, n.End, n.Chain = s.Start, s.End, append(append([]string{}, s.Chain...), n.Chain...)
				out = append(out, n)
			}
		}
		if strings.Contains(s.Value, "=") && strings.ContainsAny(s.Value, "?&") {
			for _, n := range QueryPairs(s.Value) {
				n.Start, n.End, n.Chain = s.Start, s.End, append(append([]string{}, s.Chain...), n.Chain...)
				out = append(out, n)
			}
		}
		if m := envPair.FindStringSubmatch(s.Value); m != nil && s.Key != m[1] {
			out = append(out, jsstr.Str{Value: unquote(m[2]), Key: m[1], Path: joinPath(s.Path, m[1]), Start: s.Start, End: s.End, Chain: append(s.Chain, "kv")})
		}
		if strings.Contains(s.Value, ";") && strings.Contains(s.Value, "=") {
			for _, m := range semiPair.FindAllStringSubmatch(s.Value, -1) {
				out = append(out, jsstr.Str{Value: strings.TrimSpace(m[2]), Key: strings.TrimSpace(m[1]), Path: joinPath(s.Path, strings.TrimSpace(m[1])), Start: s.Start, End: s.End, Chain: append(s.Chain, "kv")})
			}
		}
		// a JSON document written inside another string: a header value
		// is built as {"Apitoken":"{\"id\":\"...\"}"}, and the token
		// is a member of the inner document. One level of JSON is parsed
		// where the file itself is JSON; this reads the same nesting
		// wherever the string came from, with the outer key kept so the
		// inner value is still named by what holds it.
		if v := strings.TrimSpace(s.Value); len(v) > 1 && (v[0] == '{' || v[0] == '[') && strings.Contains(v, `"`) {
			for _, n := range jsonInJSON(s.Value, s.Key, s.Path, s.Start, s.End) {
				n.Chain = append(append([]string{}, s.Chain...), n.Chain...)
				out = append(out, n)
			}
		}
		// a key with a stray character around it: a value written as
		// "{BREGMJDKNDLKDkIAWZxvbfBEgrqi/e5qGcJ/..." is key material with
		// a brace in front, and one character outside the credential
		// alphabet makes every test that reads the whole value refuse it.
		// The longest run of that alphabet is offered under the same key
		// when it is most of what is there.
		if len(s.Value) >= 34 && len(s.Value) < 1<<12 && loudKey(s.Key) {
			if run := longestKeyRun(s.Value); len(run) >= 32 && len(run) != len(s.Value) && len(run)*5 >= len(s.Value)*3 {
				out = append(out, jsstr.Str{Value: run, Key: s.Key, Path: s.Path, Call: s.Call, Arg: s.Arg,
					Start: s.Start, End: s.End, Chain: append(append([]string{}, s.Chain...), "trim")})
			}
		}
		// a percent-encoded value: an OAuth signature, a WebIdentityToken
		// or a proxy password is URL-escaped where it is written, and the
		// escapes break every test that reads the value's character
		// classes. The decoded value keeps the key that named it.
		if pctEsc.MatchString(s.Value) && len(s.Value) < 1<<16 {
			// PathUnescape, not QueryUnescape: a "+" in a percent-encoded
			// base64 signature is a plus, not a space
			if dec, err := url.PathUnescape(s.Value); err == nil && dec != s.Value && !strings.ContainsAny(dec, "\x00\n") {
				out = append(out, jsstr.Str{Value: dec, Key: s.Key, Path: s.Path, Call: s.Call, Arg: s.Arg,
					Start: s.Start, End: s.End, Chain: append(append([]string{}, s.Chain...), "urldecode")})
			}
		}
		if strings.EqualFold(s.Key, "auth") || strings.EqualFold(s.Key, "_auth") {
			if b, err := base64.StdEncoding.DecodeString(s.Value); err == nil {
				if user, pass, ok := strings.Cut(string(b), ":"); ok && user != "" && pass != "" && !strings.ContainsAny(pass, "\x00\n") {
					out = append(out, jsstr.Str{Value: pass, Key: "password", Path: joinPath(s.Path, "password"), Start: s.Start, End: s.End, Chain: append(s.Chain, "base64", "userpass")})
				}
			}
		}
	}
	return out
}

var (
	// pctEsc: at least two percent escapes, so a lone "%" in prose or a
	// format string is not decoded
	pctEsc   = regexp.MustCompile(`%[0-9A-Fa-f]{2}[^%]*%[0-9A-Fa-f]{2}|^%[0-9A-Fa-f]{2}`)
	envPair  = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_.\-]{1,64})=(.+)$`)
	semiPair = regexp.MustCompile(`(?:^|;)\s*([A-Za-z][A-Za-z0-9 _]{1,30})\s*=\s*([^;]+)`)
)

// genericKey: names that say nothing about the value; the parent element
// names it (Terraform default, CloudFormation Default, <string> in XML).
func genericKey(k string) bool {
	switch strings.ToLower(k) {
	case "default", "value", "val", "string", "text", "data", "content", "defaultvalue", "default_value":
		return true
	}
	return false
}

func parentKey(p string) string {
	segs := strings.Split(p, ".")
	for i := len(segs) - 2; i >= 0; i-- {
		if s := segs[i]; s != "" && !genericKey(s) && !allDigitsColon(s) {
			return s
		}
	}
	return ""
}

func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	return a + "." + b
}

// ---- JSON ----

func fromJSON(content []byte) []jsstr.Str {
	if t := bytes.TrimSpace(content); len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return nil // a bare JSON string or number: no keys to read
	}
	if !json.Valid(content) {
		return nil
	}
	dec := json.NewDecoder(bytes.NewReader(content))
	dec.UseNumber()
	type frame struct {
		object    bool
		key       string
		expectKey bool
		name      string // sibling "name"/"key" value: {"name":"X","value":"v"}
		valueIdx  int    // index in out of a "value" string waiting for its name
	}
	var stack []frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].object {
			stack[n-1].expectKey = true
		}
	}
	out := make([]jsstr.Str, 0, 64)
	for {
		tok, err := dec.Token()
		if err != nil {
			break
		}
		end := int(dec.InputOffset())
		switch t := tok.(type) {
		case json.Delim:
			switch t {
			case '{', '[':
				stack = append(stack, frame{object: t == '{', expectKey: t == '{', valueIdx: -1})
			default:
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				valueDone()
			}
		case string:
			if n := len(stack); n > 0 && stack[n-1].object && stack[n-1].expectKey {
				stack[n-1].key, stack[n-1].expectKey = t, false
				continue
			}
			if t != "" {
				key := ""
				var parts []string
				for _, f := range stack {
					if f.object && f.key != "" {
						parts = append(parts, f.key)
						key = f.key
					}
				}
				st := end - len(t) - 2
				if st < 0 || st >= len(content) || content[st] != '"' {
					st = -1
					if i := bytes.LastIndexByte(content[:end-1], '"'); i >= 0 {
						if j := bytes.LastIndexByte(content[:i], '"'); j >= 0 {
							st = j
						}
					}
				}
				p := strings.Join(parts, ".")
				top := &stack[len(stack)-1]
				if top.object {
					switch {
					case nameKey(top.key):
						top.name = t
						if top.valueIdx >= 0 && top.valueIdx < len(out) {
							out[top.valueIdx].Key = t
						}
					case valueKey(top.key) && top.name != "":
						key = top.name
					case valueKey(top.key):
						top.valueIdx = len(out)
					}
				}
				out = append(out, jsstr.Str{Value: t, Key: key, Path: p, Start: st, End: end, Chain: []string{"json"}})
				out = append(out, jsonInJSON(t, key, p, st, end)...)
			}
			valueDone()
		default:
			valueDone()
		}
	}
	return out
}

func nameKey(k string) bool {
	switch k {
	case "name", "Name", "key", "Key", "NAME", "KEY", "variable", "Variable", "ParameterKey", "parameterKey":
		return true
	}
	return false
}

func valueKey(k string) bool {
	switch k {
	case "value", "Value", "VALUE", "secretValue", "SecretValue", "ParameterValue", "parameterValue", "defaultValue":
		return true
	}
	return false
}

// jsonInJSON parses a string value that is itself JSON.
func jsonInJSON(t, key, p string, st, end int) []jsstr.Str {
	tt := strings.TrimSpace(t)
	if len(tt) < 2 || (tt[0] != '{' && tt[0] != '[') {
		return nil
	}
	inner := fromJSON([]byte(tt))
	for i := range inner {
		inner[i].Start, inner[i].End = st, end
		// the inner key names the value when it says anything about it.
		// A document written inside a credential-named string carries
		// its own, often meaningless, member names ("Apitoken":
		// "{\"ejj\":\"739z…\"}"), and reading those as the value's name
		// threw away the only name that said what the value was.
		if inner[i].Key == "" || !loudKey(inner[i].Key) && loudKey(key) {
			inner[i].Key = key
		}
		inner[i].Path = joinPath(p, inner[i].Path)
		inner[i].Chain = append(inner[i].Chain, "json-in-json")
	}
	return inner
}

func endOf(st int, v string) int {
	if st < 0 {
		return -1
	}
	return st + len(v) + 2
}

// ---- YAML ----

func fromYAML(content []byte) []jsstr.Str {
	var out []jsstr.Str
	dec := yaml.NewDecoder(bytes.NewReader(content))
	fd := &finder{text: string(content)}
	for i := 0; i < 64; i++ { // multi-document files
		var doc yaml.Node
		if err := dec.Decode(&doc); err != nil {
			break
		}
		walkYAML(&doc, "", "", fd, &out, 0)
	}
	return out
}

func walkYAML(n *yaml.Node, key, p string, fd *finder, out *[]jsstr.Str, depth int) {
	if n == nil || depth > 64 {
		return
	}
	switch n.Kind {
	case yaml.DocumentNode, yaml.SequenceNode:
		for _, c := range n.Content {
			walkYAML(c, key, p, fd, out, depth+1)
		}
	case yaml.MappingNode:
		for i := 0; i+1 < len(n.Content); i += 2 {
			k := n.Content[i].Value
			walkYAML(n.Content[i+1], k, joinPath(p, k), fd, out, depth+1)
		}
	case yaml.AliasNode:
	case yaml.ScalarNode:
		v := strings.TrimRight(n.Value, "\n")
		if v == "" || n.Tag == "!!bool" || n.Tag == "!!null" || n.Tag == "!!int" || n.Tag == "!!float" {
			return
		}
		st := -1
		if len(v) >= 4 {
			if st = fd.find(v); st >= 0 {
				st--
			}
		}
		*out = append(*out, jsstr.Str{Value: v, Key: key, Path: p, Start: st, End: endOf(st, v), Chain: []string{"yaml"}})
	}
}

// ---- key = value text ----

var (
	kvLine    = regexp.MustCompile(`^\s*(?:-\s+)?(?:export\s+|set\s+|ENV\s+|ARG\s+)?(["']?[A-Za-z_][A-Za-z0-9_.\-/:@\[\]"']{0,80}?)\s*(?:\?=|\+=|::=|:=|=|:|\s)\s*(.+?)\s*$`)
	iniHeader = regexp.MustCompile(`^\s*\[([^\]]{1,80})\]\s*$`)
	hclBlock  = regexp.MustCompile(`^(?:variable|output|locals|resource\s+"[^"]+"|data\s+"[^"]+"|parameter|secret)\s+"([^"]{1,80})"\s*\{\s*$`)
	netrcPair = regexp.MustCompile(`\b(password|passwd|login|machine|token)\s+(\S+)`)
)

func fromKeyValue(content []byte) []jsstr.Str {
	text := string(content)
	// join backslash-newline continuations (shell, properties)
	joined := strings.ReplaceAll(strings.ReplaceAll(text, "\\\r\n", ""), "\\\n", "")
	lines := strings.Split(joined, "\n")
	var out []jsstr.Str
	fd := &finder{text: text}
	section := ""
	inMulti, multiKey, multiBuf := false, "", strings.Builder{}
	quoteKey, quoteLines := "", 0 // KEY=" on its own line: one value per line until the closing quote
	for _, line := range lines {
		t := strings.TrimSpace(line)
		if quoteKey != "" {
			if t == `"` || quoteLines >= 50 {
				quoteKey = ""
				continue
			}
			quoteLines++
			if v := strings.TrimSuffix(t, `"`); v != "" {
				out = append(out, kvStr(fd, quoteKey, section, v, "kv-multiline"))
			}
			if strings.HasSuffix(t, `"`) {
				quoteKey = ""
			}
			continue
		}
		if inMulti {
			if i := strings.Index(t, `"""`); i >= 0 {
				multiBuf.WriteString(t[:i])
				out = append(out, kvStr(fd, multiKey, section, multiBuf.String(), "toml-multiline"))
				inMulti = false
				continue
			}
			multiBuf.WriteString(t)
			continue
		}
		if t == "" || strings.HasPrefix(t, "#") || strings.HasPrefix(t, ";") || strings.HasPrefix(t, "//") {
			continue
		}
		if m := iniHeader.FindStringSubmatch(t); m != nil {
			section = strings.Trim(m[1], `"' `)
			continue
		}
		if m := hclBlock.FindStringSubmatch(t); m != nil {
			section = m[1] // variable "db_password" { default = "..." }
			continue
		}
		for _, m := range netrcPair.FindAllStringSubmatch(t, -1) {
			if m[1] == "password" || m[1] == "passwd" || m[1] == "token" {
				out = append(out, kvStr(fd, m[1], section, m[2], "netrc"))
			}
		}
		m := kvLine.FindStringSubmatch(t)
		if m == nil {
			continue
		}
		k, v := strings.Trim(m[1], `"'`), m[2]
		if strings.HasPrefix(v, `"""`) {
			rest := v[3:]
			if i := strings.Index(rest, `"""`); i >= 0 {
				out = append(out, kvStr(fd, k, section, rest[:i], "toml"))
			} else {
				inMulti, multiKey = true, k
				multiBuf.Reset()
				multiBuf.WriteString(rest)
			}
			continue
		}
		// .npmrc: //registry.npmjs.org/:_authToken=VALUE
		if i := strings.LastIndex(k, ":"); i >= 0 && strings.HasPrefix(k, "//") {
			k = k[i+1:]
		}
		if v == `"` {
			quoteKey, quoteLines = k, 0
			continue
		}
		v = stripInlineComment(v)
		if v == "" || v == "{" || v == "[" || v == ">-" || v == "|" || v == ">" {
			continue
		}
		out = append(out, kvStr(fd, k, section, unquote(v), "kv"))
	}
	return out
}

func stripInlineComment(v string) string {
	if len(v) > 0 && (v[0] == '"' || v[0] == '\'') {
		return v
	}
	if i := strings.Index(v, " #"); i >= 0 {
		v = v[:i]
	}
	return strings.TrimSpace(v)
}

// finder locates values in order: values come in file order, so each
// search starts where the last one was found (linear, not quadratic).
type finder struct {
	text string
	pos  int
}

func (f *finder) find(v string) int {
	if v == "" {
		return -1
	}
	if i := strings.Index(f.text[f.pos:], v); i >= 0 {
		f.pos += i
		return f.pos
	}
	return -1 // not verbatim in the text (unescaped, joined lines)
}

// findJoined locates a value that the backslash-newline join stitched
// from several source lines: it must match the text with only the
// backslash-newline pairs taken out. It returns the source span, or -1.
func (f *finder) findJoined(v string) (int, int) {
	if len(v) < 8 {
		return -1, -1
	}
	head := v[:8]
	for from := f.pos; from < len(f.text); {
		i := strings.Index(f.text[from:], head)
		if i < 0 {
			return -1, -1
		}
		st := from + i
		j, k := st, 0
		for k < len(v) && j < len(f.text) {
			switch {
			case strings.HasPrefix(f.text[j:], "\\\r\n"):
				j += 3
			case strings.HasPrefix(f.text[j:], "\\\n"):
				j += 2
			case f.text[j] == v[k]:
				j++
				k++
			default:
				k = -1
			}
			if k < 0 {
				break
			}
		}
		if k == len(v) {
			f.pos = st
			return st, j
		}
		from = st + 1
	}
	return -1, -1
}

func kvStr(fd *finder, k, section, v, step string) jsstr.Str {
	st := fd.find(v)
	if st < 0 {
		// a value continued over lines with a trailing backslash
		if js, je := fd.findJoined(v); js >= 0 {
			return jsstr.Str{Value: v, Key: k, Path: joinPath(section, k), Start: js - 1, End: je + 1, Chain: []string{step}}
		}
	}
	if st >= 0 {
		st--
	}
	return jsstr.Str{Value: v, Key: k, Path: joinPath(section, k), Start: st, End: endOf(st, v), Chain: []string{step}}
}

func unquote(v string) string {
	v = strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), ","))
	v = strings.TrimSuffix(v, ";")
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'' || v[0] == '`') && v[len(v)-1] == v[0] {
		return v[1 : len(v)-1]
	}
	// "value",   // a trailing comment
	if len(v) >= 2 && (v[0] == '"' || v[0] == '\'') {
		for j := 1; j < len(v); j++ {
			if v[j] == '\\' {
				j++
				continue
			}
			if v[j] == v[0] {
				rest := strings.TrimSpace(v[j+1:])
				rest = strings.TrimLeft(rest, ",;")
				rest = strings.TrimSpace(rest)
				if rest == "" || strings.HasPrefix(rest, "//") || strings.HasPrefix(rest, "#") {
					return v[1:j]
				}
				break
			}
		}
	}
	return v
}

// ---- XML ----

var (
	xmlAttr = regexp.MustCompile(`([A-Za-z_][\w:.\-]*)\s*=\s*"([^"]*)"`)
	xmlElem = regexp.MustCompile(`<([A-Za-z_][\w:.\-]*)[^>]*>([^<]{1,1000})</([A-Za-z_][\w:.\-]*)>`)
	plistKV = regexp.MustCompile(`<key>\s*([^<]{1,120}?)\s*</key>\s*<string>([^<]{1,1000})</string>`)
	xmlKV   = regexp.MustCompile(`(?i)<add\s+key\s*=\s*"([^"]+)"\s+value\s*=\s*"([^"]*)"`)
	// Android resources (res/values/*.xml): <string name="api_key">AIza…</string>,
	// <item name="secret">…</item>. The name attribute is the key, not the tag.
	androidRes = regexp.MustCompile(`(?s)<(?:string|item)\s+name\s*=\s*"([^"]+)"[^>]*>(.*?)</(?:string|item)>`)
	// AndroidManifest.xml: <meta-data android:name="…" android:value="…"/>, either
	// attribute order.
	androidMeta  = regexp.MustCompile(`(?i)<meta-data\s+[^>]*?android:name\s*=\s*"([^"]+)"[^>]*?android:value\s*=\s*"([^"]*)"`)
	androidMeta2 = regexp.MustCompile(`(?i)<meta-data\s+[^>]*?android:value\s*=\s*"([^"]*)"[^>]*?android:name\s*=\s*"([^"]+)"`)
)

func fromXML(content []byte) []jsstr.Str {
	text := string(content)
	var out []jsstr.Str
	for _, m := range plistKV.FindAllStringSubmatchIndex(text, -1) {
		v := strings.TrimSpace(text[m[4]:m[5]])
		out = append(out, jsstr.Str{Value: v, Key: text[m[2]:m[3]], Path: text[m[2]:m[3]], Start: m[4] - 1, End: m[5] + 1, Chain: []string{"xml", "plist"}})
	}
	for _, m := range xmlKV.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, jsstr.Str{Value: text[m[4]:m[5]], Key: text[m[2]:m[3]], Path: text[m[2]:m[3]], Start: m[4] - 1, End: m[5] + 1, Chain: []string{"xml"}})
	}
	for _, m := range xmlAttr.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, jsstr.Str{Value: text[m[4]:m[5]], Key: text[m[2]:m[3]], Path: text[m[2]:m[3]], Start: m[4] - 1, End: m[5] + 1, Chain: []string{"xml"}})
	}
	for _, m := range xmlElem.FindAllStringSubmatchIndex(text, -1) {
		if text[m[2]:m[3]] != text[m[6]:m[7]] {
			continue
		}
		v := strings.TrimSpace(text[m[4]:m[5]])
		out = append(out, jsstr.Str{Value: v, Key: text[m[2]:m[3]], Path: text[m[2]:m[3]], Start: m[4] - 1, End: m[5] + 1, Chain: []string{"xml"}})
	}
	for _, m := range androidRes.FindAllStringSubmatchIndex(text, -1) {
		v := strings.TrimSpace(text[m[4]:m[5]])
		out = append(out, jsstr.Str{Value: v, Key: text[m[2]:m[3]], Path: text[m[2]:m[3]], Start: m[4], End: m[5], Chain: []string{"xml", "android"}})
	}
	for _, m := range androidMeta.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, jsstr.Str{Value: text[m[4]:m[5]], Key: text[m[2]:m[3]], Path: text[m[2]:m[3]], Start: m[4] - 1, End: m[5] + 1, Chain: []string{"xml", "android"}})
	}
	for _, m := range androidMeta2.FindAllStringSubmatchIndex(text, -1) {
		out = append(out, jsstr.Str{Value: text[m[2]:m[3]], Key: text[m[4]:m[5]], Path: text[m[4]:m[5]], Start: m[2] - 1, End: m[3] + 1, Chain: []string{"xml", "android"}})
	}
	return out
}

// ---- other languages ----

var (
	assignRe = regexp.MustCompile("(?m)([A-Za-z_$][\\w$.\\->\\[\\]\"']{0,80}?)[\"']?\\s*(?::=|=>|\\.=|\\+=|\\?\\?=|\\|\\|=|=|:)\\s*[@rbuf]{0,2}([\"'`])((?:\\\\.|[^\\\\])*?)([\"'`])")
	strLit   = regexp.MustCompile("([\"'`])((?:\\\\.|[^\\\\\\n])*?)([\"'`])")
	codeSpan = regexp.MustCompile("`([^`\\n]{6,512})`")
	// name: Type = "v" (Scala, Kotlin, Python, TS), #define / %global NAME "v",
	// name == "v" / name != "v"
	keyedLit = regexp.MustCompile(`(?m)(?:([A-Za-z_]\w*)\s*:\s*[A-Za-z_][\w.<>\[\]?]*\s*=|^\s*[#%](?:define|global)\s+([A-Za-z_]\w*)|([A-Za-z_]\w*)\s*[!=]==?)\s*(["'])((?:\\.|[^\\\n])*?)(["'])`)
)

// tupleLHS: the names of a multiple assignment, a, b = / a, b := (Python,
// Ruby, Lua, Go), up to the operator.
var tupleLHS = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z_][\w.]*(?:[ \t]*,[ \t]*[A-Za-z_][\w.]*)+)[ \t]*:?=[ \t]*`)

// tupleAssign pairs each name of login, password = 'u', 'p' with its own
// literal. Every value on the right must be a literal and their count must
// match the names, or nothing is paired.
func tupleAssign(text string, seen map[int]bool) []jsstr.Str {
	if !strings.Contains(text, ",") || !strings.Contains(text, "=") {
		return nil
	}
	var out []jsstr.Str
	for _, m := range tupleLHS.FindAllStringSubmatchIndex(text, -1) {
		names := strings.Split(text[m[2]:m[3]], ",")
		type lit struct{ v0, v1 int }
		var lits []lit
		i := m[1]
		for len(lits) < len(names) {
			if len(lits) > 0 {
				j := i
				for j < len(text) && (text[j] == ' ' || text[j] == '\t') {
					j++
				}
				if j >= len(text) || text[j] != ',' {
					break
				}
				i = j + 1
				for i < len(text) && (text[i] == ' ' || text[i] == '\t') {
					i++
				}
			}
			l := strLit.FindStringSubmatchIndex(text[i:])
			if l == nil || l[0] != 0 || text[i+l[2]:i+l[3]] != text[i+l[6]:i+l[7]] {
				break
			}
			lits = append(lits, lit{i + l[4], i + l[5]})
			i += l[1]
		}
		if len(lits) != len(names) {
			continue
		}
		for k, n := range names {
			key := strings.TrimSpace(n)
			if d := strings.LastIndexByte(key, '.'); d >= 0 {
				key = key[d+1:]
			}
			v0, v1 := lits[k].v0, lits[k].v1
			if seen[v0] {
				continue
			}
			seen[v0] = true
			out = append(out, jsstr.Str{Value: unescape(text[v0:v1]), Key: key, Path: key, Start: v0 - 1, End: v1 + 1, Chain: []string{"code", "tuple"}})
		}
	}
	return out
}

func fromCode(content []byte) []jsstr.Str {
	text := string(content)
	var out []jsstr.Str
	seen := map[int]bool{}
	for _, m := range keyedLit.FindAllStringSubmatchIndex(text, -1) {
		if text[m[8]:m[9]] != text[m[12]:m[13]] || seen[m[10]] {
			continue
		}
		key := ""
		for g := 1; g <= 3; g++ {
			if m[2*g] >= 0 {
				key = text[m[2*g]:m[2*g+1]]
			}
		}
		seen[m[10]] = true
		out = append(out, jsstr.Str{Value: unescape(text[m[10]:m[11]]), Key: key, Path: key, Start: m[10] - 1, End: m[11] + 1, Chain: []string{"code"}})
	}
	// a, b = 'x', 'y' first: assignRe would read b = 'x'
	out = append(out, tupleAssign(text, seen)...)
	for _, m := range assignRe.FindAllStringSubmatchIndex(text, -1) {
		if text[m[4]:m[5]] != text[m[8]:m[9]] || seen[m[6]] {
			continue
		}
		key := strings.Trim(text[m[2]:m[3]], `"'[]`)
		if i := strings.LastIndexAny(key, ".>"); i >= 0 {
			key = key[i+1:]
		}
		v := unescape(text[m[6]:m[7]])
		seen[m[6]] = true
		out = append(out, jsstr.Str{Value: v, Key: key, Path: key, Start: m[6] - 1, End: m[7] + 1, Chain: []string{"code"}})
	}
	// compared with a literal: headers["X-Api-Key"] != "v",
	// request.headers.get("X-Token") == "v", "v" == token
	// group numbers per pattern: name, open quote, value, close quote
	for _, cmp := range []struct {
		re                *regexp.Regexp
		name, q1, val, q2 int
	}{{compareSub, 1, 2, 3, 4}, {compareYoda, 4, 1, 2, 3}} {
		if !strings.Contains(text, "==") && !strings.Contains(text, "!=") {
			break
		}
		for _, g := range cmp.re.FindAllStringSubmatchIndex(text, -1) {
			at := func(i int) (int, int) { return g[2*i], g[2*i+1] }
			n0, n1 := at(cmp.name)
			a0, a1 := at(cmp.q1)
			b0, b1 := at(cmp.q2)
			v0, v1 := at(cmp.val)
			if text[a0:a1] != text[b0:b1] || seen[v0] || v1-v0 < 6 {
				continue
			}
			m := []int{0, 0, n0, n1, 0, 0, v0, v1}
			key := text[m[2]:m[3]]
			if i := strings.LastIndexByte(key, '.'); i >= 0 {
				key = key[i+1:]
			}
			seen[m[6]] = true
			out = append(out, jsstr.Str{Value: unescape(text[m[6]:m[7]]), Key: key, Path: key, Start: m[6] - 1, End: m[7] + 1, Chain: []string{"code", "compare"}})
		}
	}
	// f("NAME", "value"): setProperty, setenv, put, header calls
	for _, m := range callPair.FindAllStringSubmatchIndex(text, -1) {
		if seen[m[4]] {
			continue
		}
		seen[m[4]] = true
		key := text[m[2]:m[3]]
		// a credential built from a name and a secret names the second
		// argument, not the first: new GitCredential("alice", "x") set
		// the key to "alice", which says nothing about the value
		if call, _ := callAt(text, m[2]-1); call != "" {
			if k := setterKey(call, 2); k != "" {
				key = k
			}
		}
		out = append(out, jsstr.Str{Value: unescape(text[m[4]:m[5]]), Key: key, Path: key, Start: m[4] - 1, End: m[5] + 1, Chain: []string{"code", "call-pair"}})
	}
	// Ruby: set(:auth0, :secret, 'v'), set :session_secret, 'v' - the
	// symbol right before the literal names it
	if strings.Contains(text, ":") {
		for _, m := range symbolArg.FindAllStringSubmatchIndex(text, -1) {
			if text[m[4]:m[5]] != text[m[8]:m[9]] || seen[m[6]] {
				continue
			}
			seen[m[6]] = true
			key := text[m[2]:m[3]]
			out = append(out, jsstr.Str{Value: unescape(text[m[6]:m[7]]), Key: key, Path: key, Start: m[6] - 1, End: m[7] + 1, Chain: []string{"code", "symbol-arg"}})
		}
	}
	lits := strLit.FindAllStringSubmatchIndex(text, -1)
	for _, m := range lits {
		if seen[m[4]] || text[m[2]:m[3]] != text[m[6]:m[7]] || m[5]-m[4] < 6 {
			continue
		}
		call, arg := callAt(text, m[0])
		call = jwtLibCall(text, call)
		key := setterKey(call, arg)
		if strings.HasPrefix(call, "=") {
			key, call = call[1:], ""
			if i := strings.LastIndexByte(key, '.'); i >= 0 {
				key = key[i+1:]
			}
		}
		if m[5]-m[4] < 8 && key == "" {
			continue
		}
		out = append(out, jsstr.Str{Value: unescape(text[m[4]:m[5]]), Key: key, Path: key, Call: call, Arg: arg, Start: m[4] - 1, End: m[5] + 1, Chain: []string{"code"}})
	}
	// runs of literals joined by + or adjacency: "-----BEGIN…\n" + "MII…"
	var run strings.Builder
	runStart, runN, prevEnd := -1, 0, -1
	flush := func() {
		if runN >= 2 && run.Len() >= 16 {
			out = append(out, jsstr.Str{Value: run.String(), Start: runStart, End: prevEnd, Chain: []string{"code", "concat"}})
		}
		run.Reset()
		runStart, runN = -1, 0
	}
	for _, m := range lits {
		if text[m[2]:m[3]] != text[m[6]:m[7]] {
			continue
		}
		if prevEnd >= 0 && !joinGap.MatchString(text[prevEnd:m[0]]) {
			flush()
		}
		if runStart < 0 {
			runStart = m[0]
		}
		run.WriteString(unescape(text[m[4]:m[5]]))
		runN++
		prevEnd = m[1]
	}
	flush()
	return out
}

// callAt finds the call whose argument list holds the literal starting at
// i: f("x"), obj.f(a, "x"), new F(a, "x"). A decoder wrapped around the
// literal (setCipherKey(Base64.decode("..."))) is looked through, so the
// outer call names what the value is for. Arg is 1-based.
func callAt(text string, i int) (string, int) {
	arg, depth := 1, 0
	lo := i - 400
	if lo < 0 {
		lo = 0
	}
	j := i - 1
	for ; j >= lo; j-- {
		c := text[j]
		switch c {
		case '"', '\'':
			// skip back over another literal on the same line
			k := strings.LastIndexByte(text[lo:j], c)
			if k < 0 || strings.ContainsRune(text[lo+k:j], '\n') {
				return "", 0
			}
			j = lo + k
		case ',':
			if depth == 0 {
				arg++
			}
		case ')', ']':
			depth++
		case '}':
			// a dict or object literal passed before the value:
			// jwt.encode({"sub": 1}, "key") - step over it as over (...)
			if !argBrace(text, lo, j) {
				return "", 0
			}
			depth++
		case '{':
			if depth == 0 {
				return "", 0
			}
			depth--
		case '[', ';', '=':
			if depth == 0 || c == ';' {
				return "", 0
			}
			depth--
		case '(':
			if depth > 0 {
				depth--
				continue
			}
			name, start := identBefore(text, j)
			if name == "" {
				return "", 0
			}
			if arg == 1 && decoderName.MatchString(name) {
				k := start - 1
				if k >= 1 && text[k-1:k+1] == "[]" {
					k -= 2 // Go []byte("...")
				}
				for k >= 0 && (text[k] == ' ' || text[k] == '\t') {
					k--
				}
				if k >= 0 && text[k] == '(' {
					if outer, _ := identBefore(text, k); outer != "" && !decoderName.MatchString(outer) {
						return outer, 1
					}
				}
				// cipherKey = Base64.decode("..."): the assigned name
				if k >= 1 && text[k] == '=' && !strings.ContainsRune("=!<>", rune(text[k-1])) {
					if v, _ := identBefore(text, k); v != "" && !strings.Contains(v, " ") {
						return "=" + v, 0
					}
				}
			}
			return name, arg
		}
	}
	return "", 0
}

// jwtLibCall names a bare sign/verify/encode/decode by the JWT library
// the text imports it from: `import { verify } from "jsonwebtoken"` then
// verify(token, "key") is jsonwebtoken.verify, whose second argument is
// the signing key. Without such an import the bare name says nothing.
func jwtLibCall(text, call string) string {
	switch call {
	case "sign", "verify":
		if strings.Contains(text, "jsonwebtoken") {
			return "jsonwebtoken." + call
		}
	case "encode", "decode":
		if strings.Contains(text, "from jwt import") {
			return "jwt." + call
		}
	}
	return call
}

// argBrace: the "}" at text[j] closes a literal inside an argument list,
// not a block: a "," or "(" follows its matching "{" back in the text
// before any statement end. A block's "{" follows ")" or a keyword, and a
// value after a block is not an argument of anything before it.
func argBrace(text string, lo, j int) bool {
	depth := 0
	for k := j; k >= lo; k-- {
		switch text[k] {
		case '}':
			depth++
		case '{':
			depth--
			if depth == 0 {
				p := k - 1
				for p >= lo && (text[p] == ' ' || text[p] == '\t' || text[p] == '\n' || text[p] == '\r') {
					p--
				}
				return p >= lo && (text[p] == ',' || text[p] == '(')
			}
		case ';':
			return false
		}
	}
	return false
}

// identBefore reads the dotted name (with "new ") ending just before text[j].
func identBefore(text string, j int) (string, int) {
	e := j
	for e > 0 && (text[e-1] == ' ' || text[e-1] == '\t') {
		e--
	}
	b := e
	for b > 0 {
		c := text[b-1]
		if c == '_' || c == '.' || c == '$' || c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c == ':' && b >= 2 && text[b-2] == ':' {
			b--
			if c == ':' {
				b--
			}
			continue
		}
		break
	}
	name := strings.Trim(text[b:e], ".:")
	if name == "" || name[0] >= '0' && name[0] <= '9' {
		return "", 0
	}
	switch name {
	case "if", "for", "while", "switch", "return", "catch", "print", "println", "printf", "puts", "echo":
		return "", 0
	}
	if b >= 4 && text[b-4:b] == "new " {
		return "new " + name, b - 4
	}
	return name, b
}

var decoderName = regexp.MustCompile(`(?i)(?:^|\.)(?:decode|decodeBase64|decodeHex|parseBase64Binary|parseHexBinary|fromBase64String|b64decode|unhexlify|fromhex|hex2bin|base64_decode|getBytes|toCharArray|toByteArray|bytes|byte|from)$`)

// setterKey: the property a literal is set to through a setter or a
// credential constructor: setPassword("x"), SetPassword("x"),
// new PasswordAuthentication("u", "x"), getConnection(url, "u", "x").
func setterKey(call string, arg int) string {
	if call == "" {
		return ""
	}
	last := call
	if k := strings.LastIndexAny(call, ". :"); k >= 0 {
		last = call[k+1:]
	}
	switch {
	case arg == 1 && len(last) > 3 && (strings.HasPrefix(last, "set") || strings.HasPrefix(last, "Set")) && last[3] >= 'A' && last[3] <= 'Z':
		return strings.ToLower(last[3:4]) + last[4:]
	case arg == 1 && credentialMaker.MatchString(last):
		// a call that makes the credential names it: CreateKey("x"),
		// buildAccessToken("x"), newPassword("x")
		return credentialWord(last)
	case arg == 2 && (last == "PasswordAuthentication" || last == "UsernamePasswordCredentials" || last == "UsernamePasswordAuthenticationToken" || last == "NetworkCredential" || last == "BasicAWSCredentials" || last == "StaticCredentialsProvider"):
		return "password"
	case arg == 2 && credentialPair.MatchString(last):
		// a credential built from a user and a secret, in that order:
		// new GitCredential("alice", "x"), BasicAuth("user", "x")
		return "password"
	case arg == 3 && (call == "DriverManager.getConnection" || last == "connect" && strings.Contains(strings.ToLower(call), "mysql")):
		return "password"
	}
	return ""
}

var (
	// credentialMaker: a call that makes or wraps the credential and ends
	// in the word for it, so the argument is the value. The word has to
	// end the name: setKeyboard, createKeyframe and tokenize do not name
	// a credential.
	credentialMaker = regexp.MustCompile(`(?i)^(?:create|make|build|new|with|of|from|parse|wrap|encode)[_\-]?(key|token|secret|password|passphrase|credential|apikey|accesskey|privatekey)$`)
	// credentialPair: a credential built from a name and a secret, the
	// secret second.
	credentialPair = regexp.MustCompile(`(?i)(?:credential|credentials|basicauth|userpass|usernamepassword|login|authentication)$`)
)

// credentialWord returns the credential word a maker call ends in, as a
// key: CreateKey -> key, buildAccessToken -> accessToken.
func credentialWord(last string) string {
	m := credentialMaker.FindStringSubmatch(last)
	if m == nil {
		return ""
	}
	return strings.ToLower(m[1])
}

var (
	// compareSub: x["Name"] / x.get("Name") compared with a literal; the
	// subscript names the value. Groups: 1 name, 2 quote, 3 value, 4 quote.
	compareSub = regexp.MustCompile(`(?:\[\s*|\.get\(\s*)["']([A-Za-z][\w\-]{1,63})["']\s*[\])]\s*[!=]==?\s*(["'])((?:\\.|[^\\\n])*?)(["'])`)
	// compareYoda: "v" == name, the literal first. Groups as compareSub,
	// the name last.
	compareYoda = regexp.MustCompile(`(["'])((?:\\.|[^\\\n])*?)(["'])\s*[!=]==?\s*([A-Za-z_][\w.]{0,80})`)
)

// symbolArg: a Ruby symbol followed by a string literal as the next
// argument: (:auth0, :secret, 'v') or set :session_secret, 'v'.
var symbolArg = regexp.MustCompile(`[(\s,]:([A-Za-z_]\w{1,64})\s*,\s*(["'])([^"'\n]{4,512})(["'])\s*(?:[,)]|$|\n)`)

var callPair = regexp.MustCompile(`\(\s*["']([A-Za-z_][\w.\-]{2,64})["']\s*,\s*["']([^"'\n]{4,512})["']\s*[,)]`)

var joinGap = regexp.MustCompile(`^[\s+\\.]*$`)

func unescape(s string) string {
	if !strings.Contains(s, `\`) {
		return s
	}
	// quote the bare " only: an escaped \" is already a quote
	var b strings.Builder
	b.WriteByte('"')
	bs := 0
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '"' && bs%2 == 0 {
			b.WriteByte('\\')
		}
		if c == '\\' {
			bs++
		} else {
			bs = 0
		}
		b.WriteByte(c)
	}
	if bs%2 == 1 {
		b.WriteByte('\\') // a trailing lone backslash
	}
	b.WriteByte('"')
	if v, ok := jsstr.Unquote([]byte(b.String())); ok {
		return v
	}
	return s
}

// jsonLines walks lines (or comma-terminated fragments) of a text file
// that are JSON objects: log records, examples in docs, NDJSON.
func jsonLines(content []byte) []jsstr.Str {
	if len(content) > 8<<20 || !bytes.Contains(content, []byte(`":`)) {
		return nil
	}
	var out []jsstr.Str
	off := 0
	for _, line := range bytes.Split(content, []byte("\n")) {
		t := bytes.TrimSpace(line)
		t = bytes.TrimRight(t, ",")
		if len(t) > 8 && t[0] != '{' {
			// a log line with a JSON payload: ... pack:{"t":"bindok","key":"..."}
			if i := bytes.Index(t, []byte(`{"`)); i > 0 && i < 300 {
				if j := bytes.LastIndexByte(t, '}'); j > i {
					t = t[i : j+1]
				}
			}
		}
		if len(t) > 8 && t[0] == '{' && t[len(t)-1] == '}' && json.Valid(t) {
			base := off + bytes.Index(line, t[:1])
			for _, s := range fromJSON(t) {
				if s.Start >= 0 {
					s.Start += base
					s.End += base
				}
				s.Chain = append(s.Chain, "json-line")
				out = append(out, s)
			}
		}
		off += len(line) + 1
	}
	return out
}

var fence = regexp.MustCompile("(?s)```([A-Za-z0-9_+\\-]*)[^\\n]*\\n(.*?)```")

// fenceExt maps a fence's language to the file type whose parser reads it.
var fenceExt = map[string]string{"yaml": ".yml", "yml": ".yml", "json": ".json", "jsonc": ".json", "env": ".env", "dotenv": ".env",
	"ini": ".ini", "toml": ".toml", "properties": ".properties", "conf": ".conf", "cfg": ".cfg", "sh": ".sh", "bash": ".sh",
	"shell": ".sh", "console": ".sh", "zsh": ".sh", "dockerfile": ".dockerfile", "docker": ".dockerfile", "hcl": ".hcl",
	"terraform": ".tf", "tf": ".tf", "xml": ".xml", "nginx": ".conf", "apache": ".conf", "makefile": ".mk", "make": ".mk"}

// blockStrings reads a fenced block with the parser of its language, or of
// the format it looks like when the fence names none.
func blockStrings(lang, body string) []jsstr.Str {
	b := []byte(body)
	ext, ok := fenceExt[strings.ToLower(lang)]
	if !ok {
		t := strings.TrimSpace(body)
		switch {
		case len(t) > 1 && (t[0] == '{' || t[0] == '[') && json.Valid([]byte(t)):
			ext = ".json"
		case yamlish.MatchString(body):
			ext = ".yml"
		default:
			ext = ".code"
		}
	}
	switch Detect("block"+ext, b) {
	case JSON:
		if t := bytes.TrimSpace(b); len(t) > 1 && json.Valid(t) {
			return fromJSON(b)
		}
		return fromCode(b) // a "json" fence with comments, ellipses or a fragment
	case YAML:
		return append(fromYAML(b), fromKeyValue(b)...)
	case KeyValue:
		return append(fromKeyValue(b), fromCode(b)...)
	case XML:
		return fromXML(b)
	}
	return append(fromCode(b), fromKeyValue(b)...)
}

// yamlish: a block of "key: value" lines and "- item" lists.
var yamlish = regexp.MustCompile(`(?m)\A(?:\s*(?:#.*|[A-Za-z_][\w.\-]*:(?:\s.*)?|-\s.*)?\n){2,}`)

// ---- prose ----

func fromProse(content []byte) []jsstr.Str {
	text := string(content)
	var out []jsstr.Str
	// fenced code blocks in Markdown (issues, READMEs): code and JSON
	for _, m := range fence.FindAllStringSubmatchIndex(text, -1) {
		inner := blockStrings(text[m[2]:m[3]], text[m[4]:m[5]])
		for _, s := range inner {
			if s.Start >= 0 {
				s.Start += m[4]
				s.End += m[4]
			}
			s.Chain = append([]string{"fence"}, s.Chain...)
			out = append(out, s)
		}
	}
	// code pasted without a fence (issues often do): read it as code too,
	// keeping only what the code names beyond doubt - the key handed to a
	// JWT library, a literal compared with a named header or variable.
	// Keys and other calls are too weak a name in prose, and an unclosed
	// fence would turn a whole tutorial into code.
	if strings.Contains(text, "(") || strings.Contains(text, "==") {
		blank := []byte(text)
		for _, m := range fence.FindAllStringIndex(text, -1) {
			for k := m[0]; k < m[1]; k++ {
				if blank[k] != '\n' {
					blank[k] = ' '
				}
			}
		}
		for _, s := range fromCode(blank) {
			if strings.HasPrefix(s.Call, "jsonwebtoken.") || strings.HasPrefix(s.Call, "jwt.") || len(s.Chain) > 1 && s.Chain[1] == "compare" {
				s.Chain = append([]string{"prose"}, s.Chain...)
				out = append(out, s)
			}
		}
	}
	for _, m := range codeSpan.FindAllStringSubmatchIndex(text, -1) {
		v := text[m[2]:m[3]]
		s := jsstr.Str{Value: v, Start: m[2] - 1, End: m[3] + 1, Chain: []string{"prose"}}
		if k, val, ok := strings.Cut(v, "="); ok && envPair.MatchString(v) {
			s.Key, s.Path, s.Value = k, k, unquote(val)
		}
		out = append(out, s)
	}
	return append(out, fromKeyValue(content)...)
}

// longestKeyRun: the longest run of the characters a key, a token or a
// signature is written with.
func longestKeyRun(v string) string {
	best, start := "", -1
	for i := 0; i <= len(v); i++ {
		run := i < len(v) && (v[i] >= 'A' && v[i] <= 'Z' || v[i] >= 'a' && v[i] <= 'z' ||
			v[i] >= '0' && v[i] <= '9' || v[i] == '+' || v[i] == '/' || v[i] == '=' ||
			v[i] == '_' || v[i] == '-' || v[i] == '.')
		switch {
		case run && start < 0:
			start = i
		case !run && start >= 0:
			if i-start > len(best) {
				best = v[start:i]
			}
			start = -1
		}
	}
	return best
}

// propertiesUnescape undoes the escapes of a Java .properties value:
// \= \: \# \! and an escaped blank stand for themselves, \\ for a
// backslash, \t \n \r \f for those controls. \uXXXX is left as written.
func propertiesUnescape(v string) string {
	if !strings.Contains(v, "\\") {
		return v
	}
	var b strings.Builder
	for i := 0; i < len(v); i++ {
		c := v[i]
		if c != '\\' || i+1 == len(v) {
			b.WriteByte(c)
			continue
		}
		i++
		switch n := v[i]; n {
		case 't':
			b.WriteByte('\t')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		case 'f':
			b.WriteByte('\f')
		case 'u':
			b.WriteString("\\u")
		default:
			b.WriteByte(n)
		}
	}
	return b.String()
}
