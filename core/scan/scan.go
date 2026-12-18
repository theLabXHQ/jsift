// Package scan runs jsift's pipeline on one piece of JavaScript:
// string recovery, detection, classification. It is pure (no I/O) so the
// same code serves the CLI and a browser extension.
package scan

import (
	"bytes"
	"encoding/json"
	"maps"
	"net/url"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"

	"github.com/theLabXHQ/jsift/core/bundle"
	"github.com/theLabXHQ/jsift/core/classify"
	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/jsstr"
	"github.com/theLabXHQ/jsift/core/sourcemap"
	"github.com/theLabXHQ/jsift/core/textscan"
	"github.com/theLabXHQ/jsift/core/tsx"

	"github.com/evanw/esbuild/pkg/api"
)

// Options for a scan.
type Options struct {
	// Detectors to run; nil means all registered detectors.
	Detectors []*detect.Detector
	// FingerprintKey is the HMAC key for fingerprints.
	FingerprintKey []byte
	// ShowSecrets keeps raw values in Finding.Secret.
	ShowSecrets bool
	// KeepDropped returns dropped findings too (Result.Dropped).
	KeepDropped bool
	// Intel also reports recon findings (kind intel: buckets, internal
	// hosts, ARNs, wallet addresses, e-mail addresses).
	Intel bool
	// Resolve gives other modules' exported constants (cross-file imports).
	Resolve func(module, name string) (string, bool)
}

// DefaultFingerprintKey is shared by default so that runs and tools can
// merge findings; set your own to keep fingerprints private.
var DefaultFingerprintKey = []byte("jsift")

// Stats about one scan.
type Stats struct {
	Bytes      int    `json:"bytes"`
	Strings    int    `json:"strings"`
	Fallback   bool   `json:"fallback,omitempty"`
	ParseError string `json:"parse_error,omitempty"`
	Obfuscated bool   `json:"obfuscated,omitempty"`
	Bundler    string `json:"bundler,omitempty"`
	Modules    int    `json:"modules,omitempty"`
}

// Result of scanning one source.
type Result struct {
	Findings []finding.Finding
	Dropped  []finding.Finding
	Stats    Stats
}

// Scan scans src, which came from source (a path or URL). TypeScript and
// JSX are compiled to JS first; findings are mapped back to the original.
func Scan(src []byte, source string, opt Options) Result {
	if loader := tsx.Loader(source); loader != api.LoaderNone {
		if js, sm, ok := tsx.Transform(src, loader); ok && sm != nil {
			res := scanJS(js, source, opt)
			remapToOriginal(&res, src, sm)
			// the compiler drops comments: scan them in the original
			c := scanComments(src, source, opt)
			seen := map[string]bool{}
			for _, f := range res.Findings {
				seen[f.Detector+"\x00"+f.Value] = true
			}
			for _, f := range c.Findings {
				if !seen[f.Detector+"\x00"+f.Value] {
					res.Findings = append(res.Findings, f)
				}
			}
			res.Dropped = append(res.Dropped, c.Dropped...)
			return res
		}
	}
	return scanJS(src, source, opt)
}

// remapToOriginal moves finding locations from compiled JS back to the
// TypeScript/JSX source, and rebuilds snippets from the original text.
func remapToOriginal(res *Result, orig []byte, sm *sourcemap.Map) {
	lines := []int{0}
	for i, c := range orig {
		if c == '\n' {
			lines = append(lines, i+1)
		}
	}
	o := &scanner{src: orig, lines: lines}
	for i := range res.Findings {
		f := &res.Findings[i]
		if f.Location.Line <= 0 {
			continue
		}
		p, ok := sm.Lookup(f.Location.Line, f.Location.Column)
		if !ok || p.Line > len(lines) {
			f.Location.Offset, f.Location.Line, f.Location.Column, f.Snippet = -1, 0, 0, ""
			continue
		}
		off := lines[p.Line-1] + p.Column - 1
		f.Location.Line, f.Location.Column, f.Location.Exact = p.Line, p.Column, false
		f.Location.Offset = off
		if j := bytes.Index(orig[lines[p.Line-1]:], []byte(f.Value)); j >= 0 && f.Value != "" {
			f.Location.Offset, f.Location.Exact = lines[p.Line-1]+j, true
			f.Location.Line, f.Location.Column = o.lineCol(f.Location.Offset)
		}
		if f.Location.Offset >= 0 && f.Location.Offset < len(orig) {
			f.Snippet = o.snippet(f.Location.Offset, f.Value, f.Secret)
		}
		f.Chain = append(f.Chain, "ts")
	}
}

// scanComments scans only the comments of a source the parser cannot
// read as JS (TypeScript before compilation), found lexically.
func scanComments(src []byte, source string, opt Options) Result {
	gate := detect.DefaultGate()
	dets := gate.Dets
	if opt.Detectors != nil {
		dets = opt.Detectors
		gate = detect.GateFor(dets)
	}
	key := opt.FingerprintKey
	if key == nil {
		key = DefaultFingerprintKey
	}
	s := &scanner{src: src, source: source, opt: opt, key: key, dets: dets, gate: gate}
	s.comments, s.parsed = lexComments(src), true
	if len(s.comments) == 0 {
		return Result{}
	}
	return s.run(nil, nil)
}

// lexComments finds // and /* */ comments outside string, template and
// (most) regex literals.
func lexComments(src []byte) []jsstr.Str {
	var out []jsstr.Str
	n := len(src)
	prev := byte(0) // last significant character, to tell a regex from a division
	for i := 0; i < n; i++ {
		c := src[i]
		switch {
		case c == '"' || c == '\'' || c == '`':
			q := c
			for i++; i < n && src[i] != q; i++ {
				if src[i] == '\\' {
					i++
				} else if src[i] == '\n' && q != '`' {
					break
				}
			}
			prev = q
		case c == '/' && i+1 < n && src[i+1] == '/':
			j := i
			for j < n && src[j] != '\n' {
				j++
			}
			out = append(out, jsstr.Str{Value: string(src[i:j]), Start: i, End: j})
			i = j
		case c == '/' && i+1 < n && src[i+1] == '*':
			j := bytes.Index(src[i+2:], []byte("*/"))
			end := n
			if j >= 0 {
				end = i + 2 + j + 2
			}
			out = append(out, jsstr.Str{Value: string(src[i:end]), Start: i, End: end})
			i = end - 1
		case c == '/' && strings.IndexByte("(,=:[!&|?{};+-*%<>~^", prev) >= 0:
			for i++; i < n && src[i] != '/' && src[i] != '\n'; i++ { // regex literal
				if src[i] == '\\' {
					i++
				} else if src[i] == '[' {
					for i++; i < n && src[i] != ']' && src[i] != '\n'; i++ {
						if src[i] == '\\' {
							i++
						}
					}
				}
			}
			prev = '/'
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
		default:
			prev = c
		}
	}
	return out
}

func scanJS(src []byte, source string, opt Options) Result {
	gate := detect.DefaultGate()
	dets := gate.Dets
	if opt.Detectors != nil {
		dets = opt.Detectors
		gate = detect.GateFor(dets)
	}
	key := opt.FingerprintKey
	if key == nil {
		key = DefaultFingerprintKey
	}
	s := &scanner{src: src, source: source, opt: opt, key: key, dets: dets, gate: gate}

	rec := jsstr.RecoverWith(src, jsstr.Options{Resolve: opt.Resolve})
	s.stats = Stats{Bytes: len(src), Strings: len(rec.Strings), Fallback: rec.Fallback}
	if rec.ParseErr != nil {
		s.stats.ParseError = firstLine(rec.ParseErr.Error())
	}
	s.stats.Obfuscated = obfuscated(src)

	s.comments, s.parsed = rec.Comments, !rec.Fallback
	strs := rec.Strings
	// packed code: the unpacked source joins the strings, its literals keep
	// their keys (offsets stay on the packed call)
	for _, u := range unpackPacker(string(src)) {
		for _, n := range jsstr.Recover([]byte(u)).Strings {
			n.Start, n.End = -1, -1
			n.Chain = append([]string{"packer"}, n.Chain...)
			strs = append(strs, n)
		}
	}
	strs = append(strs, textscan.ByteArrays(string(src))...) // new Uint8Array([..])
	s.js = true
	return s.run(strs, rec.Objects)
}

// ScanStrings runs the detectors on strings found by other means (HTML
// attributes, meta tags, comments), plus the raw pass over src. Offsets in
// strs refer to src.
func ScanStrings(src []byte, source string, strs []jsstr.Str, opt Options) Result {
	gate := detect.DefaultGate()
	dets := gate.Dets
	if opt.Detectors != nil {
		dets = opt.Detectors
		gate = detect.GateFor(dets)
	}
	key := opt.FingerprintKey
	if key == nil {
		key = DefaultFingerprintKey
	}
	s := &scanner{src: src, source: source, opt: opt, key: key, dets: dets, gate: gate}
	s.stats = Stats{Bytes: len(src), Strings: len(strs)}
	return s.run(strs, nil)
}

// ScanText scans a non-JavaScript text file (JSON, YAML, env, ini,
// properties, XML, other languages, prose): its values are extracted with
// their keys, then the detectors and the raw pass run as for JS.
func ScanText(src []byte, source string, opt Options) Result {
	return ScanStrings(src, source, textscan.Extract(source, src), opt)
}

func (s *scanner) run(strs []jsstr.Str, objects []jsstr.Object) Result {
	src := s.src
	if s.opt.Intel {
		s.bases = clientBases(strs)
	}
	for _, str := range strs {
		in := detect.Input{Value: str.Value, Key: str.Key, Path: str.Path, Call: str.Call, Arg: str.Arg, Siblings: str.Siblings, Compare: str.Compare}
		if str.Req != nil {
			in.Method, in.Body = str.Req.Method, str.Req.Body
		}
		in.Tail = str.Tail
		s.runDetectors(in, &str)
		s.nested(str, 1)
		s.decodePass(str, 1)
		s.dsnPairs(str)
	}
	s.decryptCryptoJS(strs)
	if s.js {
		s.appRoutes()
	}
	for _, o := range objects {
		s.objectDetectors(o)
	}
	if objects == nil {
		s.jwkFromPaths(strs) // JSON and other text: no parsed objects
	}
	// Raw pass: strictly additive. It catches what recovery cannot see for
	// provider formats. For a parsed source every string literal was
	// recovered, so only the comments are left; otherwise the whole text.
	if s.parsed {
		for _, c := range s.comments {
			s.runRaw(c.Value, c.Start)
			s.commentPairs(c.Value, c.Start)
		}
	} else {
		s.runDetectors(detect.Input{Value: string(src), Raw: true}, nil)
		// unquoted base64 in text files (a whole file, a log line)
		if len(src) <= 4<<20 {
			s.decodePass(jsstr.Str{Value: string(src), Start: -1, End: -1, Chain: []string{"raw"}}, 1)
		}
	}

	s.awsPairs(strs)
	s.dedupe()
	s.dropReported()
	classify.Siblings(s.found)
	if len(s.found) > 0 || len(s.dropped) > 0 {
		info := bundle.Analyze(src)
		s.stats.Bundler, s.stats.Modules = info.Bundler, len(info.Modules)
		for i := range s.found {
			if off := s.found[i].Location.Offset; off >= 0 {
				s.found[i].Location.Module = info.ModuleAt(off)
			}
		}
	}
	sort.SliceStable(s.found, func(i, j int) bool {
		a, b := s.found[i], s.found[j]
		if ra, rb := detect.Severity(a.Severity).Rank(), detect.Severity(b.Severity).Rank(); ra != rb {
			return ra > rb
		}
		return a.Location.Offset < b.Location.Offset
	})
	return Result{Findings: s.found, Dropped: s.dropped, Stats: s.stats}
}

// dropReported removes the listed-but-refused lines whose value another
// detector reports in the same source: NpmToken.<uuid> refused by
// generic-secret as "not random" is noise next to the nexus-npm-token
// finding for the very same value. Nothing is lost - the value is shown.
func (s *scanner) dropReported() {
	if len(s.dropped) == 0 || len(s.found) == 0 {
		return
	}
	have := make(map[string]bool, len(s.found))
	for _, f := range s.found {
		have[f.Value] = true
	}
	kept := s.dropped[:0]
	for _, f := range s.dropped {
		if !have[f.Value] {
			kept = append(kept, f)
		}
	}
	s.dropped = kept
}

type scanner struct {
	src     []byte
	source  string
	opt     Options
	key     []byte
	dets    []*detect.Detector
	gate    *detect.Gate
	hit     []bool // keyword gate result for the current string
	found   []finding.Finding
	dropped []finding.Finding
	stats   Stats
	lines   []int // offsets of line starts, built lazily
	// fromRecovery records (detector, value) pairs found in recovered
	// strings, so the raw pass does not repeat them.
	fromRecovery map[string]bool
	// droppedRecovery is fromRecovery for findings that were dropped.
	droppedRecovery map[string]bool
	comments        []jsstr.Str
	hitCtx          []bool
	list            []int32 // detectors the gate passed for the current string
	ctxList         []int32
	parsed          bool
	// js: the source is a script (manifest routes are read from it);
	// bases: client base URLs of the file, for relative endpoints.
	js    bool
	bases map[string]string
}

// runRaw runs the raw pass over part of the source starting at base.
// embeddedJSON: a JSON object after a short prefix in a string (a
// protocol line, a log message), or "".
func embeddedJSON(v string) string {
	j := strings.Index(v, "{\"")
	if j <= 0 || j > 200 {
		return ""
	}
	rest := strings.TrimRight(v[j:], " \t\r\n;,")
	if len(rest) < 16 || rest[len(rest)-1] != '}' || !json.Valid([]byte(rest)) {
		return ""
	}
	return rest
}

// dsnPairs reads a string that is itself a list of settings - a libpq
// or ODBC connection string, "user=app password=x host=db" or
// "Server=db;Password=x;" - pair by pair, so the password inside gets its
// own name. The whole string under ConnStr said nothing a detector could
// use, and the password was reported nowhere.
func (s *scanner) dsnPairs(str jsstr.Str) {
	v := str.Value
	if len(v) < 12 || len(v) > 4096 || !dsnWords.mayHold(v) || !dsnPassword.MatchString(v) || len(dsnSetting.FindAllStringIndex(v, 3)) < 2 {
		return
	}
	for _, p := range dsnFields(v) {
		if str.Start >= 0 {
			p.Start += str.Start + 1
			p.End += str.Start + 1
		} else {
			p.Start, p.End = str.Start, str.End
		}
		p.Chain = append(append([]string{}, str.Chain...), "dsn")
		in := detect.Input{Value: p.Value, Key: p.Key, Path: p.Key}
		s.runDetectors(in, &p)
	}
}

// dsnFields parses the password settings of a connection string: fields
// split by blanks (libpq) or ";" (ODBC, ADO.NET), each key=value, a value
// optionally quoted ('x y' in libpq, {x;y} in ODBC). In a connection
// string a bare word is a value, not an identifier.
func dsnFields(v string) []jsstr.Str {
	var out []jsstr.Str
	for i := 0; i < len(v); {
		for i < len(v) && (v[i] == ' ' || v[i] == '\t' || v[i] == ';') {
			i++
		}
		ks := i
		// a key ends at "=", or is no key at a blank or ";" ("User ID" is
		// read as two words; password keys hold no blank)
		for i < len(v) && v[i] != '=' && v[i] != ';' && v[i] != ' ' && v[i] != '\t' {
			i++
		}
		if i >= len(v) || v[i] != '=' {
			for i < len(v) && v[i] != ' ' && v[i] != ';' {
				i++
			}
			continue
		}
		key := strings.TrimSpace(v[ks:i])
		i++ // "="
		for i < len(v) && v[i] == ' ' {
			i++
		}
		vs, ve := i, i
		switch {
		case i < len(v) && v[i] == '\'':
			if j := strings.IndexByte(v[i+1:], '\''); j >= 0 {
				vs, ve, i = i+1, i+1+j, i+2+j
			}
		case i < len(v) && v[i] == '{':
			if j := strings.IndexByte(v[i+1:], '}'); j >= 0 {
				vs, ve, i = i+1, i+1+j, i+2+j
			}
		default:
			for i < len(v) && v[i] != ';' && v[i] != ' ' && v[i] != '\t' {
				i++
			}
			ve = i
		}
		switch strings.ToLower(key) {
		case "password", "pwd", "passwd":
			if ve > vs {
				out = append(out, jsstr.Str{Value: v[vs:ve], Key: key, Path: key, Start: vs - 1, End: ve + 1})
			}
		}
		if ve == vs && i == vs {
			i++
		}
	}
	return out
}

var (
	dsnPassword = regexp.MustCompile(`(?i)(?:^|[\s;])(?:password|pwd|passwd)\s*=\s*[^\s;]`)
	dsnSetting  = regexp.MustCompile(`(?:^|[\s;])[A-Za-z][A-Za-z_ ]{1,30}=`)
)

// commentPairs: key = value pairs in a comment (commented-out config:
// // secret: 'JBSW…', # api_key = "…") get their key, as in a text file.
func (s *scanner) commentPairs(text string, base int) {
	if len(text) < 12 || len(text) > 1<<16 || !textscan.PairCandidate(text) {
		return
	}
	// only lines written as an assignment of a secret-named key
	off := 0
	for _, line := range strings.SplitAfter(text, "\n") {
		lineOff := off
		off += len(line)
		if !strings.ContainsAny(line, "=:") || !commentWords.mayHold(line) || !commentAssignLine.MatchString(line) {
			continue
		}
		s.commentLinePairs(line, base+lineOff)
	}
}

// The words each pattern needs, checked before it runs (exact: a miss
// here is a miss there).
var (
	dsnWords     = foldWordsOf("pass", "pwd")
	commentWords = foldWordsOf("pass", "pwd", "secret", "token", "key", "auth", "cred", "bearer")
)

// foldWords: lower-case ASCII words looked for in any case.
type foldWords struct {
	first [256]bool
	words []string
}

func foldWordsOf(words ...string) *foldWords {
	f := &foldWords{words: words}
	for _, w := range words {
		f.first[w[0]] = true
		f.first[w[0]-'a'+'A'] = true
	}
	return f
}

// mayHold reports whether s may hold one of the words as (?i) matches
// them. A byte above ASCII answers yes: (?i) also folds the Kelvin sign
// to k and the long s to s.
func (f *foldWords) mayHold(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c >= 0x80 {
			return true
		}
		if !f.first[c] {
			continue
		}
		for _, w := range f.words {
			if len(s)-i >= len(w) && (c|0x20) == w[0] && strings.EqualFold(s[i:i+len(w)], w) {
				return true
			}
		}
	}
	return false
}

var commentAssignLine = regexp.MustCompile(`(?i)(?:pass|pwd|secret|token|key|auth|cred|bearer)[\w.\-]*["']?\s*(?:=>|:=|=|:)\s*\S`)

func (s *scanner) commentLinePairs(text string, base int) {
	for _, p := range textscan.Pairs(text) {
		if !assignedIn(text, p) {
			continue // prose ("the password to provide … Credentials"), not config
		}
		if p.Start >= 0 {
			p.Start += base
			p.End += base
		}
		p.Chain = append([]string{"comment"}, p.Chain...)
		in := detect.Input{Value: p.Value, Key: p.Key, Path: p.Path}
		s.runDetectors(in, &p)
	}
}

// assignedIn: the pair is written key = value / key: value in text.
func assignedIn(text string, p jsstr.Str) bool {
	vs := p.Start + 1
	if p.Start < 0 || vs > len(text) || p.Key == "" {
		return false
	}
	pre := text[max(0, vs-len(p.Key)-12):vs]
	i := strings.LastIndex(strings.ToLower(pre), strings.ToLower(p.Key))
	if i < 0 {
		return false
	}
	return commentAssign.MatchString(pre[i+len(p.Key):])
}

var commentAssign = regexp.MustCompile("^[\"']?\\s*(?:=>|:=|:|=)\\s*[\"'`]?$")

func (s *scanner) runRaw(text string, base int) {
	in := detect.Input{Value: text, Raw: true}
	s.forEligible(&in, func(d *detect.Detector) {
		for _, sp := range d.RunGated(&in) {
			sp.Start += base
			sp.End += base
			s.add(d, in, sp, nil)
		}
	})
}

func skipRaw(id string) bool {
	switch id {
	case "generic-secret", "aws-secret-access-key", "twilio-auth-token", "algolia-key", "signing-secret", "otp-secret-call", "password-compare", "hardcoded-password", "prefixed-token":
		return true // need context the raw text does not have
	}
	return false
}

// runPlan is what runDetectors needs of a detector set, computed once:
// the detectors that run on every string, and per-detector flags.
type runPlan struct {
	always  []int32 // no keyword: run on every string
	skipRaw []bool
	intel   []bool
	ctxKW   []bool
}

var runPlans sync.Map // *detect.Gate -> *runPlan

func planFor(g *detect.Gate) *runPlan {
	if p, ok := runPlans.Load(g); ok {
		return p.(*runPlan)
	}
	p := &runPlan{skipRaw: make([]bool, len(g.Dets)), intel: make([]bool, len(g.Dets)), ctxKW: make([]bool, len(g.Dets))}
	for i, d := range g.Dets {
		if !g.NeedsKeyword(i) {
			p.always = append(p.always, int32(i))
		}
		p.skipRaw[i] = skipRaw(d.ID)
		p.intel[i] = d.Kind == detect.Intel
		p.ctxKW[i] = d.CtxKeywords
	}
	runPlans.Store(g, p)
	return p
}

func (s *scanner) runDetectors(in detect.Input, str *jsstr.Str) {
	s.forEligible(&in, func(d *detect.Detector) {
		for _, sp := range d.RunGated(&in) {
			s.add(d, in, sp, str)
		}
	})
}

// forEligible calls f, in registry order, for each detector that can match
// in: the ones whose keyword the gate found and the keyword-less ones.
func (s *scanner) forEligible(in *detect.Input, f func(*detect.Detector)) {
	if s.gate == nil || len(s.gate.Dets) != len(s.dets) {
		s.gate = detect.GateFor(s.dets)
	}
	if len(s.hit) != len(s.dets) {
		s.hit = make([]bool, len(s.dets))
	}
	if len(s.hitCtx) != len(s.dets) {
		s.hitCtx = make([]bool, len(s.dets))
	}
	p := planFor(s.gate)
	hit := s.hit
	list := s.gate.EligibleList(in.Lower(), hit, s.list[:0])
	// detectors whose keyword may be in the key name (imported rules) pass
	// the gate on the key, path or call too
	if !in.Raw && (in.Key != "" || in.Path != "" || in.Call != "") {
		ctx := s.gate.EligibleList(strings.ToLower(in.Key+" "+in.Path+" "+in.Call), s.hitCtx, s.ctxList[:0])
		for _, i := range ctx {
			s.hitCtx[i] = false
			if p.ctxKW[i] && !hit[i] {
				hit[i] = true
				list = append(list, i)
			}
		}
		s.ctxList = ctx
	}
	for _, i := range list {
		hit[i] = false // clean for the next string (f may re-enter)
	}
	slices.Sort(list)
	s.list = nil // f may scan nested strings: they get their own list
	a, k := p.always, list
	for len(a) > 0 || len(k) > 0 {
		var i int32
		if len(k) == 0 || (len(a) > 0 && a[0] < k[0]) {
			i, a = a[0], a[1:]
		} else {
			i, k = k[0], k[1:]
		}
		if (in.Raw && p.skipRaw[i]) || (p.intel[i] && !s.opt.Intel) {
			continue
		}
		f(s.dets[i])
	}
	s.list = list[:0]
}

func (s *scanner) add(d *detect.Detector, in detect.Input, sp detect.Span, str *jsstr.Str) {
	if id := sp.Extra["detector"]; id != "" {
		if dd := detect.ByID(id); dd != nil {
			d = dd // a dispatcher (keyed-provider) reports under the provider's detector
		}
	}
	if d.Kind == detect.Intel && (!s.opt.Intel || isVendorPath(s.source) || intelNoise(s.source, d.ID)) {
		return // recon is about the target: not third-party code, lock files or licences
	}
	value := sp.Secret
	if d.ID == "private-key" && str == nil {
		value = pemFromCode(value)
		value = strings.ReplaceAll(value, `\n`, "\n") // escaped PEM in raw text = the decoded one
	}
	if d.ID == "presigned-url" {
		// one URL is one finding: the raw text carries it percent-encoded
		// and the decode pass carries it decoded
		if dec, err := url.QueryUnescape(value); err == nil {
			value = dec
		}
	}
	f := finding.Finding{
		Schema:   finding.SchemaVersion,
		Detector: d.ID,
		Name:     d.Name,
		Value:    value,
		Extra:    sp.Extra,
		Location: finding.Location{Source: s.source, Offset: -1},
	}
	if d.ID == "api-endpoint" && str != nil {
		if b := endpointBase(s.bases, str.Call, value); b != "" {
			f.Extra = maps.Clone(f.Extra)
			if f.Extra == nil {
				f.Extra = map[string]string{}
			}
			f.Extra["base"] = b
		}
	}
	if str != nil {
		f.Context = finding.Context{Key: str.Key, Path: str.Path, Call: str.Call}
		f.Chain = str.Chain
		f.Partial = str.Partial && touchesHole(str.Value, sp)
		f.Location.Offset, f.Location.Exact = secretOffset(s.src, str, sp)
	} else {
		f.Location.Offset, f.Location.Exact = sp.Start, true
		f.Chain = []string{"raw"}
	}
	if d.ID == "prefixed-token" && isProse(s.source) {
		return // documentation is full of example IDs and tokens
	}
	if strings.HasSuffix(s.source, "#strings") && contextDetectors[d.ID] {
		return // strings of a binary: neighbouring runs are unrelated, so a name is no context
	}
	ok := classify.Apply(&f, d, in, sp)
	if ok && isProse(s.source) && (d.ID == "hardcoded-password" || d.ID == "generic-secret" || d.ID == "password-compare") {
		f.Kind, f.Severity = string(detect.Suspicious), string(detect.Low)
		f.Note = strings.TrimSpace("In documentation: likely an example value. " + f.Note)
	}
	if ok && isTestPath(s.source) && (d.ID == "hardcoded-password" || d.ID == "generic-secret" || d.ID == "env-fallback-secret") {
		f.Severity = string(detect.Low)
		f.Note = strings.TrimSpace("In test code. " + f.Note)
	}
	if ok && buildGenerated(s.source, f.Context.Key) {
		f.Kind, f.Severity = string(detect.Review), string(detect.Low)
		f.Note = "Generated by the build for the framework's own server-side use (not served to the browser) and replaced on the next build. Worth rotating only if this artefact was published."
	}
	if ok && isVendorPath(s.source) {
		f.Severity = string(detect.Low)
		f.Note = strings.TrimSpace("In vendored third-party code. " + f.Note)
	}
	recKey := d.ID + "\x00" + f.Value
	if d.ID == "private-key" {
		recKey = d.ID + "\x00" + pemKey(f.Value) // formatting differs between raw and parsed views
	}
	if !ok {
		// dropped findings go through the same raw-pass suppression, so
		// the listed dropped candidates do not hold one value twice
		if s.opt.KeepDropped {
			if str != nil {
				if s.droppedRecovery == nil {
					s.droppedRecovery = map[string]bool{}
				}
				s.droppedRecovery[recKey] = true
			} else if s.droppedRecovery[recKey] {
				return
			}
			s.finish(&f, d)
			s.dropped = append(s.dropped, f)
		}
		return
	}
	s.finish(&f, d)
	if str != nil {
		if s.fromRecovery == nil {
			s.fromRecovery = map[string]bool{}
		}
		s.fromRecovery[recKey] = true
	} else if s.fromRecovery[recKey] {
		return
	}
	s.found = append(s.found, f)
}

// decodePass decodes encoded runs inside a recovered string (base64,
// percent, hex) and runs the detectors on the results, recursively. It
// catches payloads whose decoding call is hidden (obfuscated atob).
// contextDetectors decide from a key name rather than a value format.
var contextDetectors = map[string]bool{"hardcoded-password": true, "generic-secret": true, "env-fallback-secret": true,
	"password-compare": true, "prefixed-token": true, "signing-secret": true, "otp-secret-call": true, "wordpress-salt": true, "htpasswd-hash": true}

func (s *scanner) decodePass(str jsstr.Str, depth int) {
	if depth > MaxDecodeDepth || len(str.Value) < 16 || (len(str.Value) > 1<<16 && depth > 1) || len(str.Value) > 4<<20 {
		return
	}
	if strings.Contains(str.Value, "$ANSIBLE_VAULT;") {
		return // ciphertext: its hex decodes to the salt and HMAC, never a secret
	}
	for _, d := range decodings(str.Value) {
		ds := str
		ds.Value = d.value
		ds.Chain = append(append([]string(nil), str.Chain...), d.step)
		in := detect.Input{Value: ds.Value, Key: ds.Key, Path: ds.Path, Call: ds.Call, Arg: ds.Arg, Siblings: ds.Siblings}
		s.runDetectors(in, &ds)
		// pairs inside the payload: secret_key=..., an ini file, a query
		for _, p := range textscan.Light(ds.Value) {
			p.Start, p.End = str.Start, str.End
			p.Chain = append(append([]string(nil), ds.Chain...), p.Chain...)
			pin := detect.Input{Value: p.Value, Key: p.Key, Path: p.Path, Call: p.Call}
			s.runDetectors(pin, &p)
		}
		s.nested(ds, depth)
		s.decodePass(ds, depth+1)
	}
}

// MaxNestDepth bounds re-parsing of strings that hold JSON or JavaScript.
const MaxNestDepth = 3

// nested re-reads a string value that is itself a document: JSON (webpack
// JSON modules compile to JSON.parse('...'), runtime configs are
// JSON.parse(atob(...))) or JavaScript (eval / new Function bodies, webpack
// eval devtool, inline workers). Its values are scanned with their keys;
// offsets stay on the outer literal.
func (s *scanner) nested(str jsstr.Str, depth int) {
	if depth > MaxNestDepth || len(str.Value) < 16 || len(str.Value) > 4<<20 {
		return
	}
	v := strings.TrimSpace(str.Value)
	if len(v) < 16 {
		return
	}
	var inner []jsstr.Str
	step := ""
	switch {
	case (v[0] == '{' && v[len(v)-1] == '}' || v[0] == '[' && v[len(v)-1] == ']') && json.Valid([]byte(v)):
		inner, step = textscan.FromJSON(v), "json"
	case embeddedJSON(v) != "":
		inner, step = textscan.FromJSON(embeddedJSON(v)), "json" // CONNECT {"user":"a","pass":"b"}\r\n
	case len(v) >= 32 && strings.ContainsAny(v, "\"'`") && strings.ContainsAny(v, "=(:") && looksLikeCode(v):
		rec := jsstr.Recover([]byte(v))
		if rec.Fallback || rec.ParseErr != nil {
			// a Function body: return at top level is legal only inside one
			rec = jsstr.Recover([]byte("function f(){" + v + "\n}"))
			if rec.Fallback || rec.ParseErr != nil {
				return
			}
		}
		inner, step = rec.Strings, "eval"
	default:
		return
	}
	if step == "json" {
		jw := make([]jsstr.Str, len(inner))
		for i, n := range inner {
			n.Start, n.End = str.Start, str.End
			jw[i] = n
		}
		s.jwkFromPaths(jw)
	}
	for _, n := range inner {
		if n.Value == "" || n.Value == str.Value {
			continue
		}
		n.Start, n.End = str.Start, str.End
		n.Chain = append(append(append([]string(nil), str.Chain...), step), n.Chain...)
		if n.Key == "" {
			n.Key, n.Path = str.Key, str.Path
		} else if str.Path != "" && step == "json" {
			n.Path = str.Path + "." + n.Path
		}
		in := detect.Input{Value: n.Value, Key: n.Key, Path: n.Path, Call: n.Call, Arg: n.Arg, Siblings: n.Siblings, Compare: n.Compare}
		s.runDetectors(in, &n)
		s.nested(n, depth+1)
	}
}

// looksLikeCode: a string worth parsing as JavaScript. Prose and URLs fail
// the parse anyway; this keeps the parser off most strings.
func looksLikeCode(v string) bool {
	for _, w := range []string{"function", "=>", "var ", "const ", "let ", "exports", "require(", "return ", "self.", "window.", "module."} {
		if strings.Contains(v, w) {
			return true
		}
	}
	return false
}

// pemKey identifies a PEM key by the first base64 characters of its body,
// ignoring indentation, quotes and escapes.
// pemConcat: a key written as string literals joined in code, one line
// each: "...\n" + / "...\n"; / privKey += "...\n";
var pemConcat = regexp.MustCompile(`\\n["'` + "`" + `]\s*(?:\+|;|,)`)

// pemFromCode rebuilds a key that raw text (a code block in a document,
// a file the parser could not read) holds as literals joined in code, so
// the report shows the key and not the code around it.
func pemFromCode(v string) string {
	if len(pemConcat.FindAllStringIndex(v, 3)) < 2 {
		return v
	}
	var b strings.Builder
	for i, l := range strings.Split(v, "\n") {
		l = strings.TrimRight(l, "\r")
		q := strings.IndexAny(l, "\"'`")
		switch {
		case i == 0 && q >= 0:
			b.WriteString(l[:q])
		case i == 0:
			b.WriteString(l)
		case q < 0:
			continue // a line of code with no literal
		default:
			if e := strings.LastIndexByte(l, l[q]); e > q {
				b.WriteString(l[q+1 : e])
			} else {
				b.WriteString(l[q+1:]) // the match ends inside the last literal
			}
		}
	}
	return b.String()
}

func pemKey(v string) string {
	body := v
	if i := strings.Index(v, "KEY-----"); i >= 0 {
		body = v[i+8:]
	}
	var b strings.Builder
	for i := 0; i < len(body) && b.Len() < 48; i++ {
		c := body[i]
		if c == '\\' && i+1 < len(body) && body[i+1] == 'n' {
			i++
			continue
		}
		if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '+' || c == '/' {
			b.WriteByte(c)
		}
	}
	return b.String()
}

// intelNoise: files whose addresses belong to package authors, not the target.
func intelNoise(src, id string) bool {
	b := strings.ToLower(src)
	if i := strings.LastIndexAny(b, "/\\"); i >= 0 {
		b = b[i+1:]
	}
	switch {
	case strings.HasSuffix(b, ".lock") || strings.HasSuffix(b, "-lock.json") || b == "go.sum" || b == "pnpm-lock.yaml":
		return true
	case strings.Contains(b, "-lock.json") || b == "bom.json" || strings.HasSuffix(b, ".cdx.json") || strings.HasSuffix(b, ".spdx.json"):
		return true
	case id == "api-endpoint" && (b == "package.json" || b == "composer.json" || strings.Contains(b, "license") || strings.HasSuffix(b, ".md") || b == "bower.json"):
		return true
	case id == "email-address" && (strings.Contains(b, "license") || strings.HasPrefix(b, "authors") || strings.HasPrefix(b, "contributors") ||
		strings.HasPrefix(b, "changelog") || strings.HasPrefix(b, "history") || strings.HasPrefix(b, "notice") || b == "package.json" || b == "codeowners"):
		return true
	}
	return false
}

// buildGenerated: a key a framework generates for itself at build time,
// written into a server-side build artefact. Next.js writes its preview
// and server-action keys into .next/server and .next/cache, which are not
// served to the browser and are rewritten on every build, so reporting
// them as shipped credentials fires on every Next.js project.
func buildGenerated(src, key string) bool {
	l := strings.ToLower(strings.ReplaceAll(src, "\\", "/"))
	if !strings.Contains(l, "/.next/") && !strings.HasPrefix(l, ".next/") {
		return false
	}
	switch strings.ToLower(key) {
	case "previewmodesigningkey", "previewmodeencryptionkey", "previewmodeid", "encryptionkey":
		return true
	}
	return false
}

func isVendorPath(src string) bool {
	l := "/" + strings.ToLower(strings.ReplaceAll(src, "\\", "/"))
	for _, p := range []string{"/vendor/", "/third_party/", "/third-party/", "/node_modules/", "/bower_components/", "/.yarn/"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func isTestPath(src string) bool { return finding.IsTestPath(src) }

func isProse(src string) bool {
	l := strings.ToLower(src)
	for _, ext := range []string{".md", ".markdown", ".rst", ".txt", ".adoc"} {
		if strings.HasSuffix(l, ext) {
			return true
		}
	}
	return false
}

// touchesHole: the match borders a non-constant part of the string, so the
// secret may continue beyond what is known.
func touchesHole(v string, sp detect.Span) bool {
	return (sp.Start > 0 && v[sp.Start-1] == jsstr.Hole[0]) || (sp.End < len(v) && v[sp.End] == jsstr.Hole[0])
}

func (s *scanner) finish(f *finding.Finding, d *detect.Detector) {
	f.Fingerprint = finding.Fingerprint(s.key, f.Value)
	// intel is recon, not a credential: a half-hidden endpoint, bucket or
	// internal host says nothing, so it is not redacted; an intel detector
	// sets Redact only to shorten a long public value (a certificate)
	if s.opt.ShowSecrets || d.Kind == detect.Intel && d.Redact == [2]int{} {
		f.Secret = f.Value
	} else {
		f.Secret = finding.Redact(f.Value, d.Redact)
	}
	if f.Location.Offset >= 0 {
		if d.Pair != nil {
			f.Pair = d.Pair(s.src, f.Location.Offset, f.Value)
		}
		f.Location.Line, f.Location.Column = s.lineCol(f.Location.Offset)
		f.Snippet = s.snippet(f.Location.Offset, f.Value, f.Secret)
	}
}

// secretOffset maps a span inside a recovered string back to the source.
// For a plain literal without escapes the offset is exact; otherwise it
// is the start of the expression the value was built from.
func secretOffset(src []byte, str *jsstr.Str, sp detect.Span) (int, bool) {
	if str.Start < 0 {
		return looseOffset(src, sp.Secret)
	}
	if len(str.Chain) == 1 && (str.Chain[0] == "literal" || str.Chain[0] == "template") {
		off := str.Start + 1 + sp.Start // skip the opening quote
		if off+len(sp.Secret) <= len(src) && string(src[off:off+len(sp.Secret)]) == sp.Secret {
			return off, true
		}
	}
	// Every other extractor (key=value, JSON, YAML, XML, code) knows the
	// source region its string came from. Where the secret sits there
	// verbatim, that is its exact place; reporting the start of the
	// expression instead points a reader, an IDE or a SARIF consumer at
	// the wrong column. An escaped or decoded secret is not found here
	// and keeps the expression start.
	if end := min(str.End, len(src)); end > str.Start {
		region := src[str.Start:end]
		if sp.Secret != "" {
			if i := bytes.Index(region, []byte(sp.Secret)); i >= 0 {
				return str.Start + i, true
			}
		}
		// a secret decoded from a token (Basic auth base64) is not in
		// the source; its token is, and the raw pass points there too
		if enc := sp.Extra["encoded"]; enc != "" {
			if i := bytes.Index(region, []byte(enc)); i >= 0 {
				return str.Start + i, true
			}
		}
		// an escaped or percent-encoded secret (a PEM written with \n, a
		// signed URL with %2F) starts verbatim: its head up to the first
		// character an encoding would rewrite places it
		head := sp.Secret
		if i := strings.IndexAny(head, "\n\r\t\"\\/%:=&+"); i >= 0 {
			head = head[:i]
		}
		if len(head) >= 12 && bytes.Count(region, []byte(head)) == 1 {
			return str.Start + bytes.Index(region, []byte(head)), true
		}
	}
	return str.Start, false
}

// looseOffset places a secret whose extractor kept no position (a YAML
// block scalar, a .netrc entry, some key=value forms): where it occurs
// once in the source, that is its place. A multi-line value (a PEM in a
// YAML block, indented on every line) is placed by its first line that
// occurs once, then walked back to its own first line. Without either the
// finding keeps no line, as before.
func looseOffset(src []byte, secret string) (int, bool) {
	if len(secret) >= 6 && bytes.Count(src, []byte(secret)) == 1 {
		return bytes.Index(src, []byte(secret)), true
	}
	parts := strings.SplitN(secret, "\n", 6)
	if len(parts) < 2 {
		return -1, false
	}
	head := strings.TrimSpace(parts[0])
	before := len(parts[0])
	for _, p := range parts[1:min(len(parts), 5)] {
		p = strings.TrimSpace(p)
		if len(p) >= 16 && bytes.Count(src, []byte(p)) == 1 {
			at := bytes.Index(src, []byte(p))
			if head == "" {
				return at, false
			}
			// indentation can add a few bytes per line between the two
			from := max(0, at-before-512)
			if j := bytes.LastIndex(src[from:at], []byte(head)); j >= 0 {
				return from + j, true
			}
			return at, false
		}
		before += len(p) + 1
	}
	return -1, false
}

func (s *scanner) lineCol(off int) (int, int) {
	if s.lines == nil {
		s.lines = []int{0}
		for i, c := range s.src {
			if c == '\n' {
				s.lines = append(s.lines, i+1)
			}
		}
	}
	i := sort.Search(len(s.lines), func(i int) bool { return s.lines[i] > off }) - 1
	if i < 0 {
		i = 0
	}
	return i + 1, off - s.lines[i] + 1
}

// SnippetRadius is the number of bytes shown on each side of a finding.
const SnippetRadius = 40

func (s *scanner) snippet(off int, value, shown string) string {
	start := off - SnippetRadius
	if start < 0 {
		start = 0
	}
	end := off + len(value) + SnippetRadius
	if end > len(s.src) {
		end = len(s.src)
	}
	w := string(s.src[start:end])
	if value != "" {
		w = strings.ReplaceAll(w, value, shown)
	}
	w = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		return r
	}, w)
	return w
}

// dedupe removes repeats: the same detector and value at the same offset,
// and generic matches that a provider detector already explains.
// specificOther: another, non-generic detector reported f's value.
func specificOther(all []finding.Finding, f finding.Finding) bool {
	for _, g := range all {
		if g.Value == f.Value && g.Detector != f.Detector && !isGeneric(g.Detector) && !isIntel(g) {
			return true
		}
	}
	return false
}

func (s *scanner) dedupe() {
	type k struct {
		det, val string
		off      int
	}
	seen := map[k]bool{}
	specific := map[string]bool{} // values found by a non-generic detector
	for _, f := range s.found {
		// intel only adds: an endpoint URL holding ?apiKey=... must not
		// hide the key as a piece of itself
		if !isGeneric(f.Detector) && !isIntel(f) {
			specific[f.Value] = true
		}
	}
	// values per detector, to drop pieces of a value found in full
	byDet := map[string][]finding.Finding{}
	for _, f := range s.found {
		byDet[f.Detector] = append(byDet[f.Detector], f)
	}
	// encoded parents: a base64 value whose decoded form holds another
	// finding is the same secret, reported once (the decoded one)
	decodedVals := []string{}
	decodedSpecific := []string{} // decoded findings of a specific detector
	for _, f := range s.found {
		for _, c := range f.Chain {
			if c == "base64" || c == "userpass" {
				decodedVals = append(decodedVals, f.Value)
				if !isGeneric(f.Detector) && !isIntel(f) {
					decodedSpecific = append(decodedSpecific, f.Value)
				}
				break
			}
		}
	}
	// among generic detectors one value is reported once, by the most
	// specific: prefixed-token, then generic-secret, then url-basic-auth
	genericRank := map[string]int{"crypto-key-byte-array": 5, "prefixed-token": 4, "generic-secret": 3, "url-basic-auth": 2, "short-credential-value": 1, "bearer-token": 0}
	bestGeneric := map[string]int{}
	for _, f := range s.found {
		if r := genericRank[f.Detector]; r > bestGeneric[f.Value] {
			bestGeneric[f.Value] = r
		}
	}
	at := map[k]int{}
	out := make([]finding.Finding, 0, len(s.found))
	for _, f := range s.found {
		if len(decodedVals) > 0 && f.Detector != "jwt" && encodesAny(f.Value, decodedVals) &&
			(isGeneric(f.Detector) || f.Detector == "hardcoded-password" || encodesAny(f.Value, decodedSpecific)) {
			// a JWT is a credential itself, whatever its claims hold; a
			// provider token (Discord: base64 user ID . time . HMAC) is not
			// replaced by a generic piece decoded from it
			continue
		}
		if isGeneric(f.Detector) && decodedFromSpecific(f, s.found) {
			continue // the user ID inside a Discord token: the token is the finding
		}
		if (f.Detector == "password-hash" || f.Detector == "keyed-password-hash") && specificOther(s.found, f) {
			continue // htpasswd-hash names the user too
		}
		if f.Detector == "jwt" && specificOther(s.found, f) {
			continue // keycloak-token and the like: the same token, named by its issuer
		}
		if f.Detector == "hardcoded-password" && specific[f.Value] && specificOther(s.found, f) {
			continue // the same value named by a specific detector (docker auth, connection string)
		}
		if r := genericRank[f.Detector]; r > 0 && r < bestGeneric[f.Value] {
			continue
		}
		key := k{f.Detector, f.Value, f.Location.Offset}
		if seen[key] {
			// the same value seen again: keep a real key over an
			// obfuscator's temporary name (obfuscator.io control-flow objects)
			if i, ok := at[key]; ok && f.Context.Key != "" && !detect.ObfuscatedName(f.Context.Key) &&
				(out[i].Context.Key == "" || detect.ObfuscatedName(out[i].Context.Key)) {
				out[i].Context = f.Context
			}
			continue
		}
		if isGeneric(f.Detector) && overlapsSpecific(f.Value, specific) {
			continue
		}
		if pieceOf(f, byDet[f.Detector]) {
			continue // a split piece of a value recovered in full
		}
		seen[key] = true
		at[key] = len(out)
		out = append(out, f)
	}
	s.found = out
}

// decodedFromSpecific: a generic finding decoded (base64) out of a value a
// specific detector reported.
func decodedFromSpecific(f finding.Finding, all []finding.Finding) bool {
	b64 := false
	for _, c := range f.Chain {
		b64 = b64 || c == "base64"
	}
	if !b64 {
		return false
	}
	for _, o := range all {
		if o.Value != f.Value && !isGeneric(o.Detector) && o.Detector != "hardcoded-password" && len(o.Value) > len(f.Value) && encodesAny(o.Value, []string{f.Value}) {
			return true
		}
	}
	return false
}

func encodesAny(v string, decoded []string) bool {
	for _, d := range decodings(v) {
		for _, x := range decoded {
			if x != v && strings.Contains(d.value, x) {
				return true
			}
		}
	}
	return false
}

// pieceOf: f is a piece of a longer value the same detector reported -
// a split string recovered in full as well. A value written under a name
// of its own, other than the longer one's, is a finding of its own
// (ADMIN_PASSWORD=x in an .env, ServerAdminPassword=x?Port=... in a log).
func pieceOf(f finding.Finding, all []finding.Finding) bool {
	for _, o := range all {
		if len(o.Value) > len(f.Value) && strings.Contains(o.Value, f.Value) {
			if f.Context.Key != "" && o.Context.Key != "" && !strings.EqualFold(f.Context.Key, o.Context.Key) {
				continue
			}
			return true
		}
	}
	return false
}

func isIntel(f finding.Finding) bool { return f.Kind == string(detect.Intel) }

// isGeneric: a detector whose evidence is the value's shape and the name
// beside it, not a format it belongs to. One value is reported by the
// most specific of them, and never by one of them when a detector that
// names a format reported it.
func isGeneric(id string) bool {
	return id == "generic-secret" || id == "url-basic-auth" || id == "prefixed-token" ||
		id == "crypto-key-byte-array" || id == "short-credential-value" || id == "jwk-private-member" || id == "bearer-token"
}

func overlapsSpecific(v string, specific map[string]bool) bool {
	for sv := range specific {
		if strings.Contains(v, sv) || strings.Contains(sv, v) {
			return true
		}
	}
	return false
}

var obfRe = regexp.MustCompile(`_0x[0-9a-f]{4,6}`)

// obfuscated detects javascript-obfuscator output (hex-named identifiers).
func obfuscated(src []byte) bool {
	return len(obfRe.FindAllIndex(src, 60)) >= 60
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}
