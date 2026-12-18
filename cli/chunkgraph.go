package cli

import (
	"bytes"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/core/bundle"
)

// Lazy chunks of modern bundles are rarely written as literal ".js" paths:
// webpack builds the file name at run time from a chunk id and two maps,
// Next.js lists route chunks in a build manifest that is itself loaded
// lazily, and Vite stores dependency lists relative to its base rather
// than to the importing script. This file reads those bundler formats
// and turns them into paths that chunkRefs can resolve against the
// script URL. Everything here is pure and bounded: no network, at most
// maxGraphBody bytes of a body are read and at most MaxChunks paths are
// produced per format.

// maxGraphBody caps how much of one script the chunk graph reads.
const maxGraphBody = 8 << 20

// maxWebpackExpr caps how far past a ".u=" header the chunk-name
// expression may run; real runtimes with thousands of chunks stay far
// below it.
const maxWebpackExpr = 1 << 20

// bundleGraph returns the chunk paths a bundle runtime or manifest names
// without spelling them out, and the routes a build manifest declares.
// Paths are absolute ("/_next/static/...") or full URLs when the bundle
// fixes its public path, otherwise relative to the script itself.
func bundleGraph(base string, body []byte) (chunks, routes []string) {
	if len(body) > maxGraphBody {
		body = body[:maxGraphBody]
	}
	var bp string
	if b, err := url.Parse(base); err == nil {
		bp = b.Path
	}
	seen := map[string]bool{}
	add := func(p string) {
		if p != "" && !seen[p] && len(chunks) < 4*MaxChunks {
			seen[p] = true
			chunks = append(chunks, p)
		}
	}
	for _, p := range webpackChunks(bp, body) {
		add(p)
	}
	for _, p := range nextChunks(bp, body) {
		add(p)
	}
	for _, p := range viteChunks(body) {
		add(p)
	}
	return chunks, bundleRoutes(body)
}

// ---- webpack ----------------------------------------------------------

// webpackHeadRe finds the chunk-file-name function of a webpack runtime:
// webpack 5 "__webpack_require__.u = function(e){return ...}" and its
// minified and arrow forms ("r.u=e=>...", "r.u=(e)=>{return ...}"), and
// webpack 4's "function jsonpScriptSrc(e){return r.p+...}".
var webpackHeadRe = regexp.MustCompile(`([A-Za-z_$][\w$]{0,40})\.u\s*=\s*(?:function\s*(?:[\w$]{1,40}\s*)?\(\s*([\w$]{1,40})\s*\)\s*\{\s*return\b|\(?\s*([\w$]{1,40})\s*\)?\s*=>\s*(?:\{\s*return\b)?)|function\s+[\w$]{1,40}\s*\(\s*([\w$]{1,40})\s*\)\s*\{\s*return\s*([\w$]{1,40})\.p\s*\+`)

func webpackChunks(basePath string, body []byte) []string {
	var out []string
	for _, loc := range webpackHeadRe.FindAllSubmatchIndex(body, 16) {
		recv, v := "", ""
		for _, g := range []int{2, 3, 4} {
			if loc[2*g] >= 0 {
				v = string(body[loc[2*g]:loc[2*g+1]])
				break
			}
		}
		if loc[2] >= 0 {
			recv = string(body[loc[2]:loc[3]])
		} else if loc[10] >= 0 {
			recv = string(body[loc[10]:loc[11]])
		}
		end := loc[1] + maxWebpackExpr
		if end > len(body) {
			end = len(body)
		}
		p := &wpParser{s: body[loc[1]:end], v: v}
		rels := p.parseExpr()
		if len(rels) == 0 {
			continue
		}
		pub, ok := webpackPublicPath(body, recv)
		for _, rel := range rels {
			if !strings.HasSuffix(rel, ".js") && !strings.HasSuffix(rel, ".mjs") {
				continue
			}
			out = append(out, joinPublic(basePath, pub, ok, rel))
			if len(out) >= MaxChunks {
				return out
			}
		}
	}
	return out
}

// webpackPublicPath returns the literal public path ("r.p=\"/_next/\"")
// set on the same runtime object, if any.
func webpackPublicPath(body []byte, recv string) (string, bool) {
	if recv == "" {
		return "", false
	}
	re, err := regexp.Compile(`(?:^|[^\w$.])` + regexp.QuoteMeta(recv) + `\.p\s*=\s*(?:"([^"\n\\]{0,500})"|'([^'\n\\]{0,500})')`)
	if err != nil {
		return "", false
	}
	m := re.FindSubmatch(body)
	if m == nil {
		return "", false
	}
	if m[1] != nil {
		return string(m[1]), true
	}
	return string(m[2]), true
}

// joinPublic places a bundler-relative chunk path under the public path.
// Without a usable literal, a Next.js script's own "/_next/" root is the
// public path, and anything else is left relative to the script, which
// is what webpack's "auto" public path does.
func joinPublic(basePath, pub string, ok bool, rel string) string {
	if ok && pub != "" && pub != "auto" {
		if strings.HasPrefix(pub, "/") || strings.Contains(pub, "://") {
			return pub + rel
		}
		return "/" + pub + rel
	}
	if root, isNext := nextRoot(basePath); isNext {
		return root + rel
	}
	return rel
}

// wpTerm is one operand of the chunk-name sum: a literal, the chunk id,
// a map lookup, or "lookup || fallback".
type wpTerm struct {
	kind int // wpLit, wpVar, wpMap, wpAlt
	lit  string
	keys []string
	m    map[string]string
	alt  []wpTerm // wpAlt: first defined wins
}

const (
	wpLit = iota
	wpVar
	wpMap
	wpObj // an object literal not yet indexed
	wpAlt
)

// wpParser reads the expression a webpack chunk-name function returns.
// It understands only what webpack emits: string literals, the id,
// "{k:v}[id]", "({k:v})[id]", "(map[id]||id)", "+" between them, and the
// leading "123===id?\"lit\":" shortcuts Next.js adds for named chunks.
type wpParser struct {
	s []byte
	i int
	v string
}

func (p *wpParser) ws() {
	for p.i < len(p.s) && (p.s[p.i] == ' ' || p.s[p.i] == '\n' || p.s[p.i] == '\t' || p.s[p.i] == '\r') {
		p.i++
	}
}

func (p *wpParser) eat(t string) bool {
	p.ws()
	if p.i+len(t) <= len(p.s) && string(p.s[p.i:p.i+len(t)]) == t {
		p.i += len(t)
		return true
	}
	return false
}

func (p *wpParser) ident() string {
	p.ws()
	j := p.i
	for j < len(p.s) && (p.s[j] == '_' || p.s[j] == '$' || p.s[j] >= '0' && p.s[j] <= '9' || p.s[j]|0x20 >= 'a' && p.s[j]|0x20 <= 'z') {
		j++
	}
	id := string(p.s[p.i:j])
	p.i = j
	return id
}

func (p *wpParser) str() (string, bool) {
	p.ws()
	if p.i >= len(p.s) || (p.s[p.i] != '"' && p.s[p.i] != '\'') {
		return "", false
	}
	q := p.s[p.i]
	var b strings.Builder
	for j := p.i + 1; j < len(p.s) && j-p.i < 4096; j++ {
		c := p.s[j]
		switch {
		case c == q:
			p.i = j + 1
			return b.String(), true
		case c == '\n':
			return "", false
		case c == '\\' && j+1 < len(p.s):
			j++
			if p.s[j] == 'u' && j+4 < len(p.s) {
				if r, err := strconv.ParseUint(string(p.s[j+1:j+5]), 16, 16); err == nil {
					b.WriteRune(rune(r))
					j += 4
					continue
				}
			}
			b.WriteByte(p.s[j])
		default:
			b.WriteByte(c)
		}
	}
	return "", false
}

// parseExpr returns every chunk path the expression can produce: the
// literal shortcuts first, then the sum evaluated for each mapped id.
func (p *wpParser) parseExpr() []string {
	var out []string
	for n := 0; n < 4*MaxChunks; n++ {
		save := p.i
		lit, ok := p.shortcut()
		if !ok {
			p.i = save
			break
		}
		out = append(out, lit)
	}
	var sum []wpTerm
	for {
		t, ok := p.term()
		if !ok {
			return out
		}
		sum = append(sum, t)
		if !p.eat("+") {
			break
		}
	}
	return append(out, expandSum(sum)...)
}

// shortcut reads `123===e?"lit":` or `e===123?"lit":`.
func (p *wpParser) shortcut() (string, bool) {
	p.ws()
	if _, ok := p.str(); !ok {
		if id := p.ident(); id == "" {
			return "", false
		}
	}
	if !p.eat("===") && !p.eat("==") {
		return "", false
	}
	if _, ok := p.str(); !ok {
		if id := p.ident(); id == "" {
			return "", false
		}
	}
	if !p.eat("?") {
		return "", false
	}
	lit, ok := p.str()
	if !ok || !p.eat(":") {
		return "", false
	}
	return lit, true
}

func (p *wpParser) term() (wpTerm, bool) {
	t, ok := p.primary()
	if !ok || t.kind == wpObj {
		return wpTerm{}, false
	}
	return t, true
}

func (p *wpParser) primary() (wpTerm, bool) {
	p.ws()
	if p.i >= len(p.s) {
		return wpTerm{}, false
	}
	var t wpTerm
	switch c := p.s[p.i]; {
	case c == '"' || c == '\'':
		s, ok := p.str()
		if !ok {
			return t, false
		}
		t = wpTerm{kind: wpLit, lit: s}
	case c == '{':
		keys, m, ok := p.object()
		if !ok {
			return t, false
		}
		t = wpTerm{kind: wpObj, keys: keys, m: m}
	case c == '(':
		p.i++
		a, ok := p.primary()
		if !ok {
			return t, false
		}
		if p.eat("||") {
			b, ok := p.primary()
			if !ok || a.kind != wpMap || b.kind == wpObj {
				return t, false
			}
			a = wpTerm{kind: wpAlt, alt: []wpTerm{a, b}}
		}
		if !p.eat(")") {
			return t, false
		}
		t = a
	default:
		if p.ident() != p.v || p.v == "" {
			return t, false
		}
		t = wpTerm{kind: wpVar}
	}
	if t.kind == wpObj {
		save := p.i
		if p.eat("[") && p.ident() == p.v && p.eat("]") {
			t.kind = wpMap
		} else {
			p.i = save
		}
	}
	return t, true
}

// object reads `{12:"a","x-y":"b",c:"d"}`, keeping key order.
func (p *wpParser) object() ([]string, map[string]string, bool) {
	if !p.eat("{") {
		return nil, nil, false
	}
	m := map[string]string{}
	var keys []string
	if p.eat("}") {
		return keys, m, true
	}
	for n := 0; n < 200000; n++ {
		k, ok := p.str()
		if !ok {
			k = p.ident()
			if k == "" {
				return nil, nil, false
			}
		}
		if !p.eat(":") {
			return nil, nil, false
		}
		v, ok := p.str()
		if !ok {
			return nil, nil, false
		}
		if _, dup := m[k]; !dup {
			keys = append(keys, k)
		}
		m[k] = v
		if p.eat("}") {
			return keys, m, true
		}
		if !p.eat(",") {
			return nil, nil, false
		}
	}
	return nil, nil, false
}

// expandSum evaluates the chunk-name sum for every id the maps know. An
// id missing from a map used without fallback is skipped: webpack would
// build "undefined" into its name, so it is not a chunk of this shape.
func expandSum(sum []wpTerm) []string {
	var ids []string
	idSeen := map[string]bool{}
	collect := func(t wpTerm) {
		for _, k := range t.keys {
			if !idSeen[k] {
				idSeen[k] = true
				ids = append(ids, k)
			}
		}
	}
	required := false
	for _, t := range sum {
		if t.kind == wpMap {
			required = true
			collect(t)
		}
	}
	if !required {
		for _, t := range sum {
			if t.kind == wpAlt {
				collect(t.alt[0])
			}
		}
	}
	var out []string
	for _, id := range ids {
		var b strings.Builder
		ok := true
		for _, t := range sum {
			s, good := t.eval(id)
			if !good {
				ok = false
				break
			}
			b.WriteString(s)
		}
		if ok {
			out = append(out, b.String())
			if len(out) >= MaxChunks {
				break
			}
		}
	}
	return out
}

func (t wpTerm) eval(id string) (string, bool) {
	switch t.kind {
	case wpLit:
		return t.lit, true
	case wpVar:
		return id, true
	case wpMap:
		v, ok := t.m[id]
		return v, ok
	case wpAlt:
		if v, ok := t.alt[0].eval(id); ok {
			return v, true
		}
		return t.alt[1].eval(id)
	}
	return "", false
}

// ---- Next.js ----------------------------------------------------------

// nextRoot returns the "/_next/" prefix of a script path (keeping any
// basePath before it), or "/_next/" when the path is not under it.
func nextRoot(basePath string) (string, bool) {
	if i := strings.Index(basePath, "/_next/"); i >= 0 {
		return basePath[:i+len("/_next/")], true
	}
	return "/_next/", false
}

var (
	// Chunk paths in build manifests, flight payloads ("self.__next_f")
	// and inline bootstraps, quoted, escaped-quoted or "id:path" prefixed.
	nextChunkRe  = regexp.MustCompile(`(?:^|[^\w./%-])((?:/_next/)?static/(?:chunks|css|[A-Za-z0-9_-]{1,128}/pages)/[A-Za-z0-9_@~%()\[\].-][A-Za-z0-9_@~%()\[\]./-]{0,400}?\.m?js)(?:[^\w]|$)`)
	nextMarkerRe = regexp.MustCompile(`/_next/|__next_f|__NEXT_DATA__|__BUILD_MANIFEST|__SSG_MANIFEST|next/dist/`)

	nextBuildIDRes = []*regexp.Regexp{
		regexp.MustCompile(`\\?"buildId\\?"\s*:\s*\\?"([A-Za-z0-9_-]{1,128})\\?"`),
		regexp.MustCompile(`/_next/static/([A-Za-z0-9_-]{1,128})/_(?:build|ssg)Manifest\.js`),
		regexp.MustCompile(`/_next/data/([A-Za-z0-9_-]{1,128})/`),
	}
	nextStaticDirRe = regexp.MustCompile(`/_next/static/([A-Za-z0-9_-]{1,128})/`)
)

// notBuildIDs are the fixed directories under /_next/static/.
var notBuildIDs = map[string]bool{"chunks": true, "css": true, "media": true, "webpack": true, "immutable": true}

func nextChunks(basePath string, body []byte) []string {
	root, inNext := nextRoot(basePath)
	if !inNext && !nextMarkerRe.Match(body) {
		return nil
	}
	var out []string
	for _, m := range nextChunkRe.FindAllSubmatch(body, -1) {
		ref := string(m[1])
		if !strings.HasPrefix(ref, "/") {
			ref = root + ref
		}
		out = append(out, ref)
		if len(out) >= MaxChunks {
			return out
		}
	}
	if id := nextBuildID(basePath, body); id != "" {
		out = append(out,
			root+"static/"+id+"/_buildManifest.js",
			root+"static/"+id+"/_ssgManifest.js")
	}
	return out
}

// nextBuildID finds the build id from __NEXT_DATA__, a manifest or data
// path in the body, or the script's own /_next/static/<id>/ path.
func nextBuildID(basePath string, body []byte) string {
	for _, re := range nextBuildIDRes {
		if m := re.FindSubmatch(body); m != nil && !notBuildIDs[string(m[1])] {
			return string(m[1])
		}
	}
	if m := nextStaticDirRe.FindStringSubmatch(basePath); m != nil && !notBuildIDs[m[1]] {
		return m[1]
	}
	return ""
}

// bundleRoutes returns the page routes a Next.js build, SSG or middleware
// manifest declares, in order of appearance (see bundle.Routes; the scan
// reports them as app-route findings).
func bundleRoutes(body []byte) []string {
	var out []string
	for _, r := range bundle.Routes(body) {
		out = append(out, r.Path)
	}
	return out
}

// ---- Vite / Rollup ----------------------------------------------------

var (
	// Vite's preload helper fixes the base: `function(e){return"/app/"+e}`.
	viteBaseRe = regexp.MustCompile(`return\s*["'](/[^"'\s\\]{0,300})["']\s*\+\s*[\w$]{1,40}\s*\}`)
	// Hashed Vite/Rollup asset paths relative to the base.
	viteAssetRe = regexp.MustCompile("[\"'`](assets/[A-Za-z0-9_@~.\\-/]{0,300}-[A-Za-z0-9_-]{8}\\.m?js)[\"'`]")
	// The dependency table of __vite__mapDeps (Vite 5).
	viteMapDepsRe = regexp.MustCompile(`__vite__mapDeps\s*=[^\[]{0,300}\[`)
	viteStrRe     = regexp.MustCompile(`["']([^"'\s\\]{1,500}\.m?js)["']`)
	viteManiRe    = regexp.MustCompile("[\"'`]((?:[A-Za-z0-9_.\\-/]{0,300}/)?\\.vite/(?:ssr-)?manifest\\.json)[\"'`]")
)

func viteChunks(body []byte) []string {
	vite := bytes.Contains(body, []byte("__vite")) || bytes.Contains(body, []byte("modulepreload"))
	viteBase := "/"
	if vite {
		if m := viteBaseRe.FindSubmatch(body); m != nil {
			viteBase = string(m[1])
			if !strings.HasSuffix(viteBase, "/") {
				viteBase += "/"
			}
		}
	}
	place := func(ref string) string {
		switch {
		case strings.HasPrefix(ref, "/"), strings.HasPrefix(ref, "./"), strings.HasPrefix(ref, "../"), strings.Contains(ref, "://"):
			return ref
		}
		return viteBase + ref
	}
	var out []string
	for _, loc := range viteMapDepsRe.FindAllIndex(body, 4) {
		for _, s := range viteStrRe.FindAllSubmatch(listAt(body, loc[1]), -1) {
			out = append(out, place(string(s[1])))
			if len(out) >= MaxChunks {
				return out
			}
		}
	}
	for _, m := range viteAssetRe.FindAllSubmatch(body, -1) {
		out = append(out, place(string(m[1])))
		if len(out) >= MaxChunks {
			return out
		}
	}
	for _, m := range viteManiRe.FindAllSubmatch(body, 4) {
		out = append(out, place(string(m[1])))
	}
	return out
}

// listAt returns the body of an array literal whose "[" ends just before
// i, up to the first "]" outside a string ("/blog/[slug]" stays whole),
// bounded so an unterminated list cannot drag the rest of the body along.
func listAt(body []byte, i int) []byte {
	end := min(len(body), i+maxListBytes)
	var q byte
	for j := i; j < end; j++ {
		c := body[j]
		switch {
		case q != 0 && c == '\\':
			j++
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'' || c == '`':
			q = c
		case c == ']':
			return body[i:j]
		}
	}
	return body[i:end]
}

const maxListBytes = 1 << 20
