// Package jsstr recovers the strings a piece of JavaScript builds from
// constants: literals, concatenation, template literals, .join, .concat,
// String.fromCharCode, atob and friends. It never runs the code.
//
// The package is pure: no file system, no network. It is meant to be
// compiled for both the CLI and a browser extension (WASM).
package jsstr

import (
	"bytes"
	"encoding/base64"
	"strconv"
	"strings"
	"unicode/utf8"
	"unsafe"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// Str is one recovered string with the context it appears in.
type Str struct {
	Value string
	// Start and End are byte offsets in the source covering the literal
	// pieces the value was built from. -1 when unknown.
	Start, End int
	Key        string   // innermost variable, property or header name
	Path       string   // dotted object path, e.g. "firebaseConfig.apiKey"
	Call       string   // enclosing call, e.g. "fetch", "new Stripe", "headers.set"
	Chain      []string // how it was built: "literal", "escape", "concat", "template", "join", "fromCharCode", "atob", "const", ...
	Partial    bool     // only a prefix is known ("sk_live_" + e)
	// Arg is the 1-based position of the value among the call's arguments
	// (0: not a direct argument); Siblings are the call's other constant
	// string arguments.
	Arg      int
	Siblings []string
	// Compare names what the value is compared with (x === "lit"): the
	// variable, or "prompt()" for user input.
	Compare string
	// Req is set on the URL argument of a request call (fetch, axios,
	// XMLHttpRequest.open, $.ajax): its method and body fields.
	Req *Request
	// Tail: the constant right-hand side of a concatenation whose left
	// side is not known ("/users/" + id + "/roles" gives "/roles"); the
	// whole, with its hole, is emitted too.
	Tail bool
}

// Built reports whether the string was assembled by JS operations rather
// than being a single plain literal.
func (s Str) Built() bool {
	for _, c := range s.Chain {
		if c != "literal" {
			return true
		}
	}
	return false
}

// Object is an object literal with its keys and the values that could be
// recovered. Used for shape-based detectors (leaked env objects, JWKs).
type Object struct {
	Start  int // offset of the first recovered value, -1 if none
	Keys   []string
	Values map[string]Str
	Path   string // where the object is assigned
}

// Result of recovering strings from one source.
type Result struct {
	Strings []Str
	Objects []Object
	// Comments of a parsed source; nil when the lexer fallback was used
	// (then the whole source should get the raw pass).
	Comments []Str
	// Exports are the module's exported constant strings.
	Exports  map[string]string
	ParseErr error // non-nil when the AST parser failed and the lexer fallback was used
	Fallback bool
}

// MaxValue bounds the size of one recovered string.
const MaxValue = 1 << 20

// Options for RecoverWith.
type Options struct {
	// Resolve returns the constant value of an export of another module
	// (import { name } from "module"), for cross-file recovery.
	Resolve func(module, name string) (string, bool)
}

// Recover parses src as JavaScript and returns the recovered strings. On a
// parse error it falls back to a token-level scan, so a broken or truncated
// file still yields its strings.
func Recover(src []byte) Result { return RecoverWith(src, Options{}) }

// RecoverWith is Recover with options (cross-file import resolution).
func RecoverWith(src []byte, opt Options) Result {
	// Give the parser one byte of spare capacity so it does not copy the
	// buffer: literal slices in the AST then point into buf and their byte
	// offsets can be computed.
	buf := make([]byte, len(src), len(src)+1)
	copy(buf, src)

	ast, err := parseSafe(buf)
	if err != nil || ast == nil {
		strs := lexFallback(buf)
		return Result{Strings: strs, ParseErr: err, Fallback: true}
	}
	r := &recoverer{
		opt:     opt,
		imports: map[string][2]string{},
		buf:     buf,
		// about one evaluated node per 20 bytes of source: sized up front,
		// the memo does not rehash its large entries as it fills
		memo:       make(map[js.IExpr]val, len(buf)/24),
		consts:     map[*js.Var]js.IExpr{},
		reassigned: map[*js.Var]bool{},
		evaluating: map[*js.Var]bool{},
		jwtLib:     bytes.Contains(buf, []byte("jsonwebtoken")),
	}
	js.Walk(&declCollector{r: r}, ast)
	r.obf = &obfState{arrays: map[*js.Var]*obfArray{}, decoders: map[*js.Var]*obfDecoder{}, funcs: map[*js.Var]*js.FuncDecl{}}
	js.Walk(&obfCollector{r: r}, ast)
	if len(r.obf.arrays) > 0 {
		r.findDecoders()
		r.solveRotations()
		r.memo = map[js.IExpr]val{} // results computed during the search are stale
	}
	js.Walk(&visitor{r: r}, ast)
	return Result{Strings: r.out, Objects: r.objects, Comments: comments(buf), Exports: r.exports(ast)}
}

func parseSafe(buf []byte) (ast *js.AST, err error) {
	defer func() {
		if rec := recover(); rec != nil {
			ast = nil
			if e, ok := rec.(error); ok {
				err = e
			} else {
				err = errPanic
			}
		}
	}()
	return js.Parse(parse.NewInputBytes(buf), js.Options{})
}

type constErr string

func (e constErr) Error() string { return string(e) }

const errPanic = constErr("parser panic")

type recoverer struct {
	buf        []byte
	out        []Str
	objects    []Object
	memo       map[js.IExpr]val
	consts     map[*js.Var]js.IExpr
	reassigned map[*js.Var]bool
	evaluating map[*js.Var]bool
	env        map[*js.Var]val // parameters bound while applying a callback
	callDepth  int
	appends    map[*js.Var][]appendOp  // s += x, in source order
	appendSeen map[*js.BinaryExpr]bool // += already recorded by a for-of
	depth      int
	noMemo     int
	obf        *obfState
	// props: obj.k = v / obj[k] = v assignments to constant objects
	props map[*js.Var][]propAssign
	// propIdx: per object, static names -> values, and whether any key is
	// computed (built lazily from props)
	propIdx map[*js.Var]*propIndex
	opt     Options
	// imports: local binding -> (module, imported name)
	imports map[string][2]string
	// jwtLib: the module names jsonwebtoken, so a bare sign() / verify()
	// imported from it is that library's call
	jwtLib bool
}

// exports evaluates the module's exported constants.
func (r *recoverer) exports(ast *js.AST) map[string]string {
	out := map[string]string{}
	byName := map[string]*js.Var{}
	for v := range r.consts {
		byName[string(v.Name())] = v
	}
	for _, st := range ast.List {
		ex, ok := st.(*js.ExportStmt)
		if !ok || ex.Module != nil {
			continue
		}
		if vd, ok := ex.Decl.(*js.VarDecl); ok {
			for _, b := range vd.List {
				if v, ok := b.Binding.(*js.Var); ok && b.Default != nil {
					if val := r.eval(b.Default); val.ok && val.isStr() {
						out[string(v.Name())] = val.s
					}
				}
			}
		}
		for _, a := range ex.List {
			local, exported := string(a.Name), string(a.Binding)
			if local == "" {
				local = exported
			}
			if exported == "" {
				exported = local
			}
			if v, ok := byName[local]; ok {
				if val := r.eval(v); val.ok && val.isStr() {
					out[exported] = val.s
				}
			}
		}
	}
	return out
}

type propIndex struct {
	dot     map[string][]js.IExpr
	dynamic []propAssign
}

type propAssign struct {
	key js.IExpr // *js.LiteralExpr name for obj.k, the index expression for obj[k]
	dot string   // name for obj.k
	val js.IExpr
}

// offset returns the byte offset of b inside r.buf, or -1.
func (r *recoverer) offset(b []byte) int {
	if len(b) == 0 || len(r.buf) == 0 {
		return -1
	}
	base := uintptr(unsafe.Pointer(unsafe.SliceData(r.buf)))
	p := uintptr(unsafe.Pointer(unsafe.SliceData(b)))
	if p < base || p >= base+uintptr(len(r.buf)) {
		return -1
	}
	return int(p - base)
}

func (r *recoverer) span(b []byte) (int, int) {
	s := r.offset(b)
	if s < 0 {
		return -1, -1
	}
	return s, s + len(b)
}

func mergeSpan(a, b val) (int, int) {
	s, e := a.start, a.end
	if s < 0 || (b.start >= 0 && b.start < s) {
		s = b.start
	}
	if b.end > e {
		e = b.end
	}
	return s, e
}

func addChain(chain []string, step string) []string {
	for _, c := range chain {
		if c == step {
			return chain
		}
	}
	out := make([]string, 0, len(chain)+1)
	out = append(out, chain...)
	return append(out, step)
}

func joinChains(a, b []string) []string {
	out := a
	for _, c := range b {
		out = addChain(out, c)
	}
	return out
}

func resolve(v *js.Var) *js.Var {
	for v != nil && v.Link != nil {
		v = v.Link
	}
	return v
}

// decodeBase64 decodes standard or URL-safe base64, padded or not, and
// accepts the result only when it is valid UTF-8 text.
func decodeBase64(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) < 4 {
		return "", false
	}
	encs := []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding}
	for _, enc := range encs {
		if b, err := enc.DecodeString(s); err == nil && utf8.Valid(b) && printable(b) {
			return string(b), true
		}
	}
	return "", false
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			return false
		}
	}
	return true
}

func percentDecode(s string) (string, bool) {
	if !strings.Contains(s, "%") {
		return s, true
	}
	var buf bytes.Buffer
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+5 < len(s) && s[i+1] == 'u' {
			if v, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil {
				buf.WriteRune(rune(v))
				i += 5
				continue
			}
		}
		if s[i] == '%' && i+2 < len(s) {
			if v, ok := hexVal([]byte(s[i+1 : i+3])); ok {
				buf.WriteByte(byte(v))
				i += 2
				continue
			}
		}
		buf.WriteByte(s[i])
	}
	if !utf8.Valid(buf.Bytes()) {
		return "", false
	}
	return buf.String(), true
}

// declCollector records variables initialised once with an expression, and
// variables that are assigned again, for constant propagation.
type declCollector struct {
	r    *recoverer
	loop int // depth of loops other than a recorded for-of accumulation
}

func (d *declCollector) Enter(n js.INode) js.IVisitor {
	switch n := n.(type) {
	case *js.ImportStmt:
		if d.r.opt.Resolve != nil && len(n.Module) > 2 {
			mod := string(n.Module[1 : len(n.Module)-1])
			for _, a := range n.List {
				imported, local := string(a.Name), string(a.Binding)
				if imported == "" {
					imported = local
				}
				if local == "" {
					local = imported
				}
				d.r.imports[local] = [2]string{mod, imported}
			}
			if n.Default != nil {
				d.r.imports[string(n.Default)] = [2]string{mod, "default"}
			}
		}
	case *js.BindingElement:
		if v, ok := n.Binding.(*js.Var); ok && n.Default != nil {
			v = resolve(v)
			if _, seen := d.r.consts[v]; seen {
				d.r.reassigned[v] = true
			} else {
				d.r.consts[v] = n.Default
			}
		}
	case *js.ForOfStmt:
		if d.forOfAppend(n) {
			break
		}
		d.loop++
	case *js.ForStmt, *js.ForInStmt, *js.WhileStmt, *js.DoWhileStmt:
		d.loop++
	case *js.BinaryExpr:
		if isAssignOp(n.Op) {
			if n.Op == js.EqToken && d.propAssign(n.X, n.Y) {
				break
			}
			if n.Op == js.AddEqToken && d.loop == 0 && !d.r.appendSeen[n] {
				if v, ok := n.X.(*js.Var); ok {
					if d.r.appends == nil {
						d.r.appends = map[*js.Var][]appendOp{}
					}
					d.r.appends[resolve(v)] = append(d.r.appends[resolve(v)], appendOp{rhs: n.Y})
					break
				}
			}
			if d.r.appendSeen[n] {
				break
			}
			d.written(n.X)
		}
	case *js.UnaryExpr:
		switch n.Op {
		case js.PreIncrToken, js.PreDecrToken, js.PostIncrToken, js.PostDecrToken, js.DeleteToken:
			d.written(n.X)
		}
	case *js.CallExpr:
		// in-place mutation of a constant array or object
		if recv, method, ok := dotParts(n.X); ok {
			switch method {
			case "push", "pop", "shift", "unshift", "splice", "sort", "reverse", "fill", "copyWithin":
				d.written(recv)
			}
		}
		if name := calleeName(n.X); name == "Object.assign" || name == "Object.defineProperty" {
			if len(n.Args.List) > 0 {
				d.written(n.Args.List[0].Value)
			}
		}
	}
	return d
}

// propAssign records obj.k = v and obj[k] = v on a plain variable, so an
// object built by assignments (obfuscator transformObjectKeys) stays
// constant. It returns false for anything else.
func (d *declCollector) propAssign(target, value js.IExpr) bool {
	if d.r.props == nil {
		d.r.props = map[*js.Var][]propAssign{}
	}
	switch t := target.(type) {
	case *js.DotExpr:
		v, ok := t.X.(*js.Var)
		name, ok2 := dotName(t)
		if !ok || !ok2 {
			return false
		}
		d.r.props[resolve(v)] = append(d.r.props[resolve(v)], propAssign{dot: name, val: value})
		return true
	case *js.IndexExpr:
		v, ok := t.X.(*js.Var)
		if !ok {
			return false
		}
		d.r.props[resolve(v)] = append(d.r.props[resolve(v)], propAssign{key: t.Y, val: value})
		return true
	}
	return false
}

// written marks the variable at the root of e (x, x.a, x[0]) as not constant.
func (d *declCollector) written(e js.IExpr) {
	for {
		switch n := e.(type) {
		case *js.Var:
			d.r.reassigned[resolve(n)] = true
			return
		case *js.DotExpr:
			e = n.X
		case *js.IndexExpr:
			e = n.X
		case *js.GroupExpr:
			e = n.X
		default:
			return
		}
	}
}

func (d *declCollector) Exit(n js.INode) {
	switch x := n.(type) {
	case *js.ForOfStmt:
		if x.Body == nil || len(x.Body.List) != 1 || !d.isRecorded(x) {
			d.loop--
		}
	case *js.ForStmt, *js.ForInStmt, *js.WhileStmt, *js.DoWhileStmt:
		d.loop--
	}
}

// forOfAppend records for (const p of iter) s += expr (body of exactly that
// statement) as an accumulation of s. It reports whether it recorded it.
func (d *declCollector) forOfAppend(n *js.ForOfStmt) bool {
	if d.loop > 0 || n.Body == nil || len(n.Body.List) != 1 {
		return false
	}
	es, ok := n.Body.List[0].(*js.ExprStmt)
	if !ok {
		return false
	}
	b, ok := es.Value.(*js.BinaryExpr)
	if !ok || b.Op != js.AddEqToken {
		return false
	}
	target, ok := b.X.(*js.Var)
	if !ok {
		return false
	}
	var lv *js.Var
	switch init := n.Init.(type) {
	case *js.VarDecl:
		if len(init.List) == 1 {
			lv, _ = init.List[0].Binding.(*js.Var)
		}
	case *js.Var:
		lv = init
	}
	if lv == nil {
		return false
	}
	if d.r.appends == nil {
		d.r.appends = map[*js.Var][]appendOp{}
	}
	if d.r.appendSeen == nil {
		d.r.appendSeen = map[*js.BinaryExpr]bool{}
	}
	d.r.appendSeen[b] = true
	d.r.appends[resolve(target)] = append(d.r.appends[resolve(target)], appendOp{rhs: b.Y, loopVar: resolve(lv), iter: n.Value})
	return true
}

func (d *declCollector) isRecorded(n *js.ForOfStmt) bool {
	if es, ok := n.Body.List[0].(*js.ExprStmt); ok {
		if b, ok := es.Value.(*js.BinaryExpr); ok {
			return d.r.appendSeen[b]
		}
	}
	return false
}

func isAssignOp(t js.TokenType) bool {
	switch t {
	case js.EqToken, js.AddEqToken, js.SubEqToken, js.MulEqToken, js.DivEqToken, js.ModEqToken,
		js.ExpEqToken, js.LtLtEqToken, js.GtGtEqToken, js.GtGtGtEqToken, js.BitAndEqToken,
		js.BitOrEqToken, js.BitXorEqToken, js.AndEqToken, js.OrEqToken, js.NullishEqToken:
		return true
	}
	return false
}

// visitor walks the AST carrying the context of the current position and
// emits every maximal string-valued expression.
type visitor struct {
	r    *recoverer
	key  string
	path []string
	call string
	// argIndex and firstArg support headers.set("Authorization", v) and
	// similar: the value takes the first argument as its key.
	firstArg string
	arg      int
	siblings []string
	compare  string
	req      *Request
	tail     bool
}

func (v *visitor) with(key string) *visitor {
	c := *v
	c.arg, c.siblings, c.compare, c.tail = 0, nil, "", false
	if !urlProp(key) {
		c.req = nil // only {url: ...} of a request config is the URL
	}
	if key != "" {
		c.key = key
		c.path = append(append([]string(nil), v.path...), key)
	}
	return &c
}

func (v *visitor) Exit(js.INode) {}

func (v *visitor) emit(val val) {
	if !val.isStr() || val.s == "" {
		return
	}
	if val.partial && len(strings.ReplaceAll(val.s, Hole, "")) < 4 {
		return
	}
	s := Str{
		Value:    val.s,
		Start:    val.start,
		End:      val.end,
		Key:      v.key,
		Path:     strings.Join(v.path, "."),
		Call:     v.call,
		Chain:    val.chain,
		Partial:  val.partial,
		Arg:      v.arg,
		Siblings: v.siblings,
		Compare:  v.compare,
		Req:      v.req,
		Tail:     v.tail,
	}
	v.r.out = append(v.r.out, s)
}

func (v *visitor) Enter(n js.INode) js.IVisitor {
	switch n := n.(type) {
	case *js.PropertyName:
		if n.Computed != nil {
			return v
		}
		return nil // a key, not a value
	case *js.Property:
		if n.Name == nil || n.Name.IsComputed() {
			return v
		}
		return v.with(propName(n.Name))
	case *js.BindingElement:
		if b, ok := n.Binding.(*js.Var); ok {
			// the binding name is not a value; only the initialiser is
			js.Walk(v.with(string(resolve(b).Name())), n.Default)
			return nil
		}
		return v
	case *js.Field:
		if n.Name.Private != nil {
			return v.with(string(n.Name.Private.Name()))
		}
		return v.with(propName(&n.Name.PropertyName))
	case *js.MethodDecl:
		return v
	case *js.BinaryExpr:
		// process.env.NAME || "literal" / ?? "literal"
		if n.Op == js.OrToken || n.Op == js.NullishToken {
			if name := envRef(n.X); name != "" {
				if lit := v.r.eval(n.Y); lit.ok && lit.isStr() {
					c := v.with(name)
					c.call = "env-fallback:" + name
					c.emit(lit)
					js.Walk(v, n.X)
					return nil
				}
			}
		}
		switch n.Op {
		case js.EqEqEqToken, js.EqEqToken, js.NotEqEqToken, js.NotEqToken:
			for _, side := range [][2]js.IExpr{{n.X, n.Y}, {n.Y, n.X}} {
				lit, other := v.r.eval(side[1]), v.r.eval(side[0])
				if lit.ok && lit.isStr() && !other.ok {
					c := *v
					c.compare = v.r.compareName(side[0])
					c.emit(lit)
				}
			}
			js.Walk(v, n.X)
			js.Walk(v, n.Y)
			return nil
		}
		if isAssignOp(n.Op) {
			key := lastName(n.X)
			if ix, ok := n.X.(*js.IndexExpr); ok && key == "" {
				if k := v.r.eval(ix.Y); k.ok && k.isStr() {
					key = k.s
				}
			}
			c := v.with(key)
			js.Walk(c, n.Y)
			js.Walk(v, n.X)
			return nil
		}
	case *js.CallExpr:
		name := v.r.calleeNameR(n.X)
		if v.r.jwtLib && (name == "sign" || name == "verify") {
			name = "jsonwebtoken." + name // import { verify } from "jsonwebtoken"
		}
		c := *v
		c.call = name
		c.tail = false
		// headers.set("Authorization", x), setRequestHeader("X-Api-Key", x)
		if len(n.Args.List) >= 2 && isHeaderSetter(name) {
			if k := v.r.eval(n.Args.List[0].Value); k.ok && len(k.s) < 64 {
				c.firstArg = k.s
			}
		}
		if val := v.r.eval(n); val.isStr() {
			v.emit(val)
			if val.ok {
				return nil
			}
		}
		js.Walk(v, n.X)
		// obfuscator control-flow helper: h['abcd'](input, "secret")
		if i, j, ok := v.r.compareHelper(n.X); ok && i < len(n.Args.List) && j < len(n.Args.List) {
			for _, pair := range [][2]int{{i, j}, {j, i}} {
				lit, other := v.r.eval(n.Args.List[pair[1]].Value), v.r.eval(n.Args.List[pair[0]].Value)
				if lit.ok && lit.isStr() && !other.ok {
					cc := *v
					cc.compare = v.r.compareName(n.Args.List[pair[0]].Value)
					cc.emit(lit)
				}
			}
		}
		// f(payload, key, {expiresIn, algorithm, ...}) is a JWT sign call
		// even when minification renamed the function
		if len(n.Args.List) == 3 && v.r.looksJWTOptions(n.Args.List[2].Value) {
			name = "jwt.sign"
			c.call = name
		}
		known := make([]string, len(n.Args.List))
		for i, a := range n.Args.List {
			if k := v.r.eval(a.Value); k.ok && k.isStr() && len(k.s) <= 256 {
				known[i] = k.s
			}
		}
		req, urlArg, isReq := v.r.requestInfo(name, n.Args.List)
		for i, a := range n.Args.List {
			ac := c
			if i > 0 && c.firstArg != "" {
				ac = *c.with(c.firstArg)
				ac.call = name
			}
			ac.req = nil
			if isReq && (i == urlArg || (urlArg < 0 && i == 0)) {
				ac.req = req
			}
			ac.arg = i + 1
			ac.siblings = nil
			for j, k := range known {
				if j != i && k != "" && len(ac.siblings) < 4 {
					ac.siblings = append(ac.siblings, k)
				}
			}
			js.Walk(&ac, a.Value)
		}
		return nil
	case *js.NewExpr:
		c := *v
		c.call = "new " + calleeName(n.X)
		c.req, c.tail = nil, false
		if n.Args != nil {
			req, urlArg, isReq := v.r.requestInfo(c.call, n.Args.List)
			for i, a := range n.Args.List {
				ac := c
				if isReq && (i == urlArg || (urlArg < 0 && i == 0)) {
					ac.req = req
				}
				js.Walk(&ac, a.Value)
			}
		}
		js.Walk(v, n.X)
		return nil
	case *js.ObjectExpr:
		v.recordObject(n)
		// each property value sees the object's other constant values as
		// siblings ({appId: "ABC123DEF4", key: "…"} after a call was inlined)
		known := make([]string, len(n.List))
		for i, p := range n.List {
			if p.Name != nil && p.Value != nil {
				if k := v.r.eval(p.Value); k.ok && k.isStr() && len(k.s) <= 256 {
					known[i] = k.s
				}
			}
		}
		for i := range n.List {
			p := &n.List[i]
			if p.Name == nil || p.Name.IsComputed() || p.Value == nil {
				js.Walk(v, p)
				continue
			}
			c := v.with(propName(p.Name))
			for j, k := range known {
				if j != i && k != "" && len(c.siblings) < 4 {
					c.siblings = append(c.siblings, k)
				}
			}
			js.Walk(c, p.Value)
			if p.Init != nil {
				js.Walk(c, p.Init)
			}
		}
		return nil
	case *js.DotExpr:
		// A constant member (cfg.key) is a value; otherwise only the
		// object side can hold strings, the member name is not one.
		if val := v.r.eval(n); val.isStr() {
			v.emit(val)
			if val.ok {
				return nil
			}
		}
		js.Walk(v, n.X)
		return nil
	}

	if e, ok := n.(js.IExpr); ok {
		val := v.r.eval(e)
		if val.isStr() {
			v.emit(val)
			if val.ok {
				return nil
			}
			// partial: the known prefix is emitted; only the unknown
			// right-hand side can hold more strings
			if b, ok := n.(*js.BinaryExpr); ok {
				c := *v
				c.tail = true
				js.Walk(&c, b.Y)
				return nil
			}
		}
	}
	return v
}

// MaxObjectKeys bounds the objects recorded for shape detectors.
const MaxObjectKeys = 2000

func (v *visitor) recordObject(n *js.ObjectExpr) {
	if len(n.List) < 2 || len(n.List) > MaxObjectKeys {
		return
	}
	if !interestingObject(n) {
		return
	}
	o := Object{Start: -1, Values: map[string]Str{}, Path: strings.Join(v.path, ".")}
	for _, p := range n.List {
		if p.Name == nil || p.Name.IsComputed() {
			continue
		}
		k := propName(p.Name)
		o.Keys = append(o.Keys, k)
		if p.Value == nil {
			continue
		}
		val := v.r.eval(p.Value)
		if !val.ok {
			continue
		}
		o.Values[k] = Str{Value: val.s, Start: val.start, End: val.end, Key: k, Path: o.Path, Chain: val.chain}
		if o.Start < 0 || (val.start >= 0 && val.start < o.Start) {
			o.Start = val.start
		}
	}
	v.r.objects = append(v.r.objects, o)
}

// interestingObject keeps objects that look like an env map (two or more
// UPPER_CASE keys) or a JWK (has "kty").
func interestingObject(n *js.ObjectExpr) bool {
	upper := 0
	for _, p := range n.List {
		if p.Name == nil || p.Name.IsComputed() {
			continue
		}
		k := propName(p.Name)
		if k == "kty" {
			return true
		}
		if isEnvName(k) {
			upper++
			if upper >= 2 {
				return true
			}
		}
	}
	return false
}

func isEnvName(k string) bool {
	if len(k) < 2 || k[0] < 'A' || k[0] > 'Z' {
		return false
	}
	for i := 0; i < len(k); i++ {
		c := k[i]
		if !((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_') {
			return false
		}
	}
	return true
}

func (r *recoverer) looksJWTOptions(e js.IExpr) bool {
	jwtOpt := func(k string) bool {
		switch k {
		case "expiresIn", "algorithm", "notBefore", "jwtid", "keyid", "noTimestamp":
			return true
		}
		return false
	}
	if o, ok := unwrapGroup(e).(*js.ObjectExpr); ok {
		for _, p := range o.List {
			if p.Name != nil && !p.Name.IsComputed() && jwtOpt(propName(p.Name)) {
				return true
			}
		}
		return false
	}
	// an object built by assignments (transformObjectKeys)
	if ov, ok := unwrapGroup(e).(*js.Var); ok && r.props != nil {
		v := resolve(ov)
		for i := 0; i < 4 && len(r.props[v]) == 0; i++ {
			alias, ok := unwrapGroup(r.consts[v]).(*js.Var)
			if !ok {
				break
			}
			v = resolve(alias)
		}
		for _, p := range r.props[v] {
			k := p.dot
			if p.key != nil {
				if kv := r.eval(p.key); kv.ok {
					k = kv.s
				}
			}
			if jwtOpt(k) {
				return true
			}
		}
	}
	return false
}

// envRef returns NAME for process.env.NAME, process.env["NAME"] and
// import.meta.env.NAME.
func envRef(e js.IExpr) string {
	switch n := unwrapGroup(e).(type) {
	case *js.DotExpr:
		name, ok := dotName(n)
		if ok && isEnvBase(n.X) {
			return name
		}
	case *js.IndexExpr:
		if l, ok := n.Y.(*js.LiteralExpr); ok && l.TokenType == js.StringToken && isEnvBase(n.X) {
			s, _ := Unquote(l.Data)
			return s
		}
	}
	return ""
}

func isEnvBase(e js.IExpr) bool {
	c := calleeName(e)
	return c == "process.env" || strings.HasSuffix(c, ".env") && strings.HasPrefix(c, "import.meta") || c == "env"
}

// compareName names the non-constant side of a comparison: "prompt()" for
// user input (directly or through a variable), else its name.
func (r *recoverer) compareName(e js.IExpr) string {
	e = unwrapGroup(e)
	if c, ok := e.(*js.CallExpr); ok {
		// call helper: h['x'](prompt, msg) where h.x = function(f, a){ return f(a) }
		if params, body, ok := r.calleeFunc(c.X); ok && len(c.Args.List) >= 1 {
			if ret, ok := simpleReturn(body); ok {
				if inner, ok := unwrapGroup(ret.Value).(*js.CallExpr); ok && len(params) > 0 {
					if iv, ok := inner.X.(*js.Var); ok {
						if pv, ok := params[0].Binding.(*js.Var); ok && resolve(pv) == resolve(iv) {
							if n := calleeName(c.Args.List[0].Value); n == "prompt" || n == "window.prompt" {
								return "prompt()"
							}
						}
					}
				}
			}
		}
		if n := calleeName(c.X); n == "prompt" || n == "window.prompt" {
			return "prompt()"
		}
		return calleeName(c.X) + "()"
	}
	if v, ok := e.(*js.Var); ok {
		if init, ok := r.consts[resolve(v)]; ok {
			if c, ok := unwrapGroup(init).(*js.CallExpr); ok {
				if n := calleeName(c.X); n == "prompt" || n == "window.prompt" {
					return "prompt()"
				}
			}
		}
	}
	if d, ok := e.(*js.DotExpr); ok {
		return calleeName(d) // form.password.value
	}
	if n := lastName(e); n != "" {
		return n
	}
	return "?"
}

// isHeaderSetter: calls whose first argument names the second, such as
// headers.set("Authorization", v) or xhr.setRequestHeader("X-Api-Key", v).
func isHeaderSetter(callee string) bool {
	short := callee
	if i := strings.LastIndexByte(callee, '.'); i >= 0 {
		short = callee[i+1:]
	}
	switch short {
	case "set", "append", "setRequestHeader", "setHeader", "header", "setItem", "setDefault":
		return true
	}
	return false
}

// urlProp: the property of a request config that holds the URL.
func urlProp(k string) bool {
	switch k {
	case "url", "uri", "endpoint", "href":
		return true
	}
	return false
}

func propName(p *js.PropertyName) string {
	if p == nil {
		return ""
	}
	if p.Literal.TokenType == js.StringToken {
		if s, ok := Unquote(p.Literal.Data); ok {
			return s
		}
	}
	return string(p.Literal.Data)
}

func lastName(e js.IExpr) string {
	switch n := e.(type) {
	case *js.Var:
		return string(resolve(n).Name())
	case *js.DotExpr:
		switch y := n.Y.(type) {
		case js.LiteralExpr:
			return string(y.Data)
		case *js.LiteralExpr:
			return string(y.Data)
		}
	case *js.IndexExpr:
		if l, ok := n.Y.(*js.LiteralExpr); ok && l.TokenType == js.StringToken {
			s, _ := Unquote(l.Data)
			return s
		}
	}
	return ""
}
