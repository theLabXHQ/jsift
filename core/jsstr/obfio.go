package jsstr

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"

	"github.com/tdewolff/parse/v2/js"
)

// Static decoding of javascript-obfuscator (obfuscator.io) string arrays,
// without running the code:
//
//	function A(){const s=['…','…'];A=function(){return s};return A()}
//	function D(i,k){i=i-0x1a2;const s=A();…decode s[i]…}
//	(function(a,t){const d=D,s=a();while(!![]){try{const c=parseInt(d(0x1b0))/1+…;
//	  if(c===t)break;else s.push(s.shift())}catch(e){s.push(s.shift())}}})(A,0x9f8e3);
//
// The array, the index shift, the encoding (none, base64, rc4) and the
// rotation are recovered; the rotation is found by evaluating the
// checksum expression for each candidate rotation.

const obfAlphabet = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/="

type obfArray struct {
	fn      *js.Var // the array function A, or the array variable
	strs    []string
	rot     int
	rotDone bool
}

type obfDecoder struct {
	arr   *obfArray
	shift float64
	enc   string // "", "base64", "rc4"
}

type obfState struct {
	arrays   map[*js.Var]*obfArray
	decoders map[*js.Var]*obfDecoder
	funcs    map[*js.Var]*js.FuncDecl // all named functions, for small-function inlining
	// IIFE rotation candidates: array var -> (checksum expr, target)
	rotations []obfRotation
	solving   bool
	// webpack: module id -> export name -> expression
	exports map[string]map[string]js.IExpr
}

type obfRotation struct {
	arr    *obfArray
	expr   js.IExpr
	target float64
}

// obfCollector finds string-array functions, decoders and rotation IIFEs.
type obfCollector struct {
	r      *recoverer
	module string // webpack module id while inside a module function
}

func (c *obfCollector) Enter(n js.INode) js.IVisitor {
	st := c.r.obf
	switch n := n.(type) {
	case *js.FuncDecl:
		if n.Name != nil {
			st.funcs[resolve(n.Name)] = n
			if strs, ok := arrayFunc(n); ok {
				st.arrays[resolve(n.Name)] = &obfArray{fn: resolve(n.Name), strs: strs}
			}
		}
	case *js.BindingElement:
		// old style: var _0x1234 = ['…', …] at top level
		if v, ok := n.Binding.(*js.Var); ok {
			if a, ok := n.Default.(*js.ArrayExpr); ok && (len(a.List) >= 50 || (len(a.List) >= 5 && strings.HasPrefix(string(v.Name()), "_0x"))) {
				if strs, ok := stringList(a); ok {
					st.arrays[resolve(v)] = &obfArray{fn: resolve(v), strs: strs}
				}
			}
			switch f := n.Default.(type) {
			case *js.FuncDecl:
				st.funcs[resolve(v)] = f
			case *js.ArrowFunc:
				st.funcs[resolve(v)] = &js.FuncDecl{Params: f.Params, Body: f.Body}
			}
		}
	case *js.CallExpr:
		c.rotationCall(n)
		c.webpackExports(n)
	case *js.Property:
		// "./src/a.js"(m, e, r) { … } or 123: (m, e, r) => { … }
		name := n.Name
		if m, ok := n.Value.(*js.MethodDecl); ok && name == nil {
			name = &m.Name.PropertyName // method shorthand keeps its name here
		}
		if name != nil && !name.IsComputed() {
			switch n.Value.(type) {
			case *js.FuncDecl, *js.ArrowFunc, *js.MethodDecl:
				if t := name.Literal.TokenType; t == js.StringToken || js.IsNumeric(t) || t == js.DecimalToken {
					id := propName(name)
					if js.IsNumeric(t) {
						if f, ok := parseNumberF(name.Literal.Data); ok {
							id = jsNumber(f)
						}
					}
					return &obfCollector{r: c.r, module: id}
				}
			}
		}
	}
	return c
}

// webpackExports records r.d(exports, {name: () => expr}) in the current module.
func (c *obfCollector) webpackExports(n *js.CallExpr) {
	if c.module == "" || len(n.Args.List) != 2 {
		return
	}
	if _, method, ok := dotParts(n.X); !ok || method != "d" {
		return
	}
	obj, ok := n.Args.List[1].Value.(*js.ObjectExpr)
	if !ok {
		return
	}
	st := c.r.obf
	if st.exports == nil {
		st.exports = map[string]map[string]js.IExpr{}
	}
	m := st.exports[c.module]
	if m == nil {
		m = map[string]js.IExpr{}
		st.exports[c.module] = m
	}
	for _, p := range obj.List {
		if p.Name == nil || p.Name.IsComputed() {
			continue
		}
		var body []js.IStmt
		switch f := p.Value.(type) {
		case *js.ArrowFunc:
			body = f.Body.List
		case *js.FuncDecl:
			body = f.Body.List
		case *js.MethodDecl:
			body = f.Body.List
		}
		if len(body) == 1 {
			if ret, ok := body[0].(*js.ReturnStmt); ok && ret.Value != nil {
				m[propName(p.Name)] = ret.Value
			}
		}
	}
}

// requiredExport resolves req("id").name, where req("id") is held by a
// constant variable: a webpack import of another module's export.
func (r *recoverer) requiredExport(objExpr js.IExpr, name string) (val, bool) {
	if r.obf == nil || r.obf.exports == nil {
		return none, false
	}
	var call *js.CallExpr
	switch x := unwrapGroup(objExpr).(type) {
	case *js.CallExpr:
		call = x
	case *js.Var:
		v := resolve(x)
		if init, ok := r.consts[v]; ok && !r.reassigned[v] {
			call, _ = unwrapGroup(init).(*js.CallExpr)
		}
	}
	if call == nil || len(call.Args.List) != 1 {
		return none, false
	}
	if _, ok := unwrapGroup(call.X).(*js.Var); !ok {
		return none, false
	}
	id := r.eval(call.Args.List[0].Value)
	if !id.ok {
		return none, false
	}
	expr, ok := r.obf.exports[id.s][name]
	if !ok {
		return none, false
	}
	v := r.eval(expr)
	if v.ok {
		v.chain = addChain(v.chain, "import")
	}
	return v, true
}

func (c *obfCollector) Exit(js.INode) {}

// arrayFunc matches function A(){const s=[strings];A=function(){return s};return A()}.
func arrayFunc(f *js.FuncDecl) ([]string, bool) {
	for _, stmt := range f.Body.List {
		vd, ok := stmt.(*js.VarDecl)
		if !ok {
			continue
		}
		for _, b := range vd.List {
			if a, ok := b.Default.(*js.ArrayExpr); ok && len(a.List) >= 3 {
				if strs, ok := stringList(a); ok && returnsSelfCall(f) {
					return strs, true
				}
			}
		}
	}
	return nil, false
}

func returnsSelfCall(f *js.FuncDecl) bool {
	if len(f.Body.List) == 0 || f.Name == nil {
		return false
	}
	ret, ok := f.Body.List[len(f.Body.List)-1].(*js.ReturnStmt)
	if !ok {
		return false
	}
	call, ok := ret.Value.(*js.CallExpr)
	if !ok {
		return false
	}
	v, ok := call.X.(*js.Var)
	return ok && resolve(v) == resolve(f.Name)
}

func stringList(a *js.ArrayExpr) ([]string, bool) {
	out := make([]string, 0, len(a.List))
	for _, el := range a.List {
		l, ok := el.Value.(*js.LiteralExpr)
		if !ok || l.TokenType != js.StringToken {
			return nil, false
		}
		s, ok := Unquote(l.Data)
		if !ok {
			return nil, false
		}
		out = append(out, s)
	}
	return out, true
}

// findDecoders runs after collection: a decoder is a two-parameter function
// that calls an array function and shifts its first parameter by a constant.
func (r *recoverer) findDecoders() {
	st := r.obf
	for v, f := range st.funcs {
		if len(f.Params.List) < 1 || len(f.Params.List) > 3 {
			continue
		}
		var arr *obfArray
		shift, haveShift := 0.0, false
		alphabet, has256 := false, false
		charCodeAt := 0
		js.Walk(walkFn(func(n js.INode) bool {
			switch n := n.(type) {
			case *js.CallExpr:
				if cv, ok := n.X.(*js.Var); ok {
					if a, ok := st.arrays[resolve(cv)]; ok {
						arr = a
					}
				}
			case *js.Var:
				if a, ok := st.arrays[resolve(n)]; ok && arr == nil && strings.HasPrefix(string(n.Name()), "_0x") {
					arr = a // old style: array variable referenced directly
				}
			case *js.BinaryExpr:
				if k, ok := r.shiftOf(n); ok {
					shift, haveShift = k, true
				}
			case *js.DotExpr:
				if name, ok := dotName(n); ok && name == "charCodeAt" {
					charCodeAt++
				}
			case *js.LiteralExpr:
				if n.TokenType == js.StringToken {
					switch s, _ := Unquote(n.Data); s {
					case obfAlphabet:
						alphabet = true
					case "charCodeAt":
						charCodeAt++
					}
				} else if js.IsNumeric(n.TokenType) {
					if f, ok := parseNumberF(n.Data); ok && f == 256 {
						has256 = true
					}
				}
			}
			return true
		}), &f.Body)
		if arr == nil || !haveShift || st.arrays[v] != nil {
			continue
		}
		enc := ""
		switch {
		case alphabet && (has256 || charCodeAt >= 2) && len(f.Params.List) >= 2:
			enc = "rc4"
		case alphabet:
			enc = "base64"
		}
		st.decoders[v] = &obfDecoder{arr: arr, shift: shift, enc: enc}
	}
}

// shiftOf matches `i = i - K`, `i -= K` and `i = i + -K`, with K any
// constant expression (numbersToExpressions turns literals into sums).
func (r *recoverer) shiftOf(n *js.BinaryExpr) (float64, bool) {
	num := func(e js.IExpr) (float64, bool) {
		v := r.eval(e)
		if v.ok && v.isNum {
			return v.num, true
		}
		return 0, false
	}
	lv, ok := n.X.(*js.Var)
	if !ok {
		return 0, false
	}
	switch n.Op {
	case js.SubEqToken:
		return num(n.Y)
	case js.EqToken:
		b, ok := unwrapGroup(n.Y).(*js.BinaryExpr)
		if !ok {
			return 0, false
		}
		if bv, ok := b.X.(*js.Var); !ok || resolve(bv) != resolve(lv) {
			return 0, false
		}
		k, ok := num(b.Y)
		if !ok {
			return 0, false
		}
		switch b.Op {
		case js.SubToken:
			return k, true
		case js.AddToken:
			return -k, true
		}
	}
	return 0, false
}

// rotationCall records (function(a,t){…})(ArrayFn, target).
func (c *obfCollector) rotationCall(n *js.CallExpr) {
	if len(n.Args.List) != 2 {
		return
	}
	av, ok := n.Args.List[0].Value.(*js.Var)
	if !ok {
		return
	}
	tv := c.r.eval(n.Args.List[1].Value)
	if !tv.ok || !tv.isNum {
		return
	}
	target := tv.num
	var body *js.BlockStmt
	switch f := unwrapGroup(n.X).(type) {
	case *js.FuncDecl:
		body = &f.Body
	case *js.ArrowFunc:
		body = &f.Body
	default:
		return
	}
	// the checksum: the first initialiser that calls parseInt
	var expr js.IExpr
	js.Walk(walkFn(func(x js.INode) bool {
		if expr != nil {
			return false
		}
		if b, ok := x.(*js.BindingElement); ok && b.Default != nil && callsParseInt(b.Default) {
			expr = b.Default
			return false
		}
		return true
	}), body)
	if expr == nil {
		return
	}
	c.r.obf.rotations = append(c.r.obf.rotations, obfRotation{arr: &obfArray{fn: resolve(av)}, expr: expr, target: target})
}

func callsParseInt(e js.IExpr) bool {
	found := false
	js.Walk(walkFn(func(n js.INode) bool {
		if c, ok := n.(*js.CallExpr); ok && calleeName(c.X) == "parseInt" {
			found = true
		}
		return !found
	}), e)
	return found
}

// solveRotations finds, for each rotation IIFE, the rotation that makes the
// checksum equal its target.
func (r *recoverer) solveRotations() {
	st := r.obf
	for _, rt := range st.rotations {
		arr := st.arrays[rt.arr.fn]
		if arr == nil || arr.rotDone || len(arr.strs) == 0 {
			continue
		}
		orig := arr.strs
		n := len(orig)
		r.noMemo++
		st.solving = true
		for k := 0; k < n; k++ {
			arr.strs = append(append([]string(nil), orig[k:]...), orig[:k]...)
			v := r.eval(rt.expr)
			if v.ok && v.isNum && v.num == rt.target {
				arr.rot, arr.rotDone = k, true
				break
			}
		}
		r.noMemo--
		st.solving = false
		if !arr.rotDone {
			arr.strs = orig
		}
	}
}

// decodeCall evaluates a call to an obfuscator decoder.
func (r *recoverer) decodeCall(d *obfDecoder, args []val) val {
	if len(args) < 1 || !args[0].ok {
		return none
	}
	idx, ok := toNumber(args[0])
	if !ok {
		return none
	}
	if !d.arr.rotDone && len(r.obf.rotations) > 0 && !r.obf.solving {
		return none // a rotation exists but was not solved: indexes would be wrong
	}
	i := int(idx - d.shift)
	if i < 0 || i >= len(d.arr.strs) {
		return none
	}
	s := d.arr.strs[i]
	switch d.enc {
	case "base64":
		dec, ok := obfBase64(s)
		if !ok {
			return none
		}
		s = dec
	case "rc4":
		if len(args) < 2 || !args[1].ok || !args[1].isStr() {
			return none
		}
		dec, ok := obfRC4(s, args[1].s)
		if !ok {
			return none
		}
		s = dec
	}
	return val{s: s, ok: true, chain: []string{"obfuscator"}, start: args[0].start, end: args[0].end}
}

// obfBase64 is obfuscator.io's base64: lower-case letters first in the
// alphabet, then UTF-8.
func obfBase64(s string) (string, bool) {
	b, ok := obfBase64Bytes(s)
	if !ok || !utf8.Valid(b) {
		return "", false
	}
	return string(b), true
}

func obfBase64Bytes(s string) ([]byte, bool) {
	var sw strings.Builder
	for _, c := range s {
		switch {
		case c >= 'a' && c <= 'z':
			sw.WriteRune(c - 'a' + 'A')
		case c >= 'A' && c <= 'Z':
			sw.WriteRune(c - 'A' + 'a')
		case c == '=':
		default:
			sw.WriteRune(c)
		}
	}
	b, err := base64.RawStdEncoding.DecodeString(sw.String())
	if err != nil {
		// the decoder ignores trailing bits; retry trimmed
		t := sw.String()
		t = t[:len(t)-len(t)%4]
		if b, err = base64.RawStdEncoding.DecodeString(t); err != nil {
			return nil, false
		}
	}
	return b, true
}

// obfRC4 decodes obfuscator.io's rc4 encoding: base64 (as above, then
// UTF-8 to code points), then RC4 over the code points with key.
func obfRC4(s, key string) (string, bool) {
	b, ok := obfBase64Bytes(s)
	if !ok || !utf8.Valid(b) || key == "" {
		return "", false
	}
	in := []rune(string(b))
	var S [256]int
	for i := range S {
		S[i] = i
	}
	kr := []rune(key)
	j := 0
	for i := 0; i < 256; i++ {
		j = (j + S[i] + int(kr[i%len(kr)])) % 256
		S[i], S[j] = S[j], S[i]
	}
	i, j := 0, 0
	out := make([]rune, len(in))
	for y, c := range in {
		i = (i + 1) % 256
		j = (j + S[i]) % 256
		S[i], S[j] = S[j], S[i]
		out[y] = rune(int(c) ^ S[(S[i]+S[j])%256])
	}
	res := string(out)
	if !utf8.ValidString(res) {
		return "", false
	}
	return res, true
}

// walkFn adapts a function to js.IVisitor; returning false skips children.
type walkFn func(js.INode) bool

func (f walkFn) Enter(n js.INode) js.IVisitor {
	if f(n) {
		return f
	}
	return nil
}

func (f walkFn) Exit(js.INode) {}

// jsParseInt implements JavaScript parseInt: leading whitespace, sign, the
// longest run of digits in base; NaN when there is none.
func jsParseInt(s string, base int) (float64, bool) {
	s = strings.TrimLeft(s, " \t\n\r\v\f\u00a0\ufeff")
	neg := false
	if s != "" && (s[0] == '-' || s[0] == '+') {
		neg = s[0] == '-'
		s = s[1:]
	}
	if base == 0 {
		base = 10
		if len(s) > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
			base, s = 16, s[2:]
		}
	} else if base == 16 && len(s) > 1 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		s = s[2:]
	}
	if base < 2 || base > 36 {
		return 0, false
	}
	v, n := 0.0, 0
	for _, c := range s {
		d := -1
		switch {
		case c >= '0' && c <= '9':
			d = int(c - '0')
		case c >= 'a' && c <= 'z':
			d = int(c-'a') + 10
		case c >= 'A' && c <= 'Z':
			d = int(c-'A') + 10
		}
		if d < 0 || d >= base {
			break
		}
		v = v*float64(base) + float64(d)
		n++
	}
	if n == 0 {
		return 0, false
	}
	if neg {
		v = -v
	}
	return v, true
}
