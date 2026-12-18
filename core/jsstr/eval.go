package jsstr

import (
	"encoding/hex"
	"math"
	"strconv"
	"strings"

	"github.com/tdewolff/parse/v2/js"
)

// Hole marks a part of a recovered string that is not a constant, as in
// `"https://x/?q=" + q + "&key=" + KEY`. Detectors never match across it,
// and a match that touches it is only partial.
const Hole = "\x00"

// MaxArray bounds arrays the evaluator builds.
const MaxArray = 1 << 16

// val is the result of evaluating an expression: a string (possibly with
// holes), a number, a boolean, or an array of values.
type val struct {
	s          string
	ok         bool // fully known
	partial    bool // known parts with holes
	chain      []string
	start, end int

	isNum  bool
	num    float64
	isBool bool
	isArr  bool
	arr    []val
}

func (v val) usable() bool { return v.ok || v.partial }

// isStr: a string value (known or with holes).
func (v val) isStr() bool { return v.usable() && !v.isNum && !v.isBool && !v.isArr }

var none = val{start: -1, end: -1}

func numVal(f float64) val {
	return val{ok: true, isNum: true, num: f, s: jsNumber(f), start: -1, end: -1}
}

// jsNumber formats a number the way JS converts it to a string.
func jsNumber(f float64) string {
	switch {
	case math.IsNaN(f):
		return "NaN"
	case math.IsInf(f, 1):
		return "Infinity"
	case math.IsInf(f, -1):
		return "-Infinity"
	case f == math.Trunc(f) && math.Abs(f) < 1e21:
		return strconv.FormatFloat(f, 'f', -1, 64)
	}
	return strconv.FormatFloat(f, 'g', -1, 64)
}

// toStr converts a known value to its string form for concatenation.
func toStr(v val) (val, bool) {
	switch {
	case v.isArr:
		return none, false // implicit array joins are rare and noisy
	case v.isNum, v.isBool:
		out := v
		out.isNum, out.isBool = false, false
		return out, true
	}
	return v, v.usable()
}

// eval evaluates e when it is built from constants. Results are memoised
// except while a function body is evaluated with bound parameters.
func (r *recoverer) eval(e js.IExpr) val {
	if e == nil {
		return none
	}
	memo := len(r.env) == 0 && r.noMemo == 0
	if memo {
		if v, ok := r.memo[e]; ok {
			return v
		}
	}
	r.depth++
	if r.depth > 2000 {
		r.depth--
		return none
	}
	v := r.evalNode(e)
	r.depth--
	if len(v.s) > MaxValue || len(v.arr) > MaxArray {
		v = none
	}
	if memo {
		r.memo[e] = v
	}
	return v
}

func (r *recoverer) evalNode(e js.IExpr) val {
	switch n := e.(type) {
	case *js.LiteralExpr:
		return r.evalLiteral(n)
	case *js.TemplateExpr:
		return r.evalTemplate(n)
	case *js.GroupExpr:
		return r.eval(n.X)
	case *js.CommaExpr:
		if len(n.List) == 0 {
			return none
		}
		return r.eval(n.List[len(n.List)-1])
	case *js.BinaryExpr:
		return r.evalBinary(n)
	case *js.UnaryExpr:
		return r.evalUnary(n)
	case *js.CondExpr:
		if c, ok := r.truth(n.Cond); ok {
			if c {
				return r.eval(n.X)
			}
			return r.eval(n.Y)
		}
		return none
	case *js.Var:
		return r.evalVar(n)
	case *js.CallExpr:
		return r.evalCall(n)
	case *js.ArrayExpr:
		return r.evalArrayLit(n)
	case *js.IndexExpr:
		return r.evalIndex(n)
	case *js.DotExpr:
		return r.evalDot(n)
	}
	return none
}

func (r *recoverer) evalLiteral(n *js.LiteralExpr) val {
	switch {
	case n.TokenType == js.StringToken:
		s, ok := Unquote(n.Data)
		if !ok {
			return none
		}
		st, en := r.span(n.Data)
		chain := []string{"literal"}
		if HasEscape(n.Data) {
			chain = append(chain, "escape")
		}
		return val{s: s, ok: true, chain: chain, start: st, end: en}
	case n.TokenType == js.TemplateToken:
		st, en := r.span(n.Data)
		return val{s: TemplateChunk(n.Data), ok: true, chain: []string{"template"}, start: st, end: en}
	case js.IsNumeric(n.TokenType):
		if f, ok := parseNumberF(n.Data); ok {
			v := numVal(f)
			v.start, v.end = r.span(n.Data)
			return v
		}
	case n.TokenType == js.TrueToken:
		return val{ok: true, isBool: true, num: 1, s: "true", start: -1, end: -1}
	case n.TokenType == js.FalseToken:
		return val{ok: true, isBool: true, num: 0, s: "false", start: -1, end: -1}
	}
	return none
}

func parseNumberF(b []byte) (float64, bool) {
	s := strings.ReplaceAll(string(b), "_", "")
	s = strings.TrimSuffix(s, "n") // BigInt
	if i, err := strconv.ParseInt(s, 0, 64); err == nil {
		return float64(i), true
	}
	if len(s) > 1 && s[0] == '0' && s[1] >= '0' && s[1] <= '7' {
		if i, err := strconv.ParseInt(s[1:], 8, 64); err == nil { // legacy octal
			return float64(i), true
		}
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

func (r *recoverer) evalTemplate(n *js.TemplateExpr) val {
	if n.Tag != nil {
		// String.raw`...` keeps backslashes; other tags are unknown functions
		if r.calleeNameR(n.Tag) != "String.raw" {
			return none
		}
	}
	raw := n.Tag != nil
	chunk := func(b []byte) string {
		if raw {
			return rawTemplateChunk(b)
		}
		return TemplateChunk(b)
	}
	var sb strings.Builder
	out := val{ok: true, chain: []string{"template"}, start: -1, end: -1}
	for _, p := range n.List {
		sb.WriteString(chunk(p.Value))
		ps, pe := r.span(p.Value)
		out.start, out.end = mergeSpan(out, val{start: ps, end: pe})
		pv, okStr := toStr(r.eval(p.Expr))
		switch {
		case okStr && pv.ok:
			sb.WriteString(pv.s)
			out.chain = joinChains(out.chain, pv.chain)
			out.start, out.end = mergeSpan(out, pv)
		case okStr && pv.partial:
			sb.WriteString(pv.s)
			out.ok, out.partial = false, true
		default:
			sb.WriteString(Hole)
			out.ok, out.partial = false, true
		}
	}
	sb.WriteString(chunk(n.Tail))
	ts, te := r.span(n.Tail)
	out.start, out.end = mergeSpan(out, val{start: ts, end: te})
	out.s = sb.String()
	if raw {
		out.chain = addChain(out.chain, "raw")
	}
	return out
}

// rawTemplateChunk is TemplateChunk without escape processing.
func rawTemplateChunk(b []byte) string {
	if len(b) > 0 && (b[0] == '`' || b[0] == '}') {
		b = b[1:]
	}
	if n := len(b); n >= 2 && b[n-2] == '$' && b[n-1] == '{' {
		b = b[:n-2]
	} else if n := len(b); n >= 1 && b[n-1] == '`' {
		b = b[:n-1]
	}
	return string(b)
}

func (r *recoverer) evalBinary(n *js.BinaryExpr) val {
	if n.Op == js.EqToken {
		// (c = expr) on a bound parameter or local inside an applied function
		if v, ok := n.X.(*js.Var); ok {
			if _, bound := r.env[resolve(v)]; bound {
				y := r.eval(n.Y)
				r.env[resolve(v)] = y
				return y
			}
		}
		return none
	}
	a := r.eval(n.X)
	b := r.eval(n.Y)
	switch n.Op {
	case js.LtToken, js.LtEqToken, js.GtToken, js.GtEqToken, js.EqEqEqToken, js.EqEqToken, js.NotEqEqToken, js.NotEqToken:
		if c, ok := compareOp(n.Op, a, b); ok {
			return c
		}
		return none
	}
	if n.Op == js.AddToken {
		// numeric addition
		if a.ok && b.ok && (a.isNum || a.isBool) && (b.isNum || b.isBool) {
			return numVal(a.num + b.num)
		}
		as, aStr := toStr(a)
		bs, bStr := toStr(b)
		if !aStr && !bStr {
			return none
		}
		out := val{start: -1, end: -1}
		left, right := Hole, Hole
		if aStr {
			left = as.s
			out.chain = as.chain
			out.start, out.end = as.start, as.end
		}
		if bStr {
			right = bs.s
			out.chain = joinChains(out.chain, bs.chain)
			out.start, out.end = mergeSpan(out, bs)
		}
		out.s = left + right
		out.ok = aStr && bStr && as.ok && bs.ok
		out.partial = !out.ok
		out.chain = addChain(out.chain, "concat")
		if out.partial && strings.Trim(out.s, Hole) == "" {
			return none
		}
		return out
	}
	x, okx := toNumber(a)
	y, oky := toNumber(b)
	if !okx || !oky {
		return none
	}
	switch n.Op {
	case js.SubToken:
		return numVal(x - y)
	case js.MulToken:
		return numVal(x * y)
	case js.DivToken:
		if y == 0 {
			return none
		}
		return numVal(x / y)
	case js.ModToken:
		if y == 0 {
			return none
		}
		return numVal(math.Mod(x, y))
	case js.BitXorToken:
		return numVal(float64(int32(x) ^ int32(y)))
	case js.BitOrToken:
		return numVal(float64(int32(x) | int32(y)))
	case js.BitAndToken:
		return numVal(float64(int32(x) & int32(y)))
	case js.LtLtToken:
		return numVal(float64(int32(x) << (uint32(y) & 31)))
	case js.GtGtToken:
		return numVal(float64(int32(x) >> (uint32(y) & 31)))
	}
	return none
}

func (r *recoverer) evalUnary(n *js.UnaryExpr) val {
	switch n.Op {
	case js.NegToken:
		if f, ok := toNumber(r.eval(n.X)); ok {
			return numVal(-f)
		}
	case js.PosToken:
		if f, ok := toNumber(r.eval(n.X)); ok {
			return numVal(f)
		}
	case js.BitNotToken:
		if f, ok := toNumber(r.eval(n.X)); ok {
			return numVal(float64(^int32(int64(f))))
		}
	case js.NotToken:
		if t, ok := r.truth(n.X); ok {
			b := 0.0
			if !t {
				b = 1
			}
			return val{ok: true, isBool: true, num: b, s: strconv.FormatBool(!t), start: -1, end: -1}
		}
	}
	return none
}

// truth evaluates a condition when it is constant (!0, !1, true, "x", 0).
func (r *recoverer) truth(e js.IExpr) (bool, bool) {
	v := r.eval(e)
	switch {
	case !v.ok:
		return false, false
	case v.isNum || v.isBool:
		return v.num != 0 && !math.IsNaN(v.num), true
	case v.isArr:
		return true, true
	}
	return v.s != "", true
}

func (r *recoverer) evalVar(n *js.Var) val {
	v := resolve(n)
	if v == nil {
		return none
	}
	if b, ok := r.env[v]; ok {
		return b
	}
	if r.reassigned[v] || r.evaluating[v] {
		return none
	}
	init, ok := r.consts[v]
	if !ok {
		if imp, ok := r.imports[string(v.Name())]; ok && r.opt.Resolve != nil {
			if s, ok := r.opt.Resolve(imp[0], imp[1]); ok {
				return val{s: s, ok: true, chain: []string{"import-file"}, start: -1, end: -1}
			}
		}
		return none
	}
	r.evaluating[v] = true
	iv := r.eval(init)
	delete(r.evaluating, v)
	if !iv.ok {
		return none
	}
	iv.chain = addChain(iv.chain, "const")
	if len(r.appends[v]) > 0 {
		r.evaluating[v] = true
		iv = r.accumulate(v, iv)
		delete(r.evaluating, v)
	}
	return iv
}

func (r *recoverer) evalArrayLit(n *js.ArrayExpr) val {
	if len(n.List) > MaxArray {
		return none
	}
	out := val{ok: true, isArr: true, start: -1, end: -1}
	for _, el := range n.List {
		if el.Value == nil {
			return none
		}
		ev := r.eval(el.Value)
		if !ev.ok {
			return none
		}
		if el.Spread {
			if !ev.isArr {
				return none
			}
			out.arr = append(out.arr, ev.arr...)
		} else {
			out.arr = append(out.arr, ev)
		}
		out.chain = joinChains(out.chain, ev.chain)
		out.start, out.end = mergeSpan(out, ev)
	}
	return out
}

func (r *recoverer) evalIndex(n *js.IndexExpr) val {
	idx := r.eval(n.Y)
	if !idx.ok {
		return none
	}
	base := r.eval(n.X)
	if base.ok && idx.isNum {
		i := int(idx.num)
		if float64(i) != idx.num || i < 0 {
			return none
		}
		switch {
		case base.isArr && i < len(base.arr):
			el := base.arr[i]
			el.chain = joinChains(addChain(base.chain, "index"), el.chain)
			return el
		case base.isStr() && i < len(base.s):
			out := base
			out.s = base.s[i : i+1]
			out.chain = addChain(base.chain, "index")
			return out
		}
		return none
	}
	if idx.isStr() && idx.ok {
		return r.member(n.X, idx.s)
	}
	return none
}

func (r *recoverer) evalDot(n *js.DotExpr) val {
	name := ""
	switch y := n.Y.(type) {
	case js.LiteralExpr:
		name = string(y.Data)
	case *js.LiteralExpr:
		name = string(y.Data)
	default:
		return none
	}
	if name == "length" {
		b := r.eval(n.X)
		switch {
		case b.ok && b.isArr:
			return numVal(float64(len(b.arr)))
		case b.ok && b.isStr():
			return numVal(float64(len(b.s)))
		}
		return none
	}
	return r.member(n.X, name)
}

// member reads a property of a constant object literal (directly or
// through a const variable that is never written to).
func (r *recoverer) member(objExpr js.IExpr, name string) val {
	if v, ok := r.requiredExport(objExpr, name); ok {
		return v
	}
	if v, ok := r.assignedProp(objExpr, name); ok {
		return v
	}
	obj := r.objectOf(objExpr)
	if obj == nil {
		return none
	}
	for _, p := range obj.List {
		if p.Spread || p.Name == nil || p.Name.IsComputed() {
			continue
		}
		if propName(p.Name) == name && p.Value != nil {
			v := r.eval(p.Value)
			if v.ok {
				v.chain = addChain(v.chain, "member")
			}
			return v
		}
	}
	return none
}

// memberExpr returns the expression stored under name in a constant
// object (literal property or single assignment), without evaluating it.
func (r *recoverer) memberExpr(objExpr js.IExpr, name string) js.IExpr {
	if ov, ok := unwrapGroup(objExpr).(*js.Var); ok && r.props != nil {
		v := resolve(ov)
		if len(r.props[v]) > 0 && !r.reassigned[v] {
			idx := r.propIndexOf(v)
			hits := idx.dot[name]
			n := len(hits)
			var hit js.IExpr
			if n > 0 {
				hit = hits[0]
			}
			for _, p := range idx.dynamic {
				kv := r.eval(p.key)
				if !kv.ok {
					return nil
				}
				if kv.s == name {
					hit = p.val
					n++
				}
			}
			if n == 1 {
				return hit
			}
		}
	}
	if obj := r.objectOf(objExpr); obj != nil {
		for _, p := range obj.List {
			if p.Name != nil && !p.Name.IsComputed() && propName(p.Name) == name {
				return p.Value
			}
			if m, ok := p.Value.(*js.MethodDecl); ok && p.Name == nil && !m.Name.IsComputed() && propName(&m.Name.PropertyName) == name {
				return m
			}
		}
	}
	return nil
}

// calleeFunc resolves a call target to a function literal: a named
// function, a const holding one, or a function stored in a constant object
// (obfuscator control-flow helpers: x['abcd'](a, b)).
func (r *recoverer) calleeFunc(e js.IExpr) ([]js.BindingElement, []js.IStmt, bool) {
	var fe js.IExpr
	switch x := unwrapGroup(e).(type) {
	case *js.Var:
		if r.obf != nil {
			if f, ok := r.obf.funcs[resolve(x)]; ok {
				return f.Params.List, f.Body.List, true
			}
		}
		fe = r.consts[resolve(x)]
	default:
		if obj, name, ok := r.memberName(e); ok {
			fe = r.memberExpr(obj, name)
		}
	}
	switch f := unwrapGroup(fe).(type) {
	case *js.FuncDecl:
		return f.Params.List, f.Body.List, true
	case *js.ArrowFunc:
		return f.Params.List, f.Body.List, true
	case *js.MethodDecl:
		return f.Params.List, f.Body.List, true
	}
	return nil, nil, false
}

// compareHelper reports whether calling e is a comparison helper
// function(a, b) { return a === b } and which parameters it compares.
func (r *recoverer) compareHelper(e js.IExpr) (int, int, bool) {
	params, body, ok := r.calleeFunc(e)
	if !ok {
		return 0, 0, false
	}
	ret, ok := simpleReturn(body)
	if !ok {
		return 0, 0, false
	}
	b, ok := unwrapGroup(ret.Value).(*js.BinaryExpr)
	if !ok {
		return 0, 0, false
	}
	switch b.Op {
	case js.EqEqEqToken, js.EqEqToken, js.NotEqEqToken, js.NotEqToken:
	default:
		return 0, 0, false
	}
	idx := func(x js.IExpr) int {
		if v, ok := x.(*js.Var); ok {
			for i, p := range params {
				if pv, ok := p.Binding.(*js.Var); ok && resolve(pv) == resolve(v) {
					return i
				}
			}
		}
		return -1
	}
	i, j := idx(b.X), idx(b.Y)
	return i, j, i >= 0 && j >= 0
}

// propIndexOf indexes an object's property assignments by static name.
func (r *recoverer) propIndexOf(v *js.Var) *propIndex {
	if r.propIdx == nil {
		r.propIdx = map[*js.Var]*propIndex{}
	}
	if idx, ok := r.propIdx[v]; ok {
		return idx
	}
	idx := &propIndex{dot: map[string][]js.IExpr{}}
	for _, p := range r.props[v] {
		if p.key == nil {
			idx.dot[p.dot] = append(idx.dot[p.dot], p.val)
		} else if l, ok := p.key.(*js.LiteralExpr); ok && l.TokenType == js.StringToken {
			k, _ := Unquote(l.Data)
			idx.dot[k] = append(idx.dot[k], p.val)
		} else {
			idx.dynamic = append(idx.dynamic, p)
		}
	}
	r.propIdx[v] = idx
	return idx
}

// assignedProp reads a property set once by assignment on an object
// variable that is otherwise constant. Ambiguous or dynamic keys give up.
func (r *recoverer) assignedProp(objExpr js.IExpr, name string) (val, bool) {
	ov, ok := unwrapGroup(objExpr).(*js.Var)
	if !ok || r.props == nil {
		return none, false
	}
	v := resolve(ov)
	for i := 0; i < 4 && len(r.props[v]) == 0; i++ { // const parts = o
		init, ok := r.consts[v]
		alias, ok2 := unwrapGroup(init).(*js.Var)
		if !ok || !ok2 || r.reassigned[v] {
			break
		}
		v = resolve(alias)
	}
	if len(r.props[v]) == 0 || r.reassigned[v] {
		return none, false
	}
	idx := r.propIndexOf(v)
	var hit js.IExpr
	n := len(idx.dot[name])
	if n > 0 {
		hit = idx.dot[name][0]
	}
	for _, p := range idx.dynamic {
		kv := r.eval(p.key)
		if !kv.ok {
			return none, true // a dynamic key could be this one
		}
		if kv.s == name {
			hit = p.val
			n++
		}
	}
	if n != 1 {
		return none, n > 1
	}
	out := r.eval(hit)
	if out.ok {
		out.chain = addChain(out.chain, "member")
	}
	return out, true
}

func (r *recoverer) objectOf(e js.IExpr) *js.ObjectExpr {
	switch n := unwrapGroup(e).(type) {
	case *js.ObjectExpr:
		return n
	case *js.Var:
		v := resolve(n)
		if v == nil || r.reassigned[v] {
			return nil
		}
		if init, ok := r.consts[v]; ok {
			if o, ok := unwrapGroup(init).(*js.ObjectExpr); ok {
				return o
			}
			if alias, ok := unwrapGroup(init).(*js.Var); ok && resolve(alias) != v {
				return r.objectOf(alias)
			}
		}
	case *js.DotExpr:
		// nested constant objects: cfg.keys.stripe
		if inner := r.objectOf(n.X); inner != nil {
			if name, ok := dotName(n); ok {
				for _, p := range inner.List {
					if p.Name != nil && !p.Name.IsComputed() && propName(p.Name) == name {
						if o, ok := unwrapGroup(p.Value).(*js.ObjectExpr); ok {
							return o
						}
					}
				}
			}
		}
	}
	return nil
}

func dotName(d *js.DotExpr) (string, bool) {
	switch y := d.Y.(type) {
	case js.LiteralExpr:
		return string(y.Data), true
	case *js.LiteralExpr:
		return string(y.Data), true
	}
	return "", false
}

// callee returns a readable name for a call target: "atob",
// "String.fromCharCode", "x.join".
func calleeName(e js.IExpr) string {
	switch n := e.(type) {
	case *js.Var:
		return string(resolve(n).Name())
	case *js.DotExpr:
		left := calleeName(n.X)
		right, _ := dotName(n)
		if y, ok := n.Y.(*js.Var); ok {
			right = string(y.Name())
		}
		if left == "" {
			return right
		}
		return left + "." + right
	case *js.GroupExpr:
		return calleeName(n.X)
	}
	return ""
}

func dotParts(e js.IExpr) (js.IExpr, string, bool) {
	d, ok := unwrapGroup(e).(*js.DotExpr)
	if !ok {
		return nil, "", false
	}
	name, ok := dotName(d)
	return d.X, name, ok
}

func unwrapGroup(e js.IExpr) js.IExpr {
	for {
		g, ok := e.(*js.GroupExpr)
		if !ok {
			return e
		}
		e = g.X
	}
}

// memberName returns the name in x.name or x["name"] (the key evaluated
// as a constant, which obfuscators turn into decoder calls).
func (r *recoverer) memberName(e js.IExpr) (js.IExpr, string, bool) {
	switch d := unwrapGroup(e).(type) {
	case *js.DotExpr:
		name, ok := dotName(d)
		return d.X, name, ok
	case *js.IndexExpr:
		k := r.eval(d.Y)
		if k.ok && k.isStr() {
			return d.X, k.s, true
		}
	}
	return nil, "", false
}

// calleeNameR is calleeName that also resolves computed member names:
// String['fromCharCode'], arr[_0x12(0x1a)].
func (r *recoverer) calleeNameR(e js.IExpr) string {
	if x, name, ok := r.memberName(e); ok {
		if _, isIdx := unwrapGroup(e).(*js.IndexExpr); isIdx {
			left := r.calleeNameR(x)
			if left == "" {
				return name
			}
			return left + "." + name
		}
	}
	if d, ok := unwrapGroup(e).(*js.DotExpr); ok {
		left := r.calleeNameR(d.X)
		right, _ := dotName(d)
		if left == "" {
			return right
		}
		return left + "." + right
	}
	return calleeName(e)
}

// valueMethods: the array and string methods evalCall computes on a
// known receiver. Keep in step with the switches at the end of evalCall.
var valueMethods = map[string]bool{
	"join": true, "reverse": true, "slice": true, "concat": true, "reduce": true, "map": true,
	"split": true, "toString": true, "valueOf": true, "trim": true, "toUpperCase": true, "toLowerCase": true,
	"trimStart": true, "trimEnd": true, "substring": true, "substr": true, "charAt": true, "charCodeAt": true,
	"match": true, "replace": true, "replaceAll": true, "repeat": true,
}

func (r *recoverer) evalCall(n *js.CallExpr) val {
	args := n.Args.List
	name := r.calleeNameR(n.X)
	short := name
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		short = name[i+1:]
	}

	// obfuscator decoders, their aliases and small wrapper functions
	if cv, ok := unwrapGroup(n.X).(*js.Var); ok && r.obf != nil {
		if v := r.callTarget(cv); v != nil {
			if d, ok := r.obf.decoders[v]; ok {
				argv := make([]val, len(args))
				for i, a := range args {
					argv[i] = r.eval(a.Value)
				}
				return r.decodeCall(d, argv)
			}
			if f, ok := r.obf.funcs[v]; ok && isSimpleFunc(f) && len(args) <= 8 {
				argv := make([]val, len(args))
				for i, a := range args {
					argv[i] = r.eval(a.Value)
				}
				return r.apply(f, argv)
			}
		}
	}

	// global functions
	switch {
	case short == "fromCharCode" && (strings.HasSuffix(name, "String.fromCharCode") || name == "fromCharCode"):
		var sb strings.Builder
		out := val{ok: true, chain: []string{"fromCharCode"}, start: -1, end: -1}
		var codes []val
		for _, a := range args {
			v := r.eval(a.Value)
			if !v.ok {
				return none
			}
			if a.Rest {
				if !v.isArr {
					return none
				}
				codes = append(codes, v.arr...)
				out.chain = joinChains(out.chain, v.chain)
			} else {
				codes = append(codes, v)
			}
			out.start, out.end = mergeSpan(out, v)
		}
		for _, c := range codes {
			if !c.isNum || c.num < 0 || c.num > 0xFFFF {
				return none
			}
			sb.WriteRune(rune(int(c.num)))
		}
		out.s = sb.String()
		return out
	case (name == "atob" || strings.HasSuffix(name, ".atob")) && len(args) == 1:
		a := r.eval(args[0].Value)
		if !a.ok || !a.isStr() {
			return none
		}
		dec, ok := decodeBase64(a.s)
		if !ok {
			return none
		}
		a.s, a.chain = dec, addChain(a.chain, "atob")
		return a
	case (name == "unescape" || name == "decodeURIComponent" || name == "decodeURI") && len(args) == 1:
		a := r.eval(args[0].Value)
		if !a.ok || !a.isStr() {
			return none
		}
		dec, ok := percentDecode(a.s)
		if !ok {
			return none
		}
		a.s, a.chain = dec, addChain(a.chain, "uridecode")
		return a
	case name == "parseInt" && len(args) >= 1:
		a := r.eval(args[0].Value)
		if !a.ok {
			return none
		}
		base := 0
		if len(args) == 2 {
			b := r.eval(args[1].Value)
			if !b.ok || !b.isNum {
				return none
			}
			base = int(b.num)
		}
		f, ok := jsParseInt(a.s, base)
		if !ok {
			return numVal(math.NaN())
		}
		return numVal(f)
	case name == "String" && len(args) == 1:
		a := r.eval(args[0].Value)
		if s, ok := toStr(a); ok && a.ok {
			return s
		}
		return none
	case name == "Array.from" && len(args) == 1:
		a := r.eval(args[0].Value)
		if a.ok && a.isStr() {
			return charsOf(a)
		}
		if a.ok && a.isArr {
			return a
		}
		return none
	case (name == "Object.values" || name == "Object.keys") && len(args) == 1:
		return r.objectValues(args[0].Value, name == "Object.keys")
	case name == "JSON.parse" && len(args) == 1:
		// the string itself is emitted; detectors read keys inside it
		return none
	}

	// calls to small local functions and methods: function part(n) { switch ... }
	if len(args) <= 8 {
		if params, body, ok := r.calleeFunc(n.X); ok {
			argv := make([]val, len(args))
			for i, a := range args {
				if a.Rest {
					return none
				}
				argv[i] = r.eval(a.Value)
			}
			if out := r.applyBody(params, body, argv); out.usable() {
				return out
			}
		}
	}

	recv, method, ok := r.memberName(n.X)
	if !ok {
		return none
	}
	if method == "decode" {
		if v, ok := r.textDecode(recv, n.Args); ok {
			return v
		}
	}
	if !valueMethods[method] {
		// a method this evaluator never computes (push, then, emit...):
		// every path below returns none, so the receiver - often a long
		// chain - is not evaluated for nothing
		return none
	}
	base := r.eval(recv)

	// Buffer.from(s, "base64").toString()
	if method == "toString" {
		if c, ok := unwrapGroup(recv).(*js.CallExpr); ok && r.calleeNameR(c.X) == "Buffer.from" && len(c.Args.List) == 2 {
			s, enc := r.eval(c.Args.List[0].Value), r.eval(c.Args.List[1].Value)
			if s.ok && enc.ok {
				switch strings.ToLower(enc.s) {
				case "base64", "base64url":
					if d, ok := decodeBase64(s.s); ok {
						s.s, s.chain = d, addChain(s.chain, "atob")
						return s
					}
				case "hex":
					if d, err := hex.DecodeString(s.s); err == nil && printable(d) {
						s.s, s.chain = string(d), addChain(s.chain, "hex")
						return s
					}
				}
			}
			return none
		}
	}

	if !base.ok && !(base.partial && method == "concat") {
		return none
	}
	argv := make([]val, 0, len(args))
	for _, a := range args {
		if a.Rest {
			return none
		}
		argv = append(argv, r.eval(a.Value))
	}
	argOK := func(i int) bool { return i < len(argv) && argv[i].ok }

	if base.isArr {
		switch method {
		case "join":
			sep := ","
			if len(argv) == 1 {
				if !argOK(0) {
					return none
				}
				sep = argv[0].s
			}
			parts := make([]string, 0, len(base.arr))
			out := val{ok: true, start: base.start, end: base.end}
			for _, el := range base.arr {
				s, ok := toStr(el)
				if !ok || !s.ok {
					return none
				}
				parts = append(parts, s.s)
			}
			out.s = strings.Join(parts, sep)
			out.chain = addChain(base.chain, "join")
			return out
		case "reverse":
			out := base
			out.arr = make([]val, len(base.arr))
			for i, el := range base.arr {
				out.arr[len(base.arr)-1-i] = el
			}
			out.chain = addChain(base.chain, "reverse")
			return out
		case "slice":
			lo, hi, ok := sliceBounds(argv, len(base.arr))
			if !ok {
				return none
			}
			out := base
			out.arr = append([]val(nil), base.arr[lo:hi]...)
			return out
		case "concat":
			out := base
			out.arr = append([]val(nil), base.arr...)
			for _, a := range argv {
				if !a.ok {
					return none
				}
				if a.isArr {
					out.arr = append(out.arr, a.arr...)
				} else {
					out.arr = append(out.arr, a)
				}
			}
			return out
		case "reduce":
			if len(args) < 1 {
				return none
			}
			var acc val
			i0 := 0
			if len(argv) >= 2 {
				acc = argv[1]
			} else {
				if len(base.arr) == 0 {
					return none
				}
				acc, i0 = base.arr[0], 1
			}
			for i := i0; i < len(base.arr); i++ {
				acc = r.apply(args[0].Value, []val{acc, base.arr[i], numVal(float64(i))})
				if !acc.ok {
					return none
				}
			}
			acc.chain = addChain(acc.chain, "reduce")
			return acc
		case "map":
			if len(args) < 1 {
				return none
			}
			out := val{ok: true, isArr: true, start: base.start, end: base.end, chain: addChain(base.chain, "map")}
			for i, el := range base.arr {
				m := r.apply(args[0].Value, []val{el, numVal(float64(i))})
				if !m.ok {
					return none
				}
				out.arr = append(out.arr, m)
				out.chain = joinChains(out.chain, m.chain)
			}
			return out
		}
		return none
	}

	if !base.isStr() {
		return none
	}
	switch method {
	case "concat":
		out := base
		var sb strings.Builder
		sb.WriteString(base.s)
		for _, a := range argv {
			s, ok := toStr(a)
			if !ok || !s.usable() {
				sb.WriteString(Hole)
				out.ok, out.partial = false, true
				continue
			}
			sb.WriteString(s.s)
			if !s.ok {
				out.ok, out.partial = false, true
			}
			out.chain = joinChains(out.chain, s.chain)
			out.start, out.end = mergeSpan(out, s)
		}
		out.s = sb.String()
		out.chain = addChain(out.chain, "concat")
		return out
	case "split":
		if len(argv) >= 1 && argOK(0) && argv[0].isStr() {
			var parts []string
			if argv[0].s == "" {
				return charsOf(base)
			}
			parts = strings.Split(base.s, argv[0].s)
			out := val{ok: true, isArr: true, start: base.start, end: base.end, chain: addChain(base.chain, "split")}
			for _, p := range parts {
				out.arr = append(out.arr, val{s: p, ok: true, start: -1, end: -1})
			}
			return out
		}
		return none
	case "toString", "valueOf", "trim", "toUpperCase", "toLowerCase", "trimStart", "trimEnd":
		out := base
		switch method {
		case "trim":
			out.s = strings.TrimSpace(base.s)
		case "trimStart":
			out.s = strings.TrimLeft(base.s, " \t\n\r")
		case "trimEnd":
			out.s = strings.TrimRight(base.s, " \t\n\r")
		case "toUpperCase":
			out.s = strings.ToUpper(base.s)
		case "toLowerCase":
			out.s = strings.ToLower(base.s)
		}
		return out
	case "slice", "substring", "substr":
		lo, hi, ok := sliceBounds(argv, len(base.s))
		if method == "substr" && ok && len(argv) == 2 {
			hi = lo + int(argv[1].num)
			if hi > len(base.s) {
				hi = len(base.s)
			}
		}
		if !ok || lo > hi {
			return none
		}
		out := base
		out.s = base.s[lo:hi]
		out.chain = addChain(base.chain, "slice")
		return out
	case "charAt":
		if argOK(0) && argv[0].isNum {
			i := int(argv[0].num)
			if i >= 0 && i < len(base.s) {
				out := base
				out.s = base.s[i : i+1]
				return out
			}
		}
		return none
	case "charCodeAt":
		if len(argv) == 0 || (argOK(0) && argv[0].isNum) {
			i := 0
			if len(argv) > 0 {
				i = int(argv[0].num)
			}
			if i >= 0 && i < len(base.s) {
				return numVal(float64(base.s[i]))
			}
		}
		return none
	case "match":
		if len(args) == 1 {
			if lit, ok := regexLiteral(args[0].Value); ok {
				return regexMatch(base, lit)
			}
		}
		return none
	case "replace", "replaceAll":
		if len(args) == 2 {
			if lit, ok := regexLiteral(args[0].Value); ok {
				return r.regexReplace(base, lit, args[1].Value, method)
			}
		}
		if len(argv) != 2 || !argOK(0) || !argOK(1) || !argv[0].isStr() || !argv[1].isStr() {
			return none
		}
		out := base
		if method == "replace" {
			out.s = strings.Replace(base.s, argv[0].s, argv[1].s, 1)
		} else {
			out.s = strings.ReplaceAll(base.s, argv[0].s, argv[1].s)
		}
		out.chain = addChain(base.chain, "replace")
		return out
	case "repeat":
		if argOK(0) && argv[0].isNum && argv[0].num >= 0 && argv[0].num*float64(len(base.s)) < MaxValue {
			out := base
			out.s = strings.Repeat(base.s, int(argv[0].num))
			return out
		}
		return none
	}
	return none
}

// callTarget follows const aliases (const d = D) to the called function.
func (r *recoverer) callTarget(v *js.Var) *js.Var {
	v = resolve(v)
	for i := 0; i < 8 && v != nil; i++ {
		if b, ok := r.env[v]; ok && !b.ok {
			return nil // a parameter
		}
		if _, ok := r.obf.decoders[v]; ok {
			return v
		}
		if _, ok := r.obf.funcs[v]; ok {
			return v
		}
		init, ok := r.consts[v]
		if !ok || r.reassigned[v] {
			return nil
		}
		next, ok := unwrapGroup(init).(*js.Var)
		if !ok {
			return nil
		}
		v = resolve(next)
	}
	return nil
}

// simpleReturn accepts a body of variable declarations followed by one
// return statement (constant locals are resolved through consts).
func simpleReturn(body []js.IStmt) (*js.ReturnStmt, bool) {
	if len(body) == 0 || len(body) > 4 {
		return nil, false
	}
	for _, st := range body[:len(body)-1] {
		if _, ok := st.(*js.VarDecl); !ok {
			return nil, false
		}
	}
	ret, ok := body[len(body)-1].(*js.ReturnStmt)
	if !ok || ret.Value == nil {
		return nil, false
	}
	return ret, true
}

func isSimpleFunc(f *js.FuncDecl) bool {
	_, ok := simpleReturn(f.Body.List)
	return ok
}

// toNumber is JS ToNumber for known values: numbers, booleans and numeric
// strings ("0x1a", " 12 ", "1e3").
func toNumber(v val) (float64, bool) {
	switch {
	case !v.ok:
		return 0, false
	case v.isNum || v.isBool:
		return v.num, true
	case v.isArr:
		return 0, false
	}
	s := strings.TrimSpace(v.s)
	if s == "" {
		return 0, true
	}
	if len(s) > 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X') {
		if i, err := strconv.ParseUint(s[2:], 16, 64); err == nil {
			return float64(i), true
		}
		return 0, false
	}
	f, err := strconv.ParseFloat(s, 64)
	return f, err == nil
}

func charsOf(v val) val {
	out := val{ok: true, isArr: true, start: v.start, end: v.end, chain: addChain(v.chain, "split")}
	for _, c := range v.s {
		out.arr = append(out.arr, val{s: string(c), ok: true, start: -1, end: -1})
	}
	return out
}

func sliceBounds(argv []val, n int) (int, int, bool) {
	lo, hi := 0, n
	norm := func(f float64) int {
		i := int(f)
		if i < 0 {
			i += n
		}
		if i < 0 {
			i = 0
		}
		if i > n {
			i = n
		}
		return i
	}
	if len(argv) >= 1 {
		if !argv[0].ok || !argv[0].isNum {
			return 0, 0, false
		}
		lo = norm(argv[0].num)
	}
	if len(argv) >= 2 {
		if !argv[1].ok || !argv[1].isNum {
			return 0, 0, false
		}
		hi = norm(argv[1].num)
	}
	return lo, hi, true
}

// apply evaluates a small callback (arrow function or function expression
// whose body is one return) with its parameters bound to args.
func (r *recoverer) apply(fn js.IExpr, args []val) val {
	switch f := unwrapGroup(fn).(type) {
	case *js.ArrowFunc:
		return r.applyBody(f.Params.List, f.Body.List, args)
	case *js.FuncDecl:
		return r.applyBody(f.Params.List, f.Body.List, args)
	}
	// map(String.fromCharCode) passes (el, i, arr): not supported
	return none
}
