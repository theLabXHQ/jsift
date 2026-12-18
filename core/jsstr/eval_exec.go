package jsstr

// Small-function execution and runtime-shaped string tricks: function
// bodies with switch/if/local consts, reduce, Object.values, regex
// replace (string or callback), TextDecoder, and string accumulation
// (s += x, for (const p of [...]) s += p). All bounded by a statement
// budget and a call depth; anything unsupported gives "unknown".

import (
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/tdewolff/parse/v2/js"
)

const maxCallDepth = 6

type flow int

const (
	flowFail flow = iota
	flowNext
	flowBreak
	flowReturn
)

// exec runs statements with r.env holding parameters and locals. It
// returns the returned expression when a return is reached.
func (r *recoverer) exec(list []js.IStmt, budget *int, saved map[*js.Var]*val) (js.IExpr, flow) {
	for _, st := range list {
		*budget--
		if *budget < 0 {
			return nil, flowFail
		}
		switch s := st.(type) {
		case *js.ReturnStmt:
			if s.Value == nil {
				return nil, flowFail
			}
			return s.Value, flowReturn
		case *js.EmptyStmt:
		case *js.VarDecl:
			for _, be := range s.List {
				v, ok := be.Binding.(*js.Var)
				if !ok {
					return nil, flowFail
				}
				v = resolve(v)
				if be.Default == nil {
					r.bind(v, none, saved)
					continue
				}
				// unknown values (decoder aliases, functions) stay resolvable
				// through consts; only known values shadow them
				if x := r.eval(be.Default); x.usable() {
					r.bind(v, x, saved)
				}
			}
		case *js.BlockStmt:
			if e, f := r.exec(s.List, budget, saved); f != flowNext {
				return e, f
			}
		case *js.IfStmt:
			c, ok := r.truth(s.Cond)
			if !ok {
				return nil, flowFail
			}
			var branch js.IStmt = s.Body
			if !c {
				branch = s.Else
			}
			if branch != nil {
				if e, f := r.exec([]js.IStmt{branch}, budget, saved); f != flowNext {
					return e, f
				}
			}
		case *js.SwitchStmt:
			d := r.eval(s.Init)
			if !d.ok {
				return nil, flowFail
			}
			start := -1
			for i, cl := range s.List {
				if cl.Cond == nil {
					continue
				}
				c := r.eval(cl.Cond)
				if !c.ok {
					return nil, flowFail
				}
				if sameValue(d, c) {
					start = i
					break
				}
			}
			if start < 0 {
				for i, cl := range s.List {
					if cl.Cond == nil {
						start = i
					}
				}
			}
			if start < 0 {
				break
			}
			for _, cl := range s.List[start:] {
				e, f := r.exec(cl.List, budget, saved)
				if f == flowBreak {
					break
				}
				if f != flowNext {
					return e, f
				}
			}
		case *js.BranchStmt:
			if s.Type == js.BreakToken && s.Label == nil {
				return nil, flowBreak
			}
			return nil, flowFail
		default:
			return nil, flowFail
		}
	}
	return nil, flowNext
}

func (r *recoverer) bind(v *js.Var, x val, saved map[*js.Var]*val) {
	if r.env == nil {
		r.env = map[*js.Var]val{}
	}
	if _, done := saved[v]; !done {
		if old, ok := r.env[v]; ok {
			o := old
			saved[v] = &o
		} else {
			saved[v] = nil
		}
	}
	r.env[v] = x
}

func (r *recoverer) restore(saved map[*js.Var]*val) {
	for v, old := range saved {
		if old == nil {
			delete(r.env, v)
		} else {
			r.env[v] = *old
		}
	}
}

// applyBody calls a function body with params bound to args.
func (r *recoverer) applyBody(params []js.BindingElement, body []js.IStmt, args []val) val {
	if r.callDepth >= maxCallDepth {
		return none
	}
	r.callDepth++
	defer func() { r.callDepth-- }()
	saved := map[*js.Var]*val{}
	defer r.restore(saved)
	for i, p := range params {
		v, ok := p.Binding.(*js.Var)
		if !ok {
			return none
		}
		x := none
		if i < len(args) {
			x = args[i]
		} else if p.Default != nil {
			x = r.eval(p.Default)
		}
		r.bind(resolve(v), x, saved)
	}
	budget := 64
	ret, f := r.exec(body, &budget, saved)
	if f != flowReturn {
		return none
	}
	return r.eval(ret)
}

func sameValue(a, b val) bool {
	if a.isNum || b.isNum || a.isBool || b.isBool {
		return (a.isNum || a.isBool) && (b.isNum || b.isBool) && a.num == b.num
	}
	return a.isStr() && b.isStr() && a.s == b.s
}

// compare evaluates <, <=, >, >=, ===, ==, !==, != on known values.
func compareOp(op js.TokenType, a, b val) (val, bool) {
	if !a.ok || !b.ok || a.isArr || b.isArr {
		return none, false
	}
	var c int
	switch {
	case a.isStr() && b.isStr():
		c = strings.Compare(a.s, b.s)
	default:
		x, ok1 := toNumber(a)
		y, ok2 := toNumber(b)
		if !ok1 || !ok2 {
			return none, false
		}
		switch {
		case x < y:
			c = -1
		case x > y:
			c = 1
		}
	}
	var t bool
	switch op {
	case js.LtToken:
		t = c < 0
	case js.LtEqToken:
		t = c <= 0
	case js.GtToken:
		t = c > 0
	case js.GtEqToken:
		t = c >= 0
	case js.EqEqEqToken, js.EqEqToken:
		t = sameValue(a, b) || (op == js.EqEqToken && c == 0)
	case js.NotEqEqToken, js.NotEqToken:
		t = !(sameValue(a, b) || (op == js.NotEqToken && c == 0))
	default:
		return none, false
	}
	n := 0.0
	if t {
		n = 1
	}
	return val{ok: true, isBool: true, num: n, s: strconv.FormatBool(t), start: -1, end: -1}, true
}

// jsRegexp converts a JS regex literal (/p/flags) to Go. global reports g.
func jsRegexp(lit []byte) (re *regexp.Regexp, global bool, ok bool) {
	s := string(lit)
	i := strings.LastIndexByte(s, '/')
	if len(s) < 3 || s[0] != '/' || i <= 0 {
		return nil, false, false
	}
	pat, flags := s[1:i], s[i+1:]
	prefix := ""
	for _, f := range flags {
		switch f {
		case 'g':
			global = true
		case 'i':
			prefix += "i"
		case 'm':
			prefix += "m"
		case 's':
			prefix += "s"
		case 'u':
		default:
			return nil, false, false
		}
	}
	if prefix != "" {
		pat = "(?" + prefix + ")" + pat
	}
	re, err := regexp.Compile(pat)
	if err != nil {
		return nil, false, false
	}
	return re, global, true
}

func regexLiteral(e js.IExpr) ([]byte, bool) {
	switch l := unwrapGroup(e).(type) {
	case *js.LiteralExpr:
		if l.TokenType == js.RegExpToken {
			return l.Data, true
		}
	case js.LiteralExpr:
		if l.TokenType == js.RegExpToken {
			return l.Data, true
		}
	}
	return nil, false
}

// jsReplacement expands $&, $1..$99 and $$ in a JS replacement string.
func jsReplacement(rep, src string, m []int) string {
	var sb strings.Builder
	for i := 0; i < len(rep); i++ {
		if rep[i] != '$' || i+1 >= len(rep) {
			sb.WriteByte(rep[i])
			continue
		}
		switch c := rep[i+1]; {
		case c == '$':
			sb.WriteByte('$')
			i++
		case c == '&':
			sb.WriteString(src[m[0]:m[1]])
			i++
		case c >= '0' && c <= '9':
			g := int(c - '0')
			j := i + 2
			if j < len(rep) && rep[j] >= '0' && rep[j] <= '9' && g*10+int(rep[j]-'0') < len(m)/2 {
				g = g*10 + int(rep[j]-'0')
				j++
			}
			if g > 0 && g < len(m)/2 {
				if m[2*g] >= 0 {
					sb.WriteString(src[m[2*g]:m[2*g+1]])
				}
				i = j - 1
			} else {
				sb.WriteByte('$')
			}
		default:
			sb.WriteByte('$')
		}
	}
	return sb.String()
}

// regexReplace runs base.replace(/re/, rep|callback).
func (r *recoverer) regexReplace(base val, lit []byte, repExpr js.IExpr, method string) val {
	re, global, ok := jsRegexp(lit)
	if !ok || (method == "replaceAll" && !global) {
		return none
	}
	n := 1
	if global {
		n = -1
	}
	ms := re.FindAllStringSubmatchIndex(base.s, n)
	if len(ms) > 4096 {
		return none
	}
	var rep val
	cb := false
	switch unwrapGroup(repExpr).(type) {
	case *js.ArrowFunc, *js.FuncDecl:
		cb = true
	default:
		rep = r.eval(repExpr)
		if !rep.ok || !rep.isStr() {
			return none
		}
	}
	var sb strings.Builder
	last := 0
	for _, m := range ms {
		sb.WriteString(base.s[last:m[0]])
		if cb {
			args := []val{{s: base.s[m[0]:m[1]], ok: true, start: -1, end: -1}}
			for g := 1; g < len(m)/2; g++ {
				if m[2*g] < 0 {
					args = append(args, val{ok: true, start: -1, end: -1})
				} else {
					args = append(args, val{s: base.s[m[2*g]:m[2*g+1]], ok: true, start: -1, end: -1})
				}
			}
			args = append(args, numVal(float64(m[0])), val{s: base.s, ok: true, start: -1, end: -1})
			out := r.apply(repExpr, args)
			s, ok := toStr(out)
			if !ok || !s.ok {
				return none
			}
			sb.WriteString(s.s)
		} else {
			sb.WriteString(jsReplacement(rep.s, base.s, m))
		}
		last = m[1]
		if sb.Len() > MaxValue {
			return none
		}
	}
	sb.WriteString(base.s[last:])
	out := base
	out.s = sb.String()
	out.chain = addChain(base.chain, "replace")
	return out
}

// regexMatch runs base.match(/re/g): an array of matches.
func regexMatch(base val, lit []byte) val {
	re, global, ok := jsRegexp(lit)
	if !ok || !global {
		return none
	}
	ms := re.FindAllString(base.s, MaxArray)
	out := val{ok: true, isArr: true, start: base.start, end: base.end, chain: addChain(base.chain, "match")}
	for _, m := range ms {
		out.arr = append(out.arr, val{s: m, ok: true, start: -1, end: -1})
	}
	return out
}

// byteArray evaluates new Uint8Array([...]), Uint8Array.from([...]) or a
// plain array of byte values.
func (r *recoverer) byteArray(e js.IExpr) ([]byte, bool) {
	e = unwrapGroup(e)
	switch n := e.(type) {
	case *js.NewExpr:
		if !strings.HasSuffix(calleeName(n.X), "Uint8Array") || n.Args == nil || len(n.Args.List) != 1 {
			return nil, false
		}
		e = n.Args.List[0].Value
	case *js.CallExpr:
		if calleeName(n.X) == "Uint8Array.from" && len(n.Args.List) == 1 {
			e = n.Args.List[0].Value
		}
	}
	a := r.eval(e)
	if !a.ok || !a.isArr {
		return nil, false
	}
	out := make([]byte, 0, len(a.arr))
	for _, x := range a.arr {
		if !x.isNum || x.num < 0 || x.num > 255 {
			return nil, false
		}
		out = append(out, byte(x.num))
	}
	return out, true
}

// textDecode handles new TextDecoder().decode(bytes).
func (r *recoverer) textDecode(recv js.IExpr, args js.Args) (val, bool) {
	ne, ok := unwrapGroup(recv).(*js.NewExpr)
	if !ok || !strings.HasSuffix(calleeName(ne.X), "TextDecoder") || len(args.List) != 1 {
		return none, false
	}
	b, ok := r.byteArray(args.List[0].Value)
	if !ok || !utf8.Valid(b) || !printable(b) {
		return none, false
	}
	return val{s: string(b), ok: true, chain: []string{"textdecoder"}, start: -1, end: -1}, true
}

// objectValues handles Object.values(o) and Object.keys(o).
func (r *recoverer) objectValues(e js.IExpr, keys bool) val {
	o := r.objectOf(e)
	if o == nil {
		return none
	}
	out := val{ok: true, isArr: true, start: -1, end: -1, chain: []string{"object-values"}}
	for _, p := range o.List {
		if p.Spread || p.Name == nil || p.Name.IsComputed() {
			return none
		}
		if keys {
			out.arr = append(out.arr, val{s: propName(p.Name), ok: true, start: -1, end: -1})
			continue
		}
		v := r.eval(p.Value)
		if !v.ok {
			return none
		}
		out.arr = append(out.arr, v)
	}
	return out
}

// accumulate applies recorded s += x operations (in source order) to the
// initial value of v.
func (r *recoverer) accumulate(v *js.Var, init val) val {
	apps := r.appends[v]
	if len(apps) == 0 {
		return init
	}
	if !init.isStr() || !init.ok {
		return none
	}
	out := init
	var sb strings.Builder
	sb.WriteString(init.s)
	add := func(x val) bool {
		s, ok := toStr(x)
		if !ok || !s.ok || sb.Len()+len(s.s) > MaxValue {
			return false
		}
		sb.WriteString(s.s)
		out.chain = joinChains(out.chain, s.chain)
		return true
	}
	for _, ap := range apps {
		if ap.loopVar == nil {
			if !add(r.eval(ap.rhs)) {
				return none
			}
			continue
		}
		it := r.eval(ap.iter)
		if !it.ok || !it.isArr {
			return none
		}
		saved := map[*js.Var]*val{}
		for _, el := range it.arr {
			r.bind(ap.loopVar, el, saved)
			if !add(r.eval(ap.rhs)) {
				r.restore(saved)
				return none
			}
		}
		r.restore(saved)
	}
	out.s = sb.String()
	out.chain = addChain(out.chain, "accumulate")
	return out
}

type appendOp struct {
	rhs     js.IExpr
	loopVar *js.Var  // for (const loopVar of iter) v += rhs
	iter    js.IExpr //
}
