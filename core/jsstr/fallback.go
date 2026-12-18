package jsstr

import (
	"regexp"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// lexFallback recovers strings token by token when the parser fails. It
// folds runs of `"a" + "b"`, keeps template chunks, and takes the key from
// the `name :` or `name =` just before a string.
func lexFallback(buf []byte) []Str {
	l := js.NewLexer(parse.NewInputBytes(buf))
	base := 0
	var out []Str

	type tok struct {
		tt   js.TokenType
		data []byte
		off  int
	}
	var prev []tok // last significant tokens, newest last
	push := func(t tok) {
		prev = append(prev, t)
		if len(prev) > 24 {
			prev = prev[1:]
		}
	}
	// process.env.NAME || "lit" / ?? "lit" (TypeScript sources land here)
	envFallbackName := func() string {
		n := len(prev)
		if n < 6 || (prev[n-1].tt != js.OrToken && prev[n-1].tt != js.NullishToken) {
			return ""
		}
		name, dot1, env, dot2, base := prev[n-2], prev[n-3], prev[n-4], prev[n-5], prev[n-6]
		if dot1.tt == js.DotToken && dot2.tt == js.DotToken && string(env.data) == "env" &&
			(string(base.data) == "process" || base.tt == js.MetaToken || string(base.data) == "meta") && js.IsIdentifierName(name.tt) {
			return string(name.data)
		}
		return ""
	}
	keyBefore := func() string {
		// ... key : "str"   or  key = "str"
		n := len(prev)
		if n >= 2 && (prev[n-1].tt == js.ColonToken || prev[n-1].tt == js.EqToken) {
			k := prev[n-2]
			if js.IsIdentifierName(k.tt) {
				return string(k.data)
			}
			if k.tt == js.StringToken {
				s, _ := Unquote(k.data)
				return s
			}
		}
		return ""
	}

	// x.password === "lit" / !== : the compared expression
	compareBefore := func() string {
		n := len(prev)
		if n < 2 {
			return ""
		}
		switch prev[n-1].tt {
		case js.EqEqToken, js.EqEqEqToken, js.NotEqToken, js.NotEqEqToken:
		default:
			return ""
		}
		parts := []string{}
		for i := n - 2; i >= 0; i -= 2 {
			if !js.IsIdentifierName(prev[i].tt) {
				break
			}
			parts = append([]string{string(prev[i].data)}, parts...)
			if i == 0 || prev[i-1].tt != js.DotToken {
				break
			}
		}
		return strings.Join(parts, ".")
	}

	// dottedBefore reads a.b.c ending at prev[i] (backwards); returns the
	// name and the index of its first token.
	dottedBefore := func(i int) (string, int) {
		parts := []string{}
		first := i
		for ; i >= 0; i -= 2 {
			if !js.IsIdentifierName(prev[i].tt) {
				break
			}
			parts = append([]string{string(prev[i].data)}, parts...)
			first = i
			if i == 0 || prev[i-1].tt != js.DotToken {
				break
			}
		}
		return strings.Join(parts, "."), first
	}
	// callBefore: the call whose argument list the next string opens or
	// continues (f("x"), f(a, "x")), and its 1-based position. A decoder
	// wrapped around the literal (setCipherKey(Base64.decode("..."))) is
	// looked through: the outer call names what the value is for.
	callBefore := func() (string, int) {
		n := len(prev)
		arg, depth := 1, 0
		i := n - 1
		for ; i >= 0; i-- {
			switch prev[i].tt {
			case js.CommaToken:
				if depth == 0 {
					arg++
				}
				continue
			case js.CloseParenToken, js.CloseBracketToken, js.CloseBraceToken:
				depth++
				continue
			case js.OpenBracketToken, js.OpenBraceToken, js.SemicolonToken, js.EqToken, js.ColonToken:
				if depth == 0 {
					return "", 0
				}
				depth--
				continue
			case js.OpenParenToken:
				if depth > 0 {
					depth--
					continue
				}
			default:
				continue
			}
			break
		}
		if i < 1 {
			return "", 0
		}
		name, first := dottedBefore(i - 1)
		if name == "" {
			return "", 0
		}
		if first >= 1 && prev[first-1].tt == js.NewToken {
			name = "new " + name
		}
		if arg == 1 && decoderCall.MatchString(name) && first >= 2 && prev[first-1].tt == js.OpenParenToken {
			if outer, f2 := dottedBefore(first - 2); outer != "" {
				name = outer
				if f2 >= 1 && prev[f2-1].tt == js.NewToken {
					name = "new " + outer
				}
			}
		}
		if arg == 1 && decoderCall.MatchString(name) && first >= 2 && (prev[first-1].tt == js.EqToken || prev[first-1].tt == js.ColonToken) && js.IsIdentifierName(prev[first-2].tt) {
			return "=" + string(prev[first-2].data), 0 // key = Base64.decode("...")
		}
		return name, arg
	}

	var cur *Str // string being folded
	pendingPlus := false
	flush := func() {
		if cur != nil && cur.Value != "" {
			out = append(out, *cur)
		}
		cur = nil
		pendingPlus = false
	}

	off := base
	for {
		tt, data := l.Next()
		if tt == js.ErrorToken {
			break
		}
		start := off
		off += len(data)
		switch tt {
		case js.WhitespaceToken, js.LineTerminatorToken, js.CommentToken, js.CommentLineTerminatorToken:
			continue
		case js.DivToken, js.DivEqToken:
			// The lexer needs to be told when a slash starts a regexp.
			if len(prev) == 0 || !endsExpression(prev[len(prev)-1].tt) {
				if rt, rdata := l.RegExp(); rt == js.RegExpToken {
					off = start + len(rdata)
					push(tok{rt, rdata, start})
					flush()
					continue
				}
			}
		}

		switch tt {
		case js.StringToken, js.TemplateToken:
			var s string
			chain := []string{"literal"}
			if tt == js.StringToken {
				v, ok := Unquote(data)
				if !ok {
					break
				}
				s = v
				if HasEscape(data) {
					chain = append(chain, "escape")
				}
			} else {
				s = TemplateChunk(data)
				chain = []string{"template"}
			}
			if cur != nil && pendingPlus {
				cur.Value += s
				cur.End = start + len(data)
				cur.Chain = joinChains(addChain(cur.Chain, "concat"), chain)
				pendingPlus = false
			} else {
				flush()
				cur = &Str{Value: s, Start: start, End: start + len(data), Key: keyBefore(), Chain: chain}
				if cur.Key != "" {
					cur.Path = cur.Key
				}
				if c := compareBefore(); c != "" {
					cur.Compare = c
				}
				if name := envFallbackName(); name != "" {
					cur.Key, cur.Path, cur.Call = name, name, "env-fallback:"+name
				} else if cur.Key == "" {
					cur.Call, cur.Arg = callBefore()
					if strings.HasPrefix(cur.Call, "=") {
						cur.Key, cur.Path, cur.Call = cur.Call[1:], cur.Call[1:], ""
					}
				}
			}
		case js.AddToken:
			if cur != nil && !pendingPlus {
				pendingPlus = true
			} else {
				flush()
			}
		default:
			if cur != nil && pendingPlus {
				// "prefix" + expr: keep the prefix as a partial string
				cur.Partial = true
				cur.Chain = addChain(cur.Chain, "concat")
			}
			flush()
		}
		push(tok{tt, data, start})
	}
	flush()
	return out
}

// decoderCall: wrappers that turn a literal into key bytes.
var decoderCall = regexp.MustCompile(`(?i)(?:^|\.)(?:decode|decodeBase64|decodeHex|parseBase64Binary|parseHexBinary|fromBase64String|fromBase64|b64decode|unhexlify|fromhex|hex2bin|base64_decode|getBytes|toCharArray|toByteArray|encode|bytes|from|Buffer\.from)$`)

func endsExpression(tt js.TokenType) bool {
	switch {
	case tt == js.CloseParenToken, tt == js.CloseBracketToken, tt == js.CloseBraceToken,
		tt == js.StringToken, tt == js.TemplateToken, tt == js.RegExpToken:
		return true
	case js.IsNumeric(tt):
		return true
	case js.IsIdentifierName(tt):
		// keywords such as return, typeof precede a regexp
		switch tt {
		case js.ReturnToken, js.TypeofToken, js.InstanceofToken, js.InToken, js.NewToken,
			js.DeleteToken, js.VoidToken, js.ThrowToken, js.CaseToken, js.DoToken, js.ElseToken:
			return false
		}
		return true
	}
	return false
}

// comments returns the comments of a source (license headers, commented-out
// code), which the AST does not keep, so the raw pass can scan just them.
func comments(buf []byte) []Str {
	l := js.NewLexer(parse.NewInputBytes(buf))
	var out []Str
	off := 0
	var prev js.TokenType = js.ErrorToken
	for {
		tt, data := l.Next()
		if tt == js.ErrorToken {
			break
		}
		start := off
		off += len(data)
		switch tt {
		case js.CommentToken, js.CommentLineTerminatorToken:
			if len(data) > 8 {
				out = append(out, Str{Value: string(data), Start: start, End: off, Chain: []string{"comment"}})
			}
			continue
		case js.WhitespaceToken, js.LineTerminatorToken:
			continue
		case js.DivToken, js.DivEqToken:
			if !endsExpression(prev) {
				if rt, rdata := l.RegExp(); rt == js.RegExpToken {
					off = start + len(rdata)
					tt = rt
				}
			}
		}
		prev = tt
	}
	return out
}
