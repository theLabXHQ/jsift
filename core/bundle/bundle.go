// Package bundle finds module boundaries inside bundler output, so a
// finding can say which module it is in. It works on tokens (the AST has
// no positions) and recognises module maps: object literals whose entries
// are `id: function(...)`, `id: (...) => {`, or `"path"(...) {`, with
// numeric or path-like ids (webpack 4/5, esbuild __commonJS/__esm,
// browserify-like maps), and webpack 4 arrays of module functions.
//
// Rollup and Vite output has no module wrappers; source maps give the
// original file there. Pure code, no I/O.
package bundle

import (
	"strconv"
	"strings"

	"github.com/tdewolff/parse/v2"
	"github.com/tdewolff/parse/v2/js"
)

// Module is one module of a bundle: bytes [Start, End) of the source.
type Module struct {
	ID    string
	Start int
	End   int
}

// Info about a bundle.
type Info struct {
	Bundler string // webpack5, webpack4, webpack, esbuild, parcel, systemjs, or ""
	Modules []Module
}

// Analyze finds the bundler and the modules of src.
func Analyze(src []byte) Info {
	info := Info{Bundler: guessBundler(src)}
	info.Modules = split(src, info.Bundler)
	return info
}

// ModuleAt returns the innermost module containing offset, or "".
func (in Info) ModuleAt(off int) string {
	best := -1
	for i, m := range in.Modules {
		if off >= m.Start && off < m.End {
			if best < 0 || m.End-m.Start < in.Modules[best].End-in.Modules[best].Start {
				best = i
			}
		}
	}
	if best < 0 {
		return ""
	}
	return in.Modules[best].ID
}

func guessBundler(src []byte) string {
	s := string(src)
	switch {
	case strings.Contains(s, "webpackChunk"):
		return "webpack5"
	case strings.Contains(s, "webpackJsonp"):
		return "webpack4"
	case strings.Contains(s, "__webpack_require__") || strings.Contains(s, "__webpack_modules__"):
		return "webpack"
	case strings.Contains(s, "__commonJS(") || strings.Contains(s, "__esm(") || strings.Contains(s, "__toESM("):
		return "esbuild"
	case strings.Contains(s, "parcelRequire"):
		return "parcel"
	case strings.Contains(s, "System.register("):
		return "systemjs"
	}
	return ""
}

type entry struct {
	id     string
	off    int
	fn     bool
	pathID bool
}

type container struct {
	open    byte // '{', '[', '('
	start   int
	entries []entry
	// per-entry parse state at this container's direct level
	tokens  int  // tokens seen in the current entry
	afterCo bool // just saw ':' after the key
	pendArr bool // saw `ident` after ':' — confirm with '=>'
}

// MinModules is the smallest module map recognised.
const MinModules = 3

func split(src []byte, bundler string) []Module {
	webpack4 := bundler == "webpack4"
	// With a known bundler, a map of a single module (a lazy chunk, one
	// __commonJS wrapper) is trusted when every entry is a function with a
	// numeric or path id.
	min := MinModules
	if strings.HasPrefix(bundler, "webpack") || bundler == "esbuild" {
		min = 1
	}
	buf := make([]byte, len(src), len(src)+1)
	copy(buf, src)
	l := js.NewLexer(parse.NewInputBytes(buf))
	var stack []*container
	var out []Module
	off := 0
	var prevTT js.TokenType = js.ErrorToken

	cur := func() *container {
		if len(stack) == 0 {
			return nil
		}
		return stack[len(stack)-1]
	}
	startEntry := func(c *container, tt js.TokenType, data []byte, at int) {
		c.tokens = 0
		c.afterCo, c.pendArr = false, false
		id, isPath := "", false
		switch {
		case tt == js.StringToken:
			if len(data) >= 2 {
				id = string(data[1 : len(data)-1])
			}
			isPath = strings.Contains(id, "/") || strings.HasSuffix(id, ".js") || strings.HasSuffix(id, ".ts")
		case js.IsNumeric(tt):
			id, isPath = string(data), true
		case js.IsIdentifierName(tt):
			id = string(data)
		}
		c.entries = append(c.entries, entry{id: id, off: at, pathID: isPath})
	}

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
			if !endsExpr(prevTT) {
				if rt, rdata := l.RegExp(); rt == js.RegExpToken {
					off = start + len(rdata)
					tt = rt
				}
			}
		}
		c := cur()

		// entry bookkeeping at the direct level of the current container
		if c != nil && tt != js.CloseBraceToken && tt != js.CloseBracketToken && tt != js.CloseParenToken {
			if tt == js.CommaToken {
				c.tokens = -1 // next token starts an entry
			} else {
				if c.tokens == -1 || (c.tokens == 0 && len(c.entries) == 0) {
					startEntry(c, tt, data, start)
					if c.open == '[' && tt == js.FunctionToken {
						c.entries[len(c.entries)-1].fn = true
						c.entries[len(c.entries)-1].id = strconv.Itoa(len(c.entries) - 1)
						c.entries[len(c.entries)-1].pathID = true
					}
				} else if c.open == '{' && len(c.entries) > 0 {
					e := &c.entries[len(c.entries)-1]
					switch {
					case c.tokens == 1 && tt == js.ColonToken:
						c.afterCo = true
					case c.tokens == 1 && tt == js.OpenParenToken:
						e.fn = true // "path"(exports, module) { ... }
					case c.afterCo && c.tokens == 2:
						switch {
						case tt == js.FunctionToken, tt == js.OpenParenToken:
							e.fn = true
						case tt == js.AsyncToken:
							e.fn = true
						case js.IsIdentifierName(tt):
							c.pendArr = true
						}
					case c.pendArr && c.tokens == 3:
						if tt == js.ArrowToken {
							e.fn = true
						}
						c.pendArr = false
					}
				}
				c.tokens++
			}
		}

		switch tt {
		case js.OpenBraceToken, js.OpenBracketToken, js.OpenParenToken, js.TemplateStartToken:
			open := byte('{')
			switch tt {
			case js.OpenBracketToken:
				open = '['
			case js.OpenParenToken:
				open = '('
			case js.TemplateStartToken:
				open = '`'
			}
			stack = append(stack, &container{open: open, start: start})
		case js.TemplateMiddleToken:
			// stays inside the template container
		case js.CloseBraceToken, js.CloseBracketToken, js.CloseParenToken, js.TemplateEndToken:
			if c == nil {
				break
			}
			stack = stack[:len(stack)-1]
			if c.open == '{' || (c.open == '[' && webpack4) {
				out = append(out, modulesOf(c, start, min)...)
			}
		}
		prevTT = tt
	}
	return out
}

func modulesOf(c *container, end, min int) []Module {
	fns, paths := 0, 0
	for _, e := range c.entries {
		if e.fn {
			fns++
			if e.pathID {
				paths++
			}
		}
	}
	n := len(c.entries)
	if fns < min || fns*10 < n*8 || paths*10 < fns*8 {
		return nil
	}
	if fns < MinModules && (fns != n || paths != fns) {
		return nil // small maps must be all functions with path-like ids
	}
	var out []Module
	for i, e := range c.entries {
		if !e.fn {
			continue
		}
		stop := end
		if i+1 < len(c.entries) {
			stop = c.entries[i+1].off
		}
		out = append(out, Module{ID: e.id, Start: e.off, End: stop})
	}
	return out
}

func endsExpr(tt js.TokenType) bool {
	switch {
	case tt == js.CloseParenToken, tt == js.CloseBracketToken, tt == js.CloseBraceToken,
		tt == js.StringToken, tt == js.TemplateToken, tt == js.TemplateEndToken, tt == js.RegExpToken:
		return true
	case js.IsNumeric(tt):
		return true
	case js.IsIdentifierName(tt):
		switch tt {
		case js.ReturnToken, js.TypeofToken, js.InstanceofToken, js.InToken, js.NewToken,
			js.DeleteToken, js.VoidToken, js.ThrowToken, js.CaseToken, js.DoToken, js.ElseToken:
			return false
		}
		return true
	}
	return false
}
