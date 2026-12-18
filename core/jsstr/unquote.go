package jsstr

import (
	"strings"
	"unicode/utf8"
)

// Unquote decodes a JavaScript string literal including its quotes
// ('...' or "..."). It returns false when b is not a quoted literal.
func Unquote(b []byte) (string, bool) {
	if len(b) < 2 {
		return "", false
	}
	q := b[0]
	if (q != '"' && q != '\'') || b[len(b)-1] != q {
		return "", false
	}
	return decodeEscapes(b[1 : len(b)-1]), true
}

// TemplateChunk decodes one raw piece of a template literal as the parser
// returns it: "`abc${", "}abc${", "}abc`" or "`abc`".
func TemplateChunk(b []byte) string {
	if len(b) > 0 && (b[0] == '`' || b[0] == '}') {
		b = b[1:]
	}
	if n := len(b); n >= 2 && b[n-2] == '$' && b[n-1] == '{' {
		b = b[:n-2]
	} else if n := len(b); n >= 1 && b[n-1] == '`' {
		b = b[:n-1]
	}
	return decodeEscapes(b)
}

// HasEscape reports whether a raw literal body contains a backslash escape.
func HasEscape(b []byte) bool {
	for _, c := range b {
		if c == '\\' {
			return true
		}
	}
	return false
}

func decodeEscapes(b []byte) string {
	if !HasEscape(b) {
		return string(b)
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for i := 0; i < len(b); i++ {
		c := b[i]
		if c != '\\' || i+1 >= len(b) {
			sb.WriteByte(c)
			continue
		}
		i++
		c = b[i]
		switch c {
		case 'n':
			sb.WriteByte('\n')
		case 't':
			sb.WriteByte('\t')
		case 'r':
			sb.WriteByte('\r')
		case 'b':
			sb.WriteByte('\b')
		case 'f':
			sb.WriteByte('\f')
		case 'v':
			sb.WriteByte('\v')
		case '\r':
			// line continuation, optionally \r\n
			if i+1 < len(b) && b[i+1] == '\n' {
				i++
			}
		case '\n':
			// line continuation
		case 'x':
			if i+2 < len(b) {
				if v, ok := hexVal(b[i+1 : i+3]); ok {
					sb.WriteRune(rune(v))
					i += 2
					continue
				}
			}
			sb.WriteByte('x')
		case 'u':
			if i+1 < len(b) && b[i+1] == '{' {
				end := i + 2
				for end < len(b) && b[end] != '}' {
					end++
				}
				if end < len(b) {
					if v, ok := hexVal(b[i+2 : end]); ok && v <= utf8.MaxRune {
						sb.WriteRune(rune(v))
						i = end
						continue
					}
				}
			} else if i+4 < len(b) {
				if v, ok := hexVal(b[i+1 : i+5]); ok {
					r := rune(v)
					i += 4
					// surrogate pair
					if r >= 0xD800 && r < 0xDC00 && i+6 < len(b) && b[i+1] == '\\' && b[i+2] == 'u' {
						if lo, ok := hexVal(b[i+3 : i+7]); ok && lo >= 0xDC00 && lo < 0xE000 {
							r = 0x10000 + (r-0xD800)<<10 + (rune(lo) - 0xDC00)
							i += 6
						}
					}
					sb.WriteRune(r)
					continue
				}
			}
			sb.WriteByte('u')
		case '0', '1', '2', '3', '4', '5', '6', '7':
			// legacy octal escape, up to 3 digits, value <= 0377
			v := int(c - '0')
			n := 1
			for n < 3 && i+1 < len(b) && b[i+1] >= '0' && b[i+1] <= '7' && v*8+int(b[i+1]-'0') <= 0377 {
				i++
				v = v*8 + int(b[i]-'0')
				n++
			}
			sb.WriteRune(rune(v))
		default:
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func hexVal(b []byte) (int, bool) {
	if len(b) == 0 || len(b) > 6 {
		return 0, false
	}
	v := 0
	for _, c := range b {
		switch {
		case c >= '0' && c <= '9':
			v = v*16 + int(c-'0')
		case c >= 'a' && c <= 'f':
			v = v*16 + int(c-'a'+10)
		case c >= 'A' && c <= 'F':
			v = v*16 + int(c-'A'+10)
		default:
			return 0, false
		}
	}
	return v, true
}
