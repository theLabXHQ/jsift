// Package textenc normalises text encodings before scanning: UTF-16 (with
// or without a BOM) becomes UTF-8 and a UTF-8 BOM is dropped. Without this,
// UTF-16 files look binary (NUL bytes) and are skipped. Pure code.
package textenc

import (
	"unicode/utf16"
	"unicode/utf8"
)

// ToUTF8 returns b as UTF-8. It returns b unchanged when it is not UTF-16.
func ToUTF8(b []byte) []byte {
	switch {
	case len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF:
		return b[3:]
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		return decode(b[2:], false)
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		return decode(b[2:], true)
	}
	if be, ok := sniff(b); ok {
		return decode(b, be)
	}
	return b
}

// sniff detects BOM-less UTF-16 text: in the first 4 KB, nearly every
// other byte is NUL and the rest are printable ASCII.
func sniff(b []byte) (bigEndian, ok bool) {
	n := len(b)
	if n > 4096 {
		n = 4096
	}
	n &^= 1
	if n < 16 {
		return false, false
	}
	var evenNul, oddNul, printable int
	for i := 0; i < n; i += 2 {
		if b[i] == 0 {
			evenNul++
		} else if isText(b[i]) {
			printable++
		}
		if b[i+1] == 0 {
			oddNul++
		} else if isText(b[i+1]) {
			printable++
		}
	}
	pairs := n / 2
	switch {
	case oddNul*10 >= pairs*9 && evenNul*10 < pairs && printable*10 >= pairs*9:
		return false, true
	case evenNul*10 >= pairs*9 && oddNul*10 < pairs && printable*10 >= pairs*9:
		return true, true
	}
	return false, false
}

func isText(c byte) bool { return c >= 0x20 && c < 0x7F || c == '\n' || c == '\r' || c == '\t' }

func decode(b []byte, bigEndian bool) []byte {
	u := make([]uint16, len(b)/2)
	for i := range u {
		if bigEndian {
			u[i] = uint16(b[2*i])<<8 | uint16(b[2*i+1])
		} else {
			u[i] = uint16(b[2*i+1])<<8 | uint16(b[2*i])
		}
	}
	out := make([]byte, 0, len(u))
	for _, r := range utf16.Decode(u) {
		out = utf8.AppendRune(out, r)
	}
	return out
}
