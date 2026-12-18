package cli

// Binary property lists.
//
// Most Info.plist and GoogleService-Info.plist files that ship inside an
// .ipa or a .app bundle are binary, not XML: the XML <key>/<string>
// pairing jsift reads is absent, and the printable runs recover the
// values with no idea which key each belongs to. Decoding the object
// table back to JSON restores the pairing, and with it every detector
// that is gated on a key name.
//
// Object markers, the length rule and the trailer follow Apple's
// CoreFoundation CFBinaryPList.c (swift-corelibs-foundation).

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"unicode/utf16"
	"unicode/utf8"
)

// isBPlist reports a binary plist: the magic, plus room for the 32-byte
// trailer every one of them ends with.
func isBPlist(b []byte) bool {
	return len(b) >= 8+32 && bytes.HasPrefix(b, []byte("bplist0"))
}

type bplist struct {
	b         []byte
	offsets   []int
	refSize   int
	seen      map[int]bool
	maxDepth  int
	maxValues int
	values    int
}

// bplistJSON decodes a binary plist to JSON text, or returns nil when
// the object table does not read as one.
func bplistJSON(b []byte) []byte {
	if !isBPlist(b) {
		return nil
	}
	t := b[len(b)-32:]
	offSize, refSize := int(t[6]), int(t[7])
	count := int(binary.BigEndian.Uint64(t[8:]))
	top := int(binary.BigEndian.Uint64(t[16:]))
	tableAt := int(binary.BigEndian.Uint64(t[24:]))
	if offSize < 1 || offSize > 8 || refSize < 1 || refSize > 8 ||
		count <= 0 || count > 1<<20 || top >= count ||
		tableAt < 8 || tableAt+count*offSize > len(b) {
		return nil
	}
	p := &bplist{b: b, refSize: refSize, seen: map[int]bool{}, maxDepth: 32, maxValues: 200000}
	p.offsets = make([]int, count)
	for i := range p.offsets {
		p.offsets[i] = int(beUint(b[tableAt+i*offSize : tableAt+(i+1)*offSize]))
	}
	v, ok := p.object(top, 0)
	if !ok {
		return nil
	}
	out, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return nil
	}
	return out
}

// beUint reads a big-endian unsigned integer of 1 to 8 bytes.
func beUint(b []byte) uint64 {
	var v uint64
	for _, c := range b {
		v = v<<8 | uint64(c)
	}
	return v
}

func (p *bplist) ref(at int) (int, bool) {
	if at < 0 || at+p.refSize > len(p.b) {
		return 0, false
	}
	i := int(beUint(p.b[at : at+p.refSize]))
	if i < 0 || i >= len(p.offsets) {
		return 0, false
	}
	return i, true
}

// object decodes object i. A reference cycle, an impossible length or a
// runaway object count ends the decode rather than the process.
func (p *bplist) object(i, depth int) (any, bool) {
	if depth > p.maxDepth || p.values > p.maxValues {
		return nil, false
	}
	off := p.offsets[i]
	if off < 8 || off >= len(p.b) {
		return nil, false
	}
	p.values++
	m := p.b[off]
	switch m & 0xF0 {
	case 0x00:
		switch m {
		case 0x00:
			return nil, true
		case 0x08:
			return false, true
		case 0x09:
			return true, true
		}
		return nil, true
	case 0x10: // integer, 2^n bytes
		n := 1 << (m & 0x0F)
		if n > 16 || off+1+n > len(p.b) {
			return nil, false
		}
		if n == 8 {
			return int64(binary.BigEndian.Uint64(p.b[off+1:])), true
		}
		if n > 8 { // 128-bit: keep the low half, it is only context
			return int64(binary.BigEndian.Uint64(p.b[off+1+n-8:])), true
		}
		return int64(beUint(p.b[off+1 : off+1+n])), true
	case 0x20: // real
		n := 1 << (m & 0x0F)
		if off+1+n > len(p.b) {
			return nil, false
		}
		switch n {
		case 4:
			return float64(math.Float32frombits(binary.BigEndian.Uint32(p.b[off+1:]))), true
		case 8:
			return math.Float64frombits(binary.BigEndian.Uint64(p.b[off+1:])), true
		}
		return nil, true
	case 0x30: // date: seconds since 2001-01-01, kept as a number
		if off+9 > len(p.b) {
			return nil, false
		}
		return math.Float64frombits(binary.BigEndian.Uint64(p.b[off+1:])), true
	case 0x40: // data
		n, at, ok := p.length(off, depth)
		if !ok || at+n > len(p.b) {
			return nil, false
		}
		d := p.b[at : at+n]
		// Readable bytes are far more useful as text: a key or a token
		// stored in a data field is the common case.
		if utf8.Valid(d) && printableEnough(d) {
			return string(d), true
		}
		return base64.StdEncoding.EncodeToString(d), true
	case 0x50: // ASCII string
		n, at, ok := p.length(off, depth)
		if !ok || at+n > len(p.b) {
			return nil, false
		}
		return string(p.b[at : at+n]), true
	case 0x60: // UTF-16BE string, length in characters
		n, at, ok := p.length(off, depth)
		if !ok || at+2*n > len(p.b) {
			return nil, false
		}
		u := make([]uint16, n)
		for k := 0; k < n; k++ {
			u[k] = binary.BigEndian.Uint16(p.b[at+2*k:])
		}
		return string(utf16.Decode(u)), true
	case 0x80: // UID
		n := int(m&0x0F) + 1
		if off+1+n > len(p.b) {
			return nil, false
		}
		return fmt.Sprintf("uid:%d", beUint(p.b[off+1:off+1+n])), true
	case 0xA0, 0xC0: // array, set
		n, at, ok := p.length(off, depth)
		if !ok || at+n*p.refSize > len(p.b) {
			return nil, false
		}
		if p.seen[i] {
			return nil, true
		}
		p.seen[i] = true
		defer delete(p.seen, i)
		out := make([]any, 0, min(n, 4096))
		for k := 0; k < n; k++ {
			r, ok := p.ref(at + k*p.refSize)
			if !ok {
				continue
			}
			v, ok := p.object(r, depth+1)
			if !ok {
				continue
			}
			out = append(out, v)
		}
		return out, true
	case 0xD0: // dictionary: n key refs, then n value refs
		n, at, ok := p.length(off, depth)
		if !ok || at+2*n*p.refSize > len(p.b) {
			return nil, false
		}
		if p.seen[i] {
			return nil, true
		}
		p.seen[i] = true
		defer delete(p.seen, i)
		out := make(map[string]any, min(n, 4096))
		for k := 0; k < n; k++ {
			kr, ok1 := p.ref(at + k*p.refSize)
			vr, ok2 := p.ref(at + (n+k)*p.refSize)
			if !ok1 || !ok2 {
				continue
			}
			kv, ok1 := p.object(kr, depth+1)
			vv, ok2 := p.object(vr, depth+1)
			if !ok1 || !ok2 {
				continue
			}
			key, isStr := kv.(string)
			if !isStr {
				key = fmt.Sprint(kv)
			}
			out[key] = vv
		}
		return out, true
	}
	return nil, false
}

// length reads the count a 0x4n-0xDn marker carries: the low nibble, or,
// when that is 0xF, the integer object that follows it.
func (p *bplist) length(off, depth int) (int, int, bool) {
	n := int(p.b[off] & 0x0F)
	at := off + 1
	if n != 0x0F {
		return n, at, true
	}
	if at >= len(p.b) || p.b[at]&0xF0 != 0x10 {
		return 0, 0, false
	}
	size := 1 << (p.b[at] & 0x0F)
	if size > 8 || at+1+size > len(p.b) {
		return 0, 0, false
	}
	v := int(beUint(p.b[at+1 : at+1+size]))
	if v < 0 || v > len(p.b) {
		return 0, 0, false
	}
	return v, at + 1 + size, true
}

// printableEnough reports bytes worth keeping as text rather than as
// base64: no NULs and almost all of it printable.
func printableEnough(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	bad := 0
	for _, c := range b {
		if c == 0 {
			return false
		}
		if c < 0x20 && c != '\n' && c != '\r' && c != '\t' {
			bad++
		}
	}
	return bad*16 < len(b)
}
