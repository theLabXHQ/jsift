package cli

// Android DEX static string fields.
//
// The strings(1) pass over classes.dex finds every string constant, but not
// the field it was assigned to, and key-name detectors are off on the
// strings of a binary. A constant such as
//
//	public static final String API_KEY = "…";
//
// is stored in the class's static_values array, in the order of the
// class's static fields. Pairing the two back up gives the text scanner the
// name it needs. Only the sections needed for that are read: header,
// string_ids, type_ids, field_ids, class_defs, class_data_item and the
// encoded_array_item of static_values.
//
// Layout follows the Dalvik Executable format
// (source.android.com/docs/core/runtime/dex-format).

import (
	"encoding/binary"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

const (
	dexHeaderSize   = 0x70
	dexMaxFields    = 50000   // static string fields emitted per dex
	dexMaxOut       = 8 << 20 // bytes of synthetic text per dex
	dexMaxValue     = 4096    // bytes of one value
	dexMaxDepth     = 8       // nesting of arrays/annotations skipped over
	dexEndianTag    = 0x12345678
	dexValueString  = 0x17
	dexValueArray   = 0x1c
	dexValueAnnot   = 0x1d
	dexValueNull    = 0x1e
	dexValueBoolean = 0x1f
	dexAccStatic    = 0x8
	dexStringDesc   = "Ljava/lang/String;"
)

// isDex reports a DEX file: "dex\n" then a three-digit version and NUL.
func isDex(b []byte) bool {
	return len(b) >= dexHeaderSize && string(b[:4]) == "dex\n" &&
		b[4] >= '0' && b[4] <= '9' && b[5] >= '0' && b[5] <= '9' && b[6] >= '0' && b[6] <= '9' && b[7] == 0
}

type dexFile struct {
	b                []byte
	strOff, strN     int
	typeOff, typeN   int
	fieldOff, fieldN int
	classOff, classN int
}

// dexReader walks a byte slice; any read past the end sets bad and
// returns zero, so callers check bad once after a group of reads.
type dexReader struct {
	b   []byte
	off int
	bad bool
}

func (r *dexReader) byte1() byte {
	if r.bad || r.off < 0 || r.off >= len(r.b) {
		r.bad = true
		return 0
	}
	c := r.b[r.off]
	r.off++
	return c
}

func (r *dexReader) uleb() uint32 {
	var v uint32
	for i := 0; i < 5; i++ {
		c := r.byte1()
		if r.bad {
			return 0
		}
		v |= uint32(c&0x7f) << (7 * i)
		if c < 0x80 {
			return v
		}
	}
	r.bad = true // more than five bytes: not a uleb128 the format allows
	return 0
}

func (r *dexReader) skip(n int) {
	if r.bad || n < 0 || r.off+n > len(r.b) || r.off+n < r.off {
		r.bad = true
		return
	}
	r.off += n
}

// table checks that n items of size sz at off lie inside b.
func dexTable(b []byte, off, n uint32, sz int) (int, int, bool) {
	if n == 0 {
		return 0, 0, true
	}
	end := uint64(off) + uint64(n)*uint64(sz)
	if off < dexHeaderSize || end > uint64(len(b)) {
		return 0, 0, false
	}
	return int(off), int(n), true
}

func parseDex(b []byte) (*dexFile, bool) {
	if !isDex(b) || binary.LittleEndian.Uint32(b[40:]) != dexEndianTag {
		return nil, false // big-endian DEX is allowed by the spec but never shipped
	}
	u := func(o int) uint32 { return binary.LittleEndian.Uint32(b[o:]) }
	d := &dexFile{b: b}
	var ok1, ok2, ok3, ok4 bool
	d.strOff, d.strN, ok1 = dexTable(b, u(60), u(56), 4)
	d.typeOff, d.typeN, ok2 = dexTable(b, u(68), u(64), 4)
	d.fieldOff, d.fieldN, ok3 = dexTable(b, u(84), u(80), 8)
	d.classOff, d.classN, ok4 = dexTable(b, u(100), u(96), 32)
	return d, ok1 && ok2 && ok3 && ok4
}

func (d *dexFile) u32(o int) uint32 { return binary.LittleEndian.Uint32(d.b[o:]) }
func (d *dexFile) u16(o int) uint32 { return uint32(binary.LittleEndian.Uint16(d.b[o:])) }

// str returns string_ids[i] decoded from MUTF-8, at most max bytes.
func (d *dexFile) str(i uint32, max int) (string, bool) {
	if int64(i) >= int64(d.strN) {
		return "", false
	}
	off := d.u32(d.strOff + int(i)*4)
	if uint64(off) >= uint64(len(d.b)) {
		return "", false
	}
	r := dexReader{b: d.b, off: int(off)}
	r.uleb() // utf16_size
	if r.bad {
		return "", false
	}
	end := r.off
	for end < len(d.b) && d.b[end] != 0 && end-r.off < max+4 {
		end++
	}
	return mutf8(d.b[r.off:end], max), true
}

// typeName returns the descriptor of type_ids[i].
func (d *dexFile) typeName(i uint32) (string, bool) {
	if int64(i) >= int64(d.typeN) {
		return "", false
	}
	return d.str(d.u32(d.typeOff+int(i)*4), 1024)
}

// mutf8 decodes Modified UTF-8 (NUL as C0 80, supplementary characters as
// two encoded surrogates) to UTF-8, cut at max bytes of output.
func mutf8(b []byte, max int) string {
	var sb strings.Builder
	var hi rune
	put := func(r rune) {
		if hi != 0 {
			if r >= 0xdc00 && r <= 0xdfff {
				sb.WriteRune(utf16.DecodeRune(hi, r))
				hi = 0
				return
			}
			sb.WriteRune(utf8.RuneError)
			hi = 0
		}
		if r >= 0xd800 && r <= 0xdbff {
			hi = r
			return
		}
		sb.WriteRune(r)
	}
	for i := 0; i < len(b) && sb.Len() < max; {
		c := b[i]
		switch {
		case c < 0x80:
			put(rune(c))
			i++
		case c&0xe0 == 0xc0 && i+1 < len(b):
			put(rune(c&0x1f)<<6 | rune(b[i+1]&0x3f))
			i += 2
		case c&0xf0 == 0xe0 && i+2 < len(b):
			put(rune(c&0x0f)<<12 | rune(b[i+1]&0x3f)<<6 | rune(b[i+2]&0x3f))
			i += 3
		default:
			put(utf8.RuneError)
			i++
		}
	}
	if hi != 0 {
		sb.WriteRune(utf8.RuneError)
	}
	return sb.String()
}

// javaName turns a descriptor "Lcom/acme/BuildConfig;" into
// "com.acme.BuildConfig".
func javaName(desc string) string {
	if strings.HasPrefix(desc, "L") && strings.HasSuffix(desc, ";") {
		desc = desc[1 : len(desc)-1]
	}
	return strings.ReplaceAll(desc, "/", ".")
}

// skipValue moves past one encoded_value, returning its type and, for
// VALUE_STRING, the string index.
func skipValue(r *dexReader, depth int) (typ byte, idx uint32) {
	h := r.byte1()
	if r.bad {
		return 0, 0
	}
	typ, arg := h&0x1f, int(h>>5)
	switch typ {
	case 0x00, 0x02, 0x03, 0x04, 0x06, 0x10, 0x11, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b:
		start := r.off
		r.skip(arg + 1)
		if typ == dexValueString && !r.bad {
			for i := 0; i <= arg && i < 4; i++ {
				idx |= uint32(r.b[start+i]) << (8 * i)
			}
		}
	case dexValueArray:
		if depth >= dexMaxDepth {
			r.bad = true
			return
		}
		n := r.uleb()
		for i := uint32(0); i < n && !r.bad; i++ {
			skipValue(r, depth+1)
		}
	case dexValueAnnot:
		if depth >= dexMaxDepth {
			r.bad = true
			return
		}
		r.uleb() // type_idx
		n := r.uleb()
		for i := uint32(0); i < n && !r.bad; i++ {
			r.uleb() // name_idx
			skipValue(r, depth+1)
		}
	case dexValueNull, dexValueBoolean:
	default:
		r.bad = true
	}
	return typ, idx
}

// dexFields returns one line per static field with a string initial
// value, as Java-like assignments:
//
//	com.acme.BuildConfig.API_KEY = "value"
//
// Truncated or corrupt input yields what was read before the damage.
func dexFields(b []byte) []byte {
	d, ok := parseDex(b)
	if !ok {
		return nil
	}
	var out []byte
	emitted := 0
	for c := 0; c < d.classN && emitted < dexMaxFields && len(out) < dexMaxOut; c++ {
		cd := d.classOff + c*32
		classIdx := d.u32(cd)
		dataOff, valuesOff := d.u32(cd+24), d.u32(cd+28)
		if dataOff == 0 || valuesOff == 0 || uint64(dataOff) >= uint64(len(b)) || uint64(valuesOff) >= uint64(len(b)) {
			continue
		}
		cls, ok := d.typeName(classIdx)
		if !ok {
			continue
		}
		// class_data_item: the static fields, in the order static_values follows
		cr := &dexReader{b: b, off: int(dataOff)}
		nStatic := cr.uleb()
		cr.uleb() // instance_fields_size
		cr.uleb() // direct_methods_size
		cr.uleb() // virtual_methods_size
		vr := &dexReader{b: b, off: int(valuesOff)}
		nValues := vr.uleb()
		if cr.bad || vr.bad {
			continue
		}
		fieldIdx := uint32(0)
		for i := uint32(0); i < nStatic && i < nValues && !cr.bad && !vr.bad; i++ {
			fieldIdx += cr.uleb() // field_idx_diff
			flags := cr.uleb()
			typ, sIdx := skipValue(vr, 0)
			if cr.bad || vr.bad || typ != dexValueString || int64(fieldIdx) >= int64(d.fieldN) {
				continue
			}
			fd := d.fieldOff + int(fieldIdx)*8
			if ft, _ := d.typeName(d.u16(fd + 2)); ft != dexStringDesc {
				continue
			}
			name, ok1 := d.str(d.u32(fd+4), 256)
			val, ok2 := d.str(sIdx, dexMaxValue)
			if !ok1 || !ok2 || val == "" || !validJavaName(name) {
				continue
			}
			owner := cls
			if fc, ok := d.typeName(d.u16(fd)); ok {
				owner = fc
			}
			if flags&dexAccStatic == 0 {
				continue // class_data lists static fields first; anything else is corrupt
			}
			out = append(out, javaName(owner)...)
			out = append(out, '.')
			out = append(out, name...)
			out = append(out, " = "...)
			out = appendJavaQuoted(out, val)
			out = append(out, '\n')
			emitted++
			if emitted >= dexMaxFields || len(out) >= dexMaxOut {
				break
			}
		}
	}
	return out
}

func validJavaName(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r == '_' || r == '$' || r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r > 0x7f) {
			return false
		}
	}
	return true
}

// appendJavaQuoted writes s as a double-quoted literal with JS/Java
// escapes, so the code extractor's unescape gets the original back.
func appendJavaQuoted(out []byte, s string) []byte {
	const hex = "0123456789abcdef"
	out = append(out, '"')
	for _, r := range s {
		switch {
		case r == '"' || r == '\\':
			out = append(out, '\\', byte(r))
		case r == '\n':
			out = append(out, '\\', 'n')
		case r == '\r':
			out = append(out, '\\', 'r')
		case r == '\t':
			out = append(out, '\\', 't')
		case r < 0x20 || r == 0x7f:
			out = append(out, '\\', 'u', '0', '0', hex[r>>4], hex[r&0xf])
		default:
			out = utf8.AppendRune(out, r)
		}
	}
	return append(out, '"')
}
