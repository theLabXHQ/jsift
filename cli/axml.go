package cli

// Android binary XML.
//
// Inside a real .apk, AndroidManifest.xml is not text: it is the chunked
// binary format of AOSP's androidfw (ResourceTypes.h), and
// res/values/strings.xml does not exist at all, because those strings
// live in resources.arsc. jsift's <meta-data> and <string name="...">
// support therefore only ever applied to apktool or jadx output, never
// to the .apk it unzips happily. Decoding the chunks back to XML text
// hands the existing XML scanner the key/value pairing it already reads.
//
// Chunk types, string-pool layout and Res_value types follow AOSP
// frameworks/base/libs/androidfw/include/androidfw/ResourceTypes.h.

import (
	"encoding/binary"
	"fmt"
	"math"
	"strings"
	"unicode/utf16"
)

const (
	resStringPoolType = 0x0001
	resXMLType        = 0x0003

	xmlStartNamespace = 0x0100
	xmlStartElement   = 0x0102
	xmlEndElement     = 0x0103
	xmlCDATA          = 0x0104

	utf8Pool = 1 << 8 // ResStringPool_header UTF8_FLAG

	noRef = 0xFFFFFFFF // a ResStringPoolRef that names nothing
)

func le16(b []byte, off int) int {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return int(binary.LittleEndian.Uint16(b[off:]))
}

func le32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

// isAXML reports a binary XML document: a RES_XML_TYPE chunk whose
// 8-byte header declares a size that fits the file.
func isAXML(b []byte) bool {
	if len(b) < 32 || le16(b, 0) != resXMLType || le16(b, 2) != 8 {
		return false
	}
	size := int(le32(b, 4))
	return size >= 32 && size <= len(b)+64
}

// resStrings parses a RES_STRING_POOL chunk. Modern aapt2 writes UTF-8
// pools (UTF8_FLAG), older tools UTF-16; both are read here.
func resStrings(c []byte) []string {
	if len(c) < 28 || le16(c, 0) != resStringPoolType {
		return nil
	}
	hdr := le16(c, 2)
	count := int(le32(c, 8))
	flags := le32(c, 16)
	start := int(le32(c, 20))
	if hdr < 28 || count <= 0 || count > 1<<20 || start <= 0 || start > len(c) {
		return nil
	}
	utf8s := flags&utf8Pool != 0
	out := make([]string, count)
	for i := 0; i < count; i++ {
		p := start + int(le32(c, hdr+4*i))
		if p < start || p >= len(c) {
			continue
		}
		out[i] = poolString(c[p:], utf8s)
	}
	return out
}

// poolString reads one pooled string. A UTF-8 entry carries a character
// count and then a byte length, each one or two bytes; a UTF-16 entry a
// character count that is one or two words. Neither is NUL-terminated
// in any way worth trusting.
func poolString(b []byte, isUTF8 bool) string {
	if isUTF8 {
		_, i := varLen8(b, 0)
		n, i := varLen8(b, i)
		if n <= 0 || i >= len(b) {
			return ""
		}
		if i+n > len(b) {
			n = len(b) - i
		}
		return string(b[i : i+n])
	}
	if len(b) < 2 {
		return ""
	}
	n, i := int(binary.LittleEndian.Uint16(b)), 2
	if n&0x8000 != 0 {
		if len(b) < 4 {
			return ""
		}
		n = (n&0x7FFF)<<16 | int(binary.LittleEndian.Uint16(b[2:]))
		i = 4
	}
	if n <= 0 {
		return ""
	}
	if i+2*n > len(b) {
		n = (len(b) - i) / 2
	}
	u := make([]uint16, n)
	for k := 0; k < n; k++ {
		u[k] = binary.LittleEndian.Uint16(b[i+2*k:])
	}
	return string(utf16.Decode(u))
}

func varLen8(b []byte, i int) (int, int) {
	if i >= len(b) {
		return 0, i
	}
	n := int(b[i])
	i++
	if n&0x80 != 0 {
		if i >= len(b) {
			return 0, i
		}
		n = (n&0x7F)<<8 | int(b[i])
		i++
	}
	return n, i
}

// axmlText rebuilds the XML text of a binary XML document. It returns
// nil when the chunks do not read as one, so the caller falls back to
// the printable runs rather than to nothing.
func axmlText(b []byte) []byte {
	if !isAXML(b) {
		return nil
	}
	var pool []string
	str := func(ref uint32) string {
		if ref == noRef || int(ref) >= len(pool) {
			return ""
		}
		return pool[ref]
	}
	prefix := map[string]string{} // namespace URI -> prefix
	var out strings.Builder
	out.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n")
	elems, depth := 0, 0
	for off := 8; off+8 <= len(b); {
		typ, hdr, size := le16(b, off), le16(b, off+2), int(le32(b, off+4))
		if size < 8 || hdr < 8 || hdr > size || off+size > len(b) {
			break
		}
		body := off + hdr
		switch typ {
		case resStringPoolType:
			pool = resStrings(b[off : off+size])
		case xmlStartNamespace:
			if u := str(le32(b, body+4)); u != "" {
				prefix[u] = str(le32(b, body))
			}
		case xmlStartElement:
			name := str(le32(b, body+4))
			if name == "" {
				break
			}
			elems++
			out.WriteString(strings.Repeat("  ", depth) + "<" + name)
			attrStart, attrSize, attrCount := le16(b, body+8), le16(b, body+10), le16(b, body+12)
			if attrSize >= 20 {
				for i := 0; i < attrCount; i++ {
					a := body + attrStart + i*attrSize
					if a+20 > off+size {
						break
					}
					an := str(le32(b, a+4))
					if an == "" {
						continue
					}
					if p := prefix[str(le32(b, a))]; p != "" {
						an = p + ":" + an
					}
					val := str(le32(b, a+8)) // the raw string, when there is one
					if le32(b, a+8) == noRef {
						val = resValue(b[a+15], le32(b, a+16), str)
					}
					out.WriteString(" " + an + "=\"" + xmlEscape(val) + "\"")
				}
			}
			out.WriteString(">\n")
			depth++
		case xmlEndElement:
			if depth > 0 {
				depth--
			}
			if name := str(le32(b, body+4)); name != "" {
				out.WriteString(strings.Repeat("  ", depth) + "</" + name + ">\n")
			}
		case xmlCDATA:
			if v := str(le32(b, body)); strings.TrimSpace(v) != "" {
				out.WriteString(strings.Repeat("  ", depth) + xmlEscape(v) + "\n")
			}
		}
		off += size
	}
	if elems == 0 {
		return nil
	}
	return []byte(out.String())
}

// resValue renders a typed Res_value. A string type holds a pool
// reference; the rest are the documented integer and colour forms.
func resValue(t byte, data uint32, str func(uint32) string) string {
	switch t {
	case 0x00: // TYPE_NULL
		return ""
	case 0x01: // TYPE_REFERENCE
		return fmt.Sprintf("@0x%08x", data)
	case 0x02: // TYPE_ATTRIBUTE
		return fmt.Sprintf("?0x%08x", data)
	case 0x03: // TYPE_STRING
		return str(data)
	case 0x04: // TYPE_FLOAT
		return fmt.Sprintf("%g", float64(math.Float32frombits(data)))
	case 0x11: // TYPE_INT_HEX
		return fmt.Sprintf("0x%x", data)
	case 0x12: // TYPE_INT_BOOLEAN
		if data != 0 {
			return "true"
		}
		return "false"
	case 0x1c, 0x1d, 0x1e, 0x1f: // colours
		return fmt.Sprintf("#%08x", data)
	}
	return fmt.Sprintf("%d", int32(data))
}

// xmlEscape keeps a value inside its attribute. A quote or an angle
// bracket in a decoded string would otherwise end the attribute and
// break the pairing the XML scanner depends on.
func xmlEscape(s string) string {
	if !strings.ContainsAny(s, "&<>\"") {
		return s
	}
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", "\"", "&quot;")
	return r.Replace(s)
}

// axmlName keeps a decoded document on a ".xml" name, which is what
// routes it to the XML scanner.
func axmlName(name string) string {
	if strings.HasSuffix(strings.ToLower(name), ".xml") {
		return name
	}
	return name + "#decoded.xml"
}

// ---- resources.arsc ----
//
// res/values/*.xml does not survive into an .apk: aapt2 compiles every
// <string name="..."> into the resource table, where the name lives in
// the package's key pool and the text in the table's value pool. Crude
// strings recovers the text but glues the pool's length prefix to the
// front of it, which is enough to stop a prefix-anchored detector
// ("Ssk_live_..." is not "sk_live_..."), and loses the name entirely.
// Rebuilding <string name="k">v</string> gives both back.

const (
	resTableType     = 0x0002
	resTablePkgType  = 0x0200
	resTableTypeType = 0x0201

	entryComplex = 0x0001 // a map, not one value
	entryCompact = 0x0008 // key in the header, type in the flags

	typeString = 0x03 // Res_value TYPE_STRING

	typeFlagSparse   = 0x01 // offsets are (index, offset/4) pairs
	typeFlagOffset16 = 0x02 // offsets are 16-bit, in units of 4 bytes
)

// isARSC reports an Android resource table.
func isARSC(b []byte) bool {
	if len(b) < 64 || le16(b, 0) != resTableType || le16(b, 2) < 12 {
		return false
	}
	size := int(le32(b, 4))
	return size >= 64 && size <= len(b)+64
}

// arscText rebuilds the string resources of a resource table as the
// res/values XML they were compiled from. Only string-typed entries are
// emitted: a wrong read of any other type would invent a pair.
func arscText(b []byte) []byte {
	if !isARSC(b) {
		return nil
	}
	var values []string
	var out strings.Builder
	out.WriteString("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<resources>\n")
	n := 0
	for off := le16(b, 2); off+8 <= len(b); {
		typ, hdr, size := le16(b, off), le16(b, off+2), int(le32(b, off+4))
		if size < 8 || hdr < 8 || hdr > size || off+size > len(b) {
			break
		}
		switch typ {
		case resStringPoolType:
			values = resStrings(b[off : off+size])
		case resTablePkgType:
			n += arscPackage(b[off:off+size], values, &out)
		}
		off += size
	}
	out.WriteString("</resources>\n")
	if n == 0 {
		return nil
	}
	return []byte(out.String())
}

// arscPackage walks one package: its type-name pool, its key pool, and
// every type chunk inside it.
func arscPackage(c []byte, values []string, out *strings.Builder) int {
	// ResTable_package: chunk header, id, name[128] UTF-16, typeStrings,
	// lastPublicType, keyStrings, lastPublicKey.
	const typeStringsAt, keyStringsAt = 8 + 4 + 256, 8 + 4 + 256 + 8
	if len(c) < keyStringsAt+4 {
		return 0
	}
	var typeNames, keyNames []string
	if o := int(le32(c, typeStringsAt)); o > 0 && o < len(c) {
		typeNames = resStrings(c[o:])
	}
	if o := int(le32(c, keyStringsAt)); o > 0 && o < len(c) {
		keyNames = resStrings(c[o:])
	}
	n := 0
	for off := le16(c, 2); off+8 <= len(c); {
		typ, hdr, size := le16(c, off), le16(c, off+2), int(le32(c, off+4))
		if size < 8 || hdr < 8 || hdr > size || off+size > len(c) {
			break
		}
		if typ == resTableTypeType {
			n += arscEntries(c[off:off+size], typeNames, keyNames, values, out)
		}
		off += size
	}
	return n
}

// arscEntries emits the string entries of one ResTable_type chunk.
func arscEntries(t []byte, typeNames, keyNames, values []string, out *strings.Builder) int {
	hdr := le16(t, 2)
	if len(t) < 20 || hdr > len(t) {
		return 0
	}
	id, flags := int(t[8]), t[9]
	count, start := int(le32(t, 12)), int(le32(t, 16))
	if count <= 0 || count > 1<<20 || start < hdr || start > len(t) {
		return 0
	}
	// The type id is a 1-based index into the package's type names. Only
	// "string" holds text; "attr", "id", "dimen" and the rest do not.
	if id-1 < 0 || id-1 >= len(typeNames) || typeNames[id-1] != "string" {
		return 0
	}
	n := 0
	emit := func(at int) {
		p := start + at
		if p < 0 || p+8 > len(t) {
			return
		}
		esize, eflags := le16(t, p), le16(t, p+2)
		if eflags&entryComplex != 0 {
			return
		}
		var key uint32
		var data uint32
		var dtype byte
		if eflags&entryCompact != 0 {
			// A compact entry keeps the key index where the size is, the
			// value's type in the high byte of the flags, and the data in
			// the following word. Every field read here is checked against
			// the pools below, so a wrong read emits nothing.
			key, dtype, data = uint32(esize), byte(eflags>>8), le32(t, p+4)
		} else {
			if esize < 8 || p+int(esize)+8 > len(t) {
				return
			}
			v := p + int(esize)
			key, dtype, data = le32(t, p+4), t[v+3], le32(t, v+4)
		}
		if dtype != typeString || int(key) >= len(keyNames) || int(data) >= len(values) {
			return
		}
		k, v := keyNames[key], values[data]
		if k == "" || v == "" {
			return
		}
		out.WriteString("  <string name=\"" + xmlEscape(k) + "\">" + xmlEscape(v) + "</string>\n")
		n++
	}
	if flags&typeFlagSparse != 0 {
		for i := 0; i < count; i++ {
			o := hdr + 4*i
			if o+4 > len(t) {
				break
			}
			emit(int(le16(t, o+2)) * 4)
		}
		return n
	}
	for i := 0; i < count; i++ {
		if flags&typeFlagOffset16 != 0 {
			o := hdr + 2*i
			if o+2 > len(t) {
				break
			}
			if v := le16(t, o); v != 0xFFFF {
				emit(v * 4)
			}
			continue
		}
		o := hdr + 4*i
		if o+4 > len(t) {
			break
		}
		if v := le32(t, o); v != noRef {
			emit(int(v))
		}
	}
	return n
}
