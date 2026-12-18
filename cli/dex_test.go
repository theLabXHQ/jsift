package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// dexBuilder writes a minimal little-endian DEX: header, string_ids,
// type_ids, field_ids, class_defs, then string_data, class_data_item and
// encoded_array_item in the data area. Only what dexFields reads is filled.
type dexBuilder struct {
	strs    []string
	strIdx  map[string]uint32
	types   []uint32 // string index of each descriptor
	typeIdx map[string]uint32
	fields  [][3]uint32 // class type, field type, name string
	classes []dexTestClass
}

type dexTestClass struct {
	desc   string
	static []dexTestField
}

type dexTestField struct {
	name, typ string
	value     []byte // one encoded_value; nil: no initial value
}

func newDexBuilder() *dexBuilder {
	return &dexBuilder{strIdx: map[string]uint32{}, typeIdx: map[string]uint32{}}
}

func (b *dexBuilder) str(s string) uint32 {
	if i, ok := b.strIdx[s]; ok {
		return i
	}
	b.strIdx[s] = uint32(len(b.strs))
	b.strs = append(b.strs, s)
	return b.strIdx[s]
}

func (b *dexBuilder) typ(desc string) uint32 {
	if i, ok := b.typeIdx[desc]; ok {
		return i
	}
	b.typeIdx[desc] = uint32(len(b.types))
	b.types = append(b.types, b.str(desc))
	return b.typeIdx[desc]
}

func uleb(v uint32) []byte {
	var out []byte
	for {
		c := byte(v & 0x7f)
		v >>= 7
		if v != 0 {
			out = append(out, c|0x80)
			continue
		}
		return append(out, c)
	}
}

// encString / encInt / encNull build encoded_values.
func (b *dexBuilder) encString(s string) []byte {
	i := b.str(s)
	var le [4]byte
	binary.LittleEndian.PutUint32(le[:], i)
	n := 4
	for n > 1 && le[n-1] == 0 {
		n--
	}
	return append([]byte{byte(n-1)<<5 | dexValueString}, le[:n]...)
}

func encInt(v int32) []byte {
	var le [4]byte
	binary.LittleEndian.PutUint32(le[:], uint32(v))
	return append([]byte{3<<5 | 0x04}, le[:]...)
}

// testMUTF8 encodes s as Modified UTF-8.
func testMUTF8(s string) []byte {
	var out []byte
	for _, r := range s {
		var units []rune
		if r > 0xffff {
			r -= 0x10000
			units = []rune{0xd800 + r>>10, 0xdc00 + r&0x3ff}
		} else {
			units = []rune{r}
		}
		for _, u := range units {
			switch {
			case u != 0 && u < 0x80:
				out = append(out, byte(u))
			case u < 0x800:
				out = append(out, 0xc0|byte(u>>6), 0x80|byte(u&0x3f))
			default:
				out = append(out, 0xe0|byte(u>>12), 0x80|byte(u>>6&0x3f), 0x80|byte(u&0x3f))
			}
		}
	}
	return out
}

func (b *dexBuilder) build() []byte {
	// intern everything first so the tables are final
	classType := make([]uint32, len(b.classes))
	fieldIdx := make([][]uint32, len(b.classes))
	values := make([][][]byte, len(b.classes))
	for ci, c := range b.classes {
		classType[ci] = b.typ(c.desc)
		for _, f := range c.static {
			fieldIdx[ci] = append(fieldIdx[ci], uint32(len(b.fields)))
			b.fields = append(b.fields, [3]uint32{classType[ci], b.typ(f.typ), b.str(f.name)})
			values[ci] = append(values[ci], f.value)
		}
	}
	strOff := uint32(dexHeaderSize)
	typeOff := strOff + 4*uint32(len(b.strs))
	fieldOff := typeOff + 4*uint32(len(b.types))
	classOff := fieldOff + 8*uint32(len(b.fields))
	dataOff := classOff + 32*uint32(len(b.classes))

	out := make([]byte, dataOff)
	copy(out, "dex\n035\x00")
	le := binary.LittleEndian
	le.PutUint32(out[36:], dexHeaderSize)
	le.PutUint32(out[40:], dexEndianTag)
	le.PutUint32(out[56:], uint32(len(b.strs)))
	le.PutUint32(out[60:], strOff)
	le.PutUint32(out[64:], uint32(len(b.types)))
	le.PutUint32(out[68:], typeOff)
	le.PutUint32(out[80:], uint32(len(b.fields)))
	le.PutUint32(out[84:], fieldOff)
	le.PutUint32(out[96:], uint32(len(b.classes)))
	le.PutUint32(out[100:], classOff)
	for i, s := range b.strs {
		le.PutUint32(out[strOff+4*uint32(i):], uint32(len(out)))
		out = append(out, uleb(uint32(len([]rune(s))))...)
		out = append(append(out, testMUTF8(s)...), 0)
	}
	for i, s := range b.types {
		le.PutUint32(out[typeOff+4*uint32(i):], s)
	}
	for i, f := range b.fields {
		o := fieldOff + 8*uint32(i)
		le.PutUint16(out[o:], uint16(f[0]))
		le.PutUint16(out[o+2:], uint16(f[1]))
		le.PutUint32(out[o+4:], f[2])
	}
	for ci := range b.classes {
		cd := classOff + 32*uint32(ci)
		le.PutUint32(out[cd:], classType[ci])
		le.PutUint32(out[cd+16:], 0xffffffff) // source_file_idx: NO_INDEX
		// class_data_item
		le.PutUint32(out[cd+24:], uint32(len(out)))
		out = append(out, uleb(uint32(len(fieldIdx[ci])))...)
		out = append(out, 0, 0, 0)
		prev := uint32(0)
		for _, fi := range fieldIdx[ci] {
			out = append(out, uleb(fi-prev)...)
			out = append(out, uleb(0x19)...) // public static final
			prev = fi
		}
		// static_values: values up to the last initialised field
		n := 0
		for i, v := range values[ci] {
			if v != nil {
				n = i + 1
			}
		}
		if n == 0 {
			continue
		}
		le.PutUint32(out[cd+28:], uint32(len(out)))
		out = append(out, uleb(uint32(n))...)
		for _, v := range values[ci][:n] {
			if v == nil {
				v = []byte{dexValueNull}
			}
			out = append(out, v...)
		}
	}
	le.PutUint32(out[32:], uint32(len(out)))
	return out
}

const dexTestSecret = "q8Zt3xVb7Lm2Np4Rs6Tu9Wy1Ac5De0Fg"

func sampleDex() []byte {
	b := newDexBuilder()
	b.classes = []dexTestClass{
		{desc: "Lcom/acme/app/BuildConfig;", static: []dexTestField{
			{name: "DEBUG", typ: "Z", value: []byte{dexValueBoolean}},
			{name: "VERSION_CODE", typ: "I", value: encInt(42)},
			{name: "APPLICATION_ID", typ: dexStringDesc, value: b.encString("com.acme.app")},
			{name: "API_KEY", typ: dexStringDesc, value: b.encString(dexTestSecret)},
		}},
		{desc: "Lcom/acme/app/Config$Keys;", static: []dexTestField{
			// an annotation-typed and an array value to skip over first
			{name: "TAGS", typ: "[Ljava/lang/String;", value: append([]byte{dexValueArray}, append(uleb(2), append(b.encString("a"), b.encString("b")...)...)...)},
			{name: "NOTE", typ: dexStringDesc, value: b.encString("line1\nsay \"hi\" \\ ü 😀")},
			{name: "UNSET", typ: dexStringDesc},
		}},
		{desc: "Lcom/acme/app/Empty;"},
	}
	return b.build()
}

func TestDexFields(t *testing.T) {
	got := string(dexFields(sampleDex()))
	want := "com.acme.app.BuildConfig.APPLICATION_ID = \"com.acme.app\"\n" +
		"com.acme.app.BuildConfig.API_KEY = \"" + dexTestSecret + "\"\n" +
		"com.acme.app.Config$Keys.NOTE = \"line1\\nsay \\\"hi\\\" \\\\ ü 😀\"\n"
	if got != want {
		t.Fatalf("dexFields:\n%s\nwant:\n%s", got, want)
	}
	if dexFields([]byte("dex\n035\x00 not long enough")) != nil || isDex([]byte("PK\x03\x04")) {
		t.Fatal("not a dex")
	}
}

// Every truncation and a sweep of single-byte corruptions must not panic.
func TestDexCorrupt(t *testing.T) {
	d := sampleDex()
	for n := 0; n <= len(d); n++ {
		dexFields(d[:n])
	}
	for i := 0; i < len(d); i++ {
		for _, v := range []byte{0x00, 0x7f, 0x80, 0xff} {
			c := bytes.Clone(d)
			c[i] = v
			dexFields(c)
		}
	}
	// offsets aimed past the end
	c := bytes.Clone(d)
	binary.LittleEndian.PutUint32(c[60:], 0xfffffff0)
	if dexFields(c) != nil {
		t.Fatal("string_ids past the end accepted")
	}
}

func TestDexFieldsScanned(t *testing.T) {
	var zb bytes.Buffer
	zw := zip.NewWriter(&zb)
	w, _ := zw.Create("classes.dex")
	w.Write(sampleDex())
	zw.Close()
	p := filepath.Join(t.TempDir(), "app.apk")
	if err := os.WriteFile(p, zb.Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(Config{})
	e.Run(context.Background(), []Target{{Name: "app.apk", Path: p}})
	fs, _, _ := e.Results()
	for _, f := range fs {
		if f.Value == dexTestSecret && f.Location.Source == "app.apk!classes.dex#fields" && f.Context.Key == "API_KEY" {
			return
		}
	}
	for _, f := range fs {
		t.Logf("%s %s key=%q src=%s", f.Detector, f.Kind, f.Context.Key, f.Location.Source)
	}
	t.Fatal("API_KEY from classes.dex#fields not reported")
}
