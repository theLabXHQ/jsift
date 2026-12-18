package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"hash/crc32"
	"strings"
	"testing"
	"unicode/utf16"

	"github.com/klauspost/compress/zstd"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// The 7z and RAR fixtures are built here from the format specifications
// (7zFormat.txt, RAR 4 technote, RAR 5 archive format): no writer exists
// in Go and no fixture bytes are checked in. Keys come from testKey().

func xzOf(t *testing.T, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := xz.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	w.Write(b)
	w.Close()
	return buf.Bytes()
}

func zstdOf(t *testing.T, b []byte) []byte {
	t.Helper()
	w, err := zstd.NewWriter(nil, zstd.WithEncoderConcurrency(1))
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	return w.EncodeAll(b, nil)
}

// ---- 7z

type szFolder struct {
	files  [][2]string // name, content
	coder  string      // "copy", "lzma2" or "aes"
	packed []byte      // set by build
}

func szNum(v uint64) []byte {
	if v < 0x80 {
		return []byte{byte(v)}
	}
	b := make([]byte, 9)
	b[0] = 0xff
	binary.LittleEndian.PutUint64(b[1:], v)
	return b
}

func build7z(t *testing.T, folders ...szFolder) []byte {
	t.Helper()
	var pack bytes.Buffer
	var h []byte
	add := func(b ...byte) { h = append(h, b...) }
	for i := range folders {
		var raw []byte
		for _, f := range folders[i].files {
			raw = append(raw, f[1]...)
		}
		switch folders[i].coder {
		case "lzma2":
			var buf bytes.Buffer
			w, err := lzma.Writer2Config{DictCap: 1 << 20}.NewWriter2(&buf)
			if err != nil {
				t.Fatal(err)
			}
			w.Write(raw)
			w.Close()
			folders[i].packed = buf.Bytes()
		default: // copy; aes holds "ciphertext" the reader must never decrypt
			folders[i].packed = raw
		}
		pack.Write(folders[i].packed)
	}
	add(0x01, 0x04)
	add(0x06)
	add(szNum(0)...)
	add(szNum(uint64(len(folders)))...)
	add(0x09)
	for _, f := range folders {
		add(szNum(uint64(len(f.packed)))...)
	}
	add(0x00)
	add(0x07, 0x0b)
	add(szNum(uint64(len(folders)))...)
	add(0x00)
	for _, f := range folders {
		add(0x01) // one coder
		switch f.coder {
		case "copy":
			add(0x01, 0x00)
		case "lzma2":
			add(0x21, 0x21, 0x01, 40) // dictionary 4 GiB declared: must be clamped, not allocated
		case "aes":
			add(0x24, 0x06, 0xf1, 0x07, 0x01, 18, 0x40|19, 0x0f)
			add(make([]byte, 16)...)
		}
	}
	add(0x0c)
	for _, f := range folders {
		n := 0
		for _, x := range f.files {
			n += len(x[1])
		}
		add(szNum(uint64(n))...)
	}
	add(0x00)
	add(0x08, 0x0d)
	for _, f := range folders {
		add(szNum(uint64(len(f.files)))...)
	}
	add(0x09)
	for _, f := range folders {
		for _, x := range f.files[:len(f.files)-1] {
			add(szNum(uint64(len(x[1])))...)
		}
	}
	add(0x00, 0x00)
	var names []byte
	nfiles := 0
	names = append(names, 0x00) // not external
	for _, f := range folders {
		for _, x := range f.files {
			nfiles++
			for _, u := range utf16.Encode([]rune(x[0])) {
				names = binary.LittleEndian.AppendUint16(names, u)
			}
			names = append(names, 0, 0)
		}
	}
	add(0x05)
	add(szNum(uint64(nfiles))...)
	add(0x11)
	add(szNum(uint64(len(names)))...)
	add(names...)
	add(0x00, 0x00)

	start := make([]byte, 20)
	binary.LittleEndian.PutUint64(start, uint64(pack.Len()))
	binary.LittleEndian.PutUint64(start[8:], uint64(len(h)))
	binary.LittleEndian.PutUint32(start[16:], crc32.ChecksumIEEE(h))
	out := append([]byte("7z\xbc\xaf\x27\x1c\x00\x04"), binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(start))...)
	out = append(out, start...)
	out = append(out, pack.Bytes()...)
	return append(out, h...)
}

// ---- RAR 4 (stored entries)

func rar4Block(typ byte, flags uint16, body []byte) []byte {
	b := []byte{0, 0, typ}
	b = binary.LittleEndian.AppendUint16(b, flags)
	b = binary.LittleEndian.AppendUint16(b, uint16(7+len(body)))
	b = append(b, body...)
	binary.LittleEndian.PutUint16(b, uint16(crc32.ChecksumIEEE(b[2:])))
	return b
}

func buildRar4(files [][2]string, encrypted map[string]bool) []byte {
	out := []byte("Rar!\x1a\x07\x00")
	out = append(out, rar4Block(0x73, 0, make([]byte, 6))...)
	for _, f := range files {
		var h []byte
		h = binary.LittleEndian.AppendUint32(h, uint32(len(f[1]))) // packed
		h = binary.LittleEndian.AppendUint32(h, uint32(len(f[1]))) // unpacked
		h = append(h, 3)                                           // unix
		h = binary.LittleEndian.AppendUint32(h, crc32.ChecksumIEEE([]byte(f[1])))
		h = binary.LittleEndian.AppendUint32(h, 0) // dos time
		h = append(h, 29, 0x30)                    // version, stored
		h = binary.LittleEndian.AppendUint16(h, uint16(len(f[0])))
		h = binary.LittleEndian.AppendUint32(h, 0o100644)
		h = append(h, f[0]...)
		flags := uint16(0x8000)
		if encrypted[f[0]] {
			flags |= 0x04
		}
		out = append(out, rar4Block(0x74, flags, h)...)
		out = append(out, f[1]...)
	}
	return append(out, rar4Block(0x7b, 0x4000, nil)...)
}

// ---- RAR 5 (stored entries)

func rar5Vint(v uint64) []byte {
	var b []byte
	for v >= 0x80 {
		b = append(b, byte(v)|0x80)
		v >>= 7
	}
	return append(b, byte(v))
}

func rar5Block(body []byte) []byte {
	b := append(rar5Vint(uint64(len(body))), body...)
	return append(binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(b)), b...)
}

func buildRar5(files [][2]string, encrypted map[string]bool) []byte {
	out := []byte("Rar!\x1a\x07\x01\x00")
	out = append(out, rar5Block([]byte{1, 0, 0})...) // main header
	for _, f := range files {
		var extra []byte
		if encrypted[f[0]] {
			rec := append([]byte{1, 0, 0, 15}, make([]byte, 32)...) // crypt, v0, flags, kdf, salt, iv
			extra = append(rar5Vint(uint64(len(rec))), rec...)
		}
		flags := uint64(0x02)
		var b []byte
		if len(extra) > 0 {
			flags |= 0x01
		}
		b = append(b, rar5Vint(2)...)
		b = append(b, rar5Vint(flags)...)
		if len(extra) > 0 {
			b = append(b, rar5Vint(uint64(len(extra)))...)
		}
		b = append(b, rar5Vint(uint64(len(f[1])))...)
		b = append(b, rar5Vint(0x04)...) // file flags: CRC32
		b = append(b, rar5Vint(uint64(len(f[1])))...)
		b = append(b, rar5Vint(0o100644)...)
		b = binary.LittleEndian.AppendUint32(b, crc32.ChecksumIEEE([]byte(f[1])))
		b = append(b, rar5Vint(0)...) // stored
		b = append(b, rar5Vint(1)...) // unix
		b = append(b, rar5Vint(uint64(len(f[0])))...)
		b = append(b, f[0]...)
		b = append(b, extra...)
		out = append(out, rar5Block(b)...)
		out = append(out, f[1]...)
	}
	return append(out, rar5Block([]byte{5, 0, 0})...)
}

// ---- scanning

func scanArchiveSources(t *testing.T, name string, data []byte) (sources []string, notes string) {
	t.Helper()
	e := NewEngine(Config{Scan: scan.Options{Intel: true, KeepDropped: true}})
	e.Run(context.Background(), []Target{{Name: name, Data: data, HasData: true}})
	fs, _, sum := e.Results()
	for _, f := range fs {
		if f.Detector == "stripe-secret-key" {
			sources = append(sources, f.Location.Source)
		}
	}
	return sources, strings.Join(sum.Errors, "\n")
}

func wantSource(t *testing.T, name string, data []byte, want string) string {
	t.Helper()
	got, notes := scanArchiveSources(t, name, data)
	for _, s := range got {
		if s == want {
			return notes
		}
	}
	t.Errorf("%s: no finding at %q; got %q; notes:\n%s", name, want, got, notes)
	return notes
}

func TestXzZstdStreams(t *testing.T) {
	env := "STRIPE_SECRET_KEY=" + testKey() + "\n"
	tarball := tarOf(t, [2]string{"app/.env", env})
	wantSource(t, "config.env.xz", xzOf(t, []byte(env)), "config.env.xz!config.env")
	wantSource(t, "config.env.zst", zstdOf(t, []byte(env)), "config.env.zst!config.env")
	wantSource(t, "src.tar.xz", xzOf(t, tarball), "src.tar.xz!app/.env")
	wantSource(t, "src.txz", xzOf(t, tarball), "src.txz!app/.env")
	wantSource(t, "src.tar.zst", zstdOf(t, tarball), "src.tar.zst!app/.env")
	wantSource(t, "src.tzst", zstdOf(t, tarball), "src.tzst!app/.env")
	// sniffed by magic bytes, no extension
	wantSource(t, "blob1", xzOf(t, tarball), "blob1!app/.env")
	wantSource(t, "blob2", zstdOf(t, tarball), "blob2!app/.env")
}

func TestZstdImageTar(t *testing.T) {
	l1, l2, cfg, _, _ := imageFixture(t)
	man, _ := json.Marshal([]map[string]any{{"Config": "cfg.json", "RepoTags": []string{"shop/api:1.2"}, "Layers": []string{"a/layer.tar", "b/layer.tar"}}})
	img := tarOf(t, [2]string{"manifest.json", string(man)}, [2]string{"cfg.json", string(cfg)}, [2]string{"a/layer.tar", string(l1)}, [2]string{"b/layer.tar", string(l2)})
	for name, data := range map[string][]byte{"api.tar.zst": zstdOf(t, img), "api.tar.xz": xzOf(t, img)} {
		got := strings.Join(scanImageTar(t, name, data), "\n")
		if want := name + "(shop/api:1.2)@layer1:/app/.env layer=1 deleted=2"; !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestXzZstdBomb(t *testing.T) {
	old := archiveStreamLimit
	archiveStreamLimit = 1 << 20
	defer func() { archiveStreamLimit = old }()
	env := "STRIPE_SECRET_KEY=" + testKey() + "\n"
	bomb := append(make([]byte, 4<<20), env...) // 4 MiB of zeros, then the key
	for name, data := range map[string][]byte{"bomb.env.xz": xzOf(t, bomb), "bomb.env.zst": zstdOf(t, bomb)} {
		if len(data) > 64<<10 {
			t.Fatalf("%s: fixture not a bomb (%d bytes)", name, len(data))
		}
		got, notes := scanArchiveSources(t, name, data)
		if len(got) != 0 || !strings.Contains(notes, "past the 1 MiB limit") {
			t.Errorf("%s: findings %q, notes %q", name, got, notes)
		}
	}
	// a 7z whose solid block runs past the limit before the key
	sz := build7z(t, szFolder{coder: "lzma2", files: [][2]string{{"zeros.bin", string(make([]byte, 2<<20))}, {"late.env", env}}})
	got, notes := scanArchiveSources(t, "bomb.7z", sz)
	if len(got) != 0 || !strings.Contains(notes, "limit") {
		t.Errorf("bomb.7z: findings %q, notes %q", got, notes)
	}
}

func Test7z(t *testing.T) {
	env := "STRIPE_SECRET_KEY=" + testKey() + "\n"
	stored := build7z(t, szFolder{coder: "copy", files: [][2]string{{"conf/app.env", env}}})
	if !isArchive(stored) || fileKind("blob", stored) != "archive" {
		t.Fatal("7z not sniffed")
	}
	wantSource(t, "a.7z", stored, "a.7z!conf/app.env")

	// solid LZMA2 block: three entries in one stream
	solid := build7z(t, szFolder{coder: "lzma2", files: [][2]string{{"readme.txt", strings.Repeat("hello ", 500)}, {"x/.env", env}, {"z.txt", "bye"}}})
	wantSource(t, "solid.7z", solid, "solid.7z!x/.env")

	// a key inside a .zst inside a .7z
	nested := build7z(t, szFolder{coder: "copy", files: [][2]string{{"inner.zst", string(zstdOf(t, []byte(env)))}}})
	wantSource(t, "a.7z", nested, "a.7z!inner.zst!inner")

	// an encrypted folder is skipped with a note; the plain one is read
	enc := build7z(t,
		szFolder{coder: "aes", files: [][2]string{{"secret.env", string(make([]byte, 16))}}},
		szFolder{coder: "copy", files: [][2]string{{"plain.env", env}}})
	notes := wantSource(t, "enc.7z", enc, "enc.7z!plain.env")
	if !strings.Contains(notes, "enc.7z: 1 encrypted entries skipped (no password)") {
		t.Errorf("encrypted note missing: %q", notes)
	}
}

func TestRar(t *testing.T) {
	env := "STRIPE_SECRET_KEY=" + testKey() + "\n"
	files := [][2]string{{"locked.env", "ciphertext......"}, {"conf/app.env", env}}
	// one finding per key value, so the nested copy sits in its own archive
	nested := [][2]string{{"inner.zst", string(zstdOf(t, []byte(env)))}}
	for _, v := range []struct {
		name         string
		data, nested []byte
	}{
		{"v4.rar", buildRar4(files, map[string]bool{"locked.env": true}), buildRar4(nested, nil)},
		{"v5.rar", buildRar5(files, map[string]bool{"locked.env": true}), buildRar5(nested, nil)},
	} {
		if !isArchive(v.data) || fileKind("blob", v.data) != "archive" {
			t.Fatalf("%s not sniffed", v.name)
		}
		wantSource(t, v.name, v.nested, v.name+"!inner.zst!inner")
		notes := wantSource(t, v.name, v.data, v.name+"!conf/app.env")
		if !strings.Contains(notes, v.name+": 1 encrypted entries skipped (no password)") {
			t.Errorf("%s: encrypted note missing: %q", v.name, notes)
		}
	}
}

func TestClampDict(t *testing.T) {
	if d, err := clampDict(1<<32-1, 300); err != nil || d != lzma.MinDictCap {
		t.Fatalf("small stream: %d %v", d, err)
	}
	if d, err := clampDict(8<<20, 100<<20); err != nil || d != 8<<20 {
		t.Fatalf("normal: %d %v", d, err)
	}
	if _, err := clampDict(1<<30, 1<<31); err == nil {
		t.Fatal("1 GiB dictionary over a 2 GiB stream accepted")
	}
}

func TestArchiveTruncatedNewFormats(t *testing.T) {
	env := "STRIPE_SECRET_KEY=" + testKey() + "\n"
	for _, b := range [][]byte{
		build7z(t, szFolder{coder: "lzma2", files: [][2]string{{"a", env}, {"b", env}}}),
		buildRar4([][2]string{{"a", env}}, nil),
		buildRar5([][2]string{{"a", env}}, nil),
		xzOf(t, []byte(env)),
		zstdOf(t, []byte(env)),
	} {
		e := NewEngine(Config{})
		for i := 1; i < len(b); i += 7 {
			e.scanArchive("cut", b[:i], 0) // must not panic
		}
	}
}
