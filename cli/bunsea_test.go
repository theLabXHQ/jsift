package cli

import (
	"bytes"
	"context"
	"encoding/binary"
	"os"
	"path/filepath"
	"testing"
)

// fakeBun lays out a Bun executable the way StandaloneModuleGraph.zig
// writes it: runtime bytes, payload (strings, module table), offsets
// record, trailer, then section headers.
func fakeBun(stride int, mods [][2]string) []byte {
	var payload []byte
	type ptr struct{ off, n uint32 }
	var ptrs [][2]ptr
	for _, m := range mods {
		a := ptr{uint32(len(payload)), uint32(len(m[1]))}
		payload = append(payload, m[1]...)
		b := ptr{uint32(len(payload)), uint32(len(m[0]))}
		payload = append(payload, m[0]...)
		ptrs = append(ptrs, [2]ptr{b, a})
	}
	modOff := len(payload)
	for _, p := range ptrs {
		rec := make([]byte, stride)
		binary.LittleEndian.PutUint32(rec[0:], p[0].off)
		binary.LittleEndian.PutUint32(rec[4:], p[0].n)
		binary.LittleEndian.PutUint32(rec[8:], p[1].off)
		binary.LittleEndian.PutUint32(rec[12:], p[1].n)
		payload = append(payload, rec...)
	}
	off := make([]byte, 32)
	binary.LittleEndian.PutUint64(off[0:], uint64(len(payload)))
	binary.LittleEndian.PutUint32(off[8:], uint32(modOff))
	binary.LittleEndian.PutUint32(off[12:], uint32(len(payload)-modOff))
	out := append([]byte("\x7fELF"), bytes.Repeat([]byte{0}, 4096)...)
	out = append(out, payload...)
	out = append(out, off...)
	out = append(out, bunTrailer...)
	return append(out, bytes.Repeat([]byte{1}, 2048)...)
}

func TestBunModules(t *testing.T) {
	for _, stride := range []int{52, 36} {
		b := fakeBun(stride, [][2]string{
			{"/$bunfs/root/app", `var cfg={apiSecret:"q8Zt3xVb7Lm2Np4Rs6Tu9Wy1Ac5De0Fg"};`},
			{"/$bunfs/root/settings-x1.json", `{"db_password":"Tr0ub4dor-horse-91x"}`},
		})
		mods, ok := bunModules(bytes.NewReader(b), int64(len(b)))
		if !ok || len(mods) != 2 || mods[0].name != "/$bunfs/root/app" || !bytes.Contains(mods[1].contents, []byte("db_password")) {
			t.Fatalf("stride %d: got %v %+v", stride, ok, mods)
		}
	}
	if _, ok := bunModules(bytes.NewReader([]byte("\x7fELF plain binary")), 17); ok {
		t.Fatal("a plain binary read as Bun")
	}
}

func TestBunFileScanned(t *testing.T) {
	p := filepath.Join(t.TempDir(), "app")
	// a runtime above the 1 MB floor in front, as in a real one
	b := append(append([]byte("\x7fELF"), bytes.Repeat([]byte{2}, 1<<20)...), fakeBun(52, [][2]string{{"/$bunfs/root/app", `var cfg={apiSecret:"q8Zt3xVb7Lm2Np4Rs6Tu9Wy1Ac5De0Fg"};`}})...)
	if err := os.WriteFile(p, b, 0o755); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(Config{MaxSize: 1024})
	e.Run(context.Background(), []Target{{Name: "app", Path: p}})
	fs, _, _ := e.Results()
	found := false
	for _, f := range fs {
		if f.Value == "q8Zt3xVb7Lm2Np4Rs6Tu9Wy1Ac5De0Fg" && f.Location.Source == "app#bun/root/app.js" {
			found = true
		}
	}
	if !found {
		t.Fatalf("Bun module secret not found under --max-size: %+v", fs)
	}
}
