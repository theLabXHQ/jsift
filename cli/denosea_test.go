package cli

import (
	"bytes"
	"encoding/binary"
	"strconv"
	"testing"
)

func u64le(n int) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint64(b, uint64(n))
	return b
}

// fakeDeno lays out a non-ELF Deno executable: runtime bytes, the doubled
// marker, metadata, other fields, the VFS tree and the files' bytes.
func fakeDeno() []byte {
	src := `const cfg = { apiSecret: "q8Zt3xVb7Lm2Np4Rs6Tu9Wy1Ac5De0Fg" };`
	dep := `module.exports = { token: "Zq7Lm2Np4Rs6Tu9Wy1Ac5De0FgXv3Bk8" };`
	files := src + dep
	tree := `[{"Dir":{"n":"app","e":[{"File":{"n":"main.ts","o":[0,` + itoa(len(src)) + `]}}]}},` +
		`{"Dir":{"n":"node_modules","e":[{"File":{"n":"dep.js","o":[` + itoa(len(src)) + `,` + itoa(len(dep)) + `]}}]}}]`
	meta := `{"argv":[],"env_vars_from_env_file":{"PAYMENT_KEY":"Vt7Qp2Lm9Xz4Kd8Rs1Bw6Nh3Jc5Gf0Ya"}}`
	var b []byte
	b = append(b, "MZ"...)
	b = append(b, bytes.Repeat([]byte{0x90}, 4096)...)
	b = append(b, denoMarker...)
	b = append(b, u64le(len(meta))...)
	b = append(b, meta...)
	b = append(b, make([]byte, 20)...)
	b = append(b, u64le(len(tree))...)
	b = append(b, tree...)
	b = append(b, u64le(len(files))...)
	b = append(b, files...)
	return append(b, "d3n0l4nd"...)
}

func itoa(n int) string { return strconv.Itoa(n) }

func TestDenoScanned(t *testing.T) {
	b := fakeDeno()
	e := NewEngine(Config{})
	if !e.scanDeno("app", bytes.NewReader(b), int64(len(b))) {
		t.Fatal("not read as Deno")
	}
	fs, _, _ := e.Results()
	got := map[string]string{}
	for _, f := range fs {
		got[f.Value] = f.Location.Source
	}
	if got["Vt7Qp2Lm9Xz4Kd8Rs1Bw6Nh3Jc5Gf0Ya"] != "app#deno/metadata.json" {
		t.Errorf("baked --env-file value: %v", got)
	}
	if got["q8Zt3xVb7Lm2Np4Rs6Tu9Wy1Ac5De0Fg"] != "app#deno/app/main.ts" {
		t.Errorf("embedded source: %v", got)
	}
	if _, ok := got["Zq7Lm2Np4Rs6Tu9Wy1Ac5De0FgXv3Bk8"]; ok {
		t.Errorf("node_modules scanned without --node-modules: %v", got)
	}
	if e.scanDeno("x", bytes.NewReader([]byte("MZ plain")), 8) {
		t.Error("a plain executable read as Deno")
	}
}
