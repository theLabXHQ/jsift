package cli

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// p12Head: the DER prologue of a PKCS#12 bundle (SEQUENCE, long length,
// version 3, the AuthenticatedSafe SEQUENCE), then filler.
func p12Head(n int) []byte {
	b := []byte{0x30, 0x82, 0x09, 0xe7, 0x02, 0x01, 0x03, 0x30, 0x82, 0x09, 0x95, 0x06}
	return append(b, bytes.Repeat([]byte{0x41, 0x00, 0xff, 0x7f}, n)...)
}

func TestIsKeystore(t *testing.T) {
	jks := append([]byte{0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 2}, bytes.Repeat([]byte{1, 2, 3, 4}, 64)...)
	jceks := append([]byte{0xce, 0xce, 0xce, 0xce, 0, 0, 0, 1}, bytes.Repeat([]byte{1, 2, 3, 4}, 64)...)
	for _, c := range []struct {
		name string
		body []byte
		want bool
	}{
		{"pkcs12", p12Head(64), true},
		{"jks", jks, true},
		{"jceks", jceks, true},
		{"short", p12Head(20)[:40], false},
		{"der but not a keystore", append([]byte{0x30, 0x82, 0x01, 0x22, 0x30, 0x0d, 0x06, 0x09}, bytes.Repeat([]byte{7}, 200)...), false},
		{"jks magic, wrong version", append([]byte{0xfe, 0xed, 0xfe, 0xed, 0, 0, 0, 9}, bytes.Repeat([]byte{1}, 200)...), false},
		{"text", []byte(strings.Repeat("const a = 1;\n", 40)), false},
	} {
		if got := isKeystore(c.body); got != c.want {
			t.Errorf("isKeystore(%s) = %v, want %v", c.name, got, c.want)
		}
	}
}

func TestKeystoreB64Head(t *testing.T) {
	b := keystoreB64(bytes.Repeat([]byte{0x41}, 1<<20))
	if len(b) > 4200 {
		t.Fatalf("base64 of a 1 MiB keystore is %d bytes, want the head only", len(b))
	}
	if !strings.HasPrefix(b, "QUFB") {
		t.Fatalf("base64 starts %q", b[:8])
	}
}

// A keystore on disk is reported, even though a strings pass over it
// finds nothing: the detectors see its base64.
func TestRawKeystoreFileReported(t *testing.T) {
	p := filepath.Join(t.TempDir(), "keystore.p12")
	if err := os.WriteFile(p, p12Head(512), 0o600); err != nil {
		t.Fatal(err)
	}
	e := NewEngine(Config{})
	e.Run(context.Background(), []Target{{Name: "keystore.p12", Path: p}})
	fs, _, _ := e.Results()
	for _, f := range fs {
		if f.Detector == "java-keystore-blob" && f.Location.Source == "keystore.p12#keystore.b64" {
			return
		}
	}
	for _, f := range fs {
		t.Logf("%s %s src=%s", f.Detector, f.Kind, f.Location.Source)
	}
	t.Fatal("keystore.p12 not reported")
}
