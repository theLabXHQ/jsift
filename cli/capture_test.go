package cli

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/theLabXHQ/jsift/core/scan"
)

// testKey builds a Stripe-shaped key at run time, so no key-like literal
// sits in the source.
func testKey() string {
	const a = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"
	b := make([]byte, 99)
	x := uint32(0x9e3779b9)
	for i := range b {
		x ^= x << 13
		x ^= x >> 17
		x ^= x << 5
		b[i] = a[int(x)%len(a)]
	}
	return "sk_" + "live_" + string(b)
}

func gz(s string) []byte {
	var buf bytes.Buffer
	w := gzip.NewWriter(&buf)
	w.Write([]byte(s))
	w.Close()
	return buf.Bytes()
}

func TestCaptureExports(t *testing.T) {
	key := testKey()
	js := `const stripe=require("stripe")("` + key + `");`
	plainResp := "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: " + itoa(len(js)) + "\r\n\r\n" + js
	gzBody := gz(js)
	gzResp := append([]byte("HTTP/1.1 200 OK\r\nContent-Type: text/javascript\r\nContent-Encoding: gzip\r\nContent-Length: "+itoa(len(gzBody))+"\r\n\r\n"), gzBody...)
	imgResp := "HTTP/1.1 200 OK\r\nContent-Type: image/png\r\n\r\n" + js

	dir := t.TempDir()
	burp := `<?xml version="1.0"?>
<!DOCTYPE items [<!ELEMENT items (item*)>]>
<items burpVersion="2025.1" exportTime="x">
  <item><url><![CDATA[https://app.example.test/static/main.js]]></url><mimetype>script</mimetype>
  <response base64="true"><![CDATA[` + base64.StdEncoding.EncodeToString(gzResp) + `]]></response></item>
  <item><url><![CDATA[https://app.example.test/logo.png]]></url><mimetype>PNG</mimetype>
  <response base64="true"><![CDATA[` + base64.StdEncoding.EncodeToString([]byte(imgResp)) + `]]></response></item>
</items>`
	zap := "==== 1 ==========\nGET https://app.example.test/app.js HTTP/1.1\r\nHost: app.example.test\r\n\r\n" + plainResp + "\n==== 2 ==========\nGET https://app.example.test/x.png HTTP/1.1\r\n\r\n" + imgResp + "\n"
	caido, _ := json.Marshal([]map[string]any{{
		"id":       "1",
		"request":  map[string]any{"host": "app.example.test", "port": 443, "path": "/bundle.js", "is_tls": true, "raw": base64.StdEncoding.EncodeToString([]byte("GET /bundle.js HTTP/1.1\r\n\r\n"))},
		"response": map[string]any{"raw": base64.StdEncoding.EncodeToString([]byte(plainResp))},
	}})
	cases := []struct{ name, file, body, kind, url string }{
		{"burp", "items.xml", burp, "burp", "https://app.example.test/static/main.js"},
		{"zap", "messages.txt", zap, "zap", "https://app.example.test/app.js"},
		{"caido", "history.json", string(caido), "caido", "https://app.example.test/bundle.js"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := filepath.Join(dir, c.file)
			if err := os.WriteFile(p, []byte(c.body), 0o600); err != nil {
				t.Fatal(err)
			}
			if k := sniffCapture(p); k != c.kind {
				t.Fatalf("sniff = %q, want %q", k, c.kind)
			}
			ts, err := Collect([]string{p}, nil, "", "", nil)
			if err != nil {
				t.Fatal(err)
			}
			if len(ts) != 1 || ts[0].URL != c.url {
				t.Fatalf("targets = %+v, want one script at %s", ts, c.url)
			}
			e := NewEngine(Config{Scan: scan.Options{Intel: true, KeepDropped: true}})
			e.Run(context.Background(), ts)
			fs, _, _ := e.Results()
			found := false
			for _, f := range fs {
				found = found || f.Value == key && f.Detector == "stripe-secret-key"
			}
			if !found {
				t.Fatalf("key not found in %s export: %+v", c.name, fs)
			}
		})
	}
}

func TestCaptureSniffLeavesOtherFiles(t *testing.T) {
	for _, s := range []string{`{"name":"x"}`, `<?xml version="1.0"?><config/>`, "plain text", `[{"response":"ok"}]`} {
		if k := captureKind([]byte(s)); k != "" {
			t.Errorf("captureKind(%q) = %q, want none", s, k)
		}
	}
}
