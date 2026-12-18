package cli

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
)

// Proxy exports: Burp Suite "Save items" XML, OWASP ZAP "Export messages"
// text, and Caido HTTP history JSON. Each yields the recorded scripts,
// pages and JSON responses, like a HAR: testers already hold logged-in
// proxy history, and some responses exist only behind the login.

// captureKind sniffs the start of a file: "har", "burp", "zap", "caido" or "".
func captureKind(head []byte) string {
	h := bytes.TrimLeft(head, " \t\r\n\xef\xbb\xbf")
	switch {
	case bytes.HasPrefix(h, []byte("<?xml")) || bytes.HasPrefix(h, []byte("<items")):
		if bytes.Contains(h, []byte("<items")) && bytes.Contains(h, []byte("burpVersion")) {
			return "burp"
		}
	case bytes.HasPrefix(h, []byte("==== ")) && bytes.Contains(h, []byte(" ====")):
		return "zap"
	case bytes.HasPrefix(h, []byte("{")) && bytes.Contains(h, []byte(`"log"`)) && bytes.Contains(h, []byte(`"entries"`)):
		return "har"
	case bytes.HasPrefix(h, []byte("[")) || bytes.HasPrefix(h, []byte("{")):
		if bytes.Contains(h, []byte(`"response"`)) && (bytes.Contains(h, []byte(`"raw"`)) || bytes.Contains(h, []byte(`"is_tls"`))) {
			return "caido"
		}
	}
	return ""
}

// sniffCapture reads the first bytes of path and names its export format.
func sniffCapture(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	head := make([]byte, 4096)
	n, _ := io.ReadFull(f, head)
	return captureKind(head[:n])
}

// readCapture reads any supported export.
func readCapture(path string) ([]Target, error) {
	switch sniffCapture(path) {
	case "burp":
		return readBurp(path)
	case "zap":
		return readZAP(path)
	case "caido":
		return readCaido(path)
	default:
		return readHAR(path)
	}
}

// rawTarget turns one recorded response into a target when it is a script,
// page or JSON. raw is the whole HTTP response (status line, headers, body).
func rawTarget(u string, raw []byte, hint string) (Target, bool) {
	ct, body := splitHTTPResponse(raw)
	if len(body) == 0 {
		return Target{}, false
	}
	mt := strings.ToLower(ct + " " + hint)
	isJS := strings.Contains(mt, "javascript") || strings.Contains(mt, "ecmascript") || strings.Contains(mt, "script") || looksLikeScriptURL(u)
	isHTML := strings.Contains(mt, "html")
	isJSON := strings.Contains(mt, "json")
	if !isJS && !isHTML && !isJSON {
		return Target{}, false
	}
	return Target{Name: u, URL: u, Data: body, HasData: true, Page: isHTML && !isJS}, true
}

// splitHTTPResponse returns the Content-Type and the decoded body of a raw
// HTTP/1.x response; a body without a status line is returned as is.
func splitHTTPResponse(raw []byte) (string, []byte) {
	if !bytes.HasPrefix(raw, []byte("HTTP/")) {
		return "", raw
	}
	resp, err := http.ReadResponse(bufio.NewReader(bytes.NewReader(raw)), nil)
	if err != nil {
		// a truncated or unusual capture: fall back to the bytes after the headers
		if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
			return "", raw[i+4:]
		}
		if i := bytes.Index(raw, []byte("\n\n")); i >= 0 {
			return "", raw[i+2:]
		}
		return "", nil
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, maxCaptureBody))
	if len(body) == 0 {
		// http.ReadResponse needs a length; captures often lack one
		if i := bytes.Index(raw, []byte("\r\n\r\n")); i >= 0 {
			body = raw[i+4:]
		}
	}
	switch strings.ToLower(resp.Header.Get("Content-Encoding")) {
	case "gzip":
		if zr, err := gzip.NewReader(bytes.NewReader(body)); err == nil {
			if d, err := io.ReadAll(io.LimitReader(zr, maxCaptureBody)); err == nil && len(d) > 0 {
				body = d
			}
		}
	case "deflate":
		if d, err := io.ReadAll(io.LimitReader(flate.NewReader(bytes.NewReader(body)), maxCaptureBody)); err == nil && len(d) > 0 {
			body = d
		}
	}
	return resp.Header.Get("Content-Type"), body
}

// maxCaptureBody bounds one decoded response.
const maxCaptureBody = 64 << 20

// ---- Burp Suite: <items burpVersion><item><url/><response base64="true"/></item></items>

type burpItem struct {
	URL      string `xml:"url"`
	MimeType string `xml:"mimetype"`
	Response struct {
		Base64 string `xml:"base64,attr"`
		Text   string `xml:",chardata"`
	} `xml:"response"`
}

func readBurp(path string) ([]Target, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	dec := xml.NewDecoder(f)
	dec.Strict = false
	var out []Target
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, fmt.Errorf("%s: Burp export: %w", path, err)
		}
		se, ok := tok.(xml.StartElement)
		if !ok || se.Name.Local != "item" {
			continue
		}
		var it burpItem
		if err := dec.DecodeElement(&it, &se); err != nil {
			return out, fmt.Errorf("%s: Burp export: %w", path, err)
		}
		raw := []byte(it.Response.Text)
		if it.Response.Base64 == "true" {
			d, err := base64.StdEncoding.DecodeString(strings.TrimSpace(it.Response.Text))
			if err != nil {
				continue
			}
			raw = d
		}
		if t, ok := rawTarget(it.URL, raw, it.MimeType); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

// ---- OWASP ZAP "Export messages to file": "==== N ==========" then the raw
// request and the raw response of each message.

func readZAP(path string) ([]Target, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var out []Target
	for _, msg := range splitZAP(b) {
		// the request comes first; the response starts at its status line
		i := bytes.Index(msg, []byte("\nHTTP/"))
		if i < 0 {
			continue
		}
		u := zapURL(msg[:i])
		if t, ok := rawTarget(u, bytes.TrimLeft(msg[i+1:], "\r\n"), ""); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func splitZAP(b []byte) [][]byte {
	var out [][]byte
	lines := bytes.SplitAfter(b, []byte("\n"))
	var cur []byte
	for _, l := range lines {
		t := bytes.TrimSpace(l)
		if bytes.HasPrefix(t, []byte("==== ")) && bytes.HasSuffix(t, []byte("==")) {
			if len(cur) > 0 {
				out = append(out, cur)
			}
			cur = nil
			continue
		}
		cur = append(cur, l...)
	}
	if len(cur) > 0 {
		out = append(out, cur)
	}
	return out
}

// zapURL: ZAP writes the request line with an absolute URL.
func zapURL(req []byte) string {
	line, _, _ := bytes.Cut(bytes.TrimLeft(req, "\r\n"), []byte("\n"))
	f := strings.Fields(string(line))
	if len(f) >= 2 {
		return f[1]
	}
	return ""
}

// ---- Caido HTTP history export: JSON objects with request host/port/path/
// is_tls and request.raw / response.raw (base64).

func readCaido(path string) ([]Target, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var items []map[string]any
	if err := json.Unmarshal(b, &items); err != nil {
		var one map[string]any
		if err2 := json.Unmarshal(b, &one); err2 != nil {
			return nil, fmt.Errorf("%s: Caido export: %w", path, err)
		}
		// {"requests":[...]} or a single entry
		for _, k := range []string{"requests", "items", "entries", "data"} {
			if a, ok := one[k].([]any); ok {
				for _, x := range a {
					if m, ok := x.(map[string]any); ok {
						items = append(items, m)
					}
				}
			}
		}
		if len(items) == 0 {
			items = []map[string]any{one}
		}
	}
	var out []Target
	for _, it := range items {
		req, _ := it["request"].(map[string]any)
		if req == nil {
			req = it
		}
		resp, _ := it["response"].(map[string]any)
		if resp == nil {
			continue
		}
		raw := caidoRaw(resp["raw"])
		if raw == nil {
			continue
		}
		if t, ok := rawTarget(caidoURL(req), raw, ""); ok {
			out = append(out, t)
		}
	}
	return out, nil
}

func caidoRaw(v any) []byte {
	s, ok := v.(string)
	if !ok || s == "" {
		return nil
	}
	if d, err := base64.StdEncoding.DecodeString(s); err == nil {
		return d
	}
	return []byte(s)
}

func caidoURL(req map[string]any) string {
	if u, ok := req["url"].(string); ok && u != "" {
		return u
	}
	host, _ := req["host"].(string)
	if host == "" {
		return ""
	}
	scheme := "http"
	if tls, _ := req["is_tls"].(bool); tls {
		scheme = "https"
	} else if tls, _ := req["isTls"].(bool); tls {
		scheme = "https"
	}
	port := ""
	switch p := req["port"].(type) {
	case float64:
		if !(scheme == "https" && p == 443 || scheme == "http" && p == 80) {
			port = ":" + strconv.Itoa(int(p))
		}
	}
	path, _ := req["path"].(string)
	if path == "" {
		path = "/"
	}
	if q, _ := req["query"].(string); q != "" {
		path += "?" + q
	}
	return scheme + "://" + host + port + path
}
