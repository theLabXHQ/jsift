package cli

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"sort"
	"strings"
)

// A page bundle is what a browser extension captures from a live page: the
// rendered HTML, the scripts it loaded, its localStorage/sessionStorage,
// its cookies, and the network requests it made. Each of these is a place a
// secret can sit that a plain file scan never sees. PageTargets turns one
// bundle (or an array of them) into the same Targets the rest of the engine
// scans, so every surface runs through the right parser (JS, HTML, JSON,
// key=value) with its origin preserved in the finding's name.
//
// The format is lenient: unknown fields are ignored, scripts may be a string
// or {url, content}, storage may be {local, session} or flat, cookies may be
// a map or a "a=b; c=d" header string.
type pageBundle struct {
	URL            string            `json:"url"`
	HTML           string            `json:"html"`
	Content        string            `json:"content"`
	Scripts        []json.RawMessage `json:"scripts"`
	Storage        json.RawMessage   `json:"storage"`
	LocalStorage   map[string]string `json:"localStorage"`
	SessionStorage map[string]string `json:"sessionStorage"`
	Cookies        json.RawMessage   `json:"cookies"`
	Cookie         string            `json:"cookie"`
	Requests       []pageRequest     `json:"requests"`
}

type pageScript struct {
	URL     string `json:"url"`
	Src     string `json:"src"`
	Content string `json:"content"`
	Body    string `json:"body"`
	Text    string `json:"text"`
}

type pageRequest struct {
	URL      string            `json:"url"`
	Method   string            `json:"method"`
	Headers  map[string]string `json:"headers"`
	Body     string            `json:"body"`
	PostData string            `json:"postData"`
	Response struct {
		Headers map[string]string `json:"headers"`
		Body    string            `json:"body"`
		Content string            `json:"content"`
	} `json:"response"`
}

// PageTargets reads a page-bundle JSON file and returns one Target per
// surface it contains.
func PageTargets(path string) ([]Target, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	ts, err := PageTargetsFromBytes(b)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return ts, nil
}

// PageTargetsFromBytes parses a page bundle (one object or an array) already
// in memory. Used by the file reader and by the in-browser (wasm) entry.
func PageTargetsFromBytes(b []byte) ([]Target, error) {
	var many []pageBundle
	if err := json.Unmarshal(b, &many); err != nil {
		var one pageBundle
		if err2 := json.Unmarshal(b, &one); err2 != nil {
			return nil, fmt.Errorf("not a page bundle: %w", err)
		}
		many = []pageBundle{one}
	}
	var out []Target
	for _, p := range many {
		out = append(out, p.targets()...)
	}
	return out, nil
}

func (p pageBundle) targets() []Target {
	origin := p.URL
	if origin == "" {
		origin = "page"
	}
	var out []Target
	if html := firstNonEmpty(p.HTML, p.Content); html != "" {
		out = append(out, Target{Name: origin, URL: p.URL, Data: []byte(html), HasData: true, Page: true})
	}
	for i, raw := range p.Scripts {
		name, content := scriptOf(raw, origin, i)
		if content == "" {
			continue
		}
		out = append(out, Target{Name: name, URL: scriptURL(raw), Data: []byte(content), HasData: true})
	}
	// localStorage / sessionStorage: {local, session} or top-level maps.
	stores := map[string]map[string]string{}
	if len(p.Storage) > 0 {
		var nested map[string]map[string]string
		if err := json.Unmarshal(p.Storage, &nested); err == nil {
			for k, v := range nested {
				stores[k] = v
			}
		} else {
			var flat map[string]string
			if err := json.Unmarshal(p.Storage, &flat); err == nil {
				stores["local"] = flat
			}
		}
	}
	if p.LocalStorage != nil {
		stores["local"] = merge(stores["local"], p.LocalStorage)
	}
	if p.SessionStorage != nil {
		stores["session"] = merge(stores["session"], p.SessionStorage)
	}
	for _, name := range sortedKeys(stores) {
		if t, ok := kvTarget(origin+" "+name+"Storage.json", p.URL, stores[name]); ok {
			out = append(out, t)
		}
	}
	// cookies: a map, or a "a=b; c=d" header string.
	cookies := parseCookies(p.Cookies, p.Cookie)
	if t, ok := kvTarget(origin+" cookies.json", p.URL, cookies); ok {
		out = append(out, t)
	}
	for i, r := range p.Requests {
		doc := r.document()
		if strings.TrimSpace(doc) == "" {
			continue
		}
		name := r.URL
		if name == "" {
			name = fmt.Sprintf("%s request %d", origin, i)
		}
		out = append(out, Target{Name: name + " (request)", URL: r.URL, Data: []byte(doc), HasData: true})
	}
	return out
}

// scriptOf accepts a script that is either a bare string or {url, content}.
func scriptOf(raw json.RawMessage, origin string, i int) (name, content string) {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return fmt.Sprintf("%s script %d.js", origin, i), s
	}
	var ps pageScript
	if json.Unmarshal(raw, &ps) == nil {
		content = firstNonEmpty(ps.Content, ps.Body, ps.Text)
		name = firstNonEmpty(ps.URL, ps.Src)
		if name == "" {
			name = fmt.Sprintf("%s script %d.js", origin, i)
		}
		return name, content
	}
	return "", ""
}

func scriptURL(raw json.RawMessage) string {
	var ps pageScript
	json.Unmarshal(raw, &ps)
	return firstNonEmpty(ps.URL, ps.Src)
}

// document renders a captured request as an HTTP-shaped text blob: the
// request line, headers, decoded query parameters, the body, then the
// response headers and body. Header lines are key: value pairs and the
// decoded query is key=value, so the key name gates detectors; a JSON body
// is picked up by the JSON-in-text pass.
func (r pageRequest) document() string {
	var b strings.Builder
	method := r.Method
	if method == "" {
		method = "GET"
	}
	fmt.Fprintf(&b, "%s %s\n", method, r.URL)
	writeHeaders(&b, r.Headers)
	if u, err := url.Parse(r.URL); err == nil {
		for _, k := range sortedQueryKeys(u.Query()) {
			for _, v := range u.Query()[k] {
				fmt.Fprintf(&b, "%s=%s\n", k, v)
			}
		}
	}
	if body := firstNonEmpty(r.Body, r.PostData); body != "" {
		b.WriteString("\n")
		b.WriteString(body)
		b.WriteString("\n")
	}
	writeHeaders(&b, r.Response.Headers)
	if rb := firstNonEmpty(r.Response.Body, r.Response.Content); rb != "" {
		b.WriteString("\n")
		b.WriteString(rb)
		b.WriteString("\n")
	}
	return b.String()
}

func writeHeaders(b *strings.Builder, h map[string]string) {
	for _, k := range sortedKeysStr(h) {
		fmt.Fprintf(b, "%s: %s\n", k, h[k])
	}
}

// kvTarget renders a key/value map as a JSON object scanned as a .json file,
// so every key name gates detectors and JSON-valued entries are re-walked.
func kvTarget(name, origin string, m map[string]string) (Target, bool) {
	if len(m) == 0 {
		return Target{}, false
	}
	data, err := json.MarshalIndent(m, "", " ")
	if err != nil {
		return Target{}, false
	}
	return Target{Name: name, URL: origin, Data: data, HasData: true}, true
}

func parseCookies(raw json.RawMessage, header string) map[string]string {
	out := map[string]string{}
	if len(raw) > 0 {
		var s string
		if json.Unmarshal(raw, &s) == nil {
			header += "; " + s
		}
		var m map[string]string
		if json.Unmarshal(raw, &m) == nil {
			for k, v := range m {
				out[k] = v
			}
		} else {
			// cookies as [{name, value}, ...]
			var arr []struct {
				Name  string `json:"name"`
				Value string `json:"value"`
			}
			if json.Unmarshal(raw, &arr) == nil {
				for _, c := range arr {
					if c.Name != "" {
						out[c.Name] = c.Value
					}
				}
			}
		}
	}
	for _, part := range strings.Split(header, ";") {
		if i := strings.IndexByte(part, '='); i > 0 {
			out[strings.TrimSpace(part[:i])] = strings.TrimSpace(part[i+1:])
		}
	}
	return out
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

func merge(a, b map[string]string) map[string]string {
	if a == nil {
		a = map[string]string{}
	}
	for k, v := range b {
		a[k] = v
	}
	return a
}

func sortedKeys(m map[string]map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedKeysStr(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func sortedQueryKeys(v url.Values) []string {
	out := make([]string, 0, len(v))
	for k := range v {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
