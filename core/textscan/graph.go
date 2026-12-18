package textscan

import (
	"encoding/base64"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
)

// Index-referenced serializations store keys and values as separate array
// elements linked by index: devalue (Nuxt __NUXT_DATA__, SvelteKit
// __data.json) and turbo-stream (Remix single fetch, React Router 7 .data).
// Walking them as plain JSON loses every key. Dereference rebuilds the
// object graph so the usual walk sees key: value again.

// Dereference returns the rebuilt document as JSON when text is a devalue
// or turbo-stream payload.
func Dereference(text string) (string, bool) {
	t := strings.TrimSpace(text)
	if len(t) < 4 {
		return "", false
	}
	if t[0] == '{' {
		return derefNested(t) // SvelteKit __data.json: {"nodes":[{"data":[...devalue...]}]}
	}
	if t[0] != '[' {
		return "", false
	}
	// turbo-stream sends a JSON array on the first line, promise rows after
	if i := strings.IndexByte(t, '\n'); i > 0 {
		t = t[:i]
	}
	var arr []any
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	if dec.Decode(&arr) != nil || len(arr) < 2 {
		return "", false
	}
	root, ok := arr[0].(map[string]any)
	if !ok || len(root) == 0 {
		return "", false
	}
	var g graph
	g.arr = arr
	switch {
	case allKeys(root, turboKey):
		g.turbo = true
	case allValues(root, func(v any) bool { n, ok := index(v); return ok && n > 0 && n < len(arr) }):
	default:
		return "", false
	}
	out := g.resolve(0, 0)
	b, err := json.Marshal(out)
	if err != nil {
		return "", false
	}
	return string(b), true
}

var turboKey = regexp.MustCompile(`^_\d+$`)

type graph struct {
	arr   []any
	turbo bool
	seen  int
}

func index(v any) (int, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	i, err := strconv.Atoi(string(n))
	return i, err == nil
}

func allKeys(m map[string]any, re *regexp.Regexp) bool {
	for k := range m {
		if !re.MatchString(k) {
			return false
		}
	}
	return true
}

func allValues(m map[string]any, ok func(any) bool) bool {
	for _, v := range m {
		if !ok(v) {
			return false
		}
	}
	return true
}

// resolve follows index i into the array, building nested values. Depth
// and a node budget guard against cycles and huge payloads.
func (g *graph) resolve(i, depth int) any {
	g.seen++
	if i < 0 || i >= len(g.arr) || depth > 64 || g.seen > 200000 {
		return nil
	}
	switch v := g.arr[i].(type) {
	case map[string]any:
		out := map[string]any{}
		for k, ref := range v {
			key := k
			if g.turbo {
				ki, err := strconv.Atoi(strings.TrimPrefix(k, "_"))
				if err != nil || ki < 0 || ki >= len(g.arr) {
					continue
				}
				s, ok := g.arr[ki].(string)
				if !ok {
					continue
				}
				key = s
			}
			if n, ok := index(ref); ok {
				out[key] = g.resolve(n, depth+1)
			}
		}
		return out
	case []any:
		// devalue typed values: ["Date", i], ["Set", i...], ["Reactive", i]
		if len(v) > 0 {
			if _, ok := v[0].(string); ok {
				if len(v) == 2 {
					if n, ok := index(v[1]); ok {
						return g.resolve(n, depth+1)
					}
				}
				return nil
			}
		}
		out := make([]any, 0, len(v))
		for _, ref := range v {
			if n, ok := index(ref); ok {
				out = append(out, g.resolve(n, depth+1))
			}
		}
		return out
	default:
		return v
	}
}

// FlightRows joins the chunks of a Next.js App Router payload
// (self.__next_f.push([1,"..."]) and base64 [3,"..."]) in document order
// and splits the React Flight stream into row payloads. A chunk boundary
// can fall inside a string, so rows are only read from the joined stream.
func FlightRows(scripts []string) []string {
	var stream strings.Builder
	for _, body := range scripts {
		for _, m := range flightPush.FindAllStringSubmatch(body, -1) {
			var s string
			if json.Unmarshal([]byte(m[2]), &s) != nil {
				continue
			}
			if m[1] == "3" {
				b, err := base64.StdEncoding.DecodeString(s)
				if err != nil {
					continue
				}
				s = string(b)
			}
			stream.WriteString(s)
		}
	}
	return splitFlight(stream.String())
}

var flightPush = regexp.MustCompile(`__next_f\.push\(\[\s*([13])\s*,\s*("(?:[^"\\]|\\.)*")\s*\]\)`)

// splitFlight reads rows "<hex id>:<payload>\n"; a T row is
// "<hex id>:T<hex length>,<text>" with no terminator.
func splitFlight(s string) []string {
	var out []string
	for len(s) > 0 {
		c := strings.IndexByte(s, ':')
		if c <= 0 || c > 8 || !isHex(s[:c]) {
			// not a row: keep the rest as one payload
			out = append(out, s)
			break
		}
		s = s[c+1:]
		if len(s) > 0 && s[0] == 'T' {
			comma := strings.IndexByte(s, ',')
			if comma > 1 {
				if n, err := strconv.ParseInt(s[1:comma], 16, 64); err == nil {
					body := s[comma+1:]
					if int(n) <= len(body) {
						out = append(out, body[:n])
						s = body[n:]
						continue
					}
				}
			}
		}
		nl := strings.IndexByte(s, '\n')
		if nl < 0 {
			out = append(out, unflight(s))
			break
		}
		out = append(out, unflight(s[:nl]))
		s = s[nl+1:]
	}
	return out
}

// unflight strips a row tag (I, HL, E) so the JSON body remains.
func unflight(p string) string {
	for _, tag := range []string{"HL", "I", "E", "D", "W"} {
		if strings.HasPrefix(p, tag) && len(p) > len(tag) && (p[len(tag)] == '[' || p[len(tag)] == '{') {
			return p[len(tag):]
		}
	}
	return p
}

func isHex(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if !(s[i] >= '0' && s[i] <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return s != ""
}

// derefNested finds devalue arrays inside an object document and replaces
// each with its rebuilt value.
func derefNested(t string) (string, bool) {
	if len(t) > 8<<20 || !strings.Contains(t, `"data"`) {
		return "", false
	}
	var doc any
	dec := json.NewDecoder(strings.NewReader(t))
	dec.UseNumber()
	if dec.Decode(&doc) != nil {
		return "", false
	}
	changed := false
	var walk func(v any, depth int) any
	walk = func(v any, depth int) any {
		if depth > 16 {
			return v
		}
		switch x := v.(type) {
		case map[string]any:
			for k, c := range x {
				x[k] = walk(c, depth+1)
			}
		case []any:
			if b, err := json.Marshal(x); err == nil && len(x) >= 2 {
				if d, ok := Dereference(string(b)); ok {
					var r any
					if json.Unmarshal([]byte(d), &r) == nil {
						changed = true
						return r
					}
				}
			}
			for i, c := range x {
				x[i] = walk(c, depth+1)
			}
		}
		return v
	}
	doc = walk(doc, 0)
	if !changed {
		return "", false
	}
	b, err := json.Marshal(doc)
	return string(b), err == nil
}
