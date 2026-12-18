package main

// -contexts: the mutation self-check. Each detector example is re-embedded
// in eight realistic file contexts and run through the CLI engine, the same
// dispatch a scan of a directory gets (file kind by extension, the JS
// pipeline, the text pipeline, the HTML page reader, inline-ignore and
// merging). Every case is graded:
//
//	ok         found by its detector, Location.Exact, at the byte column of
//	           Want in the generated text (1-based, on the right line)
//	misplaced  found, but at another line/column or not Exact
//	wrongval   not found as Want, but its detector reported a value that
//	           contains Want or is contained in it (truncated / overlong)
//	dropped    found only among dropped findings (reason shown)
//	missing    not found
//
// Two embeddings are tried. "value" puts Want alone under the key the
// example assigns it to (`var cfg = {token: "X"}` -> token), so a key-gated
// detector keeps its key. If that is missing or dropped, "input" wraps the
// whole example source (keyword, call, sibling ID and all) as the value of
// the context instead; a case rescued that way counts as ok but is marked.
// A value-mode result that found the secret (ok, misplaced, wrongval) is
// kept even if input mode would grade better: a wrong column is a bug
// whichever embedding exposes it.
//
// It is a report, not a gate: it always exits 0.

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/cli"
	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
)

type grade int

// ordered worst to best: a better grade wins when two embeddings are tried
const (
	gMissing grade = iota
	gDropped
	gWrongVal
	gMisplaced
	gOK
)

var gradeName = [...]string{"missing", "dropped", "wrongval", "misplaced", "ok"}

// embedding is one generated file. sub is the byte offset of an inline
// <script> body inside text: findings there are reported relative to it.
type embedding struct {
	name string
	text string
	sub  int
}

// context builds a file around a key and a value. input is false for a
// context with no sensible way to carry a whole snippet (a URL query).
type ctxDef struct {
	id    string
	value func(key, v string) embedding
	input func(src string) (embedding, bool)
}

var contexts = []ctxDef{
	{
		id: "env",
		value: func(k, v string) embedding {
			return embedding{name: "app/.env", text: "# service settings\nAPP_NAME=web\n" + upperIdent(k) + "=" + envValue(v) + "\n"}
		},
		input: func(src string) (embedding, bool) {
			return embedding{name: "app/.env", text: "# service settings\nAPP_NAME=web\nSNIPPET=" + envValue(src) + "\n"}, true
		},
	},
	{
		id: "json",
		value: func(k, v string) embedding {
			return embedding{name: "app/config.json", text: "{\n  \"name\": \"web\",\n  " + jsonString(k) + ": " + jsonString(v) + "\n}\n"}
		},
		input: func(src string) (embedding, bool) {
			return embedding{name: "app/config.json", text: "{\n  \"name\": \"web\",\n  \"snippet\": " + jsonString(src) + "\n}\n"}, true
		},
	},
	{
		id: "yaml",
		value: func(k, v string) embedding {
			return embedding{name: "app/config.yaml", text: "name: web\nsettings:\n  " + yamlKey(k) + ": " + yamlValue(v) + "\n"}
		},
		input: func(src string) (embedding, bool) {
			return embedding{name: "app/config.yaml", text: "name: web\nsettings:\n  snippet: " + yamlValue(src) + "\n"}, true
		},
	},
	{
		id: "js",
		value: func(k, v string) embedding {
			return embedding{name: "app/config.js", text: "// service settings\nexport const " + ident(k) + " = " + cQuote(v) + ";\n"}
		},
		input: func(src string) (embedding, bool) {
			// the example is JS already: it goes in as code, not as a string
			return embedding{name: "app/config.js", text: "// service settings\n" + src + "\n"}, true
		},
	},
	{
		id: "go",
		value: func(k, v string) embedding {
			return embedding{name: "app/config.go", text: "package config\n\nconst " + ident(k) + " = " + strconv.Quote(v) + "\n"}
		},
		input: func(src string) (embedding, bool) {
			return embedding{name: "app/config.go", text: "package config\n\nconst snippet = " + strconv.Quote(src) + "\n"}, true
		},
	},
	{
		id: "python",
		value: func(k, v string) embedding {
			return embedding{name: "app/settings.py", text: "import os\n\n" + upperIdent(k) + " = " + cQuote(v) + "\n"}
		},
		input: func(src string) (embedding, bool) {
			return embedding{name: "app/settings.py", text: "import os\n\nSNIPPET = " + cQuote(src) + "\n"}, true
		},
	},
	{
		id: "html",
		value: func(k, v string) embedding {
			return embedding{name: "app/index.html", text: "<!doctype html>\n<html><head>\n<meta name=\"" + kebab(k) + "\" content=\"" + html.EscapeString(v) + "\">\n</head><body></body></html>\n"}
		},
		input: func(src string) (embedding, bool) {
			pre := "<!doctype html>\n<html><head>\n<script>\n"
			return embedding{name: "app/index.html", text: pre + src + "\n</script>\n</head><body></body></html>\n", sub: len(pre)}, true
		},
	},
	{
		id: "url",
		value: func(k, v string) embedding {
			q := v
			if !urlSafe.MatchString(v) {
				q = url.QueryEscape(v)
			}
			return embedding{name: "app/client.js", text: "// api client\nfetch(\"https://api.example.com/v1/items?limit=20&" + kebab(k) + "=" + q + "\");\n"}
		},
		input: func(string) (embedding, bool) { return embedding{}, false },
	},
}

var urlSafe = regexp.MustCompile(`^[A-Za-z0-9._~\-]+$`)

// keyBefore: the property or variable name an example assigns its value to.
var keyBefore = regexp.MustCompile("([A-Za-z_$][A-Za-z0-9_$\\-]*)[\"'`\\]]?\\s*(?::|=)\\s*[\"'`]?$")

// exampleKey is the key Want is assigned to in the example, or a neutral
// one. A one- or two-letter name (`var t = ...`) is replaced too.
// dispatchers report their findings under the detector of the provider
// they recognised, not under their own ID.
var dispatchers = map[string]bool{"keyed-provider": true}

func exampleKey(ex detect.Example) string {
	if i := strings.Index(ex.JS, ex.Want); i > 0 {
		if m := keyBefore.FindStringSubmatch(ex.JS[:i]); m != nil && len(m[1]) >= 3 {
			return m[1]
		}
	}
	return "setting"
}

type caseResult struct {
	det, ctx string
	example  int
	g        grade
	viaInput bool
	detail   string
}

func runContexts(only string, worst int, verbose bool) {
	opt := scan.Options{ShowSecrets: true, KeepDropped: true, Intel: true}
	var results []caseResult
	for _, d := range detect.All() {
		if only != "" && !strings.Contains(d.ID, only) {
			continue
		}
		for i, ex := range d.Examples {
			if ex.Want == "" {
				continue
			}
			key := exampleKey(ex)
			for _, c := range contexts {
				r := caseResult{det: d.ID, ctx: c.id, example: i + 1}
				e := c.value(key, ex.Want)
				r.g, r.detail = run(d, ex.Want, e, opt)
				if r.g <= gDropped {
					if e2, ok := c.input(ex.JS); ok {
						if g2, det2 := run(d, ex.Want, e2, opt); g2 > r.g {
							r.g, r.detail, r.viaInput = g2, det2, true
						}
					}
				}
				results = append(results, r)
			}
		}
	}
	report(results, worst, verbose)
}

// run scans one embedding with a fresh engine and grades the result.
func run(d *detect.Detector, want string, e embedding, opt scan.Options) (grade, string) {
	eng := cli.NewEngine(cli.Config{Scan: opt, Concurrency: 1})
	eng.Run(context.Background(), []cli.Target{{Name: e.name, Data: []byte(e.text), HasData: true}})
	found, dropped, _ := eng.Results()

	mine := func(f finding.Finding) bool { return f.Detector == d.ID || dispatchers[d.ID] }
	var hit *finding.Finding
	for i := range found {
		if found[i].Value == want && mine(found[i]) {
			hit = &found[i]
			break
		}
	}
	if hit != nil {
		text := e.text
		if strings.Contains(hit.Location.Source, "#inline-") {
			text = e.text[e.sub:]
		}
		exp := positions(text, want)
		if len(exp) == 0 {
			return gOK, "column unchecked: value is escaped in this context"
		}
		got := [2]int{hit.Location.Line, hit.Location.Column}
		for _, p := range exp {
			if p == got && hit.Location.Exact {
				return gOK, ""
			}
		}
		return gMisplaced, fmt.Sprintf("at %d:%d exact=%v, want %d:%d", got[0], got[1], hit.Location.Exact, exp[0][0], exp[0][1])
	}
	for _, f := range found {
		if mine(f) && len(f.Value) >= 8 && (strings.Contains(f.Value, want) || strings.Contains(want, f.Value)) {
			return gWrongVal, fmt.Sprintf("got %q", clip(f.Value))
		}
	}
	for _, f := range dropped {
		if f.Value == want && mine(f) {
			return gDropped, f.Dropped
		}
	}
	return gMissing, ""
}

// positions lists the 1-based line and byte column of every occurrence of
// v in text.
func positions(text, v string) [][2]int {
	var out [][2]int
	for off := 0; ; {
		i := strings.Index(text[off:], v)
		if i < 0 {
			return out
		}
		at := off + i
		line := strings.Count(text[:at], "\n") + 1
		col := at - (strings.LastIndexByte(text[:at], '\n') + 1) + 1
		out = append(out, [2]int{line, col})
		off = at + 1
	}
}

func report(results []caseResult, worst int, verbose bool) {
	type row struct {
		n        [5]int
		viaInput int
	}
	byCtx := map[string]*row{}
	total := &row{}
	type detRow struct {
		id     string
		bad    int
		codes  map[string]grade
		detail []string
	}
	byDet := map[string]*detRow{}
	for _, r := range results {
		cr := byCtx[r.ctx]
		if cr == nil {
			cr = &row{}
			byCtx[r.ctx] = cr
		}
		cr.n[r.g]++
		total.n[r.g]++
		if r.viaInput && r.g == gOK {
			cr.viaInput++
			total.viaInput++
		}
		dr := byDet[r.det]
		if dr == nil {
			dr = &detRow{id: r.det, codes: map[string]grade{}}
			byDet[r.det] = dr
		}
		if g, seen := dr.codes[r.ctx]; !seen || r.g < g {
			dr.codes[r.ctx] = r.g // worst grade over the detector's examples
		}
		if r.g != gOK {
			dr.bad++
			line := fmt.Sprintf("ex%d %s: %s", r.example, r.ctx, gradeName[r.g])
			if r.detail != "" {
				line += " (" + r.detail + ")"
			}
			dr.detail = append(dr.detail, line)
			if verbose {
				fmt.Printf("  %s %s\n", r.det, line)
			}
		}
	}

	fmt.Printf("selfcheck -contexts: %d cases (%d detectors x examples x %d contexts)\n\n", len(results), len(byDet), len(contexts))
	fmt.Printf("%-8s %7s %9s %9s %8s %8s %13s\n", "context", "ok", "misplaced", "wrongval", "dropped", "missing", "ok-via-input")
	line := func(name string, r *row) {
		fmt.Printf("%-8s %7d %9d %9d %8d %8d %13d\n", name, r.n[gOK], r.n[gMisplaced], r.n[gWrongVal], r.n[gDropped], r.n[gMissing], r.viaInput)
	}
	for _, c := range contexts {
		if r := byCtx[c.id]; r != nil {
			line(c.id, r)
		}
	}
	line("total", total)

	var dets []*detRow
	for _, d := range byDet {
		if d.bad > 0 {
			dets = append(dets, d)
		}
	}
	sort.Slice(dets, func(i, j int) bool {
		if dets[i].bad != dets[j].bad {
			return dets[i].bad > dets[j].bad
		}
		return dets[i].id < dets[j].id
	})
	if len(dets) > worst {
		dets = dets[:worst]
	}
	if len(dets) == 0 {
		return
	}
	fmt.Printf("\nworst %d detectors (non-ok cases; per context the worst grade over its examples)\n", len(dets))
	short := [...]string{"MISS", "drop", "VAL", "COL", "ok"}
	for _, d := range dets {
		var b bytes.Buffer
		for _, c := range contexts {
			if g, ok := d.codes[c.id]; ok {
				fmt.Fprintf(&b, " %s:%s", c.id, short[g])
			}
		}
		fmt.Printf("  %-40s %3d %s\n", d.id, d.bad, b.String())
		for i, l := range d.detail {
			if i == 3 {
				fmt.Printf("      ... %d more\n", len(d.detail)-3)
				break
			}
			fmt.Printf("      %s\n", l)
		}
	}
}

func clip(s string) string {
	if len(s) > 60 {
		return s[:60] + "..."
	}
	return s
}

// quoting for each context

func jsonString(s string) string {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(s)
	return strings.TrimSuffix(b.String(), "\n")
}

// cQuote: a double-quoted JS or Python string.
func cQuote(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`, "\r", `\r`, "\t", `\t`)
	return `"` + r.Replace(s) + `"`
}

var envPlain = regexp.MustCompile("^[^\\s\"'#\\\\$`]*$")

func envValue(s string) string {
	if envPlain.MatchString(s) {
		return s
	}
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "$", `\$`, "`", "\\`", "\n", `\n`)
	return `"` + r.Replace(s) + `"`
}

var yamlPlain = regexp.MustCompile(`^[A-Za-z0-9_./+=@~][A-Za-z0-9_./+=@~:\-]*$`)

// yamlValue: plain when that parses back unchanged, else a double-quoted
// (JSON) string, which YAML reads the same way.
func yamlValue(s string) string {
	if yamlPlain.MatchString(s) && !strings.Contains(s, ": ") {
		return s
	}
	return jsonString(s)
}

func yamlKey(k string) string {
	if yamlPlain.MatchString(k) && !strings.Contains(k, ":") {
		return k
	}
	return jsonString(k)
}

var nonIdent = regexp.MustCompile(`[^A-Za-z0-9_]+`)

func ident(k string) string {
	s := nonIdent.ReplaceAllString(k, "_")
	if s == "" || s[0] >= '0' && s[0] <= '9' {
		s = "k" + s
	}
	return s
}

func upperIdent(k string) string {
	// fooBar -> FOO_BAR, so the key's words stay apart
	s := ident(k)
	var b strings.Builder
	for i, c := range s {
		if c >= 'A' && c <= 'Z' && i > 0 {
			if p := s[i-1]; p >= 'a' && p <= 'z' {
				b.WriteByte('_')
			}
		}
		b.WriteRune(c)
	}
	return strings.ToUpper(b.String())
}

func kebab(k string) string {
	return strings.ToLower(strings.ReplaceAll(strings.ReplaceAll(upperIdent(k), "_", "-"), "$", ""))
}
