// Package htmlscript pulls <script> elements out of an HTML page: inline
// bodies (with their byte offset) and external src URLs. Pure code.
package htmlscript

import (
	"regexp"
	"strings"
)

// Script is one <script> element.
type Script struct {
	Src    string // external script URL as written, "" for inline
	Type   string
	Lang   string // lang attribute (Vue/Svelte: "ts", "tsx")
	Body   string // inline body
	Offset int    // byte offset of Body in the page
}

var (
	openRe  = regexp.MustCompile(`(?is)<script\b([^>]*)>`)
	closeRe = regexp.MustCompile(`(?i)</script\s*>`)
	attrRe  = regexp.MustCompile(`(?is)([a-z_:][-a-z0-9_:.]*)\s*(?:=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'>]+)))?`)
)

// Extract returns the scripts of a page in document order.
func Extract(page string) []Script {
	var out []Script
	pos := 0
	for {
		m := openRe.FindStringSubmatchIndex(page[pos:])
		if m == nil {
			break
		}
		attrs := parseAttrs(page[pos+m[2] : pos+m[3]])
		bodyStart := pos + m[1]
		c := closeRe.FindStringIndex(page[bodyStart:])
		bodyEnd := len(page)
		next := len(page)
		if c != nil {
			bodyEnd = bodyStart + c[0]
			next = bodyStart + c[1]
		}
		s := Script{Src: attrs["src"], Type: strings.ToLower(attrs["type"]), Lang: strings.ToLower(attrs["lang"])}
		if s.Src == "" {
			s.Body = page[bodyStart:bodyEnd]
			s.Offset = bodyStart
		}
		if s.Src != "" || strings.TrimSpace(s.Body) != "" {
			out = append(out, s)
		}
		pos = next
	}
	return out
}

func parseAttrs(s string) map[string]string {
	out := map[string]string{}
	for _, m := range attrRe.FindAllStringSubmatch(s, -1) {
		k := strings.ToLower(m[1])
		v := m[2] + m[3] + m[4]
		if _, dup := out[k]; !dup {
			out[k] = v
		}
	}
	return out
}

// IsScriptType reports whether a type attribute holds code or data worth
// scanning (JS, modules, JSON payloads); templates and the like are not.
func IsScriptType(t string) bool {
	t = strings.TrimSpace(strings.ToLower(t))
	switch {
	// importmap and speculationrules hold JSON but their type attribute
	// does not say so, so a "json" substring test alone discards them.
	case t == "", t == "module", t == "importmap", t == "speculationrules",
		strings.Contains(t, "javascript"), strings.Contains(t, "ecmascript"),
		strings.Contains(t, "json"), t == "text/babel", t == "text/jsx":
		return true
	}
	return false
}

// LooksLikeHTML guesses whether content is an HTML page rather than JS.
func LooksLikeHTML(b []byte) bool {
	n := len(b)
	if n > 1024 {
		n = 1024
	}
	head := strings.ToLower(strings.TrimSpace(string(b[:n])))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html") ||
		(strings.HasPrefix(head, "<") && strings.Contains(head, "<head")) || strings.Contains(head, "<script")
}

// Item is a value in the HTML around the scripts: a meta tag, a data-*
// attribute, a hidden input, a comment. Key is its name.
type Item struct {
	Key    string
	Value  string
	Offset int
}

var (
	tagRe     = regexp.MustCompile(`(?is)<([a-z][a-z0-9-]*)\b([^>]*)>`)
	commentRe = regexp.MustCompile(`(?s)<!--(.*?)-->`)
)

// Extras returns values outside <script> bodies that may hold secrets.
func Extras(page string) []Item {
	var out []Item
	for _, m := range tagRe.FindAllStringSubmatchIndex(page, -1) {
		tag := strings.ToLower(page[m[2]:m[3]])
		if tag == "script" || tag == "style" || tag == "link" || tag == "a" || tag == "img" {
			// script bodies are scanned as JS; src/href are URLs
			if tag != "script" {
				continue
			}
		}
		raw := page[m[4]:m[5]]
		attrs := parseAttrs(raw)
		at := func(v string) int {
			if i := strings.Index(raw, v); i >= 0 && v != "" {
				return m[4] + i
			}
			return m[0]
		}
		switch tag {
		case "meta":
			name := attrs["name"]
			if name == "" {
				name = attrs["property"]
			}
			if c := attrs["content"]; c != "" && name != "" {
				out = append(out, Item{Key: name, Value: c, Offset: at(c)})
			}
			continue
		case "input":
			if v := attrs["value"]; v != "" && attrs["name"] != "" {
				out = append(out, Item{Key: attrs["name"], Value: v, Offset: at(v)})
			}
		}
		for k, v := range attrs {
			if strings.HasPrefix(k, "data-") && v != "" {
				out = append(out, Item{Key: k, Value: v, Offset: at(v)})
				continue
			}
			// JSON in any attribute: Astro props, Livewire wire:snapshot,
			// Alpine x-data, Vue/Inertia component props
			if t := strings.TrimSpace(v); len(t) > 1 && (t[0] == '{' || t[0] == '[') && k != "style" && k != "class" {
				out = append(out, Item{Key: k, Value: v, Offset: at(v)})
			}
		}
	}
	for _, m := range commentRe.FindAllStringSubmatchIndex(page, -1) {
		out = append(out, Item{Key: "", Value: page[m[2]:m[3]], Offset: m[2]})
	}
	return out
}
