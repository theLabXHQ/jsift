package bundle

import (
	"regexp"
	"strings"
)

// Route is a page route a framework manifest declares, with the byte
// offset of its first mention.
type Route struct {
	Path   string
	Offset int
}

// MaxRoutes bounds the routes read from one body.
const MaxRoutes = 1200

// maxRouteBody caps how much of one script is read for routes.
const maxRouteBody = 8 << 20

var (
	nextManifestRe = regexp.MustCompile(`__BUILD_MANIFEST\s*=|__SSG_MANIFEST\s*=|__MIDDLEWARE_MATCHERS\s*=|__MIDDLEWARE_MANIFEST\s*=`)
	// Route keys of the build manifest: "/admin/[id]":[...].
	nextRouteKeyRe = regexp.MustCompile(`["']((?:/|\\u002[Ff])(?:[^"'\s\\]|\\u002[Ff]){0,600})["']\s*:\s*\[`)
	// sortedPages:[...] and new Set([...]) route lists.
	nextRouteListRe = regexp.MustCompile(`(?:sortedPages\s*:|new\s+Set\s*\()\s*\[`)
	nextRouteStrRe  = regexp.MustCompile(`["']((?:/|\\u002[Ff])[^"'\s]{0,600})["']`)
	nextMatcherRe   = regexp.MustCompile(`originalSource\s*:\s*["']((?:/|\\u002[Ff])[^"'\s]{0,600})["']`)
	slashEscape     = strings.NewReplacer(`\u002F`, "/", `\u002f`, "/")
)

// Routes returns the page routes a Next.js build, SSG or middleware
// manifest declares, in order of appearance. Other bodies give nothing:
// a "/x":[ key elsewhere is not known to be a route.
func Routes(body []byte) []Route {
	if len(body) > maxRouteBody {
		body = body[:maxRouteBody]
	}
	if !nextManifestRe.Match(body) {
		return nil
	}
	var out []Route
	seen := map[string]bool{}
	add := func(m []int, base int) {
		r := slashEscape.Replace(string(body[base+m[2] : base+m[3]]))
		if !seen[r] && len(out) < MaxRoutes {
			seen[r] = true
			out = append(out, Route{Path: r, Offset: base + m[2]})
		}
	}
	for _, m := range nextRouteKeyRe.FindAllSubmatchIndex(body, -1) {
		add(m, 0)
	}
	for _, loc := range nextRouteListRe.FindAllIndex(body, 16) {
		for _, m := range nextRouteStrRe.FindAllSubmatchIndex(listAt(body, loc[1]), -1) {
			add(m, loc[1])
		}
	}
	for _, m := range nextMatcherRe.FindAllSubmatchIndex(body, -1) {
		add(m, 0)
	}
	return out
}

// listAt returns the body of an array literal whose "[" ends just before
// i, up to the first "]" outside a string ("/blog/[slug]" stays whole),
// bounded so an unterminated list cannot drag the rest of the body along.
func listAt(body []byte, i int) []byte {
	end := min(len(body), i+maxListBytes)
	var q byte
	for j := i; j < end; j++ {
		c := body[j]
		switch {
		case q != 0 && c == '\\':
			j++
		case q != 0:
			if c == q {
				q = 0
			}
		case c == '"' || c == '\'' || c == '`':
			q = c
		case c == ']':
			return body[i:j]
		}
	}
	return body[i:end]
}

const maxListBytes = 1 << 20
