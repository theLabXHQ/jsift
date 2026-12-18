package report

import (
	"bufio"
	"io"
	"slices"
	"strings"

	"github.com/theLabXHQ/jsift/core/finding"
)

// Endpoints writes the endpoints and routes found, one per line, sorted
// and deduplicated, for a fuzzer or proxy:
//
//	POST https://api.acme.io/v1/users/{id}/roles [role,user]
//	GET? /api/v2/admin/users?role=all [role]
//	ROUTE /admin/users/[id]
//
// GET? is an endpoint whose method the code does not say. A relative
// path sent through a client created with a base URL is written joined
// to it. Run-time parts of a path are {id}, {id2}, ...
func Endpoints(w io.Writer, fs []finding.Finding) error {
	type ep struct{ method, url string }
	params := map[ep][]string{}
	known := map[string]bool{} // URLs seen with a method
	for _, f := range fs {
		if f.Dropped != "" || f.Seen == "resolved" {
			continue
		}
		v := f.Value
		if v == "" {
			v = f.Secret
		}
		if v == "" || strings.ContainsAny(v, "\r\n") {
			continue
		}
		switch f.Detector {
		case "app-route":
			params[ep{"ROUTE", v}] = nil
		case "api-endpoint":
			u := v
			if b := f.Extra["base"]; b != "" && strings.HasPrefix(v, "/") && !strings.HasPrefix(v, "//") {
				u = strings.TrimRight(b, "/") + v
			}
			methods := splitComma(f.Extra["method"])
			if len(methods) == 0 {
				methods = []string{"GET?"}
			} else {
				known[u] = true
			}
			for _, m := range methods {
				k := ep{m, u}
				params[k] = union(params[k], splitComma(f.Extra["params"]))
			}
		}
	}
	lines := make([]string, 0, len(params))
	for k, ps := range params {
		if k.method == "GET?" && known[k.url] {
			continue // the same URL is listed with its method
		}
		l := k.method + " " + k.url
		if len(ps) > 0 {
			l += " [" + strings.Join(ps, ",") + "]"
		}
		lines = append(lines, l)
	}
	slices.SortFunc(lines, func(a, b string) int {
		// by URL, then method: one endpoint's methods stay together
		_, ua, _ := strings.Cut(a, " ")
		_, ub, _ := strings.Cut(b, " ")
		if c := strings.Compare(ua, ub); c != 0 {
			return c
		}
		return strings.Compare(a, b)
	})
	bw := bufio.NewWriter(w)
	for _, l := range lines {
		bw.WriteString(l)
		bw.WriteByte('\n')
	}
	return bw.Flush()
}

func splitComma(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// union appends the names of b not in a.
func union(a, b []string) []string {
	for _, x := range b {
		if !slices.Contains(a, x) {
			a = append(a, x)
		}
	}
	return a
}
