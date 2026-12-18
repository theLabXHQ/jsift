package scan

import (
	"strings"

	"github.com/theLabXHQ/jsift/core/bundle"
	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Endpoint context that needs the whole file rather than one string:
// the base URL a client instance is created with, and the routes a
// framework manifest lists.

// clientBases maps a client to the base URL its relative paths are sent
// to: const api = axios.create({baseURL: "https://..."}) gives "api",
// axios.defaults.baseURL = "..." gives "axios". A base with no name
// (export default axios.create({...})) is kept under "".
func clientBases(strs []jsstr.Str) map[string]string {
	var bases map[string]string
	for _, s := range strs {
		k := strings.ToLower(s.Key)
		if k != "baseurl" && k != "prefixurl" && k != "base_url" {
			continue
		}
		v := strings.TrimRight(strings.TrimSpace(s.Value), "/")
		if s.Partial || !strings.Contains(v, "://") || len(v) > 300 {
			continue
		}
		recv := ""
		if i := strings.LastIndexByte(s.Path, '.'); i >= 0 {
			recv = strings.TrimSuffix(s.Path[:i], ".defaults")
		}
		if bases == nil {
			bases = map[string]string{}
		}
		if _, ok := bases[recv]; !ok {
			bases[recv] = v
		}
	}
	return bases
}

// endpointBase returns the base URL a relative endpoint sent by call is
// joined to: the base of the same client, or the file's only base when
// the call goes through some client object (not fetch, XHR or jQuery,
// which send to the page's own origin).
func endpointBase(bases map[string]string, call, path string) string {
	if len(bases) == 0 || !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		return ""
	}
	i := strings.LastIndexByte(call, '.')
	if i < 0 {
		return ""
	}
	recv := call[:i]
	if b, ok := bases[recv]; ok {
		return b
	}
	switch recv {
	case "$", "jQuery", "window", "navigator", "self", "globalThis":
		return ""
	}
	if strings.HasSuffix(call, ".open") || strings.HasSuffix(call, ".fetch") || strings.HasSuffix(call, ".ajax") {
		return ""
	}
	if len(bases) == 1 {
		for _, b := range bases {
			return b
		}
	}
	return ""
}

// appRoutes reports the routes of a framework manifest in the script as
// app-route findings.
func (s *scanner) appRoutes() {
	if !s.opt.Intel {
		return
	}
	var d *detect.Detector
	for _, x := range s.dets {
		if x.ID == "app-route" {
			d = x
			break
		}
	}
	if d == nil {
		return
	}
	for _, r := range bundle.Routes(s.src) {
		if frameworkPage[r.Path] {
			continue // the framework's own pages, in every build
		}
		sp := detect.Span{Start: r.Offset, End: r.Offset + len(r.Path), Secret: r.Path}
		if r.Offset+len(r.Path) > len(s.src) || string(s.src[r.Offset:r.Offset+len(r.Path)]) != r.Path {
			sp.Start = -1 // an escaped route ("/admin"): no exact place
		}
		s.add(d, detect.Input{Value: r.Path, Raw: true}, sp, nil)
	}
}

var frameworkPage = map[string]bool{"/_app": true, "/_error": true, "/_document": true}
