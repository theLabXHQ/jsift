package jsstr

import (
	"strings"

	"github.com/tdewolff/parse/v2/js"
)

// Request is what the call a URL is passed to says about the request:
// the HTTP method and the names of the body fields, when they are
// constants in the call (fetch(u, {method: "POST", body:
// JSON.stringify({a, b})}), axios.post(u, {a}), xhr.open("PUT", u),
// $.ajax({url, type, data})). Shared by every string of the URL argument.
type Request struct {
	Method string
	Body   []string // body / query field names given as an object literal
}

// maxBodyKeys bounds the field names kept from one object literal.
const maxBodyKeys = 32

var httpVerbs = map[string]string{
	"get": "GET", "post": "POST", "put": "PUT", "patch": "PATCH", "delete": "DELETE",
	"del": "DELETE", "head": "HEAD", "options": "OPTIONS",
}

// configKeys: an object with one of these is a request config (axios,
// ky, Angular HttpClient options), not the body itself.
var configKeys = map[string]bool{
	"params": true, "data": true, "body": true, "json": true, "headers": true, "method": true, "type": true,
	"searchParams": true, "timeout": true, "withCredentials": true, "responseType": true, "credentials": true,
	"mode": true, "cache": true, "signal": true, "observe": true, "contentType": true, "dataType": true,
}

// bodyFields: the config properties that carry request fields.
var bodyFields = []string{"params", "searchParams", "data", "body", "json", "form", "query"}

// requestInfo reads the method and body fields of a request call and the
// index of its URL argument (-1: the URL is the url property of a config
// object, which is argument cfg). ok is false for calls that are not
// requests or say nothing.
func (r *recoverer) requestInfo(name string, args []js.Arg) (req *Request, urlArg int, ok bool) {
	if len(args) == 0 {
		return nil, 0, false
	}
	short, recv := name, ""
	if i := strings.LastIndexByte(name, '.'); i >= 0 {
		short, recv = name[i+1:], name[:i]
	}
	short = strings.ToLower(short)
	req = &Request{}
	switch {
	case short == "open" && len(args) >= 2:
		// XMLHttpRequest.open("PUT", url)
		m := r.eval(args[0].Value)
		verb, isVerb := httpVerbs[strings.ToLower(m.s)]
		if !m.ok || !m.isStr() || !isVerb {
			return nil, 0, false
		}
		req.Method = verb
		return req, 1, true
	case httpVerbs[short] != "" && recv != "":
		// axios.post(url, data, config), $.post(url, data), http.get(url, opts)
		req.Method = httpVerbs[short]
		if len(args) >= 2 {
			r.bodyOrConfig(req, args[1].Value, recv == "ky" || strings.HasSuffix(recv, ".ky") || recv == "got")
		}
		if len(args) >= 3 {
			r.config(req, args[2].Value)
		}
		return req, 0, true
	case short == "sendbeacon":
		req.Method = "POST"
		if len(args) >= 2 {
			req.Body = r.objectKeys(args[1].Value)
		}
		return req, 0, true
	case short == "fetch" || name == "new Request" || short == "ky" || short == "got" ||
		short == "ajax" || short == "axios" || short == "request" || short == "$http" || short == "superagent":
		if r.isObject(args[0].Value) {
			r.config(req, args[0].Value) // axios({url, method, data}), $.ajax({url, type})
			return req, -1, true
		}
		if len(args) >= 2 {
			r.config(req, args[1].Value) // fetch(url, {method, body}), axios(url, config)
		}
		return req, 0, true
	}
	return nil, 0, false
}

// bodyOrConfig reads the second argument of a verb call: a request
// config when it has a config key (or for ky/got, whose second argument
// is always options), otherwise the body.
func (r *recoverer) bodyOrConfig(req *Request, e js.IExpr, opts bool) {
	keys := r.objectKeys(e)
	cfg := opts
	for _, k := range keys {
		if configKeys[k] {
			cfg = true
			break
		}
	}
	if cfg && r.isObject(e) {
		r.config(req, e)
		return
	}
	req.Body = appendKeys(req.Body, keys)
}

// config reads method and body fields from a request config object.
func (r *recoverer) config(req *Request, e js.IExpr) {
	o := r.objectOf(e)
	if o == nil {
		return
	}
	for _, p := range o.List {
		if p.Name == nil || p.Name.IsComputed() || p.Value == nil {
			continue
		}
		k := propName(p.Name)
		switch {
		case k == "method" || k == "type":
			if m := r.eval(p.Value); m.ok && m.isStr() {
				if verb, ok := httpVerbs[strings.ToLower(m.s)]; ok {
					req.Method = verb
				}
			}
		default:
			for _, b := range bodyFields {
				if k == b {
					req.Body = appendKeys(req.Body, r.objectKeys(p.Value))
				}
			}
		}
	}
}

func appendKeys(dst, keys []string) []string {
	for _, k := range keys {
		if len(dst) >= maxBodyKeys {
			break
		}
		dup := false
		for _, d := range dst {
			dup = dup || d == k
		}
		if !dup {
			dst = append(dst, k)
		}
	}
	return dst
}

func (r *recoverer) isObject(e js.IExpr) bool { return r.objectOf(e) != nil }

// objectKeys returns the field names of an object literal, of
// JSON.stringify(object), new URLSearchParams(object) or qs.stringify.
func (r *recoverer) objectKeys(e js.IExpr) []string {
	switch x := unwrapGroup(e).(type) {
	case *js.CallExpr:
		n := r.calleeNameR(x.X)
		if (strings.HasSuffix(n, "stringify") || strings.HasSuffix(n, "toJSON")) && len(x.Args.List) > 0 {
			return r.objectKeys(x.Args.List[0].Value)
		}
		return nil
	case *js.NewExpr:
		if calleeName(x.X) == "URLSearchParams" && x.Args != nil && len(x.Args.List) > 0 {
			return r.objectKeys(x.Args.List[0].Value)
		}
		return nil
	}
	o := r.objectOf(e)
	if o == nil {
		return nil
	}
	var keys []string
	for _, p := range o.List {
		if len(keys) >= maxBodyKeys {
			break
		}
		switch {
		case p.Spread:
		case p.Name != nil && !p.Name.IsComputed():
			keys = append(keys, propName(p.Name))
		case p.Name == nil:
			if v, ok := p.Value.(*js.Var); ok {
				keys = append(keys, string(v.Name())) // shorthand {id}
			}
		}
	}
	return keys
}
