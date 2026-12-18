package cli

import (
	"fmt"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// Synthetic, hand-written snippets in the shapes the bundlers emit.
const (
	// webpack 5 runtime as Next.js 13/14 minifies it.
	wpNext = `!function(){"use strict";var e={},t={};function r(n){var o=t[n];if(void 0!==o)return o.exports}` +
		`r.m=e,r.u=function(e){return 2272===e?"static/chunks/2272-4b1c7e2d9a3f0e11.js":"static/chunks/"+(({261:"reactPlayerKaltura",9087:"admin-panel"})[e]||e)+"."+({261:"a1b2c3d4e5f60718",9087:"ffee00112233aabb",4410:"0123456789abcdef"})[e]+".js"},` +
		`r.miniCssF=function(e){return"static/css/"+{405:"9c1f",888:"7a2b"}[e]+".css"},r.p="/_next/",r.g=function(){}}();`
	// webpack 5 runtime from create-react-app, not minified.
	wpCRA = `__webpack_require__.u = function(chunkId) {
		return "static/js/" + chunkId + "." + {"12":"8a1b2c3d","345":"77ee99ff"}[chunkId] + ".chunk.js";
	};
	__webpack_require__.p = "/";`
	// webpack 5 arrow form with a name map and its fallback.
	wpArrow = `(()=>{var o={};o.u=e=>"js/"+({77:"settings",91:"billing"}[e]||e)+"-"+{77:"aa11",91:"bb22",104:"cc33"}[e]+".js",o.p="https://app.example.com/assets/"})();`
	// webpack 4 jsonpScriptSrc.
	wp4 = `function a(e){return c.p+"static/js/"+({}[e]||e)+"."+{0:"d3adb33f",3:"c0ffee00"}[e]+".chunk.js"}c.p="/";`

	// Next 13/14 _buildManifest.js (function-parameter form).
	nextBuild = `self.__BUILD_MANIFEST=function(s,c,a){return{__rewrites:{afterFiles:[{has:s,source:"/api/:path*",destination:s}],beforeFiles:[],fallback:[]},` +
		`"/":[c,"static/chunks/pages/index-1a2b3c4d5e6f7a8b.js"],"/admin/users/[id]":[c,a,"static/chunks/pages/admin/users/%5Bid%5D-99aa88bb77cc66dd.js"],` +
		`"/_error":["static/chunks/pages/_error-0e0e0e0e0e0e0e0e.js"],sortedPages:["/","/_app","/_error","/admin/users/[id]","/internal/debug"]}}` +
		`(void 0,"static/chunks/1764-aabbccddeeff0011.js","static/chunks/6420-1122334455667788.js"),self.__BUILD_MANIFEST_CB&&self.__BUILD_MANIFEST_CB();`
	nextSSG = `self.__SSG_MANIFEST=new Set(["\u002Fblog\u002F[slug]","\u002Fpricing"]);self.__SSG_MANIFEST_CB&&self.__SSG_MANIFEST_CB()`
	// App router flight payload pushed from an inline script.
	nextFlight = `(self.__next_f=self.__next_f||[]).push([1,"3:I[\"7012\",[\"7012\",\"static/chunks/app/(dashboard)/admin/page-5f5f5f5f5f5f5f5f.js\",\"4321\",\"static/chunks/4321-abababababababab.js\"],\"default\"]\n4:[\"$\",\"$L3\",null,{\"buildId\":\"Xy9_k2LmQp\"}]"])`
	nextData   = `<script id="__NEXT_DATA__" type="application/json">{"props":{},"page":"/","buildId":"b7Q2-zz91","isFallback":false}</script>`

	// Vite 5 entry with __vite__mapDeps and the preload helper.
	vite5 = `const __vite__mapDeps=(i,m=__vite__mapDeps,d=(m.f||(m.f=["assets/AdminView-BxYz12_a.js","assets/index-Cq3r4s5t.css","assets/chunk-plain.js"])))=>i.map(i=>d[i]);` +
		`const p="modulepreload",y=function(e){return"/app/"+e},h={};` +
		`const r=[{path:"/admin",component:()=>g(()=>import("./AdminView-BxYz12_a.js"),__vite__mapDeps([0,1]))}];`
)

func TestWebpackChunks(t *testing.T) {
	cases := []struct {
		name, base, body string
		want             []string
	}{
		{"next13 runtime", "/_next/static/chunks/webpack-1234.js", wpNext, []string{
			"/_next/static/chunks/2272-4b1c7e2d9a3f0e11.js",
			"/_next/static/chunks/reactPlayerKaltura.a1b2c3d4e5f60718.js",
			"/_next/static/chunks/admin-panel.ffee00112233aabb.js",
			"/_next/static/chunks/4410.0123456789abcdef.js",
		}},
		{"cra runtime", "/static/js/runtime-main.js", wpCRA, []string{
			"/static/js/12.8a1b2c3d.chunk.js",
			"/static/js/345.77ee99ff.chunk.js",
		}},
		{"arrow with public URL", "/assets/runtime.js", wpArrow, []string{
			"https://app.example.com/assets/js/settings-aa11.js",
			"https://app.example.com/assets/js/billing-bb22.js",
			"https://app.example.com/assets/js/104-cc33.js",
		}},
		{"webpack4 jsonpScriptSrc", "/static/js/main.js", wp4, []string{
			"/static/js/0.d3adb33f.chunk.js",
			"/static/js/3.c0ffee00.chunk.js",
		}},
		{"no public path keeps it relative", "/js/rt.js", `n.u=e=>""+e+"."+{5:"ab"}[e]+".js"`, []string{"5.ab.js"}},
		{"map-less dev runtime gives nothing", "/rt.js", `__webpack_require__.u = (chunkId) => { return "" + chunkId + ".js"; };`, nil},
		{"unrelated .u assignment", "/a.js", `this.u=function(t){return t}`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := webpackChunks(c.base, []byte(c.body))
			if !reflect.DeepEqual(got, c.want) {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestWebpackChunksCapped(t *testing.T) {
	var b strings.Builder
	b.WriteString(`r.u=e=>"c/"+e+"."+{`)
	for i := 0; i < 2*MaxChunks; i++ {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `%d:"h%d"`, i, i)
	}
	b.WriteString(`}[e]+".js",r.p="/"`)
	if got := webpackChunks("/rt.js", []byte(b.String())); len(got) != MaxChunks {
		t.Fatalf("got %d chunks, want cap %d", len(got), MaxChunks)
	}
}

func TestNextChunks(t *testing.T) {
	cases := []struct {
		name, base, body string
		want, not        []string
	}{
		{"build manifest", "/_next/static/b7Q2-zz91/_buildManifest.js", nextBuild, []string{
			"/_next/static/chunks/pages/index-1a2b3c4d5e6f7a8b.js",
			"/_next/static/chunks/pages/admin/users/%5Bid%5D-99aa88bb77cc66dd.js",
			"/_next/static/chunks/1764-aabbccddeeff0011.js",
			"/_next/static/b7Q2-zz91/_buildManifest.js",
			"/_next/static/b7Q2-zz91/_ssgManifest.js",
		}, nil},
		{"flight payload escaped quotes", "/dashboard", nextFlight, []string{
			"/_next/static/chunks/app/(dashboard)/admin/page-5f5f5f5f5f5f5f5f.js",
			"/_next/static/chunks/4321-abababababababab.js",
			"/_next/static/Xy9_k2LmQp/_buildManifest.js",
		}, nil},
		{"basePath kept", "/shop/_next/static/chunks/main-1.js", `"static/chunks/pages/cart-aa.js"`, []string{
			"/shop/_next/static/chunks/pages/cart-aa.js",
		}, nil},
		{"buildId from __NEXT_DATA__", "/", nextData, []string{
			"/_next/static/b7Q2-zz91/_buildManifest.js",
			"/_next/static/b7Q2-zz91/_ssgManifest.js",
		}, nil},
		{"build id from page script path", "/_next/static/Ab12/pages/index.js", `x`, []string{
			"/_next/static/Ab12/_buildManifest.js",
		}, nil},
		{"chunks dir is not a build id", "/_next/static/chunks/main.js", `x`, nil,
			[]string{"/_next/static/chunks/_buildManifest.js"}},
		{"non-Next body ignored", "/static/js/main.js", `"static/chunks/x-1.js"`, nil,
			[]string{"/_next/static/chunks/x-1.js"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := nextChunks(c.base, []byte(c.body))
			for _, w := range c.want {
				if !slices.Contains(got, w) {
					t.Errorf("missing %q in %q", w, got)
				}
			}
			for _, n := range c.not {
				if slices.Contains(got, n) {
					t.Errorf("unexpected %q in %q", n, got)
				}
			}
			if c.want == nil && c.not == nil && len(got) != 0 {
				t.Errorf("want nothing, got %q", got)
			}
		})
	}
}

func TestViteChunks(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
	}{
		{"vite5 mapDeps with base", vite5, []string{
			"/app/assets/AdminView-BxYz12_a.js",
			"/app/assets/chunk-plain.js",
		}},
		{"vite4 preload deps default base", `__vitePreload(()=>import("./Billing-1a2B3c4D.js"),["assets/Billing-1a2B3c4D.js","assets/Billing-9z8y7x6w.css"])`, []string{
			"/assets/Billing-1a2B3c4D.js",
		}},
		{"vite manifest referenced", `fetch("/.vite/manifest.json")`, []string{"/.vite/manifest.json"}},
		{"plain bundle nothing", `import("./a.js")`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := viteChunks([]byte(c.body))
			for _, w := range c.want {
				if !slices.Contains(got, w) {
					t.Errorf("missing %q in %q", w, got)
				}
			}
			if c.want == nil && len(got) != 0 {
				t.Errorf("want nothing, got %q", got)
			}
			for _, g := range got {
				if strings.HasSuffix(g, ".css") {
					t.Errorf("css followed: %q", g)
				}
			}
		})
	}
}

func TestBundleRoutes(t *testing.T) {
	cases := []struct {
		name, body string
		want       []string
	}{
		{"build manifest", nextBuild, []string{"/", "/admin/users/[id]", "/_error", "/_app", "/internal/debug"}},
		{"ssg manifest", nextSSG, []string{"/blog/[slug]", "/pricing"}},
		{"middleware matchers", `self.__MIDDLEWARE_MATCHERS=[{regexp:"^/admin(?:/.*)?$",originalSource:"/admin/:path*"}];`, []string{"/admin/:path*"}},
		{"ordinary script has no routes", `var m={"/admin":[1,2]};`, nil},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := bundleRoutes([]byte(c.body)); !reflect.DeepEqual(got, c.want) {
				t.Errorf("got  %q\nwant %q", got, c.want)
			}
		})
	}
}

func TestChunkRefsUsesBundleGraph(t *testing.T) {
	got := chunkRefs("https://site.example/_next/static/chunks/webpack-1234.js", []byte(wpNext))
	for _, w := range []string{
		"https://site.example/_next/static/chunks/admin-panel.ffee00112233aabb.js",
		"https://site.example/_next/static/chunks/4410.0123456789abcdef.js",
	} {
		if !slices.Contains(got, w) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
	// Cross-origin public paths stay unfollowed.
	for _, u := range chunkRefs("https://site.example/assets/runtime.js", []byte(wpArrow)) {
		if strings.Contains(u, "app.example.com") {
			t.Errorf("followed cross-origin %q", u)
		}
	}
}
