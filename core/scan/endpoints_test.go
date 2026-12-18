package scan

import (
	"maps"
	"strings"
	"testing"
)

func TestEndpointRequestContext(t *testing.T) {
	cases := []struct {
		name, js, want string
		extra          map[string]string
	}{
		{"fetch with method and JSON body",
			`fetch("/api/v1/orders",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({sku:s,qty:1})})`,
			"/api/v1/orders", map[string]string{"method": "POST", "params": "sku,qty"}},
		{"fetch lower-case method, query params",
			`fetch("/api/v1/search?q=x&page=2",{method:"get"})`,
			"/api/v1/search?q=x&page=2", map[string]string{"method": "GET", "params": "q,page"}},
		{"axios.post with body object",
			`axios.post("/api/v1/users",{email:e,role:"admin",...rest})`,
			"/api/v1/users", map[string]string{"method": "POST", "params": "email,role"}},
		{"axios.get with config params",
			`axios.get("/api/v1/invoices",{params:{userId:u,year:2024},headers:h})`,
			"/api/v1/invoices", map[string]string{"method": "GET", "params": "userId,year"}},
		{"axios.put body from a constant",
			`const payload={name:n,email};axios.put("/api/v1/profile",payload)`,
			"/api/v1/profile", map[string]string{"method": "PUT", "params": "name,email"}},
		{"template literal path",
			"fetch(`/api/v1/users/${userId}/orders/${orderId}`,{method:\"DELETE\"})",
			"/api/v1/users/{id}/orders/{id2}", map[string]string{"method": "DELETE"}},
		{"concatenation path",
			`http.patch("/api/v1/items/"+id+"/flags",{hidden:true})`,
			"/api/v1/items/{id}/flags", map[string]string{"method": "PATCH", "params": "hidden"}},
		{"unknown base before the path",
			`fetch(API_ROOT+"/api/v1/health")`,
			"/api/v1/health", nil},
		{"axios.create baseURL",
			`const api=axios.create({baseURL:"https://api.acme-corp.io/v2/"});api.delete("/teams/"+t)`,
			"/teams/{id}", map[string]string{"method": "DELETE", "base": "https://api.acme-corp.io/v2"}},
		{"axios.defaults.baseURL",
			`axios.defaults.baseURL="https://core.acme-corp.io";axios.post("/api/login",{username:u,password:p})`,
			"/api/login", map[string]string{"method": "POST", "params": "username,password", "base": "https://core.acme-corp.io"}},
		{"fetch is not joined to a client base",
			`const api=axios.create({baseURL:"https://api.acme-corp.io"});fetch("/api/v1/me")`,
			"/api/v1/me", nil},
		{"XMLHttpRequest.open",
			`var x=new XMLHttpRequest();x.open("PUT","/api/v1/settings/notifications");x.send(d)`,
			"/api/v1/settings/notifications", map[string]string{"method": "PUT"}},
		{"$.ajax settings",
			`$.ajax({url:"/api/v1/legacy/save",type:"POST",data:{id:i,value:v}})`,
			"/api/v1/legacy/save", map[string]string{"method": "POST", "params": "id,value"}},
		{"ky.post json option",
			`ky.post("/api/v1/comments",{json:{postId:p,text:t}})`,
			"/api/v1/comments", map[string]string{"method": "POST", "params": "postId,text"}},
		{"new Request",
			`fetch(new Request("/api/v1/upload",{method:"POST",body:new URLSearchParams({file:f})}))`,
			"/api/v1/upload", map[string]string{"method": "POST", "params": "file"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			res := Scan([]byte(c.js), "app.js", Options{Intel: true})
			found := false
			for _, f := range res.Findings {
				if f.Detector != "api-endpoint" {
					continue
				}
				if f.Value != c.want {
					if strings.Contains(f.Value, "://") {
						continue // the base URL itself
					}
					t.Errorf("unexpected endpoint %q", f.Value)
					continue
				}
				found = true
				if !maps.Equal(f.Extra, c.extra) && !(len(f.Extra) == 0 && len(c.extra) == 0) {
					t.Errorf("extra = %v, want %v", f.Extra, c.extra)
				}
			}
			if !found {
				t.Errorf("no api-endpoint %q", c.want)
			}
		})
	}
}

func TestAppRoutes(t *testing.T) {
	js := `self.__BUILD_MANIFEST={"/":["static/chunks/pages/index.js"],"/admin/users/[id]":["static/chunks/pages/a.js"],"/_app":["x.js"],sortedPages:["/","/_app","/admin/users/[id]","/billing"]};`
	res := Scan([]byte(js), "_buildManifest.js", Options{Intel: true})
	var got []string
	for _, f := range res.Findings {
		if f.Detector == "app-route" {
			got = append(got, f.Value)
			if f.Kind != "intel" || f.Severity != "info" {
				t.Errorf("%s: kind %s severity %s", f.Value, f.Kind, f.Severity)
			}
		}
	}
	want := map[string]bool{"/admin/users/[id]": true, "/billing": true} // "/" says nothing
	if len(got) != len(want) {
		t.Fatalf("routes = %q, want %v", got, want)
	}
	for _, r := range got {
		if !want[r] {
			t.Errorf("unexpected route %q", r)
		}
	}
	if res := Scan([]byte(js), "_buildManifest.js", Options{}); len(res.Findings) != 0 {
		t.Errorf("routes reported without intel: %v", res.Findings)
	}
}
