package cli

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestFetcherRoute(t *testing.T) {
	var proxied string
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		proxied = r.URL.String() // a proxy request carries the absolute URL
		w.Write([]byte("var a=1;"))
	}))
	defer proxy.Close()
	f := NewFetcher(5*time.Second, 1<<20, 0, nil)
	if err := f.Route(proxy.URL, false); err != nil {
		t.Fatal(err)
	}
	if _, _, err := f.Get(context.Background(), "http://target.test/app.js"); err != nil {
		t.Fatal(err)
	}
	if proxied != "http://target.test/app.js" {
		t.Fatalf("proxy saw %q", proxied)
	}

	tlsSrv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.Write([]byte("ok")) }))
	defer tlsSrv.Close()
	strict := NewFetcher(5*time.Second, 1<<20, 0, nil)
	if _, _, err := strict.Get(context.Background(), tlsSrv.URL+"/a.js"); err == nil {
		t.Fatal("self-signed certificate accepted without --insecure")
	}
	loose := NewFetcher(5*time.Second, 1<<20, 0, nil)
	loose.Route("", true)
	if _, _, err := loose.Get(context.Background(), tlsSrv.URL+"/a.js"); err != nil {
		t.Fatalf("--insecure: %v", err)
	}
	for _, bad := range []string{"burp:8080", "ftp://x:1", "://"} {
		if err := NewFetcher(time.Second, 1, 0, nil).Route(bad, false); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
