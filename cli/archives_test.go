package cli

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestCommonCrawlAndOTX(t *testing.T) {
	js := `var k="` + testKey() + `";`
	httpResp := "HTTP/1.1 200 OK\r\nContent-Type: application/javascript\r\nContent-Length: " + itoa(len(js)) + "\r\n\r\n" + js
	warc := "WARC/1.0\r\nWARC-Type: response\r\nContent-Length: " + itoa(len(httpResp)) + "\r\n\r\n" + httpResp + "\r\n\r\n"
	rec := gz(warc)
	file := append([]byte(strings.Repeat("x", 100)), rec...)
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/collinfo.json":
			fmt.Fprintf(w, `[{"id":"CC-MAIN-2026-40","cdx-api":"%s/cc1"},{"id":"CC-MAIN-2026-30","cdx-api":"%s/cc2"}]`, srv.URL, srv.URL)
		case r.URL.Path == "/cc1":
			if r.URL.Query().Get("url") != "shop.test/*" {
				t.Errorf("cdx query %s", r.URL.RawQuery)
			}
			fmt.Fprintf(w, `{"url":"https://shop.test/app.js","timestamp":"20260901","mime":"application/javascript","status":"200","digest":"D1","filename":"crawl-data/x.warc.gz","offset":"100","length":"%d"}`+"\n", len(rec))
			fmt.Fprintln(w, `{"url":"https://shop.test/","timestamp":"20260901","mime":"text/html","status":"200","digest":"D2","filename":"crawl-data/x.warc.gz","offset":"0","length":"10"}`)
		case r.URL.Path == "/cc2":
			http.NotFound(w, r)
		case strings.HasPrefix(r.URL.Path, "/data/crawl-data/"):
			var a, b int
			fmt.Sscanf(r.Header.Get("Range"), "bytes=%d-%d", &a, &b)
			w.WriteHeader(206)
			w.Write(file[a : b+1])
		case strings.HasPrefix(r.URL.Path, "/otx/shop.test/url_list"):
			if r.Header.Get("X-OTX-API-KEY") != "k" {
				w.WriteHeader(403)
				return
			}
			if r.URL.Query().Get("page") == "1" {
				fmt.Fprint(w, `{"url_list":[{"url":"https://shop.test/static/main.js"},{"url":"https://shop.test/about"},{"url":"https://shop.test/.env"}],"has_next":true}`)
			} else {
				fmt.Fprint(w, `{"url_list":[{"url":"https://shop.test/config.json?v=2"}],"has_next":false}`)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()
	oldIdx, oldData, oldOTX := CommonCrawlIndex, CommonCrawlData, OTXAPI
	CommonCrawlIndex, CommonCrawlData, OTXAPI = srv.URL+"/collinfo.json", srv.URL+"/data/", srv.URL+"/otx/"
	defer func() { CommonCrawlIndex, CommonCrawlData, OTXAPI = oldIdx, oldData, oldOTX }()

	ctx := context.Background()
	ts, err := CommonCrawl(ctx, "https://shop.test/", 0, 5*time.Second)
	if err != nil || len(ts) != 1 || !strings.HasSuffix(ts[0].Name, "@commoncrawl:20260901") {
		t.Fatalf("common crawl: %v %+v", err, ts)
	}
	body, err := ts[0].Load(ctx)
	if err != nil || string(body) != js {
		t.Fatalf("WARC body: %v %q", err, body)
	}
	if ts, _ := OTX(ctx, "shop.test", 0, time.Second); ts != nil {
		t.Fatal("OTX ran without a key")
	}
	t.Setenv("OTX_API_KEY", "k")
	ts, err = OTX(ctx, "shop.test", 0, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	var urls []string
	for _, x := range ts {
		urls = append(urls, x.URL)
	}
	if got := strings.Join(urls, " "); got != "https://shop.test/static/main.js https://shop.test/.env https://shop.test/config.json?v=2" {
		t.Fatalf("otx urls: %s", got)
	}
}
