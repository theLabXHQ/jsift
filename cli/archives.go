package cli

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

// More archive sources for --wayback: the Internet Archive's non-script
// files (source maps, .env, configs, backups), Common Crawl's captures and
// AlienVault OTX's URL list for the domain. Each sends the domain to that
// third party, as --wayback always has.

// waybackFileFilter: archived files other than scripts that hold keys.
const waybackFileFilter = `original:.*\.(map|env|json|ya?ml|conf|config|cfg|ini|properties|xml|bak|old|backup|sql|txt|toml|php~|swp)(\?.*)?$`

// WaybackFiles lists archived non-script files of a domain whose names
// suggest configuration, backups or source maps.
func WaybackFiles(ctx context.Context, domain string, limit int, timeout time.Duration) ([]Target, error) {
	domain = bareDomain(domain)
	q := url.Values{}
	q.Set("url", domain+"/*")
	q.Set("output", "json")
	q.Set("fl", "timestamp,original,digest")
	q.Set("filter", waybackFileFilter)
	q.Add("filter", "statuscode:200")
	q.Add("filter", "!mimetype:text/html")
	q.Set("collapse", "digest")
	if limit > 0 {
		q.Set("limit", fmt.Sprint(limit))
	}
	body, err := archGet(ctx, WaybackCDX+"?"+q.Encode(), timeout*3, 64<<20)
	if err != nil {
		return nil, fmt.Errorf("wayback CDX: %w", err)
	}
	return waybackTargets(body)
}

func bareDomain(d string) string {
	return strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(d, "https://"), "http://"), "/")
}

func archGet(ctx context.Context, u string, timeout time.Duration, max int64, hdr ...string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	resp, err := (&http.Client{Timeout: timeout}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 && resp.StatusCode != 206 {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, max))
}

// ---- Common Crawl

// CommonCrawlIndex lists the crawl indexes, newest first.
var CommonCrawlIndex = "https://index.commoncrawl.org/collinfo.json"

// CommonCrawlData serves the WARC files the index points into.
var CommonCrawlData = "https://data.commoncrawl.org/"

// commonCrawlCrawls is how many of the newest crawls are searched.
const commonCrawlCrawls = 4

type ccRecord struct {
	URL       string `json:"url"`
	Timestamp string `json:"timestamp"`
	Mime      string `json:"mime"`
	Status    string `json:"status"`
	Digest    string `json:"digest"`
	Filename  string `json:"filename"`
	Offset    string `json:"offset"`
	Length    string `json:"length"`
}

// CommonCrawl lists the distinct scripts and config files Common Crawl
// captured for a domain in its newest crawls. Each is read from its WARC
// record with a range request when it is scanned.
func CommonCrawl(ctx context.Context, domain string, limit int, timeout time.Duration) ([]Target, error) {
	domain = bareDomain(domain)
	b, err := archGet(ctx, CommonCrawlIndex, timeout, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("common crawl: %w", err)
	}
	var crawls []struct {
		ID     string `json:"id"`
		CDXAPI string `json:"cdx-api"`
	}
	if err := json.Unmarshal(b, &crawls); err != nil {
		return nil, fmt.Errorf("common crawl: %w", err)
	}
	var out []Target
	seen := map[string]bool{}
	for i, c := range crawls {
		if i >= commonCrawlCrawls || (limit > 0 && len(out) >= limit) {
			break
		}
		q := url.Values{}
		q.Set("url", domain+"/*")
		q.Set("output", "json")
		q.Set("filter", "=status:200")
		body, err := archGet(ctx, c.CDXAPI+"?"+q.Encode(), timeout*3, 64<<20)
		if err != nil {
			continue // a crawl without captures of the domain answers 404
		}
		recs := ccRecords(body)
		for _, r := range recs {
			if limit > 0 && len(out) >= limit {
				break
			}
			if seen[r.Digest] || !ccWanted(r) {
				continue
			}
			seen[r.Digest] = true
			r := r
			out = append(out, Target{
				Name: r.URL + " @commoncrawl:" + r.Timestamp,
				URL:  r.URL,
				Load: func(ctx context.Context) ([]byte, error) { return ccFetch(ctx, r, timeout) },
			})
		}
	}
	return out, nil
}

func ccRecords(body []byte) []ccRecord {
	var out []ccRecord
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 4<<20)
	for sc.Scan() {
		var r ccRecord
		if json.Unmarshal(sc.Bytes(), &r) == nil && r.Filename != "" {
			out = append(out, r)
		}
	}
	return out
}

// ccWanted: scripts, source maps and files named like configuration.
func ccWanted(r ccRecord) bool {
	m := strings.ToLower(r.Mime)
	if strings.Contains(m, "javascript") || strings.Contains(m, "ecmascript") || strings.Contains(m, "json") {
		return true
	}
	u := strings.ToLower(r.URL)
	if i := strings.IndexAny(u, "?#"); i >= 0 {
		u = u[:i]
	}
	for _, ext := range []string{".js", ".mjs", ".map", ".env", ".json", ".yml", ".yaml", ".config", ".conf", ".ini", ".properties", ".bak", ".sql", ".toml"} {
		if strings.HasSuffix(u, ext) {
			return true
		}
	}
	return false
}

// ccFetch reads one capture: a gzip member holding a WARC response
// record (WARC headers, HTTP headers, body).
func ccFetch(ctx context.Context, r ccRecord, timeout time.Duration) ([]byte, error) {
	var off, n int64
	if _, err := fmt.Sscan(r.Offset, &off); err != nil {
		return nil, err
	}
	if _, err := fmt.Sscan(r.Length, &n); err != nil || n <= 0 || n > 64<<20 {
		return nil, fmt.Errorf("bad record length %q", r.Length)
	}
	if strings.Contains(r.Filename, "..") {
		return nil, fmt.Errorf("bad WARC path %q", r.Filename)
	}
	b, err := archGet(ctx, CommonCrawlData+r.Filename, timeout*2, n+1, "Range", fmt.Sprintf("bytes=%d-%d", off, off+n-1))
	if err != nil {
		return nil, err
	}
	return warcBody(b)
}

// warcBody returns the HTTP body of a gzip-compressed WARC response record.
func warcBody(b []byte) ([]byte, error) {
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	rec, err := io.ReadAll(io.LimitReader(zr, maxCaptureBody))
	if err != nil && len(rec) == 0 {
		return nil, err
	}
	i := bytes.Index(rec, []byte("\r\n\r\n"))
	if i < 0 || !bytes.HasPrefix(rec, []byte("WARC/")) {
		return nil, fmt.Errorf("not a WARC record")
	}
	_, body := splitHTTPResponse(rec[i+4:])
	return body, nil
}

// ---- AlienVault OTX

// OTXAPI is the OTX indicators API.
var OTXAPI = "https://otx.alienvault.com/api/v1/indicators/domain/"

// OTX lists URLs of a domain OTX has seen that name scripts, source maps
// or configuration files; they are fetched from the site itself. OTX wants
// an API key (OTX_API_KEY); without one the source is skipped.
func OTX(ctx context.Context, domain string, limit int, timeout time.Duration) ([]Target, error) {
	key := os.Getenv("OTX_API_KEY")
	if key == "" {
		return nil, nil
	}
	domain = bareDomain(domain)
	var out []Target
	seen := map[string]bool{}
	for page := 1; page <= 20; page++ {
		u := OTXAPI + url.PathEscape(domain) + "/url_list?limit=500&page=" + fmt.Sprint(page)
		b, err := archGet(ctx, u, timeout*2, 32<<20, "X-OTX-API-KEY", key)
		if err != nil {
			if page == 1 {
				return nil, fmt.Errorf("otx: %w", err)
			}
			break
		}
		var r struct {
			URLList []struct {
				URL string `json:"url"`
			} `json:"url_list"`
			HasNext bool `json:"has_next"`
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return nil, fmt.Errorf("otx: %w", err)
		}
		for _, x := range r.URLList {
			if !isURL(x.URL) || seen[x.URL] || !ccWanted(ccRecord{URL: x.URL}) {
				continue
			}
			seen[x.URL] = true
			out = append(out, Target{Name: x.URL + " @otx", URL: x.URL})
			if limit > 0 && len(out) >= limit {
				return out, nil
			}
		}
		if !r.HasNext {
			break
		}
	}
	return out, nil
}

// ArchiveSources runs every archive source for a domain. The Internet
// Archive's scripts are required; the other sources only warn.
func ArchiveSources(ctx context.Context, domain string, limit int, timeout time.Duration, warn func(string)) ([]Target, error) {
	ts, err := Wayback(ctx, domain, limit, timeout)
	if err != nil {
		return nil, err
	}
	type res struct {
		name string
		ts   []Target
		err  error
	}
	srcs := []struct {
		name string
		fn   func(context.Context, string, int, time.Duration) ([]Target, error)
	}{{"wayback files", WaybackFiles}, {"common crawl", CommonCrawl}, {"otx", OTX}}
	results := make([]res, len(srcs))
	var wg sync.WaitGroup
	for i := range srcs {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			t, err := srcs[i].fn(ctx, domain, limit, timeout)
			results[i] = res{srcs[i].name, t, err}
		}(i)
	}
	wg.Wait()
	for _, r := range results {
		if r.err != nil {
			warn(fmt.Sprintf("%s: %v", r.name, r.err))
			continue
		}
		ts = append(ts, r.ts...)
	}
	return ts, nil
}
