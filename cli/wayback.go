package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// WaybackCDX is the Wayback Machine capture index.
var WaybackCDX = "https://web.archive.org/cdx/search/cdx"

// Wayback lists the distinct JavaScript files the Internet Archive holds
// for a domain (each distinct content once, by digest) and returns them as
// targets fetched from the archive in their original bytes (id_). Keys that
// were removed from today's bundle are often still valid; the archive keeps
// every version that was ever served.
func Wayback(ctx context.Context, domain string, limit int, timeout time.Duration) ([]Target, error) {
	domain = strings.TrimSuffix(strings.TrimPrefix(strings.TrimPrefix(domain, "https://"), "http://"), "/")
	q := url.Values{}
	q.Set("url", domain+"/*")
	q.Set("output", "json")
	q.Set("fl", "timestamp,original,digest")
	q.Set("filter", "mimetype:.*javascript.*")
	q.Add("filter", "statuscode:200")
	q.Set("collapse", "digest")
	if limit > 0 {
		q.Set("limit", fmt.Sprint(limit))
	}
	req, err := http.NewRequestWithContext(ctx, "GET", WaybackCDX+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	resp, err := (&http.Client{Timeout: timeout * 3}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("wayback CDX: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<20))
	if err != nil {
		return nil, err
	}
	return waybackTargets(body)
}

// waybackTargets turns a CDX JSON answer ([header, rows...]) into targets.
func waybackTargets(body []byte) ([]Target, error) {
	var rows [][]string
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil, nil
	}
	if err := json.Unmarshal(body, &rows); err != nil {
		return nil, fmt.Errorf("wayback CDX: %v", err)
	}
	var out []Target
	for i, r := range rows {
		if i == 0 || len(r) < 2 { // header row
			continue
		}
		ts, orig := r[0], r[1]
		out = append(out, Target{
			Name: orig + " @wayback:" + ts,
			URL:  "https://web.archive.org/web/" + ts + "id_/" + orig,
		})
	}
	return out, nil
}
