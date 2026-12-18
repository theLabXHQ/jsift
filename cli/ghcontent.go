package cli

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
)

// GitHub content outside the code: people paste tokens into issues, pull
// request descriptions and review comments, and build logs print them.
// With --include-issues each repository also yields its issues and pull
// requests (bodies), their comments and review comments, and the logs of
// its most recent Actions runs. Each target is fetched when it is
// scanned, page by page, through the same API and token as the listing.

// MaxIssuePages bounds the pages (100 items each) read per list.
var MaxIssuePages = 20

// MaxActionRuns is how many recent workflow runs' logs are read per repo.
var MaxActionRuns = 10

func ghContentTargets(c *http.Client, hdr map[string]string, fullName string) []Target {
	api := GitHubAPI + "/repos/" + fullName
	list := func(name, path string) Target {
		return Target{
			Name: "https://github.com/" + fullName + "/" + name + ".json",
			Load: func(ctx context.Context) ([]byte, error) { return ghPages(ctx, c, hdr, api+path) },
		}
	}
	out := []Target{
		list("issues", "/issues?state=all&per_page=100"), // pull requests too
		list("issues/comments", "/issues/comments?per_page=100"),
		list("pulls/comments", "/pulls/comments?per_page=100"),
	}
	return append(out, actionsTarget(c, hdr, fullName))
}

// ghPages reads every page of a list and joins the items into one JSON
// array, so the structured scanner names each field.
func ghPages(ctx context.Context, c *http.Client, hdr map[string]string, u string) ([]byte, error) {
	var all []json.RawMessage
	for page := 1; page <= MaxIssuePages; page++ {
		var items []json.RawMessage
		next, err := apiGet(ctx, c, fmt.Sprintf("%s&page=%d", u, page), hdr, &items)
		if err != nil {
			if page > 1 || err == errNotFound {
				break // a disabled issue tracker answers 404 or 410
			}
			return nil, err
		}
		all = append(all, items...)
		if !next || len(items) == 0 {
			break
		}
	}
	if len(all) == 0 {
		return []byte("[]"), nil
	}
	return json.Marshal(all)
}

// actionsTarget: the log archives of recent workflow runs. GitHub answers
// the logs URL with a redirect to a short-lived download; the archive is a
// zip of one text file per job and step.
func actionsTarget(c *http.Client, hdr map[string]string, fullName string) Target {
	api := GitHubAPI + "/repos/" + fullName + "/actions/runs"
	return Target{
		Name: "https://github.com/" + fullName + "/actions-logs.zip",
		Load: func(ctx context.Context) ([]byte, error) {
			var runs struct {
				WorkflowRuns []struct {
					ID int64 `json:"id"`
				} `json:"workflow_runs"`
			}
			if _, err := apiGet(ctx, c, fmt.Sprintf("%s?per_page=%d", api, MaxActionRuns), hdr, &runs); err != nil {
				if err == errNotFound {
					return nil, nil
				}
				return nil, err
			}
			// one zip holding every run's archive: run-<id>.zip entries,
			// which the archive reader opens in turn
			var entries []zipEntry
			for _, r := range runs.WorkflowRuns {
				b, err := ghDownload(ctx, c, hdr, fmt.Sprintf("%s/%d/logs", api, r.ID))
				if err != nil || len(b) == 0 {
					continue // expired logs answer 410
				}
				entries = append(entries, zipEntry{fmt.Sprintf("run-%d.zip", r.ID), b})
			}
			if len(entries) == 0 {
				return nil, nil
			}
			return zipOf(entries)
		},
	}
}

func ghDownload(ctx context.Context, c *http.Client, hdr map[string]string, u string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	// the redirect goes to a signed storage URL: the token must not follow it
	cc := *c
	cc.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) > 3 {
			return http.ErrUseLastResponse
		}
		if r.URL.Host != via[0].URL.Host {
			r.Header.Del("Authorization")
		}
		return nil
	}
	resp, err := cc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, MaxArchiveTotal))
}

type zipEntry struct {
	name string
	data []byte
}

func zipOf(entries []zipEntry) ([]byte, error) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store})
		if err != nil {
			return nil, err
		}
		if _, err := w.Write(e.data); err != nil {
			return nil, err
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}
