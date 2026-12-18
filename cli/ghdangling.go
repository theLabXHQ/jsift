package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"sort"
)

// Commits GitHub still serves that the repository's history no longer
// holds. Two things make a commit unreachable while GitHub keeps serving
// it by SHA:
//
//   - a force push: the old head is overwritten, so no ref points at it.
//     The Events API gives each push's before and head SHA, so a push
//     whose before is not the head the previous push on that ref left
//     behind marks the previous head as orphaned.
//   - a pull request from a fork that was deleted: GitHub keeps the PR's
//     head commit on the upstream repository, and the API says the fork
//     is gone by sending head.repo as null.
//
// Both are read from the documented REST API, and each commit is fetched
// as its patch, so what the commit removed is scanned as text.

// MaxDanglingCommits bounds how many unreachable commits are fetched per
// repository.
var MaxDanglingCommits = 100

// MaxEventPages bounds the pages of the events list read per repository.
var MaxEventPages = 3

type ghPushEvent struct {
	Type    string `json:"type"`
	Payload struct {
		Ref     string `json:"ref"`
		Before  string `json:"before"`
		Head    string `json:"head"`
		Commits []struct {
			SHA string `json:"sha"`
		} `json:"commits"`
	} `json:"payload"`
}

type ghPullHead struct {
	Number int `json:"number"`
	Head   struct {
		SHA  string          `json:"sha"`
		Repo json.RawMessage `json:"repo"` // null when the fork is gone
	} `json:"head"`
}

// ghDanglingTargets lists the unreachable commits of a repository, each
// as a patch to scan.
func ghDanglingTargets(ctx context.Context, c *http.Client, hdr map[string]string, fullName string) []Target {
	why := map[string]string{}
	keep := func(sha, reason string) {
		if len(sha) >= 7 && sha != "0000000000000000000000000000000000000000" && why[sha] == "" {
			why[sha] = reason
		}
	}
	for sha, reason := range ghForcePushed(ctx, c, hdr, fullName) {
		keep(sha, reason)
	}
	for sha, reason := range ghDeletedForkHeads(ctx, c, hdr, fullName) {
		keep(sha, reason)
	}

	shas := make([]string, 0, len(why))
	for sha := range why {
		shas = append(shas, sha)
	}
	sort.Strings(shas) // a stable order, so a capped run is repeatable
	if len(shas) > MaxDanglingCommits {
		shas = shas[:MaxDanglingCommits]
	}
	out := make([]Target, 0, len(shas))
	for _, sha := range shas {
		sha, reason := sha, why[sha]
		out = append(out, Target{
			// the fragment says why the commit is unreachable, so the
			// finding's source carries the reason
			Name: "https://github.com/" + fullName + "/commit/" + sha + ".patch#" + reason,
			Load: func(ctx context.Context) ([]byte, error) {
				return ghPatch(ctx, c, hdr, fullName, sha)
			},
		})
	}
	return out
}

// ghForcePushed walks the repository's push events, newest first, and
// returns the heads a later push on the same ref left unreachable.
func ghForcePushed(ctx context.Context, c *http.Client, hdr map[string]string, fullName string) map[string]string {
	out := map[string]string{}
	// head the next (newer) push on a ref started from
	seenBefore := map[string]string{}
	for page := 1; page <= MaxEventPages; page++ {
		var evs []ghPushEvent
		u := fmt.Sprintf("%s/repos/%s/events?per_page=100&page=%d", GitHubAPI, fullName, page)
		next, err := apiGet(ctx, c, u, hdr, &evs)
		if err != nil {
			break
		}
		for _, e := range evs {
			if e.Type != "PushEvent" || e.Payload.Ref == "" {
				continue
			}
			ref := e.Payload.Ref
			if b, ok := seenBefore[ref]; ok && b != "" && b != e.Payload.Head {
				// the newer push did not start from this head
				out[e.Payload.Head] = "force-pushed-over"
			}
			seenBefore[ref] = e.Payload.Before
		}
		if !next || len(evs) == 0 {
			break
		}
	}
	return out
}

// ghDeletedForkHeads returns the head commits of pull requests whose fork
// is gone: GitHub still serves them on the upstream repository.
func ghDeletedForkHeads(ctx context.Context, c *http.Client, hdr map[string]string, fullName string) map[string]string {
	out := map[string]string{}
	for page := 1; page <= MaxIssuePages; page++ {
		var prs []ghPullHead
		u := fmt.Sprintf("%s/repos/%s/pulls?state=all&per_page=100&page=%d", GitHubAPI, fullName, page)
		next, err := apiGet(ctx, c, u, hdr, &prs)
		if err != nil {
			break
		}
		for _, p := range prs {
			if len(p.Head.Repo) == 0 || string(p.Head.Repo) == "null" {
				out[p.Head.SHA] = fmt.Sprintf("pr%d-fork-deleted", p.Number)
			}
		}
		if !next || len(prs) == 0 {
			break
		}
	}
	return out
}

// ghPatch fetches one commit as its patch.
func ghPatch(ctx context.Context, c *http.Client, hdr map[string]string, fullName, sha string) ([]byte, error) {
	u := GitHubAPI + "/repos/" + fullName + "/commits/" + sha
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	req.Header.Set("Accept", "application/vnd.github.patch") // after hdr: it carries the JSON type
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return nil, errNotFound // garbage-collected after all
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", u, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}
