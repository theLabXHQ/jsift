package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"
)

// Remote git repositories (--repo) and every repository of a GitHub
// organisation or user (--github) or a GitLab group or user (--gitlab).
// Each repository is mirror-cloned into a temporary directory, so every
// ref the server advertises comes along: branches, tags and, on GitHub
// and GitLab, the heads of all pull/merge requests, including closed
// ones and ones from forks that were since deleted. Then the whole
// history is scanned: HEAD as the current version, everything else with
// commit, author and the commit that removed it.
//
// GITHUB_TOKEN and GITLAB_TOKEN are used for private repositories and
// higher API limits; they are sent only to their own host.

// MaxRepoKB skips repositories larger than this (as reported by the API).
var MaxRepoKB int64 = 4 << 20 // 4 GB

// RepoTarget is a remote repository to clone and scan.
func RepoTarget(u string) Target {
	u = strings.TrimSpace(u)
	if !strings.Contains(u, "://") && !strings.HasPrefix(u, "git@") {
		u = "https://" + u
	}
	return Target{Name: u, Repo: u}
}

// gitAuth returns the environment that authenticates git to host.
func gitAuth(rawURL string) []string {
	h := repoHost(rawURL)
	user, tok := "", ""
	switch {
	case h == "github.com" || strings.HasSuffix(h, ".github.com"):
		user, tok = "x-access-token", os.Getenv("GITHUB_TOKEN")
	case h == gitlabHost():
		user, tok = "oauth2", os.Getenv("GITLAB_TOKEN")
	default:
		user, tok = forgeGitAuth(h) // remote2.go
	}
	if tok == "" {
		return nil
	}
	cred := base64.StdEncoding.EncodeToString([]byte(user + ":" + tok))
	// GIT_CONFIG_* keeps the token out of the process list
	return []string{"GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0=Authorization: Basic " + cred}
}

func repoHost(rawURL string) string {
	if strings.HasPrefix(rawURL, "git@") {
		h, _, _ := strings.Cut(strings.TrimPrefix(rawURL, "git@"), ":")
		return strings.ToLower(h)
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// scanRemote clones one repository and scans it.
func (e *Engine) scanRemote(ctx context.Context, t Target) {
	dir, err := os.MkdirTemp("", "jsift-repo-")
	if err != nil {
		e.errorf("%s: %v", t.Name, err)
		return
	}
	defer os.RemoveAll(dir)
	cmd := exec.CommandContext(ctx, "git", "clone", "--mirror", "--quiet", "--", t.Repo, dir)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_ASKPASS=true", "GCM_INTERACTIVE=never")
	cmd.Env = append(cmd.Env, gitAuth(t.Repo)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		msg := strings.TrimSpace(string(out))
		if msg == "" {
			msg = err.Error()
		}
		e.errorf("%s: git clone: %s", t.Name, firstLine(msg))
		return
	}
	display := strings.TrimSuffix(strings.TrimSuffix(t.Repo, "/"), ".git")
	e.scanRepo(ctx, dir, display, true)
}

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

// OrgOptions controls which repositories of an account are listed.
type OrgOptions struct {
	Forks   bool // include forks
	Gists   bool // include the account's gists (GitHub users)
	Members bool // include public repositories of the organisation's members (GitHub)
	Issues  bool // include issues, pull requests, their comments and Actions logs (GitHub)
	// Dangling: also scan the commits GitHub still serves that no ref
	// points at (force-pushed heads, pull requests from deleted forks).
	Dangling bool
	Limit    int // at most this many repositories in all (0: no limit)
	Timeout  time.Duration
}

var (
	GitHubAPI = "https://api.github.com"
)

func gitlabHost() string {
	if u := os.Getenv("GITLAB_URL"); u != "" {
		return repoHost(u)
	}
	return "gitlab.com"
}

func gitlabAPI() string {
	if u := os.Getenv("GITLAB_URL"); u != "" {
		return strings.TrimSuffix(u, "/") + "/api/v4"
	}
	return "https://gitlab.com/api/v4"
}

// apiGet fetches a JSON list page. It returns errNotFound on 404.
var errNotFound = errors.New("not found")

func apiGet(ctx context.Context, c *http.Client, u string, hdr map[string]string, v any) (next bool, err error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for k, x := range hdr {
		req.Header.Set(k, x)
	}
	resp, err := c.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == 404:
		return false, errNotFound
	case resp.StatusCode == 403 || resp.StatusCode == 429:
		return false, fmt.Errorf("%s: HTTP %d (rate limited? set a token)", u, resp.StatusCode)
	case resp.StatusCode != 200:
		return false, fmt.Errorf("%s: HTTP %d", u, resp.StatusCode)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(v); err != nil {
		return false, err
	}
	return strings.Contains(resp.Header.Get("Link"), `rel="next"`) || resp.Header.Get("X-Next-Page") != "", nil
}

type ghRepo struct {
	FullName string `json:"full_name"`
	CloneURL string `json:"clone_url"`
	Fork     bool   `json:"fork"`
	Size     int64  `json:"size"` // KB
}

type ghGist struct {
	GitPullURL string `json:"git_pull_url"`
	HTMLURL    string `json:"html_url"`
}

// GitHubTargets lists the repositories of a GitHub organisation or user.
func GitHubTargets(ctx context.Context, account string, o OrgOptions) ([]Target, error) {
	account = strings.Trim(strings.TrimPrefix(strings.TrimPrefix(account, "https://"), "github.com/"), "/")
	c := &http.Client{Timeout: o.Timeout * 3}
	hdr := map[string]string{"Accept": "application/vnd.github+json"}
	if tok := os.Getenv("GITHUB_TOKEN"); tok != "" {
		hdr["Authorization"] = "Bearer " + tok
	}
	var out []Target
	seen := map[string]bool{}
	nRepos := 0 // --max-repos counts repositories and gists, not their issue lists
	full := func() bool { return o.Limit > 0 && nRepos >= o.Limit }
	addRepos := func(base string) (bool, error) {
		for page := 1; !full(); page++ {
			var rs []ghRepo
			next, err := apiGet(ctx, c, fmt.Sprintf("%s&per_page=100&page=%d", base, page), hdr, &rs)
			if err != nil {
				return page > 1, err
			}
			for _, r := range rs {
				if (r.Fork && !o.Forks) || r.Size > MaxRepoKB || seen[r.CloneURL] || full() {
					continue
				}
				seen[r.CloneURL] = true
				t := RepoTarget(r.CloneURL)
				t.Name = "https://github.com/" + r.FullName
				out = append(out, t)
				nRepos++
				if o.Issues {
					out = append(out, ghContentTargets(c, hdr, r.FullName)...)
				}
				if o.Dangling {
					out = append(out, ghDanglingTargets(ctx, c, hdr, r.FullName)...)
				}
			}
			if !next || len(rs) == 0 {
				return true, nil
			}
		}
		return true, nil
	}
	isOrg := true
	if _, err := addRepos(GitHubAPI + "/orgs/" + url.PathEscape(account) + "/repos?type=all"); err == errNotFound {
		isOrg = false
		if _, err := addRepos(GitHubAPI + "/users/" + url.PathEscape(account) + "/repos?type=owner"); err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, err
	}
	var users []string
	if !isOrg {
		users = append(users, account)
	}
	if isOrg && o.Members {
		for page := 1; page <= 50; page++ {
			var ms []struct {
				Login string `json:"login"`
			}
			next, err := apiGet(ctx, c, fmt.Sprintf("%s/orgs/%s/public_members?per_page=100&page=%d", GitHubAPI, url.PathEscape(account), page), hdr, &ms)
			if err != nil {
				return out, err
			}
			for _, m := range ms {
				users = append(users, m.Login)
			}
			if !next {
				break
			}
		}
		for _, u := range users {
			if _, err := addRepos(GitHubAPI + "/users/" + url.PathEscape(u) + "/repos?type=owner"); err != nil && err != errNotFound {
				return out, err
			}
		}
	}
	if o.Gists {
		for _, u := range users {
			for page := 1; !full() && page <= 30; page++ {
				var gs []ghGist
				next, err := apiGet(ctx, c, fmt.Sprintf("%s/users/%s/gists?per_page=100&page=%d", GitHubAPI, url.PathEscape(u), page), hdr, &gs)
				if err != nil {
					break
				}
				for _, g := range gs {
					if g.GitPullURL != "" && !seen[g.GitPullURL] && !full() {
						seen[g.GitPullURL] = true
						t := RepoTarget(g.GitPullURL)
						t.Name = g.HTMLURL
						out = append(out, t)
						nRepos++
					}
				}
				if !next {
					break
				}
			}
		}
	}
	return out, nil
}

type glProject struct {
	PathWithNamespace string          `json:"path_with_namespace"`
	HTTPURL           string          `json:"http_url_to_repo"`
	WebURL            string          `json:"web_url"`
	ForkedFrom        json.RawMessage `json:"forked_from_project"`
	Statistics        struct {
		RepositorySize int64 `json:"repository_size"` // bytes
	} `json:"statistics"`
}

// GitLabTargets lists the projects of a GitLab group (with subgroups) or
// user. GITLAB_URL points at a self-managed instance.
func GitLabTargets(ctx context.Context, account string, o OrgOptions) ([]Target, error) {
	if strings.Contains(account, "://") {
		if u, err := url.Parse(account); err == nil {
			os.Setenv("GITLAB_URL", u.Scheme+"://"+u.Host)
			account = u.Path
		}
	}
	account = strings.Trim(strings.TrimPrefix(account, "gitlab.com/"), "/")
	c := &http.Client{Timeout: o.Timeout * 3}
	hdr := map[string]string{}
	if tok := os.Getenv("GITLAB_TOKEN"); tok != "" {
		hdr["PRIVATE-TOKEN"] = tok
	}
	var out []Target
	list := func(base string) error {
		for page := 1; o.Limit <= 0 || len(out) < o.Limit; page++ {
			var ps []glProject
			next, err := apiGet(ctx, c, fmt.Sprintf("%s&per_page=100&page=%d", base, page), hdr, &ps)
			if err != nil {
				return err
			}
			for _, p := range ps {
				fork := len(p.ForkedFrom) > 0 && string(p.ForkedFrom) != "null"
				if (fork && !o.Forks) || p.HTTPURL == "" || p.Statistics.RepositorySize > MaxRepoKB<<10 {
					continue
				}
				if o.Limit > 0 && len(out) >= o.Limit {
					break
				}
				t := RepoTarget(p.HTTPURL)
				t.Name = p.WebURL
				out = append(out, t)
			}
			if !next || len(ps) == 0 {
				return nil
			}
		}
		return nil
	}
	esc := url.PathEscape(account)
	err := list(gitlabAPI() + "/groups/" + esc + "/projects?include_subgroups=true&archived=false&simple=false")
	if err == errNotFound {
		err = list(gitlabAPI() + "/users/" + esc + "/projects?simple=false")
	}
	return out, err
}
