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
	"strings"
	"sync"
)

// More code hosts whose accounts are listed and cloned like --github:
//
//	--huggingface ORG   models, datasets and spaces of a Hugging Face user or
//	                    organisation (HF_TOKEN for private ones); with
//	                    --include-issues also their discussions and pull
//	                    requests (comments and diffs).
//	--bitbucket WS      repositories of a Bitbucket Cloud workspace
//	                    (BITBUCKET_TOKEN, or BITBUCKET_USER and
//	                    BITBUCKET_APP_PASSWORD).
//	--azure-devops ORG[/PROJECT]  Azure Repos (AZURE_DEVOPS_PAT, required).
//	--gitea URL/ORG     a Gitea or Forgejo organisation or user, Codeberg
//	                    included (GITEA_TOKEN).
//
// Every token is sent only to its own host: to the API host for listing
// and to the git host (as an http.extraHeader, see gitAuth) for cloning.

var (
	HuggingFaceAPI = "https://huggingface.co"
	BitbucketAPI   = "https://api.bitbucket.org/2.0"
	AzureDevOpsAPI = "https://dev.azure.com"
)

// MaxHFDiscussions bounds the discussions and pull requests read per
// Hugging Face repository (each one is a request).
var MaxHFDiscussions = 200

// giteaHosts are the Gitea/Forgejo hosts named on the command line: the
// only ones GITEA_TOKEN is given to.
var giteaHosts sync.Map

// forgeGitAuth is the user and token git authenticates with on host h,
// for the hosts of this file.
func forgeGitAuth(h string) (user, tok string) {
	switch {
	case h == "huggingface.co" || h == "hf.co":
		return "hf_user", os.Getenv("HF_TOKEN")
	case h == "bitbucket.org":
		if u, p := os.Getenv("BITBUCKET_USER"), os.Getenv("BITBUCKET_APP_PASSWORD"); u != "" && p != "" {
			return u, p
		}
		return "x-token-auth", os.Getenv("BITBUCKET_TOKEN")
	case h == "dev.azure.com" || strings.HasSuffix(h, ".visualstudio.com"):
		return "", os.Getenv("AZURE_DEVOPS_PAT") // basic auth with an empty user
	}
	if _, ok := giteaHosts.Load(h); ok {
		// Gitea reads the user part as the token when the password is
		// empty or x-oauth-basic
		if tok := os.Getenv("GITEA_TOKEN"); tok != "" {
			return tok, "x-oauth-basic"
		}
	}
	return "", ""
}

type statusError struct {
	url  string
	code int
}

func (e *statusError) Error() string {
	switch e.code {
	case 401, 403, 429:
		return fmt.Sprintf("%s: HTTP %d (rate limited or not allowed: check the token)", e.url, e.code)
	case 203:
		return fmt.Sprintf("%s: HTTP 203 (a sign-in page: the token was refused)", e.url)
	}
	return fmt.Sprintf("%s: HTTP %d", e.url, e.code)
}

// pageGet fetches one JSON page into v. The auth headers are sent only when
// u is on authHost (host:port), so a "next" link that points elsewhere is
// followed without them. It returns the Link rel="next" URL, if any.
func pageGet(ctx context.Context, c *http.Client, u string, hdr, auth map[string]string, authHost string, v any) (string, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", UserAgent)
	req.Header.Set("Accept", "application/json")
	for k, x := range hdr {
		req.Header.Set(k, x)
	}
	if strings.EqualFold(req.URL.Host, authHost) {
		for k, x := range auth {
			req.Header.Set(k, x)
		}
	}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return "", errNotFound
	}
	if resp.StatusCode != 200 {
		return "", &statusError{u, resp.StatusCode}
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/html") {
		return "", fmt.Errorf("%s: answered with an HTML page (a bot check or sign-in page: set the token)", u)
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(v); err != nil {
		return "", fmt.Errorf("%s: %v", u, err)
	}
	return linkNext(resp.Header.Get("Link"), req.URL), nil
}

// linkNext returns the rel="next" target of a Link header, resolved
// against base.
func linkNext(h string, base *url.URL) string {
	for _, part := range strings.Split(h, ",") {
		if !strings.Contains(part, `rel="next"`) {
			continue
		}
		i, j := strings.IndexByte(part, '<'), strings.IndexByte(part, '>')
		if i < 0 || j < i {
			continue
		}
		n, err := base.Parse(strings.TrimSpace(part[i+1 : j]))
		if err != nil {
			return ""
		}
		return n.String()
	}
	return ""
}

func hostOf(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return p.Host
}

// stripUserinfo drops the user@ part clone URLs carry (Bitbucket, Azure).
func stripUserinfo(u string) string {
	p, err := url.Parse(u)
	if err != nil || p.User == nil {
		return u
	}
	p.User = nil
	return p.String()
}

func limitReached(o OrgOptions, n int) bool { return o.Limit > 0 && n >= o.Limit }

// ---- Hugging Face ----

// HuggingFaceTargets lists the models, datasets and spaces of a Hugging
// Face user or organisation as git repositories.
func HuggingFaceTargets(ctx context.Context, account string, o OrgOptions) ([]Target, error) {
	account = strings.TrimPrefix(strings.TrimPrefix(account, "https://"), "http://")
	account = strings.TrimPrefix(strings.TrimPrefix(account, "huggingface.co/"), "hf.co/")
	account = strings.Trim(account, "/")
	if account == "" || strings.Contains(account, "/") {
		return nil, fmt.Errorf("want a user or organisation name, got %q", account)
	}
	c := &http.Client{Timeout: o.Timeout * 3}
	auth := map[string]string{}
	if tok := os.Getenv("HF_TOKEN"); tok != "" {
		auth["Authorization"] = "Bearer " + tok
	}
	apiHost := hostOf(HuggingFaceAPI)
	web := "https://huggingface.co/"
	var out []Target
	n := 0
	for _, kind := range []struct{ api, prefix string }{{"models", ""}, {"datasets", "datasets/"}, {"spaces", "spaces/"}} {
		u := fmt.Sprintf("%s/api/%s?author=%s&limit=1000", HuggingFaceAPI, kind.api, url.QueryEscape(account))
		for page := 0; u != "" && page < 100 && !limitReached(o, n); page++ {
			var rs []struct {
				ID string `json:"id"`
			}
			next, err := pageGet(ctx, c, u, nil, auth, apiHost, &rs)
			if err != nil {
				return out, err
			}
			for _, r := range rs {
				if r.ID == "" || limitReached(o, n) {
					continue
				}
				t := RepoTarget(web + kind.prefix + r.ID)
				out = append(out, t)
				n++
				if o.Issues {
					out = append(out, hfDiscussionsTarget(c, auth, apiHost, kind.api, kind.prefix, r.ID))
				}
			}
			if len(rs) == 0 {
				break
			}
			u = next
		}
	}
	return out, nil
}

// hfDiscussionsTarget: every discussion and pull request of a repository,
// with its events (comments, status changes) and, for pull requests, the
// diff, as one JSON array.
func hfDiscussionsTarget(c *http.Client, auth map[string]string, apiHost, kind, prefix, id string) Target {
	base := fmt.Sprintf("%s/api/%s/%s/discussions", HuggingFaceAPI, kind, id)
	return Target{
		Name: "https://huggingface.co/" + prefix + id + "/discussions.json",
		Load: func(ctx context.Context) ([]byte, error) {
			var nums []int
			for p := 0; p < MaxIssuePages && len(nums) < MaxHFDiscussions; p++ {
				var page struct {
					Discussions []struct {
						Num int `json:"num"`
					} `json:"discussions"`
					Count int `json:"count"`
				}
				if _, err := pageGet(ctx, c, fmt.Sprintf("%s?p=%d", base, p), nil, auth, apiHost, &page); err != nil {
					var se *statusError
					if p > 0 || err == errNotFound || errors.As(err, &se) && se.code == 403 {
						break // discussions disabled, or gated
					}
					return nil, err
				}
				for _, d := range page.Discussions {
					nums = append(nums, d.Num)
				}
				if len(page.Discussions) == 0 || len(nums) >= page.Count {
					break
				}
			}
			if len(nums) > MaxHFDiscussions {
				nums = nums[:MaxHFDiscussions]
			}
			all := []json.RawMessage{}
			for _, num := range nums {
				var d json.RawMessage
				if _, err := pageGet(ctx, c, fmt.Sprintf("%s/%d", base, num), nil, auth, apiHost, &d); err != nil {
					continue
				}
				all = append(all, d)
			}
			return json.Marshal(all)
		},
	}
}

// ---- Bitbucket Cloud ----

type bbRepo struct {
	FullName string          `json:"full_name"`
	Size     int64           `json:"size"` // bytes
	Parent   json.RawMessage `json:"parent"`
	Links    struct {
		Clone []struct {
			Name string `json:"name"`
			Href string `json:"href"`
		} `json:"clone"`
		HTML struct {
			Href string `json:"href"`
		} `json:"html"`
	} `json:"links"`
}

// BitbucketTargets lists the repositories of a Bitbucket Cloud workspace.
func BitbucketTargets(ctx context.Context, workspace string, o OrgOptions) ([]Target, error) {
	workspace = strings.TrimPrefix(strings.TrimPrefix(workspace, "https://"), "bitbucket.org/")
	workspace = strings.Trim(workspace, "/")
	c := &http.Client{Timeout: o.Timeout * 3}
	auth := map[string]string{}
	if u, p := os.Getenv("BITBUCKET_USER"), os.Getenv("BITBUCKET_APP_PASSWORD"); u != "" && p != "" {
		auth["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(u+":"+p))
	} else if tok := os.Getenv("BITBUCKET_TOKEN"); tok != "" {
		auth["Authorization"] = "Bearer " + tok
	}
	apiHost := hostOf(BitbucketAPI)
	var out []Target
	u := BitbucketAPI + "/repositories/" + url.PathEscape(workspace) + "?pagelen=100"
	for page := 0; u != "" && page < 1000 && !limitReached(o, len(out)); page++ {
		var resp struct {
			Values []bbRepo `json:"values"`
			Next   string   `json:"next"`
		}
		if _, err := pageGet(ctx, c, u, nil, auth, apiHost, &resp); err != nil {
			return out, err
		}
		for _, r := range resp.Values {
			fork := len(r.Parent) > 0 && string(r.Parent) != "null"
			if (fork && !o.Forks) || r.Size > MaxRepoKB<<10 || limitReached(o, len(out)) {
				continue
			}
			clone := ""
			for _, l := range r.Links.Clone {
				if l.Name == "https" {
					clone = stripUserinfo(l.Href)
				}
			}
			if clone == "" {
				continue
			}
			t := RepoTarget(clone)
			if r.Links.HTML.Href != "" {
				t.Name = r.Links.HTML.Href
			}
			out = append(out, t)
		}
		u = resp.Next
	}
	return out, nil
}

// ---- Azure DevOps ----

// AzureDevOpsTargets lists the Azure Repos git repositories of an
// organisation, or of one project with ORG/PROJECT.
func AzureDevOpsTargets(ctx context.Context, spec string, o OrgOptions) ([]Target, error) {
	spec = strings.TrimPrefix(strings.TrimPrefix(spec, "https://"), "dev.azure.com/")
	spec = strings.Trim(spec, "/")
	org, project, _ := strings.Cut(spec, "/")
	project, _, _ = strings.Cut(project, "/") // ORG/PROJECT/_git/... pasted from a browser
	if org == "" {
		return nil, errors.New("want ORG or ORG/PROJECT")
	}
	pat := os.Getenv("AZURE_DEVOPS_PAT")
	if pat == "" {
		return nil, errors.New("AZURE_DEVOPS_PAT is required (a personal access token with Code: Read)")
	}
	c := &http.Client{Timeout: o.Timeout * 3}
	auth := map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(":"+pat))}
	u := AzureDevOpsAPI + "/" + url.PathEscape(org)
	if project != "" {
		if p, err := url.PathUnescape(project); err == nil {
			project = p
		}
		u += "/" + url.PathEscape(project)
	}
	u += "/_apis/git/repositories?api-version=7.1"
	var resp struct {
		Value []struct {
			Name       string `json:"name"`
			RemoteURL  string `json:"remoteUrl"`
			WebURL     string `json:"webUrl"`
			Size       int64  `json:"size"` // bytes
			IsFork     bool   `json:"isFork"`
			IsDisabled bool   `json:"isDisabled"`
		} `json:"value"`
	}
	if _, err := pageGet(ctx, c, u, nil, auth, hostOf(AzureDevOpsAPI), &resp); err != nil {
		return nil, err
	}
	var out []Target
	for _, r := range resp.Value {
		if (r.IsFork && !o.Forks) || r.IsDisabled || r.RemoteURL == "" || r.Size > MaxRepoKB<<10 || limitReached(o, len(out)) {
			continue
		}
		t := RepoTarget(stripUserinfo(r.RemoteURL))
		if r.WebURL != "" {
			t.Name = r.WebURL
		}
		out = append(out, t)
	}
	return out, nil
}

// ---- Gitea / Forgejo ----

// GiteaTargets lists the repositories of an organisation or user on a
// Gitea or Forgejo instance: spec is URL/ORG (codeberg.org/org,
// https://git.acme.io/team).
func GiteaTargets(ctx context.Context, spec string, o OrgOptions) ([]Target, error) {
	if !strings.Contains(spec, "://") {
		spec = "https://" + spec
	}
	pu, err := url.Parse(strings.TrimSuffix(spec, "/"))
	if err != nil || pu.Host == "" {
		return nil, fmt.Errorf("want URL/ORG, got %q", spec)
	}
	i := strings.LastIndexByte(pu.Path, '/')
	owner := pu.Path[i+1:]
	if i < 0 || owner == "" {
		return nil, fmt.Errorf("want URL/ORG, got %q", spec)
	}
	base := pu.Scheme + "://" + pu.Host + pu.Path[:i] // instances may live under a sub-path
	giteaHosts.Store(strings.ToLower(pu.Hostname()), true)
	c := &http.Client{Timeout: o.Timeout * 3}
	auth := map[string]string{}
	if tok := os.Getenv("GITEA_TOKEN"); tok != "" {
		auth["Authorization"] = "token " + tok
	}
	var out []Target
	const per = 50 // the default MAX_RESPONSE_ITEMS
	list := func(path string) error {
		for page := 1; page <= 1000 && !limitReached(o, len(out)); page++ {
			var rs []struct {
				FullName string `json:"full_name"`
				CloneURL string `json:"clone_url"`
				HTMLURL  string `json:"html_url"`
				Fork     bool   `json:"fork"`
				Empty    bool   `json:"empty"`
				Size     int64  `json:"size"` // KB
			}
			next, err := pageGet(ctx, c, fmt.Sprintf("%s%s?limit=%d&page=%d", base, path, per, page), nil, auth, pu.Host, &rs)
			if err != nil {
				return err
			}
			for _, r := range rs {
				if (r.Fork && !o.Forks) || r.Empty || r.CloneURL == "" || r.Size > MaxRepoKB || limitReached(o, len(out)) {
					continue
				}
				t := RepoTarget(r.CloneURL)
				if r.HTMLURL != "" {
					t.Name = r.HTMLURL
				}
				out = append(out, t)
			}
			if len(rs) == 0 || (next == "" && len(rs) < per) {
				return nil
			}
		}
		return nil
	}
	esc := url.PathEscape(owner)
	err = list("/api/v1/orgs/" + esc + "/repos")
	if err == errNotFound {
		err = list("/api/v1/users/" + esc + "/repos")
	}
	return out, err
}
