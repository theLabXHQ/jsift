package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Build logs and search indexes, where a credential ends up after it was
// used rather than where it was written:
//
//	--circleci gh/org/repo     recent pipelines: every job's console log
//	                            (CIRCLECI_TOKEN)
//	--travis owner/repo        recent builds: every job's log
//	                            (TRAVIS_TOKEN)
//	--elasticsearch URL[/index] documents of an index, newest first
//	                            (ELASTIC_API_KEY, or ELASTIC_USER /
//	                             ELASTIC_PASSWORD)
//
// A build log prints what the job echoed, and an index holds whatever was
// logged into it: both are read-only GETs (Elasticsearch's search is a
// GET with the query in the URL).

var (
	CircleCIAPI = "https://circleci.com/api"
	TravisAPI   = "https://api.travis-ci.com"
	// MaxCIJobs bounds the job logs read per repository.
	MaxCIJobs = 50
	// MaxESDocs bounds the documents read per Elasticsearch index.
	MaxESDocs = 1000
)

// CircleCITargets lists the console logs of the recent jobs of a project.
// The spec is CircleCI's project slug: gh/org/repo, bb/org/repo or
// circleci/<org-id>/<project-id>.
func CircleCITargets(ctx context.Context, spec string, timeout time.Duration) ([]Target, error) {
	slug := strings.Trim(spec, "/")
	if strings.Count(slug, "/") != 2 {
		return nil, fmt.Errorf("circleci: want a project slug like gh/org/repo, got %q", slug)
	}
	hdr := map[string]string{}
	if t := os.Getenv("CIRCLECI_TOKEN"); t != "" {
		hdr["Circle-Token"] = t
	}
	c := &http.Client{Timeout: timeout * 3}

	var pipelines struct {
		Items []struct {
			ID string `json:"id"`
		} `json:"items"`
	}
	b, err := collabGet(ctx, c, CircleCIAPI+"/v2/project/"+slug+"/pipeline", hdr)
	if err != nil {
		return nil, fmt.Errorf("circleci: %v", err)
	}
	if err := json.Unmarshal(b, &pipelines); err != nil {
		return nil, fmt.Errorf("circleci: %v", err)
	}

	var out []Target
	jobs := 0
	for _, p := range pipelines.Items {
		if jobs >= MaxCIJobs {
			break
		}
		var wfs struct {
			Items []struct {
				ID string `json:"id"`
			} `json:"items"`
		}
		b, err := collabGet(ctx, c, CircleCIAPI+"/v2/pipeline/"+p.ID+"/workflow", hdr)
		if err != nil || json.Unmarshal(b, &wfs) != nil {
			continue
		}
		for _, w := range wfs.Items {
			if jobs >= MaxCIJobs {
				break
			}
			var js struct {
				Items []struct {
					Number int    `json:"job_number"`
					Name   string `json:"name"`
				} `json:"items"`
			}
			b, err := collabGet(ctx, c, CircleCIAPI+"/v2/workflow/"+w.ID+"/job", hdr)
			if err != nil || json.Unmarshal(b, &js) != nil {
				continue
			}
			for _, j := range js.Items {
				if j.Number == 0 || jobs >= MaxCIJobs {
					continue
				}
				jobs++
				num, name := j.Number, j.Name
				out = append(out, Target{
					Name: fmt.Sprintf("circleci://%s/%d-%s.log", slug, num, name),
					Load: func(ctx context.Context) ([]byte, error) {
						return circleJobLog(ctx, c, hdr, slug, num)
					},
				})
			}
		}
	}
	return out, nil
}

// circleJobLog joins the output of every step of a job. The step outputs
// live behind per-step URLs the v1.1 job detail names.
func circleJobLog(ctx context.Context, c *http.Client, hdr map[string]string, slug string, num int) ([]byte, error) {
	u := fmt.Sprintf("%s/v1.1/project/%s/%d", CircleCIAPI, slug, num)
	b, err := collabGet(ctx, c, u, hdr)
	if err != nil {
		return nil, err
	}
	var job struct {
		Steps []struct {
			Name    string `json:"name"`
			Actions []struct {
				OutputURL string `json:"output_url"`
				Output    string `json:"output"`
			} `json:"actions"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(b, &job); err != nil {
		return nil, err
	}
	var sb strings.Builder
	for _, s := range job.Steps {
		for _, a := range s.Actions {
			sb.WriteString("# step: " + s.Name + "\n")
			if a.Output != "" {
				sb.WriteString(a.Output + "\n")
				continue
			}
			if a.OutputURL == "" {
				continue
			}
			// the output URL is pre-signed storage: no token goes with it
			ob, err := collabGet(ctx, c, a.OutputURL, nil)
			if err != nil {
				continue
			}
			sb.Write(ob)
			sb.WriteString("\n")
		}
	}
	return []byte(sb.String()), nil
}

// TravisCITargets lists the logs of the recent jobs of a repository.
func TravisCITargets(ctx context.Context, spec string, timeout time.Duration) ([]Target, error) {
	repo := strings.Trim(spec, "/")
	if strings.Count(repo, "/") != 1 {
		return nil, fmt.Errorf("travis: want owner/repo, got %q", repo)
	}
	hdr := map[string]string{"Travis-API-Version": "3"}
	if t := os.Getenv("TRAVIS_TOKEN"); t != "" {
		hdr["Authorization"] = "token " + t
	}
	c := &http.Client{Timeout: timeout * 3}
	u := TravisAPI + "/repo/" + url.PathEscape(repo) + "/builds?limit=25&sort_by=started_at:desc"
	b, err := collabGet(ctx, c, u, hdr)
	if err != nil {
		return nil, fmt.Errorf("travis: %v", err)
	}
	var builds struct {
		Builds []struct {
			Number string `json:"number"`
			Jobs   []struct {
				ID json.Number `json:"id"`
			} `json:"jobs"`
		} `json:"builds"`
	}
	if err := json.Unmarshal(b, &builds); err != nil {
		return nil, fmt.Errorf("travis: %v", err)
	}
	var out []Target
	for _, bl := range builds.Builds {
		for _, j := range bl.Jobs {
			if len(out) >= MaxCIJobs {
				return out, nil
			}
			id := j.ID.String()
			out = append(out, Target{
				Name: "travis://" + repo + "/" + bl.Number + "/job-" + id + ".log",
				Load: func(ctx context.Context) ([]byte, error) {
					return collabGet(ctx, c, TravisAPI+"/job/"+id+"/log.txt", hdr)
				},
			})
		}
	}
	return out, nil
}

// ElasticsearchTargets reads the documents of an index. The spec is the
// cluster URL with an optional index path; without one, every index the
// credentials can list is read.
func ElasticsearchTargets(ctx context.Context, spec string, timeout time.Duration) ([]Target, error) {
	u, err := url.Parse(strings.TrimRight(spec, "/"))
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("elasticsearch: want a cluster URL, got %q", spec)
	}
	base := u.Scheme + "://" + u.Host
	index := strings.Trim(u.Path, "/")
	hdr := map[string]string{}
	switch {
	case os.Getenv("ELASTIC_API_KEY") != "":
		hdr["Authorization"] = "ApiKey " + os.Getenv("ELASTIC_API_KEY")
	case os.Getenv("ELASTIC_PASSWORD") != "":
		user := os.Getenv("ELASTIC_USER")
		if user == "" {
			user = "elastic"
		}
		hdr["Authorization"] = "Basic " + base64.StdEncoding.EncodeToString([]byte(user+":"+os.Getenv("ELASTIC_PASSWORD")))
	}
	c := &http.Client{Timeout: timeout * 3}

	indexes := []string{index}
	if index == "" {
		b, err := collabGet(ctx, c, base+"/_cat/indices?format=json&h=index", hdr)
		if err != nil {
			return nil, fmt.Errorf("elasticsearch: %v", err)
		}
		var cat []struct {
			Index string `json:"index"`
		}
		if err := json.Unmarshal(b, &cat); err != nil {
			return nil, fmt.Errorf("elasticsearch: %v", err)
		}
		indexes = indexes[:0]
		for _, i := range cat {
			if !strings.HasPrefix(i.Index, ".") { // system indexes
				indexes = append(indexes, i.Index)
			}
		}
		if len(indexes) > MaxSourceItems {
			indexes = indexes[:MaxSourceItems]
		}
	}

	out := make([]Target, 0, len(indexes))
	for _, idx := range indexes {
		idx := idx
		out = append(out, Target{
			Name: base + "/" + idx + "/_search.json",
			Load: func(ctx context.Context) ([]byte, error) {
				q := base + "/" + url.PathEscape(idx) + "/_search?size=" + strconv.Itoa(MaxESDocs)
				return collabGet(ctx, c, q, hdr)
			},
		})
	}
	return out, nil
}
