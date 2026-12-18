package cli

import (
	"context"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Cloud storage and API workspaces as sources:
//
//	--s3 bucket[/prefix]   objects of an S3 bucket that allows anonymous listing
//	--gcs bucket[/prefix]  objects of a public Google Cloud Storage bucket
//	--postman ID           collections and environments of a Postman workspace
//	                       (POSTMAN_API_KEY), where API keys are often saved
//
// Objects are fetched over HTTPS like any URL target and scanned by type.

// MaxBucketObjects bounds the objects listed per bucket.
var MaxBucketObjects = 5000

var skipObjectExt = map[string]bool{".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".webp": true, ".mp4": true,
	".mov": true, ".avi": true, ".mp3": true, ".wav": true, ".ttf": true, ".woff": true, ".woff2": true, ".ico": true, ".heic": true}

func splitBucket(s string) (bucket, prefix string) {
	s = strings.TrimPrefix(strings.TrimPrefix(s, "s3://"), "gs://")
	bucket, prefix, _ = strings.Cut(s, "/")
	return
}

func objectWanted(key string, size int64, max int64) bool {
	if strings.HasSuffix(key, "/") || (max > 0 && size > max) {
		return false
	}
	i := strings.LastIndexByte(key, '.')
	return i < 0 || !skipObjectExt[strings.ToLower(key[i:])]
}

// S3Targets lists a bucket anonymously (ListObjectsV2) and returns its
// objects as URL targets.
func S3Targets(ctx context.Context, spec string, maxSize int64, timeout time.Duration) ([]Target, error) {
	bucket, prefix := splitBucket(spec)
	c := &http.Client{Timeout: timeout * 3}
	base := strings.Replace(S3Base, "{bucket}", bucket, 1)
	var out []Target
	token := ""
	for len(out) < MaxBucketObjects {
		q := url.Values{"list-type": {"2"}, "max-keys": {"1000"}}
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		if token != "" {
			q.Set("continuation-token", token)
		}
		body, err := getBody(ctx, c, base+"?"+q.Encode(), nil)
		if err != nil {
			return out, err
		}
		var res struct {
			Contents []struct {
				Key  string `xml:"Key"`
				Size int64  `xml:"Size"`
			} `xml:"Contents"`
			Truncated bool   `xml:"IsTruncated"`
			Next      string `xml:"NextContinuationToken"`
		}
		if err := xml.Unmarshal(body, &res); err != nil {
			return out, fmt.Errorf("s3 %s: %v", bucket, err)
		}
		for _, o := range res.Contents {
			if objectWanted(o.Key, o.Size, maxSize) && len(out) < MaxBucketObjects {
				out = append(out, Target{Name: "s3://" + bucket + "/" + o.Key, URL: base + escapePath(o.Key)})
			}
		}
		if !res.Truncated || res.Next == "" {
			break
		}
		token = res.Next
	}
	return out, nil
}

// GCSTargets lists a public bucket with the JSON API.
func GCSTargets(ctx context.Context, spec string, maxSize int64, timeout time.Duration) ([]Target, error) {
	bucket, prefix := splitBucket(spec)
	c := &http.Client{Timeout: timeout * 3}
	var out []Target
	page := ""
	for len(out) < MaxBucketObjects {
		q := url.Values{"maxResults": {"1000"}}
		if prefix != "" {
			q.Set("prefix", prefix)
		}
		if page != "" {
			q.Set("pageToken", page)
		}
		body, err := getBody(ctx, c, GCSBase+"/storage/v1/b/"+url.PathEscape(bucket)+"/o?"+q.Encode(), nil)
		if err != nil {
			return out, err
		}
		var res struct {
			Items []struct {
				Name string `json:"name"`
				Size string `json:"size"`
			} `json:"items"`
			Next string `json:"nextPageToken"`
		}
		if err := json.Unmarshal(body, &res); err != nil {
			return out, fmt.Errorf("gcs %s: %v", bucket, err)
		}
		for _, o := range res.Items {
			var size int64
			fmt.Sscan(o.Size, &size)
			if objectWanted(o.Name, size, maxSize) && len(out) < MaxBucketObjects {
				out = append(out, Target{Name: "gs://" + bucket + "/" + o.Name, URL: GCSBase + "/" + bucket + "/" + escapePath(o.Name)})
			}
		}
		if res.Next == "" {
			break
		}
		page = res.Next
	}
	return out, nil
}

func escapePath(key string) string {
	parts := strings.Split(key, "/")
	for i, p := range parts {
		parts[i] = url.PathEscape(p)
	}
	return strings.Join(parts, "/")
}

// Service bases (variables for tests).
var (
	S3Base  = "https://{bucket}.s3.amazonaws.com/"
	GCSBase = "https://storage.googleapis.com"
)

// PostmanAPI is the Postman API base.
var PostmanAPI = "https://api.getpostman.com"

// PostmanTargets returns the collections and environments of a workspace
// (or one collection, by its uid) as preloaded JSON targets.
func PostmanTargets(ctx context.Context, id string, timeout time.Duration) ([]Target, error) {
	key := os.Getenv("POSTMAN_API_KEY")
	if key == "" {
		return nil, fmt.Errorf("set POSTMAN_API_KEY")
	}
	c := &http.Client{Timeout: timeout * 3}
	hdr := map[string]string{"X-Api-Key": key}
	body, err := getBody(ctx, c, PostmanAPI+"/workspaces/"+url.PathEscape(id), hdr)
	var items []struct{ kind, uid, name string }
	if err == nil {
		var ws struct {
			Workspace struct {
				Collections []struct {
					UID  string `json:"uid"`
					Name string `json:"name"`
				} `json:"collections"`
				Environments []struct {
					UID  string `json:"uid"`
					Name string `json:"name"`
				} `json:"environments"`
			} `json:"workspace"`
		}
		if err := json.Unmarshal(body, &ws); err != nil {
			return nil, err
		}
		for _, x := range ws.Workspace.Collections {
			items = append(items, struct{ kind, uid, name string }{"collections", x.UID, x.Name})
		}
		for _, x := range ws.Workspace.Environments {
			items = append(items, struct{ kind, uid, name string }{"environments", x.UID, x.Name})
		}
	} else {
		items = append(items, struct{ kind, uid, name string }{"collections", id, id}) // a collection uid
	}
	var out []Target
	for _, it := range items {
		b, err := getBody(ctx, c, PostmanAPI+"/"+it.kind+"/"+url.PathEscape(it.uid), hdr)
		if err != nil {
			continue
		}
		out = append(out, Target{Name: "postman:" + it.kind + "/" + it.name + ".json", Data: b, HasData: true})
	}
	if len(out) == 0 && err != nil {
		return nil, err
	}
	return out, nil
}

func getBody(ctx context.Context, c *http.Client, u string, hdr map[string]string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", UserAgent)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", redactURL(u), resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 64<<20))
}

func redactURL(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i]
	}
	return u
}
