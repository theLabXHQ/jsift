package cli

import (
	"archive/tar"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"
	"time"
)

// Container images pulled straight from a registry (--image): Docker Hub,
// GHCR, Quay, ECR Public or any OCI registry that allows anonymous pulls
// (or takes a token from REGISTRY_TOKEN). Every layer is streamed and its
// files scanned; findings name the layer and the Dockerfile step that
// created it, and files a later layer deletes are flagged: they are gone
// from the running container but still in the image.

// MaxImageBytes bounds the compressed bytes pulled per image.
var MaxImageBytes int64 = 4 << 30

type imageRef struct {
	registry, repo, ref string
}

func parseImageRef(s string) imageRef {
	r := imageRef{registry: "registry-1.docker.io", ref: "latest"}
	s = strings.TrimPrefix(strings.TrimPrefix(s, "docker://"), "oci://")
	if i := strings.Index(s, "@"); i >= 0 {
		r.ref = s[i+1:]
		s = s[:i]
	} else if i := strings.LastIndex(s, ":"); i > strings.LastIndex(s, "/") {
		r.ref = s[i+1:]
		s = s[:i]
	}
	parts := strings.SplitN(s, "/", 2)
	if len(parts) == 2 && (strings.ContainsAny(parts[0], ".:") || parts[0] == "localhost") {
		r.registry, s = parts[0], parts[1]
		if r.registry == "docker.io" {
			r.registry = "registry-1.docker.io"
		}
	}
	if r.registry == "registry-1.docker.io" && !strings.Contains(s, "/") {
		s = "library/" + s
	}
	r.repo = s
	return r
}

type registry struct {
	c     *http.Client
	ref   imageRef
	token string
}

var bearerParam = regexp.MustCompile(`(\w+)="([^"]*)"`)

func (rg *registry) get(ctx context.Context, url string, accept ...string) (*http.Response, error) {
	for attempt := 0; attempt < 2; attempt++ {
		req, err := http.NewRequestWithContext(ctx, "GET", url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", UserAgent)
		for _, a := range accept {
			req.Header.Add("Accept", a)
		}
		if rg.token != "" {
			req.Header.Set("Authorization", "Bearer "+rg.token)
		}
		resp, err := rg.c.Do(req)
		if err != nil {
			return nil, err
		}
		if resp.StatusCode != http.StatusUnauthorized || attempt == 1 {
			if resp.StatusCode != 200 {
				resp.Body.Close()
				return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
			}
			return resp, nil
		}
		// anonymous token: WWW-Authenticate: Bearer realm=...,service=...,scope=...
		ch := resp.Header.Get("Www-Authenticate")
		resp.Body.Close()
		p := map[string]string{}
		for _, m := range bearerParam.FindAllStringSubmatch(ch, -1) {
			p[m[1]] = m[2]
		}
		if p["realm"] == "" {
			return nil, errors.New("registry wants credentials (set REGISTRY_TOKEN)")
		}
		tu := p["realm"] + "?service=" + p["service"] + "&scope=" + p["scope"]
		if p["scope"] == "" {
			tu += "repository:" + rg.ref.repo + ":pull"
		}
		treq, _ := http.NewRequestWithContext(ctx, "GET", tu, nil)
		treq.Header.Set("User-Agent", UserAgent)
		tresp, err := rg.c.Do(treq)
		if err != nil {
			return nil, err
		}
		var tok struct {
			Token       string `json:"token"`
			AccessToken string `json:"access_token"`
		}
		json.NewDecoder(io.LimitReader(tresp.Body, 1<<20)).Decode(&tok)
		tresp.Body.Close()
		rg.token = tok.Token
		if rg.token == "" {
			rg.token = tok.AccessToken
		}
		if rg.token == "" {
			return nil, errors.New("registry gave no anonymous token")
		}
	}
	return nil, errors.New("unreachable")
}

const (
	mtOCIIndex    = "application/vnd.oci.image.index.v1+json"
	mtOCIManifest = "application/vnd.oci.image.manifest.v1+json"
	mtDockerList  = "application/vnd.docker.distribution.manifest.list.v2+json"
	mtDockerMan   = "application/vnd.docker.distribution.manifest.v2+json"
)

type manifest struct {
	MediaType string `json:"mediaType"`
	Config    struct {
		Digest string `json:"digest"`
	} `json:"config"`
	Layers []struct {
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
		MediaType string `json:"mediaType"`
	} `json:"layers"`
	Manifests []struct {
		Digest   string `json:"digest"`
		Platform struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	} `json:"manifests"`
}

// manifestOne reads one manifest or index, without following an index to
// a platform.
func (rg *registry) manifestOne(ctx context.Context, ref string) (*manifest, error) {
	resp, err := rg.get(ctx, "https://"+rg.ref.registry+"/v2/"+rg.ref.repo+"/manifests/"+ref, mtOCIIndex, mtOCIManifest, mtDockerList, mtDockerMan)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var m manifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&m); err != nil {
		return nil, err
	}
	return &m, nil
}

func (rg *registry) manifest(ctx context.Context, ref string) (*manifest, error) {
	m, err := rg.manifestOne(ctx, ref)
	if err != nil {
		return nil, err
	}
	if len(m.Manifests) > 0 { // index: linux/amd64, else the first
		pick := m.Manifests[0].Digest
		for _, x := range m.Manifests {
			if x.Platform.OS == "linux" && x.Platform.Architecture == "amd64" {
				pick = x.Digest
				break
			}
		}
		return rg.manifest(ctx, pick)
	}
	return m, nil
}

// config fetches the image config: ENV, labels and the build history,
// whose steps name what made each layer (and hold ARG values).
func (rg *registry) config(ctx context.Context, cfgDigest string) []byte {
	resp, err := rg.get(ctx, "https://"+rg.ref.registry+"/v2/"+rg.ref.repo+"/blobs/"+cfgDigest)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	return b
}

// ImageAllPlatforms scans every platform of a multi-platform image
// instead of linux/amd64 alone: the same build can ship a secret on one
// architecture and not another.
var ImageAllPlatforms bool

// scanImage pulls and scans one image reference.
func (e *Engine) scanImage(ctx context.Context, ref string) {
	r := parseImageRef(ref)
	rg := &registry{c: &http.Client{Timeout: 30 * time.Minute}, ref: r, token: os.Getenv("REGISTRY_TOKEN")}
	if ImageAllPlatforms {
		if idx, err := rg.manifestOne(ctx, r.ref); err == nil && len(idx.Manifests) > 0 {
			for _, x := range idx.Manifests {
				name := ref
				if x.Platform.OS != "" {
					name += "@" + x.Platform.OS + "/" + x.Platform.Architecture
				} else {
					name += "@" + x.Digest
				}
				m, err := rg.manifest(ctx, x.Digest)
				if err != nil {
					e.errorf("%s: %v", name, err)
					continue
				}
				e.scanImageManifest(ctx, rg, r, name, m)
			}
			return
		}
	}
	m, err := rg.manifest(ctx, r.ref)
	if err != nil {
		e.errorf("%s: %v", ref, err)
		return
	}
	e.scanImageManifest(ctx, rg, r, ref, m)
}

// scanImageManifest scans the config and layers of one resolved manifest.
func (e *Engine) scanImageManifest(ctx context.Context, rg *registry, r imageRef, ref string, m *manifest) {
	cfg := rg.config(ctx, m.Config.Digest)
	if len(cfg) > 0 {
		e.scanEntry(ref+"@config.json", cfg, 0)
	}
	steps := configSteps(cfg)
	var total int64
	e.scanLayers(ref, len(m.Layers), steps, func(li int) (io.ReadCloser, string, bool) {
		l := m.Layers[li]
		if total += l.Size; total > MaxImageBytes {
			e.errorf("%s: stopped after %d layers (over %d bytes)", ref, li, MaxImageBytes)
			return nil, "", false
		}
		resp, err := rg.get(ctx, "https://"+r.registry+"/v2/"+r.repo+"/blobs/"+l.Digest)
		if err != nil {
			e.errorf("%s layer %d: %v", ref, li+1, err)
			return nil, "", true
		}
		return resp.Body, l.MediaType, true
	})
}

// scanLayers scans an image's layers in order. open returns layer li's
// blob and media type; ok false stops. Each finding is tagged with the
// layer (and the history step) that wrote its file, and with the layer
// that deleted it, if any: a deleted file stays in the image.
func (e *Engine) scanLayers(ref string, n int, steps []string, open func(li int) (io.ReadCloser, string, bool)) {
	type origin struct {
		layer int
		names []string
	}
	files := map[string]*origin{} // path -> layer that last wrote it
	deleted := map[string]int{}   // finding source prefix -> layer that deleted the file
	for li := 0; li < n; li++ {
		blob, mediaType, ok := open(li)
		if !ok {
			break
		}
		if blob == nil {
			continue
		}
		step := ""
		if li < len(steps) {
			step = steps[li]
		}
		br := bufio.NewReader(blob)
		var rd io.Reader = br
		if magic, _ := br.Peek(2); !strings.Contains(mediaType, "zstd") && len(magic) == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
			if gz, err := gzip.NewReader(br); err == nil {
				rd = gz
			}
		}
		tr := tar.NewReader(rd)
		for {
			h, err := tr.Next()
			if err != nil {
				break
			}
			p := "/" + strings.TrimPrefix(path.Clean(h.Name), "/")
			dir, base := path.Split(p)
			if strings.HasPrefix(base, ".wh.") { // whiteout: a deletion
				gone := path.Join(dir, strings.TrimPrefix(base, ".wh."))
				for fp, o := range files {
					if fp == gone || strings.HasPrefix(fp, gone+"/") {
						for _, n := range o.names {
							deleted[n] = li + 1
						}
					}
				}
				continue
			}
			if h.Typeflag != tar.TypeReg || h.Size <= 0 || h.Size > MaxArchiveEntry || imageNoise(p) {
				continue
			}
			data, err := io.ReadAll(io.LimitReader(tr, MaxArchiveEntry))
			if err != nil {
				break
			}
			name := fmt.Sprintf("%s@layer%d:%s", ref, li+1, p)
			files[p] = &origin{li + 1, []string{name}}
			before := e.count()
			e.scanEntry(name, data, 0)
			e.tagLayer(before, name, li+1, step)
		}
		blob.Close()
	}
	e.markDeleted(deleted)
}

// imageNoise skips files of OS packages that never hold an app's secrets.
func imageNoise(p string) bool {
	for _, pre := range []string{"/usr/share/doc/", "/usr/share/man/", "/usr/share/locale/", "/usr/share/zoneinfo/", "/usr/share/i18n/",
		"/usr/lib/x86_64-linux-gnu/", "/lib/x86_64-linux-gnu/", "/usr/share/perl", "/usr/lib/python3/dist-packages/", "/var/lib/dpkg/", "/var/cache/"} {
		if strings.HasPrefix(p, pre) {
			return true
		}
	}
	return false
}

func (e *Engine) tagLayer(before int, name string, layer int, step string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := before; i < len(e.findings); i++ {
		f := &e.findings[i]
		if !strings.HasPrefix(f.Location.Source, name) {
			continue
		}
		x := map[string]string{}
		for k, v := range f.Extra {
			x[k] = v
		}
		x["layer"] = fmt.Sprint(layer)
		if step != "" {
			x["layer_step"] = step
		}
		f.Extra = x
	}
}

func (e *Engine) markDeleted(deleted map[string]int) {
	if len(deleted) == 0 {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.findings {
		f := &e.findings[i]
		for n, l := range deleted {
			if strings.HasPrefix(f.Location.Source, n) {
				f.Extra["deleted_in_layer"] = fmt.Sprint(l)
				f.Note = strings.TrimSpace(f.Note + fmt.Sprintf(" The file is deleted in layer %d but stays in the image: anyone who pulls it can read this.", l))
			}
		}
	}
}
