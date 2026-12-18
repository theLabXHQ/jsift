package cli

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"io"
	"path"
	"strings"
)

// Local container images: a `docker save` / `podman save` tar (manifest.json
// naming the config and layer files) or an OCI image layout (oci-layout,
// index.json, blobs/sha256/...), plain or gzip-compressed. Their layers are
// scanned like a pulled image's: per-layer attribution and files deleted
// in a later layer, which a plain nested-tar scan loses. The image config
// (ENV, build history with its ARG values) is scanned too.

// tarIndex maps each regular entry of an in-memory tar to its bytes,
// without copying them.
func tarIndex(data []byte, max int) map[string][]byte {
	br := bytes.NewReader(data)
	tr := tar.NewReader(br)
	out := map[string][]byte{}
	for i := 0; i < max; i++ {
		h, err := tr.Next()
		if err != nil {
			break
		}
		if h.Typeflag != tar.TypeReg || h.Size < 0 {
			continue
		}
		off := int64(len(data)) - int64(br.Len())
		if off+h.Size > int64(len(data)) {
			break
		}
		out[strings.TrimPrefix(path.Clean(h.Name), "./")] = data[off : off+h.Size]
	}
	return out
}

// isImageTar reports whether a tar holds an image: its top level names
// manifest.json with layers, or the OCI layout marker.
func isImageTar(data []byte) bool {
	br := bytes.NewReader(data)
	tr := tar.NewReader(br)
	for i := 0; i < 64; i++ {
		h, err := tr.Next()
		if err != nil {
			return false
		}
		switch strings.TrimPrefix(path.Clean(h.Name), "./") {
		case "oci-layout", "manifest.json", "repositories":
			return true
		}
	}
	return false
}

type imageLayer struct {
	file, mediaType string
}

// localImage reads the layer list and config of an image tar.
func localImage(files map[string][]byte) (layers []imageLayer, config []byte, tag string, ok bool) {
	blob := func(digest string) string {
		alg, hex, _ := strings.Cut(digest, ":")
		return "blobs/" + alg + "/" + hex
	}
	// docker save (also written next to the OCI layout by Docker 25+)
	if mb, found := files["manifest.json"]; found {
		var m []struct {
			Config   string
			RepoTags []string
			Layers   []string
		}
		if json.Unmarshal(mb, &m) == nil && len(m) > 0 && len(m[0].Layers) > 0 {
			for _, l := range m[0].Layers {
				layers = append(layers, imageLayer{file: path.Clean(l)})
			}
			if len(m[0].RepoTags) > 0 {
				tag = m[0].RepoTags[0]
			}
			return layers, files[path.Clean(m[0].Config)], tag, true
		}
	}
	// OCI image layout
	ib, found := files["index.json"]
	if !found {
		return nil, nil, "", false
	}
	type desc struct {
		MediaType   string            `json:"mediaType"`
		Digest      string            `json:"digest"`
		Annotations map[string]string `json:"annotations"`
		Platform    *struct {
			OS           string `json:"os"`
			Architecture string `json:"architecture"`
		} `json:"platform"`
	}
	type doc struct {
		Manifests []desc `json:"manifests"`
		Config    desc   `json:"config"`
		Layers    []desc `json:"layers"`
	}
	var d doc
	if json.Unmarshal(ib, &d) != nil {
		return nil, nil, "", false
	}
	for depth := 0; depth < 4 && len(d.Layers) == 0 && len(d.Manifests) > 0; depth++ {
		pick := d.Manifests[0]
		for _, m := range d.Manifests {
			if m.Platform != nil && m.Platform.OS == "linux" && m.Platform.Architecture == "amd64" {
				pick = m
				break
			}
		}
		if tag == "" && pick.Annotations != nil {
			tag = pick.Annotations["org.opencontainers.image.ref.name"]
		}
		var next doc
		if json.Unmarshal(files[blob(pick.Digest)], &next) != nil {
			return nil, nil, "", false
		}
		d = next
	}
	if len(d.Layers) == 0 {
		return nil, nil, "", false
	}
	for _, l := range d.Layers {
		layers = append(layers, imageLayer{file: blob(l.Digest), mediaType: l.MediaType})
	}
	return layers, files[blob(d.Config.Digest)], tag, true
}

// configSteps lists the history steps of an image config that made a layer.
func configSteps(cfg []byte) []string {
	var c struct {
		History []struct {
			CreatedBy  string `json:"created_by"`
			EmptyLayer bool   `json:"empty_layer"`
		} `json:"history"`
	}
	if json.Unmarshal(cfg, &c) != nil {
		return nil
	}
	var steps []string
	for _, h := range c.History {
		if !h.EmptyLayer {
			s := strings.TrimSpace(strings.TrimPrefix(h.CreatedBy, "/bin/sh -c #(nop) "))
			if len(s) > 160 {
				s = s[:160] + "…"
			}
			steps = append(steps, s)
		}
	}
	return steps
}

// scanLocalImage scans an image tar's config and layers. It reports false
// when the tar is not an image, so the caller scans it as a plain tar.
func (e *Engine) scanLocalImage(name string, data []byte) bool {
	files := tarIndex(data, MaxArchiveEntries*4)
	layers, cfg, tag, ok := localImage(files)
	if !ok {
		return false
	}
	ref := name
	if tag != "" {
		ref = name + "(" + tag + ")"
	}
	if len(cfg) > 0 {
		e.scanEntry(ref+"@config.json", cfg, 0)
	}
	e.scanLayers(ref, len(layers), configSteps(cfg), func(li int) (io.ReadCloser, string, bool) {
		b, found := files[layers[li].file]
		if !found {
			e.errorf("%s: layer %d (%s) is not in the archive", name, li+1, layers[li].file)
			return nil, "", true
		}
		return io.NopCloser(bytes.NewReader(b)), layers[li].mediaType, true
	})
	return true
}
