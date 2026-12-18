package cli

import (
	"archive/tar"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/scan"
)

func tarOf(t *testing.T, files ...[2]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range files {
		if err := tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		tw.Write([]byte(f[1]))
	}
	tw.Close()
	return buf.Bytes()
}

func digestOf(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// imageFixture: layer 1 writes /app/.env with a key, layer 2 deletes it;
// the config's ENV holds a second key.
func imageFixture(t *testing.T) (l1, l2, cfg []byte, key, envKey string) {
	key = testKey()
	envKey = "sk_" + "live_" + strings.Repeat("Ab3", 33)[:99]
	envKey = envKey[:len(envKey)-7] + "Zq81xYw"
	l1 = gz(string(tarOf(t, [2]string{"app/.env", "STRIPE_SECRET_KEY=" + key + "\n"})))
	l2 = tarOf(t, [2]string{"app/.wh..env", ""})
	cfg, _ = json.Marshal(map[string]any{
		"config":  map[string]any{"Env": []string{"PATH=/usr/bin", "STRIPE_API_KEY=" + envKey}},
		"history": []map[string]any{{"created_by": "COPY .env /app/"}, {"created_by": "RUN rm /app/.env"}},
	})
	return
}

func scanImageTar(t *testing.T, name string, data []byte) []string {
	t.Helper()
	e := NewEngine(Config{Scan: scan.Options{Intel: true, KeepDropped: true}})
	e.Run(context.Background(), []Target{{Name: name, Data: data, HasData: true}})
	fs, _, _ := e.Results()
	var out []string
	for _, f := range fs {
		if f.Detector == "stripe-secret-key" {
			out = append(out, f.Location.Source+" layer="+f.Extra["layer"]+" deleted="+f.Extra["deleted_in_layer"])
		}
	}
	return out
}

func TestDockerSaveTar(t *testing.T) {
	l1, l2, cfg, _, _ := imageFixture(t)
	man, _ := json.Marshal([]map[string]any{{"Config": "cfg.json", "RepoTags": []string{"shop/api:1.2"}, "Layers": []string{"a/layer.tar", "b/layer.tar"}}})
	img := tarOf(t, [2]string{"manifest.json", string(man)}, [2]string{"cfg.json", string(cfg)}, [2]string{"a/layer.tar", string(l1)}, [2]string{"b/layer.tar", string(l2)})
	got := strings.Join(scanImageTar(t, "api.tar", img), "\n")
	for _, want := range []string{"api.tar(shop/api:1.2)@layer1:/app/.env layer=1 deleted=2", "api.tar(shop/api:1.2)@config.json"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestOCILayoutTar(t *testing.T) {
	l1, l2, cfg, _, _ := imageFixture(t)
	desc := func(mt string, b []byte) map[string]any {
		return map[string]any{"mediaType": mt, "digest": "sha256:" + digestOf(b), "size": len(b)}
	}
	man, _ := json.Marshal(map[string]any{
		"config": desc("application/vnd.oci.image.config.v1+json", cfg),
		"layers": []any{desc("application/vnd.oci.image.layer.v1.tar+gzip", l1), desc("application/vnd.oci.image.layer.v1.tar", l2)},
	})
	idx, _ := json.Marshal(map[string]any{"manifests": []any{desc("application/vnd.oci.image.manifest.v1+json", man)}})
	blob := func(b []byte) [2]string { return [2]string{"blobs/sha256/" + digestOf(b), string(b)} }
	img := gz(string(tarOf(t, [2]string{"oci-layout", `{"imageLayoutVersion":"1.0.0"}`}, [2]string{"index.json", string(idx)}, blob(man), blob(cfg), blob(l1), blob(l2))))
	got := strings.Join(scanImageTar(t, "api.oci.tar.gz", img), "\n")
	for _, want := range []string{"@layer1:/app/.env layer=1 deleted=2", "@config.json"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q in:\n%s", want, got)
		}
	}
}

func TestPlainTarNotImage(t *testing.T) {
	if isImageTar(tarOf(t, [2]string{"src/manifest.json", "{}"}, [2]string{"a.txt", "x"})) {
		t.Fatal("a nested manifest.json is not an image")
	}
}
