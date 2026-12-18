package cli

import (
	"crypto/sha256"
	"os"
	"path/filepath"
	"testing"

	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
)

func TestScanCacheRoundTrip(t *testing.T) {
	dir := t.TempDir()
	opt := scan.Options{ShowSecrets: true, KeepDropped: true}
	body := []byte(`const k = "sk_live_4eC39HqLyjWDarjtT1zdp7dc";`)
	h := sha256.Sum256(body)
	res := scan.Scan(body, "a.js", opt)
	if len(res.Findings) == 0 {
		t.Fatal("no finding to cache")
	}

	c, err := OpenScanCache(dir, opt)
	if err != nil {
		t.Fatal(err)
	}
	if _, hit := c.Get("a.js", h, nil); hit {
		t.Fatal("hit on an empty cache")
	}
	c.Put("a.js", h, res, nil)
	if err := c.Save(); err != nil {
		t.Fatal(err)
	}
	if st, err := os.Stat(filepath.Join(dir, "scan-cache.gob.gz")); err != nil || st.Mode().Perm() != 0o600 {
		t.Fatalf("cache file: %v %v", st, err)
	}

	c2, _ := OpenScanCache(dir, opt)
	got, hit := c2.Get("a.js", h, nil)
	if !hit || len(got.Findings) != len(res.Findings) || got.Findings[0].Secret != res.Findings[0].Secret {
		t.Fatalf("reload: hit=%v got %+v", hit, got.Findings)
	}
	// another name, other content, other options: all misses
	if _, hit := c2.Get("b.js", h, nil); hit {
		t.Error("hit for another name")
	}
	if _, hit := c2.Get("a.js", sha256.Sum256([]byte("x")), nil); hit {
		t.Error("hit for other content")
	}
	c3, _ := OpenScanCache(dir, scan.Options{ShowSecrets: true})
	if _, hit := c3.Get("a.js", h, nil); hit {
		t.Error("hit under other scan options")
	}
	// an edit to a returned finding never reaches the stored entry
	got.Findings[0].Also = append(got.Findings[0].Also, finding.Location{Source: "x"})
	again, _ := c2.Get("a.js", h, nil)
	if len(again.Findings[0].Also) != 0 {
		t.Error("stored entry was modified through a returned result")
	}
}

func TestScanCacheChecksImports(t *testing.T) {
	dir := t.TempDir()
	opt := scan.Options{}
	c, _ := OpenScanCache(dir, opt)
	h := sha256.Sum256([]byte("x"))
	c.Put("a.js", h, scan.Result{}, []cacheDep{{Module: "./p.js", Name: "head", Value: "sk_", Found: true}})
	same := func(m, n string) (string, bool) { return "sk_", true }
	other := func(m, n string) (string, bool) { return "pk_", true }
	if _, hit := c.Get("a.js", h, same); !hit {
		t.Error("miss although the import answers the same")
	}
	if _, hit := c.Get("a.js", h, other); hit {
		t.Error("hit although the imported value changed")
	}
	if _, hit := c.Get("a.js", h, nil); hit {
		t.Error("hit although the import can no longer be resolved")
	}
}
