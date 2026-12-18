package main

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func scoreRun(t *testing.T, args ...string) []map[string]any {
	t.Helper()
	dir := t.TempDir()
	src := "request.get(\n  'https://api.mongolab.com/api/1/databases/?apiKey=1fb81b36b8f24f43c84e2f64');\nconst api = '/api/v1/users';\n"
	p := filepath.Join(dir, "db.js")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	var out, errb bytes.Buffer
	code := run(append(append([]string{"-o", "jsonl", "-q", "--fail-on", "none"}, args...), p), strings.NewReader(""), &out, &errb)
	if code != 0 {
		t.Fatalf("exit %d: %s", code, errb.String())
	}
	var fs []map[string]any
	for _, l := range strings.Split(strings.TrimSpace(out.String()), "\n") {
		if l == "" {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(l), &m); err != nil {
			t.Fatalf("%v: %s", err, l)
		}
		fs = append(fs, m)
	}
	return fs
}

func TestScoreSortAndMinScore(t *testing.T) {
	// --all, because recon is not reported unless it is asked for
	all := scoreRun(t, "--all")
	if len(all) < 2 {
		t.Fatalf("want a key and intel, got %d findings", len(all))
	}
	prev := 101.0
	low := false
	for _, f := range all {
		s, ok := f["score"].(float64)
		if !ok {
			t.Fatalf("no score: %v", f)
		}
		if s > prev {
			t.Fatalf("not sorted by score: %v after %v", s, prev)
		}
		prev = s
		low = low || s < 20
	}
	if !low {
		t.Fatal("want some finding under 20 (intel)")
	}
	kept := scoreRun(t, "--min-score", "20")
	if len(kept) == 0 || len(kept) >= len(all) {
		t.Fatalf("--min-score 20 kept %d of %d", len(kept), len(all))
	}
	for _, f := range kept {
		if f["score"].(float64) < 20 {
			t.Fatalf("--min-score 20 kept score %v", f["score"])
		}
	}
}

func TestMinScoreRange(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--min-score", "101", "x.js"}, strings.NewReader(""), &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
}
