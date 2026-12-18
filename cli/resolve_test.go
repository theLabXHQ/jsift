package cli

import (
	"os"
	"path/filepath"
	"sync"
	"testing"
)

func newResolver() *moduleResolver {
	return &moduleResolver{cache: map[resolveKey]map[string]string{}, busy: map[resolveKey]chan struct{}{}}
}

// A shared answer is the one each depth gives when read on its own: a
// chain that the depth limit cuts keeps a per-depth answer, a leaf
// module is read once for all depths, and asking at once from many
// goroutines gives the same.
func TestExportsOfPerDepth(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"a.js":    `import { b } from "./b.js"; export const a = "A-" + b;`,
		"b.js":    `import { c } from "./c.js"; export const b = "B-" + c;`,
		"c.js":    `export const c = "C";`,
		"leaf.js": `import x from "lodash"; import { y } from "./missing.js"; export const leaf = "L";`,
	}
	for n, s := range files {
		if err := os.WriteFile(filepath.Join(dir, n), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// each (file, depth) read alone, by a fresh resolver
	want := map[resolveKey]map[string]string{}
	for n := range files {
		for d := 1; d <= MaxImportDepth; d++ {
			p := filepath.Join(dir, n)
			want[resolveKey{p, d}] = newResolver().exportsOf(p, d)
		}
	}
	if a1, a3 := want[resolveKey{filepath.Join(dir, "a.js"), 1}]["a"], want[resolveKey{filepath.Join(dir, "a.js"), 3}]["a"]; a1 == a3 {
		t.Fatalf("the chain does not reach the depth limit: %q at both depths", a1)
	}
	// one shared resolver, asked in every order and at once
	m := newResolver()
	var wg sync.WaitGroup
	var mu sync.Mutex
	for i := 0; i < 4; i++ {
		for k := range want {
			wg.Add(1)
			go func(k resolveKey) {
				defer wg.Done()
				got := m.exportsOf(k.path, k.depth)
				mu.Lock()
				defer mu.Unlock()
				if len(got) != len(want[k]) {
					t.Errorf("%s at %d: %v, want %v", filepath.Base(k.path), k.depth, got, want[k])
					return
				}
				for n, v := range want[k] {
					if got[n] != v {
						t.Errorf("%s at %d: %s = %q, want %q", filepath.Base(k.path), k.depth, n, got[n], v)
					}
				}
			}(k)
		}
	}
	wg.Wait()
	if len(m.busy) != 0 {
		t.Errorf("readings left busy: %d", len(m.busy))
	}
}
