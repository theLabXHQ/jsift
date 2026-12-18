package cli

import (
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/theLabXHQ/jsift/core/jsstr"
)

// moduleResolver resolves relative ES module imports between local files,
// so a value split across files (import { head } from "./parts.js") is
// rebuilt. Only relative specifiers are followed, depth-limited and cached.
//
// A module's exports are cached per depth, and the depth limit alone ends
// import cycles: the answer for (file, depth) depends on nothing but the
// files, so it is the same whichever source asks first. A guard that
// returned "no exports" while another goroutine was still reading the
// file made a scan's result depend on the order files were scanned in.
//
// A module whose reading never reached another local module (it imports
// none, or none that exists) has the same exports at every depth: they
// are computed once and kept for all of them. One reading of a (file,
// depth) runs at a time; a second asker waits for it. Depth only grows
// along a chain of waits, so no wait closes a cycle.
type moduleResolver struct {
	mu    sync.Mutex
	cache map[resolveKey]map[string]string
	busy  map[resolveKey]chan struct{}
}

type resolveKey struct {
	path  string
	depth int
}

var resolverCache = &moduleResolver{cache: map[resolveKey]map[string]string{}, busy: map[resolveKey]chan struct{}{}}

// MaxImportDepth bounds chains of imports followed for one file.
const MaxImportDepth = 3

func (m *moduleResolver) forFile(path string, depth int) func(module, name string) (string, bool) {
	return m.resolver(path, depth, nil)
}

// resolver answers path's imports at depth. It sets *deep when an answer
// could depend on depth: a relative import that names an existing file,
// or one not looked up because the depth limit came first.
func (m *moduleResolver) resolver(path string, depth int, deep *bool) func(module, name string) (string, bool) {
	dir := filepath.Dir(path)
	return func(module, name string) (string, bool) {
		if !(strings.HasPrefix(module, "./") || strings.HasPrefix(module, "../")) {
			return "", false
		}
		if depth >= MaxImportDepth {
			if deep != nil {
				*deep = true
			}
			return "", false
		}
		target := m.locate(filepath.Join(dir, filepath.FromSlash(module)))
		if target == "" {
			return "", false
		}
		if deep != nil {
			*deep = true
		}
		ex := m.exportsOf(target, depth+1)
		v, ok := ex[name]
		return v, ok
	}
}

func (m *moduleResolver) locate(p string) string {
	for _, c := range []string{p, p + ".js", p + ".mjs", p + ".ts", p + ".jsx", p + ".tsx", filepath.Join(p, "index.js"), filepath.Join(p, "index.ts")} {
		if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Size() < 5<<20 {
			return c
		}
	}
	return ""
}

func (m *moduleResolver) exportsOf(path string, depth int) map[string]string {
	k := resolveKey{path, depth}
	m.mu.Lock()
	for {
		if ex, ok := m.cache[k]; ok {
			m.mu.Unlock()
			return ex
		}
		ch, busy := m.busy[k]
		if !busy {
			break
		}
		m.mu.Unlock()
		<-ch
		m.mu.Lock()
	}
	ch := make(chan struct{})
	m.busy[k] = ch
	m.mu.Unlock()
	defer func() {
		// also on a panic in the reader: the waiters then read it themselves
		m.mu.Lock()
		delete(m.busy, k)
		close(ch)
		m.mu.Unlock()
	}()

	var ex map[string]string
	deep := false
	if b, err := os.ReadFile(path); err == nil {
		ex = jsstr.RecoverWith(b, jsstr.Options{Resolve: m.resolver(path, depth, &deep)}).Exports
	}
	m.mu.Lock()
	m.cache[k] = ex
	if !deep {
		for d := 1; d <= MaxImportDepth; d++ {
			if _, ok := m.cache[resolveKey{path, d}]; !ok {
				m.cache[resolveKey{path, d}] = ex
			}
		}
	}
	m.mu.Unlock()
	return ex
}
