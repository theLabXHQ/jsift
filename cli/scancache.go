package cli

import (
	"bufio"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/gob"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/rules"
	"github.com/theLabXHQ/jsift/core/scan"
)

// ScanCache keeps the scan result of each source between runs, so a second
// scan of an unchanged tree skips the work. A result is reused only when
// everything it was computed from is the same:
//
//   - the jsift binary itself (its own SHA-256: a rebuild with a changed
//     detector, even one the rules hash cannot see, starts over),
//   - the rules hash (user --rules files included) and the scan options
//     (detectors chosen, fingerprint key, which lists are kept),
//   - the source's name and its exact content,
//   - every answer the scan took from another file through an import
//     (import { head } from "./parts.js"): those are asked again on reuse,
//     and a different answer is a miss.
//
// Verification results are never stored: whether a key is live changes
// while the file does not. Findings are stored with their values, so the
// file is written 0600 under the user's cache directory.
type ScanCache struct {
	path   string
	prefix [32]byte

	mu  sync.Mutex
	old map[[32]byte]cacheEntry
	cur map[[32]byte]cacheEntry

	hits, misses atomic.Int64
}

type cacheEntry struct {
	Result scan.Result
	Deps   []cacheDep
	Day    int32 // last day (unix days) the entry was used
}

// cacheDep is one import the scan resolved: the answer it got.
type cacheDep struct {
	Module, Name, Value string
	Found               bool
}

// cacheFormat changes when the stored layout does.
const cacheFormat = "jsift-scan-cache-1"

// cacheKeepDays: entries not used for this long are dropped on save.
const cacheKeepDays = 30

// cacheMaxEntries bounds the file: the least recently used go first.
const cacheMaxEntries = 400000

// DefaultCacheDir is where --cache keeps its file.
func DefaultCacheDir() (string, error) {
	d, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(d, "jsift"), nil
}

// OpenScanCache loads the cache file in dir for runs with these options.
// A missing, unreadable or foreign file is an empty cache, never an error:
// the scan then runs as without a cache.
func OpenScanCache(dir string, opt scan.Options) (*ScanCache, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	c := &ScanCache{path: filepath.Join(dir, "scan-cache.gob.gz"), old: map[[32]byte]cacheEntry{}, cur: map[[32]byte]cacheEntry{}}
	c.prefix = cachePrefix(opt)
	c.load()
	return c, nil
}

// cachePrefix hashes everything a result depends on besides the source.
func cachePrefix(opt scan.Options) [32]byte {
	h := sha256.New()
	h.Write([]byte(cacheFormat + "\x00" + Version + "\x00" + rules.Hash() + "\x00" + selfHash() + "\x00"))
	h.Write(opt.FingerprintKey)
	h.Write([]byte{0, bit(opt.ShowSecrets), bit(opt.KeepDropped), bit(opt.Intel), bit(opt.Detectors != nil)})
	ids := make([]string, 0, len(opt.Detectors))
	for _, d := range opt.Detectors {
		ids = append(ids, d.ID)
	}
	sort.Strings(ids)
	h.Write([]byte(strings.Join(ids, ",")))
	var p [32]byte
	copy(p[:], h.Sum(nil))
	return p
}

func bit(b bool) byte {
	if b {
		return 1
	}
	return 0
}

var selfHashOnce = sync.OnceValue(func() string {
	exe, err := os.Executable()
	if err != nil {
		return "unknown-" + time.Now().String() // never matches: no reuse
	}
	f, err := os.Open(exe)
	if err != nil {
		return "unknown-" + time.Now().String()
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "unknown-" + time.Now().String()
	}
	return hex.EncodeToString(h.Sum(nil))
})

func selfHash() string { return selfHashOnce() }

// key is the entry for one source: the run's prefix, the name and the
// content hash.
func (c *ScanCache) key(name string, content [32]byte) [32]byte {
	h := sha256.New()
	h.Write(c.prefix[:])
	var n [8]byte
	binary.LittleEndian.PutUint64(n[:], uint64(len(name)))
	h.Write(n[:])
	h.Write([]byte(name))
	h.Write(content[:])
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

// Get returns the stored result for this source, when every import answer
// it was built on still holds under resolve (nil: no imports followed).
func (c *ScanCache) Get(name string, content [32]byte, resolve func(module, name string) (string, bool)) (scan.Result, bool) {
	k := c.key(name, content)
	c.mu.Lock()
	e, ok := c.cur[k]
	if !ok {
		e, ok = c.old[k]
	}
	c.mu.Unlock()
	if ok {
		for _, d := range e.Deps {
			if resolve == nil {
				ok = false
				break
			}
			v, found := resolve(d.Module, d.Name)
			if found != d.Found || v != d.Value {
				ok = false
				break
			}
		}
	}
	if !ok {
		c.misses.Add(1)
		return scan.Result{}, false
	}
	c.hits.Add(1)
	e.Day = today()
	c.mu.Lock()
	c.cur[k] = e
	c.mu.Unlock()
	return cloneResult(e.Result), true
}

// Put stores a result and the import answers it used.
func (c *ScanCache) Put(name string, content [32]byte, res scan.Result, deps []cacheDep) {
	k := c.key(name, content)
	c.mu.Lock()
	c.cur[k] = cacheEntry{Result: cloneResult(res), Deps: deps, Day: today()}
	c.mu.Unlock()
}

// Stats: reused and scanned sources this run.
func (c *ScanCache) Stats() (hits, misses int64) { return c.hits.Load(), c.misses.Load() }

// Recorder wraps a resolver so the answers a scan takes are kept.
type depRecorder struct {
	mu   sync.Mutex
	deps []cacheDep
	next func(module, name string) (string, bool)
}

func (r *depRecorder) resolve(module, name string) (string, bool) {
	v, ok := r.next(module, name)
	r.mu.Lock()
	r.deps = append(r.deps, cacheDep{Module: module, Name: name, Value: v, Found: ok})
	r.mu.Unlock()
	return v, ok
}

func today() int32 { return int32(time.Now().Unix() / 86400) }

// cloneResult copies the slices, so the engine's later edits to a finding
// (locations, "also" lists) never reach the stored entry.
func cloneResult(r scan.Result) scan.Result {
	out := r
	out.Findings = cloneFindings(r.Findings)
	out.Dropped = cloneFindings(r.Dropped)
	return out
}

func (c *ScanCache) load() {
	f, err := os.Open(c.path)
	if err != nil {
		return
	}
	defer f.Close()
	zr, err := gzip.NewReader(bufio.NewReader(f))
	if err != nil {
		return
	}
	dec := gob.NewDecoder(zr)
	var format string
	if dec.Decode(&format) != nil || format != cacheFormat {
		return
	}
	var m map[[32]byte]cacheEntry
	if dec.Decode(&m) != nil {
		return
	}
	c.old = m
}

// Save writes the entries used this run and the recent ones of earlier
// runs, atomically. Nothing is written when nothing changed.
func (c *ScanCache) Save() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.cur) == 0 {
		return nil
	}
	if c.misses.Load() == 0 && len(c.cur) == len(c.old) {
		return nil // every source reused: the file already holds them
	}
	cutoff := today() - cacheKeepDays
	all := make(map[[32]byte]cacheEntry, len(c.old)+len(c.cur))
	for k, e := range c.old {
		if e.Day >= cutoff {
			all[k] = e
		}
	}
	for k, e := range c.cur {
		all[k] = e
	}
	if len(all) > cacheMaxEntries {
		keys := make([][32]byte, 0, len(all))
		for k := range all {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return all[keys[i]].Day > all[keys[j]].Day })
		for _, k := range keys[cacheMaxEntries:] {
			delete(all, k)
		}
	}
	tmp, err := os.CreateTemp(filepath.Dir(c.path), ".scan-cache-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	bw := bufio.NewWriter(tmp)
	zw := gzip.NewWriter(bw)
	enc := gob.NewEncoder(zw)
	err = enc.Encode(cacheFormat)
	if err == nil {
		err = enc.Encode(all)
	}
	if err == nil {
		err = zw.Close()
	}
	if err == nil {
		err = bw.Flush()
	}
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return errors.Join(errors.New("writing the scan cache"), err)
	}
	return os.Rename(tmp.Name(), c.path)
}

func cloneFindings(fs []finding.Finding) []finding.Finding {
	if fs == nil {
		return nil
	}
	out := make([]finding.Finding, len(fs))
	for i, f := range fs {
		f.Also = append([]finding.Location(nil), f.Also...)
		for j := range f.Also {
			f.Also[j] = cloneLocation(f.Also[j])
		}
		f.Location = cloneLocation(f.Location)
		f.Chain = append([]string(nil), f.Chain...)
		f.ScoreReasons = append([]string(nil), f.ScoreReasons...)
		if f.LocallyValid != nil {
			v := *f.LocallyValid
			f.LocallyValid = &v
		}
		if f.Extra != nil {
			m := make(map[string]string, len(f.Extra))
			for k, v := range f.Extra {
				m[k] = v
			}
			f.Extra = m
		}
		f.Verification = nil // never cached: liveness changes
		out[i] = f
	}
	return out
}

func cloneLocation(l finding.Location) finding.Location {
	if l.Original != nil {
		o := *l.Original
		l.Original = &o
	}
	return l
}
