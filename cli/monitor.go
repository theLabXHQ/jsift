package cli

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/theLabXHQ/jsift/core/finding"
)

// Monitor keeps state between runs in a directory, so a run reports only
// what is new. Raw secrets are never written: findings are
// identified by an HMAC with a key private to the state directory.
//
//	DIR/state.json       key and creation time
//	DIR/scripts.jsonl    scripts seen: normalised name, hash, first/last seen, last change
//	DIR/findings.jsonl   findings seen: stable ID, redacted value, status, locations
//	DIR/runs/<ts>.json   one log per run
type Monitor struct {
	blobMu   sync.Mutex
	blobs    map[string]bool // git blobs scanned in earlier runs (--history)
	newBlobs []string
	Dir      string
	key      []byte
	first    bool
	findings map[string]*Record
	scripts  map[string]*ScriptRecord
}

type stateFile struct {
	Key     string    `json:"key"`
	Created time.Time `json:"created"`
	Version int       `json:"version"`
}

// Record is a finding as stored in the state directory.
type Record struct {
	ID          string    `json:"id"`
	Detector    string    `json:"detector"`
	Name        string    `json:"name"`
	Kind        string    `json:"kind"`
	Severity    string    `json:"severity"`
	Secret      string    `json:"secret"` // always redacted
	Fingerprint string    `json:"fingerprint"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Status      string    `json:"status"` // open, gone
	Locations   []string  `json:"locations"`
}

// ScriptRecord is a script as stored in the state directory.
type ScriptRecord struct {
	Name        string    `json:"name"` // normalised: query and chunk hashes removed
	Hash        string    `json:"sha256"`
	URLs        []string  `json:"urls,omitempty"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	LastChanged time.Time `json:"last_changed"`
}

// Run is the log of one monitored run.
type Run struct {
	Time           time.Time `json:"time"`
	First          bool      `json:"first_run"`
	Sources        int       `json:"sources"`
	Findings       int       `json:"findings"`
	New            []string  `json:"new"`
	Resolved       []string  `json:"resolved"`
	ScriptsNew     []string  `json:"scripts_new"`
	ScriptsChanged []string  `json:"scripts_changed"`
	ScriptsGone    []string  `json:"scripts_gone"`
	Errors         []string  `json:"errors,omitempty"`
	// GoneSkipped is set when errors kept the run from marking findings gone.
	GoneSkipped bool `json:"gone_skipped,omitempty"`
}

// OpenMonitor opens or creates a state directory.
func OpenMonitor(dir string) (*Monitor, error) {
	if err := os.MkdirAll(filepath.Join(dir, "runs"), 0o700); err != nil {
		return nil, err
	}
	m := &Monitor{Dir: dir, findings: map[string]*Record{}, scripts: map[string]*ScriptRecord{}, blobs: map[string]bool{}}
	sp := filepath.Join(dir, "state.json")
	b, err := os.ReadFile(sp)
	switch {
	case errors.Is(err, fs.ErrNotExist):
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return nil, err
		}
		st := stateFile{Key: hex.EncodeToString(key), Created: time.Now().UTC(), Version: 1}
		out, _ := json.MarshalIndent(st, "", "  ")
		if err := writeAtomic(sp, out); err != nil {
			return nil, err
		}
		m.key, m.first = key, true
		return m, nil
	case err != nil:
		return nil, err
	}
	var st stateFile
	if err := json.Unmarshal(b, &st); err != nil {
		return nil, fmt.Errorf("%s: %w", sp, err)
	}
	if m.key, err = hex.DecodeString(st.Key); err != nil || len(m.key) == 0 {
		return nil, fmt.Errorf("%s: bad key", sp)
	}
	if err := readJSONL(filepath.Join(dir, "findings.jsonl"), func(b []byte) error {
		var r Record
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		m.findings[r.ID] = &r
		return nil
	}); err != nil {
		return nil, err
	}
	if err := readJSONL(filepath.Join(dir, "scripts.jsonl"), func(b []byte) error {
		var r ScriptRecord
		if err := json.Unmarshal(b, &r); err != nil {
			return err
		}
		m.scripts[r.Name] = &r
		return nil
	}); err != nil {
		return nil, err
	}
	m.blobs = map[string]bool{}
	if b, err := os.ReadFile(filepath.Join(dir, "blobs.txt")); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if line != "" {
				m.blobs[line] = true
			}
		}
	}
	// A state dir whose first run never finished is still a first run.
	if _, err := os.Stat(filepath.Join(dir, "findings.jsonl")); errors.Is(err, fs.ErrNotExist) {
		m.first = true
	}
	return m, nil
}

// SeenBlob reports whether a git blob was scanned in an earlier run.
func (m *Monitor) SeenBlob(sha string) bool {
	m.blobMu.Lock()
	defer m.blobMu.Unlock()
	return m.blobs[sha]
}

// MarkBlob records a git blob scanned in this run.
func (m *Monitor) MarkBlob(sha string) {
	m.blobMu.Lock()
	defer m.blobMu.Unlock()
	if !m.blobs[sha] {
		m.blobs[sha] = true
		m.newBlobs = append(m.newBlobs, sha)
	}
}

// First reports whether this is the first run (silent baseline).
func (m *Monitor) First() bool { return m.first }

// ID is the stable finding ID: HMAC(state key, detector ‖ value). Chunk
// hashes and URLs are not part of it, so a secret that moves to a renamed
// chunk keeps its ID.
func (m *Monitor) ID(detector, value string) string {
	h := hmac.New(sha256.New, m.key)
	h.Write([]byte(detector))
	h.Write([]byte{0})
	h.Write([]byte(value))
	return hex.EncodeToString(h.Sum(nil))[:32]
}

// Update merges this run into the state. It sets ID, Seen and FirstSeen on
// the findings, and returns the resolved records and the run log.
// hadErrors keeps findings from being marked gone when some sources could
// not be read.
func (m *Monitor) Update(fs []finding.Finding, sources []SourceInfo, errs []string, now time.Time) ([]Record, Run) {
	now = now.UTC()
	run := Run{Time: now, First: m.first, Sources: len(sources), Findings: len(fs), Errors: errs}
	seen := map[string]bool{}
	for i := range fs {
		f := &fs[i]
		id := m.ID(f.Detector, f.Value)
		f.ID = id
		seen[id] = true
		locs := locationsOf(f)
		r, ok := m.findings[id]
		if !ok || r.Status == "gone" {
			if !ok {
				r = &Record{ID: id, FirstSeen: now}
				m.findings[id] = r
			}
			f.Seen = "new"
			if !m.first {
				run.New = append(run.New, id)
			}
		} else {
			f.Seen = "known"
		}
		r.Detector, r.Name, r.Kind, r.Severity = f.Detector, f.Name, f.Kind, f.Severity
		r.Secret = finding.Redact(f.Value, redactFor(f.Detector))
		r.Fingerprint = f.Fingerprint
		r.LastSeen, r.Status = now, "open"
		r.Locations = mergeStrings(r.Locations, locs, 20)
		f.FirstSeen = r.FirstSeen.Format(time.RFC3339)
	}
	var resolved []Record
	if len(errs) == 0 {
		for id, r := range m.findings {
			if !seen[id] && r.Status == "open" {
				r.Status = "gone"
				resolved = append(resolved, *r)
				run.Resolved = append(run.Resolved, id)
			}
		}
	} else {
		run.GoneSkipped = true
	}
	sort.Slice(resolved, func(i, j int) bool { return resolved[i].ID < resolved[j].ID })

	// scripts
	cur := map[string]SourceInfo{}
	urls := map[string][]string{}
	for _, s := range sources {
		n := NormalizeSource(s.Name)
		cur[n] = s
		urls[n] = mergeStrings(urls[n], []string{s.Name}, 5)
	}
	for n, s := range cur {
		r, ok := m.scripts[n]
		switch {
		case !ok:
			m.scripts[n] = &ScriptRecord{Name: n, Hash: s.Hash, URLs: urls[n], FirstSeen: now, LastSeen: now, LastChanged: now}
			if !m.first {
				run.ScriptsNew = append(run.ScriptsNew, n)
			}
		case r.Hash != s.Hash:
			r.Hash, r.LastChanged, r.LastSeen, r.URLs = s.Hash, now, now, urls[n]
			run.ScriptsChanged = append(run.ScriptsChanged, n)
		default:
			r.LastSeen, r.URLs = now, urls[n]
		}
	}
	if len(errs) == 0 {
		for n, r := range m.scripts {
			if _, ok := cur[n]; !ok && r.LastSeen.Before(now) {
				run.ScriptsGone = append(run.ScriptsGone, n)
			}
		}
	}
	sort.Strings(run.ScriptsNew)
	sort.Strings(run.ScriptsChanged)
	sort.Strings(run.ScriptsGone)
	return resolved, run
}

// Save writes the state and the run log.
func (m *Monitor) Save(run Run) error {
	var fb, sb strings.Builder
	ids := make([]string, 0, len(m.findings))
	for id := range m.findings {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		b, _ := json.Marshal(m.findings[id])
		fb.Write(b)
		fb.WriteByte('\n')
	}
	names := make([]string, 0, len(m.scripts))
	for n := range m.scripts {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		b, _ := json.Marshal(m.scripts[n])
		sb.Write(b)
		sb.WriteByte('\n')
	}
	if err := writeAtomic(filepath.Join(m.Dir, "findings.jsonl"), []byte(fb.String())); err != nil {
		return err
	}
	if err := writeAtomic(filepath.Join(m.Dir, "scripts.jsonl"), []byte(sb.String())); err != nil {
		return err
	}
	if len(m.newBlobs) > 0 {
		f, err := os.OpenFile(filepath.Join(m.Dir, "blobs.txt"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		_, err = f.WriteString(strings.Join(m.newBlobs, "\n") + "\n")
		if cerr := f.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		m.newBlobs = nil
	}
	rb, _ := json.MarshalIndent(run, "", "  ")
	name := run.Time.Format("20060102T150405.000Z") + ".json"
	return writeAtomic(filepath.Join(m.Dir, "runs", name), rb)
}

// ResolvedFinding turns a resolved record into a finding for output.
func ResolvedFinding(r Record) finding.Finding {
	src := ""
	if len(r.Locations) > 0 {
		src = r.Locations[0]
	}
	return finding.Finding{
		Schema: finding.SchemaVersion, ID: r.ID, Seen: "resolved", Detector: r.Detector, Name: r.Name,
		Kind: r.Kind, Severity: r.Severity, Secret: r.Secret, Fingerprint: r.Fingerprint,
		FirstSeen: r.FirstSeen.Format(time.RFC3339), Location: finding.Location{Source: src, Offset: -1},
		Note: "No longer found (last seen " + r.LastSeen.Format(time.RFC3339) + ").",
	}
}

var (
	// hash-like file name parts: main.4f2a9c1b.js, 771-63f0a1ce.js, index-BxK29aLq.js
	hashPart = regexp.MustCompile(`([.\-_])([A-Za-z0-9_\-]{6,})(\.(?:m?js|cjs|css|map|json))$`)
	hexOnly  = regexp.MustCompile(`^[0-9a-f]{6,}$`)
)

// NormalizeSource removes what changes on every deploy: the query string,
// and hash-like parts of chunk file names.
func NormalizeSource(name string) string {
	if strings.Contains(name, "://") {
		if u, err := url.Parse(name); err == nil {
			out := u.Scheme + "://" + u.Host + normalizeFile(u.EscapedPath())
			if strings.HasPrefix(u.Fragment, "inline-") {
				out += "#" + u.Fragment // inline script N of a page
			}
			return out
		}
	}
	if i := strings.Index(name, "#"); i >= 0 && !strings.Contains(name[i:], "/") {
		return normalizeFile(name[:i]) + name[i:]
	}
	return normalizeFile(name)
}

func normalizeFile(p string) string {
	dir, file := path.Split(p)
	for {
		m := hashPart.FindStringSubmatchIndex(file)
		if m == nil {
			break
		}
		token := file[m[4]:m[5]]
		if !looksHashed(token) {
			break
		}
		file = file[:m[4]] + "[hash]" + file[m[5]:]
	}
	return dir + file
}

// looksHashed: a token with letters and digits (or hex), not a word.
func looksHashed(t string) bool {
	if t == "[hash]" {
		return false
	}
	if hexOnly.MatchString(t) && strings.ContainsAny(t, "0123456789") {
		return true
	}
	var digit, letter bool
	for _, c := range t {
		switch {
		case c >= '0' && c <= '9':
			digit = true
		case (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'):
			letter = true
		}
	}
	return digit && letter && len(t) >= 8
}

func locationsOf(f *finding.Finding) []string {
	add := func(l finding.Location) string {
		if l.Original != nil {
			return l.Original.File
		}
		return NormalizeSource(l.Source)
	}
	out := []string{add(f.Location)}
	for _, l := range f.Also {
		out = append(out, add(l))
	}
	return out
}

func mergeStrings(a, b []string, max int) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range append(append([]string(nil), b...), a...) {
		if !seen[s] && len(out) < max {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

func readJSONL(p string, fn func([]byte) error) error {
	f, err := os.Open(p)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		if len(strings.TrimSpace(sc.Text())) == 0 {
			continue
		}
		if err := fn(sc.Bytes()); err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
	}
	return sc.Err()
}

func writeAtomic(p string, b []byte) error {
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}
