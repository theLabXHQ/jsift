package cli

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"maps"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"unicode/utf8"

	"html"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/htmlscript"
	"github.com/theLabXHQ/jsift/core/jsstr"
	"github.com/theLabXHQ/jsift/core/report"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/theLabXHQ/jsift/core/sourcemap"
	"github.com/theLabXHQ/jsift/core/textenc"
	"github.com/theLabXHQ/jsift/core/textscan"
	"golang.org/x/net/publicsuffix"
)

// Config of a run.
type Config struct {
	Scan     scan.Options
	Fetcher  *Fetcher
	Maps     bool // look for and use source maps
	MapGuess bool // try <script>.map when nothing points to a map
	// NoInlineIgnore reports findings even on lines marked jsift:ignore
	// (or gitleaks:allow, trufflehog:ignore, pragma: allowlist secret)
	NoInlineIgnore bool
	MapLibs        bool // also scan node_modules sources inside maps
	// MapSources fetches the original sources a remote map lists without
	// sourcesContent (same origin only). Local maps read them from disk.
	MapSources bool
	// Chunks follows lazy chunks named inside fetched scripts
	// (import("./x.js"), Vite preload lists): same origin, .js only.
	Chunks     bool
	ChunkDepth int
	// ThirdParty also fetches the scripts a page loads from other sites.
	// By default only the page's own site (its registrable domain and
	// its subdomains) is read; the rest are counted in the summary.
	ThirdParty bool
	// SeenBlob and MarkBlob make --history incremental under --state:
	// blobs scanned in an earlier run are skipped.
	SeenBlob    func(sha string) bool
	MarkBlob    func(sha string)
	Concurrency int
	MaxSize     int64
	// OnlyAdded (--staged, --since) keeps only findings on added lines.
	OnlyAdded LineSet
	// Progress, when set, is called with each source as it is scanned.
	Progress func(name string)
	// Cache, when set, reuses results of earlier runs for unchanged
	// sources (--cache).
	Cache *ScanCache
}

// Engine runs the CLI pipeline over targets and merges the results.
type Engine struct {
	cfg Config

	mu       sync.Mutex
	findings []finding.Finding
	index    map[string]int // detector + fingerprint -> index in findings
	// ctxAt: where a finding's context came from when it is not the
	// leading place's own (the leader had no real name)
	ctxAt  map[int]finding.Location
	byHash map[[32]byte][]hashHit
	// pending: sources whose content matched one still being scanned;
	// their places are added once that scan is merged, so which copies
	// are listed does not depend on which worker finished first
	pending map[[32]byte][]copyAt
	dropped []finding.Finding
	sum     report.Summary
	sources []SourceInfo
	chunks  map[string]bool
	certs   []seenCert
}

// SourceInfo is one source seen in the run (repeats included).
type SourceInfo struct {
	Name string
	Hash string // sha256 hex of the content
}

// Sources returns every source name seen with its content hash.
func (e *Engine) Sources() []SourceInfo {
	e.mu.Lock()
	defer e.mu.Unlock()
	return append([]SourceInfo(nil), e.sources...)
}

// NewEngine builds an engine.
func NewEngine(cfg Config) *Engine {
	if cfg.Concurrency <= 0 {
		cfg.Concurrency = 4
	}
	return &Engine{cfg: cfg, index: map[string]int{}, ctxAt: map[int]finding.Location{}, byHash: map[[32]byte][]hashHit{}}
}

// Results returns merged findings, dropped findings and the summary.
func (e *Engine) Results() ([]finding.Finding, []finding.Finding, report.Summary) {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.sum
	for i := range e.findings {
		also := e.findings[i].Also // pieces too: they are listed
		sort.SliceStable(also, func(a, b int) bool { return locBefore(also[a], also[b]) })
	}
	fs, pieces := dropPieces(e.findings)
	if e.cfg.OnlyAdded != nil {
		fs = onAdded(fs, e.cfg.OnlyAdded)
	}
	dropped := uniqueDropped(e.dropped, e.findings)
	if e.cfg.Scan.KeepDropped {
		dropped = append(dropped, pieces...)
	}
	s.Dropped = len(dropped)
	if !e.cfg.Scan.ShowSecrets {
		maskOthers(fs, dropped)
	}
	return fs, dropped, s
}

// maskOthers redacts a credential where another finding of the same
// source shows it: an endpoint URL holding ?apiKey=..., a snippet whose
// line also holds the password. Intel is printed in full and snippets
// show the line, so without this a secret would leak unredacted beside
// its own redacted finding.
func maskOthers(fs, dropped []finding.Finding) {
	type secret struct{ value, shown string }
	bySource := map[string][]secret{}
	for _, f := range fs {
		if f.Kind == "intel" || len(f.Value) < 8 || f.Secret == f.Value {
			continue
		}
		for _, src := range sourcesOf(f) {
			bySource[src] = append(bySource[src], secret{f.Value, f.Secret})
		}
	}
	if len(bySource) == 0 {
		return
	}
	mask := func(f *finding.Finding) {
		for _, src := range sourcesOf(*f) {
			for _, x := range bySource[src] {
				if x.value == f.Value {
					continue
				}
				f.Secret = strings.ReplaceAll(f.Secret, x.value, x.shown)
				f.Snippet = strings.ReplaceAll(f.Snippet, x.value, x.shown)
				f.Note = strings.ReplaceAll(f.Note, x.value, x.shown)
				for k, v := range f.Extra {
					if strings.Contains(v, x.value) {
						f.Extra[k] = strings.ReplaceAll(v, x.value, x.shown)
					}
				}
			}
		}
	}
	for i := range fs {
		mask(&fs[i])
	}
	for i := range dropped {
		mask(&dropped[i])
	}
}

func sourcesOf(f finding.Finding) []string {
	out := []string{f.Location.Source}
	for _, a := range f.Also {
		if a.Source != f.Location.Source {
			out = append(out, a.Source)
		}
	}
	return out
}

// uniqueDropped keeps one dropped finding per detector, value and place:
// the string, raw and decode passes each drop the same candidate. A value
// that is also reported is not listed again as dropped.
func uniqueDropped(dropped, reported []finding.Finding) []finding.Finding {
	type key struct {
		det, val, src string
		line          int
	}
	shown := map[[2]string]bool{}
	for _, f := range reported {
		shown[[2]string{f.Detector, f.Value}] = true
	}
	seen := map[key]bool{}
	var out []finding.Finding
	for _, f := range dropped {
		if shown[[2]string{f.Detector, f.Value}] {
			continue
		}
		k := key{f.Detector, f.Value, f.Location.Source, f.Location.Line}
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, f)
	}
	return out
}

// dropPieces removes a finding whose value is a strict piece of another
// finding's value from the same detector: the parts of a secret split
// across files, once the whole was rebuilt. A piece written under a name
// of its own, other than the whole's, is a finding of its own. The
// pieces come back, with the reason, to be listed.
func dropPieces(fs []finding.Finding) (kept, pieces []finding.Finding) {
	byDet := map[string][]int{}
	for i, f := range fs {
		byDet[f.Detector] = append(byDet[f.Detector], i)
	}
	kept = make([]finding.Finding, 0, len(fs))
	for _, f := range fs {
		whole := -1
		for _, i := range byDet[f.Detector] {
			o := fs[i]
			if len(o.Value) > len(f.Value) && len(f.Value) >= 8 && strings.Contains(o.Value, f.Value) &&
				!(f.Context.Key != "" && o.Context.Key != "" && !strings.EqualFold(f.Context.Key, o.Context.Key)) &&
				(whole < 0 || locBefore(o.Location, fs[whole].Location)) {
				whole = i // the first whole in source order names the reason
			}
		}
		if whole < 0 {
			kept = append(kept, f)
			continue
		}
		f.Dropped = "a piece of a longer value this detector reports in full (" + fs[whole].Location.Source + ")"
		pieces = append(pieces, f)
	}
	return kept, pieces
}

// Run scans all targets.
func (e *Engine) Run(ctx context.Context, targets []Target) {
	ch := make(chan Target)
	var wg sync.WaitGroup
	for i := 0; i < e.cfg.Concurrency; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for t := range ch {
				e.process(ctx, t)
			}
		}()
	}
	for _, t := range targets {
		select {
		case ch <- t:
		case <-ctx.Done():
		}
	}
	close(ch)
	wg.Wait()
	e.pairKeys()
	e.proveJWTs()
}

func (e *Engine) errorf(format string, a ...any) {
	e.mu.Lock()
	e.sum.Errors = append(e.sum.Errors, fmt.Sprintf(format, a...))
	e.mu.Unlock()
}

func (e *Engine) load(ctx context.Context, t Target) ([]byte, map[string]string, error) {
	switch {
	case t.HasData:
		return t.Data, nil, nil
	case t.Load != nil:
		b, err := t.Load(ctx)
		if err == nil && e.cfg.MaxSize > 0 && int64(len(b)) > e.cfg.MaxSize {
			return nil, nil, ErrTooLarge
		}
		return b, nil, err
	case t.URL != "":
		// A remote target without a fetcher is a caller's mistake: say
		// which target could not be reached and let the rest of the run
		// finish.
		if e.cfg.Fetcher == nil {
			return nil, nil, fmt.Errorf("no fetcher configured: %s cannot be read", t.URL)
		}
		body, hdr, err := e.cfg.Fetcher.Get(ctx, t.URL)
		if err != nil {
			return nil, nil, err
		}
		h := map[string]string{}
		for _, k := range []string{"SourceMap", "X-SourceMap", "Content-Type", "X-Jsift-Decoded"} {
			if v := hdr.Get(k); v != "" {
				h[k] = v
			}
		}
		return body, h, nil
	default:
		st, err := os.Stat(t.Path)
		if err != nil {
			return nil, nil, err
		}
		if e.cfg.MaxSize > 0 && st.Size() > e.cfg.MaxSize {
			return nil, nil, ErrTooLarge
		}
		b, err := os.ReadFile(t.Path)
		return b, nil, err
	}
}

func (e *Engine) process(ctx context.Context, t Target) {
	if t.GitRepo {
		e.scanGitHistory(ctx, t.Path)
		return
	}
	if t.Image != "" {
		e.scanImage(ctx, t.Image)
		return
	}
	if t.Repo != "" {
		e.scanRemote(ctx, t)
		return
	}
	if t.Path != "" && !t.HasData && t.Load == nil && t.URL == "" && mayBeRuntimeExe(t.Path) &&
		(e.scanBunFile(t.Name, t.Path) || e.scanDenoFile(t.Name, t.Path)) {
		return
	}
	body, hdr, err := e.load(ctx, t)
	if err != nil {
		e.errorf("%s: %v", t.Name, err)
		return
	}
	body = textenc.ToUTF8(body)
	lname := strings.ToLower(stripRev(t.Name))
	if hdr["X-Jsift-Decoded"] == "gzip" {
		lname = undoGzipExt(lname)
	}
	// A fetched body gets the same container dispatch as a local file: an
	// archive, a binary or a PDF served over HTTP is the same artefact.
	dispatch := t.Path != "" || t.HasData || t.Load != nil || t.URL != ""
	if dispatch && (strings.HasSuffix(lname, ".pdf") || bytes.HasPrefix(body, []byte("%PDF-"))) {
		e.scanEntry(t.Name, body, 0)
		return
	}
	if dispatch {
		switch kind := fileKind(lname, body); kind {
		case "archive":
			e.scanArchive(t.Name, body, 0)
			return
		case "text":
			e.scanText(t.Name, body)
			return
		case "text+page":
			e.scanText(t.Name, body)
			e.scanPage(ctx, t, body)
			return
		case "binary":
			e.scanBinary(t.Name, body)
			return
		}
	}
	switch {
	case strings.HasSuffix(strings.SplitN(lname, "?", 2)[0], ".map") || looksLikeMap(body):
		e.scanMap(t.Name, body)
	case t.Page || strings.HasSuffix(lname, ".html") || strings.HasSuffix(lname, ".htm") ||
		strings.HasSuffix(lname, ".vue") || strings.HasSuffix(lname, ".svelte") || strings.HasSuffix(lname, ".astro") ||
		strings.Contains(hdr["Content-Type"], "html") || htmlscript.LooksLikeHTML(body):
		e.scanPage(ctx, t, body)
	default:
		e.scanScript(ctx, t, body, hdr)
	}
}

// revSuffix is the "@<commit>" or "@blob:<sha>" a history source carries.
var revSuffix = regexp.MustCompile(`@(?:blob:)?[0-9a-f]{12}$`)

// stripRev drops a history suffix, so "app.js@1a2b3c4d5e6f" is a script.
func stripRev(name string) string {
	return revSuffix.ReplaceAllString(name, "")
}

// undoGzipExt renames a body the transport already decompressed, so it is
// sorted by its content: "config.json.gz" holds JSON by the time it is
// read, and "src.tgz" holds a tar.
func undoGzipExt(name string) string {
	base, rest := name, ""
	if i := strings.IndexByte(name, '?'); i >= 0 {
		base, rest = name[:i], name[i:]
	}
	switch {
	case strings.HasSuffix(base, ".gz"):
		base = strings.TrimSuffix(base, ".gz")
	case strings.HasSuffix(base, ".tgz"):
		base = strings.TrimSuffix(base, ".tgz") + ".tar"
	case strings.HasSuffix(base, ".taz"):
		base = strings.TrimSuffix(base, ".taz") + ".tar"
	}
	return base + rest
}

// fileKind sorts a local file: "js" (scripts, pages, maps: the JS
// pipeline), "archive", "text" (structured/text scanner) or "binary".
func fileKind(name string, body []byte) string {
	base := strings.SplitN(stripRev(name), "?", 2)[0]
	switch ext := strings.ToLower(filepath.Ext(base)); ext {
	case ".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".html", ".htm", ".map", ".vue", ".svelte":
		return "js"
	case ".zip", ".jar", ".war", ".ear", ".apk", ".aar", ".whl", ".nupkg", ".vsix", ".crx", ".xpi", ".tar", ".tgz", ".gz", ".br", ".asar", ".bz2", ".tbz2", ".deb", ".ar", ".cpio",
		".7z", ".rar", ".xz", ".txz", ".zst", ".zstd", ".tzst",
		".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm":
		return "archive"
	}
	if isBinary(body) || hasArchiveMagic(body) {
		if isArchive(body) {
			return "archive"
		}
		return "binary"
	}
	if looksLikeMap(body) {
		return "js"
	}
	if htmlscript.LooksLikeHTML(body) {
		switch filepath.Ext(base) {
		case ".md", ".markdown", ".txt", ".rst", ".adoc", ".log", ".yml", ".yaml", ".json", ".xml", ".ini", ".cfg", ".conf", ".env", ".properties", ".toml":
			return "text+page" // a README or issue with an HTML snippet: both the text and its scripts
		}
		return "js"
	}
	return "text"
}

// scanBinary reads the printable runs of a binary file (executables,
// shared libraries, bytecode, databases), like strings(1), and scans them
// as text. Media and fonts are skipped: they hold no text worth reading.
func (e *Engine) scanBinary(name string, body []byte) {
	switch strings.ToLower(filepath.Ext(strings.SplitN(name, "?", 2)[0])) {
	case ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".bmp", ".tif", ".tiff", ".avif", ".heic",
		".woff", ".woff2", ".ttf", ".otf", ".eot", ".mp3", ".mp4", ".m4a", ".wav", ".ogg", ".webm", ".mov", ".avi", ".mkv", ".flac",
		".psd", ".blend", ".fbx", ".glb", ".pack", ".idx":
		return
	}
	if isHermes(body) && e.scanHermes(name, body) {
		return
	}
	if exeMagic(body) && (e.scanBun(name, bytes.NewReader(body), int64(len(body))) || e.scanDeno(name, bytes.NewReader(body), int64(len(body)))) {
		return
	}
	// Info.plist and GoogleService-Info.plist inside an .ipa or a .app are
	// usually binary, so the XML key/value pairing is not there to read.
	if isBPlist(body) {
		if js := bplistJSON(body); len(js) > 0 {
			e.scanText(name+"#plist.json", js)
			return
		}
	}
	// AndroidManifest.xml and res/*.xml inside a real .apk are binary XML:
	// decoded, the key=value pairing the XML scanner needs is there.
	if isAXML(body) {
		if xml := axmlText(body); len(xml) > 0 {
			e.scanText(axmlName(name), xml)
			return
		}
	}
	// resources.arsc holds what res/values/*.xml used to say.
	if isARSC(body) {
		if xml := arscText(body); len(xml) > 0 {
			e.scanText(name+"#values.xml", xml)
			return
		}
	}
	if isKeystore(body) {
		e.scanText(name+"#keystore.b64", []byte(keystoreB64(body)))
		return
	}
	if isSQLite(body) {
		if txt := sqliteText(body); len(txt) > 0 {
			e.scanText(name+"#sqlite", txt)
			return
		}
	}
	// classes.dex: static String constants paired with their field names.
	// The strings pass below still runs, so nothing it found is lost.
	if isDex(body) {
		if txt := dexFields(body); len(txt) > 0 {
			e.scanText(name+"#fields", txt)
		}
	}
	txt := printableRuns(body, 8)
	// Brotli carries no magic number, so a raw brotli payload under any
	// name (.unityweb, .data, .pck, extensionless) looks like a binary
	// whose strings are noise. When crude strings recover almost nothing,
	// try a decode: a body that is not brotli fails in the first bytes.
	if len(body) >= 64 && len(txt)*64 < len(body) && !strings.Contains(name, "#brotli") {
		if data, ok := unbrotli(body); ok && (len(data) >= 4*len(body) || utf8.Valid(data)) {
			e.scanEntry(name+"#brotli", data, 1)
			return
		}
	}
	// UTF-16 strings: .NET string heaps, Windows resources, Android
	// resources.arsc
	if w := utf16Runs(body, 8); len(w) > 0 {
		txt = append(append(txt, '\n'), w...)
	}
	if len(txt) > 0 {
		e.scanText(name+"#strings", txt)
	}
}

// utf16Runs joins runs of at least min printable ASCII characters stored
// as UTF-16 (little- or big-endian) with newlines.
func utf16Runs(b []byte, min int) []byte {
	var out []byte
	for _, off := range []int{0} { // little-endian (char, 0); the odd pass below covers BE-aligned data
		var run []byte
		flush := func() {
			if len(run) >= min {
				out = append(append(out, run...), '\n')
			}
			run = run[:0]
		}
		for i := 0; i+1 < len(b); i += 2 {
			c, z := b[i+off], b[i+1-off]
			if z == 0 && c >= 0x20 && c < 0x7f {
				run = append(run, c)
				continue
			}
			flush()
			// realign after an odd-length gap
		}
		flush()
		// odd alignment
		run = run[:0]
		for i := 1; i+1 < len(b); i += 2 {
			c, z := b[i+off], b[i+1-off]
			if z == 0 && c >= 0x20 && c < 0x7f {
				run = append(run, c)
				continue
			}
			flush()
		}
		flush()
	}
	return out
}

// printableRuns joins runs of at least min printable ASCII bytes with
// newlines.
func printableRuns(b []byte, min int) []byte {
	var out []byte
	st := -1
	for i := 0; i <= len(b); i++ {
		if i < len(b) && b[i] >= 0x20 && b[i] < 0x7f || i < len(b) && b[i] == '\t' {
			if st < 0 {
				st = i
			}
			continue
		}
		if st >= 0 && i-st >= min {
			out = append(out, b[st:i]...)
			out = append(out, '\n')
		}
		st = -1
	}
	return out
}

func isBinary(b []byte) bool {
	n := len(b)
	if n > 8192 {
		n = 8192
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}

// scanText runs the structured/text scanner on one non-JS file.
func (e *Engine) scanText(name string, body []byte) {
	e.scanWith(name, body, func(b []byte, n string) scan.Result { return scan.ScanText(b, n, e.cfg.Scan) })
}

func looksLikeMap(b []byte) bool {
	n := len(b)
	if n > 200 {
		n = 200
	}
	h := strings.TrimSpace(string(b[:n]))
	h = strings.TrimPrefix(h, ")]}'")
	h = strings.TrimSpace(h)
	return strings.HasPrefix(h, "{") && strings.Contains(h, `"version"`) && (strings.Contains(h, `"mappings"`) || strings.Contains(h, `"sources"`) || strings.Contains(h, `"sections"`))
}

// scanPage reads the <script> tags of one page: inline bodies are scanned
// in place; external scripts are fetched (for remote pages) and scanned.
// No links are followed.
func (e *Engine) scanPage(ctx context.Context, t Target, body []byte) {
	e.scanPageExtras(t.Name, body)
	scripts := htmlscript.Extract(string(body))
	n := 0
	for _, s := range scripts {
		if !htmlscript.IsScriptType(s.Type) {
			continue
		}
		if s.Src == "" {
			n++
			name := t.Name + "#inline-" + strconv.Itoa(n)
			switch {
			case s.Lang == "ts" || strings.Contains(s.Type, "typescript"):
				name += ".ts" // compiled as TypeScript
			case s.Lang == "tsx":
				name += ".tsx"
			case s.Lang == "jsx" || s.Type == "text/babel" || s.Type == "text/jsx":
				name += ".jsx"
			}
			// findings are placed in the page: its source, line and column
			e.scanSource(name, []byte(s.Body), nil, inPage(t.Name, body, s.Offset))
			// an inline bootstrap can be the only place a chunk is named
			e.followChunks(ctx, t, []byte(s.Body))
			continue
		}
		if t.URL == "" {
			continue // local page: external scripts are separate files
		}
		u, err := resolveURL(t.URL, s.Src)
		if err != nil {
			continue
		}
		if !e.cfg.ThirdParty && !sameSite(t.URL, u) {
			e.mu.Lock()
			if e.sum.OtherSites == nil {
				e.sum.OtherSites = map[string]int{}
			}
			e.sum.OtherSites[urlHost(u)]++
			e.mu.Unlock()
			continue
		}
		st := Target{Name: u, URL: u}
		b, hdr, err := e.load(ctx, st)
		if err != nil {
			e.errorf("%s: %v", u, err)
			continue
		}
		e.scanScript(ctx, st, b, hdr)
	}
}

// sameSite reports whether script URL u belongs to the site of page URL
// page: the same registrable domain (javasec.uz, www.javasec.uz and
// static.javasec.uz are one site; unpkg.com is another). An IP address
// or a name with no public suffix must match exactly.
func sameSite(page, u string) bool {
	a, b := urlHost(page), urlHost(u)
	if a == "" || b == "" || a == b {
		return a == b
	}
	sa, err1 := publicsuffix.EffectiveTLDPlusOne(a)
	sb, err2 := publicsuffix.EffectiveTLDPlusOne(b)
	return err1 == nil && err2 == nil && sa == sb
}

// urlHost is the lower-case host of u, without a port.
func urlHost(u string) string {
	p, err := url.Parse(u)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(p.Hostname(), "."))
}

// scanPageExtras scans the HTML around the scripts: meta tags, data-*
// attributes, hidden inputs and comments (with their names as context),
// plus a raw pass over the page for provider formats.
func (e *Engine) scanPageExtras(name string, page []byte) {
	var strs []jsstr.Str
	for _, it := range htmlscript.Extras(string(page)) {
		strs = append(strs, jsstr.Str{Value: htmlUnescape(it.Value), Start: it.Offset - 1, End: it.Offset + len(it.Value) + 1,
			Key: it.Key, Path: it.Key, Chain: []string{"html"}})
		if it.Key == "" { // a comment: read key: value pairs in it
			for _, p := range textscan.Pairs(htmlUnescape(it.Value)) {
				p.Start, p.End = it.Offset-1, it.Offset+len(it.Value)+1
				strs = append(strs, p)
			}
		}
	}
	// inline scripts are scanned as JS with their context; blank them here
	// (same length, so offsets stay right)
	blank := append([]byte(nil), page...)
	for _, sc := range htmlscript.Extract(string(page)) {
		if sc.Src == "" {
			for i := sc.Offset; i < sc.Offset+len(sc.Body) && i < len(blank); i++ {
				if blank[i] != '\n' {
					blank[i] = ' '
				}
			}
		}
	}
	// JSON script bodies (Nuxt devalue, Angular state with its &q; escapes)
	// and the Next.js flight payload joined across its <script> chunks
	var bodies []string
	for _, sc := range htmlscript.Extract(string(page)) {
		if sc.Src != "" {
			continue
		}
		bodies = append(bodies, sc.Body)
		if strings.Contains(strings.ToLower(sc.Type), "json") {
			b := sc.Body
			if strings.Contains(b, "&q;") {
				b = angularUnescape.Replace(b)
			}
			strs = append(strs, jsstr.Str{Value: b, Start: sc.Offset - 1, End: sc.Offset + len(sc.Body) + 1, Chain: []string{"html", "json-script"}})
		}
	}
	if strings.Contains(string(page), "__next_f") {
		for _, row := range textscan.FlightRows(bodies) {
			strs = append(strs, jsstr.Str{Value: row, Start: -1, End: -1, Chain: []string{"html", "flight"}})
		}
	}
	// encoded runs in the page text: entities, zero-width characters,
	// percent- and backslash-escapes
	strs = append(strs, textscan.Decoded(string(blank))...)
	res, ok := e.guard(name, func() scan.Result { return scan.ScanStrings(blank, name, strs, e.cfg.Scan) })
	if !ok {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.sum.Sources++ // the HTML around the scripts is a source of its own
	e.sum.Bytes += int64(len(page))
	e.dropped = append(e.dropped, res.Dropped...)
	for _, f := range res.Findings {
		e.merge(f)
	}
}

// angularUnescape undoes Angular <=15 TransferState escaping.
var angularUnescape = strings.NewReplacer("&q;", `"`, "&a;", "&", "&s;", "'", "&l;", "<", "&g;", ">")

func htmlUnescape(s string) string {
	if !strings.Contains(s, "&") {
		return s
	}
	return html.UnescapeString(s)
}

func resolveURL(base, ref string) (string, error) {
	b, err := url.Parse(base)
	if err != nil {
		return "", err
	}
	r, err := url.Parse(strings.TrimSpace(ref))
	if err != nil {
		return "", err
	}
	u := b.ResolveReference(r)
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("unsupported scheme %q", u.Scheme)
	}
	u.Fragment = ""
	return u.String(), nil
}

// scanScript scans one script and, when enabled, its source map.
func (e *Engine) scanScript(ctx context.Context, t Target, body []byte, hdr map[string]string) {
	var sm *sourcemap.Map
	mapName := ""
	if e.cfg.Maps {
		mapName, sm = e.findMap(ctx, t, body, hdr)
	}
	added := e.scanSource(t.Name, body, sm, nil)
	if sm != nil && added {
		e.scanMapSources(mapName, sm)
	}
	if added {
		e.followChunks(ctx, t, body)
	}
}

// followChunks loads the same-origin chunks a script names. It is called
// for inline scripts too: Turbopack, the Next.js default, emits its whole
// route-level chunk list into an inline bootstrap object, and some of
// those paths appear in no <script src> tag at all, so a page whose only
// reference to a chunk is that bootstrap would otherwise be a dead end.
func (e *Engine) followChunks(ctx context.Context, t Target, body []byte) {
	if !e.cfg.Chunks || t.URL == "" || t.depth >= e.cfg.ChunkDepth {
		return
	}
	for _, u := range chunkRefs(t.URL, body) {
		if !e.claimChunk(u) {
			continue
		}
		ct := Target{Name: u, URL: u, depth: t.depth + 1}
		b, hdr, err := e.load(ctx, ct)
		if err != nil {
			continue // a guessed chunk that is not there is not an error
		}
		e.scanScript(ctx, ct, b, hdr)
	}
}

var chunkRe = regexp.MustCompile("[\"'`]((?:\\.{0,2}/)?[A-Za-z0-9_@~\\-][A-Za-z0-9_@~\\-./]*\\.m?js)[\"'`]")

// MaxChunks bounds the chunks followed from one script.
const MaxChunks = 300

// chunkRefs returns same-origin script URLs named in a script: dynamic
// import paths, bundler preload lists, and the lazy chunks a bundle
// runtime or manifest names without spelling out (see bundleGraph).
// Nothing else is followed.
func chunkRefs(base string, body []byte) []string {
	b, err := url.Parse(base)
	if err != nil {
		return nil
	}
	// The bundle graph's paths come first: they are resolved against the
	// bundle's public path, so the cap is not spent on literals first.
	graph, _ := bundleGraph(base, body)
	refs := append([]string(nil), graph...)
	for _, m := range chunkRe.FindAllSubmatch(body, -1) {
		ref := string(m[1])
		// a bare "static/chunks/x.js" the graph already placed under its
		// public path would resolve against the script's folder: a 404
		if bare(ref) && graphHas(graph, ref) {
			continue
		}
		refs = append(refs, ref)
	}
	var out []string
	seen := map[string]bool{}
	for _, ref := range refs {
		if strings.Contains(ref, "node_modules") || strings.HasPrefix(ref, "//") {
			continue
		}
		u, err := b.Parse(ref)
		if err != nil || u.Host != b.Host || (u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		u.Fragment, u.RawQuery = "", ""
		s := u.String()
		if !seen[s] && s != base {
			seen[s] = true
			out = append(out, s)
			if len(out) >= MaxChunks {
				break
			}
		}
	}
	return out
}

// bare: a relative path with no ./, ../ or / in front.
func bare(ref string) bool {
	return !strings.HasPrefix(ref, "/") && !strings.HasPrefix(ref, ".") && !strings.Contains(ref, "://")
}

func graphHas(graph []string, ref string) bool {
	for _, g := range graph {
		if strings.HasSuffix(g, "/"+ref) || g == ref {
			return true
		}
	}
	return false
}

func (e *Engine) claimChunk(u string) bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.chunks == nil {
		e.chunks = map[string]bool{}
	}
	if e.chunks[u] {
		return false
	}
	e.chunks[u] = true
	return true
}

// scanSource scans content once per distinct body; a repeat adds the new
// name as another location of the earlier findings. base shifts offsets
// (inline scripts inside a page). It reports whether the body was new.
// pageAt is where a body scanned on its own (an inline script) sits in
// the page it came from, so its findings point into that page.
type pageAt struct {
	source            string
	offset, line, col int
}

// place puts a location inside the page's script into the page: its
// source, offset, line and column. A nil page leaves l as it is.
func (a *pageAt) place(l finding.Location) finding.Location {
	if a == nil {
		return l
	}
	l.Source = a.source
	if l.Offset >= 0 {
		l.Offset += a.offset
	}
	if l.Line == 1 {
		l.Column += a.col - 1
	}
	if l.Line > 0 {
		l.Line += a.line - 1
	}
	return l
}

// copyAt: another source with a content already scanned, and the page
// it sits in, if any.
type copyAt struct {
	name string
	at   *pageAt
}

func inPage(page string, body []byte, off int) *pageAt {
	if off < 0 || off > len(body) {
		return nil
	}
	nl := bytes.LastIndexByte(body[:off], '\n')
	return &pageAt{source: page, offset: off, line: 1 + bytes.Count(body[:off], []byte{'\n'}), col: off - nl}
}

func (e *Engine) scanSource(name string, body []byte, sm *sourcemap.Map, at *pageAt) bool {
	h := sha256.Sum256(body)
	e.mu.Lock()
	e.sources = append(e.sources, SourceInfo{Name: name, Hash: hex.EncodeToString(h[:])})
	if idxs, seen := e.byHash[h]; seen {
		e.alsoFor(h, idxs, copyAt{name, at})
		e.mu.Unlock()
		return false
	}
	e.byHash[h] = nil
	e.inflight(h)
	e.mu.Unlock()

	if e.cfg.Progress != nil {
		e.cfg.Progress(name)
	}
	opt := e.cfg.Scan
	if st, err := os.Stat(name); err == nil && !st.IsDir() {
		opt.Resolve = resolverCache.forFile(name, 0) // local file: follow relative imports
	}
	var rec *depRecorder
	if c := e.cfg.Cache; c != nil {
		if res, hit := c.Get(name, h, opt.Resolve); hit {
			e.absorb(name, body, h, res, sm, at)
			return true
		}
		if opt.Resolve != nil {
			rec = &depRecorder{next: opt.Resolve}
			opt.Resolve = rec.resolve
		}
	}
	res, ok := e.guard(name, func() scan.Result { return scan.Scan(body, name, opt) })
	if ok {
		if c := e.cfg.Cache; c != nil {
			var deps []cacheDep
			if rec != nil {
				deps = rec.deps
			}
			c.Put(name, h, res, deps)
		}
		e.absorb(name, body, h, res, sm, at)
	}
	return true
}

// guard runs one scan and turns a panic into an error for that source, so
// one malformed file cannot end the whole run.
func (e *Engine) guard(name string, fn func() scan.Result) (res scan.Result, ok bool) {
	defer func() {
		if p := recover(); p != nil {
			e.errorf("%s: internal error, source skipped (please report): %v", name, p)
			ok = false
		}
	}()
	return fn(), true
}

// scanWith scans body once per distinct content with fn and merges.
func (e *Engine) scanWith(name string, body []byte, fn func([]byte, string) scan.Result) {
	h := sha256.Sum256(body)
	e.mu.Lock()
	e.sources = append(e.sources, SourceInfo{Name: name, Hash: hex.EncodeToString(h[:])})
	if idxs, seen := e.byHash[h]; seen {
		e.alsoFor(h, idxs, copyAt{name: name})
		e.mu.Unlock()
		return
	}
	e.byHash[h] = nil
	e.inflight(h)
	e.mu.Unlock()
	if e.cfg.Progress != nil {
		e.cfg.Progress(name)
	}
	if c := e.cfg.Cache; c != nil {
		if res, hit := c.Get(name, h, nil); hit {
			e.absorb(name, body, h, res, nil, nil)
			return
		}
	}
	if res, ok := e.guard(name, func() scan.Result { return fn(body, name) }); ok {
		if c := e.cfg.Cache; c != nil {
			c.Put(name, h, res, nil)
		}
		e.absorb(name, body, h, res, nil, nil)
	}
}

// absorb merges one scan result into the engine.
func (e *Engine) absorb(name string, body []byte, h [32]byte, res scan.Result, sm *sourcemap.Map, at *pageAt) {
	e.collectCerts(name, body)
	// places inside this content, before they are put in a page: a copy
	// of the content in another page is placed in that page
	inside := make([]finding.Location, len(res.Findings))
	for i := range res.Findings {
		f := &res.Findings[i]
		if sm != nil && f.Location.Line > 0 {
			if p, ok := sm.Lookup(f.Location.Line, f.Location.Column); ok {
				f.Location.Original = &finding.Original{File: p.Source, Line: p.Line, Column: p.Column}
			}
		}
		inside[i] = f.Location
		f.Location = at.place(f.Location)
	}

	e.mu.Lock()
	defer e.mu.Unlock()
	e.sum.Sources++
	e.sum.Bytes += int64(len(body))
	if res.Stats.Fallback {
		e.sum.ParseFails++
	}
	if res.Stats.Obfuscated {
		e.sum.Obfuscated = append(e.sum.Obfuscated, name)
	}
	e.dropped = append(e.dropped, res.Dropped...)
	var idxs []hashHit
	for i, f := range res.Findings {
		off := f.Location.Offset
		if at != nil && off >= 0 {
			off -= at.offset
		}
		if !e.cfg.NoInlineIgnore && inlineIgnored(body, off) {
			f.Dropped = "inline ignore comment"
			e.dropped = append(e.dropped, f)
			continue
		}
		idxs = append(idxs, hashHit{e.merge(f), inside[i]})
	}
	e.byHash[h] = idxs
	copies := e.pending[h]
	delete(e.pending, h)
	for _, c := range copies {
		e.alsoFor(h, idxs, c)
	}
}

// inflight marks content h as being scanned (call with e.mu held).
func (e *Engine) inflight(h [32]byte) {
	if e.pending == nil {
		e.pending = map[[32]byte][]copyAt{}
	}
	if _, ok := e.pending[h]; !ok {
		e.pending[h] = []copyAt{}
	}
}

// alsoFor lists name as another place of the findings of content h, or
// keeps it for later while that content is still being scanned (call with
// e.mu held).
func (e *Engine) alsoFor(h [32]byte, idxs []hashHit, c copyAt) {
	if p, busy := e.pending[h]; busy {
		e.pending[h] = append(p, c)
		return
	}
	for _, x := range idxs {
		// the place inside this content, put in the copy's own file or
		// page: not the finding's lead place, which may be another
		// file's by now
		l := x.loc
		l.Source = c.name
		addPlace(&e.findings[x.idx], c.at.place(l))
	}
}

// hashHit: a finding of one content, and where in that content it sits.
type hashHit struct {
	idx int
	loc finding.Location // inside the content, not yet placed in a page
}

// ignoreMarks: inline markers of jsift and of the scanners teams migrate
// from, honoured on the finding's line or the line above it.
var ignoreMarks = []string{"jsift:ignore", "gitleaks:allow", "trufflehog:ignore", "kingfisher:ignore", "pragma: allowlist secret", "nosecret", "noqa: secret"}

func inlineIgnored(body []byte, off int) bool {
	if off < 0 || off > len(body) {
		return false
	}
	st := bytes.LastIndexByte(body[:off], '\n') + 1
	en := len(body)
	if j := bytes.IndexByte(body[off:], '\n'); j >= 0 {
		en = off + j
	}
	if en-st > 8192 { // minified: only around the value
		st, en = max(st, off-4096), min(en, off+4096)
	}
	if hasIgnoreMark(body[st:en]) {
		return true
	}
	// a comment line just above the value
	if st > 0 {
		prev := bytes.TrimSpace(body[bytes.LastIndexByte(body[:st-1], '\n')+1 : st-1])
		for _, c := range []string{"//", "#", "/*", "*", "<!--", "--", ";", "'"} {
			if bytes.HasPrefix(prev, []byte(c)) {
				return hasIgnoreMark(prev)
			}
		}
	}
	return false
}

func hasIgnoreMark(b []byte) bool {
	l := bytes.ToLower(b)
	for _, m := range ignoreMarks {
		if bytes.Contains(l, []byte(m)) {
			return true
		}
	}
	return false
}

// merge adds f, or records it as another location of the same secret.
// Caller holds e.mu.
// mergeEndpoint joins what two sightings of one endpoint say: methods
// and parameter names are united, the first base is kept.
func mergeEndpoint(a, b map[string]string) map[string]string {
	if len(b) == 0 {
		return a
	}
	out := maps.Clone(a)
	if out == nil {
		out = map[string]string{}
	}
	for _, k := range []string{"method", "params"} {
		have := strings.Split(out[k], ",")
		for _, x := range strings.Split(b[k], ",") {
			if x != "" && !slices.Contains(have, x) {
				have = append(have, x)
			}
		}
		if v := strings.Trim(strings.Join(have, ","), ","); v != "" {
			out[k] = v
		}
	}
	if out["base"] == "" && b["base"] != "" {
		out["base"] = b["base"]
	}
	return out
}

func (e *Engine) merge(f finding.Finding) int {
	k := f.Detector + "\x00" + f.Fingerprint
	if i, ok := e.index[k]; ok {
		g := &e.findings[i]
		// where f's context was written: its own place, or the place
		// it borrowed the context from
		fCtxAt := f.Location
		if leads(f.Location, g.Location) {
			if at, ok := e.ctxAt[i]; ok {
				fCtxAt = at
			} else {
				fCtxAt = g.Location
			}
			delete(e.ctxAt, i)
			// the first place in source order leads, whatever order the
			// workers ran in: the same scan gives the same report
			old := *g
			*g = f
			g.Also = nil
			addAlso(g, old.Location)
			for _, a := range old.Also {
				addAlso(g, a)
			}
			f = old // the merge below takes context and severity from it
		} else {
			addAlso(g, f.Location)
		}
		if f.Detector == "api-endpoint" {
			g.Extra = mergeEndpoint(g.Extra, f.Extra) // GET here, DELETE there: both
		}
		// keep the richer context and the higher severity
		// a real name beats an obfuscator's temporary one; among real
		// names borrowed from other places the first place in source
		// order wins, whatever order the workers ran in
		if realName(f.Context.Key) {
			at, borrowed := e.ctxAt[i]
			if !realName(g.Context.Key) || (borrowed && locBefore(fCtxAt, at)) {
				g.Context = f.Context
				e.ctxAt[i] = fCtxAt
			}
		}
		if rank(f.Severity) > rank(g.Severity) {
			g.Severity, g.Kind, g.Note = f.Severity, f.Kind, f.Note
		}
		return i
	}
	e.findings = append(e.findings, f)
	e.index[k] = len(e.findings) - 1
	return len(e.findings) - 1
}

func realName(k string) bool { return k != "" && !detect.ObfuscatedName(k) }

// locBefore orders sightings by source, then by place in it.
func locBefore(a, b finding.Location) bool {
	if a.Source != b.Source {
		return a.Source < b.Source
	}
	return a.Offset < b.Offset
}

func rank(s string) int {
	switch s {
	case "critical":
		return 5
	case "high":
		return 4
	case "medium":
		return 3
	case "low":
		return 2
	case "info":
		return 1
	}
	return 0
}

// leads reports whether place a should lead a finding seen at b: a place
// with a line beats one without, then the first in source order, so the
// lead does not depend on the order the workers finished in.
func leads(a, b finding.Location) bool {
	if (a.Line > 0) != (b.Line > 0) {
		return a.Line > 0
	}
	return locBefore(a, b)
}

// addPlace adds l as a place of f, leading when it comes first: the
// copies of one content are scanned once, at whichever file a worker
// reached first.
func addPlace(f *finding.Finding, l finding.Location) {
	if !leads(l, f.Location) {
		addAlso(f, l)
		return
	}
	old := f.Location
	f.Location = l
	also := f.Also[:0]
	for _, a := range f.Also {
		if a.Source != l.Source || a.Offset != l.Offset {
			also = append(also, a)
		}
	}
	f.Also = also
	addAlso(f, old)
}

// MaxAlso bounds the extra locations kept per finding.
const MaxAlso = 20

func addAlso(f *finding.Finding, l finding.Location) {
	if l.Source == f.Location.Source && l.Offset == f.Location.Offset {
		return
	}
	if f.Location.Line == 0 && f.Location.Offset < 0 && l.Line > 0 {
		// the first sighting had no place (a value rebuilt from several
		// strings); a later one does: lead with the place a reader can
		// open, keep the other unless it is the same source
		old := f.Location
		f.Location = l
		if old.Source == l.Source {
			return
		}
		l = old
	}
	for _, a := range f.Also {
		if a.Source == l.Source && a.Offset == l.Offset {
			return
		}
	}
	if len(f.Also) < MaxAlso {
		f.Also = append(f.Also, l)
		return
	}
	// full: keep the MaxAlso first places in source order, so which ones
	// are kept does not depend on the order the workers finished in
	last := 0
	for i := range f.Also {
		if locBefore(f.Also[last], f.Also[i]) {
			last = i
		}
	}
	if locBefore(l, f.Also[last]) {
		f.Also[last] = l
	}
}

var mapCommentRe = regexp.MustCompile(`(?m)[#@]\s*sourceMappingURL\s*=\s*(\S+)\s*(?:\*/)?\s*$`)

// mapRef finds the source map reference of a script: the SourceMap header,
// then X-SourceMap, then the last sourceMappingURL comment.
func mapRef(body []byte, hdr map[string]string) string {
	if v := hdr["SourceMap"]; v != "" {
		return v
	}
	if v := hdr["X-SourceMap"]; v != "" {
		return v
	}
	// the last sourceMappingURL comment: look it up directly instead of
	// running a multi-line regexp over the whole bundle
	i := bytes.LastIndex(body, []byte("sourceMappingURL"))
	if i < 0 {
		return ""
	}
	start := bytes.LastIndexByte(body[:i], '\n') + 1
	end := len(body)
	if j := bytes.IndexByte(body[i:], '\n'); j >= 0 {
		end = i + j
	}
	if m := mapCommentRe.FindSubmatch(body[start:end]); m != nil {
		return string(m[1])
	}
	return ""
}

func (e *Engine) findMap(ctx context.Context, t Target, body []byte, hdr map[string]string) (string, *sourcemap.Map) {
	ref := mapRef(body, hdr)
	var data []byte
	name := ""
	switch {
	case strings.HasPrefix(ref, "data:"):
		data = decodeDataURI(ref)
		name = t.Name + " (inline map)"
	case ref != "" && t.URL != "":
		u, err := resolveURL(t.URL, ref)
		if err != nil {
			return "", nil // a remote script never points us at a local file
		}
		b, _, err := e.cfg.Fetcher.Get(ctx, u)
		if err != nil {
			return "", nil
		}
		data, name = b, u
	case ref != "" && t.Path != "":
		if strings.Contains(ref, "://") {
			return "", nil
		}
		p := filepath.Join(filepath.Dir(t.Path), filepath.FromSlash(ref))
		b, err := os.ReadFile(p)
		if err != nil {
			return "", nil
		}
		data, name = b, p
	case ref == "" && e.cfg.MapGuess && t.URL != "":
		u := strings.SplitN(t.URL, "?", 2)[0] + ".map"
		b, _, err := e.cfg.Fetcher.Get(ctx, u)
		if err != nil || !looksLikeMap(b) {
			return "", nil
		}
		data, name = b, u
	case ref == "" && t.Path != "":
		b, err := os.ReadFile(t.Path + ".map")
		if err != nil {
			return "", nil
		}
		data, name = b, t.Path+".map"
	}
	if data == nil {
		return "", nil
	}
	m, err := sourcemap.Parse(data)
	if err != nil {
		e.errorf("%s: bad source map: %v", name, err)
		return "", nil
	}
	return name, m
}

func decodeDataURI(ref string) []byte {
	comma := strings.IndexByte(ref, ',')
	if comma < 0 {
		return nil
	}
	meta, payload := ref[5:comma], ref[comma+1:]
	if strings.HasSuffix(meta, ";base64") {
		b, err := base64.StdEncoding.DecodeString(payload)
		if err != nil {
			return nil
		}
		return b
	}
	s, err := url.PathUnescape(payload)
	if err != nil {
		return nil
	}
	return []byte(s)
}

// scanMap handles a .map given directly as input.
func (e *Engine) scanMap(name string, body []byte) {
	m, err := sourcemap.Parse(body)
	if err != nil {
		e.errorf("%s: bad source map: %v", name, err)
		return
	}
	e.scanMapSources(name, m)
}

// scanMapSources scans the original sources embedded in a map.
func (e *Engine) scanMapSources(mapName string, m *sourcemap.Map) {
	missing := 0
	for i, src := range m.Sources {
		if !e.cfg.MapLibs && strings.Contains(src, "node_modules/") {
			continue
		}
		var content []byte
		if i < len(m.SourcesContent) && m.SourcesContent[i] != nil {
			content = []byte(*m.SourcesContent[i])
		} else {
			// sourcesContent left out: the map still names the files
			if missing++; missing > maxMissingSources {
				continue
			}
			content = e.missingSource(mapName, src)
			if content == nil {
				continue
			}
		}
		name := mapName + "!" + src
		// content already seen (the same file on disk) is not scanned
		// again: scanSource lists this copy as another place of its
		// findings, whichever of the two was reached first
		before := e.count()
		e.scanSource(name, content, nil, nil)
		// findings in original sources: the location is the original file
		e.mu.Lock()
		for j := before; j < len(e.findings); j++ {
			f := &e.findings[j]
			if f.Location.Source == name && f.Location.Original == nil {
				f.Location.Original = &finding.Original{File: src, Line: f.Location.Line, Column: f.Location.Column}
			}
		}
		e.mu.Unlock()
	}
}

// maxMissingSources bounds the sources read for one map without content.
const maxMissingSources = 64

// missingSource reads an original source a map lists without content:
// from disk next to a local map, or (with MapSources) from the same origin
// as a remote map. Nil when unavailable.
func (e *Engine) missingSource(mapName, src string) []byte {
	if strings.HasPrefix(src, "webpack://") || strings.HasPrefix(src, "webpack-internal:") || strings.Contains(src, "\x00") {
		return nil // bundler-virtual paths name no file
	}
	if strings.HasPrefix(mapName, "http://") || strings.HasPrefix(mapName, "https://") {
		if !e.cfg.MapSources || e.cfg.Fetcher == nil {
			return nil
		}
		base, err := url.Parse(mapName)
		if err != nil {
			return nil
		}
		ref, err := url.Parse(src)
		if err != nil {
			return nil
		}
		u := base.ResolveReference(ref)
		if u.Host != base.Host || (u.Scheme != "http" && u.Scheme != "https") {
			return nil // same origin only
		}
		body, _, err := e.cfg.Fetcher.Get(context.Background(), u.String())
		if err != nil || len(body) == 0 || htmlscript.LooksLikeHTML(body) {
			return nil // SPA fallback pages are not the source
		}
		return body
	}
	if strings.Contains(src, "://") {
		return nil
	}
	// A map from an untrusted bundle could name ~/.aws/credentials and
	// get it into the report: relative paths only, at most three levels up
	// from the map, and no hidden files or directories.
	if filepath.IsAbs(filepath.FromSlash(src)) || strings.HasPrefix(src, "/") {
		return nil
	}
	dir := filepath.Dir(mapName)
	p := filepath.Clean(filepath.Join(dir, filepath.FromSlash(src)))
	root := filepath.Clean(filepath.Join(dir, "..", "..", ".."))
	if rel, err := filepath.Rel(root, p); err != nil || strings.HasPrefix(rel, "..") {
		return nil
	}
	for _, seg := range strings.Split(filepath.ToSlash(p), "/") {
		if strings.HasPrefix(seg, ".") && seg != "." && seg != ".." {
			return nil
		}
	}
	st, err := os.Stat(p)
	if err != nil || !st.Mode().IsRegular() || st.Size() > 8<<20 {
		return nil
	}
	b, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	return b
}

func (e *Engine) count() int {
	e.mu.Lock()
	defer e.mu.Unlock()
	return len(e.findings)
}
