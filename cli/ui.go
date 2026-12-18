package cli

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
)

//go:embed ui/*
var uiFiles embed.FS

// UIOptions configure the local scan server --ui starts.
type UIOptions struct {
	// Addr is the listen address. It is a loopback address unless the
	// caller deliberately says otherwise: the server fetches whatever
	// URL it is handed, so reaching it is the power to make this
	// machine fetch things, and that must not be offered to a network.
	Addr   string
	Open   bool // open a browser at the URL
	Config Config
	Scan   scan.Options
	// Verify, when set, runs the read-only checks on what is found.
	Verify     func(context.Context, []finding.Finding)
	Detectors  []*detect.Detector
	Stderr     io.Writer
	MaxTargets int // most targets one request may expand to
	// StatePath is where the run history is kept between sessions: the
	// counts of each scan, never a value it found. Empty keeps the
	// history in memory only.
	StatePath string
}

// uiScan is one scan's request.
type uiScanRequest struct {
	Target string `json:"target"`
	Width  string `json:"width"` // secret, default, all
	Verify bool   `json:"verify"`
	Audit  bool   `json:"audit"` // read the headers and the certificate too
}

// uiRun is one scan, kept so the page can show what was run before. It
// holds counts and the target, not the findings: a secret that was on
// the screen once should not sit in a server's memory for the rest of
// the day waiting to be served again.
type uiRun struct {
	At        string `json:"at"`
	Target    string `json:"target"`
	Width     string `json:"width"`
	Sources   int    `json:"sources"`
	Bytes     int64  `json:"bytes"`
	Findings  int    `json:"findings"`
	Secrets   int    `json:"secrets"`
	Recon     int    `json:"recon"`
	Dropped   int    `json:"dropped"`
	Took      string `json:"took"`
	TookMs    int64  `json:"took_ms"`
	Worst     string `json:"worst"`
	Endpoints int    `json:"endpoints"`
	Hosts     int    `json:"hosts"`
	Checks    int    `json:"checks"`
	Failed    int    `json:"failed"`
	Audited   bool   `json:"audited"`
}

// ServeUI runs the local UI until the context ends. It returns once the
// server has stopped.
func ServeUI(ctx context.Context, o UIOptions) error {
	if o.Addr == "" {
		o.Addr = "127.0.0.1:7788"
	}
	if o.MaxTargets == 0 {
		o.MaxTargets = 500
	}
	// A token, because a page on any other site can post to localhost.
	// Without one, visiting a hostile page would be enough to make this
	// machine fetch an address of that page's choosing - the scanner
	// turned into someone else's proxy. The token travels in the URL
	// printed here and never leaves the browser that was given it.
	raw := make([]byte, 16)
	if _, err := rand.Read(raw); err != nil {
		return fmt.Errorf("ui: %w", err)
	}
	token := hex.EncodeToString(raw)

	s := &uiServer{opt: o, token: token}
	s.loadHistory()
	ln, err := net.Listen("tcp", o.Addr)
	if err != nil {
		return fmt.Errorf("ui: %s: %w", o.Addr, err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", s.page)
	mux.HandleFunc("/scan", s.guard(s.scan))
	mux.HandleFunc("/detectors", s.guard(s.detectors))
	mux.HandleFunc("/history", s.guard(s.handleHistory))
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	at := "http://" + ln.Addr().String() + "/?t=" + token
	if !isLoopback(ln.Addr()) {
		fmt.Fprintf(o.Stderr, "jsift: --ui is listening on %s, which is not loopback:\n"+
			"  anyone who reaches it can make this machine fetch any URL, with your\n"+
			"  headers and your proxy. The token in the link below is the only guard.\n", ln.Addr())
	}
	fmt.Fprintf(o.Stderr, "jsift ui: %s\n", at)
	if o.Open {
		openBrowser(at)
	}

	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	select {
	case <-ctx.Done():
		shut, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		return nil
	case err := <-done:
		if err == http.ErrServerClosed {
			return nil
		}
		return err
	}
}

type uiServer struct {
	opt     UIOptions
	token   string
	mu      sync.Mutex
	busy    bool
	history []uiRun
}

// guard checks the token and the Host header. The Host check is what
// stops DNS rebinding: a name that resolves to 127.0.0.1 would otherwise
// let a page it serves talk to this server as same-origin.
func (s *uiServer) guard(h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if i := strings.LastIndex(host, ":"); i > 0 {
			host = host[:i]
		}
		switch strings.Trim(host, "[]") {
		case "127.0.0.1", "localhost", "::1", "0.0.0.0":
		default:
			if ip := net.ParseIP(strings.Trim(host, "[]")); ip == nil {
				http.Error(w, "jsift ui: unexpected Host header", http.StatusForbidden)
				return
			}
		}
		got := r.Header.Get("X-Jsift-Token")
		if got == "" {
			got = r.URL.Query().Get("t")
		}
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			http.Error(w, "jsift ui: wrong or missing token; use the link jsift printed", http.StatusForbidden)
			return
		}
		h(w, r)
	}
}

func (s *uiServer) page(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" {
		b, err := uiFiles.ReadFile("ui" + r.URL.Path)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		switch {
		case strings.HasSuffix(r.URL.Path, ".css"):
			w.Header().Set("Content-Type", "text/css; charset=utf-8")
		case strings.HasSuffix(r.URL.Path, ".js"):
			w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		}
		// The page is built into the binary, so a cached copy is a copy
		// of an older jsift: the one thing a reader cannot tell from
		// looking at it.
		w.Header().Set("Cache-Control", "no-store")
		w.Write(b)
		return
	}
	b, err := uiFiles.ReadFile("ui/index.html")
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	// No outside origin may frame or script this page, and it loads
	// nothing from anywhere else.
	w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (s *uiServer) handleHistory(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodDelete {
		s.mu.Lock()
		s.history = nil
		s.mu.Unlock()
		s.saveHistory()
	}
	s.mu.Lock()
	// an empty slice, never nil: encoded, nil is null, and a reader that
	// asked for a list should get a list
	out := make([]uiRun, 0, len(s.history))
	out = append(out, s.history...)
	s.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

func (s *uiServer) detectors(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	// an empty list is the convention for "every detector", so the count
	// a reader is shown is the number that will actually run
	n := len(s.opt.Detectors)
	if n == 0 {
		n = len(detect.All())
	}
	json.NewEncoder(w).Encode(map[string]any{
		"count":  n,
		"rules":  RulesHash(),
		"engine": RegexpEngine(),
	})
}

// uiEvent is one line of the scan stream.
type uiEvent struct {
	Kind     string         `json:"kind"` // start, source, finding, audit, summary, error, done
	Text     string         `json:"text,omitempty"`
	Count    int            `json:"count,omitempty"`
	Finding  *uiFinding     `json:"finding,omitempty"`
	Audit    *Audit         `json:"audit,omitempty"`
	Summary  *uiSummary     `json:"summary,omitempty"`
	NotShown map[string]int `json:"not_shown,omitempty"`
}

// uiFinding is a finding with the three things a reader has to be told
// and the report cannot carry: where the provider documents the format,
// what to do about it, and how much the reading could be wrong.
type uiFinding struct {
	finding.Finding
	Docs   string `json:"docs,omitempty"`
	Fix    string `json:"fix,omitempty"`
	Revoke string `json:"revoke,omitempty"`
	FP     string `json:"fp,omitempty"`
}

// uiDetail builds those three. Nothing here is invented: the
// documentation and the check note come from the detector, the revoke
// line from the formats that can revoke themselves, and the
// false-positive reading from what the scan actually established.
func uiDetail(f finding.Finding) *uiFinding {
	u := &uiFinding{Finding: f}
	if d := detect.ByID(f.Detector); d != nil {
		u.Docs = d.Source
		// A check note that only repeats the risk is not a remediation:
		// a reader told the same paragraph twice learns nothing the
		// second time and trusts the page a little less.
		if d.CheckNote != "" && !saysTheSame(d.CheckNote, f.Note) {
			u.Fix = d.CheckNote
		}
	}
	if r := revokerFor(f.Detector); r != nil {
		u.Revoke = "jsift revoke --detector " + f.Detector + " <value> --confirm"
		if u.Docs == "" {
			u.Docs = r.doc
		}
	}
	switch {
	case f.Dropped != "":
		u.Fix = "Nothing to do unless the reason is wrong: " + f.Dropped
	case f.Kind == string(detect.Secret):
		fix := "Treat it as leaked. Rotate it at the provider first, then take it out of the bundle: a value shipped to a browser is public from the moment it ships, and removing it without rotating only hides it from the next reader."
		if u.Fix != "" && !saysTheSame(u.Fix, fix) {
			fix += " " + u.Fix
		}
		u.Fix = fix
	case f.Kind == string(detect.PublicByDesign):
		u.Fix = "Nothing to rotate: this value is meant to be in client code, and taking it out would break the page. What is worth checking is the protection it leans on, since that is what actually stands between a reader and the data."
	case f.Kind == string(detect.Intel):
		u.Fix = "Not a defect in itself. It tells a reader what to aim at, so judge whether it should be reachable from a public page at all."
	case u.Fix == "":
		u.Fix = "Confirm whether this is a live credential. If it is, rotate it; if it is test data, say so in the code so the next scan can tell."
	}

	switch {
	case f.Verification != nil && f.Verification.Status == "live":
		u.FP = "Confirmed. The provider accepted this value, so it is not a reading that could be wrong."
	case f.Verification != nil && f.Verification.Status == "revoked":
		u.FP = "Confirmed as a real key of this format, and the provider has already rejected it."
	case f.LocallyValid != nil && *f.LocallyValid:
		u.FP = "The value passes the format's own checksum, which a random string of the right shape does not."
	case f.LocallyValid != nil && !*f.LocallyValid:
		u.FP = "The value fails the format's own checksum, so it is a fake, a truncated copy or an example."
	case f.Confidence == "high":
		u.FP = "A fixed, provider-specific format matched. Little room for another reading."
	case f.Confidence == "medium":
		u.FP = "The format matched and the name beside it agrees. Worth confirming before acting."
	default:
		u.FP = "Read from the shape of the value and the name beside it, with no format to check it against. Confirm before acting."
	}
	return u
}

type uiSummary struct {
	Sources    int   `json:"sources"`
	Bytes      int64 `json:"bytes"`
	Findings   int   `json:"findings"`
	Secrets    int   `json:"secrets"`
	Recon      int   `json:"recon"`
	Dropped    int   `json:"dropped"`
	ParseFails int   `json:"parse_fails"`
	// OtherSites: scripts the page loads from other sites, by host, not
	// fetched (the page scans the target's own site only)
	OtherSites map[string]int `json:"other_sites,omitempty"`
	Errors     []string       `json:"errors,omitempty"`
	Rules      string         `json:"rules,omitempty"`
	Engine     string         `json:"engine,omitempty"`
	Took       string         `json:"took,omitempty"`
	At         string         `json:"at,omitempty"`
	Endpoints  int            `json:"endpoints"`
	Hosts      int            `json:"hosts"`
	Audited    bool           `json:"audited"`
}

func (s *uiServer) scan(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		http.Error(w, "post a target", http.StatusMethodNotAllowed)
		return
	}
	var req uiScanRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<16)).Decode(&req); err != nil {
		http.Error(w, "jsift ui: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.Target = strings.TrimSpace(req.Target)
	if req.Target == "" {
		http.Error(w, "jsift ui: no target", http.StatusBadRequest)
		return
	}
	// One scan at a time: a scan is the whole machine's CPU for a while,
	// and a second one started by a double click would halve both.
	s.mu.Lock()
	if s.busy {
		s.mu.Unlock()
		http.Error(w, "jsift ui: a scan is already running", http.StatusConflict)
		return
	}
	s.busy = true
	s.mu.Unlock()
	defer func() { s.mu.Lock(); s.busy = false; s.mu.Unlock() }()

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	flusher, _ := w.(http.Flusher)
	enc := json.NewEncoder(w)
	send := func(e uiEvent) {
		enc.Encode(e)
		if flusher != nil {
			flusher.Flush()
		}
	}

	targets, err := s.targets(req.Target)
	if err != nil {
		send(uiEvent{Kind: "error", Text: err.Error()})
		return
	}
	send(uiEvent{Kind: "start", Text: req.Target, Count: len(targets)})
	// A phase is announced when the work it names begins, and at no
	// other time: the page draws its progress from these and has
	// nothing else to draw it from.
	phase := func(id string) { send(uiEvent{Kind: "phase", Text: id}) }
	var audits []Audit

	// The headers and the certificate of each host, read from the one
	// request a scan makes anyway. Passive: nothing is probed for.
	if req.Audit {
		phase("audit")
		for _, host := range auditHosts(targets) {
			send(uiEvent{Kind: "source", Text: "reading the headers of " + host})
			a := AuditSite(r.Context(), s.opt.Config.Fetcher, host)
			audits = append(audits, a)
			send(uiEvent{Kind: "audit", Audit: &a})
		}
	}
	phase("scan")

	cfg := s.opt.Config
	cfg.Scan = s.opt.Scan
	var scanned int
	var pm sync.Mutex
	cfg.Progress = func(name string) {
		pm.Lock()
		scanned++
		n := scanned
		pm.Unlock()
		send(uiEvent{Kind: "source", Text: name, Count: n})
	}
	start := time.Now()
	eng := NewEngine(cfg)
	eng.Run(r.Context(), targets)
	all, dropped, sum := eng.Results()
	sum.RulesHash, sum.Engine = RulesHash(), RegexpEngine()

	// Nothing is held back: a candidate that cannot be a live secret on
	// its face is listed with its reason, as the text report lists it.
	for _, f := range dropped {
		f.Kind, f.Severity = "suspicious", "info"
		all = append(all, f)
	}
	if req.Verify && s.opt.Verify != nil {
		phase("verify")
		send(uiEvent{Kind: "source", Text: "checking what was found", Count: scanned})
		s.opt.Verify(r.Context(), all)
	}
	// The same two readings the text report carries, and in the same
	// order: a check can raise a score, so scoring runs after it.
	phase("score")
	finding.SetScores(all)
	finding.SetConfidence(all)
	finding.SortByScore(all)

	keep := uiKinds(req.Width)
	notShown := map[string]int{}
	out := uiSummary{
		Sources: sum.Sources, Bytes: sum.Bytes, ParseFails: sum.ParseFails, OtherSites: sum.OtherSites,
		Errors: sum.Errors, Rules: sum.RulesHash, Engine: sum.Engine,
		Took: time.Since(start).Round(time.Millisecond).String(),
	}
	for i := range all {
		f := all[i]
		if len(keep) > 0 && !keep[f.Kind] {
			if f.Kind == string(detect.Intel) {
				notShown["--all"]++
			} else {
				notShown["without --secret"]++
			}
			continue
		}
		switch {
		case f.Dropped != "":
			out.Dropped++
		case f.Kind == string(detect.Intel):
			out.Recon++
		default:
			out.Findings++
			if f.Kind == string(detect.Secret) {
				out.Secrets++
			}
		}
		send(uiEvent{Kind: "finding", Finding: uiDetail(all[i])})
	}
	// The record of the run counts what the scan found, whatever width
	// the page asked to be shown: a history that changed with a display
	// setting would not be a history of the target.
	out.At, out.Audited = start.Format(time.RFC3339), req.Audit
	hostSet := map[string]bool{}
	for _, a := range audits {
		hostSet[a.Host] = true
	}
	worst := "info"
	checks, failed := 0, 0
	for _, a := range audits {
		for _, c := range a.Checks {
			checks++
			if c.State != "pass" && c.State != "info" {
				failed++
				if detect.Severity(c.Severity).Rank() > detect.Severity(worst).Rank() {
					worst = c.Severity
				}
			}
		}
	}
	for _, f := range all {
		if f.Detector == "api-endpoint" || f.Detector == "app-route" {
			out.Endpoints++
		}
		if u, err := url.Parse(f.Location.Source); err == nil && u.Host != "" {
			hostSet[u.Hostname()] = true
		}
		if f.Dropped == "" && f.Kind != string(detect.Intel) && detect.Severity(f.Severity).Rank() > detect.Severity(worst).Rank() {
			worst = f.Severity
		}
	}
	out.Hosts = len(hostSet)
	send(uiEvent{Kind: "summary", Summary: &out, NotShown: notShown})

	took := time.Since(start)
	s.mu.Lock()
	s.history = append([]uiRun{{
		At: out.At, Target: req.Target, Width: req.Width,
		Sources: out.Sources, Bytes: out.Bytes, Findings: out.Findings, Secrets: out.Secrets,
		Recon: out.Recon, Dropped: out.Dropped, Took: out.Took, TookMs: took.Milliseconds(), Worst: worst,
		Endpoints: out.Endpoints, Hosts: out.Hosts,
		Checks: checks, Failed: failed, Audited: req.Audit,
	}}, s.history...)
	if len(s.history) > 500 {
		s.history = s.history[:500]
	}
	s.mu.Unlock()
	s.saveHistory()
	send(uiEvent{Kind: "done"})
}

// bareHost is a host the page may be given without a scheme: dotted
// labels and an optional port, and nothing else. Anything that is not
// this shape is refused rather than guessed at, so a path on this
// machine cannot turn into a link by carrying a dot.
var bareHost = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+(:[0-9]{1,5})?$`)

// notATLD are endings that no top-level domain uses and that a file
// carries every day, so a scheme-less app.js is read as the file it
// almost certainly is rather than fetched from a host named app.js.
// Every entry was checked against the delegated TLDs, which is why the
// ones that are also real names - app, dev, zip, mov, sh, md, io, py,
// so, in, it, is, me, ai, cloud, page - are not here. A host that truly
// ends this way is still reachable: write the scheme, and the word is
// taken as given.
var notATLD = map[string]bool{
	"js": true, "mjs": true, "cjs": true, "jsx": true, "tsx": true, "json": true,
	"css": true, "scss": true, "sass": true, "less": true, "html": true, "htm": true,
	"xml": true, "yml": true, "yaml": true, "toml": true, "ini": true, "cfg": true,
	"conf": true, "properties": true, "env": true, "txt": true, "log": true, "csv": true,
	"tsv": true, "sql": true, "lock": true, "bak": true, "map": true, "har": true,
	"pem": true, "crt": true, "cer": true, "key": true, "p12": true, "pfx": true,
	"jks": true, "keystore": true, "php": true, "jsp": true, "aspx": true, "asp": true,
	"exe": true, "dll": true, "png": true, "jpg": true, "jpeg": true, "gif": true,
	"svg": true, "pdf": true, "gradle": true, "bat": true, "ps1": true, "tgz": true,
}

// uiKinds is the width the request asked for, as the kinds to keep.
func uiKinds(width string) map[string]bool {
	keep := map[string]bool{}
	switch width {
	case "all":
		return nil
	case "secret":
		keep[string(detect.Secret)] = true
	default:
		for _, k := range []string{"secret", "review", "suspicious", "public-by-design"} {
			keep[k] = true
		}
	}
	return keep
}

// targets reads what the box was given: http and https links, or bare
// hosts, one per line or separated by spaces. The page scans sites and
// nothing else - a path on this machine is the command line's job, and
// a server that reads local files on request is a server that reads
// local files on someone else's request.
func (s *uiServer) targets(in string) ([]Target, error) {
	var urls []string
	for _, word := range strings.FieldsFunc(in, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ' ' || r == '\t' || r == ','
	}) {
		switch {
		case strings.HasPrefix(word, "http://"), strings.HasPrefix(word, "https://"):
			u, err := url.Parse(word)
			if err != nil {
				return nil, fmt.Errorf("%s: %w", word, err)
			}
			if u.Host == "" {
				return nil, fmt.Errorf("%s: no host in the link", word)
			}
			urls = append(urls, word)
		case strings.Contains(word, "://"):
			return nil, fmt.Errorf("%s: only http and https links are fetched", word)
		case bareHost.MatchString(word):
			if ext := word[strings.LastIndex(word, ".")+1:]; notATLD[strings.ToLower(ext)] {
				return nil, fmt.Errorf("%s: that reads as a file, not a host; write https://%s if it really is one, and use the command line for a file on this machine", word, word)
			}
			urls = append(urls, "https://"+word)
		default:
			return nil, fmt.Errorf("%s: the page scans links; give a URL or a host, and use the command line for a path on this machine", word)
		}
	}
	ts, err := Collect(nil, urls, "", "", nil)
	if err != nil {
		return nil, err
	}
	if len(ts) == 0 {
		return nil, fmt.Errorf("no link to scan")
	}
	if len(ts) > s.opt.MaxTargets {
		return nil, fmt.Errorf("%d links, more than the %d one request may expand to", len(ts), s.opt.MaxTargets)
	}
	return ts, nil
}

func isLoopback(a net.Addr) bool {
	host, _, err := net.SplitHostPort(a.String())
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// openBrowser asks the desktop to open the UI. It is best effort: the
// URL is printed either way, and under WSL or over SSH there may be no
// browser to ask.
func openBrowser(u string) {
	var cmd string
	var args []string
	switch runtime.GOOS {
	case "darwin":
		cmd = "open"
	case "windows":
		cmd, args = "rundll32", []string{"url.dll,FileProtocolHandler"}
	default:
		cmd = "xdg-open"
	}
	_ = exec.Command(cmd, append(args, u)...).Start()
}

// auditHosts is one URL per host among the targets, so a page that
// loads twenty scripts from one origin is read once.
func auditHosts(ts []Target) []string {
	seen := map[string]bool{}
	var out []string
	for _, t := range ts {
		if t.URL == "" {
			continue
		}
		u, err := url.Parse(t.URL)
		if err != nil || u.Host == "" {
			continue
		}
		root := u.Scheme + "://" + u.Host
		if seen[root] {
			continue
		}
		seen[root] = true
		out = append(out, root)
	}
	return out
}

// saysTheSame: two texts a reader would not want to be shown twice.
// Either they are the same sentence, or one opens with the other's
// opening, which is how a note and a check note written together end up.
func saysTheSame(a, b string) bool {
	norm := func(v string) string {
		return strings.ToLower(strings.TrimRight(strings.TrimSpace(v), "."))
	}
	x, y := norm(a), norm(b)
	if x == "" || y == "" {
		return false
	}
	if x == y {
		return true
	}
	const lead = 24
	if len(x) < lead || len(y) < lead {
		return false
	}
	return x[:lead] == y[:lead]
}

// loadHistory reads the run history kept between sessions. A file that
// is missing or cannot be read is an empty history, not an error: the
// console is as useful without it.
func (s *uiServer) loadHistory() {
	if s.opt.StatePath == "" {
		return
	}
	b, err := os.ReadFile(s.opt.StatePath)
	if err != nil {
		return
	}
	var runs []uiRun
	if json.Unmarshal(b, &runs) == nil {
		s.history = runs
	}
}

// saveHistory writes the history beside itself and renames it into
// place, so a crash mid-write leaves the old file whole. Counts only:
// no value a scan found is ever written here.
func (s *uiServer) saveHistory() {
	if s.opt.StatePath == "" {
		return
	}
	s.mu.Lock()
	b, err := json.Marshal(s.history)
	s.mu.Unlock()
	if err != nil {
		return
	}
	if os.MkdirAll(filepath.Dir(s.opt.StatePath), 0o700) != nil {
		return
	}
	tmp := s.opt.StatePath + ".tmp"
	if os.WriteFile(tmp, b, 0o600) == nil {
		_ = os.Rename(tmp, s.opt.StatePath)
	}
}
