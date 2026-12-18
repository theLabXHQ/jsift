// Command jsift reports secrets in JavaScript: live credentials, private
// keys, tokens and leaked build env, in shipped, minified, bundled code.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"runtime"
	"runtime/debug"
	"runtime/pprof"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/theLabXHQ/jsift/cli"
	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/report"
	"github.com/theLabXHQ/jsift/core/scan"
	"github.com/theLabXHQ/jsift/core/verify"
	"github.com/theLabXHQ/jsift/internal/mcp"
)

const tagline = "find secrets in shipped JavaScript"

const usageBody = `
USAGE
  jsift [flags] [path | dir | URL | -] ...
  jsift mcp            serve scans to an AI agent over stdio (MCP)
  jsift redact         rewrite files with their secrets replaced
  jsift revoke         ask the provider to kill a leaked key (--confirm)
  jsift analyze        what one key is, who it acts as, what it reaches
  jsift selfcheck      check the detectors against their own examples
  jsift rules          identify the detectors a scan runs with (hash)

TARGETS
  file.js, dir/        local scripts, pages (.html) and source maps (.map)
  https://…/app.js     a script (and its source map)
  https://…/page       one page: inline <script>s and those on its own site, no crawling
  -                    stdin: one URL or path per line, or PAUK JSON lines
`

const exitCodes = `
EXIT CODES
  0  no secret found
  1  a secret was found (controlled by --fail-on)
  2  error
`

const examples = `
EXAMPLES
  $ jsift dist/
  $ jsift -u https://example.com/ -o jsonl
  $ pauk -u https://example.com -j | jsift -
  $ jsift --har session.har -o sarif --out jsift.sarif
`

const hint = "\nRun `jsift -h` for every flag and option.\n"

// flagGroup is a titled section of the help; names lists the flags it
// holds, in the order shown. Every registered flag must appear in some
// group; any that does not is swept into an OTHER section so none is lost.
type flagGroup struct {
	title string
	names []string
}

var flagGroups = []flagGroup{
	{"INPUTS", []string{"u", "i", "har", "page", "H", "proxy", "insecure"}},
	{"SOURCES", []string{
		"repo", "github", "gitlab", "huggingface", "bitbucket", "azure-devops", "gitea", "include-forks", "include-gists", "include-members", "include-issues", "include-dangling", "max-repos",
		"image", "s3", "gcs", "postman", "postman-search", "postman-search-limit", "slack", "jira", "confluence", "jenkins", "jenkins-builds", "circleci", "travis", "elasticsearch", "syslog", "syslog-wait", "max-decode-depth", "image-all-platforms",
		"wayback", "wayback-limit", "staged", "since",
	}},
	{"SCAN", []string{
		"node-modules", "scripts-only", "history", "chunks", "no-maps", "no-map-guess", "map-node-modules", "map-sources",
		"no-inline-ignore", "detectors", "exclude-detectors", "rules", "max-size", "regexp-engine",
	}},
	{"OUTPUT", []string{
		"o", "out", "template", "redact", "secret", "all", "min-severity", "min-score", "min-confidence", "kinds", "fail-on",
		"no-color", "q", "fingerprint-key",
	}},
	{"VERIFY", []string{"verify", "verify-only", "verify-timeout", "only-live", "status"}},
	{"MONITOR", []string{"state", "only-new", "report-resolved", "webhook", "webhook-format", "ignore", "baseline"}},
	{"SPEED", []string{"c", "rate", "timeout", "cache", "cache-dir"}},
	{"UI", []string{"ui", "ui-addr", "ui-open", "ui-state"}},
	{"INFO", []string{"h", "list-detectors", "version", "cpuprofile"}},
}

// hiddenFlags are registered but kept out of the help listing — aliases
// whose primary name is already shown (so -h covers --help).
var hiddenFlags = map[string]bool{"help": true}

type multi []string

func (m *multi) String() string     { return strings.Join(*m, ",") }
func (m *multi) Set(v string) error { *m = append(*m, v); return nil }

type options struct {
	urls         multi
	headers      multi
	list         string
	har          string
	page         multi
	format       string
	template     string
	out          string
	showSecrets  bool
	redact       bool
	minSeverity  string
	minScore     int
	minConf      string
	kinds        string
	onlyLive     bool
	status       string
	only         string
	exclude      string
	noMaps       bool
	noMapGuess   bool
	noInline     bool
	wayback      multi
	images       multi
	repos        multi
	s3           multi
	gcs          multi
	postman      multi
	pmSearch     multi
	pmSearchMax  int
	slack        multi
	jira         multi
	confluence   multi
	jenkins      multi
	jenkinsN     int
	circleci     multi
	travis       multi
	elastic      multi
	syslog       multi
	syslogWait   time.Duration
	decodeDepth  int
	allPlatforms bool
	github       multi
	gitlab       multi
	hf           multi
	bitbucket    multi
	azure        multi
	gitea        multi
	forks        bool
	gists        bool
	issues       bool
	dangling     bool
	members      bool
	maxRepos     int
	staged       bool
	since        string
	waybackMax   int
	mapLibs      bool
	mapSources   bool
	rate         float64
	proxy        string
	insecure     bool
	timeout      time.Duration
	maxSize      string
	concurrency  int
	fpKey        string
	noColor      bool
	quiet        bool
	listDets     bool
	version      bool
	help         bool
	verify       bool
	verifyOnly   string
	verifyTO     time.Duration

	state          string
	onlyNew        bool
	reportResolved bool
	webhook        string
	webhookFormat  string
	ignore         string
	baselines      multi
	cpuprofile     string
	cache          bool
	cacheDir       string
	chunks         bool
	thirdParty     bool
	rules          multi
	rxEngine       string
	failOn         string
	scriptsOnly    bool
	secretOnly     bool
	everything     bool
	ui             bool
	uiAddr         string
	uiOpen         bool
	uiState        string
}

// knownKinds are the finding kinds --kinds accepts. A typo there would
// otherwise match nothing and quietly turn a CI gate off.
var kindNames = []string{"secret", "review", "suspicious", "public-by-design", "intel"}

var knownKinds = func() map[string]bool {
	m := map[string]bool{}
	for _, k := range kindNames {
		m[k] = true
	}
	return m
}()

func main() {
	tuneGC()
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

// tuneGC trades memory for speed: a scan allocates many short-lived
// strings, and collecting at 4x the live heap instead of 2x spends much
// less CPU on garbage collection. A soft limit keeps the heap bounded; GOGC and
// GOMEMLIMIT still override.
func tuneGC() {
	if os.Getenv("GOGC") == "" {
		debug.SetGCPercent(400)
	}
	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(2 << 30)
	}
}

func run(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	if len(argv) > 0 && argv[0] == "mcp" {
		return mcp.Main(argv[1:], stdin, stdout, stderr)
	}
	if len(argv) > 0 && argv[0] == "redact" {
		return cli.Redact(argv[1:], stdin, stdout, stderr)
	}
	if len(argv) > 0 && argv[0] == "revoke" {
		return cli.Revoke(argv[1:], stdin, stdout, stderr)
	}
	if len(argv) > 0 && argv[0] == "analyze" {
		return cli.Analyze(argv[1:], stdin, stdout, stderr)
	}
	if len(argv) > 0 && argv[0] == "rules" {
		return cli.Rules(argv[1:], stdout, stderr)
	}
	if len(argv) > 0 && argv[0] == "selfcheck" {
		return cli.SelfCheck(argv[1:], stdout, stderr)
	}
	if len(argv) == 1 && argv[0] == "version" {
		fmt.Fprintln(stdout, "jsift", strings.TrimPrefix(cli.Version, "v"))
		return 0
	}
	var o options
	fs := flag.NewFlagSet("jsift", flag.ContinueOnError)
	fs.SetOutput(stderr)
	// header is the banner (terminal only) and the identity + USAGE/TARGETS
	// block shared by both the short and the full help.
	header := func() {
		if !o.quiet && isTerminal(stderr) {
			printBanner(stderr, colorOK(stderr, o.noColor))
		}
		fmt.Fprintf(stderr, "jsift %s - %s\n", strings.TrimPrefix(cli.Version, "v"), tagline)
		fmt.Fprint(stderr, usageBody)
	}
	// short help — no arguments, and flag errors — stays brief and points
	// at -h; the full flag list is reserved for an explicit -h/--help.
	short := func() {
		header()
		fmt.Fprint(stderr, examples)
		fmt.Fprint(stderr, hint)
	}
	full := func() {
		header()
		printFlags(stderr, fs, flagGroups)
		fmt.Fprint(stderr, exitCodes)
		fmt.Fprint(stderr, examples)
	}
	fs.Usage = short
	fs.Var(&o.urls, "u", "URL of a script or page to scan (repeatable)")
	fs.Var(&o.headers, "H", `extra request header "Name: value" (repeatable)`)
	fs.StringVar(&o.proxy, "proxy", "", "fetch targets through this proxy: http://127.0.0.1:8080 (Burp, ZAP, Caido) or socks5://host:port; verification requests never use it")
	fs.BoolVar(&o.insecure, "insecure", false, "accept any TLS certificate when fetching targets (self-signed staging hosts, a proxy's CA); verification keeps full checks")
	fs.StringVar(&o.list, "i", "", "file with one URL or path per line (or PAUK JSONL)")
	fs.StringVar(&o.har, "har", "", "HAR, Burp \"Save items\" XML, ZAP message export or Caido history JSON: scan recorded scripts, pages and JSON responses (also detected when given as an argument)")
	fs.Var(&o.page, "page", "browser-captured page bundle (JSON): scan its html, scripts, localStorage/sessionStorage, cookies and captured requests (repeatable)")
	fs.StringVar(&o.format, "o", "text", "output format: text, jsonl, sarif, csv, html, endpoints (one \"METHOD URL [params]\" or \"ROUTE /path\" line per endpoint, for a fuzzer or proxy), template (--template)")
	fs.StringVar(&o.template, "template", "", "with -o template: a Go text/template file rendered with .Findings, .Summary and .Version")
	fs.StringVar(&o.out, "out", "", "write the report to this file instead of stdout")
	fs.BoolVar(&o.redact, "redact", false, "show only the ends of each secret, everywhere a report is written")
	// --show-secrets was how a full value used to be asked for; it is
	// what every output does now, so the flag is kept and does nothing.
	fs.BoolVar(&o.showSecrets, "show-secrets", true, "deprecated: a secret is printed in full unless --redact")
	fs.StringVar(&o.minSeverity, "min-severity", "info", "lowest severity to report: info, low, medium, high, critical (everything is reported by default, recon intel and dropped placeholders as info; low leaves them out)")
	fs.IntVar(&o.minScore, "min-score", 0, "lowest risk score (0-100) to report; findings are sorted by score, highest first")
	fs.StringVar(&o.minConf, "min-confidence", "low", "lowest confidence to report: low, medium, high - how sure jsift is that the value is a credential (high: a provider's own format, or a live key; medium: a key whose power depends on the account; low: a generic match or recon intel)")
	fs.StringVar(&o.kinds, "kinds", "", "only these kinds, comma-separated: secret, review, suspicious, public-by-design, intel")
	fs.BoolVar(&o.secretOnly, "secret", false, "report credentials only: what jsift reads as a secret, and nothing else")
	fs.BoolVar(&o.everything, "all", false, "report everything found, recon facts included: endpoints, hosts, addresses, routes")
	fs.BoolVar(&o.ui, "ui", false, "serve the report as a page on this machine: paste a link in it and it scans and shows what it finds")
	fs.StringVar(&o.uiAddr, "ui-addr", "127.0.0.1:7788", "with --ui: the address to listen on; loopback, because reaching it is the power to make this machine fetch a URL")
	fs.BoolVar(&o.uiOpen, "ui-open", true, "with --ui: open a browser at the page")
	fs.StringVar(&o.uiState, "ui-state", "", "with --ui: file the run history is kept in (counts of each scan, never a value); default is under the user config directory, \"-\" keeps it in memory")
	fs.StringVar(&o.only, "detectors", "", "only these detector IDs, comma-separated")
	fs.StringVar(&o.exclude, "exclude-detectors", "", "skip these detector IDs, comma-separated")
	fs.BoolVar(&o.noMaps, "no-maps", false, "do not fetch or read source maps")
	fs.BoolVar(&o.noMapGuess, "no-map-guess", false, "do not try <script>.map when nothing points to a map")
	fs.Var(&o.images, "image", "pull a container image from its registry and scan every layer, e.g. nginx:1.27 or ghcr.io/org/app:tag (repeatable; REGISTRY_TOKEN for private ones)")
	fs.Var(&o.repos, "repo", "clone a remote git repository and scan all of it: every branch, tag and pull request ref, the whole history (repeatable)")
	fs.Var(&o.s3, "s3", "scan the objects of an S3 bucket that allows anonymous listing: bucket[/prefix] (repeatable)")
	fs.Var(&o.gcs, "gcs", "scan the objects of a public Google Cloud Storage bucket: bucket[/prefix] (repeatable)")
	fs.Var(&o.slack, "slack", "scan Slack messages, thread replies and shared text files: all or channel[,channel] (repeatable; SLACK_TOKEN)")
	fs.Var(&o.jira, "jira", "scan Jira issues, comments and text attachments: URL[?project=KEY|?jql=QUERY] (repeatable; JIRA_EMAIL/JIRA_TOKEN or ATLASSIAN_*)")
	fs.Var(&o.confluence, "confluence", "scan Confluence pages, blog posts, comments and text attachments: URL[?space=KEY] (repeatable; CONFLUENCE_EMAIL/CONFLUENCE_TOKEN or ATLASSIAN_*)")
	fs.Var(&o.jenkins, "jenkins", "scan Jenkins job configs and recent build logs: URL (repeatable; JENKINS_USER/JENKINS_TOKEN if not anonymous)")
	fs.IntVar(&o.jenkinsN, "jenkins-builds", 10, "build logs read per Jenkins job")
	fs.Var(&o.circleci, "circleci", "scan the console logs of a CircleCI project's recent jobs: gh/org/repo (repeatable; CIRCLECI_TOKEN for private projects)")
	fs.Var(&o.travis, "travis", "scan the logs of a Travis CI repository's recent jobs: owner/repo (repeatable; TRAVIS_TOKEN)")
	fs.BoolVar(&o.allPlatforms, "image-all-platforms", false, "with --image: scan every platform of a multi-platform image, not linux/amd64 alone")
	fs.IntVar(&o.decodeDepth, "max-decode-depth", scan.MaxDecodeDepth, "how deep nested encodings are decoded (base64 of base64 of ...)")
	fs.Var(&o.syslog, "syslog", "listen for syslog messages (UDP and TCP) and scan them: [host]:port (repeatable)")
	fs.DurationVar(&o.syslogWait, "syslog-wait", 30*time.Second, "how long --syslog collects before scanning")
	fs.Var(&o.elastic, "elasticsearch", "scan the documents of an Elasticsearch index: URL[/index] (repeatable; ELASTIC_API_KEY, or ELASTIC_USER/ELASTIC_PASSWORD)")
	fs.Var(&o.postman, "postman", "scan the collections and environments of a Postman workspace or collection ID (repeatable; POSTMAN_API_KEY)")
	fs.Var(&o.pmSearch, "postman-search", "search Postman's public API network for a company name or domain and scan the matching public workspaces, collections, requests, environments and globals (repeatable; sends the term to Postman; no login)")
	fs.IntVar(&o.pmSearchMax, "postman-search-limit", 50, "with --postman-search: at most this many workspaces, collections, environments, globals and requests fetched per term")
	fs.Var(&o.github, "github", "scan every repository of a GitHub organisation or user (repeatable; GITHUB_TOKEN for private ones and higher limits)")
	fs.Var(&o.gitlab, "gitlab", "scan every project of a GitLab group (with subgroups) or user (repeatable; GITLAB_TOKEN, GITLAB_URL for self-managed)")
	fs.Var(&o.hf, "huggingface", "scan every model, dataset and space of a Hugging Face user or organisation (repeatable; HF_TOKEN for private ones; with --include-issues also their discussions and pull requests)")
	fs.Var(&o.bitbucket, "bitbucket", "scan every repository of a Bitbucket Cloud workspace (repeatable; BITBUCKET_TOKEN, or BITBUCKET_USER and BITBUCKET_APP_PASSWORD)")
	fs.Var(&o.azure, "azure-devops", "scan every Azure Repos repository of ORG or ORG/PROJECT (repeatable; AZURE_DEVOPS_PAT required)")
	fs.Var(&o.gitea, "gitea", "scan every repository of a Gitea or Forgejo organisation or user, e.g. codeberg.org/ORG (repeatable; GITEA_TOKEN, sent only to that host)")
	fs.BoolVar(&o.forks, "include-forks", false, "with --github/--gitlab/--bitbucket/--azure-devops/--gitea: also scan forks")
	fs.BoolVar(&o.gists, "include-gists", false, "with --github: also scan the gists of the user (or of the members, with --include-members)")
	fs.BoolVar(&o.dangling, "include-dangling", false, "with --github: also scan the commits GitHub still serves that no branch points at - heads overwritten by a force push, and the head commits of pull requests whose fork was deleted (a secret removed from history is still there)")
	fs.BoolVar(&o.issues, "include-issues", false, "with --github: also scan each repository's issues, pull requests, their comments and review comments, and the logs of its 10 latest Actions runs (many API calls: set GITHUB_TOKEN); with --huggingface: discussions and pull requests (comments, diffs)")
	fs.BoolVar(&o.members, "include-members", false, "with --github ORG: also scan the public repositories of the organisation's public members")
	fs.IntVar(&o.maxRepos, "max-repos", 1000, "with --github/--gitlab and the other account sources: at most this many repositories per account")
	fs.BoolVar(&o.staged, "staged", false, "pre-commit: scan the staged files of the repository (default .) and report only findings on added lines")
	fs.StringVar(&o.since, "since", "", "CI: scan every commit after this ref (e.g. origin/main) and report only findings on lines those commits added")
	fs.Var(&o.wayback, "wayback", "also scan every distinct script the Internet Archive holds for this domain, its archived source maps, .env, config and backup files, Common Crawl's captures and, with OTX_API_KEY, the URLs AlienVault OTX lists (repeatable; sends the domain to those services)")
	fs.IntVar(&o.waybackMax, "wayback-limit", 2000, "with --wayback: at most this many files per domain and source")
	fs.BoolVar(&o.noInline, "no-inline-ignore", false, "report findings on lines marked jsift:ignore (also gitleaks:allow, trufflehog:ignore, pragma: allowlist secret)")
	fs.BoolVar(&o.mapLibs, "map-node-modules", false, "also scan node_modules sources embedded in source maps")
	fs.BoolVar(&o.mapSources, "map-sources", false, "fetch the original sources a remote source map lists without sourcesContent (same origin)")
	fs.BoolVar(&o.scriptsOnly, "scripts-only", false, "when walking directories, read only scripts, pages and source maps (.js, .ts, .html, .map) instead of every text file, archive and binary")
	fs.BoolVar(&cli.IncludeNodeModules, "node-modules", false, "descend into node_modules when walking directories")
	fs.BoolVar(&cli.IncludeHistory, "history", false, "also scan the git history of repositories found in scanned directories (all refs, reflog, unreachable blobs)")
	fs.BoolVar(&o.thirdParty, "third-party", false, "also fetch the scripts a page loads from other sites (CDN libraries, widgets); by default only the page's own domain and its subdomains")
	fs.BoolVar(&o.chunks, "chunks", false, "also fetch lazy chunks named inside fetched scripts (same origin, .js only, 2 levels)")
	fs.Float64Var(&o.rate, "rate", 5, "max requests per second (0 = unlimited)")
	fs.DurationVar(&o.timeout, "timeout", 20*time.Second, "HTTP timeout per request")
	fs.StringVar(&o.maxSize, "max-size", "25MB", "skip scripts larger than this")
	fs.IntVar(&o.concurrency, "c", defaultConcurrency(), "sources scanned in parallel")
	fs.StringVar(&o.fpKey, "fingerprint-key", "", "HMAC key for fingerprints (default: shared key \"jsift\")")
	fs.BoolVar(&o.noColor, "no-color", false, "no colours in text output")
	fs.BoolVar(&o.quiet, "q", false, "no progress on stderr")
	fs.BoolVar(&o.onlyLive, "only-live", false, "with --verify: report only findings the provider confirmed live")
	fs.StringVar(&o.status, "status", "", "report only these verification results: live, revoked, unknown, skipped, unchecked (comma-separated)")
	fs.BoolVar(&o.verify, "verify", false, "check found credentials with one read-only request to their provider (only on targets you are authorised to test)")
	fs.StringVar(&o.verifyOnly, "verify-only", "", "verify only these providers or detector IDs, comma-separated (implies --verify; aws runs only when named)")
	fs.DurationVar(&o.verifyTO, "verify-timeout", 10*time.Second, "timeout per verification request")
	fs.StringVar(&o.state, "state", "", "monitor mode: keep state in this directory and mark findings new/known (first run is silent)")
	fs.BoolVar(&o.onlyNew, "only-new", false, "with --state: report only findings not seen before")
	fs.BoolVar(&o.reportResolved, "report-resolved", false, "with --state: also report findings that are gone")
	fs.StringVar(&o.webhook, "webhook", "", "POST new findings (redacted) to this URL")
	fs.StringVar(&o.webhookFormat, "webhook-format", "json", "webhook payload: json, slack, discord")
	fs.StringVar(&o.ignore, "ignore", "", "ignore file (default: .jsiftignore if present); lines detector:ID, fp:FINGERPRINT, path:REGEXP")
	fs.Var(&o.baselines, "baseline", "hide findings whose fingerprint is in this jsift JSONL file (repeatable)")
	fs.StringVar(&o.cpuprofile, "cpuprofile", "", "write a CPU profile (development)")
	fs.BoolVar(&o.cache, "cache", false, "reuse the results of earlier runs for files that did not change (kept, with their values, in a 0600 file under the user cache directory; never verification results)")
	fs.StringVar(&o.cacheDir, "cache-dir", "", "keep the --cache file in this directory instead (implies --cache)")
	fs.Var(&o.rules, "rules", "YAML file of extra detectors, each with examples it must match (repeatable)")
	fs.StringVar(&o.rxEngine, "regexp-engine", "stdlib", "regexp engine to match with; `name` is one of the engines registered in core/rx (stdlib is Go's own RE2)")
	fs.StringVar(&o.failOn, "fail-on", "secret", "exit 1 when a finding meets this: secret, live, review, suspicious, any, none, or a severity (critical, high, ...)")
	fs.BoolVar(&o.listDets, "list-detectors", false, "list detectors and exit")
	fs.BoolVar(&o.version, "version", false, "print version and exit")
	fs.BoolVar(&o.help, "h", false, "show all flags and options and exit")
	fs.BoolVar(&o.help, "help", false, "show all flags and options and exit")

	args, err := parseInterspersed(fs, argv)
	if err != nil {
		if err == flag.ErrHelp {
			return 0
		}
		return 2
	}
	if o.help {
		full()
		return 0
	}
	if o.version {
		fmt.Fprintln(stdout, "jsift", strings.TrimPrefix(cli.Version, "v"))
		return 0
	}
	for _, r := range o.rules {
		if _, err := cli.LoadRules(r); err != nil {
			fmt.Fprintln(stderr, "jsift: --rules:", err)
			return 2
		}
	}
	// after --rules, so that the engine is held to every pattern this run
	// will use, including the ones a rule file just added
	if err := cli.SetRegexpEngine(o.rxEngine); err != nil {
		fmt.Fprintln(stderr, "jsift: --regexp-engine:", err)
		return 2
	}
	// A detector registered after the engine was chosen (a rule file this
	// build loads late) is compiled on first use; if the engine cannot
	// take its pattern, Go's engine matches it and the scan says so
	// rather than quietly changing what it looked for.
	defer func() {
		for id, why := range cli.RegexpFallbacks() {
			fmt.Fprintf(stderr, "jsift: --regexp-engine %s cannot compile the pattern of %s: matched with Go's own engine instead (%s)\n", o.rxEngine, id, why)
		}
	}()
	if o.listDets {
		listDetectors(stdout)
		return 0
	}
	failOn, err := parseFailOn(o.failOn)
	if err != nil {
		fmt.Fprintln(stderr, "jsift: --fail-on:", err)
		return 2
	}
	if len(args) == 0 && !o.staged && o.since == "" && len(o.urls) == 0 && o.list == "" && o.har == "" && len(o.wayback) == 0 && len(o.images) == 0 &&
		len(o.repos) == 0 && len(o.github) == 0 && len(o.gitlab) == 0 && len(o.hf) == 0 && len(o.bitbucket) == 0 && len(o.azure) == 0 && len(o.gitea) == 0 && len(o.s3) == 0 && len(o.gcs) == 0 && len(o.postman) == 0 && len(o.pmSearch) == 0 &&
		len(o.slack) == 0 && len(o.jira) == 0 && len(o.confluence) == 0 && len(o.jenkins) == 0 && len(o.page) == 0 && !o.ui {
		short()
		return 2
	}
	if !o.quiet && isTerminal(stderr) {
		printBanner(stderr, colorOK(stderr, o.noColor))
	}

	maxSize, err := parseSize(o.maxSize)
	if err != nil {
		fmt.Fprintln(stderr, "jsift: --max-size:", err)
		return 2
	}
	hdr := http.Header{}
	for _, h := range o.headers {
		k, v, ok := strings.Cut(h, ":")
		if !ok {
			fmt.Fprintf(stderr, "jsift: -H %q: want \"Name: value\"\n", h)
			return 2
		}
		hdr.Add(strings.TrimSpace(k), strings.TrimSpace(v))
	}
	dets, err := selectDetectors(o.only, o.exclude)
	if err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	if o.decodeDepth < 0 || o.decodeDepth > 8 {
		fmt.Fprintln(stderr, "jsift: --max-decode-depth: want 0 to 8")
		return 2
	}
	scan.MaxDecodeDepth = o.decodeDepth
	cli.ImageAllPlatforms = o.allPlatforms

	if o.ui {
		return serveUI(o, dets, maxSize, hdr, stderr)
	}

	statuses := map[string]bool{}
	for _, st := range strings.Split(o.status, ",") {
		if st = strings.TrimSpace(st); st == "" {
			continue
		}
		switch st {
		case "live", "revoked", "unknown", "skipped", "unchecked":
			statuses[st] = true
		default:
			fmt.Fprintf(stderr, "jsift: --status %q: want live, revoked, unknown, skipped or unchecked\n", st)
			return 2
		}
	}
	if o.onlyLive && !o.verify && o.verifyOnly == "" {
		fmt.Fprintln(stderr, "jsift: --only-live needs --verify or --verify-only")
		return 2
	}
	minRank := detect.Severity(o.minSeverity).Rank()
	if minRank == 0 {
		fmt.Fprintf(stderr, "jsift: --min-severity %q: unknown\n", o.minSeverity)
		return 2
	}
	if o.minScore < 0 || o.minScore > 100 {
		fmt.Fprintf(stderr, "jsift: --min-score %d: want 0 to 100\n", o.minScore)
		return 2
	}
	minConf := finding.ConfidenceRank(o.minConf)
	if minConf == 0 {
		fmt.Fprintf(stderr, "jsift: --min-confidence %q: want low, medium or high\n", o.minConf)
		return 2
	}
	kinds := map[string]bool{}
	for _, k := range splitList(o.kinds) {
		if !knownKinds[k] {
			fmt.Fprintf(stderr, "jsift: --kinds %q: want %s\n", k, strings.Join(kindNames, ", "))
			return 2
		}
		kinds[k] = true
	}
	// Three widths, and every one of them says in the summary what it
	// left out, so a narrower report never hides a finding in silence.
	//
	//   --secret  what jsift reads as a secret, and nothing else
	//   default   every credential reading: secret, suspicious, review
	//             and public-by-design, but not recon
	//   --all     the recon facts too - a bundle holds hundreds of
	//             endpoints and hosts, which drowns a credential
	//
	// --kinds still names kinds exactly, and wins over all three.
	switch {
	case o.secretOnly && o.everything:
		fmt.Fprintln(stderr, "jsift: --secret and --all ask for opposite reports; pick one")
		return 2
	case len(kinds) > 0: // --kinds was given: it says exactly what to report
	case o.everything:
	case o.secretOnly:
		kinds[string(detect.Secret)] = true
	case o.format == "text":
		// Only the report a person reads: the default is about what
		// fits on a screen, and a machine format is read by something
		// that filters for itself. -o endpoints exists to list recon,
		// and a scorer or a CI job expects every finding it asked for.
		for _, k := range kindNames {
			if k != string(detect.Intel) {
				kinds[k] = true
			}
		}
	}

	switch o.format {
	case "text", "jsonl", "json", "sarif", "csv", "html", "endpoints":
	case "template":
		if o.template == "" {
			fmt.Fprintln(stderr, "jsift: -o template needs --template FILE")
			return 2
		}
	default:
		fmt.Fprintf(stderr, "jsift: -o %q: want text, jsonl, sarif, csv, html, endpoints or template\n", o.format)
		return 2
	}
	if o.template != "" && o.format != "template" {
		fmt.Fprintln(stderr, "jsift: --template needs -o template")
		return 2
	}
	ignoreFile, mustExist := o.ignore, true
	if ignoreFile == "" {
		ignoreFile, mustExist = ".jsiftignore", false
	}
	sup, err := cli.NewSuppressor(ignoreFile, mustExist, o.baselines)
	if err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	var mon *cli.Monitor
	if o.state != "" {
		if mon, err = cli.OpenMonitor(o.state); err != nil {
			fmt.Fprintln(stderr, "jsift: --state:", err)
			return 2
		}
	} else if o.onlyNew || o.reportResolved {
		fmt.Fprintln(stderr, "jsift: --only-new and --report-resolved need --state")
		return 2
	}

	var onlyAdded cli.LineSet
	var stagedTargets []cli.Target
	if o.staged || o.since != "" {
		if o.staged && o.since != "" {
			fmt.Fprintln(stderr, "jsift: --staged and --since do not go together")
			return 2
		}
		repo := "."
		if len(args) > 0 {
			repo, args = args[0], args[1:]
		}
		var ts []cli.Target
		if o.staged {
			ts, onlyAdded, err = cli.StagedTargets(context.Background(), repo, maxSize)
		} else {
			ts, onlyAdded, err = cli.SinceTargets(context.Background(), repo, o.since, maxSize)
		}
		if err != nil {
			fmt.Fprintln(stderr, "jsift:", err)
			return 2
		}
		if len(ts) == 0 {
			if !o.quiet {
				fmt.Fprintln(stderr, "jsift: no added lines to scan")
			}
			return 0
		}
		stagedTargets = ts
	}
	cli.AllFiles = !o.scriptsOnly
	targets, err := cli.Collect(args, o.urls, o.list, o.har, stdin)
	if err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	targets = append(targets, stagedTargets...)
	for _, p := range o.page {
		ts, err := cli.PageTargets(p)
		if err != nil {
			fmt.Fprintln(stderr, "jsift: --page "+p+":", err)
			return 2
		}
		if !o.quiet {
			fmt.Fprintf(stderr, "jsift: %d surfaces from page %s\n", len(ts), p)
		}
		targets = append(targets, ts...)
	}
	for _, img := range o.images {
		targets = append(targets, cli.Target{Name: img, Image: img})
	}
	for _, r := range o.repos {
		targets = append(targets, cli.RepoTarget(r))
	}
	oo := cli.OrgOptions{Forks: o.forks, Gists: o.gists, Members: o.members, Issues: o.issues, Dangling: o.dangling, Limit: o.maxRepos, Timeout: o.timeout}
	for _, a := range o.github {
		ts, err := cli.GitHubTargets(context.Background(), a, oo)
		if err != nil {
			fmt.Fprintln(stderr, "jsift: --github "+a+":", err)
			if len(ts) == 0 {
				return 2
			}
		}
		if !o.quiet {
			fmt.Fprintf(stderr, "jsift: %d repositories for github %s\n", len(ts), a)
		}
		targets = append(targets, ts...)
	}
	for _, a := range o.gitlab {
		ts, err := cli.GitLabTargets(context.Background(), a, oo)
		if err != nil {
			fmt.Fprintln(stderr, "jsift: --gitlab "+a+":", err)
			if len(ts) == 0 {
				return 2
			}
		}
		if !o.quiet {
			fmt.Fprintf(stderr, "jsift: %d projects for gitlab %s\n", len(ts), a)
		}
		targets = append(targets, ts...)
	}
	for _, src := range []struct {
		flag  string
		specs []string
		list  func(context.Context, string, cli.OrgOptions) ([]cli.Target, error)
	}{
		{"huggingface", o.hf, cli.HuggingFaceTargets},
		{"bitbucket", o.bitbucket, cli.BitbucketTargets},
		{"azure-devops", o.azure, cli.AzureDevOpsTargets},
		{"gitea", o.gitea, cli.GiteaTargets},
	} {
		for _, a := range src.specs {
			ts, err := src.list(context.Background(), a, oo)
			if err != nil {
				fmt.Fprintln(stderr, "jsift: --"+src.flag+" "+a+":", err)
				if len(ts) == 0 {
					return 2
				}
			}
			if !o.quiet {
				fmt.Fprintf(stderr, "jsift: %d targets for %s %s\n", len(ts), src.flag, a)
			}
			targets = append(targets, ts...)
		}
	}
	cloudSrc := []struct {
		name  string
		specs []string
		list  func(context.Context, string) ([]cli.Target, error)
	}{
		{"s3", o.s3, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.S3Targets(c, s, maxSize, o.timeout)
		}},
		{"gcs", o.gcs, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.GCSTargets(c, s, maxSize, o.timeout)
		}},
		{"postman", o.postman, func(c context.Context, s string) ([]cli.Target, error) { return cli.PostmanTargets(c, s, o.timeout) }},
		{"postman-search", o.pmSearch, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.PostmanSearchTargets(c, s, o.pmSearchMax, o.timeout)
		}},
		{"slack", o.slack, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.SlackTargets(c, s, maxSize, o.timeout)
		}},
		{"jira", o.jira, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.JiraTargets(c, s, maxSize, o.timeout)
		}},
		{"confluence", o.confluence, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.ConfluenceTargets(c, s, maxSize, o.timeout)
		}},
		{"jenkins", o.jenkins, func(c context.Context, s string) ([]cli.Target, error) {
			cli.JenkinsBuilds = o.jenkinsN
			return cli.JenkinsTargets(c, s, o.timeout)
		}},
		{"circleci", o.circleci, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.CircleCITargets(c, s, o.timeout)
		}},
		{"travis", o.travis, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.TravisCITargets(c, s, o.timeout)
		}},
		{"elasticsearch", o.elastic, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.ElasticsearchTargets(c, s, o.timeout)
		}},
		{"syslog", o.syslog, func(c context.Context, s string) ([]cli.Target, error) {
			return cli.SyslogTargets(c, s, o.syslogWait)
		}},
	}
	for _, src := range cloudSrc {
		for _, spec := range src.specs {
			ts, err := src.list(context.Background(), spec)
			if err != nil {
				fmt.Fprintf(stderr, "jsift: --%s %s: %v\n", src.name, spec, err)
				if len(ts) == 0 {
					return 2
				}
			}
			if !o.quiet {
				fmt.Fprintf(stderr, "jsift: %d objects from %s %s\n", len(ts), src.name, spec)
			}
			targets = append(targets, ts...)
		}
	}
	for _, d := range o.wayback {
		ts, err := cli.ArchiveSources(context.Background(), d, o.waybackMax, o.timeout, func(m string) {
			if !o.quiet {
				fmt.Fprintln(stderr, "jsift: --wayback "+d+": "+m)
			}
		})
		if err != nil {
			fmt.Fprintln(stderr, "jsift: --wayback "+d+":", err)
			return 2
		}
		if !o.quiet {
			fmt.Fprintf(stderr, "jsift: %d archived files for %s\n", len(ts), d)
		}
		targets = append(targets, ts...)
	}
	if len(targets) == 0 {
		fmt.Fprintln(stderr, "jsift: nothing to scan")
		return 2
	}

	sopt := scan.Options{Detectors: dets, ShowSecrets: !o.redact, KeepDropped: true, Intel: true}
	if o.fpKey != "" {
		sopt.FingerprintKey = []byte(o.fpKey)
	}
	fetcher := cli.NewFetcher(o.timeout, maxSize, o.rate, hdr)
	if err := fetcher.Route(o.proxy, o.insecure); err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	cfg := cli.Config{
		Scan:           sopt,
		Fetcher:        fetcher,
		Maps:           !o.noMaps,
		MapGuess:       !o.noMapGuess,
		NoInlineIgnore: o.noInline,
		MapLibs:        o.mapLibs,
		MapSources:     o.mapSources,
		Chunks:         o.chunks,
		ThirdParty:     o.thirdParty,
		ChunkDepth:     2,
		Concurrency:    o.concurrency,
		MaxSize:        maxSize,
		OnlyAdded:      onlyAdded,
	}
	progress := !o.quiet && isTerminal(stderr)
	if progress {
		cfg.Progress = func(name string) {
			fmt.Fprintf(stderr, "\r\x1b[2Kscanning %s", shorten(name, 100))
		}
	}

	if o.cpuprofile != "" {
		f, err := os.Create(o.cpuprofile)
		if err == nil {
			err = pprof.StartCPUProfile(f)
		}
		if err != nil {
			fmt.Fprintln(stderr, "jsift: --cpuprofile:", err)
			return 2
		}
		defer func() { pprof.StopCPUProfile(); f.Close() }()
	}
	if mon != nil {
		cfg.SeenBlob, cfg.MarkBlob = mon.SeenBlob, mon.MarkBlob
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if o.cache || o.cacheDir != "" {
		dir := o.cacheDir
		if dir == "" {
			if d, err := cli.DefaultCacheDir(); err == nil {
				dir = d
			}
		}
		if dir != "" {
			if c, err := cli.OpenScanCache(dir, cfg.Scan); err != nil {
				fmt.Fprintln(stderr, "jsift: --cache:", err, "(scanning without it)")
			} else {
				cfg.Cache = c
			}
		}
	}
	eng := cli.NewEngine(cfg)
	eng.Run(ctx, targets)
	if progress {
		fmt.Fprint(stderr, "\r\x1b[2K")
	}
	if c := cfg.Cache; c != nil {
		if err := c.Save(); err != nil {
			fmt.Fprintln(stderr, "jsift: --cache:", err)
		}
		if !o.quiet {
			hits, misses := c.Stats()
			fmt.Fprintf(stderr, "[jsift] cache: %d sources reused, %d scanned\n", hits, misses)
		}
	}

	all, dropped, sum := eng.Results()
	// Identify the rules and the engine, so the report says what a repeat
	// of this scan would have to run with.
	sum.RulesHash, sum.Engine = cli.RulesHash(), cli.RegexpEngine()
	// nothing is held back: a candidate that cannot be a live secret on
	// its face (placeholder, test key, failed checksum) is listed at info
	// with the reason, after everything else
	for _, f := range dropped {
		f.Kind, f.Severity = "suspicious", "info"
		all = append(all, f)
	}
	if o.verify || o.verifyOnly != "" {
		if !o.quiet && isTerminal(stderr) {
			fmt.Fprint(stderr, "verifying…")
		}
		cli.VerifyFindings(ctx, o.verifyTO, splitList(o.verifyOnly), all)
		if !o.quiet && isTerminal(stderr) {
			fmt.Fprint(stderr, "\r\x1b[2K")
		}
	}
	// Suppression (ignore file, baselines) hides known findings.
	all, sum.Suppressed = sup.Filter(all)
	finding.SetScores(all)
	finding.SetConfidence(all)

	// Monitor mode: stable IDs, new/known/resolved, silent first run.
	var resolved []finding.Finding
	if mon != nil {
		first := mon.First()
		rs, runLog := mon.Update(all, eng.Sources(), sum.Errors, time.Now())
		if err := mon.Save(runLog); err != nil {
			fmt.Fprintln(stderr, "jsift: --state:", err)
			return 2
		}
		if first {
			fmt.Fprintf(stderr, "jsift: baseline recorded in %s: %d findings, %d sources (first run is silent)\n", o.state, len(all), sum.Sources)
			return 0
		}
		sum.Monitor = fmt.Sprintf("monitor: %d new, %d resolved, %d scripts new, %d changed", len(runLog.New), len(runLog.Resolved), len(runLog.ScriptsNew), len(runLog.ScriptsChanged))
		if runLog.GoneSkipped {
			sum.Monitor += " (errors this run: nothing marked resolved)"
		}
		if o.onlyNew {
			var n []finding.Finding
			for _, f := range all {
				if f.Seen == "new" {
					n = append(n, f)
				}
			}
			all = n
		}
		if o.reportResolved {
			for _, r := range rs {
				resolved = append(resolved, cli.ResolvedFinding(r))
			}
		}
	}

	var fsOut []finding.Finding
	// what the kind filter leaves out is counted, not forgotten: the
	// summary names it and the flag that would show it
	notShown := map[string]int{}
	for _, f := range all {
		if detect.Severity(f.Severity).Rank() < minRank {
			continue
		}
		if len(kinds) > 0 && !kinds[f.Kind] {
			// the hint names what to type to see it, which is not
			// always the flag that hid it: --secret hides a credential
			// reading that the default report shows
			switch {
			case f.Kind == string(detect.Intel):
				notShown["--all"]++
			case o.secretOnly:
				notShown["without --secret"]++
			default:
				notShown["--kinds"]++
			}
			continue
		}
		if o.onlyLive && (f.Verification == nil || f.Verification.Status != "live") {
			continue
		}
		if len(statuses) > 0 {
			st := "unchecked"
			if f.Verification != nil && f.Verification.Status != "" {
				st = f.Verification.Status
			}
			if !statuses[st] {
				continue
			}
		}
		if f.Score < o.minScore || finding.ConfidenceRank(f.Confidence) < minConf {
			continue
		}
		fsOut = append(fsOut, f)
	}
	finding.SortByScore(fsOut)
	sum.NotShown = notShown

	if o.webhook != "" {
		var newF []finding.Finding
		for _, f := range fsOut {
			if mon == nil || f.Seen == "new" {
				newF = append(newF, f)
			}
		}
		if !o.redact {
			fmt.Fprintln(stderr, "jsift: posting secrets in full to the webhook; --redact sends only their ends")
		}
		if err := cli.Webhook(ctx, o.webhook, o.webhookFormat, newF, resolved, o.redact); err != nil {
			fmt.Fprintln(stderr, "jsift:", err)
		}
	}

	fsOut = append(fsOut, resolved...)

	w := stdout
	var outFile *os.File
	if o.out != "" {
		f, err := os.Create(o.out)
		if err != nil {
			fmt.Fprintln(stderr, "jsift:", err)
			return 2
		}
		outFile, w = f, f
	}
	switch o.format {
	case "text":
		report.Text(w, fsOut, sum, o.out == "" && colorOK(stdout, o.noColor))
	case "jsonl", "json":
		err = report.JSONL(w, fsOut)
	case "sarif":
		err = report.SARIF(w, fsOut, cli.Version, sum)
	case "csv":
		err = report.CSV(w, fsOut)
	case "html":
		err = report.HTML(w, fsOut, sum, cli.Version)
	case "endpoints":
		err = report.Endpoints(w, fsOut)
	case "template":
		err = report.Template(w, o.template, fsOut, sum, cli.Version)
	}
	if outFile != nil {
		if cerr := outFile.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	if o.format != "text" {
		for _, e := range sum.Errors {
			fmt.Fprintln(stderr, "jsift:", e)
		}
	}

	for _, f := range fsOut {
		if f.Dropped == "" && f.Seen != "resolved" && (mon == nil || f.Seen == "new") && failOn(f) {
			return 1
		}
	}
	if sum.Sources == 0 && len(sum.Errors) > 0 {
		return 2
	}
	return 0
}

// parseFailOn turns --fail-on into a predicate on findings.
func parseFailOn(v string) (func(finding.Finding) bool, error) {
	switch v {
	case "secret", "":
		return func(f finding.Finding) bool { return f.Kind == string(detect.Secret) }, nil
	case "live":
		return func(f finding.Finding) bool { return f.Verification != nil && f.Verification.Status == "live" }, nil
	case "review":
		return func(f finding.Finding) bool {
			return f.Kind == string(detect.Secret) || f.Kind == string(detect.Review)
		}, nil
	case "suspicious":
		return func(f finding.Finding) bool {
			return f.Kind != string(detect.PublicByDesign) && f.Kind != string(detect.Intel)
		}, nil
	case "any":
		return func(finding.Finding) bool { return true }, nil
	case "none":
		return func(finding.Finding) bool { return false }, nil
	}
	if r := detect.Severity(v).Rank(); r > 0 {
		return func(f finding.Finding) bool { return detect.Severity(f.Severity).Rank() >= r }, nil
	}
	return nil, fmt.Errorf("%q: want secret, live, review, suspicious, any, none or a severity", v)
}

// parseInterspersed lets flags appear after positional arguments.
func parseInterspersed(fs *flag.FlagSet, argv []string) ([]string, error) {
	var args []string
	for {
		if err := fs.Parse(argv); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return args, nil
		}
		// "--" ends flag parsing
		if len(argv) > len(rest) && argv[len(argv)-len(rest)-1] == "--" {
			return append(args, rest...), nil
		}
		args = append(args, rest[0])
		argv = rest[1:]
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func selectDetectors(only, exclude string) ([]*detect.Detector, error) {
	return cli.SelectDetectors(only, exclude)
}

func listDetectors(w io.Writer) {
	fmt.Fprintf(w, "%-32s %-17s %-9s %-14s %s\n", "ID", "KIND", "SEVERITY", "VERIFY", "NAME")
	for _, d := range detect.All() {
		ver := "-"
		if v, _ := verify.For(d.ID); v != nil {
			ver = v.Provider
			switch {
			case v.OptInClass == "metered":
				ver += " (quota)" // run by --verify; spends a request of the key's quota
			case v.OptInClass == "hosts":
				ver += " (own host)" // run by --verify; the check goes to the host found next to the key
			case v.OptIn:
				ver += " (named)" // only when named in --verify-only (AWS: canary tokens)
			}
		}
		fmt.Fprintf(w, "%-32s %-17s %-9s %-14s %s\n", d.ID, d.Kind, d.Severity, ver, d.Name)
	}
}

// printFlags renders the flag set grouped like the sibling tools (pauk,
// subio): an uppercase section header, then each flag as a left column
// (name and value placeholder) and a wrapped description with its default.
// Descriptions and defaults come from the flag definitions, so they never
// drift; only the grouping is maintained here. Any flag not placed in a
// group is swept into a trailing OTHER section.
func printFlags(w io.Writer, fs *flag.FlagSet, groups []flagGroup) {
	const col, width = 22, 98
	seen := map[string]bool{}
	one := func(name string) {
		f := fs.Lookup(name)
		if f == nil || seen[name] {
			return
		}
		seen[name] = true
		ph, usage := flag.UnquoteUsage(f)
		if d := f.DefValue; d != "" && d != "false" && d != "0" && d != "0s" {
			usage += " (default " + d + ")"
		}
		label := "  -" + f.Name
		if ph != "" {
			label += " " + ph
		}
		writeWrapped(w, label, col, usage, width)
	}
	for _, g := range groups {
		fmt.Fprintf(w, "\n%s\n", g.title)
		for _, n := range g.names {
			one(n)
		}
	}
	var rest []string
	fs.VisitAll(func(f *flag.Flag) {
		if !seen[f.Name] && !hiddenFlags[f.Name] {
			rest = append(rest, f.Name)
		}
	})
	sort.Strings(rest)
	if len(rest) > 0 {
		fmt.Fprint(w, "\nOTHER\n")
		for _, n := range rest {
			one(n)
		}
	}
}

// writeWrapped prints one help row: label in a column of width col, then
// text word-wrapped to width, with continuation lines indented to col. A
// label that overflows the column takes a line of its own.
func writeWrapped(w io.Writer, label string, col int, text string, width int) {
	pad := strings.Repeat(" ", col)
	if len(label) <= col-1 {
		fmt.Fprint(w, label+strings.Repeat(" ", col-len(label)))
	} else {
		fmt.Fprint(w, label+"\n"+pad)
	}
	max := width - col
	if max < 24 {
		max = 24
	}
	line, first := "", true
	flush := func() {
		if first {
			fmt.Fprintln(w, line)
			first = false
		} else {
			fmt.Fprintln(w, pad+line)
		}
		line = ""
	}
	for _, word := range strings.Fields(text) {
		switch {
		case line == "":
			line = word
		case len(line)+1+len(word) <= max:
			line += " " + word
		default:
			flush()
			line = word
		}
	}
	if line != "" {
		flush()
	}
	if first {
		fmt.Fprintln(w)
	}
}

func parseSize(s string) (int64, error) {
	s = strings.ToUpper(strings.TrimSpace(s))
	mult := int64(1)
	for _, u := range []struct {
		suf string
		m   int64
	}{{"GB", 1 << 30}, {"MB", 1 << 20}, {"KB", 1 << 10}, {"B", 1}} {
		if strings.HasSuffix(s, u.suf) {
			s, mult = strings.TrimSpace(strings.TrimSuffix(s, u.suf)), u.m
			break
		}
	}
	n, err := strconv.ParseFloat(s, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("bad size %q", s)
	}
	return int64(n * float64(mult)), nil
}

func isTerminal(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	st, err := f.Stat()
	return err == nil && st.Mode()&os.ModeCharDevice != 0
}

func shorten(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return "…" + s[len(s)-n+1:]
}

// defaultConcurrency: one worker per CPU, at most 8 (each worker holds a
// parsed file in memory).
func defaultConcurrency() int {
	n := runtime.NumCPU()
	if n > 8 {
		n = 8
	}
	if n < 1 {
		n = 1
	}
	return n
}

// serveUI runs --ui: the same engine, the same detectors and the same
// report, served as a page on this machine. A scan is started from the
// page rather than from the command line, which is the whole point -
// paste a link, read what came back, paste another.
func serveUI(o options, dets []*detect.Detector, maxSize int64, hdr http.Header, stderr io.Writer) int {
	sopt := scan.Options{Detectors: dets, ShowSecrets: !o.redact, KeepDropped: true, Intel: true}
	if o.fpKey != "" {
		sopt.FingerprintKey = []byte(o.fpKey)
	}
	fetcher := cli.NewFetcher(o.timeout, maxSize, o.rate, hdr)
	if err := fetcher.Route(o.proxy, o.insecure); err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	state := o.uiState
	switch state {
	case "-":
		state = ""
	case "":
		if dir, err := os.UserConfigDir(); err == nil {
			state = filepath.Join(dir, "jsift", "console-history.json")
		}
	}
	uo := cli.UIOptions{
		StatePath: state,
		Addr:      o.uiAddr,
		Open:      o.uiOpen,
		Detectors: dets,
		Stderr:    stderr,
		Scan:      sopt,
		Config: cli.Config{
			Fetcher:        fetcher,
			Maps:           !o.noMaps,
			MapGuess:       !o.noMapGuess,
			NoInlineIgnore: o.noInline,
			MapLibs:        o.mapLibs,
			MapSources:     o.mapSources,
			Chunks:         o.chunks,
			ThirdParty:     o.thirdParty,
			ChunkDepth:     2,
			Concurrency:    o.concurrency,
			MaxSize:        maxSize,
		},
		Verify: func(ctx context.Context, fs []finding.Finding) {
			cli.VerifyFindings(ctx, o.verifyTO, splitList(o.verifyOnly), fs)
		},
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := cli.ServeUI(ctx, uo); err != nil {
		fmt.Fprintln(stderr, "jsift:", err)
		return 2
	}
	return 0
}
