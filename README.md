<p align="center">
  <img src="static/jsift.png" alt="jsift" width="100%">
</p>

<p align="center">
<a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-f8e000?style=flat-square"></a>
<a href="go.mod"><img src="https://img.shields.io/badge/go-1.26%2B-f8e000?style=flat-square&logo=go&logoColor=white"></a>
<a href="#install"><img src="https://img.shields.io/badge/platform-linux-f8e000?style=flat-square"></a>
</p>

<p align="center">
  <a href="#install">Install</a> •
  <a href="#use">Use</a> •
  <a href="#everything-by-default">Everything by default</a> •
  <a href="#verify-opt-in">Verify</a> •
  <a href="#monitor">Monitor</a> •
  <a href="#compared-with-other-scanners">Benchmarks</a> •
  <a href="#layout">Layout</a>
</p>

<p align="center"><b>Live credentials, private keys and tokens in shipped JavaScript — where repo scanners don't look.</b></p>

jsift reads JavaScript and reports what should not be in it: live
credentials, private keys, tokens, leaked build env. It parses shipped,
minified, bundled and obfuscated code. A static evaluator rebuilds the
strings the code assembles (concatenation, templates, `.join`,
`String.fromCharCode`, `atob`, arrays, objects, small functions, webpack
cross-module imports), and it decodes javascript-obfuscator string arrays
(base64, rc4, rotation, wrappers) without running anything. jsift reads
source maps and the HTML around scripts, and it tells a key that is
public by design from one that grants access. It has 2095 detectors:
provider tokens (many with offline checksums), wallet keys and seed
phrases (BIP39, WIF, xprv, Stellar, Solana and others, checksum
verified), 123 password-hash formats reported by how fast they crack,
and sink-based ones: literal keys passed to `jwt.sign`/HMAC/AES, and
passwords checked in client code.

On the public CredData and Ahmed et al. datasets jsift scores F1 0.921 and
0.792 (table below), ahead of gitleaks, betterleaks and trufflehog. On
CredData it finds 5336 marked secrets gitleaks misses and 4740 betterleaks
misses, against 224 and 396 the other way round. It reports 0 secret
findings on the library code in `/usr/share/nodejs`.

## Install

Clone, build and put `jsift` on the PATH (needs Go 1.26+ and make):

```sh
git clone https://github.com/theLabXHQ/jsift.git
cd jsift
make build
sudo install -m 755 bin/jsift /usr/local/bin/jsift
jsift --version
```

To update later: `git pull && make build && sudo install -m 755 bin/jsift /usr/local/bin/jsift`.

Or with `go install` (no clone needed):

```sh
go install github.com/theLabXHQ/jsift/cmd/jsift@latest
export PATH="$PATH:$(go env GOPATH)/bin"   # if jsift is not found
jsift --version
```

In GitHub Actions:

```yaml
permissions: { contents: read, security-events: write }
steps:
  - uses: actions/checkout@v4
    with: { fetch-depth: 0 }
  - uses: theLabXHQ/jsift@v0.2.1        # scans the PR's new commits, or the tree
    with: { sarif: jsift.sarif }
  - if: always()                        # a secret fails the step; upload anyway
    uses: github/codeql-action/upload-sarif@v3
    with: { sarif_file: jsift.sarif, category: jsift }
```

More in [docs/CI.md](docs/CI.md).

## Use

```
jsift dist/                                   # local build output (.js, .html, .map)
jsift -u https://example.com/                 # one page: its <script>s only, no crawling
jsift -u https://example.com/ --third-party   # also scripts it loads from other sites (CDNs, widgets)
jsift https://example.com/static/app.js       # a script and its source map
pauk -u https://example.com -j | jsift -      # script URLs from the pauk crawler
jsift --har session.har                       # scripts, pages, JSON bodies from a HAR
jsift burp-items.xml zap.txt caido.json     # Burp, ZAP and Caido proxy exports
jsift --page capture.json                      # a browser-captured page: HTML, scripts, localStorage, cookies, requests
jsift dist/ -o sarif --out jsift.sarif        # for CI
jsift dist/ -o template --template my.tmpl    # your own output shape (Go text/template)
jsift --history repo/                         # also the git history: author, introducing and removing commit
jsift --wayback example.com                   # every JS file the Internet Archive kept for the domain
jsift dump/                                   # archives, PDFs, Office/ODF, SQLite, binaries (ASCII + UTF-16)
jsift backup.7z release.rar logs.tar.zst      # zip/jar/apk, tar, gz, bz2, xz, zst, 7z, rar (v4, v5), deb, cpio, asar; nested
jsift app.apk                                 # binary manifest, resources.arsc and binary plists decoded, so key names gate
jsift --image ghcr.io/org/app:1.4             # every layer of a registry image; deleted files flagged
jsift --repo github.com/org/app               # clone and scan all refs (pull request heads too) and history
jsift --github org --include-gists            # every repository of a GitHub org or user (GITHUB_TOKEN)
jsift --github org --include-issues           # also issues, PRs, comments and Actions logs
jsift --github org --include-dangling         # also commits no branch points at any more
jsift --huggingface org --include-issues      # models, datasets, spaces; discussions and PRs too (HF_TOKEN)
jsift --bitbucket workspace                   # Bitbucket Cloud (BITBUCKET_TOKEN, or BITBUCKET_USER + BITBUCKET_APP_PASSWORD)
jsift --azure-devops org/project              # Azure Repos (AZURE_DEVOPS_PAT)
jsift --gitea codeberg.org/org                # a Gitea or Forgejo org or user (GITEA_TOKEN)
jsift --staged                                # pre-commit: staged files, findings on added lines only
jsift --since origin/main                     # CI: every commit after the ref (added-then-removed keys too)
jsift --s3 acme-backups/config                # objects of a bucket that allows anonymous listing
jsift --gcs acme-public                       # a public Google Cloud Storage bucket
jsift --postman <workspace-id>                # collections and environments (POSTMAN_API_KEY)
jsift --postman-search acme.com               # public Postman workspaces, collections, environments matching the term (sent to Postman)
jsift --slack all                             # messages, threads, shared text files (SLACK_TOKEN)
jsift --jira https://acme.atlassian.net?project=OPS     # issues, comments, attachments (JIRA_EMAIL, JIRA_TOKEN)
jsift --confluence https://acme.atlassian.net?space=ENG # pages, blog posts, comments, attachments
jsift --jenkins https://ci.acme.internal      # job config.xml and the last 10 build logs per job
jsift --circleci gh/acme/api                  # CircleCI: the console log of every recent job
jsift --travis acme/api                       # Travis CI: the log of every recent job
jsift --elasticsearch https://es:9200/app-logs # the documents of an index (or every index)
jsift --syslog :5140                          # listen for syslog over UDP and TCP, scan what arrives
jsift --repo https://huggingface.co/org/model # Hugging Face models and spaces are git repositories
jsift --gitlab group/sub                      # every project of a GitLab group, subgroups too (GITLAB_TOKEN, GITLAB_URL)
jsift dist/ -o html --out report.html         # one-file report with filters
```

[pauk](https://github.com/theLabXHQ/pauk) is the companion crawler: it finds
the scripts, jsift reads them.

Output formats: `-o text` (default), `jsonl`, `sarif`, `csv`, `html`,
`endpoints` and `template`. Every output
prints the value in full; `--redact` shows only its ends instead, in every
format and in the webhook. Exit code: 0 no secret, 1 a `secret` was found,
2 error.

The text report is one block per finding — the value, what is known about
it, and the file it sits in — with the explanation written once per
detector, so fifty endpoints out of one bundle do not repeat the same
three sentences fifty times:

```
found: sb_publishable_Y85urdrXiaSbbjlsRLIY-g_E6-VmYUo
  note: Supabase publishable key, public by design, info, medium confidence.
        Publishable keys are meant for client code; the protection is Row
        Level Security. Check that RLS is enabled on every exposed table.
  link: https://example.com/static/app.js
```

Three widths, and each says in its summary what it left out, so a
narrower report never hides a finding in silence:

| | reports |
|---|---|
| `--secret` | only what jsift reads as a secret |
| *(default)* | every credential reading: `secret`, `suspicious`, `review`, `public-by-design` |
| `--all` | the recon facts too — endpoints, hosts, internal addresses, routes |

Detection does not change between them: every detector and verifier runs
either way, and `--kinds` still names kinds exactly.

### jsift --ui

```
jsift --ui                       # a page on this machine; paste a link in it
jsift --ui --ui-addr 127.0.0.1:9000 --ui-open=false
```

`--ui` serves one page on this machine. Paste a link, press Scan, and
read the list: one sentence of what was read and found, then a row per
finding with its severity, what it is, the value and where it sits.

| Tab | What it lists |
|---|---|
| Findings | secrets, values to check, and keys that are public by design, in that order |
| Endpoints and hosts | routes and hosts the code names, with the HTTP method where known |
| Headers | response headers and TLS of each host, when "Read headers and TLS" is on |
| Discarded | candidates that cannot be live, each with its reason |

A row opens in place: the line of code it came from with the value
highlighted, what to do, how sure the reading is, the provider's docs,
and the `jsift revoke` line where the format can revoke itself. `j` and
`k` move, `/` filters, `c` copies the value.

Values are shown in full, as on the command line; "Hide values" keeps
four characters at each end. Earlier scans are listed under the input,
kept in a file under the user config directory (`--ui-state` moves it,
`--ui-state -` keeps it in memory) as counts only, never a value.

The page scans links: a URL or a bare host, several at a time. A path on
this machine is the command line's job - a server that reads local files
on request is a server that reads local files on someone else's request.

It listens on loopback and prints a link carrying a one-time token:

```
jsift ui: http://127.0.0.1:7788/?t=4f1c…
```

Both guards matter, because a scanner reachable from a network is the
power to make this machine fetch any URL with your headers and your
proxy. The token is required on every request, so a page on another site
cannot post to the port; the `Host` header is checked, so a name that
resolves to 127.0.0.1 cannot reach it either. `--ui-addr` takes a
non-loopback address and says on stderr what that means.

`--page` takes a JSON capture of a live page (one object, or an array of
them) and scans every surface where a secret can sit, each through the right
parser — built for a browser extension to feed what it sees straight to the
engine:

```json
{
  "url": "https://app.example.com/",
  "html": "<!doctype html>…",
  "scripts": [{"url": "https://…/main.js", "content": "…"}],
  "storage": {"local": {"authToken": "…"}, "session": {"csrf": "…"}},
  "cookies": {"sid": "…"},
  "requests": [{"url": "https://api…?api_key=…", "method": "GET",
                "headers": {"Authorization": "Bearer …"}, "body": "…",
                "response": {"headers": {…}, "body": "…"}}]
}
```

Every field is optional and the shape is lenient: `scripts` entries may be a
bare string, `storage` may be flat or `{local, session}`, `cookies` may be a
`"a=b; c=d"` string. Findings carry the surface they came from.

The same engine compiles to WebAssembly, so a browser extension (or any web
page) can scan in-process with no native binary and no network: `make wasm`,
then call `jsiftScan(name, content)` or `jsiftScanPage(bundleJSON)` from
JavaScript; the result holds everything, intel and dropped findings with
their reason included. See [`examples/wasm/`](examples/wasm/) for a working demo page
and an extension sketch.

Each finding has:

- **kind**: `secret` (grants access), `review` (shipped, may be
  over-privileged, e.g. Google `AIza` keys), `suspicious` (generic match
  with context, partial value, failed checksum), `public-by-design` (meant
  to ship: Stripe `pk_live_`, Supabase anon/publishable, Mapbox `pk.`,
  Sentry DSN… with a note on what to check);
- **location**: script, line:column, byte offset (exact, or the start of
  the expression that builds the value), the original file:line from the
  source map, and other places the same value appears;
- **context**: the key, object path and call the value is passed to;
- **recovery**: how the string was rebuilt (`literal → concat → atob`);
- a **fingerprint** (HMAC-SHA-256 of the value) to merge with other tools;
- a **score**: the risk score 0-100, with `score_reasons`;
- a **confidence**: `high`, `medium` or `low` - how sure jsift is that the
  value is a credential at all.

### Risk score

Every finding gets a `score` from 0 to 100 so a long result can be read
top-down: findings are sorted by score (highest first, then severity,
source and offset), and `--min-score N` leaves out everything below N
(before `--fail-on` is checked; `--fail-on` itself is unchanged). The
score uses only what jsift already knows, with fixed rules:

| Step | Rule |
|---|---|
| base | severity: critical 80, high 60, medium 40, low 20, info 5 |
| × kind | secret 1, suspicious 0.6, review 0.5, intel and public-by-design 0.3 (rounded) |
| exposure | +5 shipped where anyone can fetch it: a URL target ("public URL"), a script or source map under dist/build/static/_next/assets, a bundle module or source-map position ("public bundle"), a container image layer ("image layer") |
| | −5 only in git history ("git history only": an old blob or a removed value) |
| | −15 under a test, spec, fixture, mock, example or testdata path ("test path") |
| verification | live: at least 90, critical live 100; then +10 if the identity or access shows admin/owner rights ("admin access"), +5 for write, push, maintainer or org-wide reach ("write/org access") |
| | revoked: at most 10; unknown, skipped or not verified: unchanged |
| dropped | a dropped candidate (placeholder, test key, failed checksum): at most 15 |
| clamp | 0 to 100 |

So a live critical key is 100, an unverified critical key in a public
bundle 85, the same key in a test file 65, a revoked key 10 or less, an
intel endpoint 2. `score_reasons` lists what moved it, e.g.
`["critical", "public bundle", "live"]`. Text output ends each note
with `Risk N` and its reasons; JSON/JSONL, CSV (last column), HTML
and the MCP `scan` tool carry `score` and `score_reasons`; SARIF puts
them in the result properties and sets `security-severity` (score / 10,
as GitHub code scanning reads it) on each result and on its rule (the
highest score among the rule's results). The fields are additive:
`schema_version` stays 1.

### Confidence

The score says how bad a finding would be if the value were real.
`confidence` says whether it is one, and `--min-confidence` filters by it:

| Level | What it means |
|---|---|
| `high` | the value matches a provider's documented format (kind `secret`), or the provider answered to it (`live`) |
| `medium` | a credential-shaped value whose power depends on the account (kind `review`, `public-by-design`) |
| `low` | a generic match (kind `suspicious`), recon intel, a dropped placeholder or test key, a partly rebuilt value, or a format whose optional checksum did not match |

A passed checksum or a live answer raises it; a missed soft checksum or a
rebuilt value with a hole in it lowers it by one level. Nothing here is a
second opinion on the match: every input is a fact the finding already
carries, so `--min-confidence high` is exactly "only provider formats and
live keys".

Placeholders and test keys are listed at `info`, marked `DROPPED` with the
reason, after the real findings. Values on a line marked `jsift:ignore` (also `gitleaks:allow`,
`trufflehog:ignore`, `pragma: allowlist secret`) are left out; `--no-inline-ignore`
reports them. AWS honeytoken keys (canarytokens.org) are labelled and
never verified.

Useful flags: `-H "Cookie: …"` (repeatable), `--proxy http://127.0.0.1:8080`
(Burp, ZAP, Caido or `socks5://`; target fetches only, never verification),
`--insecure` (self-signed staging hosts), `--rate 5`, `--max-size 25MB`,
`--no-maps`, `--no-map-guess`, `--min-severity medium`, `--min-score 50`,
`--min-confidence high`, `--secret`, `--all`, `--kinds secret`,
`--detectors a,b`, `--exclude-detectors a,b`, `--list-detectors`,
`--node-modules`, `--scripts-only`, `--map-node-modules`,
`--fingerprint-key K`.

`--cache` (or `--cache-dir DIR`) keeps each file's result between runs and
reuses it while the file, the jsift binary, the rules and the options are
unchanged; values a file imports from another are checked again. A second
scan of /usr/share/nodejs takes 2 s instead of 6.5 s (6 s of CPU instead
of 45 s), with the same report. The cache file holds findings with their
values, so it is written 0600 under the user cache directory; it never
holds verification results, which are asked again each run.

### jsift redact

`jsift redact file ...` rewrites files with their secrets replaced, for a
log or a bug report that has to be shared:

```
jsift redact app.js                 # to stdout
jsift redact -i logs/*.txt          # in place
jsift redact --marker XXX -i a.env  # one fixed replacement
cat app.js | jsift redact -
```

Each occurrence of the exact value becomes `[redacted:FINGERPRINT]`, the
first 8 characters of the finding's fingerprint, so a redacted file can
still be matched against a report; `--marker` replaces that with a fixed
string. Recon intel (endpoints, hosts) is left alone, `--dropped` also
replaces placeholders and test keys, and `--min-confidence` narrows it to
provider formats. A value jsift rebuilt from parts (`"sk_live_" + rest`)
has no exact occurrence to replace: those are counted and named on
stderr, never guessed at. Binary files are passed through untouched.

### jsift revoke

`jsift revoke` asks the provider to kill a leaked key. Nothing is sent
without `--confirm`: by default each value is matched to its format and
the exact request is printed, with the provider's documentation for it.

```
jsift revoke --from report.jsonl            # what it would send
jsift revoke --confirm --from report.jsonl  # send it
jsift revoke --list                         # the formats it covers
```

Revocation is final: the key stops working for everyone, the service that
was using it included. Only formats whose provider documents a
revocation **the key can perform on itself** are covered - today Slack
(`auth.revoke`), GitLab (`DELETE /personal_access_tokens/self`), Dropbox
(`/2/auth/token/revoke`), Fastly (`DELETE /tokens/self`) and Google OAuth
access and refresh tokens (`oauth2.googleapis.com/revoke`). For anything
else jsift says so and leaves it to the provider's console; it never
guesses an endpoint. The report must not have been written with
`--redact`, redirects are refused, and `--detector` names the format of a value that
only a name beside it would have revealed.

### jsift analyze

`jsift analyze` answers the question a key on its own raises: what is it,
is it still live, who does it act as, and what does it reach.

```
jsift analyze sk_live_...                   # name it, check it, say who it is
jsift analyze --no-verify sk_live_...       # name it; nothing leaves the machine
jsift analyze --from report.jsonl --json    # every key of a report
```

It runs the value through the same pipeline a scan uses, so the same
checksums, context gates and placeholder filters apply, and a value a
scan would drop is still named with the reason it was dropped. Then it
prints the risk score and confidence, the exact read-only request the
check makes, the provider's verdict, the identity and access read from
that same answer, and whether `jsift revoke` can kill the key. Checks
that are billed to the account wait for `--metered`, and checks against a
host found next to the key for `--hosts`.

### jsift selfcheck

Every detector carries the example it must find and, usually, values it
must not. `jsift selfcheck` runs each through the whole pipeline - string
recovery, the keyword gate, context gates, checksums, the placeholder
filter - and exits 1 on the first detector whose own example it could not
match, or whose example its own filters would drop. It is what CI watches
on every push, and `--only substring` narrows it to one provider.

```
jsift selfcheck                 # 2095 detectors, 2762 examples
jsift selfcheck --only stripe
```

### jsift rules

A report says what was found and by which jsift version. It does not say
which rules ran: `--rules` adds detectors, so two runs of the same binary
over the same input can disagree. `jsift rules hash` prints one string for
the whole rule configuration - every detector, its pattern, its gates, its
redaction, and the read-only check it has or the recorded reason it has
none. Keep it with a scan, compare it with the next, and a changed hash
points at the rules rather than at the input. Every scan prints the first
12 characters under its totals and writes the whole string into the SARIF
driver properties, so a report identifies itself.

```
jsift rules hash                       # the whole configuration
jsift rules hash --rules extra.yaml    # including a rule file
jsift rules hash stripe-secret-key     # one detector on its own
jsift rules list --checks              # every detector: hash, check or why not
jsift rules engines                    # the regexp engines this build has
```

What the hash covers is the rule configuration, not the program: a
built-in matcher written in Go is hashed by its presence only, and the
examples a detector carries as its own tests are left out. So keep the
jsift version beside the hash, as the report does. Runtime options are
left out too - which detectors a flag selected, the format, whether
`--verify` ran, the regexp engine - because they do not change what a
detector is.

Every pattern is written in Go's regexp syntax and matched by Go's own
engine: RE2, so matching costs time linear in the input and no pattern can
be made to backtrack. `--regexp-engine` exists for a program that embeds
jsift and already links another engine, and for measuring the engine apart
from the rest of a scan; `stdlib` is the default and the only one this
build ships. An engine is accepted only after it compiles every pattern
the run will use, including a rule file's: one it cannot compile is named
and the engine is refused, never silently matched by Go instead.

## Everything by default

```
jsift -o html --out recon.html target/
```

jsift holds nothing back, with no flag to turn on:

- what cannot be a live credential on its face is still listed, at `info`,
  marked `DROPPED` with the reason (placeholders, test keys, tokens whose
  checksum fails, values in documentation); it never fails a build;
- recon findings of kind `intel` are listed at `info`: certificates (subject,
  issuer, the hosts they cover), cloud storage buckets (S3,
  GCS, Azure Blob, DigitalOcean Spaces, R2, OSS), Firebase databases and
  storage, private IPs, internal host names (`.internal`, `.corp`,
  `svc.cluster.local`, the 169.254.169.254 metadata service), AWS ARNs
  with account IDs, wallet addresses (checksummed), e-mail addresses of
  the target (not of package authors in vendored code or licences), and
  API endpoints: every URL or path the code sends requests to (fetch,
  axios, $.ajax, XHR, Express routes, Cypress requests, even minified as
  `d.F.post("/api/auth/login")`) or keeps under a URL-named key.

`--kinds intel` gives the recon findings alone; `--min-severity low`
leaves out intel and dropped candidates. Intel is recon, not a
credential, so it is never redacted: endpoints, hosts and bucket names are
printed in full even with `--redact`.

## Verify (opt-in)

```
jsift dist/ --verify                      # every provider with a safe check
jsift dist/ --verify-only=github,slack    # only these (AWS runs only when named)
```

One read-only request per distinct secret, to the provider's own API only
(GitHub `GET /user`, Slack `auth.test`, Stripe `GET /v1/balance`, AWS
`sts:GetCallerIdentity`, …; 1146 detectors in all, including checks that spend one request of the key's quota and checks against a self-hosted server found next to the key). Each request is checked against the
verifier's allowlist (https, host, method, path) before it is sent; secrets
go in headers, redirects are never followed. A GraphQL check (Linear) may
send only its one fixed query, never a mutation. Result: `live`, `revoked`,
`unknown` or `skipped`, with a reason. Webhooks, DSNs, PyPI, Google `AIza`
keys and others are never verified (the only test would write or cost
money); `--list-detectors` shows which detectors can be verified. Checks
can be visible to the key owner. Use only where you are authorised.

A live GitHub, GitLab, Stripe, Cloudflare, DigitalOcean, Heroku, Vercel,
Netlify, Sentry or CircleCI key then gets up to three more read-only GETs
to the same host to show what it reaches, printed as `can`: repositories
with push and admin rights, maintained projects and owned groups, token
scopes and expiry, zones, droplets and clusters, apps, projects, orgs.

User rules (`--rules`) can carry their own check: a `verify:` block with an
https URL, GET or HEAD, `{secret}` in a header (or the query), the status
codes that mean live or revoked, an optional body regex, and the response
fields that name the identity. jsift refuses blocks that would send the
secret in the host or path, use another method or never send the secret
(examples/rules.yaml).

## Monitor

```
jsift --state ./state/acme -i targets.txt --only-new -o jsonl | notify
@daily jsift --state ./state/acme -u https://acme.com/ --only-new --webhook https://hooks.slack.com/… --webhook-format slack
```

- The first run records a baseline and prints nothing.
- Later runs mark findings `new` / `known`; `--only-new` reports only new
  ones, `--report-resolved` adds the ones that disappeared. Exit 1 only for
  a new secret.
- Finding IDs are an HMAC of detector and value with a key private to the
  state directory: a redeploy that renames `main.4f2a9c1b.js` does not
  alert again.
- The state directory (`state.json`, `findings.jsonl`, `scripts.jsonl`,
  `runs/`) never holds a raw secret. Webhook payloads are always redacted.
- Scheduling is cron's job; there is no daemon.

Suppression: `.jsiftignore` (or `--ignore FILE`) with lines
`detector:ID`, `fp:FINGERPRINT`, `path:REGEXP`; `--baseline old.jsonl`
hides findings already in an earlier JSONL report. Both hide, never delete.

## Use from an AI agent (MCP)

`jsift mcp` is a Model Context Protocol server over stdio, so an agent
(Claude Code, Claude Desktop, Cursor, any MCP client) can run scans. Add it
to the client's MCP config:

```json
{
  "mcpServers": {
    "jsift": { "command": "jsift", "args": ["mcp"] }
  }
}
```

Claude Code: `claude mcp add jsift -- jsift mcp`.

| Tool | Input | Returns |
|---|---|---|
| `scan` | `targets` (paths or URLs), `verify`, `min_severity`, `kinds`, `show_secrets` | findings as JSON: detector, kind, severity, source, line, secret, verification (status, identity, access), note; at most 500, with the count omitted |
| `endpoints` | `targets` | the `-o endpoints` lines |
| `list_detectors` | `filter` (optional substring) | id, name, kind, severity, verify provider |
| `explain` | `id` | name, provider document, what to check, whether and how it is verified |

- Secrets are redacted unless the agent passes `show_secrets: true`: a
  tool result goes into the model's context.
- `verify` is off unless asked; it sends each found credential to its
  provider, so only on targets you are authorised to test.
- The scan is the CLI's, with its defaults (source maps, intel, dropped
  candidates at info, `.jsiftignore` of the working directory). The
  source flags (`--repo`, `--github`, `--wayback`, ...) are CLI only.

## Layout

```
core/        pure analysis, no I/O (also meant for the browser extension via WASM)
  jsstr/       JS parsing (tdewolff/parse), static evaluator, obfuscator.io decoding,
               webpack export resolution, lexer fallback
  detect/      detectors: provider formats, checksums, JWT, PEM, connection strings, generic
  classify/    placeholders, test keys, public-by-design, sibling rule
  scan/        pipeline for one source; env-object and JWK shape detectors
  verify/      read-only verification specs: endpoints, request builders, verdicts
  bundle/      module boundaries in webpack/esbuild output
  sourcemap/   source map v3 (mappings, sections, sourcesContent)
  htmlscript/  <script> extraction from one page
  finding/     finding type, fingerprint, redaction
  rules/       hash of the rule configuration a scan ran with
  rx/          the regexp engine patterns are matched with (RE2 by default)
  report/      text, JSONL, SARIF, CSV, HTML
cli/         inputs, fetching, source map discovery, merging, verification sender,
             monitor state, webhook, ignore/baseline
cmd/jsift/   the command
cmd/jsift-wasm/  the scanning engine for the browser (WebAssembly)
internal/    MCP server, detector self-check
```

Every detector carries examples and non-examples, and
`go run ./internal/selfcheck` (part of CI and of a release) fails unless
every detector finds the secret its own example declares and nothing in its
non-examples. Detector formats cite
provider documentation; no rules or code are copied from other scanners.

## Compared with other scanners

Same public datasets (CredData, and the Ahmed et al. issue-report set),
one scorer per dataset for all four scanners; the rivals were run on
2026-12-10 and jsift on 2026-12-17:

| | CredData P / R / F1 | Ahmed et al. P / R / F1 |
|---|---|---|
| jsift 0.2.1 | 0.948 / 0.895 / **0.921** | 0.826 / 0.761 / **0.792** |
| gitleaks (5f6ec56, 2026-10-23) | 0.804 / 0.513 / 0.626 | 0.905 / 0.587 / 0.712 |
| betterleaks 2.0.0-rc (f5c7fd2, 2026-12-09) | 0.586 / 0.561 / 0.573 | 0.586 / 0.640 / 0.611 |
| trufflehog (2325546, 2026-11-24, no verification) | 0.438 / 0.028 / 0.053 | 0.707 / 0.177 / 0.283 |

Every scanner was built from source at the commit named, read the same
files, and had its report translated to one shape before scoring;
CredData's non-credential categories (bare UUIDs, bucket names) are
dropped for all four alike. trufflehog is built for verification, and
its offline recall is not what it optimises.

Where the others win: of the 1387 marked CredData secrets jsift misses,
1288 carry a value the dataset marks, and at least one of the three
reaches 409 of those (betterleaks 396, gitleaks 224, trufflehog 51),
while 978 are reached by none. Those 409 are mostly passwords (152) and
keys (88) of one character class, repeated PEM keys reported once with
their other places listed, and bare hex. Reporting them is a precision
trade, not a gap: betterleaks' two generic rules cost it 5224 false
positives and gitleaks' one costs 1646, against 643 for jsift. A bare
40-character hex string is far more often a digest or a commit id than a
key, so jsift reports it only when its name, its call or its neighbours
say otherwise.

What jsift reports and this table does not count: the scorer credits only
findings that count in a total, and jsift also lists a near miss, a
failed checksum and a recon fact at info with the reason. Counting those
lines as well, recall rises to 0.921 (from 0.895) and precision falls to
0.457 - which is what the lines are for: a reader sees them and no total
does.

What each tool still has that jsift does not: trufflehog verifies nearly
all of its 895 detectors, where jsift verifies 1146 of 2095. The rest are
detected but not checked, because the provider's documented check needs a
second value next to the key, is signed, is billed, or because the host no
longer answers at all; `jsift rules list --checks` prints the recorded
reason for each one. Not built yet, on purpose until they can be
measured: a learned classifier and reachability analysis (whether a found
key is used in a request at all).

## Not yet

A small learned classifier and a long-running `jsift serve` mode.

Use jsift only on code you are allowed to test.

## License

MIT (LICENSE).
