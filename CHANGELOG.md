# Changelog

## 0.2.1

First public release.

Detection
- 2095 detectors: provider token formats (with their checksums where the
  provider has one), private keys, JWTs, JWKs, certificates, connection
  strings, URL logins, password hashes (reported by how fast they crack),
  and sink-based ones: literal keys passed to `jwt.sign`, HMAC or AES, and
  passwords checked in client code.
- Each detector's note says what its value grants and what to check.
- Reads JavaScript the way it ships: strings rebuilt across concatenation,
  encodings and packers, source maps, webpack/Next.js/Vite chunks, inline
  scripts and framework payloads, TypeScript and Markdown code blocks.
- Every value is named by what holds it - key, path, call or header - so a
  secret without a format of its own is still found, and a value that only
  looks like one is not.
- Nothing is dropped in silence: a placeholder, a test key, a failed
  checksum or a near miss is listed at info with the reason.
- Wallet addresses, internal hosts, endpoints and other recon facts are
  reported as intel, kept apart from credentials.

Verification
- 1146 detectors with a read-only check against the provider's own
  documented endpoint (`--verify`), each sent with a control request.
  Checks that spend quota or need a self-hosted host are opt-in.
- `--only-live`, `--status`, and `can`: what a live key reaches.
- `jsift analyze` explains one key; `jsift revoke` asks the provider to
  kill it (`--confirm`).

Sources
- Files, directories, URLs, pages, HAR / Burp / ZAP / Caido exports and
  browser-captured page bundles (`--page`).
- Git history and remote repositories (`--repo`, `--github`, `--gitlab`,
  `--bitbucket`, `--azure-devops`, `--gitea`, `--huggingface`), with
  issues, gists and dangling commits on request.
- Archives (zip, tar, 7z, RAR, xz, Zstandard, Brotli), container images,
  Office and PDF files, SQLite, Android and iOS app bundles, Bun and Deno
  single-file executables, cloud buckets, Postman, Slack, Jira,
  Confluence, Jenkins, CircleCI and Travis, the Wayback Machine, syslog.

Output and modes
- Text, JSONL, SARIF, CSV, one-file HTML and Go templates. A risk score
  (0-100) and a confidence on every finding.
- A page scan reads the scripts of the page's own site (its domain and
  subdomains); scripts from other sites - CDN libraries, widgets - are
  named in the summary, and `--third-party` reads them too.
- `--ui`: a local page to scan links and read the results.
- `jsift mcp`: an MCP server for AI agents. `jsift redact` rewrites files
  with their secrets replaced. `jsift rules hash` identifies the detector
  set a scan ran with; every report carries that hash.
- `--cache` reuses results for unchanged files. Reports are identical byte
  for byte from run to run.
- The scanning engine compiles to WebAssembly for in-browser and
  browser-extension use (`make wasm`).
- Honours other scanners' inline ignore markers.

Measured
- CredData: precision 0.948, recall 0.895, F1 0.921. Ahmed et al. issue
  reports: precision 0.826, recall 0.761, F1 0.792. 0 findings on the
  library code in `/usr/share/nodejs`. Comparison with other scanners in
  the README.
