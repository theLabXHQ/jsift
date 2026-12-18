# jsift in CI: scan the build, not just the repo

Repo secret scanners and push protection see the
source. They do not see what the bundler adds at build time: inlined
`process.env` values, `define` constants, source maps and vendored chunks.
That shipped code is what reaches users, so scan the build output before it
is deployed.

## Where jsift sits

```
commit ── pre-commit (repo scanner) ── push protection ── CI: repo scan on the PR range
                                                     └─ CI: build → jsift dist/ → deploy
```

jsift runs after `npm run build` and before deploy. A `secret` finding fails
the job, and SARIF findings appear in GitHub code scanning.

## GitHub Actions

```yaml
name: bundle-secrets
on: [pull_request, push]
permissions:
  contents: read
  security-events: write   # for the SARIF upload
jobs:
  jsift:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4          # pin to a SHA in real use
      - uses: actions/setup-node@v4
        with: { node-version: 22 }
      - run: npm ci && npm run build        # produces dist/ (or .next/, build/)
      - uses: actions/setup-go@v5
        with: { go-version: "1.26" }
      - run: go install github.com/theLabXHQ/jsift/cmd/jsift@latest   # or download a release binary and check its sha256
      - name: Scan the build output
        run: |
          jsift dist/ \
            --rules .jsift-rules.yaml \
            --baseline .jsift-baseline.jsonl \
            -o sarif --out jsift.sarif \
            --fail-on secret
      - if: always()
        uses: github/codeql-action/upload-sarif@v3
        with: { sarif_file: jsift.sarif, category: jsift }
```

Notes:

- **`--fail-on`** sets when the job fails. Choices:
  - `secret` (the default);
  - `live` (only keys a `--verify` check found working);
  - `review`, which also fails on `review` findings;
  - `suspicious`, which fails on everything except public-by-design keys;
  - `any` or `none`;
  - a severity such as `high`, which fails on that severity and above.
- **`--min-score N`** leaves out everything under risk score `N` (0-100),
  so a noisy first run can be read top-down; the SARIF report carries each
  finding's score as `security-severity` (score / 10), which is what the
  code scanning alert list sorts and filters by.
- **`--baseline`** takes an earlier JSONL report
  (`jsift dist/ -o jsonl > .jsift-baseline.jsonl`). Treat it as debt with a
  deadline, not a permanent allowlist.
- **`.jsiftignore`** in the working directory hides findings by
  `detector:ID`, `fp:FINGERPRINT` or `path:REGEXP`.
- **`--verify` stays off in CI** unless the team owns the keys it would
  test. A check sends each found key to its provider.
- **Source maps:** jsift reads them when they are present in `dist/`. Scan
  before you strip them, so findings point at `src/` files.
- **Framework build keys:** keys a framework generates for its own
  server-side use (Next.js writes `previewModeSigningKey`,
  `previewModeEncryptionKey` and `encryptionKey` into `.next/server` and
  `.next/cache`) are reported as `review`, not `secret`: they are rewritten
  on every build and never served to the browser, so they do not fail a job.
- **Point jsift at the served output.** `.next/server/` and `.next/cache/`
  hold server-only artefacts; `jsift .next/static/ public/` (or `dist/`) is
  what users actually download.

## Pre-commit and pull requests

jsift also covers the repo stages. It scans each changed file whole, so the
key name and the call around a value still count. It reports only findings
on lines the change adds:

```
jsift --staged                    # pre-commit: the staged version of every changed file
jsift --since origin/main         # CI: every commit after the ref, one by one
```

`--since` checks each commit separately. A key added in one commit and
removed in the next is still reported, though the PR diff no longer shows
it.

As a git hook, put this in `.git/hooks/pre-commit`:

```sh
#!/bin/sh
exec jsift --staged -q
```

With the [pre-commit](https://pre-commit.com) framework:

```yaml
repos:
  - repo: https://github.com/theLabXHQ/jsift
    rev: v0.2.1
    hooks: [{ id: jsift }]
```

In GitHub Actions, check out with `fetch-depth: 0`, then run:

```sh
jsift --since origin/${{ github.base_ref }} -o sarif --out jsift-pr.sarif
```

## Your own token formats

Put internal formats in `.jsift-rules.yaml` (see
[examples/rules.yaml](../examples/rules.yaml)). Each rule must carry
examples. jsift refuses to start if an example does not match or a
`not_match` value does, so a broken regex cannot silently stop finding
things. Rules run on recovered strings, so they also catch split, encoded
and obfuscated forms of the token.

## When it fires

1. **Revoke or rotate the key at the provider first.** It is already in a
   built artifact, so treat it as exposed.
2. **Remove it from the build.** Move it to the server, or use a public key
   type that is meant to ship.
3. **Decide whether to rewrite history.** Only after rotating.
