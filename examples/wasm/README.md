# jsift in the browser (WebAssembly)

The scanning engine compiles to WebAssembly, so a browser extension — or any
web page — can scan content in-process, with **no native binary and no
network**. This is the foundation a jsift browser extension builds on: the
extension collects what a live page exposes and calls straight into the
engine.

## Build

```sh
make wasm     # writes examples/wasm/jsift.wasm and wasm_exec.js
```

or by hand:

```sh
GOOS=js GOARCH=wasm go build -o jsift.wasm ./cmd/jsift-wasm
cp "$(go env GOROOT)/lib/wasm/wasm_exec.js" .   # Go's loader shim
```

The module is ~25 MB uncompressed; serve it with gzip or brotli (~6–8 MB).

## API

Loading the module registers two global functions. Both return a JSON string:
an array of findings (same schema as `jsift -o jsonl`), or `{"error": "..."}`.

```js
// one piece of content; the name picks the pipeline (app.js, page.html, …)
jsiftScan(name, content, showSecrets?)   -> JSON findings

// a whole page capture: {url, html, scripts, storage, cookies, requests}
// (the same shape the native --page flag reads)
jsiftScanPage(bundleJSON, showSecrets?)  -> JSON findings
```

The result holds everything: recon findings of kind `intel` and dropped
candidates at `info`, the latter with the reason in `dropped`. Secrets
are redacted unless `showSecrets` is true. In an extension scanning
the user's own page, passing `true` is usual.

## Minimal load

```js
import './wasm_exec.js';            // defines globalThis.Go
const go = new Go();
const { instance } = await WebAssembly.instantiateStreaming(
  fetch('jsift.wasm'), go.importObject);
go.run(instance);                   // registers jsiftScan / jsiftScanPage
const findings = JSON.parse(jsiftScan('app.js', sourceText, false));
```

See `demo.html` for a working page (serve the folder over HTTP, e.g.
`python3 -m http.server`, then open `/demo.html`).

## From a browser extension

A content script gathers the page's surfaces and posts them to a worker that
holds the wasm module:

```js
const bundle = {
  url: location.href,
  html: document.documentElement.outerHTML,
  scripts: [...document.scripts].filter(s => s.src === '')
            .map(s => ({content: s.textContent})),
  storage: {
    local:   Object.fromEntries(Object.entries(localStorage)),
    session: Object.fromEntries(Object.entries(sessionStorage)),
  },
  cookies: document.cookie,
};
const findings = JSON.parse(jsiftScanPage(JSON.stringify(bundle), true));
```

Captured network requests (with `Authorization`/`api_key`) can be added to
`requests: [...]` from the extension's `webRequest`/`devtools` APIs.
