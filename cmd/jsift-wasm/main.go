//go:build js && wasm

// jsift-wasm exposes the scanning engine to JavaScript so a browser
// extension (or any web page) can scan content in-process, with no native
// binary and no network. It registers two global functions:
//
//	jsiftScan(name, content [, showSecrets])   -> JSON array of findings
//	jsiftScanPage(bundleJSON [, showSecrets])  -> JSON array of findings
//
// The result holds everything: recon findings of kind "intel" (endpoints,
// buckets, internal hosts) and the candidates dropped as placeholders or
// failed checksums, at severity info with the reason in their "dropped"
// field. A trailing fourth/third argument is accepted and ignored.
//
// jsiftScan scans one piece of content (a script, page, or JSON blob) named
// by `name` (the extension picks the kind from the name, e.g. "app.js" or
// "page.html"). jsiftScanPage takes a page bundle in the same shape the
// native `--page` flag reads: {url, html, scripts, storage, cookies,
// requests}. Secrets are redacted unless showSecrets is true.
//
// Build: GOOS=js GOARCH=wasm go build -o jsift.wasm ./cmd/jsift-wasm
// Load it next to Go's wasm_exec.js and call window.jsiftScan / jsiftScanPage.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"syscall/js"

	"github.com/theLabXHQ/jsift/cli"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
)

func main() {
	js.Global().Set("jsiftScan", js.FuncOf(scanOne))
	js.Global().Set("jsiftScanPage", js.FuncOf(scanPage))
	js.Global().Set("jsiftVersion", js.ValueOf("jsift-wasm"))
	select {} // keep the Go runtime alive for the exported calls
}

// scanOne(name, content [, showSecrets]).
func scanOne(this js.Value, args []js.Value) (result any) {
	defer func() {
		if r := recover(); r != nil {
			result = errJSON(fmt.Sprintf("%v", r))
		}
	}()
	if len(args) < 2 {
		return errJSON("jsiftScan(name, content[, showSecrets])")
	}
	name, content := args[0].String(), args[1].String()
	show := len(args) > 2 && args[2].Truthy()
	targets := []cli.Target{{Name: name, Data: []byte(content), HasData: true, Page: looksPage(name, content)}}
	return runTargets(targets, show)
}

// scanPage(bundleJSON [, showSecrets]).
func scanPage(this js.Value, args []js.Value) (result any) {
	defer func() {
		if r := recover(); r != nil {
			result = errJSON(fmt.Sprintf("%v", r))
		}
	}()
	if len(args) < 1 {
		return errJSON("jsiftScanPage(bundleJSON[, showSecrets])")
	}
	show := len(args) > 1 && args[1].Truthy()
	targets, err := cli.PageTargetsFromBytes([]byte(args[0].String()))
	if err != nil {
		return errJSON(err.Error())
	}
	return runTargets(targets, show)
}

func runTargets(targets []cli.Target, show bool) string {
	eng := cli.NewEngine(cli.Config{
		Scan:        scan.Options{ShowSecrets: show, Intel: true, KeepDropped: true},
		Maps:        false, // no network in the browser sandbox
		MapGuess:    false,
		Concurrency: 1,
		MaxSize:     32 << 20,
	})
	eng.Run(context.Background(), targets)
	findings, dropped, _ := eng.Results()
	for _, f := range dropped {
		f.Kind, f.Severity = "suspicious", "info"
		findings = append(findings, f)
	}
	if findings == nil {
		findings = []finding.Finding{}
	}
	finding.SetScores(findings)
	finding.SetConfidence(findings)
	finding.SortByScore(findings)
	b, err := json.Marshal(findings)
	if err != nil {
		return errJSON(err.Error())
	}
	return string(b)
}

// looksPage guesses whether content should go through the HTML/page pipeline
// rather than the script pipeline, from the name or a leading tag.
func looksPage(name, content string) bool {
	for _, ext := range []string{".html", ".htm"} {
		if len(name) >= len(ext) && name[len(name)-len(ext):] == ext {
			return true
		}
	}
	for i := 0; i < len(content) && i < 64; i++ {
		switch content[i] {
		case ' ', '\t', '\r', '\n':
			continue
		case '<':
			return true
		}
		break
	}
	return false
}

func errJSON(msg string) string {
	b, _ := json.Marshal(map[string]string{"error": msg})
	return string(b)
}
