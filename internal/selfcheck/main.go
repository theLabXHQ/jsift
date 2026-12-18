// Command selfcheck verifies that every detector finds the secret its own
// example declares, and finds nothing in its non-examples. It runs the
// whole pipeline (string recovery, detection, classification), so an
// example that the keyword gate, a context gate, a checksum or the
// placeholder filter would reject is reported as a defect.
//
// CI runs it on every push. Without it a detector can be registered with
// an example it could never match, and nothing notices.
//
//	go run ./internal/selfcheck         # exits 1 and lists every defect
//	jsift selfcheck                     # the same check from the binary
//	go run ./internal/selfcheck -contexts   # report: examples re-embedded in
//	                                         # .env, JSON, YAML, JS, Go, Python,
//	                                         # HTML and URL contexts (exit 0)
package main

import (
	"flag"
	"os"

	"github.com/theLabXHQ/jsift/cli"
)

func main() {
	contexts := flag.Bool("contexts", false, "report how each example fares re-embedded in realistic file contexts (a report, never a failure)")
	worst := flag.Int("worst", 20, "with -contexts: detectors listed in the worst-detectors table")
	only := flag.String("only", "", "with -contexts: only detectors whose ID contains this")
	verbose := flag.Bool("v", false, "with -contexts: print every case that is not ok")
	flag.Parse()
	if *contexts {
		runContexts(*only, *worst, *verbose)
		return
	}

	os.Exit(cli.SelfCheck(flag.Args(), os.Stdout, os.Stderr))
}
