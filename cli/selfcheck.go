package cli

import (
	"flag"
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
)

// SelfCheckUsage is printed for `jsift selfcheck -h`.
const SelfCheckUsage = `jsift selfcheck - check the detectors against their own examples

USAGE
  jsift selfcheck [--only substring]

Every detector carries the example it must find and, often, values it
must not. selfcheck runs each through the whole pipeline - string
recovery, the keyword gate, context gates, checksums, the placeholder
filter - so a detector whose example it could never match, or whose
example its own filters would drop, is reported as a defect. Exits 1 if
there is one, which is what CI watches.

FLAGS
`

// selfCheckDispatchers report their findings under the detector of the
// provider they recognised, not under their own ID.
// alwaysDropped: detectors whose every finding is dropped by design, so
// a dropped example is the only example they can have. The near-miss net
// exists to report a value that breaks a provider's format, which is
// exactly what a dropped finding says.
var alwaysDropped = map[string]bool{"near-miss-provider-value": true}

var selfCheckDispatchers = map[string]bool{"keyed-provider": true}

// SelfCheck runs the detector self-check.
func SelfCheck(argv []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("selfcheck", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprint(stderr, SelfCheckUsage); fs.PrintDefaults() }
	only := fs.String("only", "", "check only detectors whose ID contains this")
	if err := fs.Parse(argv); err != nil {
		return 2
	}

	opt := scan.Options{ShowSecrets: true, KeepDropped: true, Intel: true}
	var defects []string
	detectors, examples, notMatch := 0, 0, 0

	// two detectors under one ID report under the same name and cannot be
	// told apart in a report, in --only, or in the rules digest
	byID := map[string]int{}
	for _, d := range detect.All() {
		byID[d.ID]++
	}
	for id, n := range byID {
		if n > 1 {
			defects = append(defects, fmt.Sprintf("%s: %d detectors share this ID", id, n))
		}
	}

	for _, d := range detect.All() {
		if *only != "" && !strings.Contains(d.ID, *only) {
			continue
		}
		detectors++
		if len(d.Examples) == 0 {
			defects = append(defects, d.ID+": no example")
		}
		for i, ex := range d.Examples {
			examples++
			res := scan.Scan([]byte(ex.JS), "example.js", opt)
			all := append(append([]finding.Finding(nil), res.Findings...), res.Dropped...)
			found, dropped := false, ""
			for _, f := range all {
				if f.Value != ex.Want {
					continue
				}
				if f.Detector == d.ID || selfCheckDispatchers[d.ID] {
					found, dropped = true, f.Dropped
					break
				}
			}
			switch {
			case !found:
				defects = append(defects, fmt.Sprintf("%s: example %d does not match its own detector\n    js:   %s\n    want: %s", d.ID, i+1, ex.JS, ex.Want))
			case dropped != "" && !alwaysDropped[d.ID]:
				defects = append(defects, fmt.Sprintf("%s: example %d is dropped as %q, so the example is not a usable one", d.ID, i+1, dropped))
			}
		}
		for i, nm := range d.NotMatch {
			notMatch++
			res := scan.Scan([]byte(nm), "example.js", scan.Options{ShowSecrets: true, Intel: true})
			for _, f := range res.Findings {
				if f.Detector == d.ID {
					defects = append(defects, fmt.Sprintf("%s: not_match %d matched anyway: %q -> %q", d.ID, i+1, nm, f.Value))
					break
				}
			}
		}
	}

	fmt.Fprintf(stdout, "selfcheck: %d detectors, %d examples, %d non-examples\n", detectors, examples, notMatch)
	if len(defects) == 0 {
		fmt.Fprintln(stdout, "selfcheck: ok")
		return 0
	}
	sort.Strings(defects)
	for _, d := range defects {
		fmt.Fprintln(stdout, "  "+d)
	}
	fmt.Fprintf(stdout, "selfcheck: %d defects\n", len(defects))
	return 1
}
