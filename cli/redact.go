package cli

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/scan"
)

// RedactUsage is printed for `jsift redact -h`.
const RedactUsage = `jsift redact - rewrite files with their secrets replaced

USAGE
  jsift redact [flags] file ... | -

Each file is scanned as a normal run would scan it, and every credential
found is replaced wherever its exact value occurs. The replacement carries
the first 8 characters of the finding's fingerprint, so a redacted file
can still be matched against a report:

  api_key = "[redacted:3f9c1ab2]"

A value jsift rebuilt from parts (concatenation, atob, char codes) has no
exact occurrence to replace; those are counted and named, never guessed
at. Binary files are left alone.

FLAGS
`

// RedactOptions holds the flags of the redact command.
type RedactOptions struct {
	InPlace  bool
	Marker   string
	MinConf  string
	Dropped  bool
	Quiet    bool
	Detector string
}

// Redact is the `jsift redact` command.
func Redact(argv []string, stdin io.Reader, stdout, stderr io.Writer) int {
	var o RedactOptions
	fs := flag.NewFlagSet("jsift redact", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprint(stderr, RedactUsage)
		fs.PrintDefaults()
	}
	fs.BoolVar(&o.InPlace, "i", false, "rewrite the files in place instead of writing to stdout")
	fs.BoolVar(&o.InPlace, "in-place", false, "rewrite the files in place instead of writing to stdout")
	fs.StringVar(&o.Marker, "marker", "", "replace every secret with this exact text instead of [redacted:FINGERPRINT]")
	fs.StringVar(&o.MinConf, "min-confidence", "low", "only replace values at this confidence or above: low, medium, high")
	fs.BoolVar(&o.Dropped, "dropped", false, "also replace dropped candidates (placeholders, test keys)")
	fs.StringVar(&o.Detector, "detectors", "", "only these detector IDs, comma-separated")
	fs.BoolVar(&o.Quiet, "q", false, "no counts on stderr")
	if err := fs.Parse(argv); err != nil {
		return 2
	}
	paths := fs.Args()
	if len(paths) == 0 {
		fs.Usage()
		return 2
	}
	minConf := finding.ConfidenceRank(o.MinConf)
	if minConf == 0 {
		fmt.Fprintf(stderr, "jsift redact: --min-confidence %q: want low, medium or high\n", o.MinConf)
		return 2
	}
	if !o.InPlace && len(paths) > 1 {
		fmt.Fprintln(stderr, "jsift redact: more than one file needs -i (writing them all to stdout would merge them)")
		return 2
	}
	dets, err := SelectDetectors(o.Detector, "")
	if err != nil {
		fmt.Fprintln(stderr, "jsift redact:", err)
		return 2
	}

	code := 0
	for _, p := range paths {
		body, err := readTarget(p, stdin)
		if err != nil {
			fmt.Fprintln(stderr, "jsift redact:", err)
			code = 1
			continue
		}
		if isBinary(body) {
			if !o.Quiet {
				fmt.Fprintf(stderr, "%s: binary, left alone\n", p)
			}
			if !o.InPlace {
				if _, err := stdout.Write(body); err != nil {
					return 1
				}
			}
			continue
		}
		out, done, missed := redactBody(p, body, dets, minConf, o)
		if !o.Quiet {
			msg := fmt.Sprintf("%s: %d replaced", p, done)
			if len(missed) > 0 {
				msg += fmt.Sprintf(", %d not literal in the file (%s)", len(missed), strings.Join(missed, ", "))
			}
			fmt.Fprintln(stderr, msg)
		}
		if o.InPlace {
			if p == "-" {
				fmt.Fprintln(stderr, "jsift redact: stdin cannot be rewritten in place")
				code = 1
				continue
			}
			if done == 0 {
				continue // nothing to write: keep the file's timestamp
			}
			if err := writeBack(p, out); err != nil {
				fmt.Fprintln(stderr, "jsift redact:", err)
				code = 1
			}
			continue
		}
		if _, err := stdout.Write(out); err != nil {
			return 1
		}
	}
	return code
}

// readTarget reads one file, or stdin for "-".
func readTarget(path string, stdin io.Reader) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(stdin)
	}
	return os.ReadFile(path)
}

// writeBack replaces the file's content, keeping its permissions.
func writeBack(path string, body []byte) error {
	mode := os.FileMode(0o644)
	if st, err := os.Stat(path); err == nil {
		mode = st.Mode().Perm()
	}
	return os.WriteFile(path, body, mode)
}

// redactBody returns the content with every selected secret replaced, how
// many occurrences were replaced, and the detectors whose value is not in
// the file verbatim (rebuilt from parts).
func redactBody(name string, body []byte, dets []*detect.Detector, minConf int, o RedactOptions) ([]byte, int, []string) {
	sopt := scan.Options{Detectors: dets, ShowSecrets: true, KeepDropped: o.Dropped, Intel: false}
	eng := NewEngine(Config{Scan: sopt, Concurrency: 1})
	eng.Run(context.Background(), []Target{{Name: name, Data: body, HasData: true}})
	found, dropped, _ := eng.Results()
	if o.Dropped {
		found = append(found, dropped...)
	}
	finding.SetConfidence(found)

	// longest value first: a secret that contains another (a connection
	// string holding a password) must be replaced before its part
	type val struct {
		value string
		mark  string
		det   string
	}
	seen := map[string]bool{}
	var vals []val
	var missed []string
	for _, f := range found {
		if f.Kind == "intel" || f.Value == "" || seen[f.Value] {
			continue
		}
		if finding.ConfidenceRank(f.Confidence) < minConf {
			continue
		}
		seen[f.Value] = true
		mark := o.Marker
		if mark == "" {
			fp := f.Fingerprint
			if len(fp) > 8 {
				fp = fp[:8]
			}
			mark = "[redacted:" + fp + "]"
		}
		if !bytes.Contains(body, []byte(f.Value)) {
			missed = append(missed, f.Detector)
			continue
		}
		vals = append(vals, val{f.Value, mark, f.Detector})
	}
	sort.Slice(vals, func(i, j int) bool { return len(vals[i].value) > len(vals[j].value) })
	n := 0
	out := body
	for _, v := range vals {
		n += bytes.Count(out, []byte(v.value))
		out = bytes.ReplaceAll(out, []byte(v.value), []byte(v.mark))
	}
	sort.Strings(missed)
	return out, n, missed
}
