package report

import (
	"fmt"
	"io"
	"os"
	"strings"
	"text/template"

	"github.com/theLabXHQ/jsift/core/finding"
)

// A report in the shape the reader already has a parser for: their own
// Go text/template over the findings and the run's summary. The data is
// the same the JSONL report carries, so a template can say anything the
// report holds and nothing it does not.

// TemplateData is what a report template is executed with.
type TemplateData struct {
	Findings []finding.Finding
	Summary  Summary
	Version  string
}

// templateFuncs are the helpers a template may call.
var templateFuncs = template.FuncMap{
	"join":  strings.Join,
	"lower": strings.ToLower,
	"upper": strings.ToUpper,
	"trim":  strings.TrimSpace,
	// indent every line but the first, for a nested block
	"indent": func(n int, s string) string {
		pad := strings.Repeat(" ", n)
		return strings.ReplaceAll(s, "\n", "\n"+pad)
	},
	// count findings of a kind
	"countKind": func(kind string, fs []finding.Finding) int {
		n := 0
		for _, f := range fs {
			if f.Kind == kind {
				n++
			}
		}
		return n
	},
}

// Template renders the findings through the template file at path.
func Template(w io.Writer, path string, fs []finding.Finding, sum Summary, version string) error {
	b, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	t, err := template.New(path).Funcs(templateFuncs).Parse(string(b))
	if err != nil {
		return fmt.Errorf("%s: %v", path, err)
	}
	if fs == nil {
		fs = []finding.Finding{}
	}
	return t.Execute(w, TemplateData{Findings: fs, Summary: sum, Version: version})
}
