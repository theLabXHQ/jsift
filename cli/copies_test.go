package cli

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/scan"
)

// One inline script in two pages at different offsets: each page's place
// is its own, and the report does not depend on which page a worker read
// first.
func TestCopiesPlacedInTheirOwnPage(t *testing.T) {
	script := "<script>\nvar u = fetch(\"/api/v1/orders/list\");\n</script>"
	a := "<html>\n" + script + "</html>"
	b := "<html>\n<p>" + strings.Repeat("x", 300) + "</p>\n\n" + script + "</html>"
	var first string
	for i, order := range [][]Target{
		{{Name: "a.html", Data: []byte(a), HasData: true, Page: true}, {Name: "b.html", Data: []byte(b), HasData: true, Page: true}},
		{{Name: "b.html", Data: []byte(b), HasData: true, Page: true}, {Name: "a.html", Data: []byte(a), HasData: true, Page: true}},
	} {
		e := NewEngine(Config{Concurrency: 1, Scan: scan.Options{Intel: true}})
		e.Run(context.Background(), order)
		fs, _, _ := e.Results()
		var got []string
		for _, f := range fs {
			if f.Value != "/api/v1/orders/list" {
				continue
			}
			if f.Location.Source != "a.html" {
				t.Errorf("run %d: lead %s, want a.html", i, f.Location.Source)
			}
			for _, l := range append(f.Also, f.Location) {
				body := map[string]string{"a.html": a, "b.html": b}[l.Source]
				if l.Offset < 0 || l.Offset > len(body) || !strings.HasPrefix(body[l.Offset:], "/api/v1/orders/list") {
					t.Errorf("run %d: %s offset %d does not point at the value", i, l.Source, l.Offset)
				}
			}
			j, _ := json.Marshal(f)
			got = append(got, string(j))
		}
		if len(got) == 0 {
			t.Fatalf("run %d: endpoint not found", i)
		}
		if i == 0 {
			first = strings.Join(got, "\n")
		} else if s := strings.Join(got, "\n"); s != first {
			t.Errorf("report depends on order:\n%s\n%s", first, s)
		}
	}
}
