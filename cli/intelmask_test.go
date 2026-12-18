package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/scan"
)

// An endpoint URL holding a key is intel; the key inside it is still a
// finding of its own, and the URL does not print it unredacted.
func TestIntelKeepsAndMasksKey(t *testing.T) {
	const key = "1fb81b36b8f24f43c84e2f64"
	src := "request.get(\n  'https://api.mongolab.com/api/1/databases/?apiKey=" + key + "');\n"
	e := NewEngine(Config{Scan: scan.Options{Intel: true, KeepDropped: true}}) // as the CLI runs
	e.Run(context.Background(), []Target{{Name: "db.js", Data: []byte(src), HasData: true}})
	fs, _, _ := e.Results()
	var secret, intel bool
	for _, f := range fs {
		if f.Value == key {
			secret = true
		}
		if f.Kind == "intel" {
			intel = true
		}
		if f.Value != key && (strings.Contains(f.Secret, key) || strings.Contains(f.Snippet, key)) {
			t.Errorf("%s shows the key unredacted: %q / %q", f.Detector, f.Secret, f.Snippet)
		}
	}
	if !secret || !intel {
		t.Fatalf("want the key and the endpoint, got %+v", fs)
	}
}
