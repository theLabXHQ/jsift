package detect

import (
	"strings"
	"testing"
)

// Values under a credential name that generic does not take as a secret
// are listed with a reason, not dropped in silence; and a dotted key is
// one path segment.
func TestGenericListsWhatItDoesNotTake(t *testing.T) {
	cases := []struct {
		in     Input
		reason string // "" = reported as a finding
	}{
		{Input{Key: "github.com", Path: "config.github-oauth.github.com", Value: "8a37e452285a07ca701fd7bfe232997308fd2e63"}, ""},
		{Input{Key: "NEXT_PUBLIC_ALCHEMY_KEY", Value: "wbc7bjUw5MaJCsIBwB44aU51kyMxy8gB"}, "framework-public prefix"},
		{Input{Key: "ENCRYPTION_KEY", Value: "HGrss0Xy453456546gdfg5kNZc0Gb"}, "does not read as random"},
	}
	for _, c := range cases {
		sp := generic(c.in)
		if len(sp) != 1 {
			t.Errorf("%s=%s: got %d spans, want 1", c.in.Key, c.in.Value, len(sp))
			continue
		}
		if c.reason == "" && sp[0].Dropped != "" || c.reason != "" && !strings.Contains(sp[0].Dropped, c.reason) {
			t.Errorf("%s=%s: dropped %q, want %q", c.in.Key, c.in.Value, sp[0].Dropped, c.reason)
		}
	}
	for _, v := range []string{"your_api_key_here", "changeme", "true"} {
		if sp := generic(Input{Key: "API_KEY", Value: v}); len(sp) != 0 {
			t.Errorf("API_KEY=%s: want nothing, got %+v", v, sp)
		}
	}
}
