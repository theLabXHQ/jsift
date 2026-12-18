package detect

import "testing"

// A URL login the detector refuses is listed with the reason, never
// returned as nothing: admin:admin on a live host is a default login.
func TestURLLoginRefusedIsListed(t *testing.T) {
	for _, v := range []string{"https://admin:admin@10.0.0.5/", "https://deploy:${PASS}@ci.acme.io/"} {
		sp := basicAuthURL(Input{Value: v})
		if len(sp) != 1 || sp[0].Dropped == "" {
			t.Errorf("%s: got %+v, want one listed span with a reason", v, sp)
		}
	}
	if sp := basicAuthURL(Input{Value: "https://deploy:Xk92mPq7Lz@ci.acme.io/"}); len(sp) != 1 || sp[0].Dropped != "" {
		t.Errorf("a real login must be reported: %+v", sp)
	}
}
