package verify

import "testing"

// Every checks_infra check builds a request its own allowlist accepts; the
// detectors without one say why.
func TestGapE2Checks(t *testing.T) {
	s := "Q2w9E8r7T6y5U4i3O2p1ZaXsDcVfBgHn"
	for _, c := range append(append([]simpleCheck(nil), e2HostChecks...), e2Checks...) {
		v, _ := For(c.detector)
		if v == nil {
			t.Errorf("%s: no verifier", c.detector)
			continue
		}
		pair := "netbox.corp.example:8443"
		if c.detector == "tenable-io-api-keys" || c.detector == "tenable-secret-key" || c.detector == "backblaze-b2-application-key" {
			pair = "0a1b2c3d4e5f60718293a4b5c"
		}
		r, err := v.Build(Input{Secret: s, Pair: pair})
		if err != nil {
			t.Errorf("%s: %v", c.detector, err)
			continue
		}
		if r.Method != "GET" {
			t.Errorf("%s: method %s", c.detector, r.Method)
		}
		if err := v.Allowed(r, s); err != nil {
			t.Errorf("%s: %s %s: %v", c.detector, r.Method, r.URL, err)
		}
	}
	for _, id := range []string{"cloudflare-tunnel-token", "keeper-ksm-one-time-token", "kafka-sasl-jaas-password", "redis-acl-password", "erlang-cookie", "minio-secret-key"} {
		if _, ok := Never[id]; !ok {
			t.Errorf("%s: neither verified nor listed in Never", id)
		}
	}
}
