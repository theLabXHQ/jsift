package textscan

import "testing"

func TestRubySymbolArg(t *testing.T) {
	for _, c := range []struct{ src, value, key string }{
		{"sorcery_controller_external_property_set(:auth0, :secret, 'RuysIhPffOIfTMNiveh4sbPEEDrAA9b80ZRAnm43G0')\n", "RuysIhPffOIfTMNiveh4sbPEEDrAA9b80ZRAnm43G0", "secret"},
		{"sorcery_controller_external_property_set(:jira, :key, '3444c3b256edfa21821e78c4dadac6a8')\n", "3444c3b256edfa21821e78c4dadac6a8", "key"},
		{"set :session_secret, 'Zq8vR2mK9xT4wL7pN3bH6cJ2'\n", "Zq8vR2mK9xT4wL7pN3bH6cJ2", "session_secret"},
	} {
		key := "<none>"
		for _, s := range Extract("a.rb", []byte(c.src)) {
			if s.Value == c.value {
				key = s.Key
			}
		}
		if key != c.key {
			t.Errorf("%q: key %q, want %q", c.src, key, c.key)
		}
	}
}
