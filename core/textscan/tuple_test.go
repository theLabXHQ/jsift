package textscan

import "testing"

func TestTupleAssign(t *testing.T) {
	keyOf := func(name, src, value string) string {
		for _, s := range Extract(name, []byte(src)) {
			if s.Value == value {
				return s.Key
			}
		}
		return "<none>"
	}
	for _, c := range []struct{ name, src, value, key string }{
		{"a.py", "    login, password = 'python@vk.com', 'mlbbmimevm'\n", "mlbbmimevm", "password"},
		{"a.py", "    login, password = 'python@vk.com', 'mlbbmimevm'\n", "python@vk.com", "login"},
		{"a.go", "user, pw := \"admin\", \"Xk9mPq2vLw\"\n", "Xk9mPq2vLw", "pw"},
		{"a.rb", "self.user, self.token = \"bob\", 'Zq8vR2mK9xT4wL7pN3bH6cJ2'\n", "Zq8vR2mK9xT4wL7pN3bH6cJ2", "token"},
	} {
		if k := keyOf(c.name, c.src, c.value); k != c.key {
			t.Errorf("%q: %q under key %q, want %q", c.src, c.value, k, c.key)
		}
	}
	// a call on the right: no pairing, the names would be misread
	if k := keyOf("a.py", "user, password = get('x'), 'Xk9mPq2vLw'\n", "Xk9mPq2vLw"); k == "password" {
		t.Errorf("paired across a call")
	}
}
