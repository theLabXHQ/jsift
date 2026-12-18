package cli

import "testing"

func TestSameSite(t *testing.T) {
	for _, c := range []struct {
		page, src string
		want      bool
	}{
		{"https://javasec.uz/", "https://javasec.uz/app.js", true},
		{"https://javasec.uz/", "https://www.javasec.uz/app.js", true},
		{"https://www.javasec.uz/a", "https://static.javasec.uz/app.js", true},
		{"https://JavaSec.uz./", "https://cdn.javasec.uz:8443/app.js", true},
		{"https://shop.example.co.uk/", "https://cdn.example.co.uk/x.js", true},
		{"https://javasec.uz/", "https://unpkg.com/@babel/standalone@7.29.0/babel.min.js", false},
		{"https://javasec.uz/", "https://javasec.uz.evil.com/x.js", false},
		{"https://a.example.co.uk/", "https://b.other.co.uk/x.js", false},
		{"https://a.github.io/", "https://b.github.io/x.js", false}, // a public suffix: separate sites
		{"http://10.0.0.5/", "http://10.0.0.5:8080/x.js", true},
		{"http://10.0.0.5/", "http://10.0.0.6/x.js", false},
		{"http://localhost/", "http://localhost:3000/x.js", true},
	} {
		if got := sameSite(c.page, c.src); got != c.want {
			t.Errorf("sameSite(%q, %q) = %v, want %v", c.page, c.src, got, c.want)
		}
	}
}
