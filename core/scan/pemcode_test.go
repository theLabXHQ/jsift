package scan

import "testing"

func TestPemFromCode(t *testing.T) {
	code := "-----BEGIN RSA PRIVATE KEY-----\\n\";\n    k += \"MIICXQIBAAKBgQDl\\n\";\n    k += \"WMNW649887VGJiGr\\n\";\n    k += \"-----END RSA PRIVATE KEY-----"
	want := "-----BEGIN RSA PRIVATE KEY-----\\nMIICXQIBAAKBgQDl\\nWMNW649887VGJiGr\\n-----END RSA PRIVATE KEY-----"
	if got := pemFromCode(code); got != want {
		t.Errorf("got %q", got)
	}
	plus := "-----BEGIN PRIVATE KEY-----\\n\" +\n 'MIIEvQIBADAN\\n' +\n 'BgkqhkiG9w0B\\n' +\n '-----END PRIVATE KEY-----"
	if got := pemFromCode(plus); got != "-----BEGIN PRIVATE KEY-----\\nMIIEvQIBADAN\\nBgkqhkiG9w0B\\n-----END PRIVATE KEY-----" {
		t.Errorf("got %q", got)
	}
	// a JSON value and a plain PEM stay as they are
	for _, v := range []string{
		"-----BEGIN PRIVATE KEY-----\\nMIIEvQ+IBAD/AN\\nBgkq\\n-----END PRIVATE KEY-----\\n\", \"client_email\": \"x\"",
		"-----BEGIN PRIVATE KEY-----\nMIIEvQ+IBADAN\nBgkq\n-----END PRIVATE KEY-----",
	} {
		if got := pemFromCode(v); got != v {
			t.Errorf("changed %q to %q", v, got)
		}
	}
}
