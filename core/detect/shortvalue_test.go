package detect

import "testing"

// A short value is read only under a name that is a credential by itself,
// and only when it is opaque: a word written in leetspeak, a date and a
// patterned run are what a fixture carries.
func TestShortCredentialValue(t *testing.T) {
	cases := []struct {
		key, val string
		want     bool
	}{
		{"CLOUDFLARE_DNS_API_TOKEN", "467607fdacec", true},
		{"authCode", "b18dc90098", true},
		{"expectedClientSecret", "0C61707A2A04", true},
		{"password", "hunter9zqx", true},
		{"token", "n3wt0k3n", false},       // a word in leetspeak
		{"api_token", "2024-01-01", false}, // a date
		{"client_secret", "aaaaaaaaaa", false},
		{"authToken", "disabled", false}, // a word
		{"accountId", "467607fdacec", false},
		{"passwordLabel", "467607fdacec", false},
		{"description", "467607fdacec", false},
		{"width", "467607fdacec", false}, // the name says nothing
		{"api_token", "12345678", false}, // a short number
		{"api_token", "193847561028", true},
		{"api_token", "123456789012", false},  // a counting run
		{"secret", "abcdefgh", false},         // an alphabet run
		{"api_token", "scram-sha-256", false}, // an algorithm name
		{"api_token", "etcd-cluster-01", false},
		{"api_token", "0x2000741e", false}, // a number literal
		{"api_token", "s3krit-password", false},
	}
	for _, c := range cases {
		in := Input{Value: c.val, Key: c.key}
		got := len(shortCredentialValue(in)) > 0
		if got != c.want {
			t.Errorf("%s = %q: got %v, want %v", c.key, c.val, got, c.want)
		}
	}
}

// A nonce or a salt written into the source is a finding, and a setting
// that happens to be called one is not.
func TestReplayConstant(t *testing.T) {
	cases := []struct {
		key, val string
		want     bool
	}{
		{"nonce", fake(921, 24, aB62), true},
		{"oauth_nonce", fake(924, 20, aHex), true},
		{"cnonce", fake(925, 16, aHex), true},
		{"password_salt", fake(922, 16, aHex), true},
		{"nonce", "strict-dynamic", false},
		{"salt_length", "16", false},
		{"nonce", "none", false},
		{"nonceLength", fake(921, 24, aB62), false},
		{"salt", "defaultValue", false},
	}
	for _, c := range cases {
		in := Input{Value: c.val, Key: c.key}
		got := len(replayConstant(in)) > 0
		if got != c.want {
			t.Errorf("%s = %q: got %v, want %v", c.key, c.val, got, c.want)
		}
	}
}

// A name ending in Key is the common case for this detector, so the
// password sink's own list of UI words - which ends in key$ - must not be
// reused as its filter. A random word in every part of a snake-cased
// value is a generated value, not a name.
func TestShortValueKeyNames(t *testing.T) {
	want := map[string]string{
		"consumer_key":  "hyumrtrl_qzy",
		"consumerKey":   "b18dc90098",
		"privateKey":    "467607fdacec",
		"apiKey":        "x7Kq2Lm9Pz",
		"client_secret": "4f8a2b9c1d",
	}
	for key, v := range want {
		if got := shortCredentialValue(Input{Key: key, Value: v, Path: key}); len(got) != 1 {
			t.Errorf("%s = %q: want a finding, got %d", key, v, len(got))
		}
	}
	none := map[string]string{
		"PrivateKey":      "ffdhe2048-1", // a named Diffie-Hellman group
		"privateKey":      "secp256k1",   // a curve
		"keyLabel":        "b18dc90098",
		"password_length": "12345678",
		"key_name":        "b18dc90098",
		"salt_key":        "b18dc90098",
		"apiKeyRegex":     "b18dc90098",
		"consumer_key":    "scram-sha-256",
	}
	for key, v := range none {
		if got := shortCredentialValue(Input{Key: key, Value: v, Path: key}); len(got) != 0 {
			t.Errorf("%s = %q: want no finding, got %d", key, v, len(got))
		}
	}
}
