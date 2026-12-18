package detect

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// The suffix checks answer as the patterns they replace or guard.
func TestKeyEndingsMatchPatterns(t *testing.T) {
	strongRe := regexp.MustCompile(`(?:secret|password|passwd|secret_?key|api_?key|access_?key|private_?key|_token|auth_?token|access_?token|account_?key|encryption_?key|master_?key|shared_?key)$`)
	parts := []string{"", "_", "-", ".", "a", "Z", "9", "s", "x", "my", "Id", "K", "ſ", "é"}
	for _, e := range append(append([]string{}, strongSecretEnds...), lastKeyWordEnds...) {
		parts = append(parts, e, strings.ToUpper(e), strings.ToUpper(e[:1])+e[1:], e[:len(e)/2], e[len(e)/2:])
	}
	// the oracle's own words, apart from the lists under test
	for _, w := range strings.Fields("secret password passwd key api access private token auth account encryption master shared _key _token data bytes octets hex raw buf buffer") {
		parts = append(parts, w, "_"+w, strings.ToUpper(w))
	}
	parts = append(parts, "Key", "KEY", "Keys", "Api", "API", "KeyData", "KEY_HEX", "key-buffer", "Key", "keyſ")
	r := rand.New(rand.NewSource(3))
	for it := 0; it < 300000; it++ {
		var sb strings.Builder
		for n := 1 + r.Intn(4); n > 0; n-- {
			sb.WriteString(parts[r.Intn(len(parts))])
		}
		key := sb.String()
		k := strings.ToLower(key)
		if got, want := strongSecretEnding(k), strongRe.MatchString(k); got != want {
			t.Fatalf("strong %q: %v, want %v", k, got, want)
		}
		if lastKeyWord.MatchString(key) && !mayEndFold(key, lastKeyWordEnds) {
			t.Fatalf("lastKeyWord %q matches but the suffix check turned it away", key)
		}
	}
}

// The parts check never turns away a name passwordWord matches.
func TestPasswordWordParts(t *testing.T) {
	parts := []string{"", "_", "-", ".", "a", "Z", "9", "s", "x", "my", "K", "ſ", "é",
		"pass", "Pass", "PW", "pwd", "pswrd", "psw", "passw", "pin", "PIN", "word", "wd", "wrd", "wod", "pa", "ss", "p",
		"passcode", "passphrase", "secret", "Secret", "master", "key", "Key", "access", "code", "Code", "admin", "user",
		"mysql", "db", "root", "smtp", "service", "api", "secſet", "Key"}
	r := rand.New(rand.NewSource(5))
	for it := 0; it < 300000; it++ {
		var sb strings.Builder
		for n := 1 + r.Intn(4); n > 0; n-- {
			sb.WriteString(parts[r.Intn(len(parts))])
		}
		s := sb.String()
		if passwordWord.MatchString(s) && !mayHoldFold(s, passwordWordParts) {
			t.Fatalf("%q matches passwordWord but the parts check turned it away", s)
		}
	}
}
