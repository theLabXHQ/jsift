package detect

import (
	"math/rand"
	"strings"
	"testing"
)

// bannedIn answers as the loop over bannedKeyWords it replaced.
func TestBannedInMatchesLoop(t *testing.T) {
	loop := func(k string, words []string, strong bool) bool {
		for _, b := range bannedKeyWords {
			if hasBannedWord(k, words, b) && !(strong && bannedOverridable[b]) {
				return true
			}
		}
		return false
	}
	parts := []string{"api", "Key", "token", "Type", "_", "-", ".", "s", "S", "url", "Path", "public", "secret", "Id", "2", "storage", "count"}
	for _, b := range bannedKeyWords {
		parts = append(parts, b, strings.ToUpper(b[:1])+b[1:], b+"s", b[:len(b)/2], b[len(b)/2:])
	}
	r := rand.New(rand.NewSource(7))
	for it := 0; it < 200000; it++ {
		var sb strings.Builder
		for n := 1 + r.Intn(5); n > 0; n-- {
			sb.WriteString(parts[r.Intn(len(parts))])
		}
		key := sb.String()
		k, words := strings.ToLower(key), splitKeyWords(key)
		for _, strong := range []bool{false, true} {
			if got, want := bannedIn(k, words, strong), loop(k, words, strong); got != want {
				t.Fatalf("%q strong=%v: %v, want %v (words %q)", key, strong, got, want, words)
			}
		}
	}
}

// The reference matcher bannedIn is checked against.
// hasBannedWord matches a banned word as a whole word of the key (or two
// adjacent words: tokenType = tokentype), not as any substring: "uri" is in
// "security", "author" in "authorization". Words with separators
// (token_type, x-amz-credential) match as substrings.
func hasBannedWord(lowKey string, words []string, b string) bool {
	if strings.ContainsAny(b, "_-") {
		return strings.Contains(lowKey, b)
	}
	// compared in place: building b+"s" and w+next for each of the
	// banned words made this the costliest part of judging a key name
	for i, w := range words {
		if w == b || (len(w) == len(b)+1 && w[len(b)] == 's' && w[:len(b)] == b) {
			return true
		}
		if i+1 < len(words) {
			next := words[i+1]
			if len(w)+len(next) == len(b) && b[:len(w)] == w && b[len(w):] == next {
				return true
			}
		}
	}
	return false
}
