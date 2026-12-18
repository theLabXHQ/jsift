package textscan

import (
	"math/rand"
	"reflect"
	"strings"
	"testing"
)

// pairMatches returns what pairRe's FindAll returns.
func TestPairMatchesFindAll(t *testing.T) {
	parts := []string{" ", "\n", ",", ";", "/", "{", "(", "[", "|", "&", "?", "=", "-", ":", "'", "\"", ".", "_", "x", "Q", "9",
		"pass", "PASS", "pw", "pwd", "Password", "secret", "token", "api_key", "API-KEY", "access_key", "auth", "pswrd", "passwd",
		"db_", "user", "admin_", "my_app_", "abcdefghijkl_", "abcdefghijklm", "= ", ": ", "\\\"", "getenv(", "new Foo(", "\\'",
		"hunter2", "s3cr3tvalue", "abc", "<", ")", "}", "]", "é", "\u212a", "\u017f", "\t", "parse", "params"}
	r := rand.New(rand.NewSource(13))
	for it := 0; it < 200000; it++ {
		var sb strings.Builder
		for n := r.Intn(14); n > 0; n-- {
			sb.WriteString(parts[r.Intn(len(parts))])
		}
		s := sb.String()
		want := pairRe.FindAllStringSubmatchIndex(s, -1)
		got := pairMatches(s)
		if !reflect.DeepEqual(want, got) {
			t.Fatalf("%q:\n got %v\nwant %v", s, got, want)
		}
	}
}
