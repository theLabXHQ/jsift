package detect

import (
	"strings"
	"testing"
)

// emailSpans must find what the whole-text regex finds.
func TestEmailSpansMatchRegex(t *testing.T) {
	long := strings.Repeat("a", 70)
	cases := []string{
		"contact: alice@shop.io, bob.smith+x@mail.example.org.",
		"a@b.com.c@d.com",
		long + "@x.com and " + long[:60] + "@y.org",
		"user:pass@host.com/x mail me@acme-corp.co.uk",
		"@@@ x@@y.com z@q.museum",
		strings.Repeat("x@y.zz ", 50),
		"émail ünïcode@bad and ok@good.dev",
	}
	for _, c := range cases {
		var want []string
		for _, sp := range intelSpans(emailRe, 0, realMail)(Input{Value: c}) {
			want = append(want, sp.Secret+"@"+itoa(sp.Start))
		}
		var got []string
		for _, sp := range emailSpans(c) {
			got = append(got, sp.Secret+"@"+itoa(sp.Start))
		}
		if strings.Join(got, "|") != strings.Join(want, "|") {
			t.Errorf("%q:\n got  %v\n want %v", c, got, want)
		}
	}
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
