package scan

import "testing"

// The prechecks never turn away a line their pattern matches, Unicode
// folds included.
func TestFoldWordsPrecheck(t *testing.T) {
	for _, l := range []string{
		"Key=1", "ſecret: x", "# PaSsWoRd = y", "// api_KEY: 'v'", "AUTH_token => z", "Bearer: q",
		"pwd := 'p'", "credential=1",
	} {
		if commentAssignLine.MatchString(l) && !commentWords.mayHold(l) {
			t.Errorf("comment precheck turned away %q", l)
		}
	}
	for _, l := range []string{"Server=db;Password=x;", "host=h pwd=y user=u", "PASSWD=z;a=b", "ſome=1;pass=2"} {
		if dsnPassword.MatchString(l) && !dsnWords.mayHold(l) {
			t.Errorf("dsn precheck turned away %q", l)
		}
	}
	for _, l := range []string{"var x = 1", "color: red", "margin=0"} {
		if commentWords.mayHold(l) {
			t.Errorf("precheck let %q through", l)
		}
	}
}
