package detect

import "testing"

// A generated password written in a name's shape is a password: letters
// joined by - or _ used to be refused everywhere as the shape of a name,
// so a value like seh-pzhzujok was reported nowhere at all, not even with
// a reason.
func TestKebabRandomIsAPassword(t *testing.T) {
	d := ByID("hardcoded-password")
	if d == nil {
		t.Fatal("hardcoded-password: not registered")
	}
	for _, v := range []string{
		"seh-pzhzujok", "gug_xiqbinou", "kefl_tpdzuy", "cg-blcp",
		"chlz-qprcfvgu", "jame-slkmjzyy", "hmxk_rmhsnnbd", "avy_tcfkongh",
	} {
		spans := d.RunGated(&Input{Value: v, Key: "password"})
		if len(spans) == 0 {
			t.Errorf("%q: reported nowhere", v)
			continue
		}
		if spans[0].Dropped != "" {
			t.Errorf("%q: dropped (%s), want a finding", v, spans[0].Dropped)
		}
	}
}

// A generated key grouped by separators is a secret under any credential
// name, not only a password one: the same blindness kept generic-secret
// from reading CONSTELLIX_API_KEY=rklqjnqw-khrc-kdot-monl-jaejcjlgvhjw.
func TestKebabRandomIsAToken(t *testing.T) {
	d := ByID("generic-secret")
	if d == nil {
		t.Fatal("generic-secret: not registered")
	}
	for _, v := range []string{
		"rklqjnqw-khrc-kdot-monl-jaejcjlgvhjw",
		"kvooctma-ixzs-bckv-vuac-lzekxepnagcg",
		"akab-fzfwtwqjahswkztq-uqcbqvurblkirtkq",
		"k-wdtayckjyusoncnpojaqtofbss",
	} {
		if len(d.RunGated(&Input{Value: v, Key: "api_key"})) == 0 {
			t.Errorf("%q: reported nowhere", v)
		}
	}
	for _, v := range []string{
		"application-json-charset-utf", "content-security-policy-report-only",
		"please-change-this-secret-value", "default-token-for-local-testing",
	} {
		for _, sp := range d.RunGated(&Input{Value: v, Key: "api_key"}) {
			if sp.Dropped == "" {
				t.Errorf("%q: reported as a secret", v)
			}
		}
	}
}

// A name is still a name: the words of an identifier, a header or an error
// code are not passwords, whichever separator joins them.
func TestKebabWordsAreNotPasswords(t *testing.T) {
	d := ByID("hardcoded-password")
	for _, v := range []string{
		"reset-password", "content-type", "api-key", "my_secret_password",
		"to-be-replaced", "default-token", "please-change", "single-sign-on",
		"operation-not-allowed", "user-name", "basic-auth", "two-factor",
	} {
		for _, sp := range d.RunGated(&Input{Value: v, Key: "password"}) {
			if sp.Dropped == "" {
				t.Errorf("%q: reported as a password", v)
			}
		}
	}
}

// The test that tells them apart is the one the single-word case already
// used, so a word stays a word and random letters stay random.
func TestKebabRandomSplit(t *testing.T) {
	for _, v := range []string{"seh-pzhzujok", "cg-blcp", "hmxk_rmhsnnbd"} {
		if !kebabRandom(v) {
			t.Errorf("%q: read as a name", v)
		}
		if kebabName(v) {
			t.Errorf("%q: counted as a name", v)
		}
	}
	for _, v := range []string{"reset-password", "api-key", "content-type", "my_secret_password"} {
		if kebabRandom(v) {
			t.Errorf("%q: read as random letters", v)
		}
		if !kebabName(v) {
			t.Errorf("%q: not counted as a name", v)
		}
	}
	for _, v := range []string{"notkebab", "has-digit-9", "Has-Upper", ""} {
		if kebabRandom(v) || kebabName(v) {
			t.Errorf("%q: neither test should take it", v)
		}
	}
}

// A value of upper case only is read in lower case: a base32 secret is as
// random as its lower-case twin, while an upper-case word is still a word.
func TestUpperCaseGibberish(t *testing.T) {
	for _, v := range []string{"LSBSVCMJBRVMQWKVWBFCC", "KTWVMEGKUGWCGQESDVZ", "MZXYNLDHPGXWXQEENVG"} {
		if !gibberish(v) {
			t.Errorf("%q: read as a word", v)
		}
	}
	for _, v := range []string{
		"VERBOSEDEBUGGING", "PASSWORDCHANGED", "CONNECTIONREFUSED",
		"MixedCaseIdentifier", "lowercasewordlike", "AUTHENTICATION",
	} {
		if gibberish(v) {
			t.Errorf("%q: read as random letters", v)
		}
	}
}

// Under a name that is the word for a password and nothing else, a value
// of four or five characters is still the password: the shape tests all
// need six, so these were reported nowhere.
func TestShortPasswordUnderBareName(t *testing.T) {
	real := []string{"yrpn", "sxyb", "ffho", "ghqg", "mwtab", "qyioh", "vprbx", "ehjxw", "tdrob", "g74z", "p00k"}
	for _, v := range real {
		sp := hardcodedPassword(Input{Value: v, Key: "password"})
		if len(sp) == 0 || sp[0].Dropped != "" {
			t.Errorf("%q: want a finding, got %v", v, sp)
		}
	}
	words := []string{"test", "demo", "root", "pass", "none", "null", "user", "self", "info", "admin", "guest", "abcd", "1234", "0000"}
	for _, v := range words {
		sp := hardcodedPassword(Input{Value: v, Key: "password"})
		if len(sp) > 0 && sp[0].Dropped == "" {
			t.Errorf("%q: want no finding (or a dropped one), got %v", v, sp)
		}
	}
	// the name has to be the word itself: a label, a length or a policy
	// field says nothing about the value
	for _, k := range []string{"passwordLabel", "password_length", "passwordPolicy"} {
		if passwordOnlyName(k) {
			t.Errorf("%q: read as a password name", k)
		}
	}
}
