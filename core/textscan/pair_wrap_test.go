package textscan

import (
	"strings"
	"testing"
)

func pairValues(text string) []string {
	var out []string
	for _, s := range Pairs(text) {
		out = append(out, s.Value)
	}
	return out
}

func has(vals []string, want string) bool {
	for _, v := range vals {
		if v == want {
			return true
		}
	}
	return false
}

// A credential written through a wrapper call still offers its value: the
// pattern used to read the call's own name as the value, so the real one
// never reached a detector at all.
func TestPairsReadThroughAWrapperCall(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{`password = Some("mwtab"),`, "mwtab"},
		{`password = Option("s3cr3t-door")`, "s3cr3t-door"},
		{`const secretKey = createSecretKey(Buffer.from('5a407ca8f8eb837a535b213e48075d49', 'hex'));`, "5a407ca8f8eb837a535b213e48075d49"},
		{`client_secret = new String("0C61707A2A04ab")`, "0C61707A2A04ab"},
		{`api_token: Base64.decode("Zm9vYmFyYmF6cXV1eA==")`, "Zm9vYmFyYmF6cXV1eA=="},
	} {
		if v := pairValues(c.text); !has(v, c.want) {
			t.Errorf("%s: %q was not offered; got %v", c.text, c.want, v)
		}
	}
}

// A lookup is not a literal: the name of the variable a wrapper reads, and
// a module path, are not credentials.
func TestPairsRefuseALookupThroughAWrapper(t *testing.T) {
	for _, c := range []struct{ text, never string }{
		{`token = getenv("API_TOKEN")`, "API_TOKEN"},
		{`password = require("./pw")`, "./pw"},
		{`secret = os.environ.get("DJANGO_SECRET")`, "DJANGO_SECRET"},
	} {
		if v := pairValues(c.text); has(v, c.never) {
			t.Errorf("%s: offered %q, which names a variable, not a secret", c.text, c.never)
		}
	}
}

// An id:secret value under a credential name is taken apart: a colon in the
// value used to make the whole pair unreadable, so a token written
// "1234567:AAG…" was offered nowhere.
func TestPairsSplitAnIDAndSecret(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{`bot_token = '78298:9690935016fabbbd5387870581aadada'`, "9690935016fabbbd5387870581aadada"},
		{`auth_token: 'nkhkdjjis:hubofxyanbuestfmdfcmmpilacqvnggewmw'`, "hubofxyanbuestfmdfcmmpilacqvnggewmw"},
	} {
		if v := pairValues(c.text); !has(v, c.want) {
			t.Errorf("%s: half %q was not offered; got %v", c.text, c.want, v)
		}
	}
}

// Nothing is split that is not an id and a secret: a URL, a short half, a
// time, a path, or more than one colon.
func TestPairsSplitNothingElse(t *testing.T) {
	for _, text := range []string{
		`token_url = "https://acme.io/token"`,
		`password = "a:b"`,
		`token = "11:22:33"`,
		`secret = "user:/var/run/key"`,
		`password = "admin:pw"`,
	} {
		for _, v := range pairValues(text) {
			if !strings.Contains(v, ":") && len(v) >= 8 {
				t.Errorf("%s: split out %q", text, v)
			}
		}
	}
}

// A call's own argument list is not a value: reading through a wrapper
// reaches the argument names, counts and constants beside the literal.
func TestPairsRefuseACallsArguments(t *testing.T) {
	for _, c := range []struct{ text, never string }{
		{`password = forms.CharField(label='Password', required=True)`, "label="},
		{`secret = models.CharField(max_length=100)`, "max_length=100"},
		{`password = db.Column(db.String(255))`, "255"},
		{`token = Select(Token::SEMICOLON);`, "Token::SEMICOLON"},
		{`pwd = jobj.getString(SNMPSetting.V3_PRIVACYPASSPHRASE, null);`, "SNMPSetting.V3_PRIVACYPASSPHRASE"},
		{`POSTGRES_PASSWORD = getenv("PGPASSWORD", "mfpmtwpv")`, "PGPASSWORD"},
		{`password = getpass.getpass("RSA key password: ")`, "RSA"},
		{`secret = key_generator.generate_key("ActiveStorage")`, "ActiveStorage"},
	} {
		if v := pairValues(c.text); has(v, c.never) {
			t.Errorf("%s: offered %q, which is a call's argument, not a value", c.text, c.never)
		}
	}
}

// The stricter test applies only through a wrapper call: a value written
// straight after the separator is read as before.
func TestPairsKeepAPlainValueThatLooksLikeAConstant(t *testing.T) {
	for _, c := range []struct{ text, want string }{
		{`password = "PGPASSWORD"`, "PGPASSWORD"},
		{`password = new StringCredentialValue("tadkbuloph");`, "tadkbuloph"},
		{`token = String("TVBD2PHMZL7Z5JSWHFIM7PA7XKLJ2")`, "TVBD2PHMZL7Z5JSWHFIM7PA7XKLJ2"},
		{`password: ENC(OT0qGOpXrr1Iog1W+fjOiIDCJdBjHyhy)`, "OT0qGOpXrr1Iog1W+fjOiIDCJdBjHyhy"},
		{`AccessToken token = spy.readAccessToken("eyJhbGciOiJQZjMyNiIsImtpZCI6IjUifQ==.eyJzdWIiOiIxIn0=")`, "eyJhbGciOiJQZjMyNiIsImtpZCI6IjUifQ==.eyJzdWIiOiIxIn0="},
	} {
		if v := pairValues(c.text); !has(v, c.want) {
			t.Errorf("%s: %q was not offered; got %v", c.text, c.want, v)
		}
	}
}

// A value with one character outside the credential alphabet is still a
// credential: the longest run of that alphabet is offered under the same
// name when it is most of what is there.
func TestKeyRunUnderLoudName(t *testing.T) {
	cases := []struct {
		src, want string
	}{
		{`{"privateKey": "{BREGMJDKNDLKDkIAWZxvbfBEgrqi/e5qGcJ/brUCgoPmLEDKdoEbFxkG08"}`,
			"BREGMJDKNDLKDkIAWZxvbfBEgrqi/e5qGcJ/brUCgoPmLEDKdoEbFxkG08"},
	}
	for _, c := range cases {
		found := false
		for _, s := range Extract("x.json", []byte(c.src)) {
			if s.Value == c.want {
				found = true
			}
		}
		if !found {
			t.Errorf("%s: the trimmed run was not offered", c.src)
		}
	}
	// prose under a loud name is not trimmed into a fake key
	for _, s := range Extract("x.json", []byte(`{"secret": "the quick brown fox jumps over the lazy dog again"}`)) {
		if len(s.Chain) > 0 && s.Chain[len(s.Chain)-1] == "trim" {
			t.Errorf("prose was trimmed: %q", s.Value)
		}
	}
}
