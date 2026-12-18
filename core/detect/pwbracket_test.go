package detect

import "testing"

// A bracket inside a password is a symbol like any other; only brackets
// in the shape of code keep a value out.
func TestPasswordWithBrackets(t *testing.T) {
	for _, v := range []string{"zqhnOmkgts(!)Chtiptcb", "u]2DmhB}aN*z", "Naual#3GQ]zR3q=ZOUO}", "Vvlds#5RE]wW9f=BGPT}"} {
		if !passwordLike(v) {
			t.Errorf("%q: want a password", v)
		}
	}
	for _, v := range []string{
		"getPassword()", "sEcReT;)", "user.password(x)", "readPw(args, 1)", "args[0]", "form['pw']",
		"{password}", "{0}abcDEF1", "(optional)", "[REDACTED]", "{Secret123}",
		"x => y1Z", "a1::B(c)", "Pass(1)", "abc(def)gh", "ABC[DEF]GH",
	} {
		if passwordLike(v) {
			t.Errorf("%q: code, not a password", v)
		}
	}
}

func TestPasswordCutCode(t *testing.T) {
	for _, v := range []string{"forms.CharField(label=", "Option[String", "System.getenv(", "(uint8_t*",
		"parts[-2]", "fullUser[i+1:]", "keyValues[1", "rs.getString(1", "typing.Callable[[", "Netrc.read[uri.hostname]", "isset($editForm["} {
		if passwordLike(v) {
			t.Errorf("%q: cut code, not a password", v)
		}
	}
}
