package scan

import (
	"strings"
	"testing"
)

// Form text is not a finding: a validation message on a password field,
// an input's placeholder address, a URL on the reserved .invalid domain,
// and punctuation-only data between Huawei cipher markers.
func TestFormTextIsNotAFinding(t *testing.T) {
	huaweiLike := "%$%$" + strings.Repeat("&(+(&&C($'$'%%$%%$$(%'%$$E$+&%%K", 20) + "%$%$"
	for _, js := range []string{
		`const o6=_p({email:yr().trim().email("To'g'ri email yozing"),password:yr().min(1,"Parolni kiriting")});`,
		`const A6=_p({password:yr().min(8,"Parol kamida 8 belgi").regex(/[0-9]/,"Kamida 1 ta raqam")});`,
		`o.jsx(zn,{type:"email",placeholder:"siz@example.uz",error:p.email})`,
		`const u=new URL(e||"https://placeholder.invalid/api/v1/x");`,
		`var t="` + strings.ReplaceAll(huaweiLike, `"`, `'`) + `";`,
		`e.push({"Enter password":"Parolni kirgizing","Repeat password":"Parolni qayta kiriting"})`,
		`const codes={PW:"680",PWfmt:{PW:"$1 $2"}};`,
		`const u=new URL(t,"https://dummy.dummy");`,
		`j.src='https://www.googletagmanager.com/gtm.js?id='+i+'&gtm_auth=GI0g9O-54_SitcgmxQKxlA&gtm_preview=env-2';`,
	} {
		r := Scan([]byte(js), "a.js", Options{Intel: true, KeepDropped: true})
		for _, f := range append(r.Findings, r.Dropped...) {
			t.Errorf("%.60s: reported %s %q (dropped %q)", js, f.Detector, f.Secret, f.Dropped)
		}
	}
	// a real password under the same names is still found
	r := Scan([]byte(`const cfg={password:"Tr0ub4dor-horse-91x"};`), "a.js", Options{})
	if len(r.Findings) == 0 {
		t.Error("password literal no longer found")
	}
}

// Vercel's deployment, project and integration client IDs are named by
// their own detector or are identifiers: not an unknown-format token.
func TestVercelIDsAreNotUnknownTokens(t *testing.T) {
	js := `self.__next_f.push([1,"dpl_13kH1cyUxKztznkisnuhbXj4H8Xm"]);const projectIds=["prj_nrJxw7BdBCiGredEziCb9q67mBXI"];const c="oac_VqOgBHqhEoFTPzGkPd7L0iH6";`
	r := Scan([]byte(js), "a.js", Options{Intel: true, KeepDropped: true})
	for _, f := range append(r.Findings, r.Dropped...) {
		if f.Detector == "prefixed-token" {
			t.Errorf("prefixed-token reported %q", f.Secret)
		}
	}
}
