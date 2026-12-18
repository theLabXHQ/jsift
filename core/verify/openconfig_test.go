package verify

import "testing"

func TestFirebaseRequest(t *testing.T) {
	v, _ := For("firebase-database")
	if v == nil {
		t.Fatal("no firebase verifier")
	}
	cases := map[string]string{
		"acme-shop-7f3a1.firebaseio.com":                                     "https://acme-shop-7f3a1.firebaseio.com/.json?shallow=true",
		"https://acme-7f3a1-default-rtdb.europe-west1.firebasedatabase.app/": "https://acme-7f3a1-default-rtdb.europe-west1.firebasedatabase.app/.json?shallow=true",
		"acme-7f3a1.appspot.com":                                             "https://firebasestorage.googleapis.com/v0/b/acme-7f3a1.appspot.com/o?maxResults=1",
		"acme-7f3a1.firebasestorage.app":                                     "https://firebasestorage.googleapis.com/v0/b/acme-7f3a1.firebasestorage.app/o?maxResults=1",
	}
	for in, want := range cases {
		r, err := v.Build(Input{Secret: in})
		if err != nil || r.URL != want || r.Method != "GET" {
			t.Errorf("%s: %+v %v, want %s", in, r, err, want)
			continue
		}
		if err := v.Allowed(r, ""); err != nil {
			t.Errorf("%s: not allowed: %v", in, err)
		}
	}
	for _, bad := range []string{"evil.example.com", "a.firebaseio.com:8443", "x y.firebaseio.com"} {
		if _, err := v.Build(Input{Secret: bad}); err == nil {
			t.Errorf("%s: built a request", bad)
		}
	}
}

func TestFirebaseStatus(t *testing.T) {
	for _, c := range []struct {
		code int
		body string
		want Status
	}{
		{200, `{"users":true,"orders":true}`, Live},
		{200, `null`, Live},
		{200, `{"prefixes":[],"items":[{"name":"a.png"}]}`, Live},
		{401, `{"error":"Permission denied"}`, Unknown},
		{404, ``, Unknown},
	} {
		if got, _ := firebaseStatus(Response{Status: c.code, Body: []byte(c.body)}); got != c.want {
			t.Errorf("%d %s: %s, want %s", c.code, c.body, got, c.want)
		}
	}
}
