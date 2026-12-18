package scan

import "testing"

func TestDSNFields(t *testing.T) {
	for v, want := range map[string]string{
		"user=app password=syxeqeoqspb host=localhost port=5432":         "syxeqeoqspb",
		"host=db password='a b;c' sslmode=disable":                       "a b;c",
		"Server=db;Database=x;User Id=sa;Password=P@ss;w0rd1;":           "P@ss",
		"Driver={ODBC Driver 18};Server=db;UID=sa;PWD={x;y=z};Encrypt=1": "x;y=z",
	} {
		got := dsnFields(v)
		if len(got) != 1 || got[0].Value != want || v[got[0].Start+1:got[0].End-1] != want {
			t.Errorf("%q: got %+v, want %q", v, got, want)
		}
	}
	if got := dsnFields("no settings here"); len(got) != 0 {
		t.Errorf("got %+v", got)
	}
}
