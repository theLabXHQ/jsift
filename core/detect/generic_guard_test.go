package detect

import "testing"

func TestPropertyPath(t *testing.T) {
	for v, want := range map[string]bool{
		"body.0.body.body.4.argument.callee": true,
		"body.1.body.body.0.expression.left": true,
		"a.b.c.d":                            false, // no index
		"0.1.2.3":                            false, // no word
		"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2ln.x9": false, // mixed segments
		"body..0.body":                           false,
		"ABCDEFGH.12345678.ijklmnop.87654321-ab": false,
		"live.sk.4eC39HqLyjWDarjtT1zdp7dc.end":   false,
	} {
		if got := propertyPath(v); got != want {
			t.Errorf("propertyPath(%q) = %v, want %v", v, got, want)
		}
	}
}

func TestMinifiedNameIsNotAPasswordName(t *testing.T) {
	for name, want := range map[string]bool{
		"pW": false, "aPw": false, "pw": true, "PW": true, "Pw": true, "pwd": true, "password": true,
	} {
		if got := passwordName(name); got != want {
			t.Errorf("passwordName(%q) = %v, want %v", name, got, want)
		}
	}
}
