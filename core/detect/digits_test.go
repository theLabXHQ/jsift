package detect

import "testing"

func TestDigitSecrets(t *testing.T) {
	for _, c := range []struct {
		key, val string
		found    bool // reported (false: listed with a reason)
	}{
		{"AES_KEY", "5752811392812820", true},
		{"SharedSecret", "6871177155347600117692420408805079788025366373389144960425937769", true},
		{"client_secret", "7986267049372020942351009287762188700968", true},
		{"jwt_secret", "532898267", false},
		{"client_secret", "1234567890123456", false},
		{"api_secret", "1111111111111111", false},
	} {
		sp := generic(Input{Key: c.key, Path: c.key, Value: c.val})
		if len(sp) != 1 {
			t.Errorf("%s=%s: got %d spans, want one (never silent)", c.key, c.val, len(sp))
			continue
		}
		if got := sp[0].Dropped == ""; got != c.found {
			t.Errorf("%s=%s: reported=%v, want %v (%s)", c.key, c.val, got, c.found, sp[0].Dropped)
		}
	}
}
