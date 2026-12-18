package detect

import "testing"

func TestOneAPIKeyStructure(t *testing.T) {
	for v, want := range map[string]bool{
		"sk-hv6xtPbK183j3RR306Fe23B6196b4d919a8e854887F6213d": true,
		"sk-u8jzPde0IgxLd6Gn6b0d549b6f03475a9600A35a099950D8": true,
		"sk-u8jzPde0IgxLd6Gn6b0d549b6f03475a9600a35a099950d8": false, // case pattern broken
		"sk-u8jzPde0IgxLd6Gn6b0d549b6f03575a9600A35a099950D8": false, // no version nibble
		"sk-0123456789abcdef0123456789abcdef0123456789abcdef": false,
	} {
		if got := oneAPIKey(v); got != want {
			t.Errorf("oneAPIKey(%q) = %v, want %v", v, got, want)
		}
	}
}
