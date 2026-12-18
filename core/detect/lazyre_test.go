package detect

import "testing"

// Every registered pattern compiles: Lazy defers the check MustCompile
// made at start-up to here.
func TestEveryPatternCompiles(t *testing.T) {
	for _, d := range All() {
		if d.Pattern == nil {
			continue
		}
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("%s: %v", d.ID, r)
				}
			}()
			d.Pattern.Get()
		}()
	}
}
