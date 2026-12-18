package textscan

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

// HexRuns finds what the two patterns it replaced found.
func TestHexRunsMatchPatterns(t *testing.T) {
	long := regexp.MustCompile(`\b[0-9A-Fa-f]{32,1000}\b`)
	pairs := regexp.MustCompile(`\b(?:[0-9a-fA-F]{2}){12,}\b`)
	pieces := []string{"0", "a", "F", "9", "e", "g", "G", "z", "_", "-", " ", ".", "\n", "é", "\xff", "=", "x",
		strings.Repeat("ab", 6), strings.Repeat("0f", 12), strings.Repeat("A", 31), strings.Repeat("c", 32),
		strings.Repeat("d", 999), strings.Repeat("e", 1000), strings.Repeat("1", 1001), strings.Repeat("7", 23)}
	r := rand.New(rand.NewSource(11))
	for it := 0; it < 100000; it++ {
		var sb strings.Builder
		for n := r.Intn(8); n > 0; n-- {
			sb.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := sb.String()
		check := func(name string, want [][]int, got [][2]int) {
			if len(want) != len(got) {
				t.Fatalf("%s %.80q: %v, want %v", name, s, got, want)
			}
			for i := range want {
				if want[i][0] != got[i][0] || want[i][1] != got[i][1] {
					t.Fatalf("%s %.80q: %v, want %v", name, s, got, want)
				}
			}
		}
		check("long", long.FindAllStringIndex(s, -1), HexRuns(s, 32, 1000, false, -1))
		check("pairs", pairs.FindAllStringIndex(s, 64), HexRuns(s, 24, len(s), true, 64))
		check("pairs3", pairs.FindAllStringIndex(s, 3), HexRuns(s, 24, len(s), true, 3))
	}
}
