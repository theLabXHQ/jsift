package detect

import (
	"slices"
	"strings"
	"testing"
)

// The 16-bit table wakes the same detectors as the automaton it is built
// from, for every keyword, alone and inside text.
func TestGate16MatchesAutomaton(t *testing.T) {
	g := DefaultGate()
	if g.delta16 == nil {
		t.Skip("built-in gate does not fit 15 bits")
	}
	slow := *g
	slow.delta16 = nil // next/fail walk
	h1 := make([]bool, len(g.Dets))
	h2 := make([]bool, len(g.Dets))
	var l1, l2 []int32
	var texts []string
	for _, d := range g.Dets {
		for _, k := range d.Keywords {
			k = strings.ToLower(k)
			texts = append(texts, k, "x"+k+"_9", "const "+k+" = \""+k[:len(k)/2]+"\"")
		}
	}
	texts = append(texts, strings.Join(texts, " "), "", "\xff\x00é")
	for _, s := range texts {
		l1 = g.EligibleList(s, h1, l1[:0])
		l2 = slow.EligibleList(s, h2, l2[:0])
		slices.Sort(l1)
		slices.Sort(l2)
		if !slices.Equal(l1, l2) {
			t.Fatalf("%.60q: %v vs %v", s, l1, l2)
		}
		for _, d := range l1 {
			h1[d], h2[d] = false, false
		}
		g.Eligible(s, h1)
		slow.Eligible(s, h2)
		if !slices.Equal(h1, h2) {
			t.Fatalf("%.60q: Eligible differs", s)
		}
		clear(h1)
		clear(h2)
	}
}
