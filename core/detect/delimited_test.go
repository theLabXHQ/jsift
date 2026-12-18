package detect

import (
	"reflect"
	"strings"
	"testing"
)

// A delimited pattern consumes the byte after its secret, which left the
// second of two tokens one delimiter apart without a delimiter of its
// own. Every such detector must find both, and still find neither when
// the tokens are glued to a letter.
func TestDelimitedFindsAdjacentTokens(t *testing.T) {
	n := 0
	for _, d := range All() {
		if d.Pattern == nil || d.Strict || d.Match != nil || !strings.HasPrefix(d.Pattern.String(), "(?:^|[^") || len(d.Examples) == 0 {
			continue
		}
		v := d.Examples[0].Want
		if len(d.RunGated(&Input{Value: v})) != 1 {
			continue
		}
		n++
		for _, sep := range []string{",", " ", ";"} {
			if got := len(d.RunGated(&Input{Value: v + sep + v})); got != 2 {
				t.Errorf("%s: %q between two tokens gave %d matches, want 2", d.ID, sep, got)
			}
		}
		if got := len(d.RunGated(&Input{Value: "a" + v})); got != len(spansOf(d.Pattern.Get(), "a"+v)) {
			t.Errorf("%s: a token glued to a letter is read differently than before", d.ID)
		}
	}
	if n < 150 {
		t.Fatalf("only %d delimited detectors tested", n)
	}
}

// The literal-led path must give the spans the pattern gives, on the
// shapes that trip a delimiter: glued tokens, a token at either end, two
// in a row, a token whose literal repeats inside a longer word.
func TestDelimitedFastMatchesPattern(t *testing.T) {
	n := 0
	for _, d := range All() {
		if d.Pattern == nil || len(d.Examples) == 0 {
			continue
		}
		info := reInfoFor(d.Pattern.Get())
		if info.fast == nil {
			continue
		}
		n++
		v := d.Examples[0].Want
		head := info.fast.head
		if head == "" { // several openings: the one the example has
			head = info.fast.heads[0]
			for _, h := range info.fast.heads {
				if strings.HasPrefix(v, h) {
					head = h
				}
			}
		}
		if !strings.HasPrefix(v, head) {
			t.Errorf("%s: example %q opens with none of %q %q", d.ID, v, info.fast.head, info.fast.heads)
			continue
		}
		for _, s := range []string{v, "a" + v, v + "a", " " + v + " ", v + "," + v, v + v, "x" + head + " " + v, "(" + v + ")\n" + v, head + head + v[len(head):]} {
			want := delimitedSpans(d.Pattern.Get(), s, info.lead)
			got := info.fast.spans(s, info.lead)
			if !reflect.DeepEqual(want, got) {
				t.Errorf("%s on %q: pattern %v, fast %v", d.ID, s, want, got)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d detectors have the fast path", n)
	}
}
