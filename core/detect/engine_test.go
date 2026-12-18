package detect

import (
	"errors"
	"regexp"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/rx"
)

// counting wraps Go's engine and counts what it is asked to match, so a
// test can tell which engine a scan actually ran on.
type counting struct {
	name   string
	refuse string // a pattern this engine cannot compile
	runs   *int
}

func (c counting) Name() string    { return c.name }
func (c counting) Version() string { return c.name + "-1" }

func (c counting) Compile(pattern string) (rx.Regexp, error) {
	if c.refuse != "" && pattern == c.refuse {
		return nil, errors.New("unsupported construct")
	}
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return countingRe{re, c.runs}, nil
}

type countingRe struct {
	*regexp.Regexp
	runs *int
}

func (c countingRe) FindAllStringSubmatchIndex(s string, n int) [][]int {
	*c.runs++
	return c.Regexp.FindAllStringSubmatchIndex(s, n)
}

// testDetector registers a detector for one test and takes it away again.
func testDetector(t *testing.T, id, pattern string) *Detector {
	t.Helper()
	d := &Detector{
		ID: id, Name: id, Kind: Secret,
		Keywords: []string{"tok"},
		Pattern:  Lazy(pattern),
	}
	Register(d)
	t.Cleanup(func() {
		Unregister(id)
		SetEngine(nil)
	})
	return d
}

func TestEngineDefaultsToStdlib(t *testing.T) {
	if EngineName() != "stdlib" {
		t.Errorf("EngineName() = %q, want stdlib", EngineName())
	}
	if EngineVersion() == "" {
		t.Error("EngineVersion() is empty")
	}
}

func TestSetEngineMatchesWithIt(t *testing.T) {
	d := testDetector(t, "rx-test-ok", `tok_(?P<secret>[a-z0-9]{8})`)
	runs := 0
	if err := SetEngine(counting{name: "counted", runs: &runs}); err != nil {
		t.Fatal(err)
	}
	if EngineName() != "counted" || EngineVersion() != "counted-1" {
		t.Errorf("engine = %q %q, want counted counted-1", EngineName(), EngineVersion())
	}
	spans := d.Run(&Input{Value: `tok_abcd1234`})
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1", len(spans))
	}
	if spans[0].Secret != "abcd1234" {
		t.Errorf("span secret = %q, want the named group", spans[0].Secret)
	}
	if runs == 0 {
		t.Error("the chosen engine was never asked to match")
	}
	// Back to Go's engine, and the chosen one is not asked again.
	if err := SetEngine(nil); err != nil {
		t.Fatal(err)
	}
	was := runs
	d.Run(&Input{Value: `tok_abcd1234`})
	if runs != was {
		t.Error("the old engine still matched after it was unset")
	}
	if EngineName() != "stdlib" {
		t.Errorf("EngineName() = %q, want stdlib", EngineName())
	}
}

func TestSetEngineRefusedWhenAPatternDoesNotCompile(t *testing.T) {
	pat := `tok_(?P<secret>[a-z0-9]{8})`
	testDetector(t, "rx-test-refused", pat)
	runs := 0
	err := SetEngine(counting{name: "picky", refuse: pat, runs: &runs})
	if err == nil {
		t.Fatal("want an error naming the pattern the engine cannot compile")
	}
	if !strings.Contains(err.Error(), "rx-test-refused") {
		t.Errorf("error %q does not name the detector", err)
	}
	if EngineName() != "stdlib" {
		t.Errorf("a refused engine was installed anyway: %q", EngineName())
	}
}

func TestLateDetectorFallsBackAndSaysSo(t *testing.T) {
	// The engine is chosen first; the detector a rule file adds afterwards
	// carries a pattern this engine cannot take.
	late := `tok_(?P<secret>[A-Z0-9]{10})`
	runs := 0
	if err := SetEngine(counting{name: "late", refuse: late, runs: &runs}); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { SetEngine(nil) })
	d := testDetector(t, "rx-test-late", late)
	spans := d.Run(&Input{Value: `tok_ABCD123456`})
	if len(spans) != 1 {
		t.Fatalf("got %d spans, want 1: the fallback must still find it", len(spans))
	}
	fb := Fallbacks()
	if fb[late] == "" {
		t.Fatalf("Fallbacks() = %v, want the refused pattern with a reason", fb)
	}
	// And the decision is remembered rather than retried on every value.
	d.Run(&Input{Value: `tok_ABCD123456`})
	if len(Fallbacks()) != 1 {
		t.Errorf("Fallbacks() = %v, want one entry", Fallbacks())
	}
}

func TestFallbacksEmptyOnStdlib(t *testing.T) {
	SetEngine(nil)
	if fb := Fallbacks(); fb != nil {
		t.Errorf("Fallbacks() = %v, want nil on Go's own engine", fb)
	}
}
