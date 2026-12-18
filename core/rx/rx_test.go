package rx

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestStdlibIsTheDefault(t *testing.T) {
	e, err := Get("stdlib")
	if err != nil {
		t.Fatal(err)
	}
	if e.Name() != "stdlib" {
		t.Errorf("name = %q, want stdlib", e.Name())
	}
	if e.Version() != runtime.Version() {
		t.Errorf("version = %q, want %q", e.Version(), runtime.Version())
	}
	re, err := e.Compile(`(?P<secret>sk-[a-z]{4})`)
	if err != nil {
		t.Fatal(err)
	}
	if got := re.SubexpIndex("secret"); got != 1 {
		t.Errorf("SubexpIndex(secret) = %d, want 1", got)
	}
	ms := re.FindAllStringSubmatchIndex("x sk-abcd y sk-efgh", -1)
	if len(ms) != 2 {
		t.Fatalf("got %d matches, want 2", len(ms))
	}
	if re.String() != `(?P<secret>sk-[a-z]{4})` {
		t.Errorf("String() = %q", re.String())
	}
}

func TestStdlibRejectsBadPattern(t *testing.T) {
	if _, err := (Stdlib{}).Compile("("); err == nil {
		t.Fatal("want an error for an unclosed group")
	}
}

// fake is an engine that refuses one pattern, so the tests can see what
// happens to a pattern an engine cannot take.
type fake struct{ refuse string }

func (fake) Name() string    { return "fake" }
func (fake) Version() string { return "fake-1" }

func (f fake) Compile(pattern string) (Regexp, error) {
	if pattern == f.refuse {
		return nil, errors.New("unsupported construct")
	}
	return (Stdlib{}).Compile(pattern)
}

func TestRegisterAndNames(t *testing.T) {
	Register(fake{})
	t.Cleanup(func() {
		mu.Lock()
		delete(engines, "fake")
		mu.Unlock()
	})
	e, err := Get("fake")
	if err != nil {
		t.Fatal(err)
	}
	if e.Version() != "fake-1" {
		t.Errorf("version = %q", e.Version())
	}
	ns := Names()
	if len(ns) == 0 || ns[0] != "stdlib" {
		t.Errorf("Names() = %v, want stdlib first", ns)
	}
	var found bool
	for _, n := range ns {
		if n == "fake" {
			found = true
		}
	}
	if !found {
		t.Errorf("Names() = %v, want it to list fake", ns)
	}
}

func TestGetUnknownNamesTheOnesItHas(t *testing.T) {
	_, err := Get("hyperscan")
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "stdlib") {
		t.Errorf("error %q does not say which engines there are", err)
	}
}

func TestStdlibCannotBeReplaced(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("want a panic when an engine calls itself stdlib")
		}
	}()
	Register(shadow{})
}

type shadow struct{ Stdlib }

func (shadow) Version() string { return "not-go" }

func TestRegisterRejectsNoName(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("want a panic for an engine with no name")
		}
	}()
	Register(nameless{})
}

type nameless struct{ Stdlib }

func (nameless) Name() string { return "" }
