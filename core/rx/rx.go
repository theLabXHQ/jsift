// Package rx holds the regular-expression engine a scan runs on.
//
// Every detector pattern is written in Go's regexp syntax and matched, by
// default, by Go's own engine: an RE2 implementation, so a match costs time
// linear in the subject and no pattern can be made to backtrack. That
// property is why there is no second engine in the tree, and no new
// dependency: nothing jsift ships would be safer or faster on another one.
//
// What an engine choice is for is everything around that. A program that
// embeds jsift may already link a regexp library (a cgo RE2, Hyperscan, a
// JIT) and want one engine for the whole process; a benchmark may want to
// measure the engine apart from the rest of a scan; and a scan that has to
// be reproduced later is only reproducible if the engine it ran on is named
// in the report. So the engine is an interface, one implementation ships,
// an embedder registers its own, and the name and version of whichever ran
// go into the report beside the rules hash.
package rx

import (
	"fmt"
	"regexp"
	"runtime"
	"sort"
	"sync"
)

// Regexp is what a scan asks of a compiled pattern. *regexp.Regexp
// satisfies it, so Go's engine needs no wrapper.
type Regexp interface {
	// FindAllStringSubmatchIndex returns, for each of the first n
	// non-overlapping matches (all of them when n < 0), the pairs of
	// byte offsets of the whole match and of each capture group, with
	// -1 for a group that did not take part.
	FindAllStringSubmatchIndex(s string, n int) [][]int
	// SubexpIndex returns the number of the group named name, or -1.
	// Detectors name the credential's group "secret".
	SubexpIndex(name string) int
	// String returns the source pattern.
	String() string
}

// Engine compiles patterns. Compile must be safe to call from several
// goroutines at once, and an engine must not change how it matches while a
// scan is running.
type Engine interface {
	// Name is the value of --regexp-engine that selects this engine:
	// lower-case, no spaces.
	Name() string
	// Version identifies the implementation closely enough to tell two
	// scans apart, e.g. "go1.26.4".
	Version() string
	// Compile compiles one pattern written in Go's regexp syntax.
	Compile(pattern string) (Regexp, error)
}

// Stdlib is Go's own engine (package regexp): RE2, linear time, the
// default and the one every detector's examples are tested against.
type Stdlib struct{}

func (Stdlib) Name() string    { return "stdlib" }
func (Stdlib) Version() string { return runtime.Version() }

func (Stdlib) Compile(pattern string) (Regexp, error) {
	re, err := regexp.Compile(pattern)
	if err != nil {
		return nil, err
	}
	return re, nil
}

var (
	mu      sync.RWMutex
	engines = map[string]Engine{"stdlib": Stdlib{}}
)

// Register adds an engine under its own name, replacing one registered
// before under that name. It panics on an empty name, and on "stdlib",
// which is jsift's own and is what every detector is tested against.
func Register(e Engine) {
	name := e.Name()
	if name == "" {
		panic("rx: engine with no name")
	}
	if name == "stdlib" {
		panic("rx: stdlib is jsift's own engine and cannot be replaced")
	}
	mu.Lock()
	defer mu.Unlock()
	engines[name] = e
}

// Get returns the engine called name.
func Get(name string) (Engine, error) {
	mu.RLock()
	defer mu.RUnlock()
	if e, ok := engines[name]; ok {
		return e, nil
	}
	return nil, fmt.Errorf("unknown regexp engine %q (have %v)", name, names())
}

// Names lists the registered engines, stdlib first and the rest sorted.
func Names() []string {
	mu.RLock()
	defer mu.RUnlock()
	return names()
}

func names() []string {
	out := make([]string, 0, len(engines))
	for n := range engines {
		if n != "stdlib" {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return append([]string{"stdlib"}, out...)
}
