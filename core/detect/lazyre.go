package detect

import (
	"regexp"
	"sync"
)

// Re is a detector's pattern, compiled the first time a string reaches
// it. Two thousand patterns compiled at start-up cost a quarter of a
// second before the first file is read; a scan of a few files needs a
// handful of them, since the keyword gate wakes most detectors never.
// String gives the source without compiling.
type Re struct {
	src  string
	once sync.Once
	re   *regexp.Regexp
}

// Lazy returns a pattern compiled on first use. A source that does not
// compile panics there, as regexp.MustCompile would at start-up; the
// test suite compiles every registered pattern so none ships broken.
func Lazy(src string) *Re { return &Re{src: src} }

// Compiled wraps a pattern that is already compiled (shared with other
// code).
func Compiled(re *regexp.Regexp) *Re {
	r := &Re{src: re.String(), re: re}
	r.once.Do(func() {})
	return r
}

// Get returns the compiled pattern.
func (r *Re) Get() *regexp.Regexp {
	r.once.Do(func() { r.re = regexp.MustCompile(r.src) })
	return r.re
}

// String returns the pattern's source.
func (r *Re) String() string { return r.src }

// lazyBoundary is boundary() for a detector's own pattern.
func lazyBoundary(core string) *Re {
	return Lazy(`(?:^|[^A-Za-z0-9_\-])(?P<secret>` + core + `)(?:$|[^A-Za-z0-9_\-])`)
}
