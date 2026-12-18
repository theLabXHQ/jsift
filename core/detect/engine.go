package detect

import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/theLabXHQ/jsift/core/rx"
)

// The engine a scan matches with. Go's own regexp is the default, and then
// there is nothing to indirect: a detector's Pattern is used as it is. Only
// when another engine is chosen is each pattern compiled a second time, by
// that engine, and the compiled form kept beside the original.
//
// A pattern an engine cannot compile is not silently dropped and not
// silently matched by Go instead: SetEngine compiles every registered
// pattern first and refuses the engine if any fails. A detector registered
// afterwards (a --rules file loaded late) is compiled on first use, and if
// that fails it falls back to Go's engine and is named by Fallbacks.

type altEngine struct {
	e        rx.Engine
	compiled sync.Map // pattern string -> rx.Regexp, or nil for "use Go's"
	fellBack sync.Map // pattern string -> error text
}

var alt atomic.Pointer[altEngine]

// SetEngine makes every pattern-based detector match with e, after
// compiling all of their patterns with it. It returns an error naming the
// patterns e cannot compile, and then leaves the engine as it was. A nil
// engine, or rx.Stdlib, puts the scan back on Go's own engine.
func SetEngine(e rx.Engine) error {
	if e == nil || e.Name() == "stdlib" {
		alt.Store(nil)
		return nil
	}
	a := &altEngine{e: e}
	var bad []string
	for _, d := range All() {
		if d.Pattern == nil {
			continue
		}
		pat := d.Pattern.String()
		if _, ok := a.compiled.Load(pat); ok {
			continue
		}
		r, err := e.Compile(pat)
		if err != nil {
			bad = append(bad, fmt.Sprintf("%s: %v", d.ID, err))
			continue
		}
		a.compiled.Store(pat, r)
	}
	if len(bad) > 0 {
		sort.Strings(bad)
		return fmt.Errorf("regexp engine %q cannot compile %d of this run's patterns:\n  %s",
			e.Name(), len(bad), strings.Join(bad, "\n  "))
	}
	alt.Store(a)
	return nil
}

// EngineName is the name of the engine a scan would match with.
func EngineName() string {
	if a := alt.Load(); a != nil {
		return a.e.Name()
	}
	return rx.Stdlib{}.Name()
}

// EngineVersion is that engine's version.
func EngineVersion() string {
	if a := alt.Load(); a != nil {
		return a.e.Version()
	}
	return rx.Stdlib{}.Version()
}

// Fallbacks lists the detectors whose patterns the chosen engine could not
// compile and which Go's engine matched instead, with the reason. It is
// empty unless a detector was registered after SetEngine.
func Fallbacks() map[string]string {
	a := alt.Load()
	if a == nil {
		return nil
	}
	out := map[string]string{}
	a.fellBack.Range(func(k, v any) bool {
		out[k.(string)] = v.(string)
		return true
	})
	if len(out) == 0 {
		return nil
	}
	return out
}

// pick returns the compiled pattern to match with, or nil for Go's own.
func (a *altEngine) pick(re *regexp.Regexp) rx.Regexp {
	pat := re.String()
	if v, ok := a.compiled.Load(pat); ok {
		if v == nil {
			return nil
		}
		return v.(rx.Regexp)
	}
	r, err := a.e.Compile(pat)
	if err != nil {
		a.compiled.Store(pat, nil)
		a.fellBack.Store(pat, err.Error())
		return nil
	}
	a.compiled.Store(pat, r)
	return r
}
