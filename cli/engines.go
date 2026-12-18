package cli

import (
	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/rules"
	"github.com/theLabXHQ/jsift/core/rx"
)

// SetRegexpEngine selects the engine named on the command line. It is
// called after the --rules files are loaded, so that an engine is accepted
// only if it can compile every pattern this run will use.
func SetRegexpEngine(name string) error {
	if name == "" {
		name = "stdlib"
	}
	e, err := rx.Get(name)
	if err != nil {
		return err
	}
	return detect.SetEngine(e)
}

// RulesHash is the hash of the detectors this process has registered.
func RulesHash() string { return rules.Hash() }

// RegexpEngine is the engine a scan would match with, as "name version".
func RegexpEngine() string { return detect.EngineName() + " " + detect.EngineVersion() }

// RegexpFallbacks names the detectors whose patterns the chosen engine
// could not compile and which Go's engine matched instead, with the
// engine's reason. It is empty unless a detector was registered after the
// engine was chosen, since SetRegexpEngine refuses an engine that cannot
// take the patterns already registered.
func RegexpFallbacks() map[string]string {
	fb := detect.Fallbacks()
	if len(fb) == 0 {
		return nil
	}
	out := make(map[string]string, len(fb))
	for _, d := range detect.All() {
		if d.Pattern == nil {
			continue
		}
		if why, ok := fb[d.Pattern.String()]; ok {
			out[d.ID] = why
		}
	}
	return out
}
