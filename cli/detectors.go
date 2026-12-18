package cli

import (
	"fmt"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
)

// SelectDetectors resolves --detectors and --exclude-detectors to the set
// a run uses. Nil means "every detector", which is the fast path.
func SelectDetectors(only, exclude string) ([]*detect.Detector, error) {
	if only == "" && exclude == "" {
		return nil, nil
	}
	all := detect.All()
	known := map[string]bool{}
	for _, d := range all {
		known[d.ID] = true
	}
	want, skip := map[string]bool{}, map[string]bool{}
	for _, set := range []struct {
		list string
		into map[string]bool
	}{{only, want}, {exclude, skip}} {
		for _, id := range splitIDs(set.list) {
			if !known[id] {
				return nil, fmt.Errorf("unknown detector %q (see --list-detectors)", id)
			}
			set.into[id] = true
		}
	}
	var out []*detect.Detector
	for _, d := range all {
		if (len(want) == 0 || want[d.ID]) && !skip[d.ID] {
			out = append(out, d)
		}
	}
	return out, nil
}

// splitIDs splits a comma-separated list and trims each entry.
func splitIDs(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
