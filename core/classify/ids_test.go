package classify

import (
	"testing"

	"github.com/theLabXHQ/jsift/core/detect"
)

// TestNamedIDsExist keeps the IDs classify names in step with the detectors:
// a renamed detector must not silently lose its rule here.
func TestNamedIDsExist(t *testing.T) {
	known := map[string]bool{"jwk-private-key": true} // core/scan object detector
	for _, d := range detect.All() {
		known[d.ID] = true
	}
	named := []string{"twitter-bearer-token", "generic-secret"}
	for id := range binaryIDs {
		named = append(named, id)
	}
	for id := range testModeSecret {
		named = append(named, id)
	}
	for id := range families {
		named = append(named, id)
	}
	for _, id := range named {
		if !known[id] {
			t.Errorf("classify names detector %q, which does not exist", id)
		}
	}
}
