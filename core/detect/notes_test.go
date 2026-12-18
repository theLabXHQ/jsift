package detect

import "testing"

// Every built-in detector says what its value grants: the note is the
// part of a finding that tells the reader why it matters.
func TestEveryDetectorHasANote(t *testing.T) {
	for _, d := range All() {
		if d.CheckNote == "" {
			t.Errorf("%s: no CheckNote (add one to detectorNotes)", d.ID)
		}
	}
	for id := range detectorNotes {
		if ByID(id) == nil {
			t.Errorf("detectorNotes has %s, which is not a detector", id)
		}
	}
}
