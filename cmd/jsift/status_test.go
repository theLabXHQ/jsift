package main

import (
	"bytes"
	"strings"
	"testing"
)

// --status keeps findings by what the provider said. Nothing was
// verified here, so every finding counts as unchecked.
func TestStatusFilter(t *testing.T) {
	all := scoreRun(t)
	if len(all) == 0 {
		t.Fatal("no findings to filter")
	}
	unchecked := scoreRun(t, "--status", "unchecked")
	if len(unchecked) != len(all) {
		t.Errorf("--status unchecked kept %d of %d", len(unchecked), len(all))
	}
	if live := scoreRun(t, "--status", "live"); len(live) != 0 {
		t.Errorf("--status live kept %d findings without --verify", len(live))
	}
	if both := scoreRun(t, "--status", "live,unchecked"); len(both) != len(all) {
		t.Errorf("--status live,unchecked kept %d of %d", len(both), len(all))
	}
}

func TestStatusRejectsAnUnknownValue(t *testing.T) {
	var out, errb bytes.Buffer
	if code := run([]string{"--status", "alive", "."}, strings.NewReader(""), &out, &errb); code != 2 {
		t.Fatalf("exit %d, want 2", code)
	}
	if !strings.Contains(errb.String(), "want live, revoked") {
		t.Errorf("stderr: %s", errb.String())
	}
}
