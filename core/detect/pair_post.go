package detect

// Companion patterns for the two-part POST checks
// (core/verify/post_table.go).
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"artsy-key", []string{"artsy"}, `\b([0-9a-zA-Z]{20})\b`},
		{"faceplusplus-key", []string{"faceplusplus"}, `\b([0-9a-zA-Z_-]{32})\b`},
		{"instamojo-key", []string{"instamojo"}, `\b([0-9a-zA-Z]{128})\b`},
	}...)
	return true
}()
