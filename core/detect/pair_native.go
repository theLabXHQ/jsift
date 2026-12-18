package detect

// Companion patterns for core/verify/pair_native_table.go.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"confluent-access-token", []string{"confluent"}, `\b([a-zA-Z0-9\+\/]{64})\b`},
		{"confluent-secret-key", []string{"confluent"}, `\b([a-zA-Z0-9\+\/]{64})\b`},
		{"facebook-secret", []string{"facebook"}, `\b([0-9]{15,18})\b`},
		{"mixpanel-api-secret", []string{"mixpanel"}, `\b([a-zA-Z0-9.-]{30,40})\b`},
		{"customerguru-key", []string{"guru"}, `\b([a-z0-9A-Z]{50})\b`},
		{"fmfw-key", []string{"fmfw"}, `\b([a-zA-Z0-9-]{32})\b`},
		{"harvest-key", []string{"harvest"}, `\b([0-9]{4,9})\b`},
		{"keenio-key", []string{"keen"}, `\b([0-9a-z]{24})\b`},
		{"luno-key", []string{"luno"}, `\b([a-z0-9]{13})\b`},
	}...)
	return true
}()
