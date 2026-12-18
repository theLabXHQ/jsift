package detect

// Companion values for jsift's own detectors whose provider check needs a
// second part. An empty keyword list means the companion's format is
// distinctive enough to be found without the provider's name.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"twilio-auth-token", nil, `\b(AC[0-9a-f]{32})\b`},              // the account SID
		{"twilio-api-key", []string{"secret"}, `\b([A-Za-z0-9]{32})\b`}, // the API key's secret
		{"confluent-api-secret", []string{"confluent", "api_key", "apikey", "api-key", "key_id", "keyid"}, `\b([A-Z0-9]{16})\b`},
	}...)
	return true
}()
