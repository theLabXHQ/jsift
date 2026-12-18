package detect

// Companion values for the two-part checks of core/verify/simple3.go.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"datadogtoken-app-key", []string{"datadog", "dd_api", "dd-api", "ddapi"}, `\b([a-f0-9]{32})\b`},
		{"langfuse-secret-key", nil, `\b(pk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`},
		{"twitter-api-key", []string{"secret"}, `\b([A-Za-z0-9]{50})\b`},
		{"twitter-api-secret", []string{"consumer_key", "consumerkey", "api_key", "apikey", "twitter_key", "client_id"}, `\b([A-Za-z0-9]{25})\b`},
		{"spotify-client-secret", []string{"client_id", "clientid", "client-id", "spotify"}, `\b([a-f0-9]{32})\b`},
	}...)
	return true
}()
