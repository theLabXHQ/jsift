package detect

// Per-account subdomains for core/verify/host_table.go: the label before
// the provider's domain (or the application ID that names the host).
var _ = func() bool {
	label := `\b([a-zA-Z0-9][a-zA-Z0-9-]{0,62})`
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"billomat-key", nil, label + `\.billomat\.net\b`},
		{"clientary-key", nil, label + `\.clientary\.com\b`},
		{"flowflu-key", nil, label + `\.flowlu\.com\b`},
		{"myfreshworks-key", nil, label + `\.myfreshworks\.com\b`},
		{"planviewleankit-key", nil, label + `\.leankit\.com\b`},
		{"repairshopr-key", nil, label + `\.repairshopr\.com\b`},
		{"scalr-api-token", nil, label + `\.scalr\.io\b`},
		{"sendbird-access-token", nil, `(?i)(?:api-|app_?id\W{1,20})([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b`},
		{"shopify-token", nil, label + `\.myshopify\.com\b`},
		{"okta-api-token", nil, label + `\.okta\.com\b`},
		{"freshdesk-key", nil, label + `\.freshdesk\.com\b`},
		{"databricks-token", nil, `\b(dbc-[a-z0-9-]{4,40})\.cloud\.databricks\.com\b`},
		{"invoiceocean-key", nil, label + `\.invoiceocean\.com\b`},
		{"loggly-key", nil, label + `\.loggly\.com\b`},
		{"liveagent-key", nil, label + `\.ladesk\.com\b`},
		{"algolia-key", []string{"algolia", "app_id", "appid", "application_id", "applicationid"}, `\b([A-Z0-9]{10})\b`},
		{"algoliaadminkey-key", []string{"algolia", "app_id", "appid", "application_id", "applicationid"}, `\b([A-Z0-9]{10})\b`},
	}...)
	return true
}()
