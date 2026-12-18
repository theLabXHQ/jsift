package detect

// Service addresses for core/verify/selfhosted_table.go: an https or http
// URL near the product's name or an address-like key (the check itself is
// always made over https).
var _ = func() bool {
	addr := `https?://([A-Za-z0-9][A-Za-z0-9.-]{0,252}(?::[0-9]{2,5})?)`
	near := func(ws ...string) []string {
		return append(ws, "_addr", "_url", "_host", "base_url", "baseurl", "endpoint", "server")
	}
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"vault-token", near("vault"), addr},
		{"vault-token-short", near("vault"), addr},
		{"artifactory-token", near("artifactory", "jfrog"), addr},
		{"artifactoryreferencetoken-key", near("artifactory", "jfrog"), addr},
		{"dependency-track-api-key", near("dependency", "dtrack"), addr},
		{"gitea-access-token", near("gitea"), addr},
		{"grafana-token", near("grafana"), addr},
		{"grafana-legacy-api-key", near("grafana"), addr},
		{"jiratoken-key", near("jira"), addr},
		{"matrix-access-token", near("matrix", "homeserver"), addr},
		{"mattermost-access-token", near("mattermost"), addr},
		{"okta-access-token", near("okta", "issuer"), addr},
		{"openshift-user-token", near("openshift", "cluster", "api"), addr},
		{"portainer-access-token", near("portainer"), addr},
		{"portainertoken-key", near("portainer"), addr},
		{"sonarqube-token", near("sonar"), addr},
		{"teamcity-access-token", near("teamcity"), addr},
		{"truenas-api-key-websocket", near("truenas"), addr},
		{"unleash-api-token", near("unleash"), addr},
		{"unleash-personal-token", near("unleash"), addr},
		{"elastic-service-token", near("elastic", "elasticsearch"), addr},
		{"thingsboard-access-token", near("thingsboard"), addr},
		{"supabase-secret-key", nil, `\b([a-z]{20})\.supabase\.co\b`},
	}...)
	return true
}()
