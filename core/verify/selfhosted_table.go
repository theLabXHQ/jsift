package verify

// Checks against a self-hosted service whose address is found next to the
// key (VAULT_ADDR, a Jira base URL): usually the target's own server;
// they run with --verify, like every other check. Only an https URL with a
// plain host name and port is built. Endpoints are each product's
// documented "who am I" or read endpoint. Two-part rules apply.
var selfHostedChecks = []simpleCheck{
	{"vault-token", "vault", "https://{pair}/v1/auth/token/lookup-self", []string{"X-Vault-Token", "{secret}"}},
	{"vault-token-short", "vault", "https://{pair}/v1/auth/token/lookup-self", []string{"X-Vault-Token", "{secret}"}},
	{"artifactory-token", "artifactory", "https://{pair}/artifactory/api/repositories?type=local", []string{"X-JFrog-Art-Api", "{secret}"}},
	{"artifactoryreferencetoken-key", "artifactory", "https://{pair}/access/api/v1/tokens/me", []string{"Authorization", "Bearer {secret}"}},
	{"dependency-track-api-key", "dependencytrack", "https://{pair}/api/v1/project?pageSize=1", []string{"X-Api-Key", "{secret}"}},
	{"gitea-access-token", "gitea", "https://{pair}/api/v1/user", []string{"Authorization", "token {secret}"}},
	{"grafana-token", "grafana", "https://{pair}/api/org", []string{"Authorization", "Bearer {secret}"}},
	{"grafana-legacy-api-key", "grafana", "https://{pair}/api/org", []string{"Authorization", "Bearer {secret}"}},
	{"jiratoken-key", "jira", "https://{pair}/rest/api/2/myself", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"matrix-access-token", "matrix", "https://{pair}/_matrix/client/v3/account/whoami", []string{"Authorization", "Bearer {secret}"}},
	{"mattermost-access-token", "mattermost", "https://{pair}/api/v4/users/me", []string{"Authorization", "Bearer {secret}"}},
	{"okta-access-token", "okta", "https://{pair}/oauth2/v1/userinfo", []string{"Authorization", "Bearer {secret}"}},
	{"openshift-user-token", "openshift", "https://{pair}/apis/user.openshift.io/v1/users/~", []string{"Authorization", "Bearer {secret}"}},
	{"portainer-access-token", "portainer", "https://{pair}/api/users/me", []string{"X-API-Key", "{secret}"}},
	{"portainertoken-key", "portainer", "https://{pair}/api/users/me", []string{"X-API-Key", "{secret}"}},
	{"sonarqube-token", "sonarqube", "https://{pair}/api/user_tokens/search", []string{"Authorization", "Basic {b64:{secret}:}"}},
	{"teamcity-access-token", "teamcity", "https://{pair}/app/rest/users/current", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"truenas-api-key-websocket", "truenas", "https://{pair}/api/v2.0/system/info", []string{"Authorization", "Bearer {secret}"}},
	{"unleash-api-token", "unleash", "https://{pair}/api/client/features", []string{"Authorization", "{secret}"}},
	{"unleash-personal-token", "unleash", "https://{pair}/api/admin/user", []string{"Authorization", "{secret}"}},
	{"elastic-service-token", "elastic", "https://{pair}/_security/_authenticate", []string{"Authorization", "Bearer {secret}"}},
	{"thingsboard-access-token", "thingsboard", "https://{pair}/api/v1/{secret}/attributes", []string{}},
	{"supabase-secret-key", "supabase", "https://{pair}.supabase.co/rest/v1/", []string{"apikey", "{secret}", "Authorization", "Bearer {secret}"}},
}

func init() {
	for _, c := range selfHostedChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			v.OptIn, v.OptInClass = true, "hosts"
			v.OptInReason = "the check goes to the host found next to the key, usually the target's own server; jsift --verify runs it"
			Register(v)
		}
	}
}
