package verify

// Checks for the DevOps and self-hosted detectors of
// core/detect/providers_devops.go. Self-hosted products are checked on the
// host found next to the key (the "hosts" class, as selfhosted_table.go);
// each endpoint is the product's documented "who am I" or read endpoint.

var devopsHostChecks = []simpleCheck{
	{"octopus-deploy-api-key", "octopusdeploy", "https://{pair}/api/users/me", []string{"X-Octopus-ApiKey", "{secret}", "Accept", "application/json"}},
	{"proxmox-api-token", "proxmox", "https://{pair}/api2/json/version", []string{"Authorization", "PVEAPIToken={secret}"}},
	{"n8n-api-key", "n8n", "https://{pair}/api/v1/workflows?limit=1", []string{"X-N8N-API-KEY", "{secret}", "Accept", "application/json"}},
	{"authentik-api-token", "authentik", "https://{pair}/api/v3/core/users/me/", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"coder-session-token", "coder", "https://{pair}/api/v2/users/me", []string{"Coder-Session-Token", "{secret}", "Accept", "application/json"}},
	{"consul-acl-token", "consul", "https://{pair}/v1/acl/token/self", []string{"X-Consul-Token", "{secret}"}},
	{"kubeconfig-user-token", "kubernetes", "https://{pair}/api", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
}

// BrowserStack: username (found next to the key) and access key, HTTP
// Basic on the plan endpoint.
var devopsPairChecks = []simpleCheck{
	{"browserstack-access-key", "browserstack", "https://api.browserstack.com/automate/plan.json", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
}

func init() {
	for _, c := range devopsHostChecks {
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
	for _, c := range devopsPairChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
	noChecks(map[string]string{
		"k3s-join-token":           "joining a node is not read-only",
		"aspnet-machine-key":       "a signing key has no provider to ask",
		"rails-secret-key-base":    "a signing key has no provider to ask",
		"rails-master-key":         "an encryption key has no provider to ask",
		"proxmox-api-token-secret": "needs the token ID (user@realm!name) and the host",
	})
}
