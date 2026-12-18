package verify

import (
	"bytes"
	"encoding/json"
)

// Checks for the detectors of core/detect/providers_infra.go and providers_infra_named.go.
// Self-hosted products are checked on the host found next to the key
// (the "hosts" class, as selfhosted_table.go), never a guessed one; each
// endpoint is the product's documented "who am I" or read endpoint, one
// GET each.

var e2HostChecks = []simpleCheck{
	{"netbox-v2-api-token", "netbox", "https://{pair}/api/users/tokens/?limit=1", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"netbox-api-token", "netbox", "https://{pair}/api/users/tokens/?limit=1", []string{"Authorization", "Token {secret}", "Accept", "application/json"}},
	{"headscale-api-key", "headscale", "https://{pair}/api/v1/apikey", []string{"Authorization", "Bearer {secret}"}},
	{"argocd-api-token", "argocd", "https://{pair}/api/v1/session/userinfo", []string{"Authorization", "Bearer {secret}"}},
	{"elastic-api-key-encoded", "elastic", "https://{pair}/_security/_authenticate", []string{"Authorization", "ApiKey {secret}"}},
	{"rancher-api-token", "rancher", "https://{pair}/v3/users?me=true", []string{"Authorization", "Bearer {secret}"}},
	{"forgejo-access-token", "forgejo", "https://{pair}/api/v1/user", []string{"Authorization", "token {secret}"}},
	{"woodpecker-api-token", "woodpecker", "https://{pair}/api/user", []string{"Authorization", "Bearer {secret}"}},
	{"drone-api-token", "drone", "https://{pair}/api/user", []string{"Authorization", "Bearer {secret}"}},
	{"gocd-access-token", "gocd", "https://{pair}/go/api/current_user", []string{"Authorization", "Bearer {secret}", "Accept", "application/vnd.go.cd.v1+json"}},
	{"bamboo-personal-access-token", "bamboo", "https://{pair}/rest/api/latest/currentUser", []string{"Authorization", "Bearer {secret}", "Accept", "application/json"}},
	{"graylog-access-token", "graylog", "https://{pair}/api/system", []string{"Authorization", "Basic {b64:{secret}:token}", "Accept", "application/json"}},
	{"nagios-xi-api-key", "nagios", "https://{pair}/nagiosxi/api/v1/system/status?apikey={secret}", []string{}},
	{"fortigate-api-key", "fortigate", "https://{pair}/api/v2/monitor/system/status", []string{"Authorization", "Bearer {secret}"}},
	{"panos-api-key", "panos", "https://{pair}/api/?type=op&cmd=%3Cshow%3E%3Csystem%3E%3Cinfo%3E%3C%2Finfo%3E%3C%2Fsystem%3E%3C%2Fshow%3E", []string{"X-PAN-KEY", "{secret}"}},
	{"sentinelone-api-token", "sentinelone", "https://{pair}/web/api/v2.1/system/info", []string{"Authorization", "ApiToken {secret}"}},
	{"nomad-acl-token", "nomad", "https://{pair}/v1/acl/token/self", []string{"X-Nomad-Token", "{secret}"}},
	{"pulsar-auth-token", "pulsar", "https://{pair}/admin/v2/clusters", []string{"Authorization", "Bearer {secret}"}},
	{"mlflow-tracking-token", "mlflow", "https://{pair}/api/2.0/mlflow/registered-models/search?max_results=1", []string{"Authorization", "Bearer {secret}"}},
	{"tyk-gateway-secret", "tyk", "https://{pair}/tyk/apis", []string{"X-Tyk-Authorization", "{secret}"}},
	{"tyk-dashboard-api-key", "tyk", "https://{pair}/api/apis", []string{"Authorization", "{secret}"}},
	{"onepassword-connect-token", "onepasswordconnect", "https://{pair}/v1/vaults", []string{"Authorization", "Bearer {secret}"}},
	{"boundary-auth-token", "boundary", "https://{pair}/v1/scopes?scope_id=global", []string{"Authorization", "Bearer {secret}"}},
}

// Fixed-host checks; Tenable and Backblaze send the second half found
// next to the key.
var e2Checks = []simpleCheck{
	{"netbird-pat", "netbird", "https://api.netbird.io/api/users/current", []string{"Authorization", "Token {secret}", "Accept", "application/json"}},
	{"rapid7-insight-api-key", "rapid7", "https://us.api.insight.rapid7.com/validate", []string{"X-Api-Key", "{secret}"}},
	{"tenable-io-api-keys", "tenable", "https://cloud.tenable.com/session", []string{"X-ApiKeys", "accessKey={pair}; secretKey={secret};", "Accept", "application/json"}},
	{"tenable-secret-key", "tenable", "https://cloud.tenable.com/session", []string{"X-ApiKeys", "accessKey={pair}; secretKey={secret};", "Accept", "application/json"}},
	{"backblaze-b2-application-key", "backblaze", "https://api.backblazeb2.com/b2api/v4/b2_authorize_account", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
}

// e2Elsewhere: a rejection that may only mean the key belongs to another
// host or region of the provider.
var e2Elsewhere = map[string]string{
	"netbird-pat":            "rejected by api.netbird.io: revoked, or a token of a self-hosted NetBird management server",
	"rapid7-insight-api-key": "rejected by the US region: revoked, or a key of another region (eu, ca, au, ap)",
	"tenable-io-api-keys":    "rejected by cloud.tenable.com: revoked, or keys of an on-premises Nessus / Tenable Security Center",
	"tenable-secret-key":     "rejected by cloud.tenable.com: revoked, the access key found next to it is wrong, or keys of an on-premises Nessus",
}

// e2Interpret: products whose answer needs more than the status code.
var e2Interpret = map[string]func(Response) (Status, string){
	// GetUserInfo answers 200 to anyone; loggedIn says whether the token
	// was accepted
	"argocd-api-token": func(r Response) (Status, string) {
		if r.Status != 200 {
			return ByStatus(r)
		}
		var u struct {
			LoggedIn *bool `json:"loggedIn"`
		}
		if json.Unmarshal(r.Body, &u) != nil {
			return Unknown, "unexpected answer"
		}
		if u.LoggedIn != nil && *u.LoggedIn {
			return Live, ""
		}
		return Revoked, "token not accepted (loggedIn is false)"
	},
	// the XI API reports a bad key as {"error": "Invalid API Key"}
	"nagios-xi-api-key": func(r Response) (Status, string) {
		var e struct {
			Error string `json:"error"`
		}
		_ = json.Unmarshal(r.Body, &e)
		if e.Error != "" {
			if bytes.Contains(bytes.ToLower([]byte(e.Error)), []byte("api key")) {
				return Revoked, e.Error
			}
			return Unknown, e.Error
		}
		return ByStatus(r)
	},
	// an unknown token is a 403 "ACL token not found"; other 403s (ACLs
	// disabled behind a proxy, a policy error) stay unknown
	"nomad-acl-token": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("ACL token not found")) {
			return Revoked, "ACL token not found"
		}
		return ByStatus(r)
	},
	// the gateway answers a wrong secret with 403
	"tyk-gateway-secret": func(r Response) (Status, string) {
		if r.Status == 403 && bytes.Contains(r.Body, []byte("invalid or missing key")) {
			return Revoked, "HTTP 403: invalid key"
		}
		return ByStatus(r)
	},
}

func init() {
	identityFields["argocd-api-token"] = []string{"username", "iss"}
	identityFields["elastic-api-key-encoded"] = []string{"username", "api_key.name"}
	identityFields["forgejo-access-token"] = []string{"login", "is_admin"}
	identityFields["nomad-acl-token"] = []string{"Name", "Type"}
	identityFields["netbird-pat"] = []string{"email", "role"}
	identityFields["tenable-io-api-keys"] = []string{"username", "permissions"}
	identityFields["tenable-secret-key"] = []string{"username", "permissions"}
	for _, c := range e2HostChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			if f, ok := e2Interpret[c.detector]; ok {
				v.Interpret = f
			}
			v.OptIn, v.OptInClass = true, "hosts"
			v.OptInReason = "the check goes to the host found next to the key, usually the target's own server; jsift --verify runs it"
			Register(v)
		}
	}
	for _, c := range e2Checks {
		if _, has := registry[c.detector]; has {
			continue
		}
		v := c.verifier()
		if v == nil {
			continue
		}
		v.Control = true
		if why, ok := e2Elsewhere[c.detector]; ok {
			v.Interpret = func(r Response) (Status, string) {
				if r.Status == 401 || r.Status == 403 {
					return Unknown, why
				}
				return ByStatus(r)
			}
		}
		Register(v)
	}
	noChecks(map[string]string{
		"headscale-preauth-key":            "registering a node with it is not read-only",
		"cloudflare-tunnel-token":          "running a connector would take a share of the tunnel's traffic; no read-only check",
		"keeper-ksm-one-time-token":        "the token is single use: binding a device would consume it",
		"keeper-ksm-config":                "the API is signed POST calls with the device key",
		"jupyter-server-token-url":         "the server is usually a workstation or internal host reached over plain http",
		"kafka-sasl-jaas-password":         "SASL over the Kafka protocol, not HTTP; needs the bootstrap servers",
		"redis-acl-password":               "the Redis protocol, not HTTP; needs the server address",
		"gitea-runner-registration-token":  "registering a runner is not read-only",
		"woodpecker-agent-secret":          "an agent connection would be handed pipelines; not read-only",
		"drone-rpc-secret":                 "a runner connection would be handed pipelines; not read-only",
		"concourse-local-user-password":    "login is an OAuth token POST",
		"harbor-robot-secret":              "needs the robot account name and the registry host",
		"nexus-repository-credential":      "needs the user name and the repository host",
		"zabbix-api-token":                 "the API is JSON-RPC over POST",
		"checkmk-automation-secret":        "needs the automation user name and the site URL",
		"wazuh-registration-password":      "enrolling an agent is not read-only",
		"kibana-encryption-key":            "an encryption key has no provider to ask",
		"opnsense-api-secret":              "needs the API key and the firewall host",
		"pfsense-rest-api-key":             "self-hosted: the host is per installation and the endpoint differs by package version",
		"teleport-join-token":              "joining the cluster is not read-only",
		"minio-secret-key":                 "S3 requests are signed (SigV4) with the access key and the host",
		"wasabi-secret-key":                "S3 requests are signed (SigV4) with the access key",
		"ceph-rgw-secret-key":              "S3 requests are signed (SigV4) with the access key and the host",
		"pocketbase-superuser-token":       "self-hosted: the host is per installation",
		"kong-admin-token":                 "the Admin API is per installation, often plain http on an internal port",
		"gravitee-personal-token":          "needs the management host and organization ID",
		"erlang-cookie":                    "the Erlang distribution protocol, not HTTP",
		"dagster-cloud-api-token":          "the API is GraphQL over POST",
		"airflow-webserver-secret-key":     "a signing key has no provider to ask",
		"jupyter-server-token":             "the server is usually a workstation or internal host reached over plain http",
		"tidb-cloud-private-key":           "the API uses HTTP digest auth with the public key",
		"yugabyte-api-token":               "self-hosted: the host is per installation and calls need the customer UUID",
		"crowdstrike-falcon-client-secret": "the OAuth2 token exchange is a POST and needs the client ID",
		"infisical-universal-auth-secret":  "login is a POST with the client ID",
	})
}
