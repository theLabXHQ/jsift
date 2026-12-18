package detect

import "strings"

// Infrastructure-sweep keys with no documented shape of their own
// (providers_infra.go): reported only when the key, path or call names the product
// (ctx) and a credential word (ctx2, default keyWords), and the token is
// the whole value. Common words get a separator ("drone_", "minio_",
// "teleport_") so identifiers such as "minion" or "teleportPlayer" do not
// open the gate.

func e2Keyed() []*Detector {
	hex := func(n int) string { return fake(e2Seed(), n, aHex) }
	b62 := func(n int) string { return fake(e2Seed(), n, aB62) }
	b64u := func(n int) string { return fake(e2Seed(), n, aB64U) }
	low := func(n int) string { return fake(e2Seed(), n, aLow) }
	uid := func() string { return uuidOf(e2Seed()) }
	jwt := func(claims string) string {
		return makeJWT(`{"alg":"HS256","typ":"JWT"}`, `{"sub":"`+b62(16)+`","iat":1730000000,`+claims+`}`)
	}
	rnd := b1Rand
	gen := c3Gen
	any := `[A-Za-z0-9_.+/=\-]{16,1000}`
	secret := []string{"secret"}
	tokenW := []string{"token"}
	notHex := func(s string) bool { return tokenish(s) && !e2HexOnly(s) }

	rows := []c3k{
		// ---- self-hosted Git, CI/CD and artifact registries ----
		{id: "forgejo-access-token", name: "Forgejo access token", sev: High, ctx: []string{"forgejo"}, core: `[0-9a-f]{40}`, ex: hex(40), check: rnd,
			note: "Acts as the user on the Forgejo API: clones and pushes private repositories, reads Actions secrets' names and edits workflows (run code on the runners).",
			src:  "https://forgejo.org/docs/latest/user/api-usage/"},
		{id: "gitea-runner-registration-token", name: "Gitea / Forgejo Actions runner registration token", sev: High,
			ctx:  []string{"gitea", "forgejo", "act_runner", "act-runner", "actrunner"},
			ctx2: []string{"registration", "runner_token", "runner-token", "runnertoken"}, core: `[A-Za-z0-9]{32,64}`, ex: b62(40),
			note: "Registers an attacker's runner with the instance, organization or repository: it receives the jobs and the secrets passed to them.",
			src:  "https://docs.gitea.com/usage/actions/act-runner"},
		{id: "woodpecker-agent-secret", name: "Woodpecker CI agent secret", sev: Critical, ctx: []string{"woodpecker"},
			ctx2: []string{"agent_secret", "agent-secret", "agentsecret"}, core: `[A-Za-z0-9_\-]{16,128}`, ex: hex(64), check: rnd,
			note: "Shared secret between server and agents: a rogue agent connects to the server and is handed pipelines with their secrets.",
			src:  "https://woodpecker-ci.org/docs/administration/configuration/server"},
		{id: "woodpecker-api-token", name: "Woodpecker CI personal API token", sev: High, ctx: []string{"woodpecker"}, ctx2: tokenW, core: c3JWT, check: jwtShaped, drop: jwtDropReason,
			ex: jwt(`"type":"user","user-id":"1"`), note: "Acts as the user on the Woodpecker API: repositories, their secrets and pipelines (start builds that run attacker code).",
			src: "https://woodpecker-ci.org/docs/usage/cli"},
		{id: "drone-rpc-secret", name: "Drone CI RPC secret", sev: Critical, ctx: []string{"drone_", "drone-", "dronerpc"},
			ctx2: []string{"rpc_secret", "rpc-secret", "rpcsecret"}, core: `[A-Za-z0-9_\-]{16,128}`, ex: hex(32), check: rnd,
			note: "Shared secret between the Drone server and runners: a rogue runner polls the server and receives pipelines with their secrets.",
			src:  "https://docs.drone.io/server/reference/drone-rpc-secret/"},
		{id: "drone-api-token", name: "Drone CI personal token", sev: High, ctx: []string{"drone_", "drone-", "dronetoken"},
			ctx2: tokenW, core: `[A-Za-z0-9]{32}`, ex: b62(32),
			note: "Acts as the user on the Drone API: repositories, secrets settings and builds (trigger or promote deployments).",
			src:  "https://docs.drone.io/cli/setup/"},
		{id: "concourse-local-user-password", name: "Concourse local user (user:password)", sev: High, ctx: []string{"concourse"},
			ctx2: []string{"local_user", "local-user", "localuser"}, core: `[A-Za-z0-9_.@\-]{1,64}:[^\s:,]{8,128}`,
			check: func(s string) bool { return !e2Placeholder(s[strings.IndexByte(s, ':')+1:]) }, ex: "ci-admin:" + b62(20),
			note: "Logs in to Concourse (fly login) as that user: pipelines, their credentials-manager variables and hijackable build containers.",
			src:  "https://concourse-ci.org/local-auth.html"},
		{id: "gocd-access-token", name: "GoCD personal access token", sev: High, ctx: []string{"gocd", "go_cd", "go-cd"}, ctx2: tokenW, core: gen, ex: hex(40), check: rnd,
			note: "Acts as the user on the GoCD API: pipelines, their encrypted variables, config repos and (for an admin) agents and secret configs.",
			src:  "https://api.gocd.org/current/#access-tokens"},
		{id: "bamboo-personal-access-token", name: "Bamboo Data Center personal access token", sev: High,
			ctx:  []string{"bamboo_pat", "bamboo_token", "bamboo-token", "bamboo_access_token", "bamboo_personal", "bambootoken", "bamboo.token"},
			ctx2: []string{"bamboo_pat", "bamboo_token", "bamboo-token", "bamboo_access_token", "bamboo_personal", "bambootoken", "bamboo.token"},
			core: `[A-Za-z0-9+/]{40,64}={0,2}`, ex: "N" + b62(43),
			note: "Acts as the user on Bamboo: plans, their variables (deployment credentials) and builds or deployments that run code on agents.",
			src:  "https://confluence.atlassian.com/bamboo/personal-access-tokens-976779873.html"},
		{id: "harbor-robot-secret", name: "Harbor robot account secret", sev: High, ctx: []string{"harbor"},
			ctx2: []string{"robot", "secret", "token"} /* harbor_admin_password stays a hardcoded-password */, core: `[A-Za-z0-9_.+/=!@#%\-]{8,128}`, ex: b62(32),
			note: "With the robot name: pulls and pushes the projects' container images (plant a backdoored image a deployment will pull).",
			src:  "https://goharbor.io/docs/main/working-with-projects/project-configuration/create-robot-accounts/"},
		{id: "nexus-repository-credential", name: "Sonatype Nexus Repository token / password", sev: High,
			ctx: []string{"nexus_", "nexus-", "nexus.", "nexususer", "nexuspass", "nexustoken", "nxrm"}, ctx2: []string{"pass", "token", "secret"},
			core: `[A-Za-z0-9_.+/=!@#%\-]{8,128}`, ex: b62(24),
			note: "With the user name or user-token name code: reads internal artifacts and publishes to hosted repositories (supply-chain injection into builds).",
			src:  "https://help.sonatype.com/en/user-tokens.html"},

		{id: "netbox-api-token", name: "NetBox v1 API token", sev: High, ctx: []string{"netbox"}, core: `[0-9a-f]{40}`, ex: hex(40), check: rnd,
			note: "API access as the token's user to the network source of truth: devices, IP prefixes, VLANs, circuits and (with write) the data automation pushes to the network.",
			src:  "https://netboxlabs.com/docs/netbox/integrations/rest-api/#authentication"},
		// ---- monitoring and logging ----
		{id: "graylog-access-token", name: "Graylog REST API access token", sev: High, ctx: []string{"graylog"}, ctx2: tokenW, core: `[a-z0-9]{40,64}`, ex: low(52), check: rnd,
			note: "Acts as the user on Graylog: searches every stream it can read (application logs with tokens, PII) and, for an admin, inputs and users.",
			src:  "https://go2docs.graylog.org/current/setting_up_graylog/rest_api_access_tokens.htm"},
		{id: "zabbix-api-token", name: "Zabbix API token", sev: High, ctx: []string{"zabbix"}, core: `[0-9a-f]{64}`, ex: hex(64), check: rnd,
			note: "Acts as the user on the Zabbix API: hosts, macros (stored credentials) and, with script permissions, commands run on monitored hosts.",
			src:  "https://www.zabbix.com/documentation/current/en/manual/api#authentication"},
		{id: "nagios-xi-api-key", name: "Nagios XI API key", sev: High, ctx: []string{"nagios"}, ctx2: []string{"api_key", "apikey", "api-key"}, core: `[A-Za-z0-9]{20,128}`, ex: b62(64),
			note: "Nagios XI API as the key's user: hosts, services and their check commands (an admin key edits commands run on the monitoring server).",
			src:  "https://www.nagios.org/ncpa/help/2.2/api.html"},
		{id: "checkmk-automation-secret", name: "Checkmk automation user secret", sev: High, ctx: []string{"checkmk", "check_mk", "cmk_", "cmk-"},
			ctx2: []string{"automation", "secret"}, core: `[A-Za-z0-9_\-+/=@]{12,128}`, ex: fake(e2Seed(), 32, "ABCDEFGHIJKLMNOPQRSTUVWXYZ@"), check: rnd,
			note: "With the automation user's name: the Checkmk REST API (hosts, rules, agent bakery: push an agent update that runs code on every monitored host).",
			src:  "https://docs.checkmk.com/latest/en/rest_api.html"},
		{id: "wazuh-registration-password", name: "Wazuh agent enrollment password", sev: Medium, ctx: []string{"wazuh", "authd.pass", "authd_pass"},
			ctx2: []string{"registration", "enrollment", "enrolment", "authd"}, core: `[A-Za-z0-9_.+/=!@#%\-]{8,128}`, ex: b62(32),
			note: "Enrols attacker-controlled agents with the Wazuh manager (feed it forged events, receive its shared agent configuration).",
			src:  "https://documentation.wazuh.com/current/user-manual/agent/agent-enrollment/security-options/using-password-authentication.html"},
		{id: "kibana-encryption-key", name: "Kibana encryption key (xpack.*.encryptionKey)", sev: High, ctx: []string{"encryptionkey", "encryption_key"},
			ctx2: []string{"xpack", "kibana", "encryptedsavedobjects"}, core: `[A-Za-z0-9_.+/=!@#%\-]{32,256}`, ex: hex(32), check: rnd,
			note: "Decrypts Kibana saved objects (connector and alerting credentials) or forges its session cookies, depending on the setting. Offline: no provider to ask.",
			src:  "https://www.elastic.co/docs/reference/kibana/configuration-reference/security-settings"},

		// ---- network appliances and infrastructure ----
		{id: "fortigate-api-key", name: "FortiGate REST API key", sev: Critical, ctx: []string{"fortigate", "fortios", "fgt_", "fgt-"},
			ctx2: []string{"api_key", "apikey", "api-key", "token", "access_token"}, core: `[A-Za-z0-9]{20,64}`, ex: b62(30),
			note: "REST API administrator of the firewall: reads and changes policies, VPN users and configuration backups (with their encrypted secrets) within the profile.",
			src:  "https://docs.fortinet.com/document/fortigate/7.6.5/administration-guide/940602"},
		{id: "panos-api-key", name: "Palo Alto Networks PAN-OS API key", sev: Critical,
			ctx:  []string{"pan_os", "pan-os", "panos_", "panos-", "palo_alto", "paloalto", "palo-alto", "x-pan-key", "pan_api_key", "pan_key"},
			core: `[A-Za-z0-9+/]{40,256}={0,2}`, ex: b62(92) + "==",
			note: "XML/REST API of the firewall or Panorama as the administrator: exports the running config, edits security policy and commits.",
			src:  "https://docs.paloaltonetworks.com/pan-os/11-1/pan-os-panorama-api/get-started-with-the-pan-os-xml-api/get-your-api-key"},
		{id: "opnsense-api-secret", name: "OPNsense API secret", sev: Critical, ctx: []string{"opnsense"}, ctx2: secret, core: `[A-Za-z0-9+/]{40,100}={0,2}`, ex: b62(56),
			note: "With the API key: the firewall's API as the user (rules, VPN, users; often root-equivalent through backup and command endpoints).",
			src:  "https://docs.opnsense.org/development/how-tos/api.html"},
		{id: "pfsense-rest-api-key", name: "pfSense REST API key", sev: Critical, ctx: []string{"pfsense"}, core: `[A-Za-z0-9]{24,128}`, ex: hex(64), check: rnd,
			note: "pfSense REST API as the key's user: firewall rules, users and, with the command endpoint, shell commands on the firewall.",
			src:  "https://pfrest.org/AUTHENTICATION_AND_AUTHORIZATION/"},
		{id: "nomad-acl-token", name: "HashiCorp Nomad ACL token", sev: Critical, ctx: []string{"nomad"}, ctx2: tokenW, core: uuidRe, ex: uid(), check: rnd,
			note: "Nomad API with the token's policies: submits jobs (code execution on client nodes), reads variables and job specs with their secrets.",
			src:  "https://developer.hashicorp.com/nomad/api-docs/acl/tokens"},
		{id: "teleport-join-token", name: "Teleport join / auth token", sev: High, ctx: []string{"teleport_", "teleport-", "teleport."},
			ctx2: []string{"join", "auth_token", "authtoken", "auth-token"}, core: gen, ex: hex(32), check: rnd,
			note: "Joins a node, proxy or bot to the Teleport cluster with the token's roles (a bot join token mints certificates for its roles).",
			src:  "https://goteleport.com/docs/reference/join-methods/"},

		// ---- object storage ----
		{id: "minio-secret-key", name: "MinIO secret key / root password", sev: Critical,
			ctx:  []string{"minio_", "minio-", "minio.", "miniosecret", "minioroot", "miniopassword", "minioaccess"},
			ctx2: []string{"secret", "pass"}, core: `[A-Za-z0-9_.+/=!@#%\-]{8,128}`, ex: b62(40),
			note: "With the access key or root user: every bucket and object of the MinIO deployment (backups, artifacts, data lakes); the root user also manages IAM.",
			src:  "https://min.io/docs/minio/linux/reference/minio-server/settings/root-credentials.html"},
		{id: "wasabi-secret-key", name: "Wasabi secret access key", sev: Critical, ctx: []string{"wasabi_", "wasabi-", "wasabisys"},
			ctx2: secret, core: `[A-Za-z0-9+/]{40}`, ex: b62(40),
			note: "With the access key: reads, overwrites and deletes the account's Wasabi buckets (often off-site backups).",
			src:  "https://docs.wasabi.com/docs/access-keys-1"},
		{id: "ceph-rgw-secret-key", name: "Ceph RADOS Gateway S3 secret key", sev: Critical, ctx: []string{"radosgw", "rgw_", "rgw-", "ceph_", "ceph-"},
			ctx2: secret, core: `[A-Za-z0-9+/]{40}`, ex: b62(40),
			note: "With the access key: the user's S3 buckets on the Ceph cluster; a system user's keys administer every user and bucket.",
			src:  "https://docs.ceph.com/en/latest/radosgw/admin/"},
		{id: "backblaze-b2-application-key", name: "Backblaze B2 application key", sev: Critical,
			ctx: []string{"backblaze", "b2_app", "b2_application", "b2appkey", "b2_secret"}, core: `[A-Za-z0-9+/]{24,64}`, ex: "K005" + b62(27), check: notHex,
			note: "With the key ID: lists, downloads, overwrites and deletes files in the buckets the key reaches (a master key: every bucket, plus key management).",
			src:  "https://www.backblaze.com/apidocs/b2-authorize-account"},

		// ---- API gateways, BaaS ----
		{id: "pocketbase-superuser-token", name: "PocketBase superuser auth token", sev: High, ctx: []string{"pocketbase"}, ctx2: tokenW, core: c3JWT, check: jwtShaped, drop: jwtDropReason,
			ex:   jwt(`"type":"auth","collectionId":"pbc_3142635823","refreshable":true`),
			note: "Acts as the record's user (a superuser token: every collection, record and file, plus settings and backups).",
			src:  "https://pocketbase.io/docs/authentication/"},
		{id: "kong-admin-token", name: "Kong Enterprise admin token / super-admin password", sev: Critical,
			ctx:  []string{"kong_admin_token", "kong-admin-token", "kongadmintoken", "kong_password"},
			ctx2: []string{"kong_admin_token", "kong-admin-token", "kongadmintoken", "kong_password"}, core: `[A-Za-z0-9_.+/=!@#%\-]{8,256}`, ex: b62(32),
			note: "Kong Admin API with RBAC: routes, services, plugins and consumers' credentials (re-route traffic, read upstream keys).",
			src:  "https://developer.konghq.com/gateway/rbac/"},
		{id: "tyk-gateway-secret", name: "Tyk gateway API secret", sev: Critical,
			ctx: []string{"tyk_gw_secret", "tyk_secret", "tyk_gateway_secret", "x-tyk-authorization", "tyk-authorization", "tyk.conf"}, ctx2: secret,
			core: `[A-Za-z0-9_\-]{12,128}`, ex: hex(32), check: rnd,
			note: "Gateway API: API definitions, policies and keys (create a key for any API, read upstream auth settings).",
			src:  "https://tyk.io/docs/tyk-gateway-api/"},
		{id: "tyk-dashboard-api-key", name: "Tyk Dashboard API key", sev: High, ctx: []string{"tyk_dash", "tyk-dash", "tykdash"},
			ctx2: []string{"key", "secret", "token"}, core: `[A-Za-z0-9]{24,64}`, ex: hex(32), check: rnd,
			note: "Dashboard API as the user: APIs, policies, keys and portal developers of the organization.",
			src:  "https://tyk.io/docs/api-management/dashboard-configuration/"},
		{id: "gravitee-personal-token", name: "Gravitee APIM personal access token", sev: High, ctx: []string{"gravitee"}, ctx2: tokenW, core: uuidRe + `|` + gen, ex: uid(), check: rnd,
			note: "Management API as the user: APIs, plans, applications and subscriptions (issue API keys, change endpoints).",
			src:  "https://documentation.gravitee.io/apim/getting-started/configuration/apim-management-api/personal-access-tokens"},

		// ---- brokers and data platforms ----
		{id: "erlang-cookie", name: "Erlang distribution cookie (RabbitMQ, CouchDB, ejabberd)", sev: Critical,
			ctx:  []string{"erlang_cookie", "erlang-cookie", "erlang.cookie", "erlangcookie", "rabbitmq_cookie", "couchdb_cookie"},
			ctx2: []string{"erlang_cookie", "erlang-cookie", "erlang.cookie", "erlangcookie", "rabbitmq_cookie", "couchdb_cookie"},
			core: `[A-Za-z0-9_.+/=\-]{8,255}`, ex: fake(e2Seed(), 20, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), check: rnd,
			note: "Joins the Erlang cluster from any host that reaches epmd and the distribution port: remote code execution on every node (rpc:call os:cmd).",
			src:  "https://www.rabbitmq.com/docs/clustering#erlang-cookie"},
		{id: "pulsar-auth-token", name: "Apache Pulsar JWT auth token", sev: High, ctx: []string{"pulsar"}, ctx2: []string{"token", "auth_params", "authparams"},
			core: c3JWT, check: jwtShaped, drop: jwtDropReason, ex: jwt(`"aud":"pulsar"`),
			note: "Produces, consumes and (for a superuser role) administers the tenants, namespaces and topics the role is granted.",
			src:  "https://pulsar.apache.org/docs/next/security-jwt/"},
		{id: "mlflow-tracking-token", name: "MLflow tracking server token", sev: High, ctx: []string{"mlflow"}, ctx2: tokenW, core: any, ex: b64u(40),
			note: "MLflow REST API: experiments, runs with their parameters (often credentials), registered models and artifacts (swap a production model).",
			src:  "https://mlflow.org/docs/latest/ml/auth/"},
		{id: "dagster-cloud-api-token", name: "Dagster+ API / agent token", sev: High, ctx: []string{"dagster"}, ctx2: tokenW,
			core: `agent:[A-Za-z0-9_\-]{1,64}:` + uuidRe + `|user:[A-Za-z0-9:_\-]{20,200}|` + gen, ex: "user:" + hex(32),
			note: "Dagster+ GraphQL API as the user or agent: code locations, environment variables (secrets) and job launches that run code.",
			src:  "https://docs.dagster.io/deployment/dagster-plus/management/tokens"},
		{id: "airflow-webserver-secret-key", name: "Airflow webserver / API secret key", sev: High, ctx: []string{"airflow"},
			ctx2: []string{"secret_key", "secretkey", "jwt_secret", "jwtsecret"}, core: `[A-Za-z0-9_.+/=!@#%\-]{16,256}`, ex: b64u(32),
			note: "Signs the web UI sessions (and API JWTs): a forged session logs in as any user, an admin runs DAG code through connections and variables. Offline: no provider to ask.",
			src:  "https://airflow.apache.org/docs/apache-airflow/stable/configurations-ref.html#secret-key"},
		{id: "jupyter-server-token", name: "Jupyter server token", sev: High, ctx: []string{"jupyter"}, ctx2: []string{"token"}, /* not JUPYTERHUB_POSTGRES_PASSWORD */
			core: `[A-Za-z0-9_.+/=!@#%\-]{12,256}`, ex: hex(48), check: rnd,
			note: "Logs in to the notebook server: kernels and the terminal run code as the server's user.",
			src:  "https://jupyter-server.readthedocs.io/en/latest/operators/security.html"},
		{id: "tidb-cloud-private-key", name: "TiDB Cloud API private key", sev: High, ctx: []string{"tidb"}, ctx2: []string{"private", "secret"}, core: gen, ex: b62(32),
			note: "With the public key: the organization's TiDB Cloud clusters (create, delete, change root passwords, import data).",
			src:  "https://docs.pingcap.com/tidbcloud/api/v1beta#section/Authentication"},
		{id: "yugabyte-api-token", name: "YugabyteDB Anywhere / Aeon API token", sev: High, ctx: []string{"yugabyte", "yba_", "ybm_"}, ctx2: []string{"token", "key"},
			core: uuidRe + `|` + any, ex: uid(), check: rnd,
			note: "Platform API as the user: universes (database clusters), their backups and credentials, and node management.",
			src:  "https://docs.yugabyte.com/preview/yugabyte-platform/anywhere-automation/anywhere-api/"},

		// ---- EDR, SIEM, scanners ----
		{id: "crowdstrike-falcon-client-secret", name: "CrowdStrike Falcon API client secret", sev: Critical,
			ctx: []string{"crowdstrike", "falcon_client", "falcon-client", "falconclient", "falcon_secret"}, ctx2: secret, core: `[A-Za-z0-9]{40}`, ex: b62(40),
			note: "With the client ID: the Falcon APIs in the client's scopes (detections, hosts, Real Time Response: commands on every managed endpoint).",
			src:  "https://github.com/CrowdStrike/falconpy/blob/main/src/falconpy/_util/_auth.py"},
		{id: "sentinelone-api-token", name: "SentinelOne API token", sev: Critical, ctx: []string{"sentinelone", "sentinel_one", "sentinel-one", "s1_api", "s1-api"},
			ctx2: tokenW, core: any, ex: b64u(80),
			note: "Management console API as the user: agents, threats and exclusions, and remote shell / script execution on managed endpoints.",
			src:  "https://github.com/Sentinel-One/sentinel-one-sdk"},
		{id: "rapid7-insight-api-key", name: "Rapid7 Insight platform API key", sev: High, ctx: []string{"rapid7", "insightvm", "insightidr", "insightappsec"},
			ctx2: []string{"api_key", "apikey", "api-key", "x-api-key", "token"}, core: uuidRe + `|` + gen, ex: uid(), check: rnd,
			note: "Insight platform API (organization or user key): vulnerabilities and assets, investigations and logs of InsightIDR.",
			src:  "https://docs.rapid7.com/insight/api-overview/"},
		{id: "tenable-secret-key", name: "Tenable API secret key", sev: High, ctx: []string{"tenable", "nessus"}, ctx2: []string{"secret_key", "secretkey", "secret-key"},
			core: `[0-9a-f]{64}`, ex: hex(64), check: rnd,
			note: "With the access key: Tenable Vulnerability Management (or Nessus) API as the user: scan results, targets and scanner credentials.",
			src:  "https://developer.tenable.com/docs/authorization"},

		// ---- secrets managers ----
		{id: "onepassword-connect-token", name: "1Password Connect server token", sev: Critical,
			ctx: []string{"op_connect", "op-connect", "opconnect", "onepassword_connect", "1password_connect", "1password-connect"}, ctx2: tokenW,
			core: c3JWT, check: jwtShaped, drop: jwtDropReason, ex: jwt(`"aud":["` + low(26) + `"],"https://jwt.1password.io":{"vaults":["` + low(26) + `"]}`),
			note: "Reads (and with write access edits) every item of the vaults the Connect token grants, through the organization's Connect server.",
			src:  "https://developer.1password.com/docs/connect/manage-connect/"},
		{id: "infisical-universal-auth-secret", name: "Infisical Universal Auth client secret", sev: Critical, ctx: []string{"infisical"},
			ctx2: []string{"client_secret", "clientsecret", "client-secret"}, core: `[0-9a-f]{64}`, ex: hex(64), check: rnd,
			note: "With the client ID: logs in as the machine identity and reads the secrets of every project and environment it is granted.",
			src:  "https://infisical.com/docs/documentation/platform/identities/universal-auth"},
	}
	traps := map[string]string{
		"minio-secret-key":             `var o={"MINION_SECRET":"` + b62(40) + `"};`,
		"bamboo-personal-access-token": `var o={"BAMBOOHR_API_TOKEN":"N` + b62(43) + `"};`,
		"panos-api-key":                `var o={"panoseKey":"` + b62(92) + `=="};`,
		"teleport-join-token":          `var o={"teleportJoinToken":"` + hex(32) + `"};`,
		"drone-api-token":              `var o={"dronesToken":"` + b62(32) + `"};`,
		"backblaze-b2-application-key": `var o={"B2_APPLICATION_KEY_ID":"` + hex(25) + `"};`,
	}
	out := make([]*Detector, 0, len(rows))
	for _, r := range rows {
		d := r.detector()
		d.Match = e2NotJunk(d.Match)
		if t, ok := traps[r.id]; ok {
			d.NotMatch = append(d.NotMatch, t)
		}
		out = append(out, d)
	}
	return out
}

func e2HexOnly(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// e2NotJunk drops values that name or describe a password rather than
// hold one (redis_password, something_at_least_32_characters_long,
// secret-erlang-cookie): many of these products ship such placeholders in
// their sample compose and env files.
func e2NotJunk(match func(Input) []Span) func(Input) []Span {
	return func(in Input) []Span {
		spans := match(in)
		out := spans[:0]
		for _, sp := range spans {
			if !e2Junk(sp.Secret, in.Key) {
				out = append(out, sp)
			}
		}
		return out
	}
}

func e2Junk(v, key string) bool {
	if notPasswordValue(v, key) {
		return true
	}
	if strings.ToLower(v) != v {
		return false
	}
	// lower-case words joined (something_at_least_32_characters_long,
	// secret-erlang-cookie): a description, not a secret
	words := 0
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool { return r == '_' || r == '-' }) {
		if len(seg) >= 3 && strings.Trim(seg, "abcdefghijklmnopqrstuvwxyz") == "" {
			words++
		}
	}
	return words >= 3 || (words >= 2 && !strings.ContainsAny(v, "0123456789"))
}
