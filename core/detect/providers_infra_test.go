package detect

import (
	"encoding/base64"
	"strings"
	"testing"
)

// Gated runs of the providers_infra detectors on hits, near misses and substring
// traps in key names.
func TestGapE2(t *testing.T) {
	b62 := func(seed uint32, n int) string { return fake(seed, n, aB62) }
	hx := func(seed uint32, n int) string { return fake(seed, n, aHex) }
	b64 := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	tun := b64(`{"a":"` + hx(12100, 32) + `","s":"` + b64(b62(12101, 32)) + `","t":"` + uuidOf(12102) + `"}`)
	es := b64(fake(12103, 20, aB64U) + ":" + b62(12104, 22))
	argo := makeJWT(`{"alg":"HS256"}`, `{"iss":"argocd","sub":"admin:apiKey","jti":"`+uuidOf(12105)+`"}`)
	cases := []struct {
		id, key, value, want string
	}{
		{"netbox-v2-api-token", "", "Bearer nbt_" + b62(12106, 12) + "." + b62(12107, 40), "nbt_" + b62(12106, 12) + "." + b62(12107, 40)},
		{"netbox-v2-api-token", "", "nbt_" + b62(12106, 12) + "." + b62(12107, 30), ""},
		{"netbox-api-token", "NETBOX_TOKEN", hx(12108, 40), hx(12108, 40)},
		{"netbox-api-token", "GITEA_TOKEN", hx(12108, 40), ""},
		{"headscale-api-key", "", "hskey-api-" + hx(12109, 12) + "-" + hx(12110, 64), "hskey-api-" + hx(12109, 12) + "-" + hx(12110, 64)},
		{"headscale-preauth-key", "", "hskey-auth-" + hx(12111, 12) + "-" + hx(12112, 64), "hskey-auth-" + hx(12111, 12) + "-" + hx(12112, 64)},
		{"netbird-pat", "", "nbp_" + b62(12113, 36), "nbp_" + b62(12113, 36)},
		{"netbird-pat", "", e2WithCRC62("nbp_", b62(12133, 30)), e2WithCRC62("nbp_", b62(12133, 30))},
		{"boundary-auth-token", "", "Bearer at_" + b62(12134, 10) + "_s1" + fake(12135, 110, aB58), "at_" + b62(12134, 10) + "_s1" + fake(12135, 110, aB58)},
		{"boundary-auth-token", "", "at_" + b62(12134, 10) + "_" + b62(12135, 60), ""},
		{"rancher-api-token", "", "Bearer token-" + fake(12136, 5, e2RancherA) + ":" + fake(12137, 54, e2RancherA), "token-" + fake(12136, 5, e2RancherA) + ":" + fake(12137, 54, e2RancherA)},
		{"rancher-api-token", "RANCHER_SECRET_KEY", fake(12137, 54, e2RancherA), fake(12137, 54, e2RancherA)},
		{"rancher-api-token", "API_SECRET_KEY", fake(12137, 54, e2RancherA), ""},
		{"rancher-api-token", "", "token-" + fake(12136, 5, e2RancherA) + ":" + b62(12138, 54), ""},
		{"cloudflare-tunnel-token", "", "cloudflared tunnel run --token " + tun, tun},
		{"cloudflare-tunnel-token", "", b64(`{"a":"acct","s":"x","t":"y"}`), ""},
		{"keeper-ksm-one-time-token", "KSM_TOKEN", "EU:" + fake(12114, 43, aB64U), "EU:" + fake(12114, 43, aB64U)},
		{"argocd-api-token", "", argo, argo},
		{"argocd-api-token", "", makeJWT(`{"alg":"HS256"}`, `{"iss":"keycloak","sub":"x"}`), ""},
		{"elastic-api-key-encoded", "Authorization", "ApiKey " + es, es},
		{"elastic-api-key-encoded", "ES_API_KEY", es, es},
		{"elastic-api-key-encoded", "ES_API_KEY", b64("user:" + b62(12115, 30)), ""},
		{"jupyter-server-token-url", "", "http://localhost:8888/tree?token=" + hx(12116, 48), hx(12116, 48)},
		{"jupyter-server-token-url", "", "https://cdn.example.com/file.zip?token=" + hx(12116, 48), ""},
		{"tenable-io-api-keys", "", "accessKey=" + hx(12117, 64) + "; secretKey=" + hx(12118, 64) + ";", hx(12118, 64)},
		{"kafka-sasl-jaas-password", "", `org.apache.kafka.common.security.scram.ScramLoginModule required username="svc" password="` + b62(12119, 20) + `";`, b62(12119, 20)},
		{"kafka-sasl-jaas-password", "", `PlainLoginModule required username="svc" password="${PASS}";`, ""},
		{"redis-acl-password", "", "user worker on ~jobs:* +@list >" + b62(12120, 20), b62(12120, 20)},
		{"redis-acl-password", "", "ACL SETUSER alice on >" + b62(12121, 16) + " ~cached:* +get", b62(12121, 16)},
		{"redis-acl-password", "", "# requirepass foobared", ""},
		{"redis-acl-password", "", "redis-server --appendonly yes --requirepass " + b62(12132, 18), b62(12132, 18)},
		{"redis-acl-password", "", "redis-server --requirepass $REDIS_PASSWORD", ""},
		{"minio-secret-key", "MINIO_SECRET_KEY", b62(12122, 40), b62(12122, 40)},
		{"minio-secret-key", "MINION_SECRET", b62(12122, 40), ""},
		{"bamboo-personal-access-token", "BAMBOOHR_API_TOKEN", "N" + b62(12123, 43), ""},
		{"teleport-join-token", "teleportJoinToken", hx(12124, 32), ""},
		{"teleport-join-token", "TELEPORT_JOIN_TOKEN", hx(12124, 32), hx(12124, 32)},
		{"panos-api-key", "panoseKey", b62(12125, 92) + "==", ""},
		{"panos-api-key", "PANOS_API_KEY", b62(12125, 92) + "==", b62(12125, 92) + "=="},
		{"backblaze-b2-application-key", "B2_APPLICATION_KEY_ID", hx(12126, 25), ""},
		{"backblaze-b2-application-key", "B2_APPLICATION_KEY", "K005" + b62(12127, 27), "K005" + b62(12127, 27)},
		{"erlang-cookie", "RABBITMQ_ERLANG_COOKIE", fake(12128, 20, "ABCDEFGHIJKLMNOPQRSTUVWXYZ"), fake(12128, 20, "ABCDEFGHIJKLMNOPQRSTUVWXYZ")},
		{"nomad-acl-token", "NOMAD_TOKEN", uuidOf(12129), uuidOf(12129)},
		{"drone-api-token", "dronesToken", b62(12130, 32), ""},
		{"zabbix-api-token", "ZABBIX_API_TOKEN", hx(12131, 64), hx(12131, 64)},
	}
	for _, c := range cases {
		d := ByID(c.id)
		if d == nil {
			t.Fatalf("%s: not registered", c.id)
		}
		in := &Input{Value: c.value, Key: c.key}
		var got []string
		for _, sp := range d.RunGated(in) {
			if sp.Dropped != "" {
				continue // listed with a reason, not reported as this format
			}
			got = append(got, sp.Secret)
		}
		if c.want == "" && len(got) > 0 {
			t.Errorf("%s: %q matched %v", c.id, c.value, got)
		}
		if c.want != "" && strings.Join(got, ",") != c.want {
			t.Errorf("%s: %q got %v, want %q", c.id, c.value, got, c.want)
		}
	}
}
