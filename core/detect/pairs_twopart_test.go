package detect

import "testing"

// Every companion pattern names a detector that exists: zpair.go skips an
// id it cannot resolve, so a misspelt one would silently leave the
// provider's two-part check without the value it needs.
func TestEveryPairSpecNamesADetector(t *testing.T) {
	seen := map[string]bool{}
	for _, p := range pairSpecs {
		if d := ByID(p.id); d == nil {
			t.Errorf("%s: no such detector", p.id)
			continue
		} else if d.Pair == nil {
			t.Errorf("%s: Pair was not set", p.id)
		}
		if seen[p.id] {
			t.Errorf("%s: two companion patterns; the last one wins", p.id)
		}
		seen[p.id] = true
	}
}

// The two-part companion is read out of source that looks like the
// config a key is found in.
func TestPairK2FindsTheCompanion(t *testing.T) {
	cases := []struct {
		id     string
		src    string
		secret string
		want   string
	}{
		{"atlassian-api-token",
			"JIRA_EMAIL=ops@example.com\nJIRA_API_TOKEN=ATATT3xFfGF0T4lLpQ\n",
			"ATATT3xFfGF0T4lLpQ", "ops@example.com"},
		{"cloudflare-global-api-key",
			`{"cloudflare":{"email":"dns@example.com","api_key":"0123456789abcdef0123456789abcdef01234"}}`,
			"0123456789abcdef0123456789abcdef01234", "dns@example.com"},
		{"apifonica-api-token",
			"accountSid = 'ac0123456789abcdef0123456789abcdef'\n",
			"tok", "ac0123456789abcdef0123456789abcdef"},
		{"intra42-secret",
			"UID=u-s4t2ud-" + str64 + "\nSECRET=s-s4t2ud-x\n",
			"s-s4t2ud-x", "u-s4t2ud-" + str64},
		{"judgeme-private-token",
			"shop_domain: acme-store.myshopify.com\n",
			"tok", "acme-store.myshopify.com"},
		{"chargebee-api-key",
			"const site = \"https://acme-test.chargebee.com\";\n",
			"tok", "acme-test"},
		{"larksuiteapikey-key",
			"app_id: cli_a1b2c3d4e5f6a1b2\n",
			"tok", "cli_a1b2c3d4e5f6a1b2"},
		{"sumologic-access-token",
			"SUMO_ACCESS_ID=suAbCdEfGhIjKl\n",
			"tok", "suAbCdEfGhIjKl"},
		{"mongodb-atlas-sa",
			"MONGODB_ATLAS_CLIENT_ID=mdb_sa_id_0123456789abcdef01234567\n",
			"tok", "mdb_sa_id_0123456789abcdef01234567"},
		{"nutritionix-key",
			"x-app-id: 0a1b2c3d\nx-app-key: deadbeef\n",
			"deadbeef", "0a1b2c3d"},
	}
	for _, c := range cases {
		d := ByID(c.id)
		if d == nil || d.Pair == nil {
			t.Errorf("%s: no companion pattern", c.id)
			continue
		}
		at := len(c.src) / 2
		if got := d.Pair([]byte(c.src), at, c.secret); got != c.want {
			t.Errorf("%s: got %q, want %q", c.id, got, c.want)
		}
	}
}

const str64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
