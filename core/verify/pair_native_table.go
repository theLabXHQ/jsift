package verify

// Generated: two-part checks for jsift's own detectors, mapped onto
// the provider's check where its pattern finds
// jsift's example (see pair_table.go for the rules).
var pairNativeChecks = []simpleCheck{
	{"confluent-access-token", "confluent", "https://api.confluent.cloud/iam/v2/api-keys/{secret}", []string{"Authorization", "Basic {b64:{secret}:{pair}}"}},
	{"confluent-secret-key", "confluent", "https://api.confluent.cloud/iam/v2/api-keys/{secret}", []string{"Authorization", "Basic {b64:{secret}:{pair}}"}},
	{"facebook-secret", "facebookoauth", "https://graph.facebook.com/app?access_token={pair}|{secret}", []string{}},
	{"mixpanel-api-secret", "mixpanel", "https://mixpanel.com/api/app/me", []string{"Authorization", "Basic {b64:{pair}:{secret}}"}},
}

func init() {
	for _, c := range pairNativeChecks {
		if _, has := registry[c.detector]; has {
			continue
		}
		if v := c.verifier(); v != nil {
			v.Control = true
			Register(v)
		}
	}
}
