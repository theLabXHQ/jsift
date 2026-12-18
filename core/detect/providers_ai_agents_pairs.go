package detect

// Companion values of the providers_ai_agents_named.go secrets whose documented check needs
// a second value: the HackerOne API token
// identifier (the Basic auth user), the WeCom corp ID and the DingTalk
// AppKey (Client ID), each sent with the secret to the provider.
var _ = func() bool {
	pairSpecs = append(pairSpecs, []struct {
		id   string
		kws  []string
		body string
	}{
		{"hackerone-api-token", []string{"api_identifier", "api-identifier", "apiidentifier", "token_identifier", "identifier", "api_username", "api-username", "apiusername", "h1_username", "hackerone_username", "hackerone_user"},
			`[=:"'\s]\s*["']?([A-Za-z0-9][A-Za-z0-9_\-]{1,63})\b`},
		{"wecom-corp-secret", []string{"corpid", "corp_id", "corp-id"}, `[=:"'\s]\s*["']?((?:ww|wx)[0-9a-f]{16})\b`},
		{"dingtalk-app-secret", []string{"appkey", "app_key", "app-key", "client_id", "clientid", "client-id"},
			`[=:"'\s]\s*["']?(ding[0-9a-z]{12,28})\b`},
	}...)
	return true
}()
