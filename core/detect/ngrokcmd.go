package detect

import "regexp"

// ngrok's own setup line puts the agent's authtoken on the command line:
// `ngrok authtoken <token>`, `ngrok config add-authtoken <token>`,
// `ngrok http 80 --authtoken=<token>`. README files, notebooks (!ngrok
// authtoken ...) and setup scripts copy it as is. The ngrok-api-key
// detector reads the same token shape only as a whole value under an
// ngrok name, which a command line never is.
var ngrokCmdToken = regexp.MustCompile(`\bngrok\b[^\n]{0,60}?(?:\s|--)(?:add-)?authtoken[\s=]+["']?([1-9][0-9A-Za-z]{20,32}_[0-9A-Za-z]{17,32})\b`)

func ngrokCommandToken(in Input) []Span {
	var out []Span
	for _, m := range ngrokCmdToken.FindAllStringSubmatchIndex(in.Value, -1) {
		v := in.Value[m[2]:m[3]]
		if !tokenBody(v) {
			continue
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: v})
	}
	return out
}

func init() {
	Register(&Detector{
		ID: "ngrok-authtoken-command", Name: "ngrok authtoken on a command line", Kind: Secret, Severity: High,
		Keywords:  []string{"authtoken"},
		Match:     ngrokCommandToken,
		Redact:    [2]int{4, 4},
		CheckNote: "The agent authtoken from `ngrok authtoken` / `ngrok config add-authtoken`: it lets anyone open tunnels on the account.",
		Source:    "https://ngrok.com/docs/agent/cli/#ngrok-config-add-authtoken",
		Examples: []Example{
			{`const setup = "ngrok config add-authtoken 2Rk8fQx3LmVb7NcT1pWz9AeYhGu_4sJd6KqF2nXo8RtLvMbC";`, `2Rk8fQx3LmVb7NcT1pWz9AeYhGu_4sJd6KqF2nXo8RtLvMbC`},
			{`const cell = "!ngrok authtoken 2Pq7Xn4LbVk9TzRw3MyAe6CdHf_t5Jg8KsN2WuQx7BvLmRa";`, `2Pq7Xn4LbVk9TzRw3MyAe6CdHf_t5Jg8KsN2WuQx7BvLmRa`},
		},
		NotMatch: []string{
			`const doc = "ngrok config add-authtoken <YOUR_AUTHTOKEN>";`,
			`const doc = "ngrok authtoken $NGROK_AUTHTOKEN";`,
		},
	})
}
