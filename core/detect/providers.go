package detect

import (
	"encoding/base32"
	"encoding/base64"
	"encoding/binary"
	"hash/crc32"
	"regexp"
	"strconv"
	"strings"
)

// Fake, format-valid values used in examples. They are random and grant
// nothing.
const (
	exGitHub    = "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"
	exNpm       = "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"
	exAWSID     = "AKIAIVUMC4LVLFFRUUIT"
	exAWSSecret = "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"
	exB62a      = "HzcrWZFyWdaPCQCQfFmSsUpl"
	exB62b      = "9CfpCbZeEhARnM82m6cgPV5S"
	exB62c      = "vnseWhsG1XxU6baYSjflhOy1"
	exB62x40    = "CjKnGfiHH0NKszXvrIhwn6SSZILbepBts15Jtzi4"
	exHex32a    = "6b18ae00b739f2ca1617dd7c5b99e1cb"
	exHex32b    = "36d61901a5b2aee9c8c24dcd72e3b1c7"
	exHex32c    = "2f38d9366460ada2ddc06f83f0ba7f58"
	exB36x32    = "5as9xrzs30zd2guj9vn767bkpthbvgo9"
	exMG2       = "4614f3f89245298f5e89c84ff7a44363-0bc26e4a-824fd210"
	exHex40     = "2b23fd92dfda70d4a69b1aae1bc14d870dd6d3df"
	exHex64     = "bc760c999d5604e9b2618db29fda1b04a7e2361a6d0d53f9822a3a1e0aeae823"
	exURL64     = "6P_32M_XmdUMi5cDQ_xwLQ_GREy4vu0TjVv3HCgw7dyJyqBX8dmscKwqtNESblJu"
	exURL95     = "uaOZBFFxrowZMx4KxPdonQ3eZKQo2GvqMOs_uk0SPIUHwzxxloZw4dvPdfvO00lygzTVEHWzQslOCkqNTiZIWcK-QLkXHDr"
	exAZ34      = "InFALGaGCxVAJvdMtZMgXIwCwATmYvCWCO"
	exURL35     = "EI_naXEzkB1cvP8FwcXZaejQxUiQuJ3aw_v"
	exURL38     = "RvUJNzW1duUtIoTV8lQfxYwaUbz7zHpnEdHIZJ"
	exB62x22    = "Hwv0cGMOFJLrIIDuWyUAnp"
	exB62x59    = "ytwnacrzyEJSCbZAs954zTUVn0jNuIzZwDdITW4MIfiC4OEExuAP8dxhojZ"
	exURL43     = "YNj1qJW9phXmyBcoKF9LAxdJazqb_Ys6DbYr4-xA_B-"
	exB64x88    = "B73HB4gNDn8NChmWYmncGZeJP5Lvs0+9TP1/hgeYgDQ9V+3oveayGNS6d2mJz2cR4BW7mL5X8R4rNAxwnaKj0g=="
	exUUID      = "04e73f66-1762-4306-41a9-ea8ece81211c"
)

func init() {
	Register(providers()...)
}

func providers() []*Detector {
	return []*Detector{
		// ---- Cloud ----
		{
			ID: "aws-access-key-id", Name: "AWS access key ID", Kind: Secret, Severity: High,
			Keywords: []string{"AKIA", "ASIA", "ABIA", "ACCA"},
			// The body is base32 (A-Z, 2-7), but the wider charset is
			// what is matched here: a value holding 0, 1, 8 or 9 cannot
			// be a real key, and awsKeyID reports it at info with that
			// reason rather than letting it disappear.
			Pattern: lazyBoundary(`(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`),
			Match:   awsKeyID,
			Redact:  [2]int{8, 4},
			Source:  "https://docs.aws.amazon.com/IAM/latest/UserGuide/reference_identifiers.html#identifiers-unique-ids",
			Examples: []Example{
				{`var c={accessKeyId:"` + exAWSID + `"}`, exAWSID},
				{`var a=["AK","IA","` + exAWSID[4:] + `"].join("")`, exAWSID},
			},
			NotMatch: []string{"AKIA1234", "XAKIAIVUMC4LVLFFRUUITX"},
		},
		{
			ID: "aws-secret-access-key", Name: "AWS secret access key", Kind: Secret, Severity: Critical,
			Match:   awsSecret,
			Context: []string{"secret", "aws"},
			Redact:  [2]int{4, 4},
			Source:  "https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html",
			Examples: []Example{
				{`const cfg={accessKeyId:"` + exAWSID + `",secretAccessKey:"` + exAWSSecret + `"}`, exAWSSecret},
			},
			NotMatch: []string{exAWSSecret},
		},
		{
			ID: "azure-storage-connection-string", Name: "Azure storage connection string", Kind: Secret, Severity: Critical,
			Keywords: []string{"AccountKey="},
			Pattern:  Lazy(`DefaultEndpointsProtocol=https?;AccountName=[a-z0-9]{3,24};AccountKey=(?P<secret>[A-Za-z0-9+/]{86}==)`),
			Redact:   [2]int{4, 4},
			Source:   "https://learn.microsoft.com/en-us/azure/storage/common/storage-configure-connection-string",
			Examples: []Example{{`var s="DefaultEndpointsProtocol=https;AccountName=acmeprod;AccountKey=` + exB64x88 + `;EndpointSuffix=core.windows.net"`, exB64x88}},
		},
		{
			ID: "google-api-key", Name: "Google API key", Kind: Review, Severity: Medium,
			Keywords:  []string{"AIza"},
			Pattern:   lazyBoundary(`AIza[0-9A-Za-z_\-]{35}`),
			Redact:    [2]int{8, 4},
			CheckNote: "Shipped Google keys are expected for Maps/Firebase, but an unrestricted key also works for every API enabled on the project (Gemini, billable Cloud APIs). Check HTTP referrer and API restrictions in the Cloud console.",
			Source:    "https://cloud.google.com/docs/authentication/api-keys",
			Examples:  []Example{{`firebase.initializeApp({apiKey:"AIza` + exURL35 + `",authDomain:"x.firebaseapp.com"})`, "AIza" + exURL35}},
		},
		{
			ID: "digitalocean-token", Name: "DigitalOcean token", Kind: Secret, Severity: Critical,
			Keywords: []string{"dop_v1_", "doo_v1_", "dor_v1_"},
			Pattern:  lazyBoundary(`do[opr]_v1_[a-f0-9]{64}`),
			Redact:   [2]int{11, 4},
			Source:   "https://docs.digitalocean.com/reference/api/create-personal-access-token/",
			Examples: []Example{{`h={Authorization:"Bearer dop_v1_` + exHex64 + `"}`, "dop_v1_" + exHex64}},
		},
		// ---- Source control and package registries ----
		{
			ID: "github-token", Name: "GitHub token", Kind: Secret, Severity: Critical,
			Keywords: []string{"ghp_", "gho_", "ghu_", "ghs_", "ghr_"},
			// refresh tokens (ghr_) are 76 characters after the prefix
			Pattern:      lazyBoundary(`(?:ghr_[A-Za-z0-9]{76}|gh[pousr]_[A-Za-z0-9]{36})`),
			Checksum:     crc32Base62,
			ChecksumSoft: []string{"ghs_"}, // installation tokens: not enforced by GitHub's own scanners
			Redact:       [2]int{8, 4},
			Source:       "https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/",
			Examples:     []Example{{`var t="` + exGitHub + `"`, exGitHub}},
		},
		{
			// ghs_APPID_JWT, ~520 characters, stateless: GitHub states the
			// JWT "cannot nor should not be validated by a client app", so
			// jsift matches the documented layout and checks nothing in it.
			// The JWT's two dots are what separate this from the older
			// opaque ghs_ + 36 form, which github-token still covers.
			ID: "github-app-installation-token", Name: "GitHub App installation token", Kind: Secret, Severity: Critical,
			Keywords:  []string{"ghs_"},
			Pattern:   lazyBoundary(`ghs_[A-Za-z0-9]{1,20}_[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{40,}\.[A-Za-z0-9_\-]{20,}`),
			Redact:    [2]int{8, 4},
			Source:    "https://github.blog/changelog/2026-04-24-notice-about-upcoming-new-format-for-github-app-installation-tokens/",
			CheckNote: "An installation token is short-lived (one hour) but reaches every repository the app is installed on.",
			Examples: []Example{{`var t="ghs_12345_` + exB62x22 + "." + exB62x59 + exB62x22 + "." + exB62x40 + `"`,
				"ghs_12345_" + exB62x22 + "." + exB62x59 + exB62x22 + "." + exB62x40}},
		},
		{
			// organization API keys carry no live/test segment: Stripe
			// documents "Organization API keys all have the same sk_org
			// prefix, regardless of their permission levels."
			ID: "stripe-org-key", Name: "Stripe organization API key", Kind: Secret, Severity: Critical,
			Keywords:  []string{"sk_org_"},
			Pattern:   lazyBoundary(`sk_org_[A-Za-z0-9]{20,247}`),
			Redact:    [2]int{10, 4},
			CheckNote: "An organization key manages several Stripe accounts at once, so it is worse than a single account's secret key.",
			Source:    "https://docs.stripe.com/keys/organization-api-keys",
			Examples:  []Example{{`var k="sk_org_` + exB62x40 + `"`, "sk_org_" + exB62x40}},
		},
		{
			ID: "github-fine-grained-token", Name: "GitHub fine-grained token", Kind: Secret, Severity: Critical,
			Keywords: []string{"github_pat_"},
			Pattern:  lazyBoundary(`github_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}`),
			Redact:   [2]int{15, 4},
			Source:   "https://docs.github.com/en/authentication/keeping-your-account-and-data-secure/managing-your-personal-access-tokens",
			Examples: []Example{{`var t="github_pat_` + exB62x22 + "_" + exB62x59 + `"`, "github_pat_" + exB62x22 + "_" + exB62x59}},
		},
		{
			ID: "gitlab-token", Name: "GitLab token", Kind: Secret, Severity: Critical,
			Keywords: []string{"glpat-", "gldt-", "glrt-", "glrtr-", "glptt-", "gloas-", "glsoat-", "glcbt-", "glft-", "glimt-", "glagent-", "glwt-", "glffct-", "glrct-"},
			// Routable tokens (2025+) come in two documented forms: a
			// versioned one with a base36 version segment, and a
			// non-versioned one with none. Both end in nine base36
			// characters (two of length, seven of CRC32). Matching only
			// the versioned form made jsift stop at the first dot and
			// report a truncated secret for the other.
			Pattern:  lazyBoundary(`gl(?:pat|dt|rt|rtr|ptt|oas|soat|cbt|ft|imt|agent|wt|ffct|rct)-[A-Za-z0-9_\-]{20,}(?:(?:\.[0-9a-z]{1,2})?\.[0-9a-z]{9})?`),
			Checksum: gitlabRoutable,
			Redact:   [2]int{10, 4},
			Source:   "https://docs.gitlab.com/security/tokens/",
			Examples: []Example{{`fetch(u,{headers:{"PRIVATE-TOKEN":"glpat-` + exB62x22 + `"}})`, "glpat-" + exB62x22}},
		},
		{
			ID: "npm-token", Name: "npm access token", Kind: Secret, Severity: Critical,
			Keywords: []string{"npm_"},
			Pattern:  lazyBoundary(`npm_[A-Za-z0-9]{36}`),
			Checksum: crc32Base62,
			Redact:   [2]int{8, 4},
			Source:   "https://github.blog/security/announcing-npms-new-access-token-format/",
			Examples: []Example{{`var n="` + exNpm + `"`, exNpm}},
		},
		{
			ID: "pypi-token", Name: "PyPI API token", Kind: Secret, Severity: High,
			Keywords: []string{"pypi-AgEIcHlwaS5vcmc", "pypi-AgENdGVzdC5weXBpLm9yZw"},
			Pattern:  lazyBoundary(`pypi-(?:AgEIcHlwaS5vcmc|AgENdGVzdC5weXBpLm9yZw)[A-Za-z0-9_\-]{50,}`),
			Redact:   [2]int{12, 4},
			Source:   "https://pypi.org/help/#apitoken",
			Examples: []Example{{`t="pypi-AgEIcHlwaS5vcmc` + exURL64 + `"`, "pypi-AgEIcHlwaS5vcmc" + exURL64}},
		},
		// ---- Payments ----
		{
			ID: "stripe-secret-key", Name: "Stripe secret or restricted key", Kind: Secret, Severity: Critical,
			Keywords: []string{"sk_live_", "rk_live_", "sk_test_", "rk_test_"},
			Match:    stripeSecret,
			Redact:   [2]int{12, 4},
			Source:   "https://docs.stripe.com/keys",
			Examples: []Example{
				{`const stripe=require("stripe")("sk_live_` + exB62a + `")`, "sk_live_" + exB62a},
				{`var k="sk_"+"live_"+"` + exB62b + `"`, "sk_live_" + exB62b},
			},
		},
		{
			ID: "stripe-publishable-key", Name: "Stripe publishable key", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"pk_live_", "pk_test_"},
			Match:     stripePublishable,
			Redact:    [2]int{12, 4},
			CheckNote: "Publishable keys are meant for client code. Check that the matching secret key (sk_live_) is not in the bundle.",
			Source:    "https://docs.stripe.com/keys",
			Examples:  []Example{{`Stripe("pk_live_` + exB62c + `")`, "pk_live_" + exB62c}},
		},
		{
			// whsec_ is the Standard Webhooks prefix: the spec gives it for
			// "easy identification", with a base64 body of 24 to 64 bytes
			// (32 to 88 characters). Stripe, OpenAI, Anthropic and every
			// other implementation use the same prefix, so the detector
			// names the class and the context names the provider.
			ID: "webhook-signing-secret", Name: "Webhook signing secret (whsec_)", Kind: Secret, Severity: High,
			Keywords: []string{"whsec_"},
			Pattern:  lazyBoundary(`whsec_[A-Za-z0-9+/=_\-]{32,88}`),
			Redact:   [2]int{10, 4},
			Source:   "https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md",
			Examples: []Example{{`var w="whsec_` + exB62x40 + `"`, "whsec_" + exB62x40}},
		},
		{
			// the asymmetric pair from the same spec: whsk_ is the private
			// half and whpk_ the public one, which is meant to be shared.
			ID: "webhook-signing-private-key", Name: "Webhook signing private key (whsk_)", Kind: Secret, Severity: High,
			Keywords: []string{"whsk_"},
			Pattern:  lazyBoundary(`whsk_[A-Za-z0-9+/=_\-]{32,120}`),
			Redact:   [2]int{9, 4},
			Source:   "https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md",
			Examples: []Example{{`var w="whsk_` + exB62x40 + `"`, "whsk_" + exB62x40}},
		},
		{
			ID: "webhook-signing-public-key", Name: "Webhook signing public key (whpk_)", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"whpk_"},
			Pattern:   lazyBoundary(`whpk_[A-Za-z0-9+/=_\-]{32,120}`),
			CheckNote: "The public half verifies signatures; it is meant to be published. Check that the private half (whsk_) is not in the bundle too.",
			Source:    "https://github.com/standard-webhooks/standard-webhooks/blob/main/spec/standard-webhooks.md",
			Examples:  []Example{{`var w="whpk_` + exB62x40 + `"`, "whpk_" + exB62x40}},
		},
		{
			ID: "square-token", Name: "Square access token or secret", Kind: Secret, Severity: Critical,
			Keywords: []string{"EAAA", "sq0csp-", "sq0atp-"},
			Pattern:  lazyBoundary(`(?:EAAA[A-Za-z0-9_\-]{60}|sq0csp-[A-Za-z0-9_\-]{43}|sq0atp-[A-Za-z0-9_\-]{22})`),
			Redact:   [2]int{8, 4},
			Source:   "https://developer.squareup.com/docs/build-basics/access-tokens",
			Examples: []Example{{`t="sq0csp-` + exURL43 + `"`, "sq0csp-" + exURL43}},
		},
		// ---- Messaging and email ----
		{
			ID: "slack-token", Name: "Slack token", Kind: Secret, Severity: Critical,
			Keywords: []string{"xoxb-", "xoxp-", "xoxa-", "xoxr-", "xoxs-", "xoxe", "xwfp-"},
			// xoxe.xapp- is the rotating app-level token and xwfp- the
			// workflow token; xoxa-, xoxr- and xoxs- are legacy and appear
			// in no current Slack documentation.
			Pattern:  lazyBoundary(`(?:xox(?:[bpars]|e(?:\.(?:xox[bp]|xapp))?)|xwfp)-[0-9A-Za-z\-]{10,}`),
			Redact:   [2]int{10, 4},
			Source:   "https://api.slack.com/concepts/token-types",
			Examples: []Example{{`var s="xoxb-7302948561-6029384756102-` + exB62a + `"`, "xoxb-7302948561-6029384756102-" + exB62a}},
		},
		{
			ID: "slack-webhook", Name: "Slack incoming webhook", Kind: Secret, Severity: High,
			Keywords: []string{"hooks.slack.com"},
			Pattern:  Lazy(`https://hooks\.slack\.com/(?:services|workflows|triggers)/T[A-Z0-9]{6,}/[A-Z0-9]{6,}/[A-Za-z0-9]{20,}`),
			Redact:   [2]int{40, 4},
			Source:   "https://api.slack.com/messaging/webhooks",
			Examples: []Example{{`post("https://hooks.slack.com/services/T0ABCDEF1/B0ABCDEF2/` + exB62a + `")`, "https://hooks.slack.com/services/T0ABCDEF1/B0ABCDEF2/" + exB62a}},
		},
		{
			ID: "discord-webhook", Name: "Discord webhook", Kind: Secret, Severity: High,
			Keywords: []string{"/api/webhooks/"},
			Pattern:  Lazy(`https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d{17,20}/[A-Za-z0-9_\-]{60,}`),
			Redact:   [2]int{40, 4},
			Source:   "https://discord.com/developers/docs/resources/webhook",
			Examples: []Example{{`u="https://discord.com/api/webhooks/918273645546372819/` + exURL64 + `"`, "https://discord.com/api/webhooks/918273645546372819/" + exURL64}},
		},
		{
			ID: "discord-bot-token", Name: "Discord bot token", Kind: Secret, Severity: Critical,
			Match:    requireContext(boundary(`[MNO][A-Za-z0-9_\-]{23,25}\.[A-Za-z0-9_\-]{6}\.[A-Za-z0-9_\-]{27,38}`), "discord", "bot"),
			Redact:   [2]int{6, 4},
			Source:   "https://discord.com/developers/docs/reference#authentication",
			Examples: []Example{{`const discordToken="MTA` + exB62x22 + `.Gx1a2b.` + exURL35[:30] + `"`, "MTA" + exB62x22 + ".Gx1a2b." + exURL35[:30]}},
		},
		{
			ID: "telegram-bot-token", Name: "Telegram bot token", Kind: Secret, Severity: High,
			Keywords: []string{":AA"},
			Pattern:  Lazy(`(?:^|[^A-Za-z0-9_\-]|/bot)(?P<secret>\d{8,10}:AA[A-Za-z0-9_\-]{33})(?:$|[^A-Za-z0-9_\-])`),
			Redact:   [2]int{12, 4},
			Source:   "https://core.telegram.org/bots/api#authorizing-your-bot",
			Examples: []Example{{`fetch("https://api.telegram.org/bot"+"728394615:AA` + exURL35[:33] + `"+"/sendMessage")`, "728394615:AA" + exURL35[:33]}},
		},
		{
			ID: "twilio-api-key", Name: "Twilio API key SID", Kind: Secret, Severity: Medium,
			Keywords: []string{"SK"},
			Match:    requireContext(boundary(`SK[0-9a-f]{32}`), "twilio", "sid", "key"),
			Redact:   [2]int{6, 4},
			Source:   "https://www.twilio.com/docs/iam/api-keys",
			Examples: []Example{{`twilioKeySid="SK` + exHex32a + `"`, "SK" + exHex32a}},
		},
		{
			ID: "twilio-auth-token", Name: "Twilio auth token", Kind: Secret, Severity: Critical,
			Match:    requireKeyAll(regexp.MustCompile(`^(?P<secret>[0-9a-f]{32})$`), []string{"twilio"}, []string{"token", "secret"}),
			Redact:   [2]int{4, 4},
			Source:   "https://www.twilio.com/docs/iam/credentials/api",
			Examples: []Example{{`var twilioAuthToken="` + exHex32b + `"`, exHex32b}},
		},
		{
			ID: "sendgrid-api-key", Name: "SendGrid API key", Kind: Secret, Severity: Critical,
			Keywords: []string{"SG."},
			Pattern:  lazyBoundary(`SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}`),
			Redact:   [2]int{8, 4},
			Source:   "https://www.twilio.com/docs/sendgrid/ui/account-and-settings/api-keys",
			Examples: []Example{{`k="SG.` + exB62x22 + "." + exURL43 + `"`, "SG." + exB62x22 + "." + exURL43}},
		},
		{
			// The legacy key's body is base36, not hex: a key like
			// key-5as9xrzs30zd2guj9vn767bkpthbvgo9 holds letters past f,
			// and a hex-only pattern read it as no key at all.
			ID: "mailgun-api-key", Name: "Mailgun API key", Kind: Secret, Severity: High,
			Keywords: []string{"key-"},
			Pattern:  lazyBoundary(`key-[0-9a-z]{32}`),
			Redact:   [2]int{8, 4},
			Source:   "https://documentation.mailgun.com/docs/mailgun/api-reference/authentication",
			Examples: []Example{
				{`mg={apiKey:"key-` + exHex32c + `"}`, "key-" + exHex32c},
				{`$client = new Mailgun('key-` + exB36x32 + `');`, "key-" + exB36x32},
			},
		},
		{
			// The current key is 32 hex, a dash, 8 hex, a dash, 8 hex:
			// distinctive enough to stand on its own, and neither clean
			// corpus holds the shape even once.
			ID: "mailgun-api-key-v2", Name: "Mailgun API key (current format)", Kind: Secret, Severity: High,
			Pattern:   lazyBoundary(`[0-9a-f]{32}-[0-9a-f]{8}-[0-9a-f]{8}`),
			Redact:    [2]int{8, 4},
			CheckNote: "Mailgun account API: sends mail from the account's verified domains (phishing that passes SPF/DKIM), reads logs and stored messages.",
			Source:    "https://documentation.mailgun.com/docs/mailgun/api-reference/authentication",
			Examples: []Example{
				{`mg={apiKey:"` + exMG2 + `"}`, exMG2},
				{`"credentials":{"api_key":"` + exMG2 + `"}`, exMG2},
			},
		},
		// ---- AI APIs ----
		{
			ID: "openai-api-key", Name: "OpenAI API key", Kind: Secret, Severity: Critical,
			Keywords: []string{"T3BlbkFJ"},
			Pattern:  lazyBoundary(`sk-(?:proj-|svcacct-|admin-|None-)?[A-Za-z0-9_\-]{16,}T3BlbkFJ[A-Za-z0-9_\-]{16,}`),
			Redact:   [2]int{8, 4},
			Source:   "https://developers.openai.com/api/docs/api-reference/authentication",
			Examples: []Example{{`new OpenAI({apiKey:"sk-proj-` + exB62a + `T3BlbkFJ` + exB62b + `"})`, "sk-proj-" + exB62a + "T3BlbkFJ" + exB62b}},
		},
		{
			ID: "anthropic-api-key", Name: "Anthropic API key", Kind: Secret, Severity: Critical,
			Keywords: []string{"sk-ant-"},
			Pattern:  lazyBoundary(`sk-ant-(?:api|admin|sid)\d{2}-[A-Za-z0-9_\-]{80,}`),
			Redact:   [2]int{14, 4},
			Source:   "https://platform.claude.com/docs/en/api/overview",
			Examples: []Example{{`h["x-api-key"]="sk-ant-api03-` + exURL95 + `AA"`, "sk-ant-api03-" + exURL95 + "AA"}},
		},
		{
			ID: "huggingface-token", Name: "Hugging Face token", Kind: Secret, Severity: High,
			Keywords: []string{"hf_"},
			// user access tokens are hf_ + 34; OAuth access and refresh
			// tokens are hf_oauth_ + a longer body with separators
			Pattern: lazyBoundary(`(?:hf_oauth_[A-Za-z0-9_\-]{20,}|hf_[A-Za-z0-9]{34})`),
			Redact:  [2]int{6, 4},
			Source:  "https://huggingface.co/docs/hub/en/security-tokens",
			Examples: []Example{{`t="hf_` + exAZ34 + `"`, "hf_" + exAZ34},
				{`t="hf_oauth_` + exAZ34 + `"`, "hf_oauth_" + exAZ34}},
		},
		// ---- Auth, backend-as-a-service ----
		{
			ID: "supabase-secret-key", Name: "Supabase secret key", Kind: Secret, Severity: Critical,
			Keywords: []string{"sb_secret_"},
			Pattern:  lazyBoundary(`sb_secret_[A-Za-z0-9_\-]{20,}`),
			Redact:   [2]int{14, 4},
			Source:   "https://supabase.com/docs/guides/api/api-keys",
			Examples: []Example{{`createClient(u,"sb_secret_` + exB62x40 + `")`, "sb_secret_" + exB62x40}},
		},
		{
			ID: "supabase-publishable-key", Name: "Supabase publishable key", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"sb_publishable_"},
			Pattern:   lazyBoundary(`sb_publishable_[A-Za-z0-9_\-]{20,}`),
			Redact:    [2]int{18, 4},
			CheckNote: "Publishable keys are meant for client code; the protection is Row Level Security. Check that RLS is enabled on every exposed table.",
			Source:    "https://supabase.com/docs/guides/api/api-keys",
			Examples:  []Example{{`createClient(u,"sb_publishable_` + exB62x40 + `")`, "sb_publishable_" + exB62x40}},
		},
		{
			ID: "supabase-access-token", Name: "Supabase personal access token", Kind: Secret, Severity: Critical,
			Keywords: []string{"sbp_"},
			Pattern:  lazyBoundary(`sbp_[a-f0-9]{40}`),
			Redact:   [2]int{8, 4},
			Source:   "https://supabase.com/docs/reference/api/introduction",
			Examples: []Example{{`t="sbp_` + exHex40 + `"`, "sbp_" + exHex40}},
		},
		{
			ID: "clerk-publishable-key", Name: "Clerk publishable key", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"pk_live_", "pk_test_"},
			Match:     clerkPublishable,
			Redact:    [2]int{12, 4},
			CheckNote: "Clerk publishable keys are meant for client code. Check that the sk_live_ secret key is not shipped.",
			Source:    "https://clerk.com/docs/deployments/clerk-environment-variables",
			Examples:  []Example{{`<ClerkProvider publishableKey="pk_live_Y2xlcmsuYWNtZS5jb20k">`, "pk_live_Y2xlcmsuYWNtZS5jb20k"}},
		},
		{
			ID: "mapbox-secret-token", Name: "Mapbox secret token", Kind: Secret, Severity: High,
			Keywords: []string{"sk.eyJ"},
			Pattern:  lazyBoundary(`sk\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`),
			Redact:   [2]int{10, 4},
			Source:   "https://docs.mapbox.com/accounts/guides/tokens/",
			Examples: []Example{{`t="sk.eyJ1IjoiYWNtZSJ9.` + exURL43 + `"`, "sk.eyJ1IjoiYWNtZSJ9." + exURL43}},
		},
		{
			ID: "mapbox-public-token", Name: "Mapbox public token", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"pk.eyJ"},
			Pattern:   lazyBoundary(`pk\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`),
			Redact:    [2]int{10, 4},
			CheckNote: "Public tokens are meant for client code. Check URL restrictions and that the token has only public scopes.",
			Source:    "https://docs.mapbox.com/accounts/guides/tokens/",
			Examples:  []Example{{`mapboxgl.accessToken="pk.eyJ1IjoiYWNtZSJ9.` + exURL43 + `"`, "pk.eyJ1IjoiYWNtZSJ9." + exURL43}},
		},
		{
			ID: "algolia-key", Name: "Algolia API key", Kind: Review, Severity: Medium,
			Match:     algoliaKey,
			Refine:    algoliaRefine,
			Redact:    [2]int{4, 4},
			CheckNote: "Search-only keys are meant for client code; admin or write keys are secrets. Check the key's ACL (GET /1/keys/{key}) and that it is search-only.",
			Source:    "https://www.algolia.com/doc/guides/security/api-keys/",
			Examples: []Example{
				{`algoliasearch("ABCDEF1234","` + exHex32a + `")`, exHex32a},
				{`var algoliaAdminKey="` + exHex32b + `"`, exHex32b},
				{`docsearch({appId:"BH4D9OD16A",apiKey:"` + exHex32c + `"})`, exHex32c},
			},
		},
		{
			ID: "sentry-dsn", Name: "Sentry DSN", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"sentry"},
			Pattern:   Lazy(`https://[a-f0-9]{32}(?::[a-f0-9]{32})?@[a-z0-9.\-]*sentry[a-z0-9.\-]*/\d+`),
			Redact:    [2]int{12, 6},
			CheckNote: "DSNs are meant for client code (they only allow sending events). A DSN with a secret part (key:secret@) is legacy and should be rotated.",
			Source:    "https://docs.sentry.io/concepts/key-terms/dsn-explainer/",
			Examples:  []Example{{`Sentry.init({dsn:"https://` + exHex32a + `@o123456.ingest.sentry.io/4504"})`, "https://" + exHex32a + "@o123456.ingest.sentry.io/4504"}},
		},
		{
			ID: "sentry-auth-token", Name: "Sentry auth token", Kind: Secret, Severity: High,
			Keywords: []string{"sntrys_", "sntryu_"},
			Pattern:  lazyBoundary(`sntry[su]_[A-Za-z0-9+/=_\-]{40,}`),
			Redact:   [2]int{10, 4},
			Source:   "https://docs.sentry.io/account/auth-tokens/",
			Examples: []Example{{`t="sntryu_` + exHex64 + `"`, "sntryu_" + exHex64}},
		},
		{
			ID: "posthog-personal-key", Name: "PostHog personal API key", Kind: Secret, Severity: High,
			Keywords: []string{"phx_"},
			Pattern:  lazyBoundary(`phx_[A-Za-z0-9]{39,}`),
			Redact:   [2]int{8, 4},
			Source:   "https://posthog.com/docs/api",
			Examples: []Example{{`k="phx_` + exB62x40 + `"`, "phx_" + exB62x40}},
		},
		{
			ID: "posthog-project-key", Name: "PostHog project API key", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"phc_"},
			Pattern:   lazyBoundary(`phc_[A-Za-z0-9]{39,}`),
			Redact:    [2]int{8, 4},
			CheckNote: "Project keys are meant for client code (they only allow sending events).",
			Source:    "https://posthog.com/docs/api",
			Examples:  []Example{{`posthog.init("phc_` + exB62x40 + `")`, "phc_" + exB62x40}},
		},
		{
			ID: "launchdarkly-key", Name: "LaunchDarkly SDK or API key", Kind: Secret, Severity: High,
			Keywords: []string{"sdk-", "api-"},
			Pattern:  lazyBoundary(`(?:sdk|api)-[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}`),
			Redact:   [2]int{8, 4},
			Source:   "https://launchdarkly.com/docs/home/account/environment/keys",
			Examples: []Example{{`ld.init("sdk-` + exUUID + `")`, "sdk-" + exUUID}},
		},
		{
			ID: "doppler-token", Name: "Doppler token", Kind: Secret, Severity: Critical,
			Keywords: []string{"dp.pt.", "dp.st.", "dp.sa.", "dp.ct.", "dp.scim.", "dp.audit."},
			Pattern:  lazyBoundary(`dp\.(?:pt|st|sa|ct|scim|audit)\.[A-Za-z0-9]{40,44}`),
			Redact:   [2]int{8, 4},
			Source:   "https://docs.doppler.com/reference/auth-token-formats",
			Examples: []Example{{`t="dp.st.` + exB62x40 + `"`, "dp.st." + exB62x40}},
		},
		{
			ID: "vault-token", Name: "HashiCorp Vault token", Kind: Secret, Severity: Critical,
			Keywords: []string{"hvs.", "hvb."},
			Pattern:  lazyBoundary(`hv[sb]\.[A-Za-z0-9_\-]{90,}`),
			Redact:   [2]int{8, 4},
			Source:   "https://developer.hashicorp.com/vault/docs/concepts/tokens#token-prefixes",
			Examples: []Example{{`h={"X-Vault-Token":"hvs.` + exURL95 + `"}`, "hvs." + exURL95}},
		},
		{
			ID: "shopify-token", Name: "Shopify access token", Kind: Secret, Severity: Critical,
			Keywords: []string{"shpat_", "shpca_", "shppa_", "shpss_"},
			Pattern:  lazyBoundary(`shp(?:at|ca|pa|ss)_[a-fA-F0-9]{32}`),
			Redact:   [2]int{10, 4},
			Source:   "https://shopify.dev/docs/apps/build/authentication-authorization/access-tokens",
			Examples: []Example{{`h={"X-Shopify-Access-Token":"shpat_` + exHex32a + `"}`, "shpat_" + exHex32a}},
		},
		{
			ID: "cloudinary-url", Name: "Cloudinary URL with API secret", Kind: Secret, Severity: High,
			Keywords: []string{"cloudinary://"},
			Pattern:  Lazy(`cloudinary://\d{6,}:(?P<secret>[A-Za-z0-9_\-]{20,})@[a-z0-9_\-]+`),
			Redact:   [2]int{4, 4},
			Source:   "https://cloudinary.com/documentation/node_integration#configuration",
			Examples: []Example{{`u="cloudinary://123456789012345:` + exB62a + `@acme"`, exB62a}},
		},
		{
			ID: "recaptcha-key", Name: "reCAPTCHA key", Kind: PublicByDesign, Severity: Info,
			Keywords:  []string{"6L"},
			Match:     recaptcha,
			Refine:    recaptchaRefine,
			Redact:    [2]int{6, 4},
			CheckNote: "Site keys are meant for client code. A key used with siteverify or named secret is the secret key.",
			Source:    "https://developers.google.com/recaptcha/docs/display",
			Examples:  []Example{{`grecaptcha.execute("6L` + exURL38 + `",{action:"x"})`, "6L" + exURL38}},
		},
	}
}

// ---- matchers ----

// Wider than the real alphabet on purpose: see awsKeyID.
var awsIDRe = boundary(`(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}`)

func awsKeyID(in Input) []Span {
	spans := regexSpans(awsIDRe, in.Value)
	for i := range spans {
		if bad := awsNotBase32(spans[i].Secret[4:]); bad != "" {
			// An anonymised or hand-written key: the shape is right and
			// the value is still worth seeing, so it is listed at info
			// with the reason instead of being dropped in silence.
			spans[i].Dropped = "AWS key IDs are base32 (A-Z, 2-7); this one holds " + bad
			continue
		}
		if acct, ok := AWSAccountID(spans[i].Secret); ok {
			spans[i].Extra = map[string]string{"aws_account": acct}
			if c := awsCanary[acct]; c != "" {
				spans[i].Extra["canary"] = c
			}
		}
	}
	return spans
}

// awsNotBase32 names the characters of a key body that AWS's base32
// alphabet does not hold, or "" when every one of them does.
func awsNotBase32(body string) string {
	var bad []string
	seen := map[byte]bool{}
	for i := 0; i < len(body); i++ {
		c := body[i]
		if (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7') || seen[c] {
			continue
		}
		seen[c] = true
		bad = append(bad, string(c))
	}
	return strings.Join(bad, ", ")
}

// awsCanary: AWS accounts that issue honeytoken keys (Thinkst
// canarytokens.org and look-alikes). Using such a key alerts
// whoever planted it, so it is never verified.
var awsCanary = func() map[string]string {
	m := map[string]string{}
	for _, a := range strings.Fields("052310077262 171436882533 534261010715 595918472158 717712589309 819147034852 992382622183 730335385048 266735846894 893192397702") {
		m[a] = "canarytokens.org"
	}
	for _, a := range strings.Fields("044858866125 251535659677 344043088457 351906852752 390477818340 426127672474 427150556519 439872796651 445142720921 465867158099 637958123769 693412236332 732624840810 735421457923 959235150393 982842642351") {
		m[a] = "canary (canarytokens look-alike)"
	}
	return m
}()

// AWSCanary reports the honeytoken issuer of an AWS access key ID.
func AWSCanary(keyID string) string {
	if acct, ok := AWSAccountID(keyID); ok {
		return awsCanary[acct]
	}
	return ""
}

// AWSAccountID decodes the account ID from an access key ID. It does not
// work for old keys starting with AKIAI or AKIAJ.
func AWSAccountID(id string) (string, bool) {
	if len(id) != 20 || strings.HasPrefix(id, "AKIAI") || strings.HasPrefix(id, "AKIAJ") {
		return "", false
	}
	b, err := base32.StdEncoding.WithPadding(base32.NoPadding).DecodeString(id[4:])
	if err != nil || len(b) < 6 {
		return "", false
	}
	var buf [8]byte
	copy(buf[2:], b[:6])
	z := binary.BigEndian.Uint64(buf[:])
	acct := (z & 0x7fffffffff80) >> 7
	return leftPad(strconv.FormatUint(acct, 10), 12), true
}

func leftPad(s string, n int) string {
	for len(s) < n {
		s = "0" + s
	}
	return s
}

var awsSecretRe = regexp.MustCompile(`^(?P<secret>[A-Za-z0-9/+]{40})$`)

func awsSecret(in Input) []Span {
	if !KeyHas(in.Key, "secret") || !(KeyHas(in.Key, "aws", "access", "secretkey") || KeyHas(in.Path, "aws", "s3", "credential")) {
		return nil
	}
	if !mixedClasses(in.Value) {
		return nil
	}
	return regexSpans(awsSecretRe, in.Value)
}

// mixedClasses requires upper, lower and digits, as random keys have.
func mixedClasses(s string) bool {
	var u, l, d bool
	for _, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
			u = true
		case c >= 'a' && c <= 'z':
			l = true
		case c >= '0' && c <= '9':
			d = true
		}
	}
	return u && l && d
}

const base62Alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz"

// crc32Base62 checks GitHub/npm tokens: the last 6 characters are the
// CRC32 of the random part (between the 4-char prefix and the checksum),
// base62-encoded and left-padded with zeros.
func crc32Base62(tok string) bool {
	if len(tok) < 4+6+1 {
		return false
	}
	random := tok[4 : len(tok)-6]
	want := tok[len(tok)-6:]
	var v uint64
	for _, c := range want {
		i := strings.IndexRune(base62Alphabet, c)
		if i < 0 {
			return false
		}
		v = v*62 + uint64(i)
	}
	return uint32(v) == crc32.ChecksumIEEE([]byte(random)) && v <= 0xFFFFFFFF
}

var stripeLookalikes = []string{"clerk", "workos"}

var stripeSKRe = boundary(`[sr]k_(?:live|test)_[A-Za-z0-9]{24,247}`)
var hex40 = regexp.MustCompile(`^[a-z]{2}_(?:live|test)_[a-f0-9]{40}$`)

// stripeSecret skips keys of other providers that share the prefix
// (Paystack: 40 lowercase hex).
func stripeSecret(in Input) []Span {
	var out []Span
	// Clerk and WorkOS secret keys share the sk_ prefix; their own detectors
	// claim them when the key, path or call names the provider.
	if ctxHas(in, stripeLookalikes, nil) {
		return nil
	}
	for _, s := range regexSpans(stripeSKRe, in.Value) {
		if !hex40.MatchString(s.Secret) {
			out = append(out, s)
		}
	}
	return out
}

var stripePKRe = boundary(`pk_(?:live|test)_[A-Za-z0-9]{24,247}`)

func stripePublishable(in Input) []Span {
	var out []Span
	for _, s := range regexSpans(stripePKRe, in.Value) {
		if isClerkKey(s.Secret) || hex40.MatchString(s.Secret) {
			continue
		}
		out = append(out, s)
	}
	return out
}

var clerkPKRe = boundary(`pk_(?:live|test)_[A-Za-z0-9+/=]{10,}`)

func clerkPublishable(in Input) []Span {
	var out []Span
	for _, s := range regexSpans(clerkPKRe, in.Value) {
		if isClerkKey(s.Secret) {
			out = append(out, s)
		}
	}
	return out
}

// isClerkKey: Clerk keys are pk_live_ + base64("<frontend api host>$").
func isClerkKey(k string) bool {
	i := strings.Index(k[3:], "_")
	if i < 0 {
		return false
	}
	body := k[3+i+1:]
	for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding} {
		if b, err := enc.DecodeString(body); err == nil && len(b) > 3 && b[len(b)-1] == '$' && strings.Contains(string(b), ".") {
			return true
		}
	}
	return false
}

var hex32Re = regexp.MustCompile(`^(?P<secret>[a-f0-9]{32})$`)

var algoliaAppID = regexp.MustCompile(`^[A-Z0-9]{10}$`)

func algoliaKey(in Input) []Span {
	ctx := in.context()
	// Algolia's own products are often the only name beside the key:
	// docsearch({appId, apiKey}) and instantsearch() never say "algolia".
	hit := strings.Contains(ctx, "algolia") || strings.Contains(ctx, "docsearch") || strings.Contains(ctx, "instantsearch")
	if !hit {
		// algoliasearch("APPID12345", key) keeps its shape after minification
		for _, s := range in.Siblings {
			if algoliaAppID.MatchString(s) {
				hit = true
				break
			}
		}
	}
	if !hit {
		return nil
	}
	return regexSpans(hex32Re, in.Value)
}

var recaptchaRe = boundary(`6L[A-Za-z0-9_\-]{38}`)

func recaptcha(in Input) []Span {
	return regexSpans(recaptchaRe, in.Value)
}

func algoliaRefine(in Input, _ Span) (Kind, Severity, string) {
	ctx := strings.ToLower(in.Key + " " + in.Path)
	switch {
	case strings.Contains(ctx, "admin") || strings.Contains(ctx, "write") || strings.Contains(ctx, "secret"):
		return Secret, Critical, "Named as an admin/write key: admin keys can read, change and delete every index."
	case strings.Contains(ctx, "search") || strings.Contains(in.Call, "algoliasearch") || strings.Contains(ctx, "public"):
		return PublicByDesign, Info, ""
	}
	return Review, Medium, ""
}

func recaptchaRefine(in Input, _ Span) (Kind, Severity, string) {
	ctx := in.context()
	if strings.Contains(ctx, "secret") || strings.Contains(ctx, "siteverify") {
		return Secret, High, "Used as the reCAPTCHA secret key: it lets anyone pass server-side verification."
	}
	return PublicByDesign, Info, ""
}

// requireContext runs re only when the key, path or call names one of words.
func requireContext(re *regexp.Regexp, words ...string) func(Input) []Span {
	return func(in Input) []Span {
		ctx := in.context()
		for _, w := range words {
			if strings.Contains(ctx, w) {
				return regexSpans(re, in.Value)
			}
		}
		return nil
	}
}

// requireKeyAll runs re only when the context has one word from each group.
func requireKeyAll(re *regexp.Regexp, groups ...[]string) func(Input) []Span {
	return func(in Input) []Span {
		ctx := in.context()
		for _, g := range groups {
			hit := false
			for _, w := range g {
				if strings.Contains(ctx, w) {
					hit = true
					break
				}
			}
			if !hit {
				return nil
			}
		}
		return regexSpans(re, in.Value)
	}
}
