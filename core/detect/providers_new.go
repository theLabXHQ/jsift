package detect

// Provider token formats written from each provider's own documentation
// (the src link). Prefixes that collide with other providers (sk_, sk_live_,
// pk_live_, as-, API…) are gated on the provider's name in the key or path
// and must be the whole value, so they do not fire on another provider's
// token or on ordinary text.

func init() {
	for _, d := range providersNew() {
		Register(d.build())
	}
}

func providersNew() []p3 {
	return []p3{
		// Distinctive prefixes: the prefix alone is enough to gate.
		{id: "nomic-api-key", name: "Nomic API key", kind: Secret, sev: High, kw: []string{"npk_"}, lit: "npk_", core: `npk_[A-Za-z0-9]{20,}`, check: tokenBody, ex: "npk_a1b2c3d4e5f6g7h8i9j0k1l2m3n4o5p6", src: "https://docs.nomic.ai/api/api-keys"},
		{id: "tigris-secret-access-key", name: "Tigris secret access key", kind: Secret, sev: Critical, kw: []string{"tsec_"}, lit: "tsec_", core: `tsec_[A-Za-z0-9]{20,}`, check: tokenBody, ex: "tsec_9mQ2xL7pR4nW8vB1cD6sT0yH5gA2eZ9uN3oP4qW8", src: "https://www.tigrisdata.com/docs/iam/manage-access-key/"},

		// Generic prefixes (sk_, k_live_, sk_prod_, tid_): gate on the
		// provider's name in the key/path and require the whole value.
		{id: "novita-ai-api-key", name: "Novita AI API key", kind: Secret, sev: High, core: `sk_[A-Za-z0-9]{32,}`, whole: true, check: tokenBody, ctx: []string{"novita"}, ex: "sk_aB3dE5Fg7Hj9Kl1Mn3Op5Qr7St9Uv1Wx3Yz5aa"},
		{id: "kinde-api-key", name: "Kinde API key", kind: Secret, sev: High, core: `k_live_[A-Za-z0-9]{20,}`, whole: true, check: tokenBody, ctx: []string{"kinde"}, ex: "k_live_9fK2mZ4xR7wB3nL6vT1cQ8yD0abcd"},
		{id: "liveblocks-secret-key", name: "Liveblocks secret key", kind: Secret, sev: High, core: `sk_prod_[A-Za-z0-9]{20,}`, whole: true, check: tokenBody, ctx: []string{"liveblocks"}, ex: "sk_prod_AbCd1234EfGh5678IjKl9012MnOp3456QrStUv"},
		{id: "tigris-access-key-id", name: "Tigris access key ID", kind: Secret, sev: High, core: `tid_[A-Za-z0-9]{16,}`, whole: true, check: tokenBody, ctx: []string{"tigris"}, ex: "tid_3kFj9mQ2xL7pR4nW8vB1cD6s"},

		// Distinctive-prefix tokens with a vendor-documented fixed shape.
		{id: "dynamic-api-token", name: "Dynamic (dynamic.xyz) API token", kind: Secret, sev: High, kw: []string{"dyn_"}, lit: "dyn_", core: `dyn_[A-Za-z0-9]{56}`, check: tokenBody, ex: "dyn_D0ihH6KVvOViPNOdefDSqysJEwMutbjDE2NqI03B9sXVoxBss7FBTO9q", src: "https://www.dynamic.xyz/docs/api-reference/overview"},
		{id: "magic-secret-key", name: "Magic (magic.link) secret key", kind: Secret, sev: Critical, kw: []string{"sk_v2_"}, lit: "sk_v2_", core: `sk_v2_[a-f0-9]{64}`, check: tokenBody, ex: "sk_v2_9933b7e76692ee0671ae68d76dbed6499fcfee15a4e15ed63a35d73f4854ad28", src: "https://docs.magic.link/server-wallets/core-api/getting-started"},
		{id: "brex-access-token", name: "Brex access token", kind: Secret, sev: High, kw: []string{"bxt_"}, lit: "bxt_", core: `bxt_[A-Za-z0-9]{30,50}`, check: tokenBody, ex: "bxt_YPdlScGF4ny6J1KbHQeoR6fwZyZAyDeQNeBk", src: "https://developer.brex.com/docs/authentication"},
		{id: "covalent-api-key", name: "Covalent / GoldRush API key", kind: Secret, sev: High, kw: []string{"cqt_"}, lit: "cqt_", core: `cqt_[1-9A-HJ-NP-Za-km-z]{26}`, check: tokenBody, ex: "cqt_q4hJsVTTetxhHCGbJ6jnfUT2jw", src: "https://goldrush.dev/docs/goldrush-foundational-api/authentication"},
		{id: "bird-messagebird-api-key", name: "Bird (MessageBird) API key", kind: Secret, sev: High, kw: []string{"bk_"}, lit: "bk_", core: `bk_[a-z]{2}[0-9]_[A-Za-z0-9]{20,48}`, check: tokenBody, ex: "bk_us1_LNzRvFk8eO5DJSfZxTxIO6XR", src: "https://bird.com/en-us/docs/guides/authentication"},
		{id: "qovery-api-token", name: "Qovery API policy token", kind: Secret, sev: High, kw: []string{"sk-qov-01-"}, lit: "sk-qov-01-", core: `sk-qov-01-[A-Za-z0-9]{20,}`, check: tokenBody, ex: "sk-qov-01-l3G8nSVs3e1HJ7SKLduziztKdhqI4P", src: "https://www.qovery.com/docs/configuration/organization/api-policy-token"},
		{id: "ngrok-personal-access-token", name: "ngrok personal access token", kind: Secret, sev: High, kw: []string{"ngrok_pat_"}, lit: "ngrok_pat_", core: `ngrok_pat_[0-9A-Za-z]{40,48}`, check: tokenBody, ex: "ngrok_pat_bscu2KJAgv9f1LjIvLUJxQ1qZcIP12KA1pAs30FHAFi", src: "https://ngrok.com/docs/iam/access-tokens/"},
		{id: "mezmo-iam-key", name: "Mezmo (LogDNA) IAM key", kind: Secret, sev: High, kw: []string{"sta_", "sts_", "ste_"}, core: `(?:sta|sts|ste)_[0-9a-f]{40}`, check: tokenBody, ex: "sta_73b7cd1207bc9d33ed2a1144e1b8a4b5e47f990b", src: "https://docs.mezmo.com/docs/ingestion-key"},
		{id: "incidentio-api-key", name: "incident.io API key", kind: Secret, sev: High, kw: []string{"inc_"}, lit: "inc_", core: `inc_[0-9a-f]{64}`, check: tokenBody, ex: "inc_7fb32f5b30e00696baca9d0723b290bd6fe00a44bda62b8931c716991445dc31", src: "https://docs.incident.io/api-reference"},
		{id: "vectara-api-key", name: "Vectara API key", kind: Secret, sev: High, kw: []string{"zut_", "zwt_", "zqt_"}, lit: "z", core: `(?:zut|zwt|zqt)_[A-Za-z0-9]{20,48}`, check: tokenBody, ex: "zut_fRs2LcZxYXyj3qyJz3jp0Sk2BlKacjZf", src: "https://docs.vectara.com/docs/security/authentication/auth-overview"},
		{id: "mem0-selfhosted-api-key", name: "Mem0 self-hosted API key", kind: Secret, sev: High, kw: []string{"m0sk_"}, lit: "m0sk_", core: `m0sk_[A-Za-z0-9]{20,48}`, check: tokenBody, ex: "m0sk_og5vXCXiQ2zaLwgb73g8yvaQWq1Hv6Q3", src: "https://docs.mem0.ai/open-source/features/rest-api"},
		{id: "radar-secret-key", name: "Radar secret key", kind: Secret, sev: High, kw: []string{"prj_live_sk_", "prj_test_sk_"}, lit: "prj_", core: `prj_(?:live|test)_sk_[A-Za-z0-9]{20,48}`, check: tokenBody, ex: "prj_live_sk_fIitRodFRdLzYU6mh36jzmBEA3QROiWV", src: "https://docs.radar.com/api/fundamentals"},
		{id: "foxglove-api-key", name: "Foxglove API key", kind: Secret, sev: High, kw: []string{"fox_sk_"}, lit: "fox_sk_", core: `fox_sk_[A-Za-z0-9]{20,48}`, check: tokenBody, ex: "fox_sk_yitNcKS2l4dBultuYr0Huw1N", src: "https://docs.foxglove.dev/api"},
		{id: "memfault-org-auth-token", name: "Memfault organization auth token", kind: Secret, sev: High, kw: []string{"oat_"}, lit: "oat_", core: `oat_[0-9a-f]{32}`, check: tokenBody, ex: "oat_57e684fc7884c35a0518c6bc6a8071b2", src: "https://docs.memfault.com/docs/ci/authentication"},
		{id: "roblox-security-cookie", name: "Roblox .ROBLOSECURITY cookie", kind: Secret, sev: Critical, kw: []string{"DO-NOT-SHARE-THIS"}, lit: "DO-NOT-SHARE-THIS", core: `_\|WARNING:[-A-Za-z0-9.]{20,160}\|_(?P<secret>[A-Za-z0-9._]{16,})`, raw: true, ex: "_|WARNING:-DO-NOT-SHARE-THIS.--Sharing-this-will-allow-someone-to-log-in-as-you-and-to-steal-your-ROBUX-and-items.|_326C62ABE683E5E4F28C44FEB6C7BF50", want: "326C62ABE683E5E4F28C44FEB6C7BF50", src: "https://create.roblox.com/docs/cloud"},
		{id: "agility-fetch-api-key", name: "Agility CMS fetch API key", kind: Secret, sev: Medium, kw: []string{"defaultlive.", "defaultpreview."}, lit: "default", core: `default(?:live|preview)\.[0-9a-f]{64}`, check: tokenBody, ex: "defaultlive.0cbfe4a8b2bbd44e6a5c48d1fc155789fe97f8dedf796af8189f32da78aa67ed", src: "https://agilitycms.com/docs/javascript/content-fetch-js-sdk"},
		{id: "pleo-api-key", name: "Pleo API key", kind: Secret, sev: High, kw: []string{"pls_"}, lit: "pls_", core: `pls_[a-z0-9]{32}_[a-z0-9]{6}`, check: tokenBody, ex: "pls_qwqwagctpn76zhpzvufhxeq7sk8hroat_62jhp5", src: "https://developers.pleo.io/docs/current/how-tos/api-keys/how-to-make-an-api-call-using-standalone-api-keys"},
		{id: "rho-access-token", name: "Rho API access token", kind: Secret, sev: High, kw: []string{"rhobat_"}, lit: "rhobat_", core: `rhobat_[0-9a-f]{32,80}`, check: tokenBody, ex: "rhobat_d8f43c5f23780b90c8518d9f2dc35a41de89c7ab5b1800496fd096abf99ec0c6", src: "https://docs.rho.co/docs/v1/auth"},
	}
}
