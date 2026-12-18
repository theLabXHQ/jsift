package detect

import "strings"

// B2B SaaS sweep (2026): HR / ATS / payroll, accounting and finance APIs,
// CRM and sales, support desks, marketing email, product analytics,
// e-signature and legal, scheduling and telephony, and iPaaS. Keys with a
// documented prefix are matched here; keys with no documented shape of
// their own are the ctx-gated rows of providers_b2b_named.go. Formats come from each
// provider's documentation (src).

func init() {
	for _, d := range g2Detectors() {
		Register(d)
	}
	for _, d := range g2Keyed() {
		Register(d)
	}
}

// g2Seed hands out the example seeds of this file (12800-13299; the
// tests use 13300-13399).
var g2SeedN uint32 = 12799

func g2Seed() uint32 {
	g2SeedN++
	if g2SeedN > 13299 {
		panic("providers_b2b: example seeds exhausted")
	}
	return g2SeedN
}

func g2Detectors() []*Detector {
	sr := "DCRA1-" + fake(g2Seed(), 32, aHex)
	remote := "ra_live_" + fake(g2Seed(), 40, aB62)
	proc := "processor-production-" + uuidOf(g2Seed())

	ds := []p3{
		{id: "smartrecruiters-api-key", name: "SmartRecruiters API key (X-SmartToken)", kind: Secret, sev: Critical,
			kw: []string{"dcra1-"}, lit: "DCRA1-", core: `DCRA1-[A-Za-z0-9]{20,64}`,
			check: func(s string) bool { return tokenBody(s[6:]) }, strict: true,
			ex: sr, js: `var h={"X-SmartToken":"` + sr + `"};`, redact: [2]int{6, 4},
			not:  []string{`var h={"X-SmartToken":"DCRA1-` + strings.Repeat("x", 32) + `"};`},
			note: "SmartRecruiters says API keys give full access to the key provider's resources: candidates' CVs and personal data, jobs, offers and hiring decisions.",
			src:  "https://developers.smartrecruiters.com/docs/authentication-api-key"},
		{id: "remote-api-token", name: "Remote (remote.com) API token", kind: Secret, sev: Critical,
			kw: []string{"ra_live_", "ra_test_"}, core: `ra_(?:live|test)_[A-Za-z0-9_\-]{20,256}`,
			check: func(s string) bool { return tokenBody(s[8:]) }, strict: true,
			ex: remote, js: `var h={Authorization:"Bearer ` + remote + `"};`, redact: [2]int{8, 4},
			not:  []string{`var h={Authorization:"Bearer ra_live_` + strings.Repeat("x", 40) + `"};`},
			note: "Acts on the company's Remote account: employees' personal, salary and bank details, contracts, payroll and time off (ra_live_ is production).",
			src:  "https://developer.remote.com/docs/authentication"},
		{id: "plaid-processor-token", name: "Plaid processor token", kind: Secret, sev: High,
			kw: []string{"processor-"}, core: `processor-(?:sandbox|development|production)-` + uuidRe,
			ex: proc, redact: [2]int{21, 4},
			note: "Lets the partner it was minted for (Stripe, Dwolla, Modern Treasury ...) pull the linked bank account's numbers and balances and move money from it.",
			src:  "https://plaid.com/docs/api/processors/"},
	}
	out := make([]*Detector, 0, len(ds))
	for _, d := range ds {
		out = append(out, d.build())
	}
	return out
}
