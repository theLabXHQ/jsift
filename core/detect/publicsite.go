package detect

import (
	"regexp"
	"strings"
)

// Site tokens a page carries on purpose. A value that every visitor
// downloads is not a secret, and reporting it as one teaches a reader to
// ignore the tool; but it is still worth naming, because it says which
// account the site belongs to, so it is reported as public by design and
// at low severity, with what it does and what it cannot do.

// cfBeaconToken: the site tag of Cloudflare Web Analytics. The snippet
// Cloudflare hands out is
//
//	<script defer src="https://static.cloudflareinsights.com/beacon.min.js"
//	        data-cf-beacon='{"token": "<32 hex>"}'></script>
//
// so the token ships in the HTML of every page it measures.
var cfBeaconToken = regexp.MustCompile(`^[0-9a-f]{32}$`)

// cfBeaconName: the attribute, or the token member inside it. textscan
// parses the attribute's JSON, so the path arrives as
// "data-cf-beacon.token".
func cfBeaconName(in Input) bool {
	ctx := in.context()
	return strings.Contains(ctx, "cf-beacon") || strings.Contains(ctx, "cf_beacon") ||
		strings.Contains(ctx, "cfbeacon") || strings.Contains(ctx, "cloudflareinsights")
}

func cfBeaconMatch(in Input) []Span {
	if in.Raw || !cfBeaconName(in) {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if !cfBeaconToken.MatchString(v) {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: v}}
}

var exCFBeacon = fake(918, 32, aHex)

func init() {
	Register(&Detector{
		ID: "cloudflare-web-analytics-token", Name: "Cloudflare Web Analytics site token",
		Kind: PublicByDesign, Severity: Low,
		Keywords: []string{"cf-beacon", "cfbeacon", "cloudflareinsights"},
		// the keywords are the attribute's name, which arrives in the
		// path and never in the token itself
		CtxKeywords: true,
		Match:       cfBeaconMatch,
		Redact:      [2]int{6, 4},
		CheckNote: "Public by design: the beacon script every visitor downloads carries this token, and it only writes page views for the site it names. " +
			"It reads no analytics, reaches no Cloudflare account and signs nothing; what it tells a reader is which Cloudflare account the site belongs to.",
		Source: "https://developers.cloudflare.com/web-analytics/get-started/",
		Examples: []Example{
			{`var c={"data-cf-beacon":{"token":"` + exCFBeacon + `"}};`, exCFBeacon},
		},
		NotMatch: []string{
			`var c={"data-cf-beacon":{"token":"not-a-hex-token"}};`,
			`var c={"apiToken":"` + exCFBeacon + `"};`,
		},
	})
}

// vercelDeploymentID: the deployment a Vercel-hosted page was served
// from. Next.js writes it into the page for skew protection - as
// data-deployment-id on a script it injects, as ?dpl= on asset URLs and
// as the x-deployment-id header on client navigations - so it ships to
// every visitor. It names a deployment and opens nothing.
var vercelDeploymentIDRe = regexp.MustCompile(`^dpl_[A-Za-z0-9]{20,40}$`)

func vercelDeploymentMatch(in Input) []Span {
	if in.Raw {
		return nil
	}
	v := strings.TrimSpace(in.Value)
	if !vercelDeploymentIDRe.MatchString(v) {
		return nil
	}
	ctx := strings.ToLower(in.Key + " " + in.Path + " " + in.Call + " " + strings.Join(in.Siblings, " "))
	if !strings.Contains(ctx, "deployment") && !strings.Contains(ctx, "dpl") {
		return nil
	}
	return []Span{{Start: 0, End: len(in.Value), Secret: v}}
}

var exVercelDpl = "dpl_" + fake(919, 24, "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789")

func init() {
	Register(&Detector{
		ID: "vercel-deployment-id", Name: "Vercel deployment ID",
		Kind: PublicByDesign, Severity: Low,
		Keywords:    []string{"deployment", "dpl"},
		CtxKeywords: true,
		Match:       vercelDeploymentMatch,
		Redact:      [2]int{8, 4},
		CheckNote: "Public by design: Next.js writes the deployment ID into the page for skew protection, as data-deployment-id, ?dpl= on asset URLs and the x-deployment-id header. " +
			"It names which build served the page and authenticates nothing; what it tells a reader is that the site is on Vercel and which deployment its assets belong to.",
		Source: "https://vercel.com/docs/skew-protection",
		Examples: []Example{
			{`l.setAttribute("data-deployment-id","` + exVercelDpl + `")`, exVercelDpl},
		},
		NotMatch: []string{
			`var t="dpl_short"`,
			`var apiToken="` + exVercelDpl + `"`,
		},
	})
}
