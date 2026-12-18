package finding

import (
	"sort"
	"strings"
)

// Risk score: one number from 0 to 100 per finding, so hundreds of
// findings can be sorted by what to look at first. It is computed from
// what jsift already knows (severity, kind, verification, where the value
// sits) with fixed rules; README "Risk score" lists them.
//
//	base       severity: critical 80, high 60, medium 40, low 20, info 5
//	× kind     secret 1, suspicious 0.6, review 0.5, intel and
//	           public-by-design 0.3
//	exposure   +5 shipped where anyone can fetch it (a URL target, an image
//	           layer, a bundle module or source-map position);
//	           -5 only in git history; -15 under a test, example or fixture path
//	verified   live: at least 90 (critical: 100), then +10 admin/owner or
//	           +5 write/org access; revoked: at most 10
//	dropped    at most 15
//	clamp      0..100

// Score weights, exported for documentation and tests.
var (
	SeverityBase = map[string]int{"critical": 80, "high": 60, "medium": 40, "low": 20, "info": 5}
	KindFactor   = map[string]float64{"secret": 1, "suspicious": 0.6, "review": 0.5, "intel": 0.3, "public-by-design": 0.3}
)

// Score returns the risk score of f and the reasons behind it, most
// significant first.
func Score(f Finding) (int, []string) {
	var why []string
	base, ok := SeverityBase[f.Severity]
	if !ok {
		base = SeverityBase["info"]
	}
	if f.Severity != "" {
		why = append(why, f.Severity)
	}
	factor, ok := KindFactor[f.Kind]
	if !ok {
		factor = KindFactor["suspicious"]
	}
	if f.Kind != "secret" && f.Kind != "" {
		why = append(why, f.Kind)
	}
	s := int(float64(base)*factor + 0.5)

	if e := publicExposure(f); e != "" {
		s += 5
		why = append(why, e)
	}
	if historyOnly(f) {
		s -= 5
		why = append(why, "git history only")
	}
	if testLike(f) {
		s -= 15
		why = append(why, "test path")
	}

	if v := f.Verification; v != nil {
		switch v.Status {
		case "live":
			why = append(why, "live")
			if s < 90 {
				s = 90
			}
			if f.Severity == "critical" {
				s = 100
			}
			if b, r := accessBreadth(v.Access + " " + v.Identity); b > 0 {
				s += b
				why = append(why, r)
			}
		case "revoked", "invalid":
			why = append(why, v.Status)
			if s > 10 {
				s = 10
			}
		}
	}
	if f.Dropped != "" {
		why = append(why, "dropped")
		if s > 15 {
			s = 15
		}
	}
	return clamp(s), why
}

// SetScores fills Score and ScoreReasons of every finding.
func SetScores(fs []Finding) {
	for i := range fs {
		fs[i].Score, fs[i].ScoreReasons = Score(fs[i])
	}
}

// SortByScore orders findings by score (highest first), then severity,
// then source and place in it. Call SetScores first.
func SortByScore(fs []Finding) {
	sort.SliceStable(fs, func(i, j int) bool {
		a, b := fs[i], fs[j]
		if a.Score != b.Score {
			return a.Score > b.Score
		}
		if ra, rb := SeverityBase[a.Severity], SeverityBase[b.Severity]; ra != rb {
			return ra > rb
		}
		if a.Location.Source != b.Location.Source {
			return a.Location.Source < b.Location.Source
		}
		return a.Location.Offset < b.Location.Offset
	})
}

func clamp(s int) int {
	if s < 0 {
		return 0
	}
	if s > 100 {
		return 100
	}
	return s
}

// publicExposure names how the finding ships to anyone who asks for it,
// or returns "" for a local file.
func publicExposure(f Finding) string {
	src := strings.ToLower(f.Location.Source)
	switch {
	case f.Extra["layer"] != "" || strings.Contains(src, "@layer"):
		return "image layer"
	case strings.HasPrefix(src, "https://") || strings.HasPrefix(src, "http://"):
		if f.Location.Original != nil || f.Location.Module != "" || isBundleName(src) {
			return "public bundle"
		}
		return "public URL"
	case f.Location.Original != nil || f.Location.Module != "" || isBundleName(src):
		return "public bundle"
	}
	return ""
}

// isBundleName: a built script or its source map (minified, or under a
// build output directory).
func isBundleName(src string) bool {
	if i := strings.IndexAny(src, "?#"); i >= 0 {
		src = src[:i]
	}
	if strings.HasSuffix(src, ".js.map") || strings.HasSuffix(src, ".min.js") || strings.HasSuffix(src, ".mjs.map") {
		return true
	}
	if !strings.HasSuffix(src, ".js") && !strings.HasSuffix(src, ".mjs") && !strings.HasSuffix(src, ".map") {
		return false
	}
	l := "/" + strings.ReplaceAll(src, "\\", "/")
	for _, d := range []string{"/dist/", "/build/", "/static/", "/_next/", "/assets/", "/public/", "/out/"} {
		if strings.Contains(l, d) {
			return true
		}
	}
	return false
}

// historyOnly: the value is in an old revision, not in the current tree.
func historyOnly(f Finding) bool {
	return f.Extra["history"] != "" || f.Extra["removed_in"] != "" || strings.Contains(f.Location.Source, "@blob:")
}

func testLike(f Finding) bool {
	if IsTestPath(f.Location.Source) || isExamplePath(f.Location.Source) {
		return true
	}
	if o := f.Location.Original; o != nil {
		return IsTestPath(o.File) || isExamplePath(o.File)
	}
	return false
}

// IsTestPath: the path is under a test, spec, fixture or mock directory
// or names a test file.
func IsTestPath(src string) bool {
	l := "/" + strings.ToLower(strings.ReplaceAll(src, "\\", "/"))
	for _, p := range []string{"/test/", "/tests/", "/__tests__/", "/spec/", "/fixtures/", "/__mocks__/", ".test.", ".spec.", "/cypress/", "/e2e/"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

func isExamplePath(src string) bool {
	l := "/" + strings.ToLower(strings.ReplaceAll(src, "\\", "/"))
	for _, p := range []string{"/example/", "/examples/", "/testdata/", "/fixture/", "/mocks/", "/mock/", "/samples/", "/sample/", ".example", ".sample"} {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// accessBreadth rates what a live credential reaches, from its access
// and identity lines: +10 for admin or owner rights, +5 for write or
// organisation-wide reach.
func accessBreadth(s string) (int, string) {
	l := strings.ToLower(s)
	for _, w := range []string{"admin", "owner", "owned", "root", "superuser", "full access", "full_access"} {
		if strings.Contains(l, w) {
			return 10, "admin access"
		}
	}
	for _, w := range []string{"write", "push", "maintainer", "delete", "orgs", "organization", "org-wide", "teams"} {
		if strings.Contains(l, w) {
			return 5, "write/org access"
		}
	}
	return 0, ""
}
