// Package classify decides what a detector match means: a secret, a key
// that is public by design, a placeholder to drop.
package classify

import (
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
)

// Known documentation example values.
var exampleValues = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE":                     true,
	"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": true,
	"AKIAI44QH8DHBEXAMPLE":                     true,
	"je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY": true,
}

var placeholderParts = []string{
	"example", "xxxxxx", "XXXXXX", "your_", "your-", "yourapi", "<your", "placeholder", "changeme",
	"dummy", "sample", "redacted", "replace_me", "replace-me", "insert_", "${", "{{", "process.env",
	"import.meta", "000000000", "123456789", "abcdefgh", "lorem", "fake", "notreal", "not_real",
}

// turnstilePrefix starts every Cloudflare Turnstile site and secret key;
// its run of A's is format, not a placeholder.
const turnstilePrefix = "0x4AAAAAAA"

// Placeholder returns a reason when v looks like a placeholder, a
// documentation example, or a test key; "" otherwise.
func Placeholder(detectorID, v string) string {
	if exampleValues[v] {
		return "documentation example"
	}
	l := strings.ToLower(v)
	for _, p := range placeholderParts {
		if binaryEncoded(detectorID) && sequencePart(p) {
			continue // zero bytes and counters are normal inside binary blobs and hash strings
		}
		if strings.Contains(l, strings.ToLower(p)) {
			return "placeholder (" + strings.Trim(p, "_-<${") + ")"
		}
	}
	if repeated(strings.TrimPrefix(v, turnstilePrefix)) && detectorID != "twitter-bearer-token" && !binaryEncoded(detectorID) {
		return "placeholder (repeated characters)"
	}
	switch {
	case testModeKey(detectorID, v) && !testModeSecret[detectorID]:
		return "test key" // a publishable test key: public, and test-only
	case detectorID == "generic-secret" && (strings.Contains(l, "test") || strings.Contains(l, "demo") || strings.Contains(l, "sandbox")):
		return "test value"
	}
	return ""
}

// testModeSecret: payment providers whose test-mode secret keys are
// reported (as review, low) rather than dropped: no real money moves, but
// the key has full API access to the test account (customers, webhooks,
// settings), and other scanners report them too.
var testModeSecret = map[string]bool{"stripe-secret-key": true, "paystack-secret-key": true, "flutterwave-secret-key": true}

func testModeKey(detectorID, v string) bool {
	return (strings.Contains(v, "_test_") || strings.Contains(v, "_TEST-")) && (strings.HasPrefix(detectorID, "stripe") || strings.HasPrefix(detectorID, "clerk") || strings.HasPrefix(detectorID, "paystack") || strings.HasPrefix(detectorID, "flutterwave"))
}

// binaryEncoded: values that encode binary structures (DER, OpenSSH key
// blobs, PKCS#12) where runs of "A" (zero bytes) are normal.
func binaryEncoded(id string) bool { return binaryIDs[id] }

// binaryIDs are detector IDs; classify_test checks that each one exists.
var binaryIDs = map[string]bool{
	"private-key": true, "jwk-private-key": true, "putty-private-key": true, "age-secret-key": true,
	"password-hash": true, "kerberos-keytab": true, "java-keystore-blob": true, "lnd-macaroon": true,
	"tor-onion-secret-key": true, "git-crypt-key": true,
}

// sequencePart: placeholder markers that are only digit or letter runs.
func sequencePart(p string) bool {
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z') {
			return false
		}
	}
	return true
}

// repeated reports a run of 8+ identical characters, or a value made of at
// most 3 distinct characters.
func repeated(v string) bool {
	run, max := 1, 1
	seen := map[rune]bool{}
	var prev rune
	for i, c := range v {
		seen[c] = true
		if i > 0 && c == prev {
			run++
			if run > max {
				max = run
			}
		} else {
			run = 1
		}
		prev = c
	}
	return max >= 8 || (len(v) >= 12 && len(seen) <= 3)
}

// Apply sets kind, severity and note on a finding built from detector d.
// It returns false when the finding is dropped (Dropped holds the reason).
func Apply(f *finding.Finding, d *detect.Detector, in detect.Input, sp detect.Span) bool {
	kind, sev, note := d.Kind, d.Severity, d.CheckNote
	if d.Refine != nil {
		k, s, n := d.Refine(in, sp)
		kind, sev = k, s
		if n != "" {
			note = n
		} else if k != d.Kind {
			note = ""
		}
		if k == detect.PublicByDesign && note == "" {
			note = d.CheckNote
		}
	}
	if d.Checksum != nil {
		ok := d.Checksum(sp.Secret)
		f.LocallyValid = &ok
		if !ok {
			kind, sev = detect.Suspicious, detect.Low
			note = "Checksum does not match: likely a fake, truncated or made-up token."
			soft := false
			for _, p := range d.ChecksumSoft {
				if strings.HasPrefix(sp.Secret, p) {
					soft = true
				}
			}
			if !soft {
				// a checksum the format always carries cannot fail on a real
				// token; the finding is still listed, with the reason
				f.Dropped = "checksum does not match: the format always carries one, so this is not a real token"
			}
		}
	}
	if sp.Dropped != "" {
		// the detector rejected the candidate for a stated reason (a
		// structure the format forbids, an implausible value); like a
		// failed checksum, it is still listed with the reason
		kind, sev = detect.Suspicious, detect.Low
		note = strings.ToUpper(sp.Dropped[:1]) + sp.Dropped[1:] + "."
		f.Dropped = sp.Dropped
	}
	if testModeSecret[d.ID] && testModeKey(d.ID, sp.Secret) && kind == detect.Secret {
		kind, sev = detect.Review, detect.Low
		note = "Test-mode key: no live payments, but full API access to the test account (test customers, webhooks, settings). Rotate it if the repository is public."
	}
	if f.Partial && kind == detect.Secret {
		kind = detect.Suspicious
		if sev.Rank() > detect.Medium.Rank() {
			sev = detect.Medium
		}
		note = strings.TrimSpace("Only the start of this value is a constant; the rest is computed at run time. " + note)
	}
	if c := sp.Extra["canary"]; c != "" {
		kind, sev = detect.Review, detect.Medium
		note = "Honeytoken (" + c + "): using this key alerts whoever planted it. It is not verified; treat the file as watched."
	}
	if detect.KnownTestSecret(sp.Secret) {
		kind, sev = detect.PublicByDesign, detect.Low
		note = "A published development key or phrase (Hardhat/Anvil, Ganache, test vectors): anyone can use it, and funds sent to it are taken at once."
	}
	if reason := Placeholder(d.ID, sp.Secret); reason != "" {
		f.Dropped = reason
	}
	f.Kind, f.Severity, f.Note = string(kind), string(sev), note
	return f.Dropped == ""
}

// families group detectors whose public key and secret key come in pairs.
var families = map[string]string{
	"stripe-publishable-key":   "stripe",
	"stripe-secret-key":        "stripe",
	"clerk-publishable-key":    "clerk",
	"supabase-publishable-key": "supabase",
	"supabase-secret-key":      "supabase",
	"mapbox-public-token":      "mapbox",
	"mapbox-secret-token":      "mapbox",
	"algolia-key":              "algolia",
	"posthog-project-key":      "posthog",
	"posthog-personal-key":     "posthog",
}

func family(f *finding.Finding) string {
	if f.Detector == "jwt" && f.Extra != nil && (f.Extra["role"] == "anon" || f.Extra["role"] == "service_role") {
		return "supabase"
	}
	return families[f.Detector]
}

// Siblings applies the pair rule over all findings of one source: when a
// public-by-design key and a secret of the same provider are shipped
// together, the secret is raised to critical.
func Siblings(fs []finding.Finding) {
	public := map[string]bool{}
	for _, f := range fs {
		if f.Kind == string(detect.PublicByDesign) {
			if fam := family(&f); fam != "" {
				public[fam] = true
			}
		}
	}
	for i := range fs {
		f := &fs[i]
		if f.Kind != string(detect.Secret) {
			continue
		}
		if fam := family(f); fam != "" && public[fam] {
			f.Severity = string(detect.Critical)
			f.Note = strings.TrimSpace(f.Note + " The public key of the same provider is in the same code: this is its server-side sibling, shipped by mistake.")
		}
	}
}
