// Package finding defines what jsift reports.
package finding

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// SchemaVersion of the JSONL output.
const SchemaVersion = 1

// Location of a finding in its source.
type Location struct {
	Source string `json:"source"`           // path or URL of the script
	Offset int    `json:"offset"`           // byte offset in the script, -1 if unknown
	Exact  bool   `json:"exact"`            // offset points at the secret itself (not at the expression that builds it)
	Line   int    `json:"line,omitempty"`   // 1-based, in the script
	Column int    `json:"column,omitempty"` // 1-based byte column
	// Original is the position in the original source, from a source map.
	Original *Original `json:"original,omitempty"`
	// Module is the bundle module the finding is in, when known.
	Module string `json:"module,omitempty"`
}

// Original is a source-map position.
type Original struct {
	File   string `json:"file"`
	Line   int    `json:"line"`
	Column int    `json:"column"`
}

// Context says where in the code the string appears.
type Context struct {
	Key  string `json:"key,omitempty"`
	Path string `json:"path,omitempty"`
	Call string `json:"call,omitempty"`
}

// Verification result of --verify.
type Verification struct {
	Status string `json:"status"` // live, revoked, unknown, skipped
	Reason string `json:"reason,omitempty"`
	// Identity: who the live credential acts as and what it may do,
	// read from the same verification response (user, team, scopes,
	// expiry); no extra request is made.
	Identity string `json:"identity,omitempty"`
	// Access: what the live credential reaches (repositories, projects,
	// zones, apps), read with a few more read-only requests to its host.
	Access string `json:"access,omitempty"`
}

// Finding is one reported secret.
type Finding struct {
	Schema       int               `json:"schema_version"`
	Detector     string            `json:"detector"`
	Name         string            `json:"name"`
	Kind         string            `json:"kind"`
	Severity     string            `json:"severity"`
	Secret       string            `json:"secret"` // only its ends under --redact
	Fingerprint  string            `json:"fingerprint"`
	Location     Location          `json:"location"`
	Also         []Location        `json:"also,omitempty"` // same value found elsewhere (another chunk, the source map)
	Context      Context           `json:"context"`
	Chain        []string          `json:"recovery,omitempty"`
	Partial      bool              `json:"partial,omitempty"`
	LocallyValid *bool             `json:"locally_valid,omitempty"` // offline checksum result
	Extra        map[string]string `json:"extra,omitempty"`
	Note         string            `json:"note,omitempty"`
	Snippet      string            `json:"snippet,omitempty"`
	Verification *Verification     `json:"verification,omitempty"`
	Dropped      string            `json:"dropped,omitempty"` // reason when filtered out
	// Score is the 0-100 risk score (see Score), with the reasons behind
	// it; Confidence is how sure jsift is that the value is a credential
	// at all (see Confidence).
	Score        int      `json:"score"`
	ScoreReasons []string `json:"score_reasons,omitempty"`
	Confidence   string   `json:"confidence,omitempty"`

	// Monitor mode (--state): stable ID, new/known/resolved, first seen.
	ID        string `json:"id,omitempty"`
	Seen      string `json:"seen,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`

	// Value is the raw secret. Never serialised.
	Value string `json:"-"`
	// Pair is the companion value a two-part check needs (an ID found next
	// to the key). Never serialised.
	Pair string `json:"-"`
}

// Fingerprint returns HMAC-SHA-256(key, value) in hex. The same key across
// tools lets their findings be merged without sharing raw values.
func Fingerprint(key []byte, value string) string {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(value))
	return hex.EncodeToString(m.Sum(nil))
}

// Redact keeps keep[0] leading and keep[1] trailing characters. Short
// values keep less so that at least half is hidden.
func Redact(v string, keep [2]int) string {
	n := len(v)
	a, b := keep[0], keep[1]
	if a == 0 && b == 0 {
		a, b = 3, 3
	}
	for a+b > n/2 && (a > 0 || b > 0) {
		if a >= b && a > 0 {
			a--
		} else if b > 0 {
			b--
		}
	}
	hidden := n - a - b
	if hidden <= 0 {
		return strings.Repeat("*", n)
	}
	return v[:a] + "…" + v[n-b:]
}
