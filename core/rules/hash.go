// Package rules hashes the rule configuration a scan ran with: every
// registered detector, in ID order, together with the read-only check the
// detector has or the reason it has none.
//
// A report that says what was found, by which version, is still not enough
// to repeat a scan: the detectors can be added to from a --rules file, and
// two runs of the same binary over the same input can then disagree. The
// hash is one short string that says the rules were the same. Keep it with
// a scan, compare it with the next, and a changed hash points at the rules
// rather than the input.
//
// What it covers: the fields that decide whether a value is reported and
// how - id, name, kind, severity, keywords, pattern, offline checks,
// context, redaction, note, source - and each detector's verification
// endpoint, or the recorded reason it has none.
//
// What it does not cover, by design: the examples a detector carries as its
// own tests, and runtime options (which detectors a flag selected, format,
// workers, whether --verify ran, the regexp engine). It also cannot cover
// the Go code inside a built-in matcher: only its presence is hashed. So an
// unchanged hash means the rule configuration is unchanged, not that the
// program is: keep the jsift version beside it, as the report does.
package rules

import (
	"crypto/sha256"
	"encoding/binary"
	"fmt"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/verify"
)

// schema prefixes every hash. Bump it when the encoding below changes, so
// that hashes from two jsift versions are never compared as equal by
// accident.
const schema = "jsift-rules-1"

// Hash is the hash of the whole rule configuration: a lower-case SHA-256
// hex string.
func Hash() string {
	dets := detect.All() // sorted by ID: registration order does not matter
	data := appendStr(nil, schema)
	data = binary.AppendUvarint(data, uint64(len(dets)))
	for _, d := range dets {
		data = appendRule(data, d)
	}
	sum := sha256.Sum256(data)
	return fmt.Sprintf("%x", sum)
}

// RuleHash is the hash of one detector on its own. An unchanged rule hash
// does not mean the finding is unchanged: another detector can report the
// same value and win, so use Hash for the whole configuration.
func RuleHash(id string) (string, error) {
	for _, d := range detect.All() {
		if d.ID == id {
			sum := sha256.Sum256(appendRule(appendStr(nil, schema), d))
			return fmt.Sprintf("%x", sum), nil
		}
	}
	return "", fmt.Errorf("no detector %q", id)
}

// RuleHashes is every detector's own hash, keyed by ID.
func RuleHashes() map[string]string {
	dets := detect.All()
	out := make(map[string]string, len(dets))
	for _, d := range dets {
		sum := sha256.Sum256(appendRule(appendStr(nil, schema), d))
		out[d.ID] = fmt.Sprintf("%x", sum)
	}
	return out
}

// appendRule encodes one detector. Every field is length-prefixed, so no
// two different configurations can encode to the same bytes, and the field
// order below is part of the schema: do not reorder it.
func appendRule(data []byte, d *detect.Detector) []byte {
	data = appendStr(data, d.ID)
	data = appendStr(data, d.Name)
	data = appendStr(data, string(d.Kind))
	data = appendStr(data, string(d.Severity))
	data = appendStrs(data, d.Keywords)
	data = appendBool(data, d.CtxKeywords)
	pat := ""
	if d.Pattern != nil {
		pat = d.Pattern.String()
	}
	data = appendStr(data, pat)
	// A matcher, checksum, refinement or pair-finder written in Go can only
	// be hashed by whether it is there.
	data = appendBool(data, d.Match != nil)
	data = appendBool(data, d.Checksum != nil)
	data = appendStrs(data, d.ChecksumSoft)
	data = appendStrs(data, d.Context)
	data = appendBool(data, d.Refine != nil)
	data = appendBool(data, d.Pair != nil)
	data = binary.AppendVarint(data, int64(d.Redact[0]))
	data = binary.AppendVarint(data, int64(d.Redact[1]))
	data = appendStr(data, d.CheckNote)
	data = appendStr(data, d.Source)
	data = appendBool(data, d.Strict)
	return appendCheck(data, d.ID)
}

// appendCheck encodes the detector's read-only check: the one request it
// may make, and who may run it - or, when there is none, the recorded
// reason, which is part of what jsift reports.
func appendCheck(data []byte, id string) []byte {
	v, why := verify.For(id)
	if v == nil {
		data = appendBool(data, false)
		return appendStr(data, why)
	}
	data = appendBool(data, true)
	data = appendStr(data, v.Provider)
	data = appendStr(data, v.Endpoint.Method)
	data = appendStr(data, v.Endpoint.Host)
	data = appendStr(data, v.Endpoint.Path)
	data = appendBool(data, v.Endpoint.SecretInURL)
	data = appendBool(data, v.Endpoint.ReadOnlyPost)
	data = appendStr(data, v.PairDetector)
	data = appendBool(data, v.OptIn)
	data = appendStr(data, v.OptInReason)
	data = appendStr(data, v.OptInClass)
	data = appendStrs(data, v.IdentityFields)
	data = appendBool(data, v.Control)
	data = appendBool(data, v.Build != nil)
	return appendBool(data, v.Interpret != nil)
}

func appendStr(data []byte, s string) []byte {
	data = binary.AppendUvarint(data, uint64(len(s)))
	return append(data, s...)
}

func appendStrs(data []byte, ss []string) []byte {
	data = binary.AppendUvarint(data, uint64(len(ss)))
	for _, s := range ss {
		data = appendStr(data, s)
	}
	return data
}

func appendBool(data []byte, b bool) []byte {
	if b {
		return append(data, 1)
	}
	return append(data, 0)
}
