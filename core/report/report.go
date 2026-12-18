// Package report writes findings as text, JSONL, SARIF or CSV.
package report

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
)

// Summary of a run, printed by the text writer.
type Summary struct {
	Sources    int
	Bytes      int64
	Dropped    int
	ParseFails int
	Obfuscated []string
	Errors     []string
	Suppressed int
	// NotShown counts findings the kind filter left out, by the flag
	// that would show them. A narrower report says what it is not
	// showing, so a credential is never missing in silence.
	NotShown map[string]int
	Monitor  string // monitor-mode line
	// RulesHash identifies the detectors the run used (core/rules.Hash),
	// and Engine the regexp engine they matched with, as "name version".
	// Both are empty when the caller does not set them.
	RulesHash string
	Engine    string
	// OtherSites counts, by host, the scripts pages loaded from other
	// sites that were not fetched (--third-party fetches them).
	OtherSites map[string]int
}

// shortHash is the hash as a report shows it: enough to tell two rule
// configurations apart at a glance, with the whole string a command away
// (jsift rules hash).
func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}

// Every block opens with the same word. One label for every value, with
// what the value is said in the note: a severity in that position reads
// as a verdict on the value, and a kind reads as a claim about it, and
// both were wrong often enough to be worth not making twice. The colour
// still comes from the severity, so the eye sorts the blocks without
// reading them.
const foundLabel = "found:"

// labelColor: the label's colour comes from the severity, so the eye
// still sorts the blocks by how much they matter.
var labelColor = map[string]string{"critical": "1;31", "high": "31", "medium": "33", "low": "36", "info": "2"}

// sevRank orders the blocks: what matters most is read first.
var sevRank = map[string]int{"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

// textWidth: where the note block wraps. COLUMNS, when the shell exports
// it, otherwise a width that reads on a default terminal.
func textWidth() int {
	if v := os.Getenv("COLUMNS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 48 && n <= 400 {
			return n
		}
	}
	return 96
}

// wrapTo breaks text on spaces so no line passes width, with every line
// after the first indented by indent spaces.
func wrapTo(text string, width, indent int) []string {
	words := strings.Fields(text)
	if len(words) == 0 {
		return nil
	}
	var out []string
	line := words[0]
	limit := width - indent
	for _, word := range words[1:] {
		if len(line)+1+len(word) > limit {
			out = append(out, line)
			line = word
			continue
		}
		line += " " + word
	}
	return append(out, line)
}

// Text writes a human-readable report: one block per finding, the value
// first because that is what a reader came for, then what is known about
// it, then where it is.
func Text(w io.Writer, fs []finding.Finding, sum Summary, color bool) {
	c := func(code, s string) string {
		if !color {
			return s
		}
		return "\x1b[" + code + "m" + s + "\x1b[0m"
	}
	width := textWidth()

	// what matters most first; within one severity, the order the scan
	// found them, which follows the file
	ord := make([]finding.Finding, len(fs))
	copy(ord, fs)
	sort.SliceStable(ord, func(i, j int) bool {
		a, b := ord[i], ord[j]
		if ad, bd := a.Dropped != "", b.Dropped != ""; ad != bd {
			return bd // a dropped finding counts in no total: it reads last
		}
		if ai, bi := a.Kind == string(detect.Intel), b.Kind == string(detect.Intel); ai != bi {
			return bi // recon is not a finding either
		}
		return sevRank[a.Severity] < sevRank[b.Severity]
	})

	// The reading is written once per detector. A bundle holds dozens of
	// endpoints and every one of them carries the same three sentences,
	// so past the first the block is the value, its own facts and where
	// it is. Nothing is lost: the sentences are about the detector, not
	// about the value, and the first block of each still carries them.
	said := map[string]bool{}

	for _, f := range ord {
		tag := ""
		switch f.Seen {
		case "new":
			tag = c("1;35", " NEW")
		case "resolved":
			tag = c("32", " RESOLVED")
		}
		facts := extraLine(f.Extra)

		// note: what the thing is, then why it matters, then the reading
		// the scan made of it
		// The label already said what the thing is, so the note does not
		// say it again: a reading repeated three ways - heading, kind
		// tag and risk line - was the whole reason this report was hard
		// to read.
		var note []string
		head := f.Name
		if f.Kind != "" {
			head += ", " + strings.ReplaceAll(f.Kind, "-", " ")
		}
		if f.Severity != "" && f.Kind != string(detect.Intel) {
			head += ", " + f.Severity
		}
		if f.Confidence != "" {
			head += ", " + f.Confidence + " confidence"
		}
		note = append(note, head+".")
		if f.Dropped != "" {
			note = append(note, "Counted in no total: "+f.Dropped+".")
		}
		if f.Note != "" && !sameReading(f.Note, f.Dropped) {
			note = append(note, f.Note)
		}
		if f.Verification != nil {
			v := "Checked: " + f.Verification.Status
			if f.Verification.Reason != "" {
				v += " (" + f.Verification.Reason + ")"
			}
			if f.Verification.Identity != "" {
				v += ", as " + f.Verification.Identity
			}
			if f.Verification.Access != "" {
				v += ", can " + f.Verification.Access
			}
			note = append(note, v+".")
		}
		if r := tellingReasons(f); len(r) > 0 {
			note = append(note, "Risk "+strconv.Itoa(f.Score)+": "+strings.Join(r, ", ")+".")
		} else if f.Score > 0 {
			note = append(note, "Risk "+strconv.Itoa(f.Score)+".")
		}
		text := strings.Join(note, " ")
		first := !said[f.Detector+"\x00"+text]
		said[f.Detector+"\x00"+text] = true

		value := f.Secret
		if !first && facts != "" {
			value += "  " + c("2", facts)
		}
		fmt.Fprintf(w, "%s %s%s\n", c(labelColor[f.Severity], foundLabel), value, tag)

		if first {
			if facts != "" {
				text += " (" + facts + ")"
			}
			for i, line := range wrapTo(text, width, 8) {
				if i == 0 {
					fmt.Fprintf(w, "  %s %s\n", c("2", "note:"), line)
					continue
				}
				fmt.Fprintf(w, "        %s\n", line)
			}
		}

		// one line per file. Without the line and the byte, several
		// places in one file read as the same link repeated, so the
		// count stands for them.
		for i, l := range linksOf(f) {
			lead := "        "
			if i == 0 {
				lead = "  " + c("2", "link:") + " "
			}
			if l.places > 1 {
				fmt.Fprintf(w, "%s%s %s\n", lead, l.link, c("2", fmt.Sprintf("(%s)", plural(l.places, "place"))))
				continue
			}
			fmt.Fprintf(w, "%s%s\n", lead, l.link)
		}

		fmt.Fprintln(w)
	}
	// dropped findings are listed for inspection, with their reason:
	// they are not part of the result and are counted separately
	secrets, real, shownDropped, recon := 0, 0, 0, 0
	for _, f := range fs {
		if f.Kind == string(detect.Intel) {
			recon++ // a recon fact is not a finding: it is counted on its own
			continue
		}
		if f.Dropped != "" {
			shownDropped++
			continue
		}
		real++
		if f.Kind == string(detect.Secret) {
			secrets++
		}
	}
	fmt.Fprintf(w, "[jsift] %s (%s) in %s, %s scanned", plural(real, "finding"), plural(secrets, "secret"), plural(sum.Sources, "source"), human(sum.Bytes))
	if recon > 0 {
		fmt.Fprintf(w, "; %s", plural(recon, "recon fact"))
	}
	if shownDropped > 0 {
		fmt.Fprintf(w, "; %d dropped listed above", shownDropped)
	}
	// what the kind filter left out, and the flag that shows it
	for _, n := range notShownOrder {
		if k := sum.NotShown[n.hint]; k > 0 {
			fmt.Fprintf(w, "; %s not shown (%s)", plural(k, n.noun), n.hint)
		}
	}
	// Only when no kind filter was in force: otherwise these same
	// findings are already counted above, under the flag that shows
	// them, and naming them twice reads as twice as many.
	if sum.Dropped > 0 && shownDropped == 0 && len(sum.NotShown) == 0 {
		fmt.Fprintf(w, "; %d placeholders/test keys dropped (left out by --min-severity)", sum.Dropped)
	}
	fmt.Fprintln(w)
	if sum.RulesHash != "" {
		line := "rules " + shortHash(sum.RulesHash)
		if sum.Engine != "" {
			line += ", regexp engine " + sum.Engine
		}
		fmt.Fprintln(w, c("2", line))
	}
	if sum.Suppressed > 0 {
		fmt.Fprintf(w, "%d findings hidden by the ignore file or baseline\n", sum.Suppressed)
	}
	if sum.Monitor != "" {
		fmt.Fprintln(w, sum.Monitor)
	}
	if len(sum.OtherSites) > 0 {
		hosts := make([]string, 0, len(sum.OtherSites))
		n := 0
		for h, k := range sum.OtherSites {
			hosts = append(hosts, h)
			n += k
		}
		sort.Strings(hosts)
		fmt.Fprintf(w, "%s from other sites not scanned (--third-party): %s\n", plural(n, "script"), strings.Join(hosts, ", "))
	}
	if sum.ParseFails > 0 {
		fmt.Fprintf(w, "%d sources did not parse; scanned with the token fallback\n", sum.ParseFails)
	}
	for _, o := range sum.Obfuscated {
		fmt.Fprintf(w, "obfuscated (javascript-obfuscator string arrays not decoded): %s\n", o)
	}
	for _, e := range sum.Errors {
		fmt.Fprintf(w, "error: %s\n", e)
	}
}

// linkOnly is the location as the text report gives it: the host and the
// file, and nothing else. A byte offset, a line and a column are what a
// program needs; a reader wants to know which page and which script, and
// the value itself is the search key inside them. The whole location -
// line, column, byte, module, and the file a source map points back to -
// is in the JSONL, SARIF and HTML reports.
func linkOnly(l finding.Location) string {
	s := l.Source
	if l.Original != nil && l.Original.File != "" {
		s += " \u2190 " + l.Original.File
	} else if l.Module != "" {
		s += " \u2190 " + l.Module
	}
	return s
}

func extraLine(m map[string]string) string {
	if len(m) == 0 {
		return ""
	}
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+"="+m[k])
	}
	return strings.Join(parts, " ")
}

// plural renders a count with its noun, adding "s" for anything but one:
// "1 source", "0 sources", "3 secrets".
func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return strconv.Itoa(n) + " " + noun + "s"
}

func human(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MB", float64(n)/(1<<20))
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KB", float64(n)/(1<<10))
	}
	return fmt.Sprintf("%d B", n)
}

// JSONL writes one JSON object per finding.
func JSONL(w io.Writer, fs []finding.Finding) error {
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, f := range fs {
		if err := enc.Encode(f); err != nil {
			return err
		}
	}
	return nil
}

// CSV writes one row per finding.
func CSV(w io.Writer, fs []finding.Finding) error {
	cw := csv.NewWriter(w)
	_ = cw.Write([]string{"severity", "kind", "detector", "name", "secret", "fingerprint", "source", "line", "column", "offset", "original", "key", "path", "call", "recovery", "verification", "dropped", "note", "score", "confidence"})
	for _, f := range fs {
		orig := ""
		if o := f.Location.Original; o != nil {
			orig = o.File + ":" + strconv.Itoa(o.Line) + ":" + strconv.Itoa(o.Column)
		}
		ver := ""
		if f.Verification != nil {
			ver = f.Verification.Status
		}
		_ = cw.Write([]string{f.Severity, f.Kind, f.Detector, f.Name, f.Secret, f.Fingerprint, f.Location.Source,
			strconv.Itoa(f.Location.Line), strconv.Itoa(f.Location.Column), strconv.Itoa(f.Location.Offset), orig,
			f.Context.Key, f.Context.Path, f.Context.Call, strings.Join(f.Chain, ">"), ver, f.Dropped, f.Note, strconv.Itoa(f.Score), f.Confidence})
	}
	cw.Flush()
	return cw.Error()
}

// SARIF writes a SARIF 2.1.0 log.
func SARIF(w io.Writer, fs []finding.Finding, version string, sum Summary) error {
	type msg struct {
		Text string `json:"text"`
	}
	type region struct {
		StartLine   int `json:"startLine,omitempty"`
		StartColumn int `json:"startColumn,omitempty"`
		ByteOffset  int `json:"byteOffset,omitempty"`
	}
	type artLoc struct {
		URI string `json:"uri"`
	}
	type physLoc struct {
		ArtifactLocation artLoc  `json:"artifactLocation"`
		Region           *region `json:"region,omitempty"`
	}
	type location struct {
		PhysicalLocation physLoc `json:"physicalLocation"`
	}
	type result struct {
		RuleID              string            `json:"ruleId"`
		Level               string            `json:"level"`
		Message             msg               `json:"message"`
		Locations           []location        `json:"locations"`
		PartialFingerprints map[string]string `json:"partialFingerprints"`
		Properties          map[string]any    `json:"properties,omitempty"`
	}
	type rule struct {
		ID               string         `json:"id"`
		Name             string         `json:"name"`
		ShortDescription msg            `json:"shortDescription"`
		HelpURI          string         `json:"helpUri,omitempty"`
		Properties       map[string]any `json:"properties,omitempty"`
	}
	rules := map[string]rule{}
	ruleScore := map[string]int{}
	var results []result
	for _, f := range fs {
		if _, ok := rules[f.Detector]; !ok {
			r := rule{ID: f.Detector, Name: f.Name, ShortDescription: msg{f.Name}}
			if d := detect.ByID(f.Detector); d != nil && strings.HasPrefix(d.Source, "http") {
				r.HelpURI = strings.Split(d.Source, ",")[0]
			}
			rules[f.Detector] = r
		}
		// GitHub code scanning reads security-severity (0.0-10.0) from the
		// rule: a rule takes the highest score among its results
		if r := rules[f.Detector]; r.Properties == nil || f.Score > ruleScore[f.Detector] {
			ruleScore[f.Detector] = f.Score
			r.Properties = map[string]any{"tags": []string{"security", "secret"}, "security-severity": securitySeverity(f.Score)}
			rules[f.Detector] = r
		}
		loc := location{PhysicalLocation: physLoc{ArtifactLocation: artLoc{URI: f.Location.Source}}}
		if f.Location.Line > 0 {
			loc.PhysicalLocation.Region = &region{StartLine: f.Location.Line, StartColumn: f.Location.Column, ByteOffset: f.Location.Offset}
		}
		locs := []location{loc}
		if o := f.Location.Original; o != nil {
			locs = append(locs, location{PhysicalLocation: physLoc{ArtifactLocation: artLoc{URI: o.File}, Region: &region{StartLine: o.Line, StartColumn: o.Column}}})
		}
		text := f.Name + " (" + f.Kind + "): " + f.Secret
		if f.Dropped != "" {
			text += " [dropped: " + f.Dropped + "]"
		}
		if f.Note != "" {
			text += ". " + f.Note
		}
		props := map[string]any{"kind": f.Kind, "severity": f.Severity, "score": f.Score, "security-severity": securitySeverity(f.Score)}
		if f.Confidence != "" {
			props["confidence"] = f.Confidence
		}
		if len(f.ScoreReasons) > 0 {
			props["score_reasons"] = f.ScoreReasons
		}
		if f.Dropped != "" {
			props["dropped"] = f.Dropped
		}
		results = append(results, result{
			RuleID: f.Detector, Level: sarifLevel(f), Message: msg{text}, Locations: locs,
			PartialFingerprints: map[string]string{"secretFingerprint/v1": f.Fingerprint},
			Properties:          props,
		})
	}
	ids := make([]string, 0, len(rules))
	for id := range rules {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	var rl []rule
	for _, id := range ids {
		rl = append(rl, rules[id])
	}
	driver := map[string]any{"name": "jsift", "version": version, "rules": rl}
	if sum.RulesHash != "" || sum.Engine != "" {
		props := map[string]any{}
		if sum.RulesHash != "" {
			props["rulesHash"] = sum.RulesHash
		}
		if sum.Engine != "" {
			props["regexpEngine"] = sum.Engine
		}
		driver["properties"] = props
	}
	log := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": driver},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(log)
}

// securitySeverity is the score on GitHub's 0.0-10.0 scale, as a string
// (GitHub code scanning maps >= 9.0 critical, >= 7.0 high, >= 4.0 medium).
func securitySeverity(score int) string {
	return strconv.FormatFloat(float64(score)/10, 'f', 1, 64)
}

func sarifLevel(f finding.Finding) string {
	switch {
	case f.Dropped != "":
		return "none" // listed with its reason, not a result
	case f.Kind == string(detect.Secret):
		return "error"
	case f.Kind == string(detect.PublicByDesign):
		return "note"
	}
	return "warning"
}

// sameReading: the two texts say the same thing, so only one is written.
// A dropped finding's reason and its note are the same sentence with
// different punctuation.
func sameReading(a, b string) bool {
	if b == "" {
		return false
	}
	norm := func(v string) string {
		return strings.ToLower(strings.TrimRight(strings.TrimSpace(v), "."))
	}
	x, y := norm(a), norm(b)
	if x == y {
		return true
	}
	// They may also open with the same sentence and go on differently -
	// "Checksum does not match: the format always carries one" beside
	// "Checksum does not match: likely a fake". The opening is the
	// reading; what follows restates it.
	const lead = 20
	if len(x) < lead || len(y) < lead {
		return false
	}
	return x[:lead] == y[:lead]
}

// tellingReasons: the risk reasons that are not already in the block.
// The scorer lists the severity and the kind among them, and both are
// the label and the first words of the note.
func tellingReasons(f finding.Finding) []string {
	var out []string
	for _, r := range f.ScoreReasons {
		switch strings.ToLower(r) {
		case strings.ToLower(f.Severity), strings.ToLower(f.Kind),
			strings.ToLower(strings.ReplaceAll(f.Kind, "-", " ")), "dropped":
			continue
		}
		out = append(out, r)
	}
	return out
}

// fileLink is one source a value sits in, and how many places in it.
type fileLink struct {
	link   string
	places int
}

// linksOf gathers the finding's own location and the others it was seen
// at into one line per file, in the order they were found.
func linksOf(f finding.Finding) []fileLink {
	var out []fileLink
	at := map[string]int{}
	add := func(l finding.Location) {
		k := linkOnly(l)
		if i, ok := at[k]; ok {
			out[i].places++
			return
		}
		at[k] = len(out)
		out = append(out, fileLink{link: k, places: 1})
	}
	add(f.Location)
	for _, l := range f.Also {
		add(l)
	}
	return out
}

// notShownOrder names what a narrower report left out, widest flag last,
// so the line reads as one sentence however many kinds were filtered.
var notShownOrder = []struct{ hint, noun string }{
	{"without --secret", "credential reading"},
	{"--all", "recon fact"},
	{"--kinds", "other finding"},
}
