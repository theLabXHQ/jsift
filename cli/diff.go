package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os/exec"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/core/finding"
)

// Changes only (--staged for pre-commit hooks, --since REF for CI): each
// changed file is scanned whole, so a secret keeps the context that names
// it (the key, the call), but only findings on added lines are reported.
// --since walks every commit after REF, so a key added in one commit and
// removed in the next, which a plain diff hides, is still found.

// LineSet maps a source name to its added lines; a nil set means the
// whole source is new (a binary file).
type LineSet map[string]map[int]bool

// StagedTargets returns the staged versions of the files the index changes.
func StagedTargets(ctx context.Context, repo string, maxSize int64) ([]Target, LineSet, error) {
	diff, err := gitOut(ctx, repo, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", "--no-renames")
	if err != nil {
		return nil, nil, err
	}
	var ts []Target
	lines := LineSet{}
	for path, added := range parseDiff(diff) {
		data, err := gitOut(ctx, repo, "show", ":"+path)
		if err != nil || (maxSize > 0 && int64(len(data)) > maxSize) {
			continue
		}
		ts = append(ts, Target{Name: path, Data: data, HasData: true})
		lines[path] = added
	}
	return ts, lines, nil
}

// SinceTargets returns, for every commit in REF..HEAD, the files it
// changed (their version at that commit) and the lines it added.
func SinceTargets(ctx context.Context, repo, ref string, maxSize int64) ([]Target, LineSet, error) {
	out, err := gitOut(ctx, repo, "rev-list", "--no-merges", ref+"..HEAD")
	if err != nil {
		return nil, nil, err
	}
	var ts []Target
	lines := LineSet{}
	for _, c := range strings.Fields(string(out)) {
		diff, err := gitOut(ctx, repo, "show", "--format=", "-U0", "--no-color", "--no-ext-diff", "--diff-filter=ACMR", "--no-renames", "--first-parent", c)
		if err != nil {
			continue
		}
		for path, added := range parseDiff(diff) {
			data, err := gitOut(ctx, repo, "show", c+":"+path)
			if err != nil || (maxSize > 0 && int64(len(data)) > maxSize) {
				continue
			}
			name := path + "@" + c[:12]
			ts = append(ts, Target{Name: name, Data: data, HasData: true})
			lines[name] = added
		}
		if msg, err := gitOut(ctx, repo, "log", "-1", "--format=%B", c); err == nil && len(bytes.TrimSpace(msg)) >= 16 {
			name := c[:12] + " (commit message).txt"
			ts = append(ts, Target{Name: name, Data: msg, HasData: true})
			lines[name] = nil
		}
	}
	return ts, lines, nil
}

func gitOut(ctx context.Context, repo string, args ...string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, "git", append([]string{"-C", repo, "-c", "core.quotepath=off"}, args...)...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("git %s: %s", args[0], firstLine(strings.TrimSpace(stderr.String())))
	}
	return out, nil
}

// parseDiff reads a -U0 patch: path -> added line numbers (nil for a
// binary file, which is new or changed as a whole).
func parseDiff(diff []byte) map[string]map[int]bool {
	out := map[string]map[int]bool{}
	cur := ""
	sc := bufio.NewScanner(bytes.NewReader(diff))
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		l := sc.Text()
		switch {
		case strings.HasPrefix(l, "diff --git "):
			cur = ""
		case strings.HasPrefix(l, "+++ "):
			p := strings.TrimPrefix(l, "+++ ")
			if p == "/dev/null" {
				cur = ""
				continue
			}
			cur = strings.TrimPrefix(unquote(p), "b/")
			if out[cur] == nil {
				out[cur] = map[int]bool{}
			}
		case strings.HasPrefix(l, "Binary files ") && strings.HasSuffix(l, " differ"):
			if i := strings.LastIndex(l, " and "); i >= 0 {
				p := strings.TrimSuffix(l[i+5:], " differ")
				if p != "/dev/null" {
					out[strings.TrimPrefix(unquote(p), "b/")] = nil
				}
			}
		case strings.HasPrefix(l, "@@ ") && cur != "":
			// @@ -a[,b] +c[,d] @@
			f := strings.Fields(l)
			if len(f) < 3 || !strings.HasPrefix(f[2], "+") {
				continue
			}
			start, count := f[2][1:], "1"
			if i := strings.IndexByte(start, ','); i >= 0 {
				start, count = start[:i], start[i+1:]
			}
			s, _ := strconv.Atoi(start)
			n, _ := strconv.Atoi(count)
			for k := 0; k < n; k++ {
				out[cur][s+k] = true
			}
		}
	}
	for p, ls := range out {
		if ls != nil && len(ls) == 0 {
			delete(out, p) // deletions only
		}
	}
	return out
}

func unquote(p string) string {
	if strings.HasPrefix(p, `"`) {
		if u, err := strconv.Unquote(p); err == nil {
			return u
		}
	}
	return p
}

// onAdded keeps the findings that sit on an added line, moving the
// location to that line when the value was first seen elsewhere.
func onAdded(fs []finding.Finding, lines LineSet) []finding.Finding {
	added := func(l finding.Location) bool {
		ls, ok := lines[l.Source]
		return ok && (ls == nil || ls[l.Line])
	}
	out := fs[:0:0]
	for _, f := range fs {
		if added(f.Location) {
			out = append(out, f)
			continue
		}
		for i, a := range f.Also {
			if added(a) {
				also := append([]finding.Location{f.Location}, f.Also[:i]...)
				f.Also = append(also, f.Also[i+1:]...)
				f.Location = a
				f.Snippet = ""
				out = append(out, f)
				break
			}
		}
	}
	return out
}
