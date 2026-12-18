package cli

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
)

// IncludeHistory makes directory walks scan the git history of every
// repository they meet (--history): all blobs reachable from any ref or
// reflog entry, plus unreachable ones git still has. Blobs in HEAD are
// left to the working-tree scan.
var IncludeHistory = false

// scanGitHistory scans the history of one repository.
func (e *Engine) scanGitHistory(ctx context.Context, repo string) {
	e.scanRepo(ctx, repo, repo, false)
}

// scanRepo scans every blob of a repository. Findings are named under
// display (the clone URL for remote repositories). withHead also scans
// the blobs of HEAD, for bare clones that have no working tree.
func (e *Engine) scanRepo(ctx context.Context, repo, display string, withHead bool) {
	join := func(p string) string {
		if display == repo {
			return filepath.Join(repo, p)
		}
		return strings.TrimSuffix(display, "/") + "/" + p
	}
	git := func(args ...string) *exec.Cmd {
		return exec.CommandContext(ctx, "git", append([]string{"-C", repo, "-c", "core.quotepath=off"}, args...)...)
	}
	out, err := git("rev-list", "--all", "--reflog", "--objects").Output()
	if err != nil {
		e.errorf("%s: git rev-list: %v", repo, err)
		return
	}
	paths := map[string]string{} // object -> first path seen
	var order []string
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 1<<20), 1<<26)
	for sc.Scan() {
		sha, p, _ := strings.Cut(sc.Text(), " ")
		if p == "" {
			continue // commits and the root tree
		}
		if _, ok := paths[sha]; !ok {
			paths[sha] = p
			order = append(order, sha)
		}
	}
	// unreachable objects git still has (dropped stashes, rewritten history)
	if fsck, err := git("fsck", "--unreachable", "--no-reflogs", "--no-progress").Output(); err == nil {
		for _, line := range strings.Split(string(fsck), "\n") {
			f := strings.Fields(line)
			if len(f) == 3 && f[0] == "unreachable" && f[1] == "blob" {
				if _, ok := paths[f[2]]; !ok {
					paths[f[2]] = "(unreachable)/" + f[2][:12]
					order = append(order, f[2])
				}
			}
		}
	}
	head := map[string]bool{}
	headPath := map[string]string{}
	if ls, err := git("ls-tree", "-r", "HEAD").Output(); err == nil {
		for _, line := range strings.Split(string(ls), "\n") {
			meta, p, _ := strings.Cut(line, "\t")
			f := strings.Fields(meta)
			if len(f) >= 3 && f[1] == "blob" {
				head[f[2]] = true
				if _, ok := headPath[f[2]]; !ok {
					headPath[f[2]] = p
				}
			}
		}
	}
	if withHead {
		for sha, p := range headPath {
			if _, ok := paths[sha]; !ok {
				order = append(order, sha)
			}
			paths[sha] = p
		}
	}

	// read blobs (skipping trees and HEAD blobs) through one cat-file process
	cmd := git("cat-file", "--batch")
	stdin, _ := cmd.StdinPipe()
	stdout, _ := cmd.StdoutPipe()
	if err := cmd.Start(); err != nil {
		e.errorf("%s: git cat-file: %v", repo, err)
		return
	}
	go func() {
		for _, sha := range order {
			if (head[sha] && !withHead) || (e.cfg.SeenBlob != nil && e.cfg.SeenBlob(sha)) {
				continue
			}
			fmt.Fprintln(stdin, sha)
		}
		stdin.Close()
	}()
	// scan blobs on all workers; provenance is added afterwards in one pass
	type blob struct {
		sha, name string
		data      []byte
	}
	jobs := make(chan blob, e.cfg.Concurrency*2)
	var wg sync.WaitGroup
	for w := 0; w < e.cfg.Concurrency; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for b := range jobs {
				e.scanEntry(b.name, b.data, 0)
			}
		}()
	}
	scanned := map[string]string{} // blob name prefix -> sha
	r := bufio.NewReaderSize(stdout, 1<<20)
	for {
		hdr, err := r.ReadString('\n')
		if err != nil {
			break
		}
		f := strings.Fields(hdr)
		if len(f) < 3 {
			continue // "missing"
		}
		size, _ := strconv.ParseInt(f[2], 10, 64)
		data := make([]byte, size)
		if _, err := io.ReadFull(r, data); err != nil {
			break
		}
		r.ReadByte() // trailing newline
		if f[1] != "blob" || (e.cfg.MaxSize > 0 && size > e.cfg.MaxSize) {
			continue
		}
		if e.cfg.MarkBlob != nil {
			e.cfg.MarkBlob(f[0])
		}
		var name string
		if head[f[0]] {
			name = join(paths[f[0]]) // the current version: no history note
		} else {
			name = join(paths[f[0]]) + "@blob:" + f[0][:12]
			scanned[name] = f[0]
		}
		jobs <- blob{f[0], name, data}
	}
	close(jobs)
	wg.Wait()
	cmd.Wait()
	e.annotateHistory(ctx, repo, scanned)

	// commit messages
	if msgs, err := git("log", "--all", "--reflog", "--format=%H%x1f%B%x1e").Output(); err == nil {
		for _, rec := range strings.Split(string(msgs), "\x1e") {
			sha, msg, ok := strings.Cut(strings.TrimSpace(rec), "\x1f")
			if !ok || len(sha) < 12 || len(strings.TrimSpace(msg)) < 16 {
				continue
			}
			if e.cfg.SeenBlob != nil && e.cfg.SeenBlob(sha) {
				continue // message scanned in an earlier run
			}
			if e.cfg.MarkBlob != nil {
				e.cfg.MarkBlob(sha)
			}
			e.scanText(display+"@"+sha[:12]+" (commit message).txt", []byte(msg))
		}
	}
}

// provenance of a blob: the commit that introduced it (oldest first) and
// the one that removed or replaced it.
type provenance struct {
	commit, author, email, date string
	removed, removedDate        string
}

// blobProvenance reads the whole history once (git log --raw) and returns
// the provenance of the wanted blobs.
func blobProvenance(ctx context.Context, repo string, want map[string]bool) map[string]*provenance {
	out := map[string]*provenance{}
	cmd := exec.CommandContext(ctx, "git", "-C", repo, "-c", "core.quotepath=off", "log", "--all", "--reflog", "--reverse",
		"--raw", "--no-abbrev", "--no-renames", "--format=%x1e%H%x1f%an%x1f%ae%x1f%aI")
	stdout, err := cmd.StdoutPipe()
	if err != nil || cmd.Start() != nil {
		return out
	}
	var cur [4]string
	sc := bufio.NewScanner(stdout)
	sc.Buffer(make([]byte, 1<<20), 1<<24)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "\x1e") {
			copy(cur[:], strings.SplitN(line[1:], "\x1f", 4))
			continue
		}
		if !strings.HasPrefix(line, ":") {
			continue
		}
		// :100644 100644 <old> <new> M\tpath
		f := strings.Fields(line)
		if len(f) < 5 {
			continue
		}
		oldSHA, newSHA := f[2], f[3]
		if want[newSHA] && out[newSHA] == nil {
			out[newSHA] = &provenance{commit: cur[0], author: cur[1], email: cur[2], date: cur[3]}
		}
		if want[oldSHA] && out[oldSHA] != nil && out[oldSHA].removed == "" && cur[0] != out[oldSHA].commit {
			out[oldSHA].removed, out[oldSHA].removedDate = cur[0], cur[3]
		}
	}
	cmd.Wait()
	return out
}

// annotateHistory adds provenance to the findings of history blobs.
func (e *Engine) annotateHistory(ctx context.Context, repo string, scanned map[string]string) {
	e.mu.Lock()
	type hit struct {
		i   int
		sha string
	}
	var hits []hit
	want := map[string]bool{}
	for i := range e.findings {
		src := e.findings[i].Location.Source
		k := strings.Index(src, "@blob:")
		if k < 0 {
			continue
		}
		end := k + len("@blob:") + 12
		if end > len(src) {
			continue
		}
		if sha, ok := scanned[src[:end]]; ok {
			hits = append(hits, hit{i, sha})
			want[sha] = true
		}
	}
	e.mu.Unlock()
	if len(hits) == 0 {
		return
	}
	prov := blobProvenance(ctx, repo, want)
	e.mu.Lock()
	defer e.mu.Unlock()
	for _, h := range hits {
		f := &e.findings[h.i]
		extra := map[string]string{}
		for k, v := range f.Extra {
			extra[k] = v
		}
		f.Extra = extra
		f.Extra["history"] = "not in HEAD"
		f.Extra["blob"] = h.sha[:12]
		if p := prov[h.sha]; p != nil && p.commit != "" {
			f.Extra["commit"] = p.commit[:12]
			f.Extra["commit_date"] = p.date
			f.Extra["author"] = p.author
			f.Extra["author_email"] = p.email
			if p.removed != "" {
				f.Extra["removed_in"] = p.removed[:12]
				f.Extra["removed_date"] = p.removedDate
			}
			f.Location.Source = strings.Replace(f.Location.Source, "@blob:"+h.sha[:12], "@"+p.commit[:12], 1)
		}
		f.Note = strings.TrimSpace(f.Note + " Only in git history (deleted, overwritten, unmerged or rewritten): it is still readable by anyone with a clone, so rotate it.")
	}
}
