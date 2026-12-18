package cli

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"strings"
)

// Target is one thing to scan.
type Target struct {
	Name string // path or URL, as reported
	URL  string // set for remote targets
	Path string // set for local files
	// Data is preloaded content (HAR bodies, stdin content).
	Data    []byte
	HasData bool
	// Page is true when the target is a page whose <script> tags are read.
	Page bool
	// GitRepo marks a repository whose history is scanned (--history).
	GitRepo bool
	// Image is a container image reference pulled from its registry (--image).
	Image string
	// Repo is a remote git repository cloned and scanned whole (--repo).
	Repo string
	// Load fetches the content when the target is scanned (authenticated
	// API sources: Jira attachments, Jenkins build logs).
	Load func(context.Context) ([]byte, error)

	depth int // chunk depth (--chunks)
}

var scanExts = map[string]bool{
	".js": true, ".mjs": true, ".cjs": true, ".jsx": true, ".ts": true, ".tsx": true,
	".html": true, ".htm": true, ".map": true,
}

// IncludeNodeModules makes directory walks descend into node_modules.
var IncludeNodeModules = false

// AllFiles makes directory walks include every text file and archive,
// not just scripts, pages and maps. On unless --scripts-only.
var AllFiles = true

// skipExts are binary or media files never worth reading.
var skipExts = map[string]bool{
	".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".webp": true, ".ico": true, ".bmp": true, ".avif": true,
	".woff": true, ".woff2": true, ".ttf": true, ".otf": true, ".eot": true, ".mp3": true, ".mp4": true, ".webm": true,
	".ogg": true, ".wav": true, ".mov": true,
	".o": true, ".a": true, ".bin": true, ".dat": true, ".psd": true, ".lockb": true,
	// executables, bytecode and databases are read as strings (ASCII and
	// UTF-16): .NET string heaps, Java constant pools, .pyc, SQLite rows
}

// Collect expands command-line arguments into targets.
func Collect(args, urls []string, listFile, harFile string, stdin io.Reader) ([]Target, error) {
	var out []Target
	for _, u := range urls {
		out = append(out, urlTarget(u))
	}
	if listFile != "" {
		f, err := os.Open(listFile)
		if err != nil {
			return nil, err
		}
		ts, err := readList(f)
		f.Close()
		if err != nil {
			return nil, err
		}
		out = append(out, ts...)
	}
	if harFile != "" {
		ts, err := readCapture(harFile)
		if err != nil {
			return nil, err
		}
		out = append(out, ts...)
	}
	for _, a := range args {
		switch {
		case a == "-":
			ts, err := readList(stdin)
			if err != nil {
				return nil, err
			}
			out = append(out, ts...)
		case isURL(a):
			out = append(out, urlTarget(a))
		default:
			st, err := os.Stat(a)
			if err != nil {
				return nil, err
			}
			if st.IsDir() {
				ts, err := walkDir(a)
				if err != nil {
					return nil, err
				}
				out = append(out, ts...)
			} else if strings.HasSuffix(strings.ToLower(a), ".har") || isCapture(a) {
				ts, err := readCapture(a)
				if err != nil {
					return nil, err
				}
				out = append(out, ts...)
			} else {
				out = append(out, Target{Name: a, Path: a})
			}
		}
	}
	return out, nil
}

func isURL(s string) bool {
	return strings.HasPrefix(s, "http://") || strings.HasPrefix(s, "https://")
}

func urlTarget(u string) Target {
	return Target{Name: u, URL: u, Page: !looksLikeScriptURL(u)}
}

// looksLikeScriptURL: a URL whose path ends in a script or map extension.
func looksLikeScriptURL(u string) bool {
	p, err := url.Parse(u)
	if err != nil {
		return false
	}
	ext := strings.ToLower(filepath.Ext(p.Path))
	return ext == ".js" || ext == ".mjs" || ext == ".cjs" || ext == ".map" || ext == ".jsx" || ext == ".ts"
}

func walkDir(root string) ([]Target, error) {
	var out []Target
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.Name() == ".git" && IncludeHistory {
			out = append(out, Target{Name: filepath.Dir(p) + " (git history)", Path: filepath.Dir(p), GitRepo: true})
		}
		if d.IsDir() {
			if p != root && (d.Name() == ".git" || (d.Name() == "node_modules" && !IncludeNodeModules)) {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			// a link to a directory is not followed (loops, scanning a tree
			// twice); a link to a file is scanned like the file
			if st, err := os.Stat(p); err != nil || st.IsDir() {
				return nil
			}
		}
		if AllFiles {
			if !skipExts[strings.ToLower(filepath.Ext(p))] {
				out = append(out, Target{Name: p, Path: p})
			}
		} else if scanExts[strings.ToLower(filepath.Ext(p))] {
			out = append(out, Target{Name: p, Path: p})
		}
		return nil
	})
	return out, err
}

// readList reads one URL or path per line, or PAUK JSONL (auto-detected:
// a line starting with '{'). From JSON lines it takes the URLs of scripts.
func readList(r io.Reader) ([]Target, error) {
	var out []Target
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 1<<20), 64<<20)
	seen := map[string]bool{}
	add := func(t Target) {
		if !seen[t.Name] {
			seen[t.Name] = true
			out = append(out, t)
		}
	}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var v any
			if err := json.Unmarshal([]byte(line), &v); err != nil {
				continue
			}
			for _, u := range jsonScriptURLs(v) {
				add(Target{Name: u, URL: u})
			}
			continue
		}
		if isURL(line) {
			add(urlTarget(line))
		} else {
			add(Target{Name: line, Path: line})
		}
	}
	return out, sc.Err()
}

// jsonScriptURLs collects http(s) URLs in a JSON value that point at
// scripts (by extension, or by a sibling "type"/"kind" naming a script).
func jsonScriptURLs(v any) []string {
	var out []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			scriptish := false
			for _, k := range []string{"type", "kind", "tag", "source", "resource_type", "content_type", "mime"} {
				if s, ok := t[k].(string); ok {
					l := strings.ToLower(s)
					if strings.Contains(l, "script") || strings.Contains(l, "javascript") || l == "js" {
						scriptish = true
					}
				}
			}
			for _, x := range t {
				if s, ok := x.(string); ok && isURL(s) {
					if looksLikeScriptURL(s) || scriptish {
						out = append(out, s)
					}
					continue
				}
				walk(x)
			}
		case []any:
			for _, x := range t {
				walk(x)
			}
		}
	}
	walk(v)
	return out
}

type harFile struct {
	Log struct {
		Entries []struct {
			Request struct {
				URL string `json:"url"`
			} `json:"request"`
			Response struct {
				Content struct {
					MimeType string `json:"mimeType"`
					Text     string `json:"text"`
					Encoding string `json:"encoding"`
				} `json:"content"`
			} `json:"response"`
		} `json:"entries"`
	} `json:"log"`
}

// readHAR returns scripts, pages and JSON responses recorded in a HAR.
func readHAR(path string) ([]Target, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var h harFile
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, fmt.Errorf("%s: not a HAR file: %w", path, err)
	}
	var out []Target
	for _, e := range h.Log.Entries {
		c := e.Response.Content
		if c.Text == "" {
			continue
		}
		mt := strings.ToLower(c.MimeType)
		isJS := strings.Contains(mt, "javascript") || strings.Contains(mt, "ecmascript") || looksLikeScriptURL(e.Request.URL)
		isHTML := strings.Contains(mt, "html")
		isJSON := strings.Contains(mt, "json")
		if !isJS && !isHTML && !isJSON {
			continue
		}
		data := []byte(c.Text)
		if c.Encoding == "base64" {
			if d, err := base64.StdEncoding.DecodeString(c.Text); err == nil {
				data = d
			}
		}
		out = append(out, Target{Name: e.Request.URL, URL: e.Request.URL, Data: data, HasData: true, Page: isHTML})
	}
	return out, nil
}

// isCapture: a Burp, ZAP or Caido export named on the command line (by its
// content; the extensions .xml, .txt and .json say nothing).
func isCapture(path string) bool {
	switch strings.ToLower(path[strings.LastIndexByte(path, '.')+1:]) {
	case "xml", "burp", "txt", "zap", "json", "caido":
		return sniffCapture(path) != ""
	}
	return false
}
