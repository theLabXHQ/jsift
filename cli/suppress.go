package cli

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"regexp"
	"strings"

	"github.com/theLabXHQ/jsift/core/finding"
)

// Suppressor hides known findings: an ignore file and a baseline. It hides,
// never deletes; the count is reported.
//
// Ignore file lines (# comments allowed):
//
//	detector:<id>       every finding of a detector
//	fp:<fingerprint>    one value (the "fingerprint" field of a finding)
//	path:<regexp>       findings whose source or original file matches
type Suppressor struct {
	detectors map[string]bool
	fps       map[string]bool
	paths     []*regexp.Regexp
}

// NewSuppressor loads an ignore file (optional; a missing default file is
// fine) and baseline files (jsift JSONL output).
func NewSuppressor(ignoreFile string, mustExist bool, baselines []string) (*Suppressor, error) {
	s := &Suppressor{detectors: map[string]bool{}, fps: map[string]bool{}}
	if ignoreFile != "" {
		f, err := os.Open(ignoreFile)
		switch {
		case errors.Is(err, fs.ErrNotExist) && !mustExist:
		case err != nil:
			return nil, err
		default:
			sc := bufio.NewScanner(f)
			n := 0
			for sc.Scan() {
				n++
				line := strings.TrimSpace(sc.Text())
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				k, v, ok := strings.Cut(line, ":")
				v = strings.TrimSpace(v)
				switch {
				case ok && k == "detector":
					s.detectors[v] = true
				case ok && k == "fp":
					s.fps[v] = true
				case ok && k == "path":
					re, err := regexp.Compile(v)
					if err != nil {
						f.Close()
						return nil, fmt.Errorf("%s:%d: %v", ignoreFile, n, err)
					}
					s.paths = append(s.paths, re)
				default:
					f.Close()
					return nil, fmt.Errorf("%s:%d: want detector, fp or path", ignoreFile, n)
				}
			}
			f.Close()
			if err := sc.Err(); err != nil {
				return nil, err
			}
		}
	}
	for _, b := range baselines {
		if err := readJSONL(b, func(line []byte) error {
			var f struct {
				Fingerprint string `json:"fingerprint"`
			}
			if err := json.Unmarshal(line, &f); err != nil {
				return err
			}
			if f.Fingerprint != "" {
				s.fps[f.Fingerprint] = true
			}
			return nil
		}); err != nil {
			return nil, err
		}
		if _, err := os.Stat(b); err != nil {
			return nil, err
		}
	}
	return s, nil
}

// Empty reports whether nothing is suppressed.
func (s *Suppressor) Empty() bool {
	return len(s.detectors) == 0 && len(s.fps) == 0 && len(s.paths) == 0
}

// Filter returns the findings that are not suppressed and the count hidden.
func (s *Suppressor) Filter(fs []finding.Finding) ([]finding.Finding, int) {
	if s == nil || s.Empty() {
		return fs, 0
	}
	var out []finding.Finding
	hidden := 0
	for _, f := range fs {
		if s.hides(f) {
			hidden++
			continue
		}
		out = append(out, f)
	}
	return out, hidden
}

func (s *Suppressor) hides(f finding.Finding) bool {
	if s.detectors[f.Detector] || s.fps[f.Fingerprint] {
		return true
	}
	for _, re := range s.paths {
		if re.MatchString(f.Location.Source) || (f.Location.Original != nil && re.MatchString(f.Location.Original.File)) {
			return true
		}
	}
	return false
}
