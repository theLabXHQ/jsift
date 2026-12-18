// Package sourcemap reads source map v3 files: original sources (with
// sourcesContent) and the generated → original position mapping.
// Pure code, no I/O.
package sourcemap

import (
	"encoding/json"
	"errors"
	"sort"
	"strings"
)

// Map is a parsed source map. Index maps (sections) are flattened.
type Map struct {
	File           string
	Sources        []string
	SourcesContent []*string // nil entries when content is missing
	Names          []string
	segs           []segment // sorted by (genLine, genCol)
}

type segment struct {
	genLine, genCol int // 0-based
	src             int // -1 when the segment has no source
	line, col       int // 0-based
}

type rawMap struct {
	Version        int       `json:"version"`
	File           string    `json:"file"`
	SourceRoot     string    `json:"sourceRoot"`
	Sources        []string  `json:"sources"`
	SourcesContent []*string `json:"sourcesContent"`
	Names          []string  `json:"names"`
	Mappings       string    `json:"mappings"`
	Sections       []struct {
		Offset struct {
			Line   int `json:"line"`
			Column int `json:"column"`
		} `json:"offset"`
		Map *rawMap `json:"map"`
	} `json:"sections"`
}

// Parse reads a source map. It strips the XSSI prefix ")]}'" if present.
func Parse(b []byte) (*Map, error) {
	s := strings.TrimSpace(string(b))
	if strings.HasPrefix(s, ")]}'") {
		if i := strings.IndexByte(s, '\n'); i >= 0 {
			s = s[i+1:]
		} else {
			s = s[4:]
		}
	}
	var r rawMap
	if err := json.Unmarshal([]byte(s), &r); err != nil {
		return nil, err
	}
	if r.Version != 3 && r.Version != 0 {
		return nil, errors.New("unsupported source map version")
	}
	m := &Map{File: r.File}
	if err := m.add(&r, 0, 0); err != nil {
		return nil, err
	}
	sort.SliceStable(m.segs, func(i, j int) bool {
		a, b := m.segs[i], m.segs[j]
		if a.genLine != b.genLine {
			return a.genLine < b.genLine
		}
		return a.genCol < b.genCol
	})
	return m, nil
}

func (m *Map) add(r *rawMap, lineOff, colOff int) error {
	if len(r.Sections) > 0 {
		for _, sec := range r.Sections {
			if sec.Map == nil {
				continue
			}
			if err := m.add(sec.Map, lineOff+sec.Offset.Line, sec.Offset.Column); err != nil {
				return err
			}
		}
		return nil
	}
	base := len(m.Sources)
	for i, src := range r.Sources {
		if r.SourceRoot != "" && !strings.Contains(src, "://") && !strings.HasPrefix(src, "/") {
			src = strings.TrimRight(r.SourceRoot, "/") + "/" + src
		}
		m.Sources = append(m.Sources, src)
		var c *string
		if i < len(r.SourcesContent) {
			c = r.SourcesContent[i]
		}
		m.SourcesContent = append(m.SourcesContent, c)
	}
	m.Names = append(m.Names, r.Names...)
	return m.decode(r.Mappings, base, lineOff, colOff)
}

func (m *Map) decode(mappings string, srcBase, lineOff, colOff int) error {
	genLine := 0
	var genCol, src, line, col, name int
	i := 0
	for i < len(mappings) {
		c := mappings[i]
		if c == ';' {
			genLine++
			genCol = 0
			i++
			continue
		}
		if c == ',' {
			i++
			continue
		}
		var fields [5]int
		n := 0
		for i < len(mappings) && mappings[i] != ',' && mappings[i] != ';' {
			v, adv, err := vlq(mappings[i:])
			if err != nil {
				return err
			}
			if n < 5 {
				fields[n] = v
			}
			n++
			i += adv
		}
		genCol += fields[0]
		seg := segment{genLine: genLine + lineOff, genCol: genCol, src: -1}
		if genLine == 0 {
			seg.genCol += colOff
		}
		if n >= 4 {
			src += fields[1]
			line += fields[2]
			col += fields[3]
			seg.src, seg.line, seg.col = srcBase+src, line, col
		}
		if n >= 5 {
			name += fields[4]
		}
		m.segs = append(m.segs, seg)
	}
	return nil
}

const b64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"

var b64idx = func() (t [256]int8) {
	for i := range t {
		t[i] = -1
	}
	for i := 0; i < len(b64); i++ {
		t[b64[i]] = int8(i)
	}
	return
}()

func vlq(s string) (val, n int, err error) {
	shift := 0
	result := 0
	for {
		if n >= len(s) {
			return 0, n, errors.New("truncated VLQ")
		}
		d := b64idx[s[n]]
		if d < 0 {
			return 0, n, errors.New("bad VLQ character")
		}
		n++
		result += int(d&31) << shift
		if d&32 == 0 {
			break
		}
		shift += 5
		if shift > 60 {
			return 0, n, errors.New("VLQ overflow")
		}
	}
	if result&1 == 1 {
		return -(result >> 1), n, nil
	}
	return result >> 1, n, nil
}

// Position in an original source, 1-based line and column.
type Position struct {
	Source string
	Line   int
	Column int
}

// Lookup maps a generated position (1-based line and column) to the
// original source position. ok is false when nothing maps there.
func (m *Map) Lookup(line, col int) (Position, bool) {
	gl, gc := line-1, col-1
	i := sort.Search(len(m.segs), func(i int) bool {
		s := m.segs[i]
		return s.genLine > gl || (s.genLine == gl && s.genCol > gc)
	}) - 1
	if i < 0 {
		return Position{}, false
	}
	s := m.segs[i]
	if s.genLine != gl || s.src < 0 || s.src >= len(m.Sources) {
		return Position{}, false
	}
	return Position{Source: m.Sources[s.src], Line: s.line + 1, Column: s.col + 1}, true
}
