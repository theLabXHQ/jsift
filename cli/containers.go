package cli

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"unicode/utf16"

	"github.com/andybalholm/brotli"

	"github.com/theLabXHQ/jsift/core/jsstr"
	"github.com/theLabXHQ/jsift/core/scan"
)

// Containers that hold scripts without being zip/tar: Electron app.asar,
// brotli-precompressed bundles (.br) and React Native Hermes bytecode.
// Layouts as the Electron, brotli and Hermes sources define them.

// ---- asar ----

// isAsar: Chromium Pickle header (u32 4) followed by the JSON file tree.
func isAsar(b []byte) bool {
	return len(b) >= 24 && binary.LittleEndian.Uint32(b) == 4 && bytes.HasPrefix(b[16:], []byte(`{"files"`))
}

type asarNode struct {
	Files    map[string]asarNode `json:"files"`
	Size     int64               `json:"size"`
	Offset   string              `json:"offset"`
	Unpacked bool                `json:"unpacked"`
}

// asarEntries lists the files of an asar archive with their data.
func asarEntries(b []byte, visit func(name string, data []byte)) bool {
	if !isAsar(b) {
		return false
	}
	headerSize := int(binary.LittleEndian.Uint32(b[4:]))
	jsonLen := int(binary.LittleEndian.Uint32(b[12:]))
	if 16+jsonLen > len(b) || 8+headerSize > len(b) {
		return false
	}
	var root asarNode
	if json.Unmarshal(b[16:16+jsonLen], &root) != nil {
		return false
	}
	base := 8 + headerSize
	n := 0
	var walk func(prefix string, node asarNode, depth int)
	walk = func(prefix string, node asarNode, depth int) {
		if depth > 32 {
			return
		}
		for name, c := range node.Files {
			p := name
			if prefix != "" {
				p = prefix + "/" + name
			}
			if c.Files != nil {
				walk(p, c, depth+1)
				continue
			}
			off, err := strconv.ParseInt(c.Offset, 10, 64)
			if err != nil || c.Unpacked || c.Size <= 0 || c.Size > MaxArchiveEntry || n >= MaxArchiveEntries {
				continue
			}
			st, end := int64(base)+off, int64(base)+off+c.Size
			if st < 0 || end > int64(len(b)) {
				continue
			}
			n++
			visit(p, b[st:end])
		}
	}
	walk("", root, 0)
	return true
}

// ---- brotli ----

func unbrotli(b []byte) ([]byte, bool) {
	data, err := io.ReadAll(io.LimitReader(brotli.NewReader(bytes.NewReader(b)), MaxArchiveTotal+1))
	if err != nil || len(data) == 0 || len(data) > MaxArchiveTotal {
		return nil, false
	}
	return data, true
}

// ---- Hermes bytecode ----

var hermesMagic = []byte{0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f}

func isHermes(b []byte) bool { return len(b) >= 128 && bytes.HasPrefix(b, hermesMagic) }

// hermesStrings returns the exact strings of a Hermes bytecode file. The
// string storage is packed without separators and shares overlapping
// characters, so the string table, not strings(1), gives the boundaries.
func hermesStrings(b []byte) []string {
	if !isHermes(b) {
		return nil
	}
	u := func(i int) int { return int(binary.LittleEndian.Uint32(b[32+4*i:])) }
	functionCount, stringKindCount, identifierCount, stringCount, overflowCount, storageSize := u(2), u(3), u(4), u(5), u(6), u(7)
	align := func(x int) int { return (x + 3) &^ 3 }
	if stringCount <= 0 || stringCount > 1<<22 || overflowCount < 0 || overflowCount > 1<<22 {
		return nil
	}
	// The section sizes before the string table differ between bytecode
	// versions, so search near the expected start for the table position
	// at which every entry falls inside the string storage.
	want := align(align(align(128+functionCount*16)+stringKindCount*4) + identifierCount*4)
	for _, d := range []int{0, -4, 4, -8, 8, -12, 12, -16, 16, -24, 24, -32, 32, -48, 48, -64, 64} {
		if out := hermesTable(b, want+d, stringCount, overflowCount, storageSize); out != nil {
			return out
		}
	}
	return nil
}

// hermesTable reads the string table at offset table, or returns nil when
// an entry does not fit the storage that follows it.
func hermesTable(b []byte, table, stringCount, overflowCount, storageSize int) []string {
	align := func(x int) int { return (x + 3) &^ 3 }
	if table < 128 {
		return nil
	}
	overflow := align(table + stringCount*4)
	storage := align(overflow + overflowCount*8)
	if storage+storageSize > len(b) {
		return nil
	}
	out := make([]string, 0, stringCount)
	for i := 0; i < stringCount; i++ {
		e := binary.LittleEndian.Uint32(b[table+4*i:])
		isUTF16 := e&1 == 1
		so, sl := int(e>>1&0x7fffff), int(e>>24)
		if sl == 255 { // overflow entry
			if so >= overflowCount {
				return nil
			}
			so = int(binary.LittleEndian.Uint32(b[overflow+8*so:]))
			sl = int(binary.LittleEndian.Uint32(b[overflow+8*so+4:]))
		}
		n := sl
		if isUTF16 {
			n *= 2
		}
		if so < 0 || so+n > storageSize {
			return nil // wrong layout for this version
		}
		raw := b[storage+so : storage+so+n]
		if isUTF16 {
			units := make([]uint16, sl)
			for j := range units {
				units[j] = binary.LittleEndian.Uint16(raw[2*j:])
			}
			out = append(out, string(utf16.Decode(units)))
		} else {
			out = append(out, string(raw))
		}
	}
	return out
}

// scanHermes scans the strings of a Hermes bundle, one candidate each, on
// a text made of them (one per line) so that offsets point somewhere.
func (e *Engine) scanHermes(name string, body []byte) bool {
	strs := hermesStrings(body)
	if strs == nil {
		return false
	}
	var text strings.Builder
	text.WriteString("\n") // offsets start at 1: Start is the position before the value
	var cands []jsstr.Str
	for _, s := range strs {
		if len(s) < 4 {
			text.WriteString(s + "\n")
			continue
		}
		st := text.Len()
		text.WriteString(s + "\n")
		cands = append(cands, jsstr.Str{Value: s, Start: st - 1, End: st + len(s) + 1, Chain: []string{"hermes"}})
	}
	src := []byte(text.String())
	e.scanWith(name+"#hermes", src, func(b []byte, n string) scan.Result { return scan.ScanStrings(b, n, cands, e.cfg.Scan) })
	return true
}
