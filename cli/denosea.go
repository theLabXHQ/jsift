package cli

// Deno executables (deno compile). The app is a payload the runtime
// finds by the marker "d3n0l4nd": in an ELF file it is the .note.sui
// section (libsui), elsewhere a resource or Mach-O section. It begins
// with the marker twice, a u64 length and the metadata JSON, which keeps
// --env-file values in env_vars_from_env_file; later a u64 length and
// the JSON tree of the embedded file system, then the files' bytes.
// Layout: denoland/deno cli/standalone/binary.rs (Deno 2.x).

import (
	"bytes"
	"debug/elf"
	"encoding/binary"
	"encoding/json"
	"io"
	"os"
	"path"
)

var denoMarker = []byte("d3n0l4ndd3n0l4nd")

// maxDenoPayload bounds what is read of one executable's payload.
const maxDenoPayload = 1 << 30

// denoPayload returns the payload of a Deno executable, from the doubled
// marker on.
func denoPayload(r io.ReaderAt, size int64) []byte {
	var data []byte
	if f, err := elf.NewFile(r); err == nil {
		if s := f.Section(".note.sui"); s != nil && s.Size <= maxDenoPayload {
			data, _ = io.ReadAll(s.Open())
		}
	} else if size <= maxDenoPayload {
		data = make([]byte, size)
		if _, err := r.ReadAt(data, 0); err != nil && err != io.EOF {
			return nil
		}
	}
	i := bytes.Index(data, denoMarker)
	if i < 0 {
		return nil
	}
	return data[i:]
}

type denoEntry struct {
	Dir *struct {
		N string      `json:"n"`
		E []denoEntry `json:"e"`
	} `json:"Dir"`
	File *struct {
		N string   `json:"n"`
		O []uint64 `json:"o"`
	} `json:"File"`
}

// denoVFS finds the file-system tree after the metadata: a u64 length
// followed by a JSON array of Dir/File entries, then the u64 length of
// the files' bytes and the bytes.
func denoVFS(p []byte) ([]denoEntry, []byte) {
	for from := 0; ; {
		i := bytes.Index(p[from:], []byte(`[{"`))
		if i < 0 {
			return nil, nil
		}
		i += from
		from = i + 1
		if i < 8 {
			continue
		}
		n := binary.LittleEndian.Uint64(p[i-8:])
		if n < 2 || uint64(i)+n+8 > uint64(len(p)) {
			continue
		}
		var tree []denoEntry
		if json.Unmarshal(p[i:i+int(n)], &tree) != nil {
			continue
		}
		j := i + int(n)
		m := binary.LittleEndian.Uint64(p[j:])
		if uint64(j)+8+m > uint64(len(p)) {
			continue
		}
		return tree, p[j+8 : j+8+int(m)]
	}
}

// scanDeno scans a Deno executable's metadata and embedded files. It
// reports false when the body is not one.
func (e *Engine) scanDeno(name string, r io.ReaderAt, size int64) bool {
	p := denoPayload(r, size)
	if len(p) < len(denoMarker)+8 {
		return false
	}
	n := binary.LittleEndian.Uint64(p[len(denoMarker):])
	at := len(denoMarker) + 8
	if n == 0 || uint64(at)+n > uint64(len(p)) || p[at] != '{' {
		return false
	}
	meta := p[at : at+int(n)]
	e.scanText(name+"#deno/metadata.json", meta)
	tree, files := denoVFS(p[at+int(n):])
	var walk func(dir string, es []denoEntry)
	walk = func(dir string, es []denoEntry) {
		for _, en := range es {
			switch {
			case en.Dir != nil:
				if en.Dir.N == "node_modules" && !IncludeNodeModules {
					continue // dependencies, as in a directory walk
				}
				walk(path.Join(dir, en.Dir.N), en.Dir.E)
			case en.File != nil && len(en.File.O) == 2:
				off, l := en.File.O[0], en.File.O[1]
				if l == 0 || off+l > uint64(len(files)) || e.cfg.MaxSize > 0 && int64(l) > e.cfg.MaxSize {
					continue
				}
				e.scanEntry(name+"#deno/"+path.Join(dir, en.File.N), files[off:off+l], 1)
			}
		}
	}
	walk("", tree)
	return true
}

// scanDenoFile checks a local executable for a Deno payload.
func (e *Engine) scanDenoFile(name, p string) bool {
	f, err := os.Open(p)
	if err != nil {
		return false
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || st.Size() < 1<<20 || !st.Mode().IsRegular() {
		return false
	}
	var magic [4]byte
	if _, err := f.ReadAt(magic[:], 0); err != nil || !exeMagic(magic[:]) {
		return false
	}
	// a cheap test first: the runtime names its section in .shstrtab, and
	// a non-ELF executable must be read whole anyway
	if bytes.HasPrefix(magic[:], []byte("\x7fELF")) {
		ef, err := elf.NewFile(f)
		if err != nil || ef.Section(".note.sui") == nil {
			return false
		}
	} else if e.cfg.MaxSize > 0 && st.Size() > 8*e.cfg.MaxSize {
		return false
	}
	return e.scanDeno(name, f, st.Size())
}
