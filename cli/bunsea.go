package cli

// Bun single-file executables (bun build --compile). The bundled
// modules are appended to the Bun runtime (an ELF .bun section, a Mach-O
// __BUN segment or a PE .bun section), followed by an offsets record and
// the trailer "\n---- Bun! ----\n". Read as strings(1), the app's own
// code is lost among the runtime's 80 MB and gets the binary policy (no
// key-name detectors); read by this layout, each module is a script.
// Layout: Bun's src/StandaloneModuleGraph.zig.

import (
	"bytes"
	"encoding/binary"
	"io"
	"os"
	"path"
	"strings"
)

var bunTrailer = []byte("\n---- Bun! ----\n")

// bunTail is how far before the end of the file the trailer is looked
// for: after the payload come only the executable's section headers.
const bunTail = 4 << 20

type bunModule struct {
	name     string
	contents []byte
}

// bunModules reads the module graph of a Bun executable, or reports ok
// false for anything else.
func bunModules(r io.ReaderAt, size int64) ([]bunModule, bool) {
	tail := int64(bunTail)
	if tail > size {
		tail = size
	}
	buf := make([]byte, tail)
	if _, err := r.ReadAt(buf, size-tail); err != nil && err != io.EOF {
		return nil, false
	}
	i := bytes.LastIndex(buf, bunTrailer)
	if i < 32 {
		return nil, false
	}
	at := size - tail + int64(i) // offset of the trailer in the file
	rec := buf[i-32 : i]
	byteCount := int64(binary.LittleEndian.Uint64(rec[0:8]))
	modOff := int64(binary.LittleEndian.Uint32(rec[8:12]))
	modLen := int64(binary.LittleEndian.Uint32(rec[12:16]))
	start := at - 32 - byteCount
	if byteCount <= 0 || byteCount > 1<<30 || start < 0 || modOff+modLen > byteCount {
		return nil, false
	}
	payload := make([]byte, byteCount)
	if _, err := r.ReadAt(payload, start); err != nil && err != io.EOF {
		return nil, false
	}
	// the record of one module has grown over Bun versions (name,
	// contents, sourcemap, bytecode, ... pointers, then flag bytes): take
	// the stride under which every name is a /$bunfs path
	for _, stride := range []int64{52, 44, 36, 28, 20} {
		if modLen == 0 || modLen%stride != 0 {
			continue
		}
		var out []bunModule
		good := true
		for k := int64(0); k < modLen/stride && good; k++ {
			b := payload[modOff+k*stride:]
			name, ok1 := bunSlice(payload, b[0:8])
			body, ok2 := bunSlice(payload, b[8:16])
			n := string(name)
			good = ok1 && ok2 && (strings.HasPrefix(n, "/$bunfs/") || strings.HasPrefix(n, "B:/~BUN/") || strings.HasPrefix(n, `B:\~BUN\`))
			if good {
				out = append(out, bunModule{name: n, contents: body})
			}
		}
		if good {
			return out, true
		}
	}
	return nil, false
}

func bunSlice(payload, ptr []byte) ([]byte, bool) {
	off := int64(binary.LittleEndian.Uint32(ptr[0:4]))
	n := int64(binary.LittleEndian.Uint32(ptr[4:8]))
	if off+n > int64(len(payload)) {
		return nil, false
	}
	return payload[off : off+n], true
}

// scanBun scans the modules of a Bun executable as the sources they are.
// It reports false when body is not one.
func (e *Engine) scanBun(name string, r io.ReaderAt, size int64) bool {
	mods, ok := bunModules(r, size)
	if !ok {
		return false
	}
	for _, m := range mods {
		if len(m.contents) == 0 {
			continue
		}
		n := strings.TrimPrefix(strings.TrimPrefix(strings.ReplaceAll(m.name, `\`, "/"), "/$bunfs/"), "B:/~BUN/")
		if path.Ext(n) == "" {
			n += ".js" // the entry point loses its extension
		}
		e.scanEntry(name+"#bun/"+n, m.contents, 1)
	}
	return true
}

// scanBunFile checks a local file for Bun's trailer without reading the
// runtime: these executables are far above --max-size.
func (e *Engine) scanBunFile(name, p string) bool {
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
	return e.scanBun(name, f, st.Size())
}

// mayBeRuntimeExe: p is a regular file of 1 MiB or more, the least a
// Bun or Deno executable can be. One stat, where the two checks would
// each open the file: most files a scan reads are far smaller.
func mayBeRuntimeExe(p string) bool {
	st, err := os.Stat(p)
	return err == nil && st.Mode().IsRegular() && st.Size() >= 1<<20
}

// exeMagic: ELF, PE (MZ) and Mach-O (both byte orders, fat).
func exeMagic(m []byte) bool {
	return bytes.HasPrefix(m, []byte("\x7fELF")) || bytes.HasPrefix(m, []byte("MZ")) ||
		bytes.Equal(m, []byte{0xcf, 0xfa, 0xed, 0xfe}) || bytes.Equal(m, []byte{0xfe, 0xed, 0xfa, 0xcf}) ||
		bytes.Equal(m, []byte{0xca, 0xfe, 0xba, 0xbe})
}
