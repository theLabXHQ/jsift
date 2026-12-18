package cli

import (
	"github.com/theLabXHQ/jsift/core/textenc"

	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"io"
	"path"
	"strconv"
	"strings"
)

// Archive limits guard against zip bombs and runaway nesting.
const (
	MaxArchiveDepth   = 3
	MaxArchiveEntry   = 25 << 20  // bytes per entry
	MaxArchiveTotal   = 256 << 20 // bytes per top-level archive
	MaxArchiveEntries = 20000
)

// crxPayload returns the zip inside a Chrome extension package (CRX2/CRX3:
// "Cr24", version, header lengths, then the zip).
func crxPayload(b []byte) ([]byte, bool) {
	if len(b) < 16 || string(b[:4]) != "Cr24" {
		return nil, false
	}
	le := func(o int) int { return int(b[o]) | int(b[o+1])<<8 | int(b[o+2])<<16 | int(b[o+3])<<24 }
	var off int
	switch le(4) {
	case 3:
		off = 12 + le(8)
	case 2:
		off = 16 + le(8) + le(12)
	default:
		return nil, false
	}
	if off <= 0 || off+4 > len(b) || string(b[off:off+4]) != "PK\x03\x04" {
		return nil, false
	}
	return b[off:], true
}

func isArchive(b []byte) bool {
	switch {
	case isAsar(b):
		return true
	case len(b) >= 4 && string(b[:4]) == "Cr24":
		return true
	case len(b) >= 4 && bytes.Equal(b[:4], []byte("PK\x03\x04")):
		return true
	case len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b:
		return true
	case len(b) >= 262 && string(b[257:262]) == "ustar":
		return true
	case isBzip2(b), isAr(b), isCpio(b), hasArchiveMagic(b):
		return true
	}
	return false
}

// scanArchive scans the entries of a zip, tar, 7z, rar, ar, cpio, asar or
// a gz/bz2/xz/zst stream (a compressed tarball included) in memory.
// Entries are named "archive!entry"; nested archives recurse.
func (e *Engine) scanArchive(name string, body []byte, depth int) {
	if depth >= MaxArchiveDepth {
		return
	}
	budget := int64(MaxArchiveTotal)
	visit := func(entry string, r io.Reader, size int64) {
		if size > MaxArchiveEntry || budget <= 0 {
			return
		}
		data, err := io.ReadAll(io.LimitReader(r, MaxArchiveEntry+1))
		if err != nil || int64(len(data)) > MaxArchiveEntry {
			return
		}
		budget -= int64(len(data))
		e.scanEntry(name+"!"+entry, data, depth)
	}
	if z, ok := crxPayload(body); ok {
		body = z
	}
	if strings.HasSuffix(strings.ToLower(name), ".br") {
		if data, ok := unbrotli(body); ok {
			e.scanEntry(strings.TrimSuffix(strings.TrimSuffix(name, ".br"), ".BR"), data, depth+1)
		}
		return
	}
	if isAsar(body) {
		asarEntries(body, func(entry string, data []byte) {
			if budget -= int64(len(data)); budget >= 0 {
				e.scanEntry(name+"!"+entry, data, depth)
			}
		})
		return
	}
	switch {
	case len(body) >= 4 && bytes.Equal(body[:4], []byte("PK\x03\x04")):
		zr, err := zip.NewReader(bytes.NewReader(body), int64(len(body)))
		if err != nil {
			e.errorf("%s: %v", name, err)
			return
		}
		for i, f := range zr.File {
			if i >= MaxArchiveEntries {
				break
			}
			if f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				continue
			}
			visit(f.Name, rc, int64(f.UncompressedSize64))
			rc.Close()
		}
	case len(body) >= 2 && body[0] == 0x1f && body[1] == 0x8b:
		gz, err := gzip.NewReader(bytes.NewReader(body))
		if err != nil {
			e.errorf("%s: %v", name, err)
			return
		}
		if data, ok := e.readStream(name, gz, nil); ok {
			e.scanStream(name, data, depth, visit, ".gz")
		}
	case len(body) >= 262 && string(body[257:262]) == "ustar":
		if isImageTar(body) && e.scanLocalImage(name, body) {
			return
		}
		e.scanTar(name, body, visit)
	case isBzip2(body):
		if data, ok := e.readStream(name, bzip2.NewReader(bytes.NewReader(body)), nil); ok {
			e.scanStream(name, data, depth, visit, ".bz2")
		}
	case isXz(body):
		e.scanXz(name, body, depth, visit)
	case isZstd(body):
		e.scanZstd(name, body, depth, visit)
	case is7z(body):
		e.scan7z(name, body, depth)
	case isRar(body):
		e.scanRar(name, body, depth)
	case isAr(body):
		arEntries(body, func(entry string, data []byte) {
			if budget -= int64(len(data)); budget >= 0 {
				e.scanEntry(name+"!"+entry, data, depth)
			}
		})
	case isCpio(body):
		cpioEntries(body, func(entry string, data []byte) {
			if budget -= int64(len(data)); budget >= 0 {
				e.scanEntry(name+"!"+entry, data, depth)
			}
		})
	default:
		// The name claimed a container and the bytes are not one: a ".gz"
		// URL a server already decoded, a mislabelled file, a stub. Scan it
		// for what it is instead of returning having read nothing.
		e.scanEntry(trimArchiveExt(name), body, depth+1)
	}
}

// trimArchiveExt drops the one container extension that misled the
// dispatch, so the body is sorted again by its content. A name with no
// such extension gets a "#raw" marker, which no dispatch reads as a
// container, so the fallback cannot loop.
func trimArchiveExt(name string) string {
	base, rest := name, ""
	if i := strings.IndexByte(name, '?'); i >= 0 {
		base, rest = name[:i], name[i:]
	}
	ext := path.Ext(base)
	switch strings.ToLower(ext) {
	case ".zip", ".jar", ".war", ".ear", ".apk", ".aar", ".whl", ".nupkg", ".vsix", ".crx", ".xpi",
		".tar", ".tgz", ".gz", ".br", ".asar", ".bz2", ".tbz2", ".deb", ".ar", ".cpio",
		".7z", ".rar", ".xz", ".txz", ".zst", ".zstd", ".tzst",
		".docx", ".xlsx", ".pptx", ".odt", ".ods", ".odp", ".docm", ".xlsm":
		return base[:len(base)-len(ext)] + rest
	}
	return name + "#raw"
}

func (e *Engine) scanTar(name string, data []byte, visit func(string, io.Reader, int64)) {
	tr := tar.NewReader(bytes.NewReader(data))
	for i := 0; i < MaxArchiveEntries; i++ {
		h, err := tr.Next()
		if err != nil {
			return
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		visit(h.Name, tr, h.Size)
	}
}

// scanEntry dispatches one archive entry like a file on disk.
func (e *Engine) scanEntry(name string, data []byte, depth int) {
	if officeEntry(name) {
		e.scanText(name+".txt", officeText(data))
		return
	}
	if strings.HasSuffix(strings.ToLower(name), ".pdf") || bytes.HasPrefix(data, []byte("%PDF-")) {
		e.scanText(name+"#text", pdfText(data))
		return
	}
	data = textenc.ToUTF8(data)
	switch fileKind(strings.ToLower(name), data) {
	case "archive":
		e.scanArchive(name, data, depth+1)
	case "text":
		e.scanText(name, data)
	case "text+page":
		e.scanText(name, data)
		e.scanPage(context.Background(), Target{Name: name, Data: data, HasData: true}, data)
	case "binary":
		e.scanBinary(name, data)
	case "js":
		t := Target{Name: name, Data: data, HasData: true}
		lname := strings.ToLower(name)
		switch {
		case strings.HasSuffix(lname, ".map") || looksLikeMap(data):
			e.scanMap(name, data)
		case strings.HasSuffix(lname, ".html") || strings.HasSuffix(lname, ".htm"):
			e.scanPage(context.Background(), t, data)
		default:
			e.scanSource(name, data, nil, nil)
		}
	}
}

func isBzip2(b []byte) bool {
	return len(b) >= 10 && b[0] == 'B' && b[1] == 'Z' && b[2] == 'h' && b[3] >= '1' && b[3] <= '9' &&
		string(b[4:10]) == "\x31\x41\x59\x26\x53\x59"
}

// isAr: a Unix ar archive (the outer layer of a .deb, static libraries).
func isAr(b []byte) bool { return len(b) >= 8 && string(b[:8]) == "!<arch>\n" }

// arEntries walks the members of an ar archive (common, GNU and BSD
// long-name forms). A .deb's data.tar.* member is itself an archive and is
// read by scanEntry.
func arEntries(b []byte, visit func(string, []byte)) {
	off, n := 8, 0
	var gnuNames []byte
	for off+60 <= len(b) && n < MaxArchiveEntries {
		h := b[off : off+60]
		if string(h[58:60]) != "`\n" {
			return
		}
		size, err := strconv.Atoi(strings.TrimSpace(string(h[48:58])))
		if err != nil || size < 0 || off+60+size > len(b) {
			return
		}
		name := strings.TrimSpace(string(h[:16]))
		data := b[off+60 : off+60+size]
		switch {
		case name == "//":
			gnuNames = data
			name = ""
		case name == "/" || name == "/SYM64/" || name == "__.SYMDEF" || name == "__.SYMDEF SORTED":
			name = ""
		case strings.HasPrefix(name, "#1/"):
			if l, err := strconv.Atoi(name[3:]); err == nil && l >= 0 && l <= len(data) {
				name, data = strings.TrimRight(string(data[:l]), "\x00"), data[l:]
			}
		case len(name) > 1 && name[0] == '/' && gnuNames != nil:
			if i, err := strconv.Atoi(name[1:]); err == nil && i >= 0 && i < len(gnuNames) {
				end := bytes.IndexByte(gnuNames[i:], '\n')
				if end < 0 {
					end = len(gnuNames) - i
				}
				name = strings.TrimSuffix(string(gnuNames[i:i+end]), "/")
			}
		default:
			name = strings.TrimSuffix(name, "/")
		}
		if name != "" && size <= MaxArchiveEntry {
			visit(name, data)
			n++
		}
		off += 60 + size
		off += off & 1 // members are 2-byte aligned
	}
}

// isCpio: a cpio archive in the "newc" or "crc" ASCII format (initramfs,
// the payload of an RPM once decompressed).
func isCpio(b []byte) bool {
	return len(b) >= 110 && (string(b[:6]) == "070701" || string(b[:6]) == "070702")
}

func cpioEntries(b []byte, visit func(string, []byte)) {
	hex := func(s []byte) (int, bool) {
		v, err := strconv.ParseUint(string(s), 16, 32)
		return int(v), err == nil
	}
	off := 0
	for n := 0; off+110 <= len(b) && n < MaxArchiveEntries; n++ {
		h := b[off : off+110]
		if string(h[:5]) != "07070" {
			return
		}
		mode, ok1 := hex(h[14:22])
		size, ok2 := hex(h[54:62])
		nlen, ok3 := hex(h[94:102])
		if !ok1 || !ok2 || !ok3 || nlen <= 0 {
			return
		}
		nameEnd := off + 110 + nlen
		dataOff := (nameEnd + 3) &^ 3
		if nameEnd > len(b) || dataOff+size > len(b) {
			return
		}
		name := strings.TrimRight(string(b[off+110:nameEnd]), "\x00")
		if name == "TRAILER!!!" {
			return
		}
		if mode&0o170000 == 0o100000 && size > 0 && size <= MaxArchiveEntry {
			visit(strings.TrimPrefix(name, "./"), b[dataOff:dataOff+size])
		}
		off = (dataOff + size + 3) &^ 3
	}
}
