package cli

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/bodgit/sevenzip"
	"github.com/klauspost/compress/zstd"
	"github.com/nwaples/rardecode/v2"
	"github.com/stangelandcl/ppmd"
	"github.com/ulikunitz/xz"
	"github.com/ulikunitz/xz/lzma"
)

// 7z, RAR (v4 and v5), xz and Zstandard containers. They share the limits
// of the other formats (MaxArchiveEntry, MaxArchiveTotal, MaxArchiveEntries,
// MaxArchiveDepth) and one more: no decoder may allocate a dictionary,
// window or model larger than maxArchiveDict, whatever a header declares.
// Encrypted content is skipped with a note; no password is ever tried.

var (
	magic7z   = []byte("7z\xbc\xaf\x27\x1c")
	magicRar4 = []byte("Rar!\x1a\x07\x00")
	magicRar5 = []byte("Rar!\x1a\x07\x01\x00")
	magicXz   = []byte("\xfd7zXZ\x00")
	magicZstd = []byte("\x28\xb5\x2f\xfd")
)

func is7z(b []byte) bool   { return bytes.HasPrefix(b, magic7z) }
func isRar(b []byte) bool  { return bytes.HasPrefix(b, magicRar4) || bytes.HasPrefix(b, magicRar5) }
func isXz(b []byte) bool   { return bytes.HasPrefix(b, magicXz) }
func isZstd(b []byte) bool { return bytes.HasPrefix(b, magicZstd) }

// hasArchiveMagic: signatures no text file begins with, so a small
// compressed file that happens to hold no NUL byte is still an archive.
func hasArchiveMagic(b []byte) bool { return is7z(b) || isRar(b) || isXz(b) || isZstd(b) }

// maxArchiveDict caps the LZMA/LZMA2 dictionary, the Zstandard window, the
// PPMd model and the RAR dictionary. 64 MiB covers every xz and 7-Zip
// preset (-9 / -mx9 use 64 MiB) and RAR's default (32 MiB); a header
// asking for more is refused instead of allocated.
const maxArchiveDict = 64 << 20

// archiveStreamLimit is how many bytes one compressed stream (a .gz, .xz,
// .zst, a solid 7z/RAR block) may decompress to. A var so tests can lower it.
var archiveStreamLimit int64 = MaxArchiveTotal

var errArchiveEncrypted = errors.New("encrypted, no password: skipped")

// archiveErr words a decoder error for the run's notes.
func archiveErr(err error) string {
	var re *sevenzip.ReadError
	switch {
	case errors.Is(err, errArchiveEncrypted), errors.Is(err, rardecode.ErrArchiveEncrypted),
		errors.Is(err, rardecode.ErrArchivedFileEncrypted), errors.As(err, &re) && re.Encrypted:
		return errArchiveEncrypted.Error()
	case errors.Is(err, rardecode.ErrMultiVolume):
		return "multi-volume archive: only this volume was read"
	}
	return err.Error()
}

// readStream reads a decompressed stream up to archiveStreamLimit. A
// stream that decompresses past the limit is dropped with a note (a
// decompression bomb); a truncated one keeps what was read before the
// error.
func (e *Engine) readStream(name string, r io.Reader, err error) ([]byte, bool) {
	if err != nil {
		e.errorf("%s: %s", name, archiveErr(err))
		return nil, false
	}
	data, err := io.ReadAll(io.LimitReader(r, archiveStreamLimit+1))
	if int64(len(data)) > archiveStreamLimit {
		e.errorf("%s: decompresses past the %d MiB limit: skipped", name, archiveStreamLimit>>20)
		return nil, false
	}
	if err != nil {
		e.errorf("%s: %s", name, archiveErr(err))
		return data, len(data) > 0
	}
	return data, true
}

// scanStream handles the output of a single-stream compressor (gz, bz2,
// xz, zst): a tarball goes through the tar path, container-image hook
// included; anything else is one entry named after the file less its
// compression extension.
func (e *Engine) scanStream(name string, data []byte, depth int, visit func(string, io.Reader, int64), exts ...string) {
	if len(data) >= 262 && string(data[257:262]) == "ustar" {
		if isImageTar(data) && e.scanLocalImage(name, data) {
			return
		}
		e.scanTar(name, data, visit)
		return
	}
	inner := name
	if i := strings.IndexByte(inner, '?'); i >= 0 && !strings.Contains(inner[i:], "!") {
		inner = inner[:i]
	}
	if i := strings.LastIndexAny(inner, "!/"); i >= 0 {
		inner = inner[i+1:]
	}
	for _, x := range exts {
		if len(inner) > len(x) && strings.EqualFold(inner[len(inner)-len(x):], x) {
			inner = inner[:len(inner)-len(x)]
			break
		}
	}
	e.scanEntry(name+"!"+inner, data, depth)
}

func newZstdReader(r io.Reader) (*zstd.Decoder, error) {
	return zstd.NewReader(r, zstd.WithDecoderConcurrency(1), zstd.WithDecoderLowmem(true),
		zstd.WithDecoderMaxWindow(maxArchiveDict))
}

func (e *Engine) scanXz(name string, body []byte, depth int, visit func(string, io.Reader, int64)) {
	r, err := xz.ReaderConfig{DictCap: maxArchiveDict}.NewReader(bytes.NewReader(body))
	if data, ok := e.readStream(name, r, err); ok {
		e.scanStream(name, data, depth, visit, ".xz")
	}
}

func (e *Engine) scanZstd(name string, body []byte, depth int, visit func(string, io.Reader, int64)) {
	d, err := newZstdReader(bytes.NewReader(body))
	if err == nil {
		defer d.Close()
	}
	if data, ok := e.readStream(name, d, err); ok {
		e.scanStream(name, data, depth, visit, ".zst", ".zstd")
	}
}

// entryLimits applies the per-archive limits to the entries of a 7z or a
// RAR, noting (once per kind) what it skipped.
type entryLimits struct {
	e         *Engine
	name      string
	budget    int64
	n         int
	encrypted int
	big       int
}

func newEntryLimits(e *Engine, name string) *entryLimits {
	return &entryLimits{e: e, name: name, budget: archiveStreamLimit}
}

// read reads one entry and scans it; false stops the walk.
func (l *entryLimits) read(entry string, r io.Reader, depth int) bool {
	data, err := io.ReadAll(io.LimitReader(r, MaxArchiveEntry+1))
	if len(data) > MaxArchiveEntry {
		l.big++
		return true
	}
	if err != nil {
		if archiveErr(err) == errArchiveEncrypted.Error() {
			l.encrypted++
			return true
		}
		l.e.errorf("%s!%s: %s", l.name, entry, archiveErr(err))
		if len(data) == 0 {
			return true
		}
	}
	if l.budget -= int64(len(data)); l.budget < 0 {
		l.e.errorf("%s: decompresses past the %d MiB limit: the rest skipped", l.name, archiveStreamLimit>>20)
		return false
	}
	l.e.scanEntry(l.name+"!"+entry, data, depth)
	return true
}

func (l *entryLimits) done() {
	if l.encrypted > 0 {
		l.e.errorf("%s: %d encrypted entries skipped (no password)", l.name, l.encrypted)
	}
	if l.big > 0 {
		l.e.errorf("%s: %d entries larger than %d MiB skipped", l.name, l.big, MaxArchiveEntry>>20)
	}
	if l.n > MaxArchiveEntries {
		l.e.errorf("%s: more than %d entries: the rest skipped", l.name, MaxArchiveEntries)
	}
}

func (e *Engine) scan7z(name string, body []byte, depth int) {
	zr, err := sevenzip.NewReader(bytes.NewReader(body), int64(len(body)))
	if err != nil {
		e.errorf("%s: %s", name, archiveErr(err))
		return
	}
	l := newEntryLimits(e, name)
	defer l.done()
	// In a solid block an entry is reached by decoding every entry before
	// it, read or not, so the block's position counts against the limit.
	pos := map[int]int64{}
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		if l.n++; l.n > MaxArchiveEntries {
			return
		}
		size := int64(f.UncompressedSize)
		at := pos[f.Stream]
		pos[f.Stream] = at + size
		switch {
		case size > MaxArchiveEntry || size < 0:
			l.big++
			continue
		case at+size > archiveStreamLimit:
			e.errorf("%s!%s: solid block decompresses past the %d MiB limit: skipped", name, f.Name, archiveStreamLimit>>20)
			continue
		}
		rc, err := f.Open()
		if err != nil {
			if archiveErr(err) == errArchiveEncrypted.Error() {
				l.encrypted++
			} else {
				e.errorf("%s!%s: %s", name, f.Name, archiveErr(err))
			}
			continue
		}
		ok := l.read(f.Name, rc, depth)
		rc.Close()
		if !ok {
			return
		}
	}
}

func (e *Engine) scanRar(name string, body []byte, depth int) {
	rr, err := rardecode.NewReader(bytes.NewReader(body), rardecode.MaxDictionarySize(maxArchiveDict))
	if err != nil {
		e.errorf("%s: %s", name, archiveErr(err))
		return
	}
	l := newEntryLimits(e, name)
	defer l.done()
	var solid int64 // bytes a solid archive decodes to reach the next entry
	for {
		h, err := rr.Next()
		if err == io.EOF {
			return
		}
		if err != nil {
			e.errorf("%s: %s", name, archiveErr(err))
			return
		}
		if h.IsDir || h.LinkType != 0 {
			continue
		}
		if l.n++; l.n > MaxArchiveEntries {
			return
		}
		if h.Encrypted {
			l.encrypted++
			continue
		}
		if h.Solid || h.UnKnownSize {
			if solid += max(h.UnPackedSize, 0); solid > archiveStreamLimit {
				e.errorf("%s: solid archive decompresses past the %d MiB limit: the rest skipped", name, archiveStreamLimit>>20)
				return
			}
		}
		if !h.UnKnownSize && h.UnPackedSize > MaxArchiveEntry {
			l.big++
			continue
		}
		if !l.read(h.Name, rr, depth) {
			return
		}
	}
}

// 7z decoders with the dictionary/model caps, registered over the
// library's own. AES is refused outright: without a password the library
// would derive a key from "" (up to 2^63 hash rounds, as the header asks)
// and decrypt garbage.
func init() {
	sevenzip.RegisterDecompressor([]byte{0x06, 0xf1, 0x07, 0x01}, func([]byte, uint64, []io.ReadCloser) (io.ReadCloser, error) {
		return nil, errArchiveEncrypted
	})
	sevenzip.RegisterDecompressor([]byte{0x03, 0x01, 0x01}, sevenzipLZMA)
	sevenzip.RegisterDecompressor([]byte{0x21}, sevenzipLZMA2)
	sevenzip.RegisterDecompressor([]byte{0x03, 0x04, 0x01}, sevenzipPPMd)
	sevenzip.RegisterDecompressor([]byte{0x04, 0xf7, 0x11, 0x01}, sevenzipZstd)
}

type readCloser struct {
	io.Reader
	close func() error
}

func (r readCloser) Close() error { return r.close() }

// clampDict: a dictionary never needs to exceed the bytes it decodes, so
// a large declared size over a small stream costs only the stream size.
func clampDict(dict, size uint64) (int, error) {
	if size < dict {
		dict = max(size, lzma.MinDictCap)
	}
	if dict > maxArchiveDict {
		return 0, fmt.Errorf("dictionary of %d MiB over the %d MiB cap", dict>>20, maxArchiveDict>>20)
	}
	return int(dict), nil
}

func sevenzipLZMA(p []byte, size uint64, in []io.ReadCloser) (io.ReadCloser, error) {
	if len(in) != 1 || len(p) != 5 {
		return nil, errors.New("lzma: bad properties")
	}
	dict, err := clampDict(uint64(binary.LittleEndian.Uint32(p[1:])), size)
	if err != nil {
		return nil, err
	}
	hdr := make([]byte, 13)
	hdr[0] = p[0]
	binary.LittleEndian.PutUint32(hdr[1:], uint32(dict))
	binary.LittleEndian.PutUint64(hdr[5:], size)
	r, err := lzma.ReaderConfig{DictCap: dict}.NewReader(io.MultiReader(bytes.NewReader(hdr), in[0]))
	if err != nil {
		return nil, err
	}
	return readCloser{r, in[0].Close}, nil
}

func sevenzipLZMA2(p []byte, size uint64, in []io.ReadCloser) (io.ReadCloser, error) {
	if len(in) != 1 || len(p) != 1 || p[0] > 40 {
		return nil, errors.New("lzma2: bad properties")
	}
	declared := uint64(0xffffffff)
	if p[0] < 40 {
		declared = uint64(2|p[0]&1) << (p[0]/2 + 11)
	}
	dict, err := clampDict(declared, size)
	if err != nil {
		return nil, err
	}
	r, err := lzma.Reader2Config{DictCap: dict}.NewReader2(in[0])
	if err != nil {
		return nil, err
	}
	return readCloser{r, in[0].Close}, nil
}

func sevenzipPPMd(p []byte, size uint64, in []io.ReadCloser) (io.ReadCloser, error) {
	if len(in) != 1 || len(p) != 5 {
		return nil, errors.New("ppmd: bad properties")
	}
	mem := binary.LittleEndian.Uint32(p[1:])
	if mem > maxArchiveDict || size > 1<<40 {
		return nil, fmt.Errorf("ppmd: model of %d MiB over the %d MiB cap", mem>>20, maxArchiveDict>>20)
	}
	r, err := ppmd.NewH7zReader(in[0], int(p[0]), int(mem), int(size))
	if err != nil {
		return nil, err
	}
	return readCloser{&r, in[0].Close}, nil
}

func sevenzipZstd(_ []byte, _ uint64, in []io.ReadCloser) (io.ReadCloser, error) {
	if len(in) != 1 {
		return nil, errors.New("zstd: need one input")
	}
	d, err := newZstdReader(in[0])
	if err != nil {
		return nil, err
	}
	return readCloser{d, func() error { d.Close(); return in[0].Close() }}, nil
}
