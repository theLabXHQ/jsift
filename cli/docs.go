package cli

import (
	"bytes"
	"compress/zlib"
	"io"
	"regexp"
	"strings"
)

// Documents: Word/PowerPoint/Excel (OOXML) and OpenDocument files are zip
// archives whose XML splits text into runs (<w:t>key</w:t><w:t>part</w:t>),
// so a key in a document is cut in pieces. officeText joins the runs of each
// paragraph. PDF text sits in compressed content streams; pdfText inflates
// them and reads the strings shown by the Tj/TJ operators.

// officeEntry reports zip entries that hold document text.
func officeEntry(entry string) bool {
	e := strings.ToLower(entry)
	if i := strings.LastIndexByte(e, '!'); i >= 0 {
		e = e[i+1:]
	}
	switch {
	case e == "word/document.xml", strings.HasPrefix(e, "word/header"), strings.HasPrefix(e, "word/footer"),
		e == "word/footnotes.xml", e == "word/comments.xml",
		strings.HasPrefix(e, "ppt/slides/slide"), strings.HasPrefix(e, "ppt/notesslides/"),
		e == "xl/sharedstrings.xml", strings.HasPrefix(e, "xl/worksheets/sheet"),
		e == "content.xml", e == "styles.xml":
		return strings.HasSuffix(e, ".xml")
	}
	return false
}

var (
	paraEnd = regexp.MustCompile(`(?i)</(?:w:p|a:p|text:p|text:h|si|row|table:table-row)>|<w:br/>|<w:tab/>|<text:line-break/>|<text:tab/>`)
	cellEnd = regexp.MustCompile(`(?i)</(?:c|table:table-cell)>`)
	anyTag  = regexp.MustCompile(`<[^>]*>`)
)

// officeText returns the plain text of an OOXML or ODF part: runs joined,
// one paragraph (or spreadsheet row) per line, cells separated by tabs.
func officeText(data []byte) []byte {
	s := paraEnd.ReplaceAllString(string(data), "\n")
	s = cellEnd.ReplaceAllString(s, "\t")
	s = anyTag.ReplaceAllString(s, "")
	s = strings.NewReplacer("&lt;", "<", "&gt;", ">", "&quot;", `"`, "&apos;", "'", "&amp;", "&").Replace(s)
	return []byte(s)
}

var (
	pdfStream = regexp.MustCompile(`(?s)<<(.{0,800}?)>>\s*stream\r?\n`)
	pdfShow   = regexp.MustCompile(`\((?:\\.|[^\\)])*\)\s*(?:Tj|'|")|\[(?:[^\]]*)\]\s*TJ|T\*|ET`)
	pdfLit    = regexp.MustCompile(`\((?:\\.|[^\\)])*\)`)
)

// pdfText extracts the text drawn by a PDF's content streams (literal
// strings of Tj/TJ; hex glyph strings are skipped) plus the printable
// strings of the file itself (metadata, form values, uncompressed text).
func pdfText(body []byte) []byte {
	var out bytes.Buffer
	for _, m := range pdfStream.FindAllSubmatchIndex(body, 200000) {
		dict := body[m[2]:m[3]]
		start := m[1]
		end := bytes.Index(body[start:], []byte("endstream"))
		if end < 0 {
			break
		}
		raw := body[start : start+end]
		content := raw
		if bytes.Contains(dict, []byte("/FlateDecode")) {
			z, err := zlib.NewReader(bytes.NewReader(raw))
			if err != nil {
				continue
			}
			content, _ = io.ReadAll(io.LimitReader(z, 16<<20))
		} else if bytes.Contains(dict, []byte("/Filter")) {
			continue // other filters (images, DCT, LZW) hold no text we read
		}
		for _, op := range pdfShow.FindAll(content, -1) {
			switch {
			case bytes.Equal(op, []byte("T*")), bytes.Equal(op, []byte("ET")):
				out.WriteByte('\n')
			default:
				for _, lit := range pdfLit.FindAll(op, -1) {
					out.Write(pdfUnescape(lit[1 : len(lit)-1]))
				}
			}
		}
		out.WriteByte('\n')
	}
	out.Write(printableRuns(body, 8))
	return out.Bytes()
}

func pdfUnescape(b []byte) []byte {
	if !bytes.ContainsRune(b, '\\') {
		return b
	}
	var o []byte
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' || i+1 == len(b) {
			o = append(o, b[i])
			continue
		}
		i++
		switch c := b[i]; c {
		case 'n':
			o = append(o, '\n')
		case 'r', 't', 'b', 'f':
			o = append(o, ' ')
		case '\n':
		default:
			if c >= '0' && c <= '7' {
				v := 0
				for k := 0; k < 3 && i < len(b) && b[i] >= '0' && b[i] <= '7'; k++ {
					v = v*8 + int(b[i]-'0')
					i++
				}
				i--
				o = append(o, byte(v))
			} else {
				o = append(o, c)
			}
		}
	}
	return o
}
