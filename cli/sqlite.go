package cli

import (
	"encoding/binary"
	"math"
	"strconv"
	"strings"
)

// A minimal read-only SQLite reader (file format 3, no cgo). Strings in a
// database file sit side by side with no separators, so a token's
// boundaries and its column name are lost to strings(1). sqliteText walks
// every table b-tree and writes one `table.column = "value"` line per text
// value, which the text scanner reads like a config file.
//
// Format: https://www.sqlite.org/fileformat2.html

const sqliteMagic = "SQLite format 3\x00"

type sqliteDB struct {
	b      []byte
	page   int // page size
	usable int
	budget int // values left to emit
}

func isSQLite(b []byte) bool { return len(b) >= 100 && string(b[:16]) == sqliteMagic }

// sqliteText returns the text values of a database, or nil if it cannot
// be read.
func sqliteText(b []byte) []byte {
	if !isSQLite(b) {
		return nil
	}
	ps := int(binary.BigEndian.Uint16(b[16:18]))
	if ps == 1 {
		ps = 65536
	}
	if ps < 512 || ps&(ps-1) != 0 {
		return nil
	}
	db := &sqliteDB{b: b, page: ps, usable: ps - int(b[20]), budget: 200000}
	var out strings.Builder
	// sqlite_master (page 1): type, name, tbl_name, rootpage, sql
	type table struct {
		name string
		root int
		cols []string
	}
	var tables []table
	db.rows(1, 0, func(vals []any) {
		if len(vals) < 5 {
			return
		}
		typ, _ := vals[0].(string)
		name, _ := vals[1].(string)
		root, _ := vals[3].(int64)
		sql, _ := vals[4].(string)
		if typ == "table" && root > 0 && !strings.HasPrefix(name, "sqlite_") {
			tables = append(tables, table{name, int(root), createColumns(sql)})
		}
	})
	for _, t := range tables {
		db.rows(t.root, 0, func(vals []any) {
			for i, v := range vals {
				s, ok := v.(string)
				if !ok || len(s) < 4 {
					continue
				}
				col := "c" + strconv.Itoa(i)
				if i < len(t.cols) {
					col = t.cols[i]
				}
				out.WriteString(t.name + "." + col + " = " + strconv.Quote(s) + "\n")
			}
		})
		if out.Len() > 32<<20 || db.budget <= 0 {
			break
		}
	}
	return []byte(out.String())
}

// createColumns reads column names from CREATE TABLE sql.
func createColumns(sql string) []string {
	i, j := strings.IndexByte(sql, '('), strings.LastIndexByte(sql, ')')
	if i < 0 || j <= i {
		return nil
	}
	var cols []string
	depth, start := 0, i+1
	body := sql[:j]
	for k := i + 1; k <= len(body); k++ {
		if k < len(body) {
			switch body[k] {
			case '(':
				depth++
				continue
			case ')':
				depth--
				continue
			case ',':
				if depth > 0 {
					continue
				}
			default:
				continue
			}
		}
		def := strings.TrimSpace(body[start:k])
		start = k + 1
		f := strings.Fields(def)
		if len(f) == 0 {
			continue
		}
		switch strings.ToUpper(f[0]) {
		case "PRIMARY", "UNIQUE", "CHECK", "FOREIGN", "CONSTRAINT":
			continue
		}
		cols = append(cols, strings.Trim(f[0], "\"'`[]"))
	}
	return cols
}

func (db *sqliteDB) pageAt(n int) []byte {
	off := (n - 1) * db.page
	if n < 1 || off+db.page > len(db.b) {
		return nil
	}
	return db.b[off : off+db.page]
}

// rows walks the table b-tree rooted at page n.
func (db *sqliteDB) rows(n, depth int, f func([]any)) {
	if depth > 32 || db.budget <= 0 {
		return
	}
	p := db.pageAt(n)
	if p == nil {
		return
	}
	h := 0
	if n == 1 {
		h = 100
	}
	if h+12 > len(p) {
		return
	}
	typ := p[h]
	cells := int(binary.BigEndian.Uint16(p[h+3 : h+5]))
	hdr := 8
	if typ == 0x05 {
		hdr = 12
	}
	ptrs := h + hdr
	for i := 0; i < cells && ptrs+2*i+2 <= len(p); i++ {
		c := int(binary.BigEndian.Uint16(p[ptrs+2*i:]))
		if c <= 0 || c >= len(p) {
			continue
		}
		switch typ {
		case 0x05: // interior table: left child, rowid
			if c+4 <= len(p) {
				db.rows(int(binary.BigEndian.Uint32(p[c:])), depth+1, f)
			}
		case 0x0d: // leaf table: payload size, rowid, payload
			size, k := varint(p[c:])
			_, k2 := varint(p[c+k:])
			if k == 0 || k2 == 0 {
				continue
			}
			if payload := db.payload(p, c+k+k2, int(size)); payload != nil {
				f(record(payload))
				db.budget--
			}
		}
	}
	if typ == 0x05 && h+12 <= len(p) {
		db.rows(int(binary.BigEndian.Uint32(p[h+8:])), depth+1, f)
	}
}

// payload returns a cell's payload, following overflow pages.
func (db *sqliteDB) payload(p []byte, at, size int) []byte {
	if size < 0 || size > 16<<20 || at > len(p) {
		return nil
	}
	u := db.usable
	x := u - 35
	local := size
	if size > x {
		m := (u-12)*32/255 - 23
		k := m + (size-m)%(u-4)
		local = m
		if k <= x {
			local = k
		}
	}
	if at+local > len(p) {
		return nil
	}
	out := append([]byte(nil), p[at:at+local]...)
	if local == size {
		return out
	}
	if at+local+4 > len(p) {
		return nil
	}
	next := int(binary.BigEndian.Uint32(p[at+local:]))
	for hops := 0; next != 0 && len(out) < size && hops < 4096; hops++ {
		op := db.pageAt(next)
		if op == nil {
			return nil
		}
		next = int(binary.BigEndian.Uint32(op))
		need := size - len(out)
		chunk := op[4:u]
		if need < len(chunk) {
			chunk = chunk[:need]
		}
		out = append(out, chunk...)
	}
	return out
}

// record decodes a record: integers, floats, text and blobs.
func record(b []byte) []any {
	hsize, k := varint(b)
	if k == 0 || int(hsize) > len(b) || hsize < 1 {
		return nil
	}
	var types []int64
	for i := k; i < int(hsize); {
		t, n := varint(b[i:])
		if n == 0 {
			return nil
		}
		types = append(types, int64(t))
		i += n
	}
	pos := int(hsize)
	vals := make([]any, 0, len(types))
	for _, t := range types {
		var l int
		switch {
		case t == 0, t == 8, t == 9:
			l = 0
		case t >= 1 && t <= 4:
			l = int(t)
		case t == 5:
			l = 6
		case t == 6, t == 7:
			l = 8
		case t >= 12:
			l = int((t - 12) / 2)
		default:
			return vals
		}
		if pos+l > len(b) {
			return vals
		}
		v := b[pos : pos+l]
		pos += l
		switch {
		case t == 0:
			vals = append(vals, nil)
		case t == 8:
			vals = append(vals, int64(0))
		case t == 9:
			vals = append(vals, int64(1))
		case t >= 1 && t <= 6:
			var n int64
			for _, c := range v {
				n = n<<8 | int64(c)
			}
			if len(v) > 0 && v[0]&0x80 != 0 && len(v) < 8 {
				n -= 1 << (8 * len(v))
			}
			vals = append(vals, n)
		case t == 7:
			vals = append(vals, math.Float64frombits(binary.BigEndian.Uint64(v)))
		case t%2 == 1: // text
			vals = append(vals, string(v))
		default: // blob
			vals = append(vals, v)
		}
	}
	return vals
}

// varint reads an SQLite varint (1-9 bytes, big-endian 7-bit groups).
func varint(b []byte) (uint64, int) {
	var v uint64
	for i := 0; i < 9 && i < len(b); i++ {
		if i == 8 {
			return v<<8 | uint64(b[i]), 9
		}
		v = v<<7 | uint64(b[i]&0x7f)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}
