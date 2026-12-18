package detect

import (
	"slices"
	"sync"
	"sync/atomic"
)

// Gate decides which detectors can match a string in one pass over it:
// an Aho-Corasick automaton over all detectors' keywords replaces one
// strings.Contains per detector and keyword (hundreds per string).

type Gate struct {
	Dets  []*Detector
	hasKW []bool
	// automaton
	next  []map[byte]int32
	fail  []int32
	out   [][]int32 // detector indexes whose keyword ends at this node
	nodes int
	// delta is the full transition table (nodes x width): one array read
	// per byte instead of map lookups along failure links. Bytes are read
	// through cls, which gives each byte found in a keyword a column of its
	// own and every other byte column 0, so a row is as wide as the
	// keywords' alphabet (~60) rather than 256: a table a quarter the size,
	// faster to build and kinder to the cache while scanning.
	delta []int32
	// delta16 replaces delta in half the memory, with outMark set on a
	// node that ends a keyword: the scan loop then reads out only at
	// those nodes. Nil when the
	// nodes do not fit in 15 bits; delta is kept then.
	delta16  []uint16
	outStart []int32 // out flattened: node n's detectors are outFlat[outStart[n]:outStart[n+1]]
	outFlat  []int32
	cls      [256]uint8
	width    int
}

// NewGate builds the gate for dets.
func NewGate(dets []*Detector) *Gate {
	g := &Gate{Dets: dets, hasKW: make([]bool, len(dets))}
	g.next = []map[byte]int32{{}}
	g.out = [][]int32{nil}
	for i, d := range dets {
		if len(d.lowerKW) == 0 {
			continue
		}
		g.hasKW[i] = true
		for _, k := range d.lowerKW {
			n := int32(0)
			for j := 0; j < len(k); j++ {
				c := k[j]
				nx, ok := g.next[n][c]
				if !ok {
					nx = int32(len(g.next))
					g.next = append(g.next, map[byte]int32{})
					g.out = append(g.out, nil)
					g.next[n][c] = nx
				}
				n = nx
			}
			g.out[n] = append(g.out[n], int32(i))
		}
	}
	// failure links, breadth first
	g.fail = make([]int32, len(g.next))
	queue := []int32{}
	for _, nx := range g.next[0] {
		queue = append(queue, nx)
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for c, nx := range g.next[n] {
			f := g.fail[n]
			for {
				if t, ok := g.next[f][c]; ok && t != nx {
					g.fail[nx] = t
					break
				}
				if f == 0 {
					g.fail[nx] = 0
					break
				}
				f = g.fail[f]
			}
			g.out[nx] = append(g.out[nx], g.out[g.fail[nx]]...)
			queue = append(queue, nx)
		}
	}
	g.nodes = len(g.next)
	if g.nodes <= 60000 {
		k := 1
		for n := range g.next {
			for c := range g.next[n] {
				if g.cls[c] == 0 && k < 256 {
					g.cls[c] = uint8(k)
					k++
				}
			}
		}
		w := k
		g.width = w
		// breadth first, so a node's failure target (always shallower)
		// has its row: a node's row is that row with its own edges on top
		g.delta = make([]int32, g.nodes*w)
		order := []int32{0}
		for i := 0; i < len(order); i++ {
			n := order[i]
			row := g.delta[int(n)*w : int(n)*w+w]
			if n != 0 {
				f := int(g.fail[n]) * w
				copy(row, g.delta[f:f+w])
			}
			for c, nx := range g.next[n] {
				row[g.cls[c]] = nx
				order = append(order, nx)
			}
		}
		if g.nodes <= outMark {
			g.delta16 = make([]uint16, len(g.delta))
			for i, nx := range g.delta {
				v := uint16(nx)
				if len(g.out[nx]) > 0 {
					v |= outMark
				}
				g.delta16[i] = v
			}
			g.outStart = make([]int32, g.nodes+1)
			for n, o := range g.out {
				g.outFlat = append(g.outFlat, o...)
				g.outStart[n+1] = int32(len(g.outFlat))
			}
			g.delta = nil // delta16 replaces it
		}
	}
	return g
}

// outMark flags a delta16 entry whose node ends a keyword.
const outMark = 1 << 15

// Eligible marks in hit the detectors whose keywords occur in low (the
// lower-cased string). hit must have len(g.Dets) entries, all false.
func (g *Gate) Eligible(low string, hit []bool) {
	if d16 := g.delta16; d16 != nil {
		n, w := 0, g.width
		for i := 0; i < len(low); i++ {
			v := d16[n*w+int(g.cls[low[i]])]
			n = int(v &^ outMark)
			if v&outMark != 0 {
				for _, d := range g.outFlat[g.outStart[n]:g.outStart[n+1]] {
					hit[d] = true
				}
			}
		}
		return
	}
	if g.delta != nil {
		n, w := int32(0), g.width
		for i := 0; i < len(low); i++ {
			n = g.delta[int(n)*w+int(g.cls[low[i]])]
			for _, d := range g.out[n] {
				hit[d] = true
			}
		}
		return
	}
	n := int32(0)
	for i := 0; i < len(low); i++ {
		c := low[i]
		for {
			if t, ok := g.next[n][c]; ok {
				n = t
				break
			}
			if n == 0 {
				break
			}
			n = g.fail[n]
		}
		for _, d := range g.out[n] {
			hit[d] = true
		}
	}
}

// NeedsKeyword: the detector at index i is gated by keywords.
func (g *Gate) NeedsKeyword(i int) bool { return g.hasKW[i] }

// EligibleList is Eligible that also appends each newly hit detector
// index to list, so callers visit only those (and clear only those).
func (g *Gate) EligibleList(low string, hit []bool, list []int32) []int32 {
	if d16 := g.delta16; d16 != nil {
		n, w := 0, g.width
		for i := 0; i < len(low); i++ {
			v := d16[n*w+int(g.cls[low[i]])]
			n = int(v &^ outMark)
			if v&outMark == 0 {
				continue
			}
			for _, d := range g.outFlat[g.outStart[n]:g.outStart[n+1]] {
				if !hit[d] {
					hit[d] = true
					list = append(list, d)
				}
			}
		}
		return list
	}
	if g.delta == nil {
		start := len(list)
		g.Eligible(low, hit)
		for i, h := range hit {
			if h && g.hasKW[i] && !slices.Contains(list[:start], int32(i)) {
				list = append(list, int32(i))
			}
		}
		return list
	}
	n, w := int32(0), g.width
	for i := 0; i < len(low); i++ {
		n = g.delta[int(n)*w+int(g.cls[low[i]])]
		for _, d := range g.out[n] {
			if !hit[d] {
				hit[d] = true
				list = append(list, d)
			}
		}
	}
	return list
}

var (
	gateMu      sync.Mutex
	defaultGate *Gate
	gateVersion = -1
	// registryVersion changes on Register/Unregister (user rules are added
	// at run time), so the default gate is rebuilt when needed.
	registryVersion int
	// registryGen is the same count, readable without gateMu: DefaultGate
	// holds that lock while it calls All, so anything All reaches must not
	// ask for it.
	registryGen atomic.Int64
)

// DefaultGate is the gate over All(), rebuilt when the registry changes.
func DefaultGate() *Gate {
	gateMu.Lock()
	defer gateMu.Unlock()
	if defaultGate == nil || gateVersion != registryVersion {
		defaultGate, gateVersion = NewGate(All()), registryVersion
	}
	return defaultGate
}

type gateKey struct {
	first   *Detector
	n       int
	version int
}

var gates = map[gateKey]*Gate{}

// GateFor is the gate over a chosen detector list (--detectors,
// --exclude-detectors), built once per list instead of once per source:
// building it is far dearer than scanning a small file.
func GateFor(dets []*Detector) *Gate {
	if len(dets) == 0 {
		return NewGate(dets)
	}
	gateMu.Lock()
	defer gateMu.Unlock()
	k := gateKey{dets[0], len(dets), registryVersion}
	if g, ok := gates[k]; ok && sameDets(g.Dets, dets) {
		return g
	}
	if len(gates) > 64 {
		gates = map[gateKey]*Gate{}
	}
	g := NewGate(dets)
	gates[k] = g
	return g
}

func sameDets(a, b []*Detector) bool {
	if len(a) != len(b) {
		return false
	}
	if &a[0] == &b[0] {
		return true
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// RunGated applies the detector to a string its keyword gate has already
// passed. Large strings still go through Run (keyword windows).
func (d *Detector) RunGated(in *Input) []Span {
	if in.ctx == "" && (in.Key != "" || in.Path != "" || in.Call != "") {
		in.ctx = in.context()
	}
	if len(d.Keywords) > 0 && len(in.Value) > RawWindow*4 {
		return d.Run(in)
	}
	var spans []Span
	if d.Match != nil {
		spans = d.Match(*in)
	} else if d.Pattern != nil {
		spans = regexSpans(d.Pattern.Get(), in.Value)
	}
	if d.Strict {
		spans = standalone(in.Value, spans)
	}
	return spans
}
