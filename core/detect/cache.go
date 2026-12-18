package detect

import (
	"sync"
	"sync/atomic"
)

// nameCache memoises a pure function of a key or call name: names repeat
// across a scan (every config object has its apiKey), and the answers
// come from several regexps. When full it starts over rather than stop
// caching, so a scan of millions of distinct names stays bounded.
type nameCache[V any] struct {
	m   atomic.Pointer[sync.Map]
	n   atomic.Int64
	max int64
}

func newNameCache[V any](max int64) *nameCache[V] {
	c := &nameCache[V]{max: max}
	c.m.Store(&sync.Map{})
	return c
}

func (c *nameCache[V]) get(k string, f func(string) V) V {
	m := c.m.Load()
	if v, ok := m.Load(k); ok {
		return v.(V)
	}
	v := f(k)
	if len(k) <= 256 {
		if c.n.Add(1) > c.max {
			c.n.Store(0)
			m = &sync.Map{}
			c.m.Store(m)
		}
		m.Store(k, v)
	}
	return v
}
