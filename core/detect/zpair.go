package detect

import (
	"regexp"
	"strings"
)

// (in a file named to run after every detector has registered)

// pairWindow bounds the search around the key: the ID of a config sits
// near its key.
const pairWindow = 4096

func init() {
	for _, p := range pairSpecs {
		d := ByID(p.id)
		if d == nil {
			continue
		}
		alts := make([]string, len(p.kws))
		for i, k := range p.kws {
			alts[i] = regexp.QuoteMeta(k)
		}
		pre := ""
		if len(alts) > 0 {
			pre = `(?i:` + strings.Join(alts, "|") + `)(?:.|[\n\r]){0,40}?`
		}
		re := regexp.MustCompile(pre + p.body)
		d.Pair = func(src []byte, at int, secret string) string {
			lo, hi := max(at-pairWindow, 0), min(at+pairWindow, len(src))
			if lo >= hi {
				return ""
			}
			win := src[lo:hi]
			best, dist := "", -1
			for _, m := range re.FindAllSubmatchIndex(win, -1) {
				if len(m) < 4 || m[2] < 0 {
					continue
				}
				v := string(win[m[2]:m[3]])
				if v == secret || strings.Contains(secret, v) {
					continue
				}
				dd := lo + m[2] - at
				if dd < 0 {
					dd = -dd
				}
				if dist < 0 || dd < dist {
					best, dist = v, dd
				}
			}
			return best
		}
	}
}
