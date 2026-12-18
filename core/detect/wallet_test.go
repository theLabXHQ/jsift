package detect

import (
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestWalletWordsEdges(t *testing.T) {
	addrs := []string{"bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq", "1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa",
		"3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy", "TLa2f6VPqDgRE67v1736s7bJ8Ray5wYjU7", "BC1QAR0SRRR7XFKVY5L643LYDNW9RE59GTZZWF5MDQ"}
	wraps := []string{"%s", " %s ", "\"%s\"", "x%s", "%sx", "_%s", "%s_", "-%s-", "(%s)", "a=%s;", "é%sé", "%s\n%s"}
	btc := regexp.MustCompile(`\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b`)
	b32 := regexp.MustCompile(`(?i)\b(?:bc|ltc|tb)1[ac-hj-np-z02-9]{11,71}\b`)
	trx := regexp.MustCompile(`\bT[1-9A-HJ-NP-Za-km-z]{33}\b`)
	total := 0
	for _, a := range addrs {
		for _, w := range wraps {
			v := strings.ReplaceAll(w, "%s", a)
			var want [][2]int
			for _, f := range []func(Input) []Span{intelSpans(btc, 0, btcAddress), intelSpans(b32, 0, segwitAddress), intelSpans(trx, 0, tronAddress)} {
				for _, sp := range f(Input{Value: v}) {
					want = append(want, [2]int{sp.Start, sp.End})
				}
			}
			var got [][2]int
			for _, sp := range walletWords(v) {
				got = append(got, [2]int{sp.Start, sp.End})
			}
			sort.Slice(want, func(i, j int) bool { return want[i][0] < want[j][0] })
			total += len(want)
			if !reflect.DeepEqual(want, got) && !(len(want) == 0 && len(got) == 0) {
				t.Errorf("%q: old %v new %v", v, want, got)
			}
		}
	}
	t.Logf("%d addresses matched by the old patterns", total)
}
