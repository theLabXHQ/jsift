package cli

import (
	"fmt"
	"math/rand"
	"testing"

	"github.com/theLabXHQ/jsift/core/finding"
)

func TestAddAlsoCapIsOrderIndependent(t *testing.T) {
	var locs []finding.Location
	for i := 0; i < 3*MaxAlso; i++ {
		locs = append(locs, finding.Location{Source: fmt.Sprintf("f%03d.js", i), Offset: 1})
	}
	for seed := int64(0); seed < 20; seed++ {
		r := rand.New(rand.NewSource(seed))
		ls := append([]finding.Location(nil), locs...)
		r.Shuffle(len(ls), func(i, j int) { ls[i], ls[j] = ls[j], ls[i] })
		f := &finding.Finding{Location: finding.Location{Source: "main.js"}}
		for _, l := range ls {
			addAlso(f, l)
		}
		got := map[string]bool{}
		for _, a := range f.Also {
			got[a.Source] = true
		}
		for i := 0; i < MaxAlso; i++ {
			if !got[locs[i].Source] {
				t.Fatalf("seed %d: kept %v, missing %s", seed, f.Also, locs[i].Source)
			}
		}
	}
}
