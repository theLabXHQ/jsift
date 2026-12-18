package scan

import (
	"regexp"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/jsstr"
)

// Two-part credentials leak together: Meli et al. (NDSS'19) found the
// partner within 5 lines for at least 80% of them. When an AWS access key
// ID is found, a nearby unnamed 40-character random string is its secret
// key (minified code and bytecode string tables lose the name).

const pairWindow = 1024

var awsSecretShape = regexp.MustCompile(`^[A-Za-z0-9/+]{40}$`)

func (s *scanner) awsPairs(strs []jsstr.Str) {
	var ids []int
	for _, f := range s.found {
		if f.Detector == "aws-access-key-id" && f.Location.Offset >= 0 {
			ids = append(ids, f.Location.Offset)
		}
	}
	if len(ids) == 0 {
		return
	}
	det := detect.ByID("aws-secret-access-key")
	if det == nil {
		return
	}
	for i := range strs {
		st := strs[i]
		v := st.Value
		if !awsSecretShape.MatchString(v) || !detect.LooksRandom(v) || strings.HasPrefix(v, "AKIA") {
			continue
		}
		var up, lo, di bool
		for _, c := range v {
			up = up || c >= 'A' && c <= 'Z'
			lo = lo || c >= 'a' && c <= 'z'
			di = di || c >= '0' && c <= '9'
		}
		if !(up && lo && di) {
			continue
		}
		near := false
		for _, id := range ids {
			if st.Start >= 0 && abs(st.Start-id) <= pairWindow {
				near = true
			}
		}
		if !near {
			continue
		}
		st.Chain = append(append([]string(nil), st.Chain...), "aws-pair")
		in := detect.Input{Value: v, Key: st.Key, Path: st.Path}
		s.add(det, in, detect.Span{Start: 0, End: len(v), Secret: v, Extra: map[string]string{"paired": "aws-access-key-id"}}, &st)
	}
}

func abs(x int) int {
	if x < 0 {
		return -x
	}
	return x
}
