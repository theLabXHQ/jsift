package finding

// Confidence says how sure jsift is that the value IS a credential. It is
// the other half of the risk score: Score says how bad it would be if the
// value were real, Confidence says whether it is. Both are read off facts
// the finding already carries - its kind, its offline checksum, what the
// provider answered - so a reader can check them:
//
//	high    the value matches a provider's documented format (kind
//	        secret), or the provider confirmed it live
//	medium  a credential-shaped value whose power depends on the account
//	        (kind review or public-by-design)
//	low     a generic match (kind suspicious), recon intel, a dropped
//	        candidate, a partly rebuilt value, or a format whose optional
//	        checksum did not match
const (
	High   = "high"
	Medium = "medium"
	Low    = "low"
)

// ConfidenceRank orders the levels; 0 means "not a level".
func ConfidenceRank(c string) int {
	switch c {
	case Low:
		return 1
	case Medium:
		return 2
	case High:
		return 3
	}
	return 0
}

var kindConfidence = map[string]string{
	"secret":           High,
	"review":           Medium,
	"public-by-design": Medium,
	"suspicious":       Low,
	"intel":            Low,
}

// Confidence returns the level of f.
func Confidence(f Finding) string {
	if f.Dropped != "" {
		return Low // a placeholder, a test key or a failed checksum
	}
	if v := f.Verification; v != nil && v.Status == "live" {
		return High // the provider answered to it
	}
	c, ok := kindConfidence[f.Kind]
	if !ok {
		c = Low
	}
	if f.LocallyValid != nil && !*f.LocallyValid {
		c = down(c) // the format carries a checksum and this one missed
	}
	if f.Partial {
		c = down(c) // rebuilt with a hole: part of the value is a guess
	}
	return c
}

func down(c string) string {
	switch c {
	case High:
		return Medium
	case Medium:
		return Low
	}
	return Low
}

// SetConfidence fills Confidence of every finding.
func SetConfidence(fs []Finding) {
	for i := range fs {
		fs[i].Confidence = Confidence(fs[i])
	}
}
