package detect

// PRandom: the probability-of-randomness test from ripsecrets (MIT,
// github.com/sirwart/ripsecrets, src/matcher/p_random.rs), reimplemented.
// A value counts as random unless it is very unlikely under uniform draws
// from its alphabet (hex, upper+digit, lower+digit, or base64-like): the
// number of distinct characters, how digits and letter cases are spread,
// and how often common source-code bigrams appear. Unlike Shannon entropy
// the threshold does not depend on length or alphabet size.

import (
	"encoding/base64"
	"math"
	"regexp"
	"strings"
	"sync"
	"unicode"
)

var (
	prHex    = regexp.MustCompile(`^[0-9a-fA-F]{16,}$`)
	prCapNum = regexp.MustCompile(`^[0-9A-Z]{16,}$`)
	prLowNum = regexp.MustCompile(`^[0-9a-z]{16,}$`)
	prUUID   = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	prISO    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}`)
	prCSS    = regexp.MustCompile(`^(?:[A-Z][A-Za-z]+_[a-z][A-Za-z]+__[A-Za-z0-9_-]{5}|css-[a-z0-9]{5,8}(?:-[A-Za-z]+)?)$`)
	prB64    = regexp.MustCompile(`^[A-Za-z0-9+/]{16,}={0,2}$`)
	bigrams  map[string]bool
	// bigramsLow: the entries made of [0-9a-z] only
	bigramsLow map[string]bool
)

const bigramList = "er,te,an,en,ma,ke,10,at,/m,on,09,ti,al,io,.h,./,..,ra,ht,es,or,tm,pe,ml,re,in,3/,n3,0F,ok,ey,00,80,08,ss,07,15,81,F3,st,52,KE,To,01,it,2B,2C,/E,P_,EY,B7,se,73,de,VP,EV,to,od,B0,0E,nt,et,_P,A0,60,90,0A,ri,30,ar,C0,op,03,ec,ns,as,FF,F7,po,PK,la,.p,AE,62,me,F4,71,8E,yp,pa,50,qu,D7,7D,rs,ea,Y_,t_,ha,3B,c/,D2,ls,DE,pr,am,E0,oc,06,li,do,id,05,51,40,ED,_p,70,ed,04,02,t.,rd,mp,20,d_,co,ro,ex,11,ua,nd,0C,0D,D0,Eq,le,EF,wo,e_,e.,ct,0B,_c,Li,45,rT,pt,14,61,Th,56,sT,E6,DF,nT,16,85,em,BF,9E,ne,_s,25,91,78,57,BE,ta,ng,cl,_t,E1,1F,y_,xp,cr,4F,si,s_,E5,pl,AB,ge,7E,F8,35,E2,s.,CF,58,32,2F,E7,1B,ve,B1,3D,nc,Gr,EB,C6,77,64,sl,8A,6A,_k,79,C8,88,ce,Ex,5C,28,EA,A6,2A,Ke,A7,th,CA,ry,F0,B6,7/,D9,6B,4D,DA,3C,ue,n7,9C,.c,7B,72,ac,98,22,/o,va,2D,n.,_m,B8,A3,8D,n_,12,nE,ca,3A,is,AD,rt,r_,l-,_C,n1,_v,y.,yw,1/,ov,_n,_d,ut,no,ul,sa,CT,_K,SS,_e,F1,ty,ou,nG,tr,s/,il,na,iv,L_,AA,da,Ty,EC,ur,TX,xt,lu,No,r.,SL,Re,sw,_1,om,e/,Pa,xc,_g,_a,X_,/e,vi,ds,ai,==,ts,ni,mg,ic,o/,mt,gm,pk,d.,ch,/p,tu,sp,17,/c,ym,ot,ki,Te,FE,ub,nL,eL,.k,if,he,34,e-,23,ze,rE,iz,St,EE,-p,be,In,ER,67,13,yn,ig,ib,_f,.o,el,55,Un,21,fi,54,mo,mb,gi,_r,Qu,FD,-o,ie,fo,As,7F,48,41,/i,eS,ab,FB,1E,h_,ef,rr,rc,di,b.,ol,im,eg,ap,_l,Se,19,oS,ew,bs,Su,F5,Co,BC,ud,C1,r-,ia,_o,65,.r,sk,o_,ck,CD,Am,9F,un,fa,F6,5F,nk,lo,ev,/f,.t,sE,nO,a_,EN,E4,Di,AC,95,74,1_,1A,us,ly,ll,_b,SA,FC,69,5E,43,um,tT,OS,CE,87,7A,59,44,t-,bl,ad,Or,D5,A_,31,24,t/,ph,mm,f.,ag,RS,Of,It,FA,De,1D,/d,-k,lf,hr,gu,fy,D6,89,6F,4E,/k,w_,cu,br,TE,ST,R_,E8,/O"

func init() {
	bigrams = map[string]bool{}
	bigramsLow = map[string]bool{}
	for _, b := range strings.Split(bigramList, ",") {
		bigrams[b] = true
		if prLowNum.MatchString(strings.Repeat(b, 8)) {
			bigramsLow[b] = true
		}
	}
}

func lchoose(n, k int) float64 {
	a, _ := math.Lgamma(float64(n + 1))
	b, _ := math.Lgamma(float64(k + 1))
	c, _ := math.Lgamma(float64(n - k + 1))
	return a - b - c
}

// pBinomial: probability of a count at least as far into the tail as x.
func pBinomial(n, x int, p float64) float64 {
	lo, hi := x, n
	if float64(x) < float64(n)*p {
		lo, hi = 0, x
	}
	t := 0.0
	for i := lo; i <= hi; i++ {
		t += math.Exp(lchoose(n, i) + float64(i)*math.Log(p) + float64(n-i)*math.Log1p(-p))
	}
	return t
}

func pBigrams(s string) float64 {
	n := 0
	for i := 0; i+1 < len(s); i++ {
		if bigrams[s[i:i+2]] {
			n++
		}
	}
	return pBinomial(len(s), n, float64(len(bigrams))/(64*64))
}

// pBigramsLow: the bigram test for [0-9a-z] values, with the hit rate of
// the lower-case-and-digit part of the list over 36*36 pairs.
func pBigramsLow(s string) float64 {
	n := 0
	for i := 0; i+1 < len(s); i++ {
		if bigramsLow[s[i:i+2]] {
			n++
		}
	}
	return pBinomial(len(s)-1, n, float64(len(bigramsLow))/(36*36))
}

func pClass(s string, lo, hi byte, base float64) float64 {
	c := 0
	for i := 0; i < len(s); i++ {
		if s[i] >= lo && s[i] <= hi {
			c++
		}
	}
	return pBinomial(len(s), c, float64(hi-lo+1)/base)
}

func pCharClass(s string, base float64, lowNum bool) float64 {
	switch {
	case base == 16:
		return pClass(s, '0', '9', 16)
	case lowNum:
		return pClass(s, '0', '9', 36)
	}
	cls := [][2]byte{{'0', '9'}, {'A', 'Z'}, {'a', 'z'}}
	if base == 36 {
		cls = cls[:2]
	}
	m := math.Inf(1)
	for _, c := range cls {
		if p := pClass(s, c[0], c[1], base); p < m {
			m = p
		}
	}
	return m
}

// distinct-character distribution: log of the number of length-n strings
// over base letters using exactly d distinct letters, via Stirling numbers
// of the second kind (computed in log space, memoised).
var (
	stirMu  sync.Mutex
	stirTab = map[[2]int]float64{}
)

func logStirling2(n, k int) float64 {
	if k == 0 || k > n {
		return math.Inf(-1)
	}
	if k == 1 || k == n {
		return 0
	}
	key := [2]int{n, k}
	stirMu.Lock()
	v, ok := stirTab[key]
	stirMu.Unlock()
	if ok {
		return v
	}
	// S(n,k) = k*S(n-1,k) + S(n-1,k-1)
	a := math.Log(float64(k)) + logStirling2(n-1, k)
	b := logStirling2(n-1, k-1)
	v = logAdd(a, b)
	stirMu.Lock()
	stirTab[key] = v
	stirMu.Unlock()
	return v
}

func logAdd(a, b float64) float64 {
	if math.IsInf(a, -1) {
		return b
	}
	if math.IsInf(b, -1) {
		return a
	}
	if a < b {
		a, b = b, a
	}
	return a + math.Log1p(math.Exp(b-a))
}

// pDistinct: probability that a uniform random string of this length has
// at most as many distinct characters as s.
func pDistinct(s string, base int) float64 {
	set := map[byte]bool{}
	for i := 0; i < len(s); i++ {
		set[s[i]] = true
	}
	n, d := len(s), len(set)
	total := float64(n) * math.Log(float64(base))
	acc := math.Inf(-1)
	for i := 1; i <= d && i <= base; i++ {
		// base!/(base-i)! * S(n,i)
		fa, _ := math.Lgamma(float64(base + 1))
		fb, _ := math.Lgamma(float64(base - i + 1))
		acc = logAdd(acc, fa-fb+logStirling2(n, i))
	}
	return math.Exp(acc - total)
}

// PRandom is the probability-like randomness score of s (higher = more
// random). Values under 1e-5 are not random.
func PRandom(s string) float64 {
	switch {
	case prHex.MatchString(s):
		return pDistinct(s, 16) * pCharClass(s, 16, false)
	case prCapNum.MatchString(s):
		return pDistinct(s, 36) * pCharClass(s, 36, false)
	case prLowNum.MatchString(s):
		return pDistinct(s, 36) * pCharClass(s, 36, true) * pBigramsLow(s)
	}
	return pDistinct(s, 64) * pCharClass(s, 64, false) * pBigrams(s)
}

// randomByP applies the ripsecrets decision rule. Group separators
// (ABCD-EF12-...) are removed first so the alphabet is detected on the
// key characters; long values get a lower threshold, since identifiers
// that long are rare and the statistics are steadier.
func randomByP(s string) bool {
	if t := strings.ReplaceAll(s, "-", ""); len(t) >= 16 && len(t) < len(s) && evenGroups(s) &&
		strings.ContainsAny(t, "0123456789") && !strings.Contains(t, "_") {
		s = t // grouped key: ABCD-EF12-...
	}
	// lower- (or upper-) case tokens with separators (live_8h4…, abc-123…):
	// judge them in their own alphabet, not as base64 without capitals
	if t := strings.NewReplacer("_", "", "-", "").Replace(s); len(t) >= 16 && len(t) < len(s) && prefixBody(s) && (prLowNum.MatchString(t) || prCapNum.MatchString(t)) && !prHex.MatchString(t) {
		s = t
	}
	p := PRandom(s)
	min := 1e-5
	if len(s) >= 32 {
		min = 1e-7
	}
	if p < min {
		return false
	}
	if !strings.ContainsAny(s, "0123456789") && p < min*10 {
		return false
	}
	return true
}

// DigitHeavyRandom: a single-case alphanumeric token whose digits
// outnumber what base36 would draw, which is the one thing pCharClass
// reads as evidence against randomness. A generator that draws digits
// more often than letters produces exactly this shape, and refusing it
// for the balance of its two classes left a 32-character value under a
// credential name reported nowhere. Everything else about the value is
// still required to be random: many distinct characters, letters and
// digits interleaved rather than in blocks, no English or keyboard
// structure.
func DigitHeavyRandom(s string) bool {
	if len(s) < 20 || len(s) > 96 || prHex.MatchString(s) {
		return false
	}
	if !prLowNum.MatchString(s) && !prCapNum.MatchString(s) {
		return false
	}
	letters, digits := map[byte]bool{}, map[byte]bool{}
	alt := 0
	isDigit := func(c byte) bool { return c >= '0' && c <= '9' }
	for i := 0; i < len(s); i++ {
		if isDigit(s[i]) {
			digits[s[i]] = true
		} else {
			letters[s[i]] = true
		}
		if i > 0 && isDigit(s[i]) != isDigit(s[i-1]) {
			alt++
		}
	}
	if len(letters) < 3 || len(digits) < 3 || alt < 6 {
		return false // letters and digits in blocks: a prefix, a date, a counter
	}
	low := strings.ToLower(s)
	if keyboardWalk(low) {
		return false
	}
	return pDistinct(s, 36)*pBigramsLow(low) >= 2e-5
}

// structuredNonSecret: shapes that look random to statistics but are
// identifiers or data: UUIDs, ISO timestamps, CSS-module class names, and
// base64 that decodes to plain text.
func structuredNonSecret(s string) bool {
	return prUUID.MatchString(s) || prISO.MatchString(s) || prCSS.MatchString(s) || base64Prose(s)
}

func base64Prose(s string) bool {
	if !prB64.MatchString(s) || len(s)%4 != 0 {
		return false
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) < 8 {
		return false
	}
	pr, sp := 0, 0
	for _, c := range string(b) {
		if c < 128 && (unicode.IsPrint(c) || c == '\n') {
			pr++
		}
		if c == ' ' {
			sp++
		}
	}
	return sp >= 1 && float64(pr) >= 0.95*float64(len(b)) // user:pass has no spaces and stays
}

// evenGroups: dash-separated groups of (nearly) equal length, at least 4
// characters each, as in license keys (ABCD-EF12-GH34). Words joined by
// dashes (challenge-requires-2) are not.
func evenGroups(s string) bool {
	g := strings.Split(s, "-")
	if len(g) >= 3 && len(g[0]) <= 5 && len(g[0]) < len(g[1]) {
		g = g[1:] // a short product prefix: KPM-FYDMJC9E-VX6EFV2D-...
	}
	if len(g) < 2 {
		return false
	}
	lo, hi := len(g[0]), len(g[0])
	for _, x := range g {
		if len(x) < lo {
			lo = len(x)
		}
		if len(x) > hi {
			hi = len(x)
		}
	}
	return lo >= 4 && hi-lo <= 1
}

// prefixBody: a token shaped prefix + long body (live_8h4..., dbg_8f3a...):
// at most two separators and one part of 16+ characters. Identifiers made
// of short parts (KAS-ECC-CDH_B-571_C14) are not.
func prefixBody(s string) bool {
	parts := strings.FieldsFunc(s, func(r rune) bool { return r == '_' || r == '-' })
	if len(parts) > 3 {
		return false
	}
	for _, p := range parts {
		if len(p) >= 16 {
			return true
		}
	}
	return false
}
