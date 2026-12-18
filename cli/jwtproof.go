package cli

// JWT signing keys, proven offline.
//
// A private key and a JWT found in the same run are two findings until
// the key is shown to verify the token's signature. Then they are one:
// the key is the issuer's signing key, and whoever holds it can mint any
// token the issuer's audience accepts. Signature algorithms: RFC 7518,
// section 3 (HS*, RS*, ES*, PS*), and RFC 8037 (EdDSA). A token that
// carries its own key in the jwk header (RFC 7515, section 4.1.3) is
// skipped: that key is whatever the token's author chose, and a match
// against it proves nothing.

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"hash"
	"math/big"
	"regexp"
	"strconv"
	"strings"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
)

// Bounds of the proof pass: it runs once, under the engine lock, after
// every source is scanned.
const (
	MaxProofKeys     = 200   // asymmetric keys tried
	MaxProofSecrets  = 64    // HMAC secrets tried (oct JWKs first, then named secrets)
	MaxProofJWTs     = 500   // tokens tried
	MaxProofVerifies = 20000 // signature checks in all
	maxProofCites    = 3     // locations named in one note
)

// proofKey is a found key the proof pass can verify with.
type proofKey struct {
	f    *finding.Finding
	pub  crypto.PublicKey // *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey; nil for HMAC
	mac  [][]byte         // HMAC secret candidates (raw, base64-decoded)
	kid  string
	ok   func() bool // lazy check that the private half matches pub
	hits []*finding.Finding
}

type proofJWT struct {
	f      *finding.Finding
	alg    string
	kid    string
	input  []byte // header.payload
	sig    []byte
	signer []*proofKey
}

// proveJWTs links found keys to the JWTs they signed. It adds notes and
// never lowers a severity or drops a finding.
func (e *Engine) proveJWTs() {
	e.mu.Lock()
	defer e.mu.Unlock()

	var keys, secrets []*proofKey
	var named, unnamed []*proofKey
	var toks []*proofJWT
	each := func(fs []finding.Finding) {
		for i := range fs {
			f := &fs[i]
			// a JWT reported by a provider detector (keycloak-token) in
			// place of the generic jwt finding is still a token to prove
			isJWT := f.Detector == "jwt" || (strings.HasPrefix(f.Value, "eyJ") && strings.Count(f.Value, ".") == 2)
			switch {
			case isJWT:
				if len(toks) < MaxProofJWTs {
					if t := parseProofJWT(f); t != nil {
						toks = append(toks, t)
					}
				}
			case f.Detector == "jwk-private-key":
				if k := jwkProofKey(f); k != nil {
					if k.pub == nil {
						secrets = append(secrets, k)
					} else if len(keys) < MaxProofKeys {
						keys = append(keys, k)
					}
				}
			case f.Detector == "private-key":
				if len(keys) < MaxProofKeys {
					if pub := publicHalf(f.Value); pub != nil {
						keys = append(keys, &proofKey{f: f, pub: pub})
					}
				}
			default:
				if k := secretProofKey(f); k != nil {
					if macName.MatchString(f.Context.Key + " " + f.Extra["env"]) {
						named = append(named, k)
					} else {
						unnamed = append(unnamed, k)
					}
				}
			}
		}
	}
	each(e.findings)
	each(e.dropped) // a key hidden as a test value can still sign production tokens
	if len(toks) == 0 {
		return
	}
	secrets = append(secrets, named...)
	secrets = append(secrets, unnamed...)
	if len(secrets) > MaxProofSecrets {
		secrets = secrets[:MaxProofSecrets]
	}

	budget := MaxProofVerifies
	for _, t := range toks {
		cands := keys
		if strings.HasPrefix(t.alg, "HS") {
			cands = secrets
		}
		for _, k := range cands {
			if budget <= 0 {
				break
			}
			if k.f == t.f || !algFits(t.alg, k.pub) || (t.kid != "" && k.kid != "" && t.kid != k.kid) {
				continue
			}
			budget--
			if !verifyJWS(t, k) || (k.ok != nil && !k.ok()) {
				continue
			}
			k.hits = append(k.hits, t.f)
			t.signer = append(t.signer, k)
		}
	}

	for _, k := range append(keys, secrets...) {
		if len(k.hits) == 0 {
			continue
		}
		t := k.hits[0]
		var b strings.Builder
		fmt.Fprintf(&b, "Proven JWT signing key: it verifies the %s token at %s", t.Extra["alg"], proofLoc(t))
		if c := jwtClaims(t); c != "" {
			b.WriteString(" (" + c + ")")
		}
		if n := len(k.hits) - 1; n > 0 {
			fmt.Fprintf(&b, " and %d more", n)
		}
		b.WriteString(", so whoever holds it can mint such tokens.")
		addProof(k.f, b.String())
		if k.pub == nil && k.f.Kind == "suspicious" {
			// a generic secret proven to sign tokens is a secret, and a
			// High one at least; a higher severity is kept
			k.f.Kind = "secret"
			if rank(k.f.Severity) < rank("high") {
				k.f.Severity = "high"
			}
		}
	}
	for _, t := range toks {
		if len(t.signer) == 0 {
			continue
		}
		var at []string
		for _, k := range t.signer {
			if len(at) == maxProofCites {
				break
			}
			at = append(at, proofLoc(k.f)+" ("+k.f.Detector+")")
		}
		note := "Its signing key is in the same run, at " + strings.Join(at, ", ")
		if n := len(t.signer) - len(at); n > 0 {
			note += fmt.Sprintf(" and %d more", n)
		}
		addProof(t.f, note+": anyone can mint tokens like this one.")
	}
}

func addProof(f *finding.Finding, note string) {
	if !strings.Contains(f.Note, note) {
		f.Note = strings.TrimSpace(note + " " + f.Note)
	}
}

// macName: names under which a found value is likely an HMAC JWT secret.
// They only order the candidates; the signature is the proof.
var macName = regexp.MustCompile(`(?i)jwt|jws|hmac|sign|secret|token|key`)

func proofLoc(f *finding.Finding) string {
	l := f.Location
	if l.Line > 0 {
		return l.Source + ":" + strconv.Itoa(l.Line)
	}
	return l.Source
}

func jwtClaims(f *finding.Finding) string {
	var out []string
	for _, k := range []string{"iss", "sub", "aud"} {
		if v := f.Extra[k]; v != "" {
			if len(v) > 80 {
				v = v[:80] + "…"
			}
			out = append(out, k+"="+v)
		}
	}
	return strings.Join(out, ", ")
}

func parseProofJWT(f *finding.Finding) *proofJWT {
	parts := strings.Split(f.Value, ".")
	if len(parts) != 3 || parts[2] == "" {
		return nil
	}
	h, _, ok := detect.JWTParts(f.Value)
	if !ok {
		return nil
	}
	if _, embedded := h["jwk"]; embedded {
		return nil // RFC 7515 4.1.3: the token names its own key
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return nil
	}
	alg, _ := h["alg"].(string)
	kid, _ := h["kid"].(string)
	return &proofJWT{f: f, alg: alg, kid: kid, input: []byte(parts[0] + "." + parts[1]), sig: sig}
}

// algFits: the token's alg family matches the key type (and curve).
func algFits(alg string, pub crypto.PublicKey) bool {
	switch k := pub.(type) {
	case nil:
		return alg == "HS256" || alg == "HS384" || alg == "HS512"
	case *rsa.PublicKey:
		return (strings.HasPrefix(alg, "RS") || strings.HasPrefix(alg, "PS")) && hashOf(alg) != nil
	case *ecdsa.PublicKey:
		want := map[string]string{"ES256": "P-256", "ES384": "P-384", "ES512": "P-521"}[alg]
		return want != "" && k.Curve.Params().Name == want
	case ed25519.PublicKey:
		return alg == "EdDSA" || alg == "Ed25519"
	}
	return false
}

func hashOf(alg string) func() hash.Hash {
	if len(alg) != 5 {
		return nil
	}
	switch alg[2:] {
	case "256":
		return sha256.New
	case "384":
		return sha512.New384
	case "512":
		return sha512.New
	}
	return nil
}

func cryptoHash(alg string) crypto.Hash {
	if len(alg) != 5 {
		return 0
	}
	return map[string]crypto.Hash{"256": crypto.SHA256, "384": crypto.SHA384, "512": crypto.SHA512}[alg[2:]]
}

// verifyJWS checks the token's signature with the key. algFits has run.
func verifyJWS(t *proofJWT, k *proofKey) bool {
	if k.pub == nil {
		for _, s := range k.mac {
			m := hmac.New(hashOf(t.alg), s)
			m.Write(t.input)
			if hmac.Equal(m.Sum(nil), t.sig) {
				return true
			}
		}
		return false
	}
	if p, ok := k.pub.(ed25519.PublicKey); ok {
		return ed25519.Verify(p, t.input, t.sig)
	}
	h := hashOf(t.alg)()
	h.Write(t.input)
	sum := h.Sum(nil)
	switch p := k.pub.(type) {
	case *rsa.PublicKey:
		if t.alg[0] == 'P' {
			return rsa.VerifyPSS(p, cryptoHash(t.alg), sum, t.sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}) == nil
		}
		return rsa.VerifyPKCS1v15(p, cryptoHash(t.alg), sum, t.sig) == nil
	case *ecdsa.PublicKey:
		n := (p.Curve.Params().BitSize + 7) / 8
		if len(t.sig) != 2*n {
			return false // JWS ECDSA signatures are R||S, fixed width (RFC 7518 3.4)
		}
		r := new(big.Int).SetBytes(t.sig[:n])
		s := new(big.Int).SetBytes(t.sig[n:])
		return ecdsa.Verify(p, sum, r, s)
	}
	return false
}

// jwkProofKey reads a jwk-private-key finding: Value is d (or k for an
// oct key), Pair the public members. For EC and OKP keys the public key
// is derived from d, so a JWK whose x and y belong to another key cannot
// be credited with that key's tokens; for RSA, d is checked against n
// and e when a signature matches.
func jwkProofKey(f *finding.Finding) *proofKey {
	var m map[string]string
	if json.Unmarshal([]byte(f.Pair), &m) != nil {
		return nil
	}
	b64 := func(s string) []byte {
		b, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(s, "="))
		if err != nil {
			return nil
		}
		return b
	}
	k := &proofKey{f: f, kid: m["kid"]}
	d := b64(f.Value)
	if d == nil {
		return nil
	}
	switch strings.ToUpper(m["kty"]) {
	case "OCT":
		k.mac = [][]byte{d}
		return k
	case "RSA":
		n, e := b64(m["n"]), b64(m["e"])
		if len(n) < 64 || len(e) == 0 || len(e) > 4 {
			return nil
		}
		pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
		k.pub = pub
		checked, match := false, false
		k.ok = func() bool { // (2^e)^d = 2 mod n, computed once
			if !checked {
				two := big.NewInt(2)
				c := new(big.Int).Exp(two, big.NewInt(int64(pub.E)), pub.N)
				checked, match = true, new(big.Int).Exp(c, new(big.Int).SetBytes(d), pub.N).Cmp(two) == 0
			}
			return match
		}
		return k
	case "EC":
		var c ecdh.Curve
		var ec elliptic.Curve
		switch m["crv"] {
		case "P-256":
			c, ec = ecdh.P256(), elliptic.P256()
		case "P-384":
			c, ec = ecdh.P384(), elliptic.P384()
		case "P-521":
			c, ec = ecdh.P521(), elliptic.P521()
		default:
			return nil // secp256k1 (ES256K) is not in the standard library
		}
		size := (ec.Params().BitSize + 7) / 8
		if len(d) > size {
			return nil
		}
		d = append(make([]byte, size-len(d)), d...) // some encoders drop leading zeros
		priv, err := c.NewPrivateKey(d)
		if err != nil {
			return nil
		}
		pub, err := ecdsa.ParseUncompressedPublicKey(ec, priv.PublicKey().Bytes())
		if err != nil {
			return nil
		}
		k.pub = pub
		return k
	case "OKP":
		if m["crv"] != "Ed25519" || len(d) != ed25519.SeedSize {
			return nil
		}
		k.pub = ed25519.NewKeyFromSeed(d).Public()
		return k
	}
	return nil
}

// secretProofKey offers a found value as an HMAC secret: raw, and
// base64-decoded when it decodes (Spring and others decode the
// configured secret first).
func secretProofKey(f *finding.Finding) *proofKey {
	if f.Kind != "secret" && f.Kind != "suspicious" || len(f.Value) < 8 || len(f.Value) > 512 || f.Partial {
		return nil
	}
	k := &proofKey{f: f, mac: [][]byte{[]byte(f.Value)}}
	if b, err := base64.StdEncoding.DecodeString(f.Value); err == nil && len(b) >= 16 {
		k.mac = append(k.mac, b)
	}
	return k
}
