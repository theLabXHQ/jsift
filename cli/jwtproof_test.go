package cli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/theLabXHQ/jsift/core/finding"
)

var b64u = base64.RawURLEncoding

func mintJWT(t *testing.T, hdr map[string]any, sign func([]byte) []byte) string {
	t.Helper()
	h, _ := json.Marshal(hdr)
	c, _ := json.Marshal(map[string]any{"iss": "https://auth.acme.test", "sub": "svc-42", "aud": "api"})
	in := b64u.EncodeToString(h) + "." + b64u.EncodeToString(c)
	return in + "." + b64u.EncodeToString(sign([]byte(in)))
}

func jwtF(tok, alg string) finding.Finding {
	return finding.Finding{Detector: "jwt", Kind: "suspicious", Severity: "medium", Value: tok,
		Extra:    map[string]string{"alg": alg, "iss": "https://auth.acme.test", "sub": "svc-42", "aud": "api"},
		Location: finding.Location{Source: "app.js", Line: 7}}
}

func jwkF(value string, pub map[string]string) finding.Finding {
	p, _ := json.Marshal(pub)
	return finding.Finding{Detector: "jwk-private-key", Kind: "secret", Severity: "critical", Value: value, Pair: string(p),
		Location: finding.Location{Source: "keys.json", Line: 3}}
}

func runProof(fs ...finding.Finding) []finding.Finding {
	e := NewEngine(Config{})
	e.findings = fs
	e.proveJWTs()
	return e.findings
}

func proven(f finding.Finding) bool { return strings.Contains(f.Note, "Proven JWT signing key") }
func signedBy(f finding.Finding) bool {
	return strings.Contains(f.Note, "signing key is in the same run")
}

func TestProofRSAJWK(t *testing.T) {
	k, _ := rsa.GenerateKey(rand.Reader, 2048)
	for _, alg := range []string{"RS256", "PS256"} {
		tok := mintJWT(t, map[string]any{"alg": alg, "kid": "k1"}, func(in []byte) []byte {
			h := sha256.Sum256(in)
			if alg == "PS256" {
				s, _ := rsa.SignPSS(rand.Reader, k, crypto.SHA256, h[:], &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash})
				return s
			}
			s, _ := rsa.SignPKCS1v15(nil, k, crypto.SHA256, h[:])
			return s
		})
		pub := map[string]string{"kty": "RSA", "kid": "k1", "n": b64u.EncodeToString(k.N.Bytes()), "e": "AQAB"}
		out := runProof(jwkF(b64u.EncodeToString(k.D.Bytes()), pub), jwtF(tok, alg))
		if !proven(out[0]) || !signedBy(out[1]) {
			t.Fatalf("%s: not proven: %q / %q", alg, out[0].Note, out[1].Note)
		}
		if !strings.Contains(out[0].Note, "app.js:7") || !strings.Contains(out[0].Note, "sub=svc-42") {
			t.Fatalf("%s: note lacks location or claims: %q", alg, out[0].Note)
		}
		// kid mismatch: no proof
		pub["kid"] = "other"
		if out := runProof(jwkF(b64u.EncodeToString(k.D.Bytes()), pub), jwtF(tok, alg)); proven(out[0]) {
			t.Fatalf("%s: kid mismatch proven", alg)
		}
		// d of another key with this n: the lazy check refuses
		o, _ := rsa.GenerateKey(rand.Reader, 2048)
		pub["kid"] = "k1"
		if out := runProof(jwkF(b64u.EncodeToString(o.D.Bytes()), pub), jwtF(tok, alg)); proven(out[0]) {
			t.Fatalf("%s: foreign d proven", alg)
		}
	}
}

func TestProofECAndPEM(t *testing.T) {
	for _, c := range []struct {
		alg string
		crv elliptic.Curve
	}{{"ES256", elliptic.P256()}, {"ES384", elliptic.P384()}, {"ES512", elliptic.P521()}} {
		k, _ := ecdsa.GenerateKey(c.crv, rand.Reader)
		tok := mintJWT(t, map[string]any{"alg": c.alg}, func(in []byte) []byte {
			h := hashOf(c.alg)()
			h.Write(in)
			r, s, _ := ecdsa.Sign(rand.Reader, k, h.Sum(nil))
			n := (c.crv.Params().BitSize + 7) / 8
			sig := make([]byte, 2*n)
			r.FillBytes(sig[:n])
			s.FillBytes(sig[n:])
			return sig
		})
		db, _ := k.Bytes()
		out := runProof(jwkF(b64u.EncodeToString(db), map[string]string{"kty": "EC", "crv": c.crv.Params().Name}), jwtF(tok, c.alg))
		if !proven(out[0]) || !signedBy(out[1]) {
			t.Fatalf("%s JWK not proven", c.alg)
		}
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		p := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		out = runProof(finding.Finding{Detector: "private-key", Kind: "secret", Severity: "critical", Value: p,
			Location: finding.Location{Source: "id.pem"}}, jwtF(tok, c.alg))
		if !proven(out[0]) || out[0].Severity != "critical" {
			t.Fatalf("%s PEM not proven", c.alg)
		}
	}
}

func TestProofEdDSAAndHMAC(t *testing.T) {
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	tok := mintJWT(t, map[string]any{"alg": "EdDSA"}, func(in []byte) []byte { return ed25519.Sign(ek, in) })
	out := runProof(jwkF(b64u.EncodeToString(ek.Seed()), map[string]string{"kty": "OKP", "crv": "Ed25519"}), jwtF(tok, "EdDSA"))
	if !proven(out[0]) {
		t.Fatal("EdDSA not proven")
	}

	secret := []byte("s3cr3t-jwt-signing-value-0123456789")
	hs := func(in []byte) []byte { m := hmac.New(sha256.New, secret); m.Write(in); return m.Sum(nil) }
	tok = mintJWT(t, map[string]any{"alg": "HS256"}, hs)
	out = runProof(jwkF(b64u.EncodeToString(secret), map[string]string{"kty": "oct"}), jwtF(tok, "HS256"))
	if !proven(out[0]) {
		t.Fatal("oct JWK not proven")
	}
	gen := finding.Finding{Detector: "generic-secret", Kind: "suspicious", Severity: "medium", Value: string(secret),
		Context: finding.Context{Key: "JWT_SECRET"}, Location: finding.Location{Source: ".env", Line: 2}}
	out = runProof(gen, jwtF(tok, "HS256"))
	if !proven(out[0]) || out[0].Kind != "secret" || out[0].Severity != "high" {
		t.Fatalf("generic HMAC secret: %+v", out[0])
	}
}

func TestProofSkipsEmbeddedJWKAndWrongKey(t *testing.T) {
	_, ek, _ := ed25519.GenerateKey(rand.Reader)
	jwk := map[string]any{"kty": "OKP", "crv": "Ed25519", "x": b64u.EncodeToString(ek.Public().(ed25519.PublicKey))}
	tok := mintJWT(t, map[string]any{"alg": "EdDSA", "jwk": jwk}, func(in []byte) []byte { return ed25519.Sign(ek, in) })
	out := runProof(jwkF(b64u.EncodeToString(ek.Seed()), map[string]string{"kty": "OKP", "crv": "Ed25519"}), jwtF(tok, "EdDSA"))
	if proven(out[0]) || signedBy(out[1]) {
		t.Fatal("embedded-jwk token was used as proof")
	}
	_, other, _ := ed25519.GenerateKey(rand.Reader)
	tok = mintJWT(t, map[string]any{"alg": "EdDSA"}, func(in []byte) []byte { return ed25519.Sign(other, in) })
	out = runProof(jwkF(b64u.EncodeToString(ek.Seed()), map[string]string{"kty": "OKP", "crv": "Ed25519"}), jwtF(tok, "EdDSA"))
	if proven(out[0]) || out[0].Severity != "critical" || out[1].Severity != "medium" {
		t.Fatal("wrong key proven, or a severity changed")
	}
}
