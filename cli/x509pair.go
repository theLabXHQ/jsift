package cli

// Certificates, read offline.
//
// crypto/x509 settles a question no request can answer: whether a found
// private key is the private half of a certificate lying beside it, and
// whether that certificate is a CA. A key proven to sign certificates is
// the worst single finding a scanner can report, and jsift could not
// tell it from a web server's key. Validity, key usage, subject
// alternative names and basic constraints: RFC 5280, sections 4.1.2.5,
// 4.2.1.3, 4.2.1.6 and 4.2.1.9.

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"strings"
	"time"
)

// MaxCerts bounds the certificates kept for pairing: a CA bundle in a
// dependency must not fill memory.
const MaxCerts = 500

// MaxBundleCerts: above this, a body is a CA bundle, not a deployment.
const MaxBundleCerts = 20

type seenCert struct {
	source string
	cert   *x509.Certificate
}

var certMarker = []byte("-----BEGIN CERTIFICATE-----")

// collectCerts parses the certificates of one body and keeps them for
// the pairing pass at the end of the run.
func (e *Engine) collectCerts(name string, body []byte) {
	plain := bytes.Contains(body, certMarker)
	if !plain && !bytes.Contains(body, b64CertMarker) {
		return
	}
	var out []seenCert
	if plain {
		out = parseCerts(body, name)
	}
	if plain && len(out) == 0 && bytes.Contains(body, []byte(`\n`)) {
		// a PEM inside JSON or a .env line, newlines still escaped
		out = parseCerts(bytes.ReplaceAll(body, []byte(`\n`), []byte("\n")), name)
	}
	out = append(out, base64Certs(body, name)...)
	if len(out) == 0 {
		return
	}
	// A body holding dozens of certificates is a trust store, not a
	// deployment: no leaked private key will ever pair with a public CA
	// in cacert.pem, so keeping them only crowds out the real ones.
	if len(out) > MaxBundleCerts {
		return
	}
	e.mu.Lock()
	if n := MaxCerts - len(e.certs); n > 0 {
		if len(out) > n {
			out = out[:n]
		}
		e.certs = append(e.certs, out...)
	}
	e.mu.Unlock()
}

// b64CertMarker is base64("-----BEGIN CERTIFICATE-----"): how a
// kubeconfig's client-certificate-data, a Kubernetes secret and a
// Helm value carry a certificate.
var b64CertMarker = []byte("LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0t")

// base64Certs decodes the base64 runs that hold a PEM certificate.
func base64Certs(body []byte, name string) []seenCert {
	var out []seenCert
	for at := 0; len(out) < MaxBundleCerts; {
		i := bytes.Index(body[at:], b64CertMarker)
		if i < 0 {
			break
		}
		i += at
		// the whole base64 run around the marker
		j := i
		for j+1 < len(body) && isB64Byte(body[j+1]) {
			j++
		}
		run := body[i : j+1]
		at = j + 1
		d, err := base64.StdEncoding.WithPadding(base64.NoPadding).DecodeString(strings.TrimRight(string(run), "="))
		if err != nil {
			continue
		}
		out = append(out, parseCerts(d, name)...)
	}
	return out
}

func isB64Byte(c byte) bool {
	return c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '+' || c == '/' || c == '='
}

func parseCerts(body []byte, name string) []seenCert {
	var out []seenCert
	rest := body
	for len(out) < MaxCerts {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			break
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, seenCert{source: name, cert: c})
		}
	}
	return out
}

// pairKeys proves, where the bytes allow it, that a found private key is
// the private half of a certificate seen in the same run, and says what
// that certificate is.
func (e *Engine) pairKeys() {
	e.mu.Lock()
	defer e.mu.Unlock()
	for i := range e.findings {
		f := &e.findings[i]
		if f.Detector != "private-key" {
			continue
		}
		pub := publicHalf(f.Value)
		if pub == nil {
			continue // encrypted, or a form the stdlib does not parse
		}
		note := keyFacts(pub)
		for _, sc := range e.certs {
			k, ok := sc.cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
			if !ok || !k.Equal(pub) {
				continue
			}
			note = strings.TrimSpace(certNote(sc) + " " + note)
			break
		}
		if note != "" {
			f.Note = strings.TrimSpace(note + " " + f.Note)
		}
	}
}

// publicHalf derives the public key of a PEM private key. PKCS#1,
// SEC 1 and PKCS#8 are read; an encrypted key gives nothing, which is
// the right answer.
func publicHalf(text string) crypto.PublicKey {
	rest := []byte(strings.ReplaceAll(text, `\n`, "\n"))
	for {
		var blk *pem.Block
		blk, rest = pem.Decode(rest)
		if blk == nil {
			return nil
		}
		if !strings.Contains(blk.Type, "PRIVATE KEY") || len(blk.Headers) > 0 {
			continue // a certificate, or an encrypted PEM (Proc-Type header)
		}
		if k, err := x509.ParsePKCS1PrivateKey(blk.Bytes); err == nil {
			return k.Public()
		}
		if k, err := x509.ParseECPrivateKey(blk.Bytes); err == nil {
			return k.Public()
		}
		if k, err := x509.ParsePKCS8PrivateKey(blk.Bytes); err == nil {
			if s, ok := k.(crypto.Signer); ok {
				return s.Public()
			}
		}
	}
}

// keyFacts states what the key is, including a modulus small enough to
// matter.
func keyFacts(pub crypto.PublicKey) string {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		if n := k.N.BitLen(); n < 2048 {
			return fmt.Sprintf("RSA %d-bit key: under the 2048-bit minimum.", n)
		}
		return ""
	case *ecdsa.PublicKey:
		return "ECDSA " + k.Curve.Params().Name + " key."
	case ed25519.PublicKey:
		return "Ed25519 key."
	}
	return ""
}

// certNote describes the certificate a key was proven to belong to.
func certNote(sc seenCert) string {
	c := sc.cert
	who := c.Subject.CommonName
	if who == "" && len(c.DNSNames) > 0 {
		who = strings.Join(c.DNSNames, ", ")
	}
	if who == "" {
		who = c.Subject.String()
	}
	var b strings.Builder
	if c.IsCA {
		b.WriteString("Proven CA key: the private half of the CA certificate for " + who + " (" + sc.source +
			"), so whoever holds it can sign a certificate for any name a client trusts to that CA.")
		// A keyUsage extension that is present and omits keyCertSign bars
		// the key from signing certificates. An absent extension bars
		// nothing (RFC 5280 S4.2.1.3), and Go reports both as zero, so
		// only a non-zero usage can be read as a restriction.
		if c.KeyUsage != 0 && c.KeyUsage&x509.KeyUsageCertSign == 0 {
			b.WriteString(" Its keyUsage extension omits keyCertSign, so a conforming verifier should refuse a certificate it signs.")
		}
	} else {
		b.WriteString("Proven key pair: the private half of the certificate for " + who + " (" + sc.source + ").")
	}
	now := time.Now()
	switch {
	case c.NotAfter.Year() >= 9999:
		b.WriteString(" The certificate carries the no-expiry date (99991231235959Z).")
	case now.After(c.NotAfter):
		b.WriteString(" That certificate expired on " + c.NotAfter.Format("2006-01-02") +
			", which expires the certificate and not the key: a new one can be issued for the same key.")
	case now.Before(c.NotBefore):
		b.WriteString(" That certificate is not valid before " + c.NotBefore.Format("2006-01-02") + ".")
	default:
		b.WriteString(" Valid until " + c.NotAfter.Format("2006-01-02") + ".")
	}
	// Kubernetes reads an X.509 client certificate as an identity: the
	// common name is the user, each organization is a group, and the
	// group system:masters is bound to cluster-admin by default, which
	// no RBAC rule narrows.
	if ident := kubeIdentity(c); ident != "" {
		b.WriteString(" " + ident)
	}
	if !c.IsCA && len(c.DNSNames) > 0 {
		names := c.DNSNames
		if len(names) > 8 {
			names = names[:8]
		}
		b.WriteString(" Names: " + strings.Join(names, ", ") + ".")
	}
	return b.String()
}

// kubeIdentity describes a client certificate the way the Kubernetes
// API server reads it, when the subject looks like one.
func kubeIdentity(c *x509.Certificate) string {
	groups := c.Subject.Organization
	k8s := strings.HasPrefix(c.Subject.CommonName, "system:")
	for _, g := range groups {
		if strings.HasPrefix(g, "system:") {
			k8s = true
		}
	}
	if !k8s || len(groups) == 0 && c.Subject.CommonName == "" {
		return ""
	}
	out := "To a Kubernetes API server this is the user " + c.Subject.CommonName
	if len(groups) > 0 {
		out += " in group " + strings.Join(groups, ", ")
	}
	out += "."
	for _, g := range groups {
		if g == "system:masters" {
			out += " system:masters is bound to cluster-admin and RBAC cannot narrow it: this is full control of the cluster."
		}
	}
	return out
}
