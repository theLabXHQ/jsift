package detect

// Certificates as recon intel. A certificate is public, but one shipped
// in a bundle, a config or an image says what the deployment talks to:
// its subject alternative names list internal hosts and addresses, its
// issuer names a private CA, and a client certificate names the account
// it logs in as. Fields: RFC 5280, sections 4.1.2.4-4.1.2.6, 4.2.1.6
// and 4.2.1.9.

import (
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"time"
)

var certPEMRe = regexp.MustCompile(`-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s\\]+?-----END CERTIFICATE-----`)

// maxIntelCerts: above this many certificates in one string it is a
// trust store (cacert.pem, a TLS library's roots), not a deployment.
const maxIntelCerts = 20

func certMatch(in Input) []Span {
	ms := certPEMRe.FindAllStringIndex(in.Value, maxIntelCerts+1)
	if len(ms) > maxIntelCerts {
		return nil
	}
	var out []Span
	for _, m := range ms {
		v := in.Value[m[0]:m[1]]
		if len(v) > 16384 {
			continue
		}
		blk, _ := pem.Decode([]byte(strings.ReplaceAll(v, `\n`, "\n")))
		if blk == nil {
			continue
		}
		c, err := x509.ParseCertificate(blk.Bytes)
		if err != nil || publicCA(c) {
			continue
		}
		out = append(out, Span{Start: m[0], End: m[1], Secret: v, Extra: certFacts(c)})
	}
	return out
}

var (
	sysRootsOnce sync.Once
	sysRoots     *x509.CertPool
)

// publicCA: a CA certificate that chains to the system's public roots
// (a root itself, or a public intermediate such as a chain file ships)
// is public knowledge, like a whole trust store, and says nothing about
// the deployment. A private CA, and any leaf, is kept. The answer
// follows the trust store of the machine running the scan.
func publicCA(c *x509.Certificate) bool {
	if !c.IsCA {
		return false
	}
	sysRootsOnce.Do(func() { sysRoots, _ = x509.SystemCertPool() })
	if sysRoots == nil {
		return false
	}
	mid := c.NotBefore.Add(c.NotAfter.Sub(c.NotBefore) / 2)
	_, err := c.Verify(x509.VerifyOptions{Roots: sysRoots, CurrentTime: mid, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}})
	return err == nil
}

func certFacts(c *x509.Certificate) map[string]string {
	x := map[string]string{
		"subject":   c.Subject.String(),
		"issuer":    c.Issuer.String(),
		"not_after": c.NotAfter.UTC().Format("2006-01-02"),
	}
	var san []string
	san = append(san, c.DNSNames...)
	for _, ip := range c.IPAddresses {
		san = append(san, ip.String())
	}
	san = append(san, c.EmailAddresses...)
	for _, u := range c.URIs {
		san = append(san, u.String())
	}
	if len(san) > 0 {
		if len(san) > 25 {
			san = append(san[:25], fmt.Sprintf("+%d more", len(san)-25))
		}
		x["san"] = strings.Join(san, ", ")
	}
	if c.BasicConstraintsValid && c.IsCA {
		x["ca"] = "true"
	}
	if c.Subject.String() == c.Issuer.String() {
		x["self_signed"] = "true"
	}
	for _, u := range c.ExtKeyUsage {
		if u == x509.ExtKeyUsageClientAuth {
			x["client_auth"] = "true"
		}
	}
	return x
}

func certRefine(in Input, sp Span) (Kind, Severity, string) {
	x := sp.Extra
	var b strings.Builder
	what := "Certificate"
	switch {
	case x["ca"] == "true" && x["self_signed"] == "true":
		what = "Self-signed CA certificate"
	case x["ca"] == "true":
		what = "Intermediate CA certificate"
	case x["client_auth"] == "true":
		what = "Client certificate"
	}
	fmt.Fprintf(&b, "%s for %s", what, x["subject"])
	if x["self_signed"] != "true" {
		fmt.Fprintf(&b, ", issued by %s", x["issuer"])
	}
	if x["san"] != "" {
		fmt.Fprintf(&b, "; names %s", x["san"])
	}
	if t, err := time.Parse("2006-01-02", x["not_after"]); err == nil && t.Before(time.Now()) {
		fmt.Fprintf(&b, "; expired %s", x["not_after"])
	} else {
		fmt.Fprintf(&b, "; valid until %s", x["not_after"])
	}
	b.WriteString(".")
	if x["client_auth"] == "true" {
		b.WriteString(" Its private key, if it is anywhere in reach, logs in as this subject.")
	}
	return Intel, Info, b.String()
}

func init() {
	Register(&Detector{
		ID: "x509-certificate", Name: "X.509 certificate", Kind: Intel, Severity: Info,
		Keywords:  []string{"BEGIN CERTIFICATE"},
		Match:     certMatch,
		Refine:    certRefine,
		Redact:    [2]int{27, 0}, // the marker; the note says what it is
		CheckNote: "Hosts and addresses in its names are targets; a private CA's issuer names the internal PKI; look for the matching private key.",
		Source:    "https://www.rfc-editor.org/rfc/rfc5280#section-4.1",
		Examples:  []Example{{`const ca = "-----BEGIN CERTIFICATE-----\nMIICBDCCAaqgAwIBAgIUc4NSPen8MEiweBG6cNMibWPmZoowCgYIKoZIzj0EAwIw\nNTEfMB0GA1UEAwwWYXBpLmFjbWUtY29ycC5pbnRlcm5hbDESMBAGA1UECgwJQWNt\nZSBDb3JwMB4XDTI2MTIxMDAzMDY1MloXDTM2MTIwNzAzMDY1MlowNTEfMB0GA1UE\nAwwWYXBpLmFjbWUtY29ycC5pbnRlcm5hbDESMBAGA1UECgwJQWNtZSBDb3JwMFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEojrXMOO4/BvtZSFQxYSYUgcSDG8XLR54\nUEuHjeEB1eZy9pMcQR6zXe3y/3sNEBOJ/sPVdwZCydVsb4D5tIPBcaOBlzCBlDAd\nBgNVHQ4EFgQUXX+htXMUiVq0kOmnvknKjeWAxT4wHwYDVR0jBBgwFoAUXX+htXMU\niVq0kOmnvknKjeWAxT4wDwYDVR0TAQH/BAUwAwEB/zBBBgNVHREEOjA4ghZhcGku\nYWNtZS1jb3JwLmludGVybmFsghh2YXVsdC5hY21lLWNvcnAuaW50ZXJuYWyHBAoU\nAA8wCgYIKoZIzj0EAwIDSAAwRQIgZ0ODN9MmTiPivAAHv9sRPfYzRx06ciwPp5/9\nNgIN3H0CIQD6Mc8g7GpLgUnCYO1sGdXU+JQvxLgV/lFRudedLNvo/A==\n-----END CERTIFICATE-----";`, "-----BEGIN CERTIFICATE-----\nMIICBDCCAaqgAwIBAgIUc4NSPen8MEiweBG6cNMibWPmZoowCgYIKoZIzj0EAwIw\nNTEfMB0GA1UEAwwWYXBpLmFjbWUtY29ycC5pbnRlcm5hbDESMBAGA1UECgwJQWNt\nZSBDb3JwMB4XDTI2MTIxMDAzMDY1MloXDTM2MTIwNzAzMDY1MlowNTEfMB0GA1UE\nAwwWYXBpLmFjbWUtY29ycC5pbnRlcm5hbDESMBAGA1UECgwJQWNtZSBDb3JwMFkw\nEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEojrXMOO4/BvtZSFQxYSYUgcSDG8XLR54\nUEuHjeEB1eZy9pMcQR6zXe3y/3sNEBOJ/sPVdwZCydVsb4D5tIPBcaOBlzCBlDAd\nBgNVHQ4EFgQUXX+htXMUiVq0kOmnvknKjeWAxT4wHwYDVR0jBBgwFoAUXX+htXMU\niVq0kOmnvknKjeWAxT4wDwYDVR0TAQH/BAUwAwEB/zBBBgNVHREEOjA4ghZhcGku\nYWNtZS1jb3JwLmludGVybmFsghh2YXVsdC5hY21lLWNvcnAuaW50ZXJuYWyHBAoU\nAA8wCgYIKoZIzj0EAwIDSAAwRQIgZ0ODN9MmTiPivAAHv9sRPfYzRx06ciwPp5/9\nNgIN3H0CIQD6Mc8g7GpLgUnCYO1sGdXU+JQvxLgV/lFRudedLNvo/A==\n-----END CERTIFICATE-----"}},
		NotMatch:  []string{"-----BEGIN CERTIFICATE-----\\nMIIBnot-a-cert\\n-----END CERTIFICATE-----"},
	})
}
