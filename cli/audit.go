package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

// AuditCheck is one reading of a site's configuration: what was looked
// at, what was there, what it means and what to do about it. The same
// eight things a finding carries, because a reader should not have to
// learn two shapes.
type AuditCheck struct {
	ID       string `json:"id"`
	Module   string `json:"module"` // headers, tls, exposure
	Title    string `json:"title"`
	Severity string `json:"severity"`
	State    string `json:"state"` // pass, weak, missing, info
	Evidence string `json:"evidence"`
	Risk     string `json:"risk"`
	Fix      string `json:"fix"`
	URL      string `json:"url,omitempty"`
}

// Audit is what one host's front page said about itself.
type Audit struct {
	URL    string       `json:"url"`
	Final  string       `json:"final,omitempty"` // where the request ended, when a redirect moved it
	Host   string       `json:"host"`
	Status int          `json:"status"`
	Server string       `json:"server,omitempty"`
	Checks []AuditCheck `json:"checks"`
	Cert   *CertInfo    `json:"cert,omitempty"`
	Error  string       `json:"error,omitempty"`
}

// CertInfo is the certificate as a reader wants it: who issued it, who
// it is for, and how long it has left.
type CertInfo struct {
	Subject   string   `json:"subject"`
	Issuer    string   `json:"issuer"`
	NotBefore string   `json:"not_before"`
	NotAfter  string   `json:"not_after"`
	DaysLeft  int      `json:"days_left"`
	Names     []string `json:"names,omitempty"`
	Protocol  string   `json:"protocol"`
	Cipher    string   `json:"cipher"`
	Chain     int      `json:"chain"`
}

// AuditSite reads one host's front page and says what its headers and
// its TLS say. Both are passive: the page is fetched once, which is
// what a scan does anyway, and the certificate comes from that same
// handshake. Nothing here probes for anything.
func AuditSite(ctx context.Context, f *Fetcher, target string) Audit {
	u, err := url.Parse(target)
	if err != nil || u.Host == "" {
		return Audit{URL: target, Error: "not a URL"}
	}
	root := u.Scheme + "://" + u.Host + "/"
	a := Audit{URL: root, Host: u.Hostname()}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, root, nil)
	if err != nil {
		a.Error = err.Error()
		return a
	}
	for k, vs := range f.Headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", UserAgent)
	}
	res, err := f.Client.Do(req)
	if err != nil {
		a.Error = err.Error()
		return a
	}
	defer res.Body.Close()
	a.Status = res.StatusCode
	a.Server = res.Header.Get("Server")
	// The headers and the handshake belong to where the request ended,
	// not where it was aimed: a redirect to www would otherwise read as
	// a certificate that names the wrong host.
	final := u
	if res.Request != nil && res.Request.URL != nil {
		final = res.Request.URL
	}
	if final.String() != root {
		a.Final = final.String()
	}
	a.Checks = append(a.Checks, headerChecks(res, final.Scheme == "https")...)
	if res.TLS != nil {
		host := final.Hostname()
		a.Cert, a.Checks = certOf(res.TLS, host), append(a.Checks, tlsChecks(res.TLS, host)...)
	} else if final.Scheme == "http" {
		a.Checks = append(a.Checks, AuditCheck{
			ID: "no-tls", Module: "tls", Title: "Served over plain HTTP", Severity: "high", State: "missing",
			Evidence: root,
			Risk:     "Everything the page sends and receives, cookies included, crosses the network in the clear and can be read or changed on the way.",
			Fix:      "Serve the site over HTTPS and redirect HTTP to it, then add Strict-Transport-Security.",
		})
	}
	return a
}

// headerChecks reads the response headers. Each check says what was
// there rather than only whether it passed, because the value is what a
// reader has to judge.
func headerChecks(res *http.Response, https bool) []AuditCheck {
	h := res.Header
	var out []AuditCheck
	add := func(c AuditCheck) { c.Module = "headers"; out = append(out, c) }

	csp := h.Get("Content-Security-Policy")
	switch {
	case csp == "":
		add(AuditCheck{ID: "csp", Title: "No Content-Security-Policy", Severity: "medium", State: "missing",
			Risk: "Nothing limits where scripts may be loaded from, so any injected markup runs with the page's full authority.",
			Fix:  "Send a Content-Security-Policy. Start with default-src 'self' and tighten script-src; report-only first if the site is large."})
	case strings.Contains(csp, "unsafe-inline"), strings.Contains(csp, "unsafe-eval"):
		add(AuditCheck{ID: "csp-unsafe", Title: "Content-Security-Policy allows unsafe script", Severity: "low", State: "weak",
			Evidence: csp,
			Risk:     "unsafe-inline and unsafe-eval give back most of what a policy is for: injected script still runs.",
			Fix:      "Replace inline handlers and eval with nonces or hashes, then drop the unsafe keywords."})
	default:
		add(AuditCheck{ID: "csp", Title: "Content-Security-Policy set", Severity: "info", State: "pass", Evidence: csp})
	}

	if https {
		sts := h.Get("Strict-Transport-Security")
		age := stsMaxAge(sts)
		switch {
		case sts == "":
			add(AuditCheck{ID: "hsts", Title: "No Strict-Transport-Security", Severity: "medium", State: "missing",
				Risk: "A first visit over http, or a stripped link, is not forced back to https, which leaves room for an interception on the way.",
				Fix:  "Send Strict-Transport-Security: max-age=31536000; includeSubDomains once every subdomain serves https."})
		case age < 15552000:
			add(AuditCheck{ID: "hsts-short", Title: "Strict-Transport-Security is short-lived", Severity: "low", State: "weak",
				Evidence: sts,
				Risk:     "A max-age under six months leaves the window the header exists to close.",
				Fix:      "Raise max-age to 31536000 (one year)."})
		default:
			add(AuditCheck{ID: "hsts", Title: "Strict-Transport-Security set", Severity: "info", State: "pass", Evidence: sts})
		}
	}

	xfo, frameAnc := h.Get("X-Frame-Options"), strings.Contains(csp, "frame-ancestors")
	if xfo == "" && !frameAnc {
		add(AuditCheck{ID: "frame", Title: "Page may be framed by any site", Severity: "medium", State: "missing",
			Risk: "Another site can load this one in an invisible frame and collect clicks meant for its own page.",
			Fix:  "Send Content-Security-Policy: frame-ancestors 'self', or X-Frame-Options: DENY where the policy is not read."})
	} else {
		add(AuditCheck{ID: "frame", Title: "Framing is restricted", Severity: "info", State: "pass",
			Evidence: strings.TrimSpace(xfo + func() string {
				if frameAnc {
					return " (frame-ancestors in CSP)"
				}
				return ""
			}())})
	}

	if !strings.EqualFold(h.Get("X-Content-Type-Options"), "nosniff") {
		add(AuditCheck{ID: "nosniff", Title: "No X-Content-Type-Options", Severity: "low", State: "missing",
			Risk: "A browser may guess a type the server did not send, so an upload served as text can be run as script.",
			Fix:  "Send X-Content-Type-Options: nosniff."})
	} else {
		add(AuditCheck{ID: "nosniff", Title: "X-Content-Type-Options: nosniff", Severity: "info", State: "pass", Evidence: "nosniff"})
	}

	if rp := h.Get("Referrer-Policy"); rp == "" {
		add(AuditCheck{ID: "referrer", Title: "No Referrer-Policy", Severity: "low", State: "missing",
			Risk: "Full URLs, with whatever sits in their paths and queries, are sent to every site this one links to.",
			Fix:  "Send Referrer-Policy: strict-origin-when-cross-origin."})
	} else {
		add(AuditCheck{ID: "referrer", Title: "Referrer-Policy set", Severity: "info", State: "pass", Evidence: rp})
	}

	acao := h.Get("Access-Control-Allow-Origin")
	acac := strings.EqualFold(h.Get("Access-Control-Allow-Credentials"), "true")
	switch {
	case acao == "*" && acac:
		add(AuditCheck{ID: "cors", Title: "CORS allows any origin with credentials", Severity: "high", State: "weak",
			Evidence: "Access-Control-Allow-Origin: * with Access-Control-Allow-Credentials: true",
			Risk:     "Any site a signed-in visitor opens can read this one's responses as that visitor. Browsers refuse this pair, but a server that sends it usually reflects the Origin instead, which they do not refuse.",
			Fix:      "Name the origins allowed, and never reflect Origin unchecked while credentials are allowed."})
	case acao == "*":
		add(AuditCheck{ID: "cors", Title: "CORS allows any origin", Severity: "low", State: "weak",
			Evidence: "Access-Control-Allow-Origin: *",
			Risk:     "Any site can read this response. That is correct for a public asset and wrong for anything behind a session.",
			Fix:      "Keep the wildcard only on endpoints that are public by design."})
	}

	for _, k := range []string{"Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator"} {
		v := h.Get(k)
		if v == "" || !strings.ContainsAny(v, "0123456789") {
			continue
		}
		add(AuditCheck{ID: "banner-" + strings.ToLower(k), Title: "Version disclosed in " + k, Severity: "low", State: "info",
			Evidence: k + ": " + v,
			Risk:     "The exact build is named, which turns looking for a working exploit into looking one up.",
			Fix:      "Drop the version from the header, or the header itself."})
	}

	for _, c := range res.Cookies() {
		var missing []string
		if !c.Secure && https {
			missing = append(missing, "Secure")
		}
		if !c.HttpOnly {
			missing = append(missing, "HttpOnly")
		}
		if c.SameSite == http.SameSiteNoneMode || c.SameSite == http.SameSiteDefaultMode {
			missing = append(missing, "SameSite")
		}
		if len(missing) == 0 {
			continue
		}
		add(AuditCheck{ID: "cookie-" + c.Name, Title: "Cookie " + c.Name + " is missing " + strings.Join(missing, ", "),
			Severity: "low", State: "weak", Evidence: "Set-Cookie: " + c.Name + "=…",
			Risk: "Without HttpOnly a script can read it, without Secure it travels in the clear, and without SameSite another site can make the browser send it.",
			Fix:  "Set Secure; HttpOnly; SameSite=Lax on every cookie that carries a session."})
	}
	return out
}

func stsMaxAge(v string) int {
	for _, part := range strings.Split(v, ";") {
		k, val, ok := strings.Cut(strings.TrimSpace(part), "=")
		if ok && strings.EqualFold(strings.TrimSpace(k), "max-age") {
			n, _ := strconv.Atoi(strings.Trim(strings.TrimSpace(val), `"`))
			return n
		}
	}
	return 0
}

func certOf(cs *tls.ConnectionState, host string) *CertInfo {
	if len(cs.PeerCertificates) == 0 {
		return nil
	}
	c := cs.PeerCertificates[0]
	names := c.DNSNames
	if len(names) > 8 {
		names = append(append([]string{}, names[:8]...), fmt.Sprintf("and %d more", len(c.DNSNames)-8))
	}
	return &CertInfo{
		Subject:   c.Subject.CommonName,
		Issuer:    c.Issuer.CommonName,
		NotBefore: c.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:  c.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:  int(time.Until(c.NotAfter).Hours() / 24),
		Names:     names,
		Protocol:  tlsName(cs.Version),
		Cipher:    tls.CipherSuiteName(cs.CipherSuite),
		Chain:     len(cs.PeerCertificates),
	}
}

func tlsName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS11:
		return "TLS 1.1"
	case tls.VersionTLS10:
		return "TLS 1.0"
	}
	return "unknown"
}

func tlsChecks(cs *tls.ConnectionState, host string) []AuditCheck {
	var out []AuditCheck
	add := func(c AuditCheck) { c.Module = "tls"; out = append(out, c) }

	switch cs.Version {
	case tls.VersionTLS13:
		add(AuditCheck{ID: "tls-version", Title: "TLS 1.3", Severity: "info", State: "pass", Evidence: tls.CipherSuiteName(cs.CipherSuite)})
	case tls.VersionTLS12:
		add(AuditCheck{ID: "tls-version", Title: "TLS 1.2", Severity: "info", State: "pass",
			Evidence: tls.CipherSuiteName(cs.CipherSuite),
			Fix:      "Offer TLS 1.3 as well; it is faster and drops the weaker handshakes."})
	default:
		add(AuditCheck{ID: "tls-version", Title: "Obsolete TLS: " + tlsName(cs.Version), Severity: "high", State: "weak",
			Evidence: tlsName(cs.Version) + ", " + tls.CipherSuiteName(cs.CipherSuite),
			Risk:     "TLS 1.0 and 1.1 are withdrawn and carry known weaknesses in their handshakes and ciphers.",
			Fix:      "Serve TLS 1.2 at the lowest, and prefer 1.3."})
	}

	if len(cs.PeerCertificates) == 0 {
		return out
	}
	c := cs.PeerCertificates[0]
	days := int(time.Until(c.NotAfter).Hours() / 24)
	switch {
	case days < 0:
		add(AuditCheck{ID: "cert-expiry", Title: "Certificate has expired", Severity: "critical", State: "weak",
			Evidence: "expired " + c.NotAfter.UTC().Format("2006-01-02"),
			Risk:     "Every visitor is stopped by a warning, and the ones who click through have no protection left.",
			Fix:      "Renew the certificate and fix whatever stopped it renewing itself."})
	case days < 14:
		add(AuditCheck{ID: "cert-expiry", Title: "Certificate expires in " + strconv.Itoa(days) + " days", Severity: "high", State: "weak",
			Evidence: c.NotAfter.UTC().Format("2006-01-02"),
			Risk:     "Renewal has not happened yet and the window is short.",
			Fix:      "Renew now and check that automatic renewal is running."})
	case days < 30:
		add(AuditCheck{ID: "cert-expiry", Title: "Certificate expires in " + strconv.Itoa(days) + " days", Severity: "low", State: "info",
			Evidence: c.NotAfter.UTC().Format("2006-01-02")})
	default:
		add(AuditCheck{ID: "cert-expiry", Title: "Certificate valid for " + strconv.Itoa(days) + " days", Severity: "info", State: "pass",
			Evidence: c.NotAfter.UTC().Format("2006-01-02")})
	}

	if err := c.VerifyHostname(host); err != nil {
		add(AuditCheck{ID: "cert-name", Title: "Certificate does not name this host", Severity: "high", State: "weak",
			Evidence: err.Error(),
			Risk:     "The name presented is not the one being visited, which is what an interception looks like.",
			Fix:      "Issue a certificate that carries this host in its subject alternative names."})
	}
	if c.Issuer.CommonName == c.Subject.CommonName {
		add(AuditCheck{ID: "cert-self", Title: "Self-signed certificate", Severity: "medium", State: "weak",
			Evidence: c.Subject.CommonName,
			Risk:     "No authority vouches for it, so a visitor cannot tell it from one an interceptor made.",
			Fix:      "Use a certificate from an authority the browsers already trust."})
	}
	for _, alg := range []x509.SignatureAlgorithm{x509.SHA1WithRSA, x509.ECDSAWithSHA1, x509.MD5WithRSA} {
		if c.SignatureAlgorithm == alg {
			add(AuditCheck{ID: "cert-sig", Title: "Certificate signed with " + c.SignatureAlgorithm.String(), Severity: "high", State: "weak",
				Risk: "SHA-1 and MD5 are broken for signatures: a collision lets someone present a different certificate as this one.",
				Fix:  "Reissue with SHA-256 or better."})
		}
	}
	return out
}
