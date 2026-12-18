package detect

// Pre-signed storage URLs.
//
// A pre-signed URL is a credential in its own right: it carries the
// signature of someone else's key, so whoever holds the string can
// perform exactly the signed request, with no account of their own,
// until it expires. Everything that matters is in the query and can be
// read with no request: who signed it (the access key ID, or for Google
// the service account's own e-mail), the region and service, the
// lifetime, and whether the signer used temporary credentials.
//
// AWS Signature Version 4 query authentication and the seven-day
// X-Amz-Expires maximum: docs.aws.amazon.com/AmazonS3/latest/API/
// sigv4-query-string-auth.html. Google Cloud Storage V4 signing:
// cloud.google.com/storage/docs/authentication/signatures.

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// presignedRe starts at the first signing parameter and runs to the end
// of the URL. Both vendors spell the parameters in this one casing, but
// the match is case-insensitive because proxies and logs rewrite them.
var presignedRe = regexp.MustCompile(`(?i)(?:^|[?&])((?:x-amz|x-goog)-(?:algorithm|credential|date|expires|signedheaders|signature|security-token)=[^"'\s<>\\]*)`)

func init() {
	ex := "https://acme-backups.s3.eu-west-1.amazonaws.com/db/dump.sql.gz" +
		"?X-Amz-Algorithm=AWS4-HMAC-SHA256" +
		"&X-Amz-Credential=AKIA" + fake(901, 16, aUp) + "%2F20260104%2Feu-west-1%2Fs3%2Faws4_request" +
		"&X-Amz-Date=20260104T101500Z&X-Amz-Expires=604800&X-Amz-SignedHeaders=host" +
		"&X-Amz-Signature=" + fake(902, 64, aHex)
	d := &Detector{
		ID: "presigned-url", Name: "Pre-signed storage URL", Kind: Secret, Severity: High,
		Keywords: []string{"x-amz-signature", "x-goog-signature"},
		Match:    presignedURL, Refine: presignedRefine, Redact: [2]int{0, 6},
		Source: "https://docs.aws.amazon.com/AmazonS3/latest/API/sigv4-query-string-auth.html",
		// the reported value is the query percent-decoded, because one URL
		// must be one finding whichever pass sees it (core/scan)
		Examples: []Example{{JS: `fetch("` + ex + `")`,
			Want: strings.ReplaceAll(ex[strings.Index(ex, "?")+1:], "%2F", "/")}},
	}
	Register(d)
}

func presignedURL(in Input) []Span {
	var out []Span
	for _, m := range presignedRe.FindAllStringSubmatchIndex(in.Value, -1) {
		q := in.Value[m[2]:m[3]]
		p := presignedParams(q)
		if p["signature"] == "" || p["credential"] == "" {
			continue
		}
		extra := map[string]string{}
		for _, k := range []string{"credential", "date", "expires", "signedheaders", "security-token", "algorithm"} {
			if v := p[k]; v != "" {
				extra[k] = v
			}
		}
		if strings.HasPrefix(strings.ToLower(p["algorithm"]), "goog4") || strings.Contains(p["credential"], "goog4_request") {
			extra["cloud"] = "gcs"
		} else {
			extra["cloud"] = "aws"
		}
		out = append(out, Span{Start: m[2], End: m[3], Secret: q, Extra: extra})
	}
	return out
}

// presignedParams reads the signing parameters out of a query, keyed
// without the vendor prefix and lower-cased, and percent-decodes the
// values the credential scope needs.
func presignedParams(q string) map[string]string {
	out := map[string]string{}
	for _, part := range strings.Split(q, "&") {
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			continue
		}
		k = strings.ToLower(k)
		switch {
		case strings.HasPrefix(k, "x-amz-"):
			k = k[len("x-amz-"):]
		case strings.HasPrefix(k, "x-goog-"):
			k = k[len("x-goog-"):]
		default:
			continue
		}
		if dec, err := url.QueryUnescape(v); err == nil {
			v = dec
		}
		out[k] = v
	}
	return out
}

// presignedScope splits a credential scope: key ID (or service account
// e-mail), date, region, service.
func presignedScope(cred string) (who, region, service string) {
	parts := strings.Split(cred, "/")
	if len(parts) == 0 {
		return "", "", ""
	}
	who = parts[0]
	if len(parts) >= 3 {
		region = parts[2]
	}
	if len(parts) >= 4 {
		service = parts[3]
	}
	return who, region, service
}

func presignedRefine(_ Input, sp Span) (Kind, Severity, string) {
	e := sp.Extra
	who, region, service := presignedScope(e["credential"])
	var b strings.Builder
	if e["cloud"] == "gcs" {
		b.WriteString("Pre-signed Google Cloud Storage URL")
	} else {
		b.WriteString("Pre-signed AWS URL")
	}
	b.WriteString(": whoever holds the whole URL can make exactly the signed request, with no credentials of their own")
	if who != "" {
		b.WriteString(", signed by " + who)
	}
	if service != "" {
		b.WriteString(" for " + service)
	}
	if region != "" {
		b.WriteString(" in " + region)
	}
	b.WriteString(".")

	// The lifetime: the signing date plus X-Amz-Expires seconds. Both
	// vendors cap it at 604800 seconds (seven days).
	end, haveEnd := presignedEnd(e["date"], e["expires"])
	kind, sev := Secret, High
	switch {
	case haveEnd && time.Now().After(end):
		kind, sev = Review, Info
		b.WriteString(" It expired on " + end.UTC().Format("2006-01-02 15:04 UTC") +
			", so the signature authorises nothing: what is left is the key ID, bucket and object name it names.")
	case haveEnd:
		b.WriteString(" Valid until " + end.UTC().Format("2006-01-02 15:04 UTC") + ".")
		if e["expires"] == "604800" {
			b.WriteString(" Signed for the seven-day maximum.")
		}
	default:
		b.WriteString(" Its lifetime is not readable from the query.")
	}
	if e["security-token"] != "" {
		b.WriteString(" Signed with temporary credentials (a session token is in the query), so it also dies with that session.")
	}
	if sh := e["signedheaders"]; sh != "" && sh != "host" {
		b.WriteString(" Signed headers: " + sh + " - the request must repeat them exactly.")
	}
	return kind, sev, b.String()
}

// presignedEnd adds X-Amz-Expires seconds to the signing date.
func presignedEnd(date, expires string) (time.Time, bool) {
	t, err := time.Parse("20060102T150405Z", date)
	if err != nil {
		return time.Time{}, false
	}
	n, err := strconv.Atoi(expires)
	if err != nil || n <= 0 || n > 7*24*3600 {
		return t, err == nil && n > 0
	}
	return t.Add(time.Duration(n) * time.Second), true
}
