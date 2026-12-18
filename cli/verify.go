package cli

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
	"github.com/theLabXHQ/jsift/core/verify"
)

// Verifier sends verification requests: one per distinct secret, only to
// allowlisted endpoints, no redirects, a per-host rate limit.
type Verifier struct {
	Client *http.Client
	// Only, when non-empty, restricts verification to these providers or
	// detector IDs. Opt-in verifiers (AWS) run only when named here.
	Only map[string]bool
	// Classes enables groups of opt-in verifiers ("metered", "hosts").
	Classes map[string]bool
	// PerHost is the minimum interval between requests to one host.
	PerHost time.Duration

	mu   sync.Mutex
	next map[string]time.Time
}

// NewVerifier builds a verifier with safe defaults.
func NewVerifier(timeout time.Duration, only []string) *Verifier {
	v := &Verifier{
		Client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse // never carry a secret to another URL
			},
		},
		PerHost: time.Second,
		next:    map[string]time.Time{},
	}
	if len(only) > 0 {
		v.Only = map[string]bool{}
		for _, o := range only {
			v.Only[o] = true
		}
	}
	return v
}

// VerifyFindings checks found credentials in place the way --verify does:
// the provider checks, plus the metered and own-host classes; only, when
// non-empty, restricts it to these providers or detector IDs.
func VerifyFindings(ctx context.Context, timeout time.Duration, only []string, fs []finding.Finding) {
	vf := NewVerifier(timeout, only)
	vf.Classes = map[string]bool{"metered": true, "hosts": true}
	vf.Run(ctx, fs)
}

// Run verifies findings in place. Findings sharing a fingerprint get the
// same result from a single request.
func (v *Verifier) Run(ctx context.Context, fs []finding.Finding) {
	type group struct {
		idx []int
	}
	groups := map[string]*group{}
	var order []string
	for i, f := range fs {
		k := f.Detector + "\x00" + f.Fingerprint
		g, ok := groups[k]
		if !ok {
			g = &group{}
			groups[k] = g
			order = append(order, k)
		}
		g.idx = append(g.idx, i)
	}
	var wg sync.WaitGroup
	sem := make(chan struct{}, 4)
	var mu sync.Mutex
	for _, k := range order {
		g := groups[k]
		first := fs[g.idx[0]]
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			res := v.one(ctx, first, fs)
			mu.Lock()
			for _, i := range g.idx {
				r := res
				fs[i].Verification = &r
				applyVerdict(&fs[i])
			}
			mu.Unlock()
		}()
	}
	wg.Wait()
}

func (v *Verifier) wanted(vr *verify.Verifier) (bool, string) {
	if v.Only != nil {
		if v.Only[vr.Provider] || v.Only[vr.Detector] {
			return true, ""
		}
		return false, "not in --verify-only"
	}
	if vr.OptIn && !(vr.OptInClass != "" && v.Classes[vr.OptInClass]) {
		return false, vr.OptInReason
	}
	return true, ""
}

func (v *Verifier) one(ctx context.Context, f finding.Finding, all []finding.Finding) finding.Verification {
	skip := func(r string) finding.Verification {
		return finding.Verification{Status: string(verify.Skipped), Reason: r}
	}
	switch f.Kind {
	case string(detect.PublicByDesign):
		return skip("public by design")
	}
	if f.Partial {
		return skip("only part of the value is known")
	}
	if f.LocallyValid != nil && !*f.LocallyValid {
		return skip("checksum does not match")
	}
	vr, reason := verify.For(f.Detector)
	if vr == nil {
		return skip(reason)
	}
	if ok, why := v.wanted(vr); !ok {
		return skip(why)
	}
	if f.Extra["canary"] != "" {
		return skip("honeytoken: verifying it would alert its owner")
	}
	in := verify.Input{Secret: f.Value, Extra: f.Extra, Pair: f.Pair}
	if vr.PairDetector != "" {
		in.Pair = pairFor(f, vr.PairDetector, all)
		if detect.AWSCanary(in.Pair) != "" {
			return skip("paired with a honeytoken key ID: verifying it would alert its owner")
		}
	}
	req, err := vr.Build(in)
	if err != nil {
		if r, ok := verify.IsSkip(err); ok {
			return skip(r)
		}
		return finding.Verification{Status: string(verify.Unknown), Reason: err.Error()}
	}
	if err := vr.Allowed(req, f.Value); err != nil {
		return skip("blocked: " + err.Error())
	}
	resp, err := v.send(ctx, req)
	if err != nil {
		return finding.Verification{Status: string(verify.Unknown), Reason: shortErr(err)}
	}
	st, r := vr.Interpret(resp)
	if st == verify.Live && vr.Control {
		fake := controlSecret(f.Value)
		if creq, err := vr.Build(verify.Input{Secret: fake, Extra: f.Extra, Pair: in.Pair}); err == nil && vr.Allowed(creq, fake) == nil {
			if cresp, err := v.send(ctx, creq); err == nil {
				if cst, _ := vr.Interpret(cresp); cst == verify.Live {
					return finding.Verification{Status: string(verify.Unknown), Reason: "the endpoint also accepts a made-up key, so a 200 proves nothing"}
				}
			}
		}
	}
	identity, access := "", ""
	if st == verify.Live {
		identity = verify.Identity(vr.Detector, resp)
		access = verify.Access(ctx, vr.Detector, f.Value, req, v.send)
	}
	return finding.Verification{Status: string(st), Reason: r, Identity: identity, Access: access}
}

// controlSecret: a key of the same shape that cannot be valid. The start
// (sk_live_, mainnet, a version tag) and a short region suffix (.eu) are
// kept, so the check is built for the same key type and host; only the
// body is overwritten.
func controlSecret(v string) string {
	b := []byte(v)
	end := len(b)
	if i := strings.LastIndexByte(v, '.'); i > 0 && len(v)-i <= 4 {
		end = i
	}
	start := min(8, end/2)
	for i := start; i < end; i++ {
		switch {
		case b[i] >= 'a' && b[i] <= 'z':
			b[i] = 'x'
		case b[i] >= 'A' && b[i] <= 'Z':
			b[i] = 'X'
		case b[i] >= '0' && b[i] <= '9':
			b[i] = '0'
		}
	}
	return string(b)
}

// pairFor finds the sibling value (AWS secret key) in the same source,
// preferring the closest one.
func pairFor(f finding.Finding, det string, all []finding.Finding) string {
	best, bestDist := "", -1
	for _, g := range all {
		if g.Detector != det || g.Location.Source != f.Location.Source {
			continue
		}
		d := g.Location.Offset - f.Location.Offset
		if d < 0 {
			d = -d
		}
		if bestDist < 0 || d < bestDist {
			best, bestDist = g.Value, d
		}
	}
	return best
}

func (v *Verifier) wait(ctx context.Context, host string) error {
	v.mu.Lock()
	now := time.Now()
	at := v.next[host]
	if at.Before(now) {
		at = now
	}
	v.next[host] = at.Add(v.PerHost)
	v.mu.Unlock()
	if d := time.Until(at); d > 0 {
		t := time.NewTimer(d)
		defer t.Stop()
		select {
		case <-t.C:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return nil
}

func (v *Verifier) send(ctx context.Context, r verify.Request) (verify.Response, error) {
	u, err := url.Parse(r.URL)
	if err != nil {
		return verify.Response{}, err
	}
	if err := v.wait(ctx, u.Host); err != nil {
		return verify.Response{}, err
	}
	var body io.Reader
	if r.Body != "" {
		body = strings.NewReader(r.Body)
	}
	req, err := http.NewRequestWithContext(ctx, r.Method, r.URL, body)
	if err != nil {
		return verify.Response{}, err
	}
	req.Header.Set("User-Agent", UserAgent) // not a browser UA (Supabase rejects those)
	for k, val := range r.Header {
		req.Header.Set(k, val)
	}
	resp, err := v.Client.Do(req)
	if err != nil {
		return verify.Response{}, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return verify.Response{Status: resp.StatusCode, Body: b, Header: resp.Header}, nil
}

func shortErr(err error) string {
	var ue *url.Error
	if errors.As(err, &ue) {
		err = ue.Err // the URL may hold a secret (Telegram, Mapbox)
	}
	s := err.Error()
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// applyVerdict adjusts severity from the result: live secrets become
// critical; revoked ones drop to low.
func applyVerdict(f *finding.Finding) {
	if f.Verification == nil {
		return
	}
	switch verify.Status(f.Verification.Status) {
	case verify.Live:
		if f.Kind == string(detect.Secret) || f.Kind == string(detect.Suspicious) {
			f.Kind = string(detect.Secret)
			f.Severity = string(detect.Critical)
		}
		if f.Kind == string(detect.Intel) {
			// an open database or bucket: readable by anyone, a finding of its own
			f.Severity = string(detect.High)
		}
	case verify.Revoked:
		if f.Kind == string(detect.Secret) {
			f.Severity = string(detect.Low)
		}
	}
}
