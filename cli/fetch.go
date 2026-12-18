package cli

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// UserAgent names jsift in every request.
var UserAgent = "github.com/theLabXHQ/jsift/" + Version

// Fetcher downloads scripts and source maps: a rate limit, a size limit,
// one attempt per URL, and a cache so a URL is fetched once.
type Fetcher struct {
	Client  *http.Client
	Headers http.Header
	MaxSize int64
	// Interval between requests (rate limit). Zero means no limit.
	Interval time.Duration

	mu    sync.Mutex
	next  time.Time
	cache map[string]*fetched
}

type fetched struct {
	once sync.Once
	body []byte
	hdr  http.Header
	err  error
}

// ErrTooLarge is returned for responses above MaxSize.
var ErrTooLarge = errors.New("response larger than --max-size")

// NewFetcher builds a fetcher.
func NewFetcher(timeout time.Duration, maxSize int64, rate float64, headers http.Header) *Fetcher {
	f := &Fetcher{
		Client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("too many redirects")
				}
				return nil
			},
		},
		Headers: headers,
		MaxSize: maxSize,
		cache:   map[string]*fetched{},
	}
	if rate > 0 {
		f.Interval = time.Duration(float64(time.Second) / rate)
	}
	return f
}

func (f *Fetcher) wait(ctx context.Context) error {
	if f.Interval <= 0 {
		return nil
	}
	f.mu.Lock()
	now := time.Now()
	at := f.next
	if at.Before(now) {
		at = now
	}
	f.next = at.Add(f.Interval)
	f.mu.Unlock()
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

// Get fetches a URL once; later calls return the cached result.
func (f *Fetcher) Get(ctx context.Context, url string) ([]byte, http.Header, error) {
	f.mu.Lock()
	e, ok := f.cache[url]
	if !ok {
		e = &fetched{}
		f.cache[url] = e
	}
	f.mu.Unlock()
	e.once.Do(func() {
		e.body, e.hdr, e.err = f.get(ctx, url)
	})
	return e.body, e.hdr, e.err
}

func (f *Fetcher) get(ctx context.Context, url string) ([]byte, http.Header, error) {
	if !strings.HasPrefix(url, "http://") && !strings.HasPrefix(url, "https://") {
		return nil, nil, fmt.Errorf("refusing non-HTTP URL %q", url)
	}
	if err := f.wait(ctx); err != nil {
		return nil, nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, nil, err
	}
	for k, vs := range f.Headers {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", UserAgent)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, resp.Header, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	if f.MaxSize > 0 && resp.ContentLength > f.MaxSize {
		return nil, resp.Header, ErrTooLarge
	}
	if resp.Uncompressed {
		// The transport asked for gzip and decoded it transparently, which
		// drops Content-Encoding. A URL ending ".gz" therefore arrives
		// already decompressed; say so, so the body is dispatched by what
		// it now is rather than by the name it still carries.
		resp.Header.Set("X-Jsift-Decoded", "gzip")
	}
	r := io.Reader(resp.Body)
	if f.MaxSize > 0 {
		r = io.LimitReader(resp.Body, f.MaxSize+1)
	}
	body, err := io.ReadAll(r)
	if err != nil {
		return nil, resp.Header, err
	}
	if f.MaxSize > 0 && int64(len(body)) > f.MaxSize {
		return nil, resp.Header, ErrTooLarge
	}
	return body, resp.Header, nil
}

// Route sends target fetches through an HTTP(S) or SOCKS5 proxy (Burp,
// ZAP, Caido, a SOCKS pivot) and, with insecure, accepts any TLS
// certificate (self-signed staging hosts, an intercepting proxy's CA).
// Verification requests to providers never use either: they keep the
// default transport and full certificate checks.
func (f *Fetcher) Route(proxy string, insecure bool) error {
	if proxy == "" && !insecure {
		return nil
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if proxy != "" {
		u, err := url.Parse(proxy)
		if err != nil || u.Host == "" {
			return fmt.Errorf("--proxy %q: want scheme://host:port (http, https or socks5)", proxy)
		}
		switch u.Scheme {
		case "http", "https", "socks5", "socks5h":
		default:
			return fmt.Errorf("--proxy %q: scheme must be http, https or socks5", proxy)
		}
		tr.Proxy = http.ProxyURL(u)
	}
	if insecure {
		tr.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // asked for with --insecure
	}
	f.Client.Transport = tr
	return nil
}
