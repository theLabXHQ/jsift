package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/theLabXHQ/jsift/core/detect"
	"github.com/theLabXHQ/jsift/core/finding"
)

func redactFor(detector string) [2]int {
	if d := detect.ByID(detector); d != nil {
		return d.Redact
	}
	return [2]int{3, 3}
}

// Redacted returns copies of findings whose Secret shows only its ends.
// Used for anything sent off the machine when --redact asks for it.
func Redacted(fs []finding.Finding) []finding.Finding {
	out := make([]finding.Finding, len(fs))
	for i, f := range fs {
		if f.Value != "" {
			f.Secret = finding.Redact(f.Value, redactFor(f.Detector))
		}
		if f.Snippet != "" && f.Value != "" {
			f.Snippet = strings.ReplaceAll(f.Snippet, f.Value, f.Secret)
		}
		out[i] = f
	}
	return out
}

// Webhook posts new and resolved findings to a URL: generic JSON, or the
// Slack / Discord message shape. redact sends only the ends of each
// secret; without it the value goes to the URL whole, which is what the
// report shows and what the caller is warned about.
func Webhook(ctx context.Context, url, format string, newF, resolved []finding.Finding, redact bool) error {
	if len(newF) == 0 && len(resolved) == 0 {
		return nil
	}
	if redact {
		newF, resolved = Redacted(newF), Redacted(resolved)
	}
	var payload any
	switch format {
	case "slack":
		payload = map[string]string{"text": messageText(newF, resolved, 3500)}
	case "discord":
		payload = map[string]string{"content": messageText(newF, resolved, 1900)}
	case "", "json":
		payload = map[string]any{"tool": "jsift", "version": Version, "new": newF, "resolved": resolved}
	default:
		return fmt.Errorf("unknown webhook format %q (json, slack, discord)", format)
	}
	b, _ := json.Marshal(payload)
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", UserAgent)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("webhook: HTTP %d", resp.StatusCode)
	}
	return nil
}

func messageText(newF, resolved []finding.Finding, max int) string {
	var b strings.Builder
	if len(newF) > 0 {
		fmt.Fprintf(&b, "jsift: %d new finding(s)\n", len(newF))
		for _, f := range newF {
			fmt.Fprintf(&b, "• [%s] %s %s — %s\n", strings.ToUpper(f.Severity), f.Name, f.Secret, f.Location.Source)
		}
	}
	if len(resolved) > 0 {
		fmt.Fprintf(&b, "jsift: %d resolved\n", len(resolved))
		for _, f := range resolved {
			fmt.Fprintf(&b, "• %s %s\n", f.Name, f.Secret)
		}
	}
	s := b.String()
	if len(s) > max {
		s = s[:max] + "\n…"
	}
	return s
}
