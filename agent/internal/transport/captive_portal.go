// Package transport — captive portal detection.
//
// College Wi-Fi networks (and many guest networks) require the user
// to authenticate via a portal before HTTPS traffic flows to anywhere
// other than the portal itself. Until the user logs in, the agent's
// TLS handshakes fail with mysterious cert errors and the retry
// budget burns trying to send batches that have no hope of arriving.
//
// The probe here mirrors Microsoft's Network Connectivity Status
// Indicator (NCSI): a tiny HTTP GET that should return the literal
// text "Microsoft NCSI". Anything else (HTML body, redirect, login
// page) means a captive portal is intercepting. We use plain HTTP
// rather than HTTPS so portals — which usually break HTTPS by
// design — produce the unambiguous "wrong body" signal instead of
// a useless TLS error.
//
// Behaviour during a portal-blocked period:
//   * SendBatch is skipped (caller backs off via the returned error).
//   * Heartbeats are skipped.
//   * Events keep accumulating in the ring buffer.
// Once the probe succeeds (user logs in), the next flush drains the
// buffer normally.
package transport

import (
	"context"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	// DefaultCaptivePortalProbeURL is Microsoft's NCSI plain-HTTP probe.
	// Documented in https://learn.microsoft.com/en-us/windows-server/networking/ncsi
	DefaultCaptivePortalProbeURL = "http://www.msftncsi.com/ncsi.txt"

	// DefaultCaptivePortalExpected is the exact body the probe URL
	// returns when there is no portal intercepting traffic.
	DefaultCaptivePortalExpected = "Microsoft NCSI"
)

// CaptivePortalProbe is a stateless probe — call DetectCaptivePortal
// before each batch (cheap, ~50 ms typical) and skip the batch if it
// returns true.
type CaptivePortalProbe struct {
	URL      string
	Expected string
	Timeout  time.Duration

	// Dedicated HTTP client so the probe never reuses connection state
	// with the main transport. Disables redirect following — a portal
	// 302 is the signal we want to detect, not chase.
	client *http.Client
}

// NewCaptivePortalProbe builds a probe with sensible defaults.
func NewCaptivePortalProbe(url, expected string, timeout time.Duration) *CaptivePortalProbe {
	if url == "" {
		url = DefaultCaptivePortalProbeURL
	}
	if expected == "" {
		expected = DefaultCaptivePortalExpected
	}
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	return &CaptivePortalProbe{
		URL:      url,
		Expected: expected,
		Timeout:  timeout,
		client: &http.Client{
			Timeout: timeout,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
	}
}

// Detect returns (true, nil) if a captive portal appears to be
// intercepting traffic. Returns (false, nil) if the probe succeeded
// and the network looks open. Errors (DNS failure, timeout) propagate
// to the caller, which should treat them as "network down, defer".
func (p *CaptivePortalProbe) Detect(ctx context.Context) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, p.URL, nil)
	if err != nil {
		return false, err
	}
	// Set User-Agent identical to Microsoft NCSI so corporate proxies
	// that whitelist NCSI traffic also let our probe through.
	req.Header.Set("User-Agent", "Microsoft NCSI")

	resp, err := p.client.Do(req)
	if err != nil {
		return false, err
	}
	defer resp.Body.Close()

	// A redirect (3xx) is the canonical "portal redirecting you" sign.
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return true, nil
	}
	// Any non-200 (including 511 Network Authentication Required) is
	// also a portal signal.
	if resp.StatusCode != http.StatusOK {
		return true, nil
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024))
	if err != nil {
		return false, err
	}
	if strings.TrimSpace(string(body)) == p.Expected {
		return false, nil
	}
	// Body didn't match — portal is serving its own page.
	return true, nil
}
