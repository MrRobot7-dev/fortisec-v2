// Package transport provides a resilient HTTPS client for sending
// event batches to the FortiSec backend.
//
// Key features:
//   - Exponential backoff retry (1s, 2s, 4s, 8s, 16s, 30s cap)
//   - Batch sending via POST /api/v1/events/ingest/batch
//   - TLS with optional cert verification skip (dev only)
//   - API key header injection
//   - Non-blocking: caller drains the ring buffer and hands off batches
package transport

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"time"

	"fortisec-agent/internal/buffer"
	"fortisec-agent/internal/config"
)

const maxRetryDelay = 30 * time.Second

// Client sends event batches to the backend.
type Client struct {
	httpClient  *http.Client
	ingestURL   string
	apiKey      string
	maxRetries  int
	portalProbe *CaptivePortalProbe // nil when probing disabled
}

// New creates a transport client from config.
func New(cfg *config.Config) *Client {
	tlsCfg := &tls.Config{
		InsecureSkipVerify: cfg.Server.TLSSkipVerify,
	}

	// Append the operator-supplied CA bundle to the system trust store
	// so corporate / college TLS-interception proxies validate cleanly
	// without disabling cert verification altogether.
	if path := cfg.Server.TLSCaCertPath; path != "" {
		if pool, err := loadCAPool(path); err != nil {
			log.Printf("[transport] WARN: tls_ca_cert_path=%s could not be loaded: %v", path, err)
		} else {
			tlsCfg.RootCAs = pool
			log.Printf("[transport] loaded additional CA bundle from %s", path)
		}
	}

	var probe *CaptivePortalProbe
	if cfg.Server.CaptivePortalProbeEnabled {
		probe = NewCaptivePortalProbe(cfg.Server.CaptivePortalProbeURL, "", 0)
	}

	return &Client{
		httpClient: &http.Client{
			Timeout: cfg.Server.Timeout,
			Transport: &http.Transport{
				TLSClientConfig:     tlsCfg,
				MaxIdleConns:        10,
				MaxIdleConnsPerHost: 10,
				IdleConnTimeout:     90 * time.Second,
			},
		},
		ingestURL:   cfg.Server.URL + "/api/v1/events/ingest/batch",
		apiKey:      cfg.Agent.APIKey,
		maxRetries:  5,
		portalProbe: probe,
	}
}

// loadCAPool reads a PEM bundle, appends every cert to a clone of the
// system root pool, and returns the combined pool.
func loadCAPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	pool, err := x509.SystemCertPool()
	if err != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("no PEM certificates found in %s", path)
	}
	return pool, nil
}

// CaptivePortalDetected runs the configured probe once. Returns
// (false, nil) when no probe is configured (no-op success).
func (c *Client) CaptivePortalDetected(ctx context.Context) (bool, error) {
	if c.portalProbe == nil {
		return false, nil
	}
	return c.portalProbe.Detect(ctx)
}

// batchPayload matches backend's EventBatchIngest schema.
type batchPayload struct {
	Events []buffer.Event `json:"events"`
}

// SendBatch posts a batch of events to the backend with retry.
// Returns nil on success or the last error after all retries exhausted.
func (c *Client) SendBatch(ctx context.Context, events []buffer.Event) error {
	payload := batchPayload{Events: events}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("marshal batch: %w", err)
	}

	delay := 1 * time.Second

	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			log.Printf("[transport] retry %d/%d in %s", attempt, c.maxRetries, delay)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(delay):
			}
			delay *= 2
			if delay > maxRetryDelay {
				delay = maxRetryDelay
			}
		}

		err = c.doPost(ctx, body)
		if err == nil {
			return nil
		}
		log.Printf("[transport] attempt %d failed: %v", attempt+1, err)
	}

	return fmt.Errorf("all %d retries exhausted: %w", c.maxRetries, err)
}

func (c *Client) doPost(ctx context.Context, body []byte) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.ingestURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Key", c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("http request: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body) // drain body for connection reuse

	if resp.StatusCode == http.StatusAccepted || resp.StatusCode == http.StatusOK {
		return nil
	}

	// 4xx errors are not retryable (bad data, auth failure)
	if resp.StatusCode >= 400 && resp.StatusCode < 500 {
		return fmt.Errorf("server rejected batch: HTTP %d (not retryable)", resp.StatusCode)
	}

	// 5xx and other errors are retryable
	return fmt.Errorf("server error: HTTP %d", resp.StatusCode)
}

// Command is a control instruction received from the backend.
type Command struct {
	ID          string                 `json:"id"`
	AgentID     string                 `json:"agent_id"`
	CommandType string                 `json:"command_type"`
	Parameters  map[string]interface{} `json:"parameters"`
	Status      string                 `json:"status"`
	CreatedAt   string                 `json:"created_at"`
}

// AckPayload is sent back to the backend after a command runs.
type AckPayload struct {
	Status string                 `json:"status"`  // "executed" | "failed"
	Result map[string]interface{} `json:"result"`
}

// PollCommands fetches any pending commands for this agent.
// Server atomically marks them 'sent' so we don't get duplicates.
func (c *Client) PollCommands(ctx context.Context) ([]Command, error) {
	pollURL := c.ingestURL[:len(c.ingestURL)-len("/events/ingest/batch")] + "/commands/poll"

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, pollURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-Agent-Key", c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("poll request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("poll rejected: HTTP %d", resp.StatusCode)
	}

	var cmds []Command
	if err := json.NewDecoder(resp.Body).Decode(&cmds); err != nil {
		return nil, fmt.Errorf("decode poll response: %w", err)
	}
	return cmds, nil
}

// AckCommand reports the outcome of a command back to the backend.
func (c *Client) AckCommand(ctx context.Context, commandID string, ack AckPayload) error {
	body, err := json.Marshal(ack)
	if err != nil {
		return err
	}

	ackURL := c.ingestURL[:len(c.ingestURL)-len("/events/ingest/batch")] +
		"/commands/" + commandID + "/ack"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ackURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Key", c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("ack request: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ack rejected: HTTP %d", resp.StatusCode)
	}
	return nil
}

// HeartbeatStats is the runtime snapshot sent with each heartbeat.
type HeartbeatStats struct {
	BufferDepth   int   `json:"buffer_depth"`
	DroppedEvents int64 `json:"dropped_events"`
	UptimeSeconds int64 `json:"uptime_seconds"`
}

// SendHeartbeat posts a liveness signal to the backend.
// No retry — if it fails, the next tick will try again.
func (c *Client) SendHeartbeat(ctx context.Context, stats HeartbeatStats) error {
	body, err := json.Marshal(stats)
	if err != nil {
		return err
	}

	// Derive heartbeat URL from ingestURL (ingestURL is /api/v1/events/ingest/batch)
	hbURL := c.ingestURL[:len(c.ingestURL)-len("/events/ingest/batch")] + "/agents/heartbeat"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, hbURL, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Agent-Key", c.apiKey)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("heartbeat request: %w", err)
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("heartbeat rejected: HTTP %d", resp.StatusCode)
	}
	return nil
}

// RegisterResult is what Register returns. IsNew is false when the
// backend recognised the machine_id_hash and rebound to an existing
// agent row (post-reimage path).
type RegisterResult struct {
	AgentID string
	APIKey  string
	IsNew   bool
}

// Register calls POST /api/v1/agents/register and returns the API key.
// One-time operation during initial agent setup, OR after a Deep-Freeze
// reimage wipes the local config: the backend will rebind to the
// existing agent row via machine_id_hash and return a fresh key.
func (c *Client) Register(
	ctx context.Context,
	hostname, ip, osVersion, machineIDHash string,
) (*RegisterResult, error) {
	payload := map[string]string{
		"hostname":        hostname,
		"ip_address":      ip,
		"os_version":      osVersion,
		"agent_version":   "2.0.0",
		"machine_id_hash": machineIDHash,
	}
	body, _ := json.Marshal(payload)

	registerURL := c.ingestURL[:len(c.ingestURL)-len("/events/ingest/batch")] + "/agents/register"

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, registerURL, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("register request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusCreated {
		respBody, _ := io.ReadAll(resp.Body)
		return nil, fmt.Errorf("register failed: HTTP %d: %s", resp.StatusCode, respBody)
	}

	var result struct {
		AgentID string `json:"agent_id"`
		APIKey  string `json:"api_key"`
		IsNew   bool   `json:"is_new"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return nil, fmt.Errorf("decode register response: %w", err)
	}

	return &RegisterResult{
		AgentID: result.AgentID,
		APIKey:  result.APIKey,
		IsNew:   result.IsNew,
	}, nil
}
