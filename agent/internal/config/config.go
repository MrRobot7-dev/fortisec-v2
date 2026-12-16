// Package config loads agent configuration from a YAML file.
// Every other internal package imports config — this is the foundation.
package config

import (
	"fmt"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config holds all agent configuration.
type Config struct {
	Server    ServerConfig    `yaml:"server"`
	Agent     AgentConfig     `yaml:"agent"`
	Buffer    BufferConfig    `yaml:"buffer"`
	Collectors CollectorConfig `yaml:"collectors"`
}

type ServerConfig struct {
	URL           string        `yaml:"url"`
	TLSSkipVerify bool          `yaml:"tls_skip_verify"`
	// TLSCaCertPath is an optional path to a PEM-encoded CA bundle. When
	// set, the certificates therein are appended to the system trust
	// store before TLS validation. Required when an enterprise / college
	// network performs HTTPS interception with its own CA — drop the
	// proxy's root cert into this file and TLS validation succeeds
	// without `tls_skip_verify`.
	TLSCaCertPath string `yaml:"tls_ca_cert_path"`
	Timeout       time.Duration `yaml:"timeout"`

	// CaptivePortalProbeEnabled flips the pre-flight network check on
	// or off. Recommended on for laptop / Wi-Fi endpoints, off for
	// always-wired lab machines where the probe is dead weight.
	CaptivePortalProbeEnabled bool `yaml:"captive_portal_probe_enabled"`
	// CaptivePortalProbeURL defaults to msftncsi.com/ncsi.txt when empty.
	CaptivePortalProbeURL string `yaml:"captive_portal_probe_url"`
}

type AgentConfig struct {
	APIKey         string        `yaml:"api_key"`
	HeartbeatEvery time.Duration `yaml:"heartbeat_every"`
	Version        string        `yaml:"version"`
}

type BufferConfig struct {
	Capacity    int           `yaml:"capacity"`
	FlushEvery  time.Duration `yaml:"flush_every"`
	BatchSize   int           `yaml:"batch_size"`
}

type CollectorConfig struct {
	EventLog EventLogConfig `yaml:"eventlog"`
	FIM      FIMConfig      `yaml:"fim"`
}

type EventLogConfig struct {
	Enabled  bool     `yaml:"enabled"`
	Channels []string `yaml:"channels"`
	EventIDs []int    `yaml:"event_ids"`
}

type FIMConfig struct {
	Enabled   bool          `yaml:"enabled"`
	Paths     []string      `yaml:"paths"`
	Recursive bool          `yaml:"recursive"`
	Debounce  time.Duration `yaml:"debounce"`
}

// Load reads a YAML config file and returns a Config.
// The config is parsed but API key may be empty (registration needed).
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	cfg := &Config{
		// Defaults
		Server: ServerConfig{
			URL:     "http://localhost:8000",
			Timeout: 10 * time.Second,
		},
		Agent: AgentConfig{
			HeartbeatEvery: 60 * time.Second,
			Version:        "2.0.0",
		},
		Buffer: BufferConfig{
			Capacity:   5000,
			FlushEvery: 10 * time.Second,
			BatchSize:  20,
		},
	}

	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("parse config: %w", err)
	}

	if err := cfg.validate(); err != nil {
		return nil, err
	}

	return cfg, nil
}

// NeedsRegistration returns true if the API key is not configured.
func (c *Config) NeedsRegistration() bool {
	return c.Agent.APIKey == ""
}

func (c *Config) validate() error {
	if c.Server.URL == "" {
		return fmt.Errorf("server.url is required")
	}
	if c.Buffer.Capacity < 1 {
		return fmt.Errorf("buffer.capacity must be >= 1")
	}
	if c.Buffer.BatchSize < 1 {
		return fmt.Errorf("buffer.batch_size must be >= 1")
	}
	return nil
}
