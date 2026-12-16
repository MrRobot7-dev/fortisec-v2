// FortiSec Agent — main entry point.
//
// Startup sequence:
//   1. Load config from agent.yaml
//   2. Gather host info
//   3. If no API key configured, register with the server
//   4. Start collectors (EventLog, FIM) — push events to ring buffer
//   5. Start flush loop — drain buffer and send batches via HTTPS
//   6. Block until OS signal (Ctrl+C / service stop)
package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"fortisec-agent/internal/auth"
	"fortisec-agent/internal/buffer"
	"fortisec-agent/internal/collectors"
	"fortisec-agent/internal/commands"
	"fortisec-agent/internal/config"
	"fortisec-agent/internal/system"
	"fortisec-agent/internal/transport"
)

func main() {
	configPath := flag.String("config", "configs/agent.yaml", "path to agent config file")
	flag.Parse()

	log.SetFlags(log.LstdFlags | log.Lmsgprefix)
	log.SetPrefix("[fortisec-agent] ")

	// ── 1. Load config ──────────────────────────────────
	cfg, err := config.Load(*configPath)
	if err != nil {
		log.Fatalf("config: %v", err)
	}

	// ── 2. Host info ────────────────────────────────────
	host, err := system.GetHostInfo()
	if err != nil {
		log.Fatalf("host info: %v", err)
	}
	log.Printf("Host: %s (%s) %s", host.Hostname, host.IPAddress, host.OSVersion)

	// ── 3. Register if needed ───────────────────────────
	if cfg.NeedsRegistration() {
		log.Println("Registering with server...")
		client := transport.New(cfg)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		result, err := client.Register(
			ctx,
			host.Hostname, host.IPAddress, host.OSVersion,
			host.MachineIDHash,
		)
		cancel()
		if err != nil {
			log.Fatalf("registration failed: %v", err)
		}

		if result.IsNew {
			log.Printf("Registered (new): agent_id=%s", result.AgentID)
		} else {
			log.Printf(
				"Registered (rebound via machine_id_hash): agent_id=%s",
				result.AgentID,
			)
		}

		// Save API key to config file
		if err := auth.SaveAPIKey(*configPath, result.APIKey); err != nil {
			log.Printf("WARNING: could not save API key to config: %v", err)
			log.Printf("API key (save manually): %s", result.APIKey)
		} else {
			log.Println("API key saved to config file")
		}

		cfg.Agent.APIKey = result.APIKey
	}

	// ── 4. Initialize ring buffer ───────────────────────
	ring := buffer.New(cfg.Buffer.Capacity)
	log.Printf("Ring buffer: capacity=%d", cfg.Buffer.Capacity)

	// ── 5. Start collectors ─────────────────────────────
	procTree := collectors.NewProcessTree()
	collectors.StartEventLog(cfg, ring, procTree)
	collectors.StartFIM(cfg, ring)
	log.Printf("Collectors started (process tree tracking enabled)")

	// ── 6. Start flush loop + heartbeat + command poller ─
	client := transport.New(cfg)
	ctx, cancel := context.WithCancel(context.Background())
	startTime := time.Now()
	go flushLoop(ctx, ring, client, cfg)
	go heartbeatLoop(ctx, ring, client, cfg, startTime)
	go commands.Run(ctx, client, 10*time.Second)

	// ── 7. Wait for shutdown signal ─────────────────────
	log.Println("Agent running — press Ctrl+C to stop")
	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGTERM)
	sig := <-sigCh
	log.Printf("Received %s — shutting down", sig)

	cancel()

	// Final drain: try to send remaining buffered events
	remaining := ring.Drain(cfg.Buffer.Capacity)
	if len(remaining) > 0 {
		log.Printf("Flushing %d remaining events...", len(remaining))
		drainCtx, drainCancel := context.WithTimeout(context.Background(), 10*time.Second)
		if err := client.SendBatch(drainCtx, remaining); err != nil {
			log.Printf("Final flush failed: %v (events lost: %d)", err, len(remaining))
		} else {
			log.Printf("Final flush: %d events sent", len(remaining))
		}
		drainCancel()
	}

	if dropped := ring.Dropped(); dropped > 0 {
		log.Printf("Total events dropped (buffer overflow): %d", dropped)
	}

	log.Println("Agent stopped")
}

// heartbeatLoop periodically sends a liveness signal to the backend.
func heartbeatLoop(ctx context.Context, ring *buffer.Ring, client *transport.Client, cfg *config.Config, startTime time.Time) {
	interval := cfg.Agent.HeartbeatEvery
	if interval <= 0 {
		interval = 60 * time.Second
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			stats := transport.HeartbeatStats{
				BufferDepth:   ring.Len(),
				DroppedEvents: ring.Dropped(),
				UptimeSeconds: int64(time.Since(startTime).Seconds()),
			}
			if err := client.SendHeartbeat(ctx, stats); err != nil {
				log.Printf("[heartbeat] failed: %v", err)
			}
		}
	}
}

// flushLoop periodically drains the buffer and sends batches.
//
// Captive-portal awareness: before each flush we cheaply probe for a
// captive portal. If one is intercepting, we skip the flush attempt
// entirely — events accumulate in the ring buffer until the user logs
// in. This stops the retry budget from being burned on doomed TLS
// handshakes on portal Wi-Fi networks.
func flushLoop(ctx context.Context, ring *buffer.Ring, client *transport.Client, cfg *config.Config) {
	ticker := time.NewTicker(cfg.Buffer.FlushEvery)
	defer ticker.Stop()

	portalState := false // log state transitions, not every tick

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			// Probe captive portal if enabled. Errors are silent —
			// "probe failed" usually means "network truly down", which
			// SendBatch will reach the same conclusion about in a moment.
			probeCtx, probeCancel := context.WithTimeout(ctx, 5*time.Second)
			intercepted, _ := client.CaptivePortalDetected(probeCtx)
			probeCancel()

			if intercepted {
				if !portalState {
					log.Printf("[flush] Captive portal detected — deferring sends; events buffered: %d", ring.Len())
					portalState = true
				}
				continue
			}
			if portalState {
				log.Printf("[flush] Captive portal cleared — resuming sends; events buffered: %d", ring.Len())
				portalState = false
			}

			events := ring.Drain(cfg.Buffer.BatchSize)
			if events == nil {
				continue
			}

			if err := client.SendBatch(ctx, events); err != nil {
				log.Printf("Batch send failed: %v — re-buffering %d events", err, len(events))
				// Re-buffer failed events so they aren't lost
				for _, e := range events {
					ring.Push(e)
				}
			} else {
				log.Printf("Sent batch: %d events (buffered: %d)", len(events), ring.Len())
			}
		}
	}
}

