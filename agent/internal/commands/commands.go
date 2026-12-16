// Package commands handles control instructions received from the backend.
//
// Flow per command:
//   1. Poller goroutine fetches pending commands from /agents/poll-commands
//   2. Dispatches each to the appropriate handler by CommandType
//   3. Acks the backend with status (executed | failed) and a result map
//
// Handlers are platform-aware: kill/quarantine work on Windows;
// they degrade to "failed: not supported" on other OSes (for unit tests).
package commands

import (
	"context"
	"fmt"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"fortisec-agent/internal/transport"
)

// QuarantineDir is where files end up when quarantined. Lazy-created on first hit.
const QuarantineDir = `C:\ProgramData\FortiSec\Quarantine`

// Run is the public entry point — start the polling loop.
// Blocks until ctx is cancelled.
func Run(ctx context.Context, client *transport.Client, pollEvery time.Duration) {
	if pollEvery <= 0 {
		pollEvery = 10 * time.Second
	}
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()

	log.Printf("[commands] poller started (every %s)", pollEvery)

	for {
		select {
		case <-ctx.Done():
			log.Println("[commands] poller stopped")
			return
		case <-ticker.C:
			cmds, err := client.PollCommands(ctx)
			if err != nil {
				// Don't spam the log on transient errors
				log.Printf("[commands] poll failed: %v", err)
				continue
			}
			for _, cmd := range cmds {
				go execute(ctx, client, cmd)
			}
		}
	}
}

// execute runs a single command and acks the result.
func execute(ctx context.Context, client *transport.Client, cmd transport.Command) {
	log.Printf("[commands] executing %s (id=%s)", cmd.CommandType, cmd.ID)

	var ack transport.AckPayload
	switch cmd.CommandType {
	case "ping":
		ack = handlePing(cmd)
	case "kill_process":
		ack = handleKillProcess(cmd)
	case "quarantine_file":
		ack = handleQuarantineFile(cmd)
	default:
		ack = transport.AckPayload{
			Status: "failed",
			Result: map[string]interface{}{"error": "unsupported command type: " + cmd.CommandType},
		}
	}

	ackCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	if err := client.AckCommand(ackCtx, cmd.ID, ack); err != nil {
		log.Printf("[commands] ack failed for %s: %v", cmd.ID, err)
		return
	}
	log.Printf("[commands] %s -> %s", cmd.ID, ack.Status)
}


// ── Handlers ─────────────────────────────────────────────────

func handlePing(_ transport.Command) transport.AckPayload {
	return transport.AckPayload{
		Status: "executed",
		Result: map[string]interface{}{
			"message":  "pong",
			"hostname": hostname(),
			"os":       runtime.GOOS,
			"time":     time.Now().UTC().Format(time.RFC3339),
		},
	}
}

func handleKillProcess(cmd transport.Command) transport.AckPayload {
	pid, err := extractPID(cmd.Parameters)
	if err != nil {
		return failed(err.Error())
	}

	if runtime.GOOS != "windows" {
		return failed("kill_process is Windows-only")
	}

	out, err := exec.Command("taskkill", "/PID", strconv.Itoa(pid), "/F").CombinedOutput()
	if err != nil {
		return failed(fmt.Sprintf("taskkill failed: %v (output: %s)", err, strings.TrimSpace(string(out))))
	}

	return transport.AckPayload{
		Status: "executed",
		Result: map[string]interface{}{
			"pid":     pid,
			"output":  strings.TrimSpace(string(out)),
			"message": fmt.Sprintf("Process %d terminated", pid),
		},
	}
}

func handleQuarantineFile(cmd transport.Command) transport.AckPayload {
	rawPath, _ := cmd.Parameters["file_path"].(string)
	if rawPath == "" {
		return failed("file_path parameter is required")
	}

	// Refuse paths outside drive letters as a basic guard
	if !filepath.IsAbs(rawPath) {
		return failed("file_path must be absolute")
	}

	info, err := os.Stat(rawPath)
	if err != nil {
		return failed(fmt.Sprintf("stat failed: %v", err))
	}
	if info.IsDir() {
		return failed("file_path must point to a file, not a directory")
	}

	if err := os.MkdirAll(QuarantineDir, 0700); err != nil {
		return failed(fmt.Sprintf("create quarantine dir: %v", err))
	}

	// Quarantine name: timestamp + original filename
	name := fmt.Sprintf("%d_%s.qfile",
		time.Now().UTC().Unix(),
		filepath.Base(rawPath))
	dest := filepath.Join(QuarantineDir, name)

	// Move (rename within same volume) or copy+delete across volumes
	if err := os.Rename(rawPath, dest); err != nil {
		// Cross-volume: fall back to read+write+delete
		data, rerr := os.ReadFile(rawPath)
		if rerr != nil {
			return failed(fmt.Sprintf("read source: %v", rerr))
		}
		if werr := os.WriteFile(dest, data, 0600); werr != nil {
			return failed(fmt.Sprintf("write quarantine: %v", werr))
		}
		if derr := os.Remove(rawPath); derr != nil {
			return failed(fmt.Sprintf("delete source: %v", derr))
		}
	}

	return transport.AckPayload{
		Status: "executed",
		Result: map[string]interface{}{
			"original_path":   rawPath,
			"quarantine_path": dest,
			"size_bytes":      info.Size(),
			"message":         "File moved to quarantine",
		},
	}
}


// ── Helpers ──────────────────────────────────────────────────

func failed(msg string) transport.AckPayload {
	return transport.AckPayload{
		Status: "failed",
		Result: map[string]interface{}{"error": msg},
	}
}

// extractPID accepts either a hex string ("0x1234") or decimal int.
// The agent stores Windows PIDs as hex strings; UI may issue decimal.
func extractPID(params map[string]interface{}) (int, error) {
	if v, ok := params["pid_decimal"]; ok {
		switch n := v.(type) {
		case float64:
			return int(n), nil
		case int:
			return n, nil
		}
	}
	if v, ok := params["pid"].(string); ok {
		v = strings.TrimSpace(v)
		if strings.HasPrefix(strings.ToLower(v), "0x") {
			n, err := strconv.ParseInt(v[2:], 16, 32)
			if err != nil {
				return 0, fmt.Errorf("invalid hex pid: %s", v)
			}
			return int(n), nil
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			return 0, fmt.Errorf("invalid pid: %s", v)
		}
		return n, nil
	}
	return 0, fmt.Errorf("no pid or pid_decimal in parameters")
}

func hostname() string {
	if h, err := os.Hostname(); err == nil {
		return h
	}
	return "unknown"
}
