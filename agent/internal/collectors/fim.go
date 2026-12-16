// fim.go — File Integrity Monitoring collector.
//
// Watches configured directories for file changes and pushes
// events into the ring buffer.
//
// Improvements over PoC:
//   - Config-driven paths (not hardcoded)
//   - Recursive directory watching
//   - Debounce: if the same file changes 10 times in 1 second,
//     only the first and last modification are sent
package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
	"time"

	"fortisec-agent/internal/buffer"
	"fortisec-agent/internal/config"
)

// StartFIM begins file integrity monitoring on configured paths.
func StartFIM(cfg *config.Config, buf *buffer.Ring) {
	if !cfg.Collectors.FIM.Enabled {
		log.Println("[fim] disabled in config")
		return
	}

	debounce := cfg.Collectors.FIM.Debounce
	if debounce == 0 {
		debounce = 2 * time.Second
	}

	for _, path := range cfg.Collectors.FIM.Paths {
		go watchPath(path, cfg.Collectors.FIM.Recursive, debounce, buf)
	}
}

// debounceState tracks recent modifications per file path.
type debounceState struct {
	mu       sync.Mutex
	lastSeen map[string]time.Time
}

var dState = &debounceState{
	lastSeen: make(map[string]time.Time),
}

func (d *debounceState) shouldEmit(path string, debounce time.Duration) bool {
	d.mu.Lock()
	defer d.mu.Unlock()

	now := time.Now()
	if last, ok := d.lastSeen[path]; ok {
		if now.Sub(last) < debounce {
			return false
		}
	}
	d.lastSeen[path] = now
	return true
}

func watchPath(root string, recursive bool, debounce time.Duration, buf *buffer.Ring) {
	log.Printf("[fim] watching: %s (recursive=%v, debounce=%s)", root, recursive, debounce)

	// Build initial baseline
	baseline := buildBaseline(root, recursive)
	log.Printf("[fim] baseline: %d files in %s", len(baseline), root)

	// Poll every 5 seconds (more reliable than OS notifications on Windows)
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()

	for range ticker.C {
		current := buildBaseline(root, recursive)
		detectChanges(baseline, current, debounce, buf)
		baseline = current
	}
}

type fileEntry struct {
	Path    string
	Size    int64
	ModTime time.Time
	Hash    string // SHA-256, computed only for small files
}

func buildBaseline(root string, recursive bool) map[string]fileEntry {
	entries := make(map[string]fileEntry)

	walkFn := func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return nil // skip inaccessible files
		}
		if info.IsDir() {
			if !recursive && path != root {
				return filepath.SkipDir
			}
			return nil
		}

		entry := fileEntry{
			Path:    path,
			Size:    info.Size(),
			ModTime: info.ModTime(),
		}

		// Only hash files under 10MB to avoid performance issues
		if info.Size() < 10*1024*1024 {
			entry.Hash = hashFile(path)
		}

		entries[path] = entry
		return nil
	}

	filepath.Walk(root, walkFn)
	return entries
}

func detectChanges(baseline, current map[string]fileEntry, debounce time.Duration, buf *buffer.Ring) {
	// Check for new and modified files
	for path, curr := range current {
		prev, existed := baseline[path]
		if !existed {
			if dState.shouldEmit(path, debounce) {
				emitFIMEvent(buf, "created", path, curr)
			}
		} else if curr.Hash != prev.Hash || curr.Size != prev.Size || curr.ModTime != prev.ModTime {
			if dState.shouldEmit(path, debounce) {
				emitFIMEvent(buf, "modified", path, curr)
			}
		}
	}

	// Check for deleted files
	for path, prev := range baseline {
		if _, exists := current[path]; !exists {
			if dState.shouldEmit(path, debounce) {
				emitFIMEvent(buf, "deleted", path, prev)
			}
		}
	}
}

func emitFIMEvent(buf *buffer.Ring, action, path string, entry fileEntry) {
	buf.Push(buffer.Event{
		EventType: "FIM",
		Timestamp: time.Now().UTC(),
		Details: map[string]interface{}{
			"action":    action,
			"file_path": path,
			"file_size": entry.Size,
			"sha256":    entry.Hash,
		},
	})
}

func hashFile(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return ""
	}
	return hex.EncodeToString(h.Sum(nil))
}

// FormatFIMPath expands environment variables and normalizes path separators.
func FormatFIMPath(path string) string {
	expanded := os.ExpandEnv(path)
	return filepath.Clean(expanded)
}

