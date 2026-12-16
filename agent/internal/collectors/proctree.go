// Package collectors — proctree.go
//
// In-memory process ancestry cache. Tracks parent→child relationships
// from Event 4688 (process creation) so that each event sent to the
// backend can be enriched with its full ancestry chain.
//
// Design:
//   - Fixed-size LRU-ish map (evicts oldest entries when full)
//   - Mutex-protected for concurrent access from eventlog goroutines
//   - Ancestry lookup walks parent pointers up to a configurable depth
//   - No Windows-specific APIs — pure Go, works on any platform for testing
package collectors

import (
	"sync"
	"time"
)

const (
	// Maximum number of processes tracked. ~10K is plenty for a single endpoint.
	maxProcesses = 10000
	// Maximum ancestry depth to prevent infinite loops on circular refs.
	maxAncestryDepth = 12
)

// ProcessInfo stores metadata about a single process.
type ProcessInfo struct {
	PID       string // hex PID from Windows, e.g. "0x1234"
	ParentPID string
	Name      string // full path, e.g. "C:\Windows\System32\cmd.exe"
	CmdLine   string
	User      string
	CreatedAt time.Time
}

// AncestorEntry is one link in the ancestry chain returned to the backend.
type AncestorEntry struct {
	PID  string `json:"pid"`
	Name string `json:"name"`
}

// ProcessTree is a thread-safe in-memory process cache.
type ProcessTree struct {
	mu        sync.RWMutex
	processes map[string]*ProcessInfo // keyed by PID
	order     []string               // insertion order for eviction
}

// NewProcessTree creates an empty process tree.
func NewProcessTree() *ProcessTree {
	return &ProcessTree{
		processes: make(map[string]*ProcessInfo, maxProcesses),
		order:     make([]string, 0, maxProcesses),
	}
}

// Record adds or updates a process in the cache.
// Called when a 4688 event is observed.
func (pt *ProcessTree) Record(info ProcessInfo) {
	if info.PID == "" {
		return
	}

	pt.mu.Lock()
	defer pt.mu.Unlock()

	// Evict oldest if at capacity
	for len(pt.processes) >= maxProcesses && len(pt.order) > 0 {
		oldest := pt.order[0]
		pt.order = pt.order[1:]
		delete(pt.processes, oldest)
	}

	pt.processes[info.PID] = &info
	pt.order = append(pt.order, info.PID)
}

// Ancestry returns the chain of parent processes for a given PID,
// from immediate parent up to the root (or maxAncestryDepth).
// Returns nil if the PID is unknown.
func (pt *ProcessTree) Ancestry(pid string) []AncestorEntry {
	pt.mu.RLock()
	defer pt.mu.RUnlock()

	proc, ok := pt.processes[pid]
	if !ok {
		return nil
	}

	var chain []AncestorEntry
	visited := make(map[string]bool)
	currentPID := proc.ParentPID

	for i := 0; i < maxAncestryDepth; i++ {
		if currentPID == "" || currentPID == "0x0" || visited[currentPID] {
			break
		}
		visited[currentPID] = true

		parent, ok := pt.processes[currentPID]
		if !ok {
			// Parent exited before we saw it — record what we know
			chain = append(chain, AncestorEntry{PID: currentPID, Name: "(unknown)"})
			break
		}

		chain = append(chain, AncestorEntry{PID: parent.PID, Name: parent.Name})
		currentPID = parent.ParentPID
	}

	return chain
}

// Len returns the number of tracked processes.
func (pt *ProcessTree) Len() int {
	pt.mu.RLock()
	defer pt.mu.RUnlock()
	return len(pt.processes)
}
