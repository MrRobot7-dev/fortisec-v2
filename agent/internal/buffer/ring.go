// Package buffer provides a thread-safe, bounded ring buffer for events.
//
// Design:
//   - Fixed capacity set at creation (from config)
//   - Push overwrites oldest if full (never blocks, never drops silently)
//   - Drain returns up to N items and removes them from the buffer
//   - All operations are mutex-protected for concurrent collector goroutines
//
// This is the core resilience mechanism: if the server is unreachable,
// events accumulate here instead of being lost.
package buffer

import (
	"sync"
	"time"
)

// Event is the unit of telemetry flowing through the agent.
// Collectors produce these, the buffer stores them, transport sends them.
type Event struct {
	EventType string            `json:"event_type"`
	Timestamp time.Time         `json:"timestamp"`
	Details   map[string]interface{} `json:"event_details"`
}

// Ring is a bounded, thread-safe ring buffer.
type Ring struct {
	mu       sync.Mutex
	items    []Event
	capacity int
	head     int // next write position
	count    int // current number of items
	dropped  int64 // total events dropped due to overflow
}

// New creates a ring buffer with the given capacity.
func New(capacity int) *Ring {
	if capacity < 1 {
		capacity = 1000
	}
	return &Ring{
		items:    make([]Event, capacity),
		capacity: capacity,
	}
}

// Push adds an event to the buffer.
// If the buffer is full, the oldest event is overwritten.
func (r *Ring) Push(e Event) {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.count == r.capacity {
		// Overwriting oldest — advance tail implicitly
		r.dropped++
	}

	r.items[r.head] = e
	r.head = (r.head + 1) % r.capacity

	if r.count < r.capacity {
		r.count++
	}
}

// Drain removes and returns up to n events from the buffer (oldest first).
// Returns nil if the buffer is empty.
func (r *Ring) Drain(n int) []Event {
	r.mu.Lock()
	defer r.mu.Unlock()

	if r.count == 0 {
		return nil
	}

	if n > r.count {
		n = r.count
	}

	out := make([]Event, n)
	// tail = oldest item position
	tail := (r.head - r.count + r.capacity) % r.capacity

	for i := 0; i < n; i++ {
		out[i] = r.items[tail]
		tail = (tail + 1) % r.capacity
	}
	r.count -= n

	return out
}

// Len returns the current number of items in the buffer.
func (r *Ring) Len() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.count
}

// Dropped returns the total number of events dropped due to overflow.
func (r *Ring) Dropped() int64 {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.dropped
}
