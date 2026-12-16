package buffer

import (
	"sync"
	"testing"
	"time"
)

func TestPushAndDrain(t *testing.T) {
	r := New(5)

	for i := 0; i < 3; i++ {
		r.Push(Event{EventType: "test", Timestamp: time.Now(), Details: map[string]interface{}{"i": i}})
	}

	if r.Len() != 3 {
		t.Fatalf("expected len 3, got %d", r.Len())
	}

	items := r.Drain(2)
	if len(items) != 2 {
		t.Fatalf("expected 2 drained, got %d", len(items))
	}
	if r.Len() != 1 {
		t.Fatalf("expected len 1 after drain, got %d", r.Len())
	}
}

func TestOverflow(t *testing.T) {
	r := New(3)

	for i := 0; i < 5; i++ {
		r.Push(Event{EventType: "test", Details: map[string]interface{}{"i": i}})
	}

	if r.Len() != 3 {
		t.Fatalf("expected len 3, got %d", r.Len())
	}
	if r.Dropped() != 2 {
		t.Fatalf("expected 2 dropped, got %d", r.Dropped())
	}

	// Should get items 2,3,4 (oldest 0,1 were overwritten)
	items := r.Drain(3)
	if len(items) != 3 {
		t.Fatalf("expected 3 items, got %d", len(items))
	}
	if items[0].Details["i"] != 2 {
		t.Fatalf("expected first item i=2, got %v", items[0].Details["i"])
	}
}

func TestDrainEmpty(t *testing.T) {
	r := New(5)
	items := r.Drain(10)
	if items != nil {
		t.Fatalf("expected nil from empty drain, got %v", items)
	}
}

func TestConcurrentAccess(t *testing.T) {
	r := New(100)
	var wg sync.WaitGroup

	// 10 goroutines pushing concurrently
	for g := 0; g < 10; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 50; i++ {
				r.Push(Event{EventType: "test"})
			}
		}()
	}

	// 5 goroutines draining concurrently
	for g := 0; g < 5; g++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := 0; i < 20; i++ {
				r.Drain(5)
			}
		}()
	}

	wg.Wait()
	// No panic = pass. Just verify Len doesn't return negative.
	if r.Len() < 0 {
		t.Fatalf("negative length: %d", r.Len())
	}
}
