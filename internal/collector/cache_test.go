package collector

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestInParallelHoldsItsLimit(t *testing.T) {
	var running, most atomic.Int32
	inParallel(50, 4, func(int) {
		n := running.Add(1)
		for {
			m := most.Load()
			if n <= m || most.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(2 * time.Millisecond)
		running.Add(-1)
	})
	if got := most.Load(); got > 4 || got < 2 {
		t.Errorf("at most %d ran at once, want 2 to 4", got)
	}
}

func TestInParallelWithOneRunsInOrder(t *testing.T) {
	var mu sync.Mutex
	var order []int
	inParallel(20, 1, func(i int) {
		mu.Lock()
		order = append(order, i)
		mu.Unlock()
	})
	for i, got := range order {
		if got != i {
			t.Fatalf("ran %v, want 0 to 19 in order", order)
		}
	}
}

func TestOnceCacheReadsEachKeyOnce(t *testing.T) {
	var c onceCache[int]
	var loads atomic.Int32
	inParallel(40, 8, func(i int) {
		v, _ := c.get("key", func() (int, error) {
			loads.Add(1)
			time.Sleep(time.Millisecond)
			return 7, nil
		})
		if v != 7 {
			t.Errorf("got %d, want 7", v)
		}
	})
	if n := loads.Load(); n != 1 {
		t.Errorf("loaded %d times, want once", n)
	}
}
