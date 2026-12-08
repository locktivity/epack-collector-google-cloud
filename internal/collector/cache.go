package collector

import "sync"

// onceCache holds each key's value, read once however many projects ask for
// it at the same time, such as the IAM policy of a folder above them all.
type onceCache[V any] struct {
	mu      sync.Mutex
	entries map[string]*onceEntry[V]
}

type onceEntry[V any] struct {
	once  sync.Once
	value V
	err   error
}

// get returns the key's value, calling load the first time any caller asks
// for it; later callers wait for that read.
func (c *onceCache[V]) get(key string, load func() (V, error)) (V, error) {
	c.mu.Lock()
	if c.entries == nil {
		c.entries = map[string]*onceEntry[V]{}
	}
	e, ok := c.entries[key]
	if !ok {
		e = &onceEntry[V]{}
		c.entries[key] = e
	}
	c.mu.Unlock()
	e.once.Do(func() { e.value, e.err = load() })
	return e.value, e.err
}

// put sets the key's value, as a test does in place of a read.
func (c *onceCache[V]) put(key string, value V, err error) {
	_, _ = c.get(key, func() (V, error) { return value, err })
}

// inParallel runs fn for each index below n, at most limit at a time, and
// waits for all of them. It starts them in index order and waits for a free
// place before starting the next, so with a limit of 1 they run one after
// another, in order, and the run's calls come in the same order every time.
func inParallel(n, limit int, fn func(i int)) {
	places := make(chan struct{}, max(limit, 1))
	var wg sync.WaitGroup
	for i := range n {
		places <- struct{}{}
		wg.Go(func() {
			defer func() { <-places }()
			fn(i)
		})
	}
	wg.Wait()
}

// eachProject runs fn for each project the service account could read, at
// most limit at a time.
func eachProject(reads []projectRead, limit int, fn func(i int, r projectRead)) {
	var readable []int
	for i, r := range reads {
		if r.ok() {
			readable = append(readable, i)
		}
	}
	inParallel(len(readable), limit, func(k int) {
		i := readable[k]
		fn(i, reads[i])
	})
}
