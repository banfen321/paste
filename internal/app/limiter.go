package app

import (
	"sync"
	"time"
)

// limiter counts failures per key and locks the key out for a while after too many.
type limiter struct {
	mu     sync.Mutex
	max    int
	window time.Duration
	m      map[string]*attempt
}

type attempt struct {
	n     int
	first time.Time
}

func newLimiter(max int, window time.Duration) *limiter {
	return &limiter{max: max, window: window, m: map[string]*attempt{}}
}

// blocked reports whether key is currently locked out.
func (l *limiter) blocked(key string, now time.Time) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.m[key]
	if a == nil {
		return false
	}
	if now.Sub(a.first) > l.window {
		delete(l.m, key)
		return false
	}
	return a.n >= l.max
}

func (l *limiter) fail(key string, now time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	a := l.m[key]
	if a == nil || now.Sub(a.first) > l.window {
		a = &attempt{first: now}
		l.m[key] = a
	}
	a.n++
	if len(l.m) > 10000 { // bound memory under a spray of random keys
		for k, v := range l.m {
			if now.Sub(v.first) > l.window {
				delete(l.m, k)
			}
		}
	}
}

func (l *limiter) reset(key string) {
	l.mu.Lock()
	delete(l.m, key)
	l.mu.Unlock()
}

// maxUploadsPerUser caps parallel uploads of one user: the quota is checked per upload, so
// unbounded parallelism would let a script overshoot it by (uploads x max file size).
const maxUploadsPerUser = 2

// slots is a per-key counting semaphore that never blocks.
type slots struct {
	mu  sync.Mutex
	max int
	n   map[int64]int
}

func newSlots(max int) *slots { return &slots{max: max, n: map[int64]int{}} }

func (s *slots) acquire(k int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n[k] >= s.max {
		return false
	}
	s.n[k]++
	return true
}

func (s *slots) release(k int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.n[k] <= 1 {
		delete(s.n, k)
		return
	}
	s.n[k]--
}
