package security

import (
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/LuckyTheGre8/IncidentIQ/backend/internal/platform/httpserver"
	"golang.org/x/time/rate"
)

const (
	defaultMaxEntries = 10000
	defaultEntryTTL   = 5 * time.Minute
)

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

// RateLimiter enforces per-key token-bucket rate limits with bounded memory usage.
type RateLimiter struct {
	rps        rate.Limit
	burst      int
	maxEntries int
	entryTTL   time.Duration
	now        func() time.Time

	mu      sync.Mutex
	entries map[string]*limiterEntry
}

// NewRateLimiter creates a bounded per-client token-bucket rate limiter.
func NewRateLimiter(rps float64, burst int) *RateLimiter {
	if rps <= 0 {
		rps = 10
	}
	if burst < 1 {
		burst = 1
	}
	return &RateLimiter{
		rps:        rate.Limit(rps),
		burst:      burst,
		maxEntries: defaultMaxEntries,
		entryTTL:   defaultEntryTTL,
		now:        func() time.Time { return time.Now().UTC() },
		entries:    make(map[string]*limiterEntry),
	}
}

// Allow consumes one token for key and reports whether the request is permitted.
func (rl *RateLimiter) Allow(key string) bool {
	if key == "" {
		key = "unknown"
	}
	now := rl.now()

	rl.mu.Lock()
	defer rl.mu.Unlock()

	if len(rl.entries) >= rl.maxEntries {
		rl.evictLocked(now)
	}

	entry, exists := rl.entries[key]
	if !exists {
		if len(rl.entries) >= rl.maxEntries {
			// Still at capacity after TTL eviction: drop one oldest entry.
			rl.evictOldestLocked()
		}
		entry = &limiterEntry{
			limiter:  rate.NewLimiter(rl.rps, rl.burst),
			lastSeen: now,
		}
		rl.entries[key] = entry
	} else {
		entry.lastSeen = now
	}

	return entry.limiter.AllowN(now, 1)
}

func (rl *RateLimiter) evictLocked(now time.Time) {
	cutoff := now.Add(-rl.entryTTL)
	for k, e := range rl.entries {
		if e.lastSeen.Before(cutoff) {
			delete(rl.entries, k)
		}
	}
}

func (rl *RateLimiter) evictOldestLocked() {
	var oldestKey string
	var oldestTime time.Time
	first := true
	for k, e := range rl.entries {
		if first || e.lastSeen.Before(oldestTime) {
			oldestKey = k
			oldestTime = e.lastSeen
			first = false
		}
	}
	if !first {
		delete(rl.entries, oldestKey)
	}
}

// Middleware rate limits requests by remote client IP and returns 429 on excess load.
func (rl *RateLimiter) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !rl.Allow(remoteIPKey(r.RemoteAddr)) {
			w.Header().Set("Retry-After", "1")
			httpserver.WriteError(w, r, http.StatusTooManyRequests, httpserver.CodeRateLimited, "rate limit exceeded")
			return
		}
		next.ServeHTTP(w, r)
	})
}

func remoteIPKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}
