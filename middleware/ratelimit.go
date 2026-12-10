package middleware

import (
	"armed/utils"
	"net/http"
	"sync"
	"time"
)

type rateBucket struct {
	tokens     int
	lastRefill time.Time
}

// RateLimiter provides a thread-safe per-IP token-bucket rate limiter
type RateLimiter struct {
	mu       sync.Mutex
	buckets  map[string]*rateBucket
	limit    int
	interval time.Duration
}

// NewRateLimiter creates a limiter allowing `limit` requests per `interval` per IP
func NewRateLimiter(limit int, interval time.Duration) *RateLimiter {
	rl := &RateLimiter{
		buckets:  make(map[string]*rateBucket),
		limit:    limit,
		interval: interval,
	}
	go func() {
		ticker := time.NewTicker(interval * 2)
		defer ticker.Stop()
		for range ticker.C {
			now := time.Now()
			rl.mu.Lock()
			for ip, b := range rl.buckets {
				if now.Sub(b.lastRefill) >= rl.interval*2 {
					delete(rl.buckets, ip)
				}
			}
			rl.mu.Unlock()
		}
	}()
	return rl
}

// Limit wraps an http.HandlerFunc with IP-based rate limiting
func (rl *RateLimiter) Limit(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := utils.GetClientIP(r)
		now := time.Now()

		rl.mu.Lock()
		b, exists := rl.buckets[ip]
		if !exists || now.Sub(b.lastRefill) >= rl.interval {
			rl.buckets[ip] = &rateBucket{tokens: rl.limit - 1, lastRefill: now}
			rl.mu.Unlock()
			next(w, r)
			return
		}

		if b.tokens <= 0 {
			rl.mu.Unlock()
			w.Header().Set("Retry-After", "60")
			writeJSONError(w, http.StatusTooManyRequests, "Too many requests. Please try again later.")
			return
		}

		b.tokens--
		rl.mu.Unlock()
		next(w, r)
	}
}

