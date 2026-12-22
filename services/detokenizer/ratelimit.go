package main

import (
	"sync"
	"time"
)

// RateLimiter is a token bucket per principal: burst = perMinute, refilled continuously.
type RateLimiter struct {
	mu        sync.Mutex
	perMinute float64
	buckets   map[string]*bucket
	lastSweep time.Time
	now       func() time.Time
}

type bucket struct {
	tokens float64
	last   time.Time
}

func NewRateLimiter(perMinute int) *RateLimiter {
	return &RateLimiter{perMinute: float64(perMinute), buckets: map[string]*bucket{}, now: time.Now}
}

func (l *RateLimiter) Allow(principal string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if now.Sub(l.lastSweep) >= time.Minute { // a bucket idle for a minute is full again: forget it
		l.lastSweep = now
		for k, b := range l.buckets {
			if now.Sub(b.last) >= time.Minute {
				delete(l.buckets, k)
			}
		}
	}
	b, ok := l.buckets[principal]
	if !ok {
		b = &bucket{tokens: l.perMinute, last: now}
		l.buckets[principal] = b
	}
	b.tokens = min(l.perMinute, b.tokens+now.Sub(b.last).Minutes()*l.perMinute)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}
