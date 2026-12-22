package main

import (
	"sync"
	"time"
)

// VolumeCap bounds how many values one user may reveal in a rolling hour. Values are reserved
// before anything is decrypted, all or nothing, so concurrent requests cannot exceed the cap
// together.
//
// Counts are kept per minute and a minute's count expires only when the whole minute is over an
// hour old, so the window is 60 to 61 minutes: never shorter than an hour.
type VolumeCap struct {
	mu        sync.Mutex
	max       int
	users     map[string][]minuteCount // oldest first, at most 62 entries each
	lastSweep int64
	now       func() time.Time
}

type minuteCount struct {
	minute int64
	n      int
}

func NewVolumeCap(perHour int) *VolumeCap {
	return &VolumeCap{max: perHour, users: map[string][]minuteCount{}, now: time.Now}
}

// Reserve takes n values from key's allowance, or nothing if fewer than n remain. The returned
// release gives back k values that were not revealed after all; call it at most once.
func (v *VolumeCap) Reserve(key string, n int) (release func(k int), ok bool) {
	if n == 0 {
		return func(int) {}, true
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	minute := v.now().Unix() / 60
	if minute != v.lastSweep { // drop users with nothing left in the window
		v.lastSweep = minute
		for k, counts := range v.users {
			if counts = live(counts, minute); len(counts) == 0 {
				delete(v.users, k)
			} else {
				v.users[k] = counts
			}
		}
	}
	counts := live(v.users[key], minute)
	used := 0
	for _, c := range counts {
		used += c.n
	}
	if n > v.max-used {
		return nil, false
	}
	if last := len(counts) - 1; last >= 0 && counts[last].minute == minute {
		counts[last].n += n
	} else {
		counts = append(counts, minuteCount{minute, n})
	}
	v.users[key] = counts
	return func(k int) { v.release(key, minute, min(k, n)) }, true
}

func (v *VolumeCap) release(key string, minute int64, k int) {
	if k <= 0 {
		return
	}
	v.mu.Lock()
	defer v.mu.Unlock()
	for i := range v.users[key] {
		if c := &v.users[key][i]; c.minute == minute {
			c.n -= k
			return
		}
	}
}

// live drops the minutes that ended an hour or more ago.
func live(counts []minuteCount, minute int64) []minuteCount {
	i := 0
	for i < len(counts) && (counts[i].minute <= minute-61 || counts[i].n <= 0 && counts[i].minute != minute) {
		i++
	}
	return counts[i:]
}
