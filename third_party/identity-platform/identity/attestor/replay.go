package attestor

import (
	"context"
	"sync"
	"time"
)

// ReplayStore remembers attestation jtis until they could no longer pass the max-age check. Add must be
// atomic: it records key for device until exp and returns nil only when key was not already recorded.
//
// It returns ErrReplay for a jti seen before, ErrReplayQuota when this device already has its maximum of
// outstanding jtis, and any other error (e.g. ErrReplayFull, or a shared store being unreachable) when it
// cannot decide; the attestor refuses the attestation in every non-nil case (fail closed).
//
// High availability: the default store is in-process, so with N provider replicas a captured attestation
// could be replayed once against each other replica within ATTESTATION_MAX_AGE (csr_pk binding still ties
// it to the original CSR key). Running several replicas safely needs a shared implementation, e.g. Redis
// "SET <tenant|device|jti> 1 NX PXAT <exp>" (one atomic call; a per-device counter key with the same
// expiry implements the quota) or a database table with a unique key on (tenant, device, jti) and an
// expiry column. A shared store that is unavailable must return an error, never nil.
type ReplayStore interface {
	Add(ctx context.Context, device, key string, exp, now time.Time) error
}

// Replay store errors.
var (
	ErrReplay      = replayErr("jti already used")
	ErrReplayQuota = replayErr("too many outstanding attestations for this device")
	ErrReplayFull  = replayErr("replay cache full")
)

type replayErr string

func (e replayErr) Error() string { return string(e) }

// memoryReplayStore is the default in-process ReplayStore. Each device (tenant|device id) may hold at most
// perDevice unexpired jtis, so one device (or a stolen device key) cannot fill the cache and lock every
// other device out; the whole cache is bounded by max. When a bound is reached, expired entries are purged
// first; if the bound still holds, only the request that hit it is refused.
type memoryReplayStore struct {
	mu        sync.Mutex
	max       int
	perDevice int
	n         int
	devices   map[string]map[string]time.Time // device -> key -> expiry
}

func newReplayCache(max, perDevice int) *memoryReplayStore {
	return &memoryReplayStore{max: max, perDevice: perDevice, devices: map[string]map[string]time.Time{}}
}

func (r *memoryReplayStore) purgeDevice(device string, now time.Time) {
	keys := r.devices[device]
	for k, e := range keys {
		if !now.Before(e) {
			delete(keys, k)
			r.n--
		}
	}
	if len(keys) == 0 {
		delete(r.devices, device)
	}
}

// Add implements ReplayStore.
func (r *memoryReplayStore) Add(_ context.Context, device, key string, exp, now time.Time) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	keys := r.devices[device]
	if e, ok := keys[key]; ok {
		if now.Before(e) {
			return ErrReplay
		}
		delete(keys, key)
		r.n--
	}
	if len(keys) >= r.perDevice {
		r.purgeDevice(device, now)
		if len(r.devices[device]) >= r.perDevice {
			return ErrReplayQuota
		}
	}
	if r.n >= r.max {
		for d := range r.devices {
			r.purgeDevice(d, now)
		}
		if r.n >= r.max {
			return ErrReplayFull
		}
	}
	if r.devices[device] == nil {
		r.devices[device] = map[string]time.Time{}
	}
	r.devices[device][key] = exp
	r.n++
	return nil
}
