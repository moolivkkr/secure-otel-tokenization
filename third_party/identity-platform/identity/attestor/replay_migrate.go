package attestor

import (
	"context"
	"errors"
	"time"

	"github.com/vertix/identity-platform/identity/attestor/nonce"
)

// Store migration (interim C11: the shared replay + nonce store moves from schema ip_replay in zts-db to its own
// MySQL instance ip-replay-db). During a rolling update OLD replicas still use only the legacy store while NEW
// replicas run with MigratingReplayStore / MigratingNonceStore (primary = the new store, legacy = the old one), so
// no attestation can be replayed and no nonce consumed twice across the cutover:
//
//   - jti: a new replica records every jti in BOTH stores (each Add is atomic in its own store) and refuses when
//     either refuses. A jti first seen by an old replica is in legacy, so a new replica's legacy Add refuses it;
//     a jti first seen by a new replica is in legacy too, so an old replica refuses it as well. Two concurrent
//     submissions race on the legacy store's atomic Add: exactly one wins.
//   - nonce: a new replica issues (Put) into the primary only and consumes (Take) from the primary, falling back
//     to the legacy store when the primary does not know the nonce. Every nonce lives in exactly one store and
//     each store's Take is atomic, so it is consumed at most once. A nonce issued by a new replica cannot be
//     consumed by an old one (refused: fail closed, never a bypass) until the rollout finishes.
//
// Once the rollout is complete every jti is recorded in the primary; the legacy store is then needed only for
// jtis an old replica recorded, which expire within ATTESTATION_MAX_AGE (nonces: within the nonce TTL). After
// that the legacy store can be dropped from the configuration (k8s/identity/ops-secrets.sh checks it from data:
// no unexpired legacy row may be missing from the primary).

// MigratingReplayStore records each jti in primary and legacy and refuses when either refuses (any error,
// including an unreachable store, refuses: fail closed). ErrReplay wins over other errors so the attestor
// reports a replay as a replay.
func MigratingReplayStore(primary, legacy ReplayStore) ReplayStore {
	if primary == nil || legacy == nil {
		return nil
	}
	return migratingReplay{primary: primary, legacy: legacy}
}

type migratingReplay struct{ primary, legacy ReplayStore }

func (m migratingReplay) Add(ctx context.Context, device, key string, exp, now time.Time) error {
	perr := m.primary.Add(ctx, device, key, exp, now)
	if errors.Is(perr, ErrReplay) {
		return perr
	}
	// Even when the primary refused for another reason (quota, unreachable) the legacy Add still runs: the
	// attestation is refused either way, and a jti recorded in legacy keeps old replicas from accepting it.
	lerr := m.legacy.Add(ctx, device, key, exp, now)
	switch {
	case errors.Is(lerr, ErrReplay):
		return lerr
	case perr != nil:
		return perr
	default:
		return lerr
	}
}

// MigratingNonceStore issues nonces into primary and consumes them from primary, then from legacy.
func MigratingNonceStore(primary, legacy nonce.Store) nonce.Store {
	if primary == nil || legacy == nil {
		return nil
	}
	return migratingNonces{primary: primary, legacy: legacy}
}

type migratingNonces struct{ primary, legacy nonce.Store }

func (m migratingNonces) Put(ctx context.Context, key string, binding []byte, exp, now time.Time) error {
	return m.primary.Put(ctx, key, binding, exp, now)
}

func (m migratingNonces) Take(ctx context.Context, key string, now time.Time) ([]byte, error) {
	b, err := m.primary.Take(ctx, key, now)
	if !errors.Is(err, nonce.ErrUnknown) {
		return b, err
	}
	return m.legacy.Take(ctx, key, now)
}
