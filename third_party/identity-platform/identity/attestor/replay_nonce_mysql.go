package attestor

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/vertix/identity-platform/identity/attestor/nonce"
)

// SQLNonceStore implements nonce.Store on the replay store's database (table ip_replay.attest_nonce,
// athenz/sql/ip-replay/01-ip-replay-schema.sql), so a nonce issued by one instance-provider replica
// (POST /tpm/v1/challenge, POST /cloud/v1/azure/nonce) can be consumed on another. Keys are stored as
// SHA-256 hashes. Put is one atomic upsert that only replaces an EXPIRED row (rows affected 0 = the key is
// live = nonce.ErrExists); Take locks, reads and deletes the row in one transaction, so a nonce is consumed
// at most once across replicas. Any database error is returned as is (callers fail closed).
type SQLNonceStore struct {
	db *sql.DB
	// MaxBinding bounds the stored binding (default 4096, the column size).
	MaxBinding int
}

// NewSQLNonceStore returns a nonce store on db (the same *sql.DB as SQLReplayStore).
func NewSQLNonceStore(db *sql.DB) (*SQLNonceStore, error) {
	if db == nil {
		return nil, errors.New("nonce store: nil database")
	}
	return &SQLNonceStore{db: db, MaxBinding: 4096}, nil
}

var _ nonce.Store = (*SQLNonceStore)(nil)

// Put implements nonce.Store.
func (s *SQLNonceStore) Put(ctx context.Context, key string, binding []byte, exp, now time.Time) error {
	if len(binding) > s.MaxBinding {
		return fmt.Errorf("nonce store: binding larger than %d bytes", s.MaxBinding)
	}
	if binding == nil {
		binding = []byte{}
	}
	nowMS := now.UnixMilli()
	// Assignments run left to right: binding is replaced while expires_ms still holds the old value.
	res, err := s.db.ExecContext(ctx,
		"INSERT INTO attest_nonce (key_hash, binding, expires_ms) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE "+
			"binding = IF(expires_ms <= ?, VALUES(binding), binding), expires_ms = IF(expires_ms <= ?, VALUES(expires_ms), expires_ms)",
		replayHash(key), binding, exp.UnixMilli(), nowMS, nowMS)
	if err != nil {
		return fmt.Errorf("nonce store: put: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("nonce store: put: %w", err)
	}
	if n == 0 {
		return nonce.ErrExists
	}
	return nil
}

// Take implements nonce.Store.
func (s *SQLNonceStore) Take(ctx context.Context, key string, now time.Time) (b []byte, err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, fmt.Errorf("nonce store: begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	kh := replayHash(key)
	var exp int64
	switch qerr := tx.QueryRowContext(ctx, "SELECT binding, expires_ms FROM attest_nonce WHERE key_hash = ? FOR UPDATE", kh).Scan(&b, &exp); {
	case errors.Is(qerr, sql.ErrNoRows):
		err = nonce.ErrUnknown
		return nil, err
	case qerr != nil:
		err = fmt.Errorf("nonce store: take: %w", qerr)
		return nil, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM attest_nonce WHERE key_hash = ?", kh); err != nil {
		return nil, fmt.Errorf("nonce store: take: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return nil, fmt.Errorf("nonce store: commit: %w", err)
	}
	if exp <= now.UnixMilli() {
		return nil, nonce.ErrUnknown
	}
	return b, nil
}

// Purge deletes expired nonces in batches; returns the number deleted.
func (s *SQLNonceStore) Purge(ctx context.Context, now time.Time) (int64, error) {
	var total int64
	for {
		res, err := s.db.ExecContext(ctx, "DELETE FROM attest_nonce WHERE expires_ms <= ? LIMIT 1000", now.UnixMilli())
		if err != nil {
			return total, fmt.Errorf("nonce store: purge: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += n
		if n < 1000 {
			return total, nil
		}
	}
}

// NamespacedReplayStore shares one ReplayStore between providers whose device and jti spaces must not mix
// (each gets its own per-device quota and keys): device and key are prefixed with ns + "|".
func NamespacedReplayStore(s ReplayStore, ns string) ReplayStore {
	if s == nil {
		return nil
	}
	return namespacedReplay{s: s, ns: ns + "|"}
}

type namespacedReplay struct {
	s  ReplayStore
	ns string
}

func (n namespacedReplay) Add(ctx context.Context, device, key string, exp, now time.Time) error {
	return n.s.Add(ctx, n.ns+device, n.ns+key, exp, now)
}
