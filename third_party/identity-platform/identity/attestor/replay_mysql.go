package attestor

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// SQLReplayStore is a ReplayStore shared by every instance-provider replica, backed by MySQL 8 (InnoDB).
// It uses database/sql only; the caller opens *sql.DB with a MySQL driver (cmd/instance-provider registers
// github.com/go-sql-driver/mysql) and must not set clientFoundRows (the upsert relies on MySQL's default
// "rows affected" semantics: 0 when nothing changed).
//
// Schema (athenz/sql/ip-replay/01-ip-replay-schema.sql; the application account has SELECT, INSERT, UPDATE, DELETE
// on that schema only, never DDL):
//
//	replay_device(device_hash BINARY(32) PK)                       one row per device: the per-device lock
//	replay_jti(key_hash BINARY(32) PK, device_hash BINARY(32),     one row per attestation jti
//	           expires_ms BIGINT, KEY(device_hash, expires_ms), KEY(expires_ms))
//
// Keys and device ids are stored as SHA-256 hashes: the table never holds tenant or device names.
//
// Add runs one transaction per attestation:
//  1. upsert the device row (INSERT ... ON DUPLICATE KEY UPDATE takes an exclusive row lock), which serializes
//     concurrent attestations of the same device across all replicas, so the quota cannot be overrun;
//  2. an unexpired row for key -> ErrReplay;
//  3. count the device's unexpired rows; >= PerDevice -> ErrReplayQuota (expired rows are left to Purge:
//     deleting them here would lock rows in a different order than Purge does and deadlock with it);
//  4. insert the key (an expired row for the same key is overwritten) and commit.
//
// Every database error is returned as is, so the attestor refuses the attestation (fail closed). Purge
// deletes expired rows of all devices in bounded batches; RunPurge calls it periodically.
type SQLReplayStore struct {
	db        *sql.DB
	perDevice int
	// PurgeBatch bounds the rows one purge statement deletes (default 1000), so a purge never holds long locks.
	PurgeBatch int
}

// NewSQLReplayStore returns a store on db allowing perDevice unexpired jtis per device (default 64 when <= 0).
func NewSQLReplayStore(db *sql.DB, perDevice int) (*SQLReplayStore, error) {
	if db == nil {
		return nil, errors.New("replay store: nil database")
	}
	if perDevice <= 0 {
		perDevice = 64
	}
	return &SQLReplayStore{db: db, perDevice: perDevice, PurgeBatch: 1000}, nil
}

func replayHash(s string) []byte {
	h := sha256.Sum256([]byte(s))
	return h[:]
}

// Add implements ReplayStore.
func (s *SQLReplayStore) Add(ctx context.Context, device, key string, exp, now time.Time) (err error) {
	dh, kh := replayHash(device), replayHash(key)
	nowMS, expMS := now.UnixMilli(), exp.UnixMilli()
	if expMS <= nowMS {
		// Already outside the max-age window: the attestor's own age check refuses it. Never record it.
		return ErrReplay
	}
	// READ COMMITTED: correctness rests on the device row lock, not on gap locks; without gap locks a
	// concurrent Purge cannot deadlock with Add.
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return fmt.Errorf("replay store: begin: %w", err)
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx,
		"INSERT INTO replay_device (device_hash) VALUES (?) ON DUPLICATE KEY UPDATE device_hash = device_hash", dh); err != nil {
		return fmt.Errorf("replay store: lock device: %w", err)
	}
	var cur int64
	switch qerr := tx.QueryRowContext(ctx, "SELECT expires_ms FROM replay_jti WHERE key_hash = ?", kh).Scan(&cur); {
	case qerr == nil:
		if cur > nowMS {
			err = ErrReplay
			return err
		}
	case errors.Is(qerr, sql.ErrNoRows):
	default:
		err = fmt.Errorf("replay store: lookup: %w", qerr)
		return err
	}
	var n int
	if err = tx.QueryRowContext(ctx,
		"SELECT COUNT(*) FROM replay_jti WHERE device_hash = ? AND expires_ms > ?", dh, nowMS).Scan(&n); err != nil {
		return fmt.Errorf("replay store: count: %w", err)
	}
	if n >= s.perDevice {
		err = ErrReplayQuota
		return err
	}
	if _, err = tx.ExecContext(ctx,
		"INSERT INTO replay_jti (key_hash, device_hash, expires_ms) VALUES (?, ?, ?) "+
			"ON DUPLICATE KEY UPDATE device_hash = VALUES(device_hash), expires_ms = VALUES(expires_ms)",
		kh, dh, expMS); err != nil {
		return fmt.Errorf("replay store: insert: %w", err)
	}
	if err = tx.Commit(); err != nil {
		return fmt.Errorf("replay store: commit: %w", err)
	}
	return nil
}

// Purge deletes every expired jti (in batches of PurgeBatch) and then the device rows that no longer have
// any jti. It returns the number of jti rows deleted.
func (s *SQLReplayStore) Purge(ctx context.Context, now time.Time) (int64, error) {
	batch := s.PurgeBatch
	if batch <= 0 {
		batch = 1000
	}
	var total int64
	for {
		res, err := s.execRC(ctx, "DELETE FROM replay_jti WHERE expires_ms <= ? LIMIT ?", now.UnixMilli(), batch)
		if err != nil {
			return total, fmt.Errorf("replay store: purge: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, fmt.Errorf("replay store: purge: %w", err)
		}
		total += n
		if n < int64(batch) {
			break
		}
	}
	// A device row whose jtis are all gone is only a lock row. Deleting it races with an Add of that device
	// harmlessly: Add re-creates the row under its own lock, and this DELETE waits for that lock and then sees
	// the new jti (NOT EXISTS is false).
	for {
		res, err := s.execRC(ctx,
			"DELETE FROM replay_device WHERE NOT EXISTS "+
				"(SELECT 1 FROM replay_jti WHERE replay_jti.device_hash = replay_device.device_hash) LIMIT ?", batch)
		if err != nil {
			return total, fmt.Errorf("replay store: purge devices: %w", err)
		}
		n, err := res.RowsAffected()
		if err != nil || n < int64(batch) {
			return total, err
		}
	}
}

// execRC runs one statement in its own READ COMMITTED transaction (no gap locks, so no deadlock with Add).
func (s *SQLReplayStore) execRC(ctx context.Context, q string, args ...any) (sql.Result, error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return nil, err
	}
	res, err := tx.ExecContext(ctx, q, args...)
	if err != nil {
		_ = tx.Rollback()
		return nil, err
	}
	return res, tx.Commit()
}

// RunPurge calls Purge every interval until ctx is done, reporting failures to onErr (may be nil). Expired
// rows never cause a wrong answer (Add compares expiry), so purging only bounds the table size.
func (s *SQLReplayStore) RunPurge(ctx context.Context, interval time.Duration, onErr func(error)) {
	if interval <= 0 {
		interval = time.Minute
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			if _, err := s.Purge(ctx, now); err != nil && onErr != nil && ctx.Err() == nil {
				onErr(err)
			}
		}
	}
}

// Ping reports whether the database is reachable (readiness).
func (s *SQLReplayStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }
