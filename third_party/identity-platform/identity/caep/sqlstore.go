package caep

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
)

// SQLStore is a Store shared by every STS replica, on MySQL 8 (InnoDB) through database/sql (the caller opens
// *sql.DB with a MySQL driver; cmd/sts registers github.com/go-sql-driver/mysql). Schema:
// athenz/sql/zts/04-sts-state-schema.sql (schema sts_state in zts-db); the application account needs only
// SELECT, INSERT, UPDATE, DELETE on it.
//
// Concurrency without a leader:
//   - stream creation takes the receiver's lock row (ssf_owner upsert), so the per-receiver stream limit
//     holds across replicas;
//   - ClaimPush selects a due SET (the oldest, or for the revocation lane the oldest revocation-class one; lease_until_ms is also the
//     not-before of a SET in retry backoff) with FOR UPDATE SKIP LOCKED and leases it, so two replicas' push
//     workers never take the same SET;
//   - poll and ack are plain reads and deletes (a SET acknowledged through one replica is gone for all).
//
// Every transaction runs at READ COMMITTED (no gap locks, so the batched Purge cannot deadlock with Enqueue).
// Every database error is returned as is: the transmitter answers 503 and signal sources retry.
type SQLStore struct {
	db *sql.DB
	// PurgeBatch bounds the rows one purge statement deletes (default 1000).
	PurgeBatch int
}

// NewSQLStore returns a store on db.
func NewSQLStore(db *sql.DB) (*SQLStore, error) {
	if db == nil {
		return nil, errors.New("caep: sql store: nil database")
	}
	return &SQLStore{db: db, PurgeBatch: 1000}, nil
}

// Ping reports whether the database is reachable (readiness).
func (s *SQLStore) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *SQLStore) tx(ctx context.Context, f func(*sql.Tx) error) (err error) {
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if err = f(tx); err != nil {
		return err
	}
	return tx.Commit()
}

func ms(t time.Time) int64 {
	if t.IsZero() {
		return 0
	}
	return t.UnixMilli()
}

func fromMS(v int64) time.Time {
	if v == 0 {
		return time.Time{}
	}
	return time.UnixMilli(v)
}

// CreateStream implements Store.
func (s *SQLStore) CreateStream(ctx context.Context, rec StreamRecord, maxPerOwner int) error {
	cfg, err := json.Marshal(rec.Config)
	if err != nil {
		return err
	}
	tenants, err := json.Marshal(rec.Owner.Tenants)
	if err != nil {
		return err
	}
	oh := sha256.Sum256([]byte(rec.Owner.ID))
	return s.tx(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO ssf_owner (owner_hash) VALUES (?) ON DUPLICATE KEY UPDATE owner_hash = owner_hash", oh[:]); err != nil {
			return fmt.Errorf("lock receiver: %w", err)
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ssf_stream WHERE owner_id = ?", rec.Owner.ID).Scan(&n); err != nil {
			return err
		}
		if maxPerOwner > 0 && n >= maxPerOwner {
			return ErrStreamLimit
		}
		_, err := tx.ExecContext(ctx, "INSERT INTO ssf_stream (stream_id, owner_id, owner_tenants, config, status, reason, last_verify_ms, created_ms) "+
			"VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rec.Config.StreamID, rec.Owner.ID, string(tenants), string(cfg), rec.Status, rec.Reason,
			ms(rec.LastVerify), ms(rec.Created))
		return err
	})
}

const streamCols = "stream_id, owner_id, owner_tenants, config, status, reason, last_verify_ms, created_ms"

type rowScanner interface{ Scan(...any) error }

func scanStream(r rowScanner) (*StreamRecord, error) {
	var rec StreamRecord
	var id, tenants, cfg string
	var lv, cr int64
	if err := r.Scan(&id, &rec.Owner.ID, &tenants, &cfg, &rec.Status, &rec.Reason, &lv, &cr); err != nil {
		return nil, err
	}
	if err := json.Unmarshal([]byte(tenants), &rec.Owner.Tenants); err != nil {
		return nil, fmt.Errorf("stream %s: owner tenants: %w", id, err)
	}
	if err := json.Unmarshal([]byte(cfg), &rec.Config); err != nil {
		return nil, fmt.Errorf("stream %s: config: %w", id, err)
	}
	rec.LastVerify, rec.Created = fromMS(lv), fromMS(cr)
	return &rec, nil
}

// GetStream implements Store.
func (s *SQLStore) GetStream(ctx context.Context, id string) (*StreamRecord, error) {
	rec, err := scanStream(s.db.QueryRowContext(ctx, "SELECT "+streamCols+" FROM ssf_stream WHERE stream_id = ?", id))
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrStreamNotFound
	}
	return rec, err
}

// ListStreams implements Store.
func (s *SQLStore) ListStreams(ctx context.Context, ownerID string) ([]StreamRecord, error) {
	q, args := "SELECT "+streamCols+" FROM ssf_stream ORDER BY stream_id", []any{}
	if ownerID != "" {
		q, args = "SELECT "+streamCols+" FROM ssf_stream WHERE owner_id = ? ORDER BY stream_id", []any{ownerID}
	}
	rows, err := s.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []StreamRecord{}
	for rows.Next() {
		rec, err := scanStream(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, *rec)
	}
	return out, rows.Err()
}

// UpdateStream implements Store.
func (s *SQLStore) UpdateStream(ctx context.Context, rec StreamRecord) error {
	cfg, err := json.Marshal(rec.Config)
	if err != nil {
		return err
	}
	res, err := s.db.ExecContext(ctx, "UPDATE ssf_stream SET config = ?, status = ?, reason = ?, last_verify_ms = ? WHERE stream_id = ?",
		string(cfg), rec.Status, rec.Reason, ms(rec.LastVerify), rec.Config.StreamID)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		// 0 also when nothing changed (no clientFoundRows): tell the cases apart
		var one int
		if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM ssf_stream WHERE stream_id = ?", rec.Config.StreamID).Scan(&one); errors.Is(err, sql.ErrNoRows) {
			return ErrStreamNotFound
		}
	}
	return nil
}

// DeleteStream implements Store.
func (s *SQLStore) DeleteStream(ctx context.Context, id string) error {
	return s.tx(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, "DELETE FROM ssf_stream WHERE stream_id = ?", id)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			return ErrStreamNotFound
		}
		_, err = tx.ExecContext(ctx, "DELETE FROM ssf_queue WHERE stream_id = ?", id)
		return err
	})
}

// Enqueue implements Store.
func (s *SQLStore) Enqueue(ctx context.Context, streamID string, sets []QueuedSET, maxQueue int) (int, error) {
	if len(sets) == 0 {
		return 0, nil
	}
	dropped := 0
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var one int
		if err := tx.QueryRowContext(ctx, "SELECT 1 FROM ssf_stream WHERE stream_id = ?", streamID).Scan(&one); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil // deleted meanwhile
			}
			return err
		}
		for start := 0; start < len(sets); start += 200 {
			batch := sets[start:min(start+200, len(sets))]
			q := strings.Builder{}
			q.WriteString("INSERT INTO ssf_queue (stream_id, jti, token, created_ms, revocation) VALUES ")
			args := make([]any, 0, 5*len(batch))
			for i, x := range batch {
				if i > 0 {
					q.WriteString(", ")
				}
				q.WriteString("(?, ?, ?, ?, ?)")
				rc := 0
				if queuedRevocation(x) {
					rc = 1
				}
				args = append(args, streamID, x.JTI, x.Token, ms(x.At), rc)
			}
			if _, err := tx.ExecContext(ctx, q.String(), args...); err != nil {
				return err
			}
		}
		if maxQueue <= 0 {
			return nil
		}
		var n int
		if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM ssf_queue WHERE stream_id = ?", streamID).Scan(&n); err != nil {
			return err
		}
		if n > maxQueue {
			d, err := evictOldest(ctx, tx, streamID, n-maxQueue)
			if err != nil {
				return err
			}
			dropped = d
		}
		return nil
	})
	return dropped, err
}

// evictOldest deletes up to want of the stream's oldest evictable SETs (evictableSET). Revocation-class SETs
// are scanned past and kept.
func evictOldest(ctx context.Context, tx *sql.Tx, streamID string, want int) (int, error) {
	const page = 500
	var victims []any
	after := int64(-1)
	for len(victims) < want {
		rows, err := tx.QueryContext(ctx, "SELECT seq, token FROM ssf_queue WHERE stream_id = ? AND seq > ? ORDER BY seq LIMIT ?",
			streamID, after, page)
		if err != nil {
			return 0, err
		}
		n := 0
		for rows.Next() {
			var seq int64
			var tok string
			if err := rows.Scan(&seq, &tok); err != nil {
				rows.Close()
				return 0, err
			}
			n, after = n+1, seq
			if len(victims) < want && evictableSET(tok) {
				victims = append(victims, seq)
			}
		}
		if err := rows.Close(); err != nil {
			return 0, err
		}
		if err := rows.Err(); err != nil {
			return 0, err
		}
		if n < page {
			break
		}
	}
	dropped := 0
	for start := 0; start < len(victims); start += 200 {
		batch := victims[start:min(start+200, len(victims))]
		q := "DELETE FROM ssf_queue WHERE stream_id = ? AND seq IN (" + strings.TrimSuffix(strings.Repeat("?,", len(batch)), ",") + ")"
		res, err := tx.ExecContext(ctx, q, append([]any{streamID}, batch...)...)
		if err != nil {
			return 0, err
		}
		d, _ := res.RowsAffected()
		dropped += int(d)
	}
	return dropped, nil
}

// ClearQueue implements Store.
func (s *SQLStore) ClearQueue(ctx context.Context, streamID string) (int, error) {
	res, err := s.db.ExecContext(ctx, "DELETE FROM ssf_queue WHERE stream_id = ?", streamID)
	if err != nil {
		return 0, err
	}
	n, _ := res.RowsAffected()
	return int(n), nil
}

// Pending implements Store.
func (s *SQLStore) Pending(ctx context.Context, streamID string, limit int) ([]QueuedSET, bool, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT jti, token, created_ms, revocation FROM ssf_queue WHERE stream_id = ? ORDER BY seq LIMIT ?", streamID, limit+1)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	var out []QueuedSET
	more := false
	for rows.Next() {
		var q QueuedSET
		var at int64
		if err := rows.Scan(&q.JTI, &q.Token, &at, &q.Revocation); err != nil {
			return nil, false, err
		}
		if len(out) == limit {
			more = true
			break
		}
		q.At = fromMS(at)
		out = append(out, q)
	}
	return out, more, rows.Err()
}

// Ack implements Store.
func (s *SQLStore) Ack(ctx context.Context, streamID string, jtis []string) (int, error) {
	total := 0
	for start := 0; start < len(jtis); start += 500 {
		batch := jtis[start:min(start+500, len(jtis))]
		args := make([]any, 0, len(batch)+1)
		args = append(args, streamID)
		for _, j := range batch {
			args = append(args, j)
		}
		res, err := s.db.ExecContext(ctx, "DELETE FROM ssf_queue WHERE stream_id = ? AND jti IN (?"+strings.Repeat(", ?", len(batch)-1)+")", args...)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += int(n)
	}
	return total, nil
}

// ClaimPush implements Store. A row queued before the revocation column existed (or by an older build during a
// rollout) has revocation = 0: LaneRevocation does not see it, LaneAny does, and the returned class is also
// read from the token, so it is still handled as revocation-class.
//
// The indexes are forced: SKIP LOCKED skips every row another transaction holds, including rows that
// transaction only examined. LaneRevocation scans (stream_id, revocation DESC, seq) within revocation = 1, so it
// never locks a normal row (that would make a concurrent LaneAny claim miss it and idle); LaneAny scans
// (stream_id, seq) and claims the first due row it examines, so a due revocation row it locks is one it claims.
func (s *SQLStore) ClaimPush(ctx context.Context, streamID string, now time.Time, lease time.Duration, lane PushLane) (*QueuedSET, error) {
	q := "SELECT seq, jti, token, created_ms, revocation, attempts FROM ssf_queue FORCE INDEX (ssf_queue_stream) " +
		"WHERE stream_id = ? AND lease_until_ms <= ? ORDER BY seq LIMIT 1 FOR UPDATE SKIP LOCKED"
	if lane == LaneRevocation {
		q = "SELECT seq, jti, token, created_ms, revocation, attempts FROM ssf_queue FORCE INDEX (ssf_queue_claim) " +
			"WHERE stream_id = ? AND revocation = 1 AND lease_until_ms <= ? ORDER BY revocation DESC, seq LIMIT 1 FOR UPDATE SKIP LOCKED"
	}
	var out *QueuedSET
	err := s.tx(ctx, func(tx *sql.Tx) error {
		var r QueuedSET
		var seq, at int64
		err := tx.QueryRowContext(ctx, q, streamID, now.UnixMilli()).Scan(&seq, &r.JTI, &r.Token, &at, &r.Revocation, &r.Attempts)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		until := now.Add(lease).UnixMilli()
		if _, err := tx.ExecContext(ctx, "UPDATE ssf_queue SET lease_until_ms = ?, attempts = attempts + 1 WHERE seq = ?", until, seq); err != nil {
			return err
		}
		r.At, r.Attempts, r.LeaseUntil = fromMS(at), r.Attempts+1, time.UnixMilli(until)
		r.Revocation = r.Revocation || fixedRevocationSET(r.Token)
		out = &r
		return nil
	})
	return out, err
}

// DeferPush implements Store: conditional on the lease still being the caller's claim.
func (s *SQLStore) DeferPush(ctx context.Context, streamID, jti string, leaseUntil, notBefore time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx, "UPDATE ssf_queue SET lease_until_ms = ? WHERE stream_id = ? AND jti = ? AND lease_until_ms = ?",
		notBefore.UnixMilli(), streamID, jti, leaseUntil.UnixMilli())
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// LogEvent implements Store.
func (s *SQLStore) LogEvent(ctx context.Context, ev LoggedEvent) error {
	b, err := MarshalEvent(ev.Event)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, "INSERT INTO ssf_event (event, created_ms) VALUES (?, ?)", string(b), ms(ev.At))
	return err
}

// EventsSince implements Store.
func (s *SQLStore) EventsSince(ctx context.Context, since time.Time, limit int) ([]LoggedEvent, error) {
	if limit <= 0 {
		limit = 10000
	}
	rows, err := s.db.QueryContext(ctx, "SELECT event, created_ms FROM ssf_event WHERE created_ms >= ? ORDER BY seq DESC LIMIT ?", ms(since), limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []LoggedEvent
	for rows.Next() {
		var b string
		var at int64
		if err := rows.Scan(&b, &at); err != nil {
			return nil, err
		}
		ev, err := UnmarshalEvent([]byte(b))
		if err != nil {
			return nil, err
		}
		out = append(out, LoggedEvent{Event: ev, At: fromMS(at)})
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

func (s *SQLStore) deleteBatched(ctx context.Context, q string, args ...any) (int, error) {
	batch := s.PurgeBatch
	if batch <= 0 {
		batch = 1000
	}
	total := 0
	for {
		res, err := s.db.ExecContext(ctx, q+" LIMIT ?", append(args, batch)...)
		if err != nil {
			return total, err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return total, err
		}
		total += int(n)
		if n < int64(batch) {
			return total, nil
		}
	}
}

// ExpireRevocations implements Store. It pages through the expired rows by seq (PurgeBatch at a time) and
// deletes each revocation-class one by seq; a row another replica deleted first (RowsAffected 0) is not
// returned, so a SET is dead-lettered once. Non-revocation rows are left for Purge.
func (s *SQLStore) ExpireRevocations(ctx context.Context, before time.Time, limit int) ([]ExpiredSET, error) {
	batch := s.PurgeBatch
	if batch <= 0 {
		batch = 1000
	}
	var out []ExpiredSET
	var cursor int64
	for len(out) < limit {
		rows, err := s.db.QueryContext(ctx, "SELECT seq, stream_id, jti, token, created_ms, revocation, attempts FROM ssf_queue "+
			"WHERE created_ms < ? AND seq > ? ORDER BY seq LIMIT ?", ms(before), cursor, batch)
		if err != nil {
			return out, fmt.Errorf("expire revocations: %w", err)
		}
		type row struct {
			seq int64
			e   ExpiredSET
		}
		var page []row
		scanned := 0
		for rows.Next() {
			var r row
			var at int64
			if err := rows.Scan(&r.seq, &r.e.Stream, &r.e.JTI, &r.e.Token, &at, &r.e.Revocation, &r.e.Attempts); err != nil {
				rows.Close()
				return out, err
			}
			scanned++
			cursor = r.seq
			if r.e.Revocation || fixedRevocationSET(r.e.Token) {
				r.e.At, r.e.Revocation = fromMS(at), true
				page = append(page, r)
			}
		}
		if err := rows.Err(); err != nil {
			rows.Close()
			return out, err
		}
		rows.Close()
		for _, r := range page {
			if len(out) >= limit {
				return out, nil
			}
			res, err := s.db.ExecContext(ctx, "DELETE FROM ssf_queue WHERE seq = ?", r.seq)
			if err != nil {
				return out, fmt.Errorf("expire revocations: %w", err)
			}
			if n, _ := res.RowsAffected(); n > 0 {
				out = append(out, r.e)
			}
		}
		if scanned < batch {
			return out, nil
		}
	}
	return out, nil
}

// Purge implements Store.
func (s *SQLStore) Purge(ctx context.Context, queueBefore, eventsBefore time.Time) (int, error) {
	n, err := s.deleteBatched(ctx, "DELETE FROM ssf_queue WHERE created_ms < ?", ms(queueBefore))
	if err != nil {
		return n, fmt.Errorf("purge queue: %w", err)
	}
	if _, err := s.deleteBatched(ctx, "DELETE FROM ssf_event WHERE created_ms < ?", ms(eventsBefore)); err != nil {
		return n, fmt.Errorf("purge events: %w", err)
	}
	return n, nil
}

var _ Store = (*SQLStore)(nil)
