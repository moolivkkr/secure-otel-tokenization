package caep

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"slices"
	"sort"
	"sync"
	"time"
)

// Store keeps the transmitter's state: stream configurations with their owners (the receiver
// registrations), the per-stream queues of undelivered SETs, and a log of recently emitted events. The
// transmitter holds nothing that matters in memory, so with a shared Store (SQLStore) any number of STS
// replicas serve the same streams without a leader:
//
//   - poll: whichever replica a receiver reaches reads the stream's queue and deletes what it acknowledges;
//   - push: every replica runs push workers, and ClaimPush leases one SET at a time (row lock with SKIP
//     LOCKED in SQL), so a SET is in flight on at most one replica;
//   - events: Emit logs the event, then queues one signed SET per matching stream. A stream created later
//     receives the logged events of the last EventRetention it would have received (backfill), so an event
//     emitted while no receiver had a stream is delivered once one subscribes.
//
// Delivery is at least once: a crash between delivery and acknowledgement, or a stream created while an
// event is being emitted, can deliver a SET twice. CAEP effects (deny an instance, a session) are
// idempotent at the receiver.
type Store interface {
	// CreateStream stores a new stream; ErrStreamLimit when its owner already has maxPerOwner streams.
	CreateStream(ctx context.Context, rec StreamRecord, maxPerOwner int) error
	// GetStream returns ErrStreamNotFound for an unknown id.
	GetStream(ctx context.Context, id string) (*StreamRecord, error)
	// ListStreams returns the streams of ownerID ("" = every stream), ordered by id.
	ListStreams(ctx context.Context, ownerID string) ([]StreamRecord, error)
	// UpdateStream replaces the stream's config, status, reason and last verification time.
	UpdateStream(ctx context.Context, rec StreamRecord) error
	// DeleteStream removes the stream and its queue (ErrStreamNotFound if absent).
	DeleteStream(ctx context.Context, id string) error

	// Enqueue appends SETs to the stream's queue, then, beyond maxQueue, drops the oldest EVICTABLE SETs
	// (evictableSET: resync hints and SSF control only); a revocation-class SET is never dropped, so the queue
	// may exceed maxQueue. It returns how many were dropped. Enqueueing to a deleted stream is a no-op.
	Enqueue(ctx context.Context, streamID string, sets []QueuedSET, maxQueue int) (dropped int, err error)
	// ClearQueue drops the stream's whole queue (stream disabled).
	ClearQueue(ctx context.Context, streamID string) (int, error)
	// Pending returns up to limit queued SETs, oldest first, and whether more are queued.
	Pending(ctx context.Context, streamID string, limit int) ([]QueuedSET, bool, error)
	// Ack removes the named SETs from the queue and returns how many were removed.
	Ack(ctx context.Context, streamID string, jtis []string) (int, error)
	// ClaimPush leases one SET of the stream that no other worker holds and whose next attempt is due
	// (lease_until <= now: the lease doubles as the SET's not-before) until now+lease (millisecond precision,
	// returned as LeaseUntil), and counts the attempt; nil when there is none. LaneAny takes the oldest due SET
	// of any class (no starvation of normal SETs); LaneRevocation the oldest due SET stored as revocation-class.
	// RFC 8935 push does not require ordering. The returned Revocation is the stored class OR the token's fixed
	// class (fixedRevocationSET), so a row queued before the class column existed, or by an older build, is still
	// handled as revocation-class (the column only drives LaneRevocation); an issuer-updated keeps its stored
	// class (the registry's decision, which the token does not carry). A delivered SET is then removed with
	// Ack; a transiently failed one gets its next attempt time from DeferPush (or is retried once its lease
	// expires, by any replica, when the worker died).
	ClaimPush(ctx context.Context, streamID string, now time.Time, lease time.Duration, lane PushLane) (*QueuedSET, error)
	// DeferPush sets the next attempt time (the lease) of a SET the caller still holds, i.e. whose lease is
	// still leaseUntil, the claim's LeaseUntil, to notBefore. It reports whether it did: false when the SET is
	// gone or another worker has claimed it since (a stale worker must not move a live claim's lease).
	DeferPush(ctx context.Context, streamID, jti string, leaseUntil, notBefore time.Time) (bool, error)

	// LogEvent records an emitted event for backfill.
	LogEvent(ctx context.Context, ev LoggedEvent) error
	// EventsSince returns logged events at or after since, oldest first, at most limit (the newest ones).
	EventsSince(ctx context.Context, since time.Time, limit int) ([]LoggedEvent, error)
	// ExpireRevocations removes up to limit revocation-class SETs (the stored class OR fixedRevocationSET, as
	// ClaimPush decides it) queued before before and returns them, so that retention dead-letters them instead of
	// dropping them silently (Transmitter.Purge calls it before Purge). Each SET is returned by one caller only:
	// concurrent replicas never both report it. Fewer than limit returned means none is left.
	ExpireRevocations(ctx context.Context, before time.Time, limit int) ([]ExpiredSET, error)
	// Purge removes queued SETs created before queueBefore and logged events before eventsBefore. It
	// returns the number of queued SETs removed (dropped undelivered).
	Purge(ctx context.Context, queueBefore, eventsBefore time.Time) (int, error)
}

// ExpiredSET is a revocation-class SET that ExpireRevocations removed from a stream's queue undelivered.
type ExpiredSET struct {
	Stream string
	QueuedSET
}

// Store errors.
var (
	ErrStreamNotFound = errors.New("caep: stream not found")
	ErrStreamLimit    = errors.New("caep: stream limit reached for this receiver")
)

// StreamRecord is one stream as stored.
type StreamRecord struct {
	Config     StreamConfig
	Owner      ReceiverIdentity
	Status     string
	Reason     string
	LastVerify time.Time
	Created    time.Time
}

// QueuedSET is one signed SET waiting for delivery.
type QueuedSET struct {
	JTI   string
	Token string
	At    time.Time
	// Class: the class the source declared (Event.Revocation), honoured at Enqueue only for class-variable event
	// types (issuer-updated; queuedRevocation). ClassInferred: from the token alone.
	Class SETClass
	// Set by the store: Revocation is the SET's class, decided at Enqueue (queuedRevocation);
	// Attempts counts push claims including the one that returned it, LeaseUntil is that claim's lease
	// (ClaimPush only; the claim token for DeferPush).
	Revocation bool
	Attempts   int
	LeaseUntil time.Time
}

// SETClass is a source's declared class for a SET (QueuedSET.Class).
type SETClass int

const (
	// ClassInferred: the class follows from the SET's event types (revocationClassSET).
	ClassInferred SETClass = iota
	// ClassRevocation: revocation-class.
	ClassRevocation
	// ClassNormal: not revocation-class, honoured for class-variable event types only (an issuer-updated the
	// registry did not class revocation, trust-registry-events.md §7a).
	ClassNormal
)

// PushLane selects the SETs a ClaimPush may take.
type PushLane int

const (
	// LaneAny claims the oldest due SET of any class.
	LaneAny PushLane = iota
	// LaneRevocation claims due revocation-class SETs only (the fast lane: a revocation never waits behind a
	// normal SET in flight or in backoff).
	LaneRevocation
)

// LoggedEvent is an emitted event as kept for backfill.
type LoggedEvent struct {
	Event Event
	At    time.Time
}

// eventJSON is the stored form of an Event.
type eventJSON struct {
	Type             string         `json:"type"`
	Subject          SubjectID      `json:"subject"`
	Timestamp        int64          `json:"ts,omitempty"`
	InitiatingEntity string         `json:"initiating_entity,omitempty"`
	ReasonAdmin      string         `json:"reason_admin,omitempty"`
	Claims           map[string]any `json:"claims,omitempty"`
	TxnID            string         `json:"txn,omitempty"`
	Revocation       *bool          `json:"revocation_class,omitempty"`
}

// MarshalEvent encodes an Event for a store.
func MarshalEvent(e Event) ([]byte, error) {
	j := eventJSON{Type: e.Type, Subject: e.Subject, InitiatingEntity: e.InitiatingEntity, ReasonAdmin: e.ReasonAdmin,
		Claims: e.Claims, TxnID: e.TxnID, Revocation: e.Revocation}
	if !e.Timestamp.IsZero() {
		j.Timestamp = e.Timestamp.Unix()
	}
	return json.Marshal(j)
}

// UnmarshalEvent decodes MarshalEvent's output.
func UnmarshalEvent(b []byte) (Event, error) {
	var j eventJSON
	if err := json.Unmarshal(b, &j); err != nil {
		return Event{}, err
	}
	// canonical: an event logged before the URN switch is backfilled with its URN (emitters send URNs only)
	e := Event{Type: CanonicalEventType(j.Type), Subject: j.Subject, InitiatingEntity: j.InitiatingEntity, ReasonAdmin: j.ReasonAdmin,
		Claims: j.Claims, TxnID: j.TxnID, Revocation: j.Revocation}
	if j.Timestamp != 0 {
		e.Timestamp = time.Unix(j.Timestamp, 0)
	}
	return e, nil
}

// MemoryStore is an in-process Store: correct for one transmitter process only, and nothing survives a
// restart (receivers re-create their streams when a poll returns 404). Safe for concurrent use.
type MemoryStore struct {
	mu      sync.Mutex
	streams map[string]*memStream
	events  []LoggedEvent
}

type memStream struct {
	rec   StreamRecord
	queue []memQueued
}

type memQueued struct {
	QueuedSET
	leaseUntil time.Time // lease, and next attempt time after a transient failure (DeferPush)
}

// NewMemoryStore returns an empty MemoryStore.
func NewMemoryStore() *MemoryStore { return &MemoryStore{streams: map[string]*memStream{}} }

func cloneRecord(r StreamRecord) StreamRecord {
	r.Config.Aud = slices.Clone(r.Config.Aud)
	r.Config.EventsSupported = slices.Clone(r.Config.EventsSupported)
	r.Config.EventsRequested = slices.Clone(r.Config.EventsRequested)
	r.Config.EventsDelivered = slices.Clone(r.Config.EventsDelivered)
	if r.Config.Delivery != nil {
		d := *r.Config.Delivery
		r.Config.Delivery = &d
	}
	r.Owner.Tenants = slices.Clone(r.Owner.Tenants)
	return r
}

// CreateStream implements Store.
func (m *MemoryStore) CreateStream(_ context.Context, rec StreamRecord, maxPerOwner int) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.streams {
		if s.rec.Owner.ID == rec.Owner.ID {
			n++
		}
	}
	if maxPerOwner > 0 && n >= maxPerOwner {
		return ErrStreamLimit
	}
	m.streams[rec.Config.StreamID] = &memStream{rec: cloneRecord(rec)}
	return nil
}

// GetStream implements Store.
func (m *MemoryStore) GetStream(_ context.Context, id string) (*StreamRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[id]
	if !ok {
		return nil, ErrStreamNotFound
	}
	r := cloneRecord(s.rec)
	return &r, nil
}

// ListStreams implements Store.
func (m *MemoryStore) ListStreams(_ context.Context, ownerID string) ([]StreamRecord, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := []StreamRecord{}
	for _, s := range m.streams {
		if ownerID == "" || s.rec.Owner.ID == ownerID {
			out = append(out, cloneRecord(s.rec))
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Config.StreamID < out[j].Config.StreamID })
	return out, nil
}

// UpdateStream implements Store.
func (m *MemoryStore) UpdateStream(_ context.Context, rec StreamRecord) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[rec.Config.StreamID]
	if !ok {
		return ErrStreamNotFound
	}
	s.rec = cloneRecord(rec)
	return nil
}

// DeleteStream implements Store.
func (m *MemoryStore) DeleteStream(_ context.Context, id string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, ok := m.streams[id]; !ok {
		return ErrStreamNotFound
	}
	delete(m.streams, id)
	return nil
}

// Enqueue implements Store.
func (m *MemoryStore) Enqueue(_ context.Context, streamID string, sets []QueuedSET, maxQueue int) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[streamID]
	if !ok {
		return 0, nil
	}
	for _, q := range sets {
		q.Revocation, q.Attempts = queuedRevocation(q), 0
		s.queue = append(s.queue, memQueued{QueuedSET: q})
	}
	dropped := 0
	if over := len(s.queue) - maxQueue; maxQueue > 0 && over > 0 {
		kept := make([]memQueued, 0, len(s.queue))
		for _, q := range s.queue {
			if dropped < over && evictableSET(q.Token) {
				dropped++
				continue
			}
			kept = append(kept, q)
		}
		s.queue = kept
	}
	return dropped, nil
}

// ClearQueue implements Store.
func (m *MemoryStore) ClearQueue(_ context.Context, streamID string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[streamID]
	if !ok {
		return 0, nil
	}
	n := len(s.queue)
	s.queue = nil
	return n, nil
}

// Pending implements Store.
func (m *MemoryStore) Pending(_ context.Context, streamID string, limit int) ([]QueuedSET, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[streamID]
	if !ok {
		return nil, false, ErrStreamNotFound
	}
	var out []QueuedSET
	for i, q := range s.queue {
		if i >= limit {
			return out, true, nil
		}
		out = append(out, q.QueuedSET)
	}
	return out, false, nil
}

// Ack implements Store.
func (m *MemoryStore) Ack(_ context.Context, streamID string, jtis []string) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[streamID]
	if !ok || len(jtis) == 0 {
		return 0, nil
	}
	done := map[string]bool{}
	for _, j := range jtis {
		done[j] = true
	}
	keep := s.queue[:0]
	n := 0
	for _, q := range s.queue {
		if done[q.JTI] {
			n++
			continue
		}
		keep = append(keep, q)
	}
	s.queue = keep
	return n, nil
}

// leaseMS is a lease end at the stores' millisecond precision (the claim token DeferPush compares).
func leaseMS(t time.Time) time.Time { return time.UnixMilli(t.UnixMilli()) }

// ClaimPush implements Store.
func (m *MemoryStore) ClaimPush(_ context.Context, streamID string, now time.Time, lease time.Duration, lane PushLane) (*QueuedSET, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[streamID]
	if !ok {
		return nil, ErrStreamNotFound
	}
	for i := range s.queue {
		q := &s.queue[i]
		if q.leaseUntil.After(now) || (lane == LaneRevocation && !q.Revocation) {
			continue
		}
		q.leaseUntil = leaseMS(now.Add(lease))
		q.Attempts++
		out := q.QueuedSET
		out.Revocation, out.LeaseUntil = q.Revocation || fixedRevocationSET(q.Token), q.leaseUntil
		return &out, nil
	}
	return nil, nil
}

// DeferPush implements Store.
func (m *MemoryStore) DeferPush(_ context.Context, streamID, jti string, leaseUntil, notBefore time.Time) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	s, ok := m.streams[streamID]
	if !ok {
		return false, nil
	}
	for i := range s.queue {
		if s.queue[i].JTI == jti && s.queue[i].leaseUntil.Equal(leaseMS(leaseUntil)) {
			s.queue[i].leaseUntil = notBefore
			return true, nil
		}
	}
	return false, nil
}

// LogEvent implements Store.
func (m *MemoryStore) LogEvent(_ context.Context, ev LoggedEvent) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.events = append(m.events, ev)
	return nil
}

// EventsSince implements Store.
func (m *MemoryStore) EventsSince(_ context.Context, since time.Time, limit int) ([]LoggedEvent, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []LoggedEvent
	for _, e := range m.events {
		if !e.At.Before(since) {
			out = append(out, e)
		}
	}
	if limit > 0 && len(out) > limit {
		out = out[len(out)-limit:]
	}
	return out, nil
}

// ExpireRevocations implements Store.
func (m *MemoryStore) ExpireRevocations(_ context.Context, before time.Time, limit int) ([]ExpiredSET, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []ExpiredSET
	ids := slices.Sorted(maps.Keys(m.streams))
	for _, id := range ids {
		s := m.streams[id]
		keep := s.queue[:0]
		for _, q := range s.queue {
			if len(out) < limit && q.At.Before(before) && (q.Revocation || fixedRevocationSET(q.Token)) {
				r := q.QueuedSET
				r.Revocation = true
				out = append(out, ExpiredSET{Stream: id, QueuedSET: r})
				continue
			}
			keep = append(keep, q)
		}
		s.queue = keep
	}
	return out, nil
}

// Purge implements Store.
func (m *MemoryStore) Purge(_ context.Context, queueBefore, eventsBefore time.Time) (int, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	n := 0
	for _, s := range m.streams {
		keep := s.queue[:0]
		for _, q := range s.queue {
			if q.At.Before(queueBefore) {
				n++
				continue
			}
			keep = append(keep, q)
		}
		s.queue = keep
	}
	keep := m.events[:0]
	for _, e := range m.events {
		if !e.At.Before(eventsBefore) {
			keep = append(keep, e)
		}
	}
	m.events = keep
	return n, nil
}

var _ Store = (*MemoryStore)(nil)
