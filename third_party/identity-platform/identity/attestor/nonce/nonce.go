// Package nonce issues server-generated, single-use nonces for attestors that need freshness (TPM
// credential activation, Azure attested data). A nonce is stored with a binding (e.g. the hash of the TPM
// EK certificate and AK the challenge was made for) and can be consumed exactly once before it expires.
//
// Ported from vertix zero-trust internal/attestor/noncestore.go (atomic single use, scope/tenant isolated
// keys, fail closed on store errors), changed from client-chosen to server-issued nonces with a binding.
//
// High availability: Memory is per process. With several provider replicas a nonce issued by one replica
// must be consumable on another, so they need a shared Store, e.g. Redis "SET <scope>:<nonce> <binding>
// NX PXAT <exp>" for Put and "GETDEL <scope>:<nonce>" for Take (both single atomic commands), or a SQL
// table with a primary key on (scope, nonce), an expiry column, and DELETE ... RETURNING for Take. A shared
// store must keep Memory's fairness: bound what one client (ClientFrom(ctx)) holds and evict from the largest
// holder when full, never refuse newcomers because one client filled it.
package nonce

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"sync"
	"time"
)

// Errors. Callers must refuse the attestation on any non-nil error (fail closed).
var (
	ErrUnknown = errors.New("nonce: unknown, expired or already used")
	ErrExists  = errors.New("nonce: already issued")
	ErrFull    = errors.New("nonce: store full")
)

// Store keeps issued nonces. Put must fail with ErrExists when key is present and unexpired; Take must
// atomically return and delete the binding (ErrUnknown when absent or expired). Any other error (a shared
// store being unreachable) is returned as is.
type Store interface {
	Put(ctx context.Context, key string, binding []byte, exp, now time.Time) error
	Take(ctx context.Context, key string, now time.Time) ([]byte, error)
}

type entry struct {
	binding []byte
	exp     time.Time
	client  string
	seq     uint64
}

// ref is a queued reference to an entry; it is stale when the entry was taken, evicted or replaced.
type ref struct {
	key string
	seq uint64
}

// clientKey is the context key of the requesting client's identity (see WithClient).
type clientKey struct{}

// WithClient tags ctx with the identity of the client a nonce is issued to (e.g. its source IP), so the
// Memory store can bound what one client holds. An untagged request counts as client "".
func WithClient(ctx context.Context, client string) context.Context {
	return context.WithValue(ctx, clientKey{}, client)
}

// ClientFrom returns the client identity set by WithClient ("" when none).
func ClientFrom(ctx context.Context) string {
	c, _ := ctx.Value(clientKey{}).(string)
	return c
}

// Eviction reasons reported by Memory.Evictions.
const (
	EvictClientCap = "client_cap" // the client already held PerClient unexpired nonces: its oldest was dropped
	EvictCapacity  = "capacity"   // the store was full: the oldest nonce of the client holding the most was dropped
)

// Memory is the in-process Store, bounded to Max unexpired entries (default 100000) and PerClient entries per
// client (WithClient; default 64).
//
// Fairness: the store cannot be monopolised by one client. A client at its PerClient limit evicts its own
// oldest nonce; when the store is full (after dropping expired entries) the oldest nonce of the client that
// holds the MOST entries is evicted, so a newcomer always gets a slot and a flooding client only ever displaces
// its own nonces first. An evicted nonce fails Take with ErrUnknown (the client asks for a new one).
type Memory struct {
	Max       int
	PerClient int
	mu        sync.Mutex
	entries   map[string]entry
	seq       uint64
	order     []ref            // all entries in issue order (expiry order for one TTL); stale refs skipped
	byClient  map[string][]ref // per client, issue order
	held      map[string]int   // live entries per client
	evictions map[string]uint64
}

// NewMemory returns an in-process store holding at most max unexpired nonces (64 per client).
func NewMemory(max int) *Memory {
	if max <= 0 {
		max = 100000
	}
	return &Memory{Max: max, entries: map[string]entry{}, byClient: map[string][]ref{}, held: map[string]int{},
		evictions: map[string]uint64{}}
}

func (m *Memory) perClient() int {
	if m.PerClient > 0 && m.PerClient < m.Max {
		return m.PerClient
	}
	if m.Max < 64 {
		return m.Max
	}
	return 64
}

// live reports whether r still names the stored entry.
func (m *Memory) live(r ref) bool {
	e, ok := m.entries[r.key]
	return ok && e.seq == r.seq
}

// drop removes key (which must be present) and updates the client accounting.
func (m *Memory) drop(key string) {
	e := m.entries[key]
	delete(m.entries, key)
	if m.held[e.client]--; m.held[e.client] <= 0 {
		delete(m.held, e.client)
		delete(m.byClient, e.client)
	}
}

// purgeExpired drops expired entries from the head of the issue order (amortised O(1)) and compacts the queues.
func (m *Memory) purgeExpired(now time.Time) {
	i := 0
	for ; i < len(m.order); i++ {
		r := m.order[i]
		if !m.live(r) {
			continue
		}
		if now.Before(m.entries[r.key].exp) {
			break
		}
		m.drop(r.key)
	}
	m.order = m.order[i:]
	if len(m.order) > 2*len(m.entries)+1024 { // refs of taken entries pile up behind a live head
		m.order = m.compact(m.order)
	} else if cap(m.order) > 1024 && len(m.order) < cap(m.order)/4 {
		m.order = append([]ref(nil), m.order...)
	}
}

// compact returns the live refs of q (order kept).
func (m *Memory) compact(q []ref) []ref {
	out := make([]ref, 0, len(q)/2+1)
	for _, r := range q {
		if m.live(r) {
			out = append(out, r)
		}
	}
	return out
}

// evictOldestOf drops client's oldest live entry.
func (m *Memory) evictOldestOf(client, reason string) {
	q := m.byClient[client]
	for len(q) > 0 {
		r := q[0]
		q = q[1:]
		if m.live(r) {
			m.byClient[client] = q
			m.drop(r.key)
			m.evictions[reason]++
			return
		}
	}
	delete(m.byClient, client)
}

// Put implements Store.
func (m *Memory) Put(ctx context.Context, key string, binding []byte, exp, now time.Time) error {
	client := ClientFrom(ctx)
	m.mu.Lock()
	defer m.mu.Unlock()
	if e, ok := m.entries[key]; ok {
		if now.Before(e.exp) {
			return ErrExists
		}
		m.drop(key)
	}
	m.purgeExpired(now)
	if m.held[client] >= m.perClient() {
		m.evictOldestOf(client, EvictClientCap)
	}
	if len(m.entries) >= m.Max {
		top, n := client, -1
		for c, h := range m.held {
			if h > n || (h == n && c < top) {
				top, n = c, h
			}
		}
		m.evictOldestOf(top, EvictCapacity)
		if len(m.entries) >= m.Max {
			return ErrFull
		}
	}
	m.seq++
	m.entries[key] = entry{binding: append([]byte(nil), binding...), exp: exp, client: client, seq: m.seq}
	r := ref{key: key, seq: m.seq}
	m.order = append(m.order, r)
	q := append(m.byClient[client], r)
	m.held[client]++
	if len(q) > 2*m.held[client]+16 {
		q = m.compact(q)
	}
	m.byClient[client] = q
	return nil
}

// Take implements Store.
func (m *Memory) Take(_ context.Context, key string, now time.Time) ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	e, ok := m.entries[key]
	if !ok {
		return nil, ErrUnknown
	}
	m.drop(key)
	if !now.Before(e.exp) {
		return nil, ErrUnknown
	}
	return e.binding, nil
}

// Len returns the number of stored entries (expired ones included until purged).
func (m *Memory) Len() int {
	m.mu.Lock()
	defer m.mu.Unlock()
	return len(m.entries)
}

// Evictions returns how many unexpired nonces were evicted, by reason (EvictClientCap, EvictCapacity).
func (m *Memory) Evictions() map[string]uint64 {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make(map[string]uint64, len(m.evictions))
	for k, v := range m.evictions {
		out[k] = v
	}
	return out
}

// Issuer issues and consumes nonces in scopes (e.g. "tpm", "azure"); a nonce of one scope can never be
// consumed in another.
type Issuer struct {
	Store Store
	TTL   time.Duration // default 5m
	Now   func() time.Time
}

func (i *Issuer) now() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

func (i *Issuer) ttl() time.Duration {
	if i.TTL > 0 {
		return i.TTL
	}
	return 5 * time.Minute
}

func key(scope, nonce string) string { return scope + "\x00" + nonce }

// Issue returns a random 256-bit nonce (base64url) bound to binding, and its expiry.
func (i *Issuer) Issue(ctx context.Context, scope string, binding []byte) (string, time.Time, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", time.Time{}, err
	}
	n := base64.RawURLEncoding.EncodeToString(b)
	exp, err := i.Put(ctx, scope, n, binding)
	return n, exp, err
}

// IssueDigits returns a random decimal nonce of n digits (Azure IMDS accepts a 10-digit nonce), retrying
// a few times on collision.
func (i *Issuer) IssueDigits(ctx context.Context, scope string, n int, binding []byte) (string, time.Time, error) {
	if n <= 0 || n > 18 {
		return "", time.Time{}, fmt.Errorf("nonce: invalid digit count %d", n)
	}
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(int64(n)), nil)
	for try := 0; try < 5; try++ {
		v, err := rand.Int(rand.Reader, limit)
		if err != nil {
			return "", time.Time{}, err
		}
		s := fmt.Sprintf("%0*d", n, v)
		exp, err := i.Put(ctx, scope, s, binding)
		if errors.Is(err, ErrExists) {
			continue
		}
		return s, exp, err
	}
	return "", time.Time{}, ErrExists
}

// Put stores a server-chosen nonce (e.g. a hash of a TPM credential secret) and returns its expiry.
func (i *Issuer) Put(ctx context.Context, scope, nonce string, binding []byte) (time.Time, error) {
	if i.Store == nil {
		return time.Time{}, errors.New("nonce: no store")
	}
	if scope == "" || nonce == "" {
		return time.Time{}, errors.New("nonce: empty scope or nonce")
	}
	now := i.now()
	exp := now.Add(i.ttl())
	return exp, i.Store.Put(ctx, key(scope, nonce), binding, exp, now)
}

// Consume atomically uses a nonce and returns its binding.
func (i *Issuer) Consume(ctx context.Context, scope, nonce string) ([]byte, error) {
	if i.Store == nil {
		return nil, errors.New("nonce: no store")
	}
	if scope == "" || nonce == "" || len(nonce) > 256 {
		return nil, ErrUnknown
	}
	return i.Store.Take(ctx, key(scope, nonce), i.now())
}
