package caep

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Delivery method URIs (SSF 1.0 §6.1).
const (
	DeliveryPush = "urn:ietf:rfc:8935"
	DeliveryPoll = "urn:ietf:rfc:8936"
)

// Stream status values (SSF 1.0 §8.1.2).
const (
	StatusEnabled  = "enabled"
	StatusPaused   = "paused"
	StatusDisabled = "disabled"
)

// AllTenants in ReceiverIdentity.Tenants lets a platform receiver (e.g. a multi-tenant gateway) see the events
// of every tenant.
const AllTenants = "*"

// ReceiverIdentity is an authenticated stream-management / poll caller.
type ReceiverIdentity struct {
	ID      string   `json:"id"`      // stable id (SPIFFE ID or certificate CN); also the SET aud for its streams
	Tenants []string `json:"tenants"` // tenants whose events it may receive ("*" = all)
	// Platform: authenticated as a platform service (platform-CA certificate), not a tenant workload. Only
	// platform receivers may request PlatformEvents. It is decided when a stream is created or its events are
	// changed: EventsDelivered is stored with the stream.
	Platform bool `json:"platform,omitempty"`
	// Audience: the SET aud of the streams it creates, when its contract names one (e.g. entitlement's receiver
	// requires urn:vertix:entitlement:<env>:ssf); empty: ID.
	Audience string `json:"audience,omitempty"`
}

// supportedFor returns the event types receiver r may request.
func supportedFor(r *ReceiverIdentity) []string {
	if r != nil && r.Platform {
		return append(slices.Clone(SupportedEvents), PlatformEvents...)
	}
	return SupportedEvents
}

func (r *ReceiverIdentity) mayReceive(tenant string) bool {
	return tenant == "" || slices.Contains(r.Tenants, AllTenants) || slices.Contains(r.Tenants, tenant)
}

// Authenticator authenticates a receiver from its request (the STS uses the mTLS client certificate).
type Authenticator func(r *http.Request) (*ReceiverIdentity, error)

// TransmitterConfig configures a Transmitter.
type TransmitterConfig struct {
	Issuer       string // https URL; SETs carry it as iss, endpoints live below it
	JWKSURI      string
	Sign         func(payload []byte) (string, error) // compact JWS with typ secevent+jwt
	Authenticate Authenticator
	// Store holds streams, queues and the event log (default: NewMemoryStore(), one process only). A shared
	// store (SQLStore) lets several transmitter replicas serve the same streams.
	Store Store
	// MaxStreamsPerReceiver (default 4), MaxQueue per stream (default 10000; the oldest SET is dropped and
	// counted when full), Retention of an undelivered SET (default 24h), MinVerificationInterval (default 10s: entitlement's receiver heartbeats every 30 s with jitter, T4).
	MaxStreamsPerReceiver   int
	MaxQueue                int
	Retention               time.Duration
	MinVerificationInterval time.Duration
	// EventRetention: how long emitted events are kept so that a stream created later still receives them
	// (default 24h, the longest credential lifetime a signal guards; negative disables the backfill).
	EventRetention time.Duration
	// PushAllowed: push delivery (RFC 8935) to endpoint u is allowed. nil disables push (poll only), which is
	// the default: push means egress from the STS to a receiver-chosen URL.
	PushAllowed func(u *url.URL) bool
	PushClient  *http.Client
	// PushRescan: how often every replica re-reads the stream list to start/stop push workers (default 10s).
	PushRescan time.Duration
	Logger     *slog.Logger
	Now        func() time.Time
}

// streamAudience is the SET aud of the streams the receiver creates: its Audience, else its ID.
func (r *ReceiverIdentity) streamAudience() string {
	if r.Audience != "" {
		return r.Audience
	}
	return r.ID
}

// StreamConfig is the SSF stream configuration object.
type StreamConfig struct {
	StreamID                string    `json:"stream_id"`
	Iss                     string    `json:"iss"`
	Aud                     audience  `json:"aud"`
	EventsSupported         []string  `json:"events_supported"`
	EventsRequested         []string  `json:"events_requested"`
	EventsDelivered         []string  `json:"events_delivered"`
	Delivery                *Delivery `json:"delivery"`
	MinVerificationInterval int       `json:"min_verification_interval,omitempty"`
	Description             string    `json:"description,omitempty"`
}

// Delivery is the stream's delivery method.
type Delivery struct {
	Method              string `json:"method"`
	EndpointURL         string `json:"endpoint_url,omitempty"`
	AuthorizationHeader string `json:"authorization_header,omitempty"`
}

// Stats are this process's transmitter counters (Streams is read from the store).
type Stats struct {
	Streams   int `json:"streams"`
	Emitted   int `json:"emitted"`   // events handed to Emit
	Queued    int `json:"queued"`    // SETs queued (one per matching stream, including backfill)
	Delivered int `json:"delivered"` // SETs acknowledged (poll) or accepted (push)
	Dropped   int `json:"dropped"`   // SETs dropped (queue full, retention, stream disabled)
	Backfill  int `json:"backfill"`  // SETs queued for a new stream from the event log
	Errors    int `json:"errors"`    // store or signing failures
	// SetsByType: SETs signed by this process per canonical event type URN (every queued SET is signed, so this
	// is queued and backfilled SETs split by type; trust-registry contract 1.3.0 sts_ssf_sets_emitted_total).
	SetsByType map[string]int `json:"sets_by_type"`
	// DeadLetters: push SETs dropped after a permanent rejection (classifyPush), per status code and class
	// ("revocation" | "other"), and revocation-class SETs dropped undelivered by retention (code 0); reason is
	// DeadLetterRejected or DeadLetterRetentionExpired; sts_ssf_push_dead_letter_total.
	DeadLetters []DeadLetterCount `json:"dead_letters,omitempty"`
}

// DeadLetterCount is one sts_ssf_push_dead_letter_total series.
type DeadLetterCount struct {
	Code   int    `json:"code"`
	Class  string `json:"class"`
	Reason string `json:"reason"`
	N      int    `json:"n"`
}

// Dead-letter reasons (DeadLetter.Reason, the metric's reason label; a closed set).
const (
	// DeadLetterRejected: the push receiver rejected the SET permanently (classifyPush).
	DeadLetterRejected = "rejected"
	// DeadLetterRetentionExpired: a revocation-class SET was still undelivered after Retention.
	DeadLetterRetentionExpired = "retention_expired"
)

// DeadLetter is a push SET a receiver rejected permanently, or a revocation-class SET still undelivered after
// Retention (Reason DeadLetterRetentionExpired, Code 0): removed from the queue and kept in a bounded
// in-process list (Transmitter.DeadLetters, the newest maxDeadLetters).
type DeadLetter struct {
	Stream string    `json:"stream"`
	JTI    string    `json:"jti"`
	Types  []string  `json:"types"`
	Tenant string    `json:"tenant,omitempty"`
	Code   int       `json:"code"`
	Class  string    `json:"class"`
	Reason string    `json:"reason"`
	At     time.Time `json:"at"`
}

const maxDeadLetters = 256

// Transmitter is an SSF transmitter. Its state lives in a Store (see Store for the replica model). Safe for
// concurrent use.
type Transmitter struct {
	cfg TransmitterConfig
	st  Store

	emitted, queued, delivered, dropped, backfill, errs atomic.Int64
	// setsByType: signed SETs per canonical event type (a closed set of URNs, so bounded cardinality)
	setsByType sync.Map // string -> *atomic.Int64

	dlMu        sync.Mutex
	deadLetters []DeadLetter        // newest last, at most maxDeadLetters
	dlCounts    map[[3]string]int64 // {code, class, reason} -> count

	mu      sync.Mutex
	pushers map[string]*pusher // stream id -> local push worker
	// pusherGen counts started pushers, so the supervisor never stops one started after its stream list was read
	pusherGen uint64
	ctx       context.Context
	stop      context.CancelFunc
	wg        sync.WaitGroup
}

// pusher is the local push worker pair of one stream: a LaneAny loop and a LaneRevocation loop.
type pusher struct {
	cancel context.CancelFunc
	gen    uint64           // Transmitter.pusherGen when started
	wake   [2]chan struct{} // indexed by PushLane
}

// NewTransmitter validates cfg.
func NewTransmitter(cfg TransmitterConfig) (*Transmitter, error) {
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("caep: transmitter issuer must be an https URL: %q", cfg.Issuer)
	}
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	if cfg.Sign == nil || cfg.Authenticate == nil {
		return nil, errors.New("caep: transmitter needs Sign and Authenticate")
	}
	if cfg.MaxStreamsPerReceiver <= 0 {
		cfg.MaxStreamsPerReceiver = 4
	}
	if cfg.MaxQueue <= 0 {
		cfg.MaxQueue = 10000
	}
	if cfg.Retention <= 0 {
		cfg.Retention = 24 * time.Hour
	}
	if cfg.EventRetention == 0 {
		cfg.EventRetention = 24 * time.Hour
	}
	if cfg.MinVerificationInterval <= 0 {
		cfg.MinVerificationInterval = 10 * time.Second
	}
	if cfg.PushClient == nil {
		cfg.PushClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.PushRescan <= 0 {
		cfg.PushRescan = 10 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Store == nil {
		cfg.Store = NewMemoryStore()
	}
	ctx, stop := context.WithCancel(context.Background())
	t := &Transmitter{cfg: cfg, st: cfg.Store, pushers: map[string]*pusher{}, ctx: ctx, stop: stop, dlCounts: map[[3]string]int64{}}
	if cfg.PushAllowed != nil {
		t.wg.Add(1)
		go t.pushSupervisor()
	}
	return t, nil
}

// Close stops push workers.
func (t *Transmitter) Close() {
	t.stop()
	t.wg.Wait()
}

// Stats returns a snapshot of the counters.
func (t *Transmitter) Stats() Stats {
	s := Stats{Emitted: int(t.emitted.Load()), Queued: int(t.queued.Load()), Delivered: int(t.delivered.Load()),
		Dropped: int(t.dropped.Load()), Backfill: int(t.backfill.Load()), Errors: int(t.errs.Load()), SetsByType: map[string]int{}}
	t.setsByType.Range(func(k, v any) bool {
		s.SetsByType[k.(string)] = int(v.(*atomic.Int64).Load())
		return true
	})
	t.dlMu.Lock()
	for k, n := range t.dlCounts {
		c, _ := strconv.Atoi(k[0])
		s.DeadLetters = append(s.DeadLetters, DeadLetterCount{Code: c, Class: k[1], Reason: k[2], N: int(n)})
	}
	t.dlMu.Unlock()
	slices.SortFunc(s.DeadLetters, func(a, b DeadLetterCount) int {
		if a.Code != b.Code {
			return a.Code - b.Code
		}
		if c := strings.Compare(a.Class, b.Class); c != 0 {
			return c
		}
		return strings.Compare(a.Reason, b.Reason)
	})
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if all, err := t.st.ListStreams(ctx, ""); err == nil {
		s.Streams = len(all)
	}
	return s
}

// Configuration is the transmitter configuration metadata (SSF 1.0 §7.1).
func (t *Transmitter) Configuration() map[string]any {
	methods := []string{DeliveryPoll}
	if t.cfg.PushAllowed != nil {
		methods = append(methods, DeliveryPush)
	}
	return map[string]any{
		"spec_version":               "1_0",
		"issuer":                     t.cfg.Issuer,
		"jwks_uri":                   t.cfg.JWKSURI,
		"delivery_methods_supported": methods,
		"configuration_endpoint":     t.cfg.Issuer + "/ssf/stream",
		"status_endpoint":            t.cfg.Issuer + "/ssf/status",
		"verification_endpoint":      t.cfg.Issuer + "/ssf/verify",
		"authorization_schemes":      []map[string]string{{"spec_urn": "urn:ietf:rfc:8705"}},
		"default_subjects":           "ALL",
	}
}

func (r *StreamRecord) wants(ev *Event) bool {
	// canonical on both sides: a stream stored before the URN switch lists the legacy form
	return r.Status != StatusDisabled && slices.Contains(canonicalEventTypes(r.Config.EventsDelivered), CanonicalEventType(ev.Type)) &&
		r.Owner.mayReceive(ev.Subject.TenantID())
}

// Emit logs ev (for streams created later) and queues it for every enabled or paused stream that requested
// its type and may see its tenant. It returns the number of streams it was queued for. An error means the
// event was not recorded at all (store unreachable): the caller should report failure so the source retries.
func (t *Transmitter) Emit(ev Event) (int, error) {
	if err := ev.Validate(); err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	now := t.cfg.Now()
	if ev.Timestamp.IsZero() {
		ev.Timestamp = now
	}
	t.emitted.Add(1)
	// Log first, then list: a stream created concurrently either is in the list or backfills from a log that
	// already holds the event (at worst it receives it twice).
	if t.cfg.EventRetention > 0 {
		if err := t.st.LogEvent(ctx, LoggedEvent{Event: ev, At: now}); err != nil {
			t.errs.Add(1)
			return 0, fmt.Errorf("caep: log event: %w", err)
		}
	}
	streams, err := t.st.ListStreams(ctx, "")
	if err != nil {
		t.errs.Add(1)
		return 0, fmt.Errorf("caep: list streams: %w", err)
	}
	n := 0
	var firstErr error
	for i := range streams {
		s := &streams[i]
		if !s.wants(&ev) {
			continue
		}
		if err := t.enqueue(ctx, s, []Event{ev}); err != nil {
			t.cfg.Logger.Error("caep: queue SET failed", "stream", s.Config.StreamID, "error", err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		n++
	}
	t.cfg.Logger.Info("caep: event emitted", "type", ev.Type, "tenant", ev.Subject.TenantID(), "streams", n)
	if n == 0 && firstErr != nil && t.cfg.EventRetention <= 0 {
		return 0, firstErr
	}
	return n, nil
}

// enqueue signs one SET per event for stream s and queues them.
func (t *Transmitter) enqueue(ctx context.Context, s *StreamRecord, evs []Event) error {
	now := t.cfg.Now()
	sets := make([]QueuedSET, 0, len(evs))
	for i := range evs {
		jti := NewJTI()
		payload, err := evs[i].payload(t.cfg.Issuer, s.Config.Aud, jti, now)
		if err != nil {
			t.errs.Add(1)
			return err
		}
		tok, err := t.cfg.Sign(payload)
		if err != nil {
			t.errs.Add(1)
			return err
		}
		sets = append(sets, QueuedSET{JTI: jti, Token: tok, At: now, Class: evs[i].class()})
	}
	dropped, err := t.st.Enqueue(ctx, s.Config.StreamID, sets, t.cfg.MaxQueue)
	if err != nil {
		t.errs.Add(1)
		return err
	}
	t.queued.Add(int64(len(sets)))
	for i := range evs {
		c, _ := t.setsByType.LoadOrStore(CanonicalEventType(evs[i].Type), new(atomic.Int64))
		c.(*atomic.Int64).Add(1)
	}
	if dropped > 0 {
		t.dropped.Add(int64(dropped))
		t.cfg.Logger.Warn("caep: stream queue full; oldest SETs dropped", "stream", s.Config.StreamID, "dropped", dropped)
	}
	t.wakePusher(s.Config.StreamID)
	return nil
}

// Purge drops queued SETs older than Retention and logged events older than EventRetention. Run it
// periodically (RunPurge); with a shared store any replica may. A revocation-class SET past Retention is not
// dropped silently: it is dead-lettered first (expireRevocations); when that fails nothing is purged.
func (t *Transmitter) Purge(ctx context.Context) error {
	now := t.cfg.Now()
	evBefore := now.Add(-t.cfg.EventRetention)
	if t.cfg.EventRetention < 0 {
		evBefore = now
	}
	queueBefore := now.Add(-t.cfg.Retention)
	if err := t.expireRevocations(ctx, queueBefore); err != nil {
		return err
	}
	n, err := t.st.Purge(ctx, queueBefore, evBefore)
	if err != nil {
		return err
	}
	if n > 0 {
		t.dropped.Add(int64(n))
		t.cfg.Logger.Warn("caep: undelivered non-revocation SETs past retention dropped", "count", n)
	}
	return nil
}

const (
	// expireBatch bounds the revocation-class SETs one ExpireRevocations call removes (and holds in memory).
	expireBatch = 500
	// expireLogged bounds the per-SET ERROR lines of one Purge; the rest are summarized in one line.
	expireLogged = 32
)

// expireRevocations dead-letters the revocation-class SETs queued before before (reason retention_expired): a
// revocation that never reached its receiver is a security gap, alerted like a permanent rejection
// (alert=ssf_revocation_dead_letter). Retention is not extended: the SETs leave the queue.
func (t *Transmitter) expireRevocations(ctx context.Context, before time.Time) error {
	total := 0
	for {
		exp, err := t.st.ExpireRevocations(ctx, before, expireBatch)
		for i := range exp {
			e := &exp[i]
			types, tenant := t.recordDeadLetter(e.Stream, &e.QueuedSET, 0, DeadLetterRetentionExpired)
			if total < expireLogged {
				t.cfg.Logger.Error("caep: revocation-class SET undelivered after retention; dead-lettered (the receiver never applied it)",
					"alert", "ssf_revocation_dead_letter", "reason", DeadLetterRetentionExpired, "stream", e.Stream, "jti", e.JTI,
					"type", strings.Join(types, ","), "tenant", tenant, "attempts", e.Attempts, "queued_at", e.At)
			}
			total++
		}
		t.dropped.Add(int64(len(exp)))
		if err != nil {
			return fmt.Errorf("expire revocations: %w", err)
		}
		if len(exp) < expireBatch {
			break
		}
	}
	if total > expireLogged {
		t.cfg.Logger.Error("caep: revocation-class SETs undelivered after retention; dead-lettered (per-SET log lines capped)",
			"alert", "ssf_revocation_dead_letter", "reason", DeadLetterRetentionExpired, "count", total, "logged", expireLogged)
	}
	return nil
}

// RunPurge calls Purge every interval (default 1m) until ctx is done.
func (t *Transmitter) RunPurge(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = time.Minute
	}
	tk := time.NewTicker(interval)
	defer tk.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-tk.C:
			if err := t.Purge(ctx); err != nil && ctx.Err() == nil {
				t.errs.Add(1)
				t.cfg.Logger.Error("caep: purge failed", "error", err)
			}
		}
	}
}

// ---- HTTP ------------------------------------------------------------------------------------------------

// Register mounts the SSF endpoints on mux.
func (t *Transmitter) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /.well-known/ssf-configuration", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, t.Configuration())
	})
	mux.HandleFunc("/ssf/stream", t.auth(t.handleStream))
	mux.HandleFunc("/ssf/status", t.auth(t.handleStatus))
	mux.HandleFunc("POST /ssf/verify", t.auth(t.handleVerify))
	mux.HandleFunc("POST /ssf/poll/{id}", t.auth(t.handlePoll))
}

func (t *Transmitter) auth(h func(http.ResponseWriter, *http.Request, *ReceiverIdentity)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		id, err := t.cfg.Authenticate(r)
		if err != nil || id == nil || id.ID == "" {
			t.cfg.Logger.Info("caep: receiver authentication failed", "error", err)
			writeErr(w, http.StatusUnauthorized, "unauthorized", "receiver authentication failed")
			return
		}
		h(w, r, id)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, e, desc string) {
	writeJSON(w, code, map[string]string{"error": e, "error_description": desc})
}

func (t *Transmitter) storeErr(w http.ResponseWriter, op string, err error) {
	t.errs.Add(1)
	t.cfg.Logger.Error("caep: store failure", "op", op, "error", err)
	writeErr(w, http.StatusServiceUnavailable, "temporarily_unavailable", "stream state unavailable")
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	return dec.Decode(v)
}

// ownStream returns the caller's stream; found=false for an unknown or foreign stream (404: no existence
// oracle).
func (t *Transmitter) ownStream(ctx context.Context, id string, who *ReceiverIdentity) (*StreamRecord, bool, error) {
	if id == "" {
		return nil, false, nil
	}
	s, err := t.st.GetStream(ctx, id)
	if errors.Is(err, ErrStreamNotFound) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, err
	}
	if s.Owner.ID != who.ID {
		return nil, false, nil
	}
	return s, true, nil
}

func (t *Transmitter) handleStream(w http.ResponseWriter, r *http.Request, who *ReceiverIdentity) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodPost:
		var req StreamConfig
		if err := decode(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", "bad JSON")
			return
		}
		t.create(ctx, w, req, who)
	case http.MethodGet:
		if id := r.URL.Query().Get("stream_id"); id != "" {
			s, ok, err := t.ownStream(ctx, id, who)
			if err != nil {
				t.storeErr(w, "get stream", err)
				return
			}
			if !ok {
				writeErr(w, http.StatusNotFound, "not_found", "no such stream")
				return
			}
			writeJSON(w, http.StatusOK, s.Config)
			return
		}
		all, err := t.st.ListStreams(ctx, who.ID)
		if err != nil {
			t.storeErr(w, "list streams", err)
			return
		}
		out := []StreamConfig{}
		for _, s := range all {
			out = append(out, s.Config)
		}
		writeJSON(w, http.StatusOK, out)
	case http.MethodPatch, http.MethodPut:
		var req StreamConfig
		if err := decode(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", "bad JSON")
			return
		}
		s, ok, err := t.ownStream(ctx, req.StreamID, who)
		if err != nil {
			t.storeErr(w, "get stream", err)
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "not_found", "no such stream")
			return
		}
		if req.Delivery != nil && (req.Delivery.Method != s.Config.Delivery.Method || req.Delivery.EndpointURL != s.Config.Delivery.EndpointURL) {
			writeErr(w, http.StatusBadRequest, "invalid_request", "changing the delivery method is not supported; delete and re-create the stream")
			return
		}
		if r.Method == http.MethodPut || req.EventsRequested != nil {
			s.Config.EventsRequested = req.EventsRequested
			s.Config.EventsSupported = supportedFor(who)
			s.Config.EventsDelivered = intersect(req.EventsRequested, s.Config.EventsSupported)
		}
		if r.Method == http.MethodPut || req.Description != "" {
			s.Config.Description = req.Description
		}
		if err := t.st.UpdateStream(ctx, *s); err != nil {
			t.storeErr(w, "update stream", err)
			return
		}
		writeJSON(w, http.StatusOK, s.Config)
	case http.MethodDelete:
		s, ok, err := t.ownStream(ctx, r.URL.Query().Get("stream_id"), who)
		if err != nil {
			t.storeErr(w, "get stream", err)
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "not_found", "no such stream")
			return
		}
		if err := t.st.DeleteStream(ctx, s.Config.StreamID); err != nil && !errors.Is(err, ErrStreamNotFound) {
			t.storeErr(w, "delete stream", err)
			return
		}
		t.stopPusher(s.Config.StreamID)
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, PATCH, PUT, DELETE")
		writeErr(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
	}
}

// intersect returns the event types in a that b lists, in canonical form (a receiver may still request a
// legacy https://schemas.vertixcybersolutions.com type until LegacyEventTypesAcceptedUntil).
func intersect(a, b []string) []string {
	out := []string{}
	b = canonicalEventTypes(b)
	for _, x := range a {
		x = CanonicalEventType(x)
		if slices.Contains(b, x) && !slices.Contains(out, x) {
			out = append(out, x)
		}
	}
	return out
}

func (t *Transmitter) create(ctx context.Context, w http.ResponseWriter, req StreamConfig, who *ReceiverIdentity) {
	if req.StreamID != "" {
		writeErr(w, http.StatusBadRequest, "invalid_request", "stream_id is transmitter-supplied")
		return
	}
	if len(req.Description) > 256 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "description too long")
		return
	}
	d := req.Delivery
	if d == nil {
		d = &Delivery{Method: DeliveryPoll}
	}
	switch d.Method {
	case DeliveryPoll:
		if d.EndpointURL != "" {
			writeErr(w, http.StatusBadRequest, "invalid_request", "poll endpoint_url is transmitter-supplied")
			return
		}
	case DeliveryPush:
		u, err := url.Parse(d.EndpointURL)
		if t.cfg.PushAllowed == nil || err != nil || u.Scheme != "https" || u.Host == "" || !t.cfg.PushAllowed(u) {
			writeErr(w, http.StatusBadRequest, "invalid_request", "push delivery to this endpoint is not allowed")
			return
		}
	default:
		writeErr(w, http.StatusBadRequest, "invalid_request", "unsupported delivery method")
		return
	}
	id := NewJTI()
	if d.Method == DeliveryPoll {
		d = &Delivery{Method: DeliveryPoll, EndpointURL: t.cfg.Issuer + "/ssf/poll/" + id}
	}
	now := t.cfg.Now()
	rec := StreamRecord{Owner: ReceiverIdentity{ID: who.ID, Tenants: slices.Clone(who.Tenants)}, Status: StatusEnabled, Created: now,
		Config: StreamConfig{
			StreamID: id, Iss: t.cfg.Issuer, Aud: audience{who.streamAudience()}, EventsSupported: supportedFor(who),
			EventsRequested: req.EventsRequested, EventsDelivered: intersect(req.EventsRequested, supportedFor(who)),
			Delivery: d, MinVerificationInterval: int(t.cfg.MinVerificationInterval / time.Second), Description: req.Description,
		}}
	if err := t.st.CreateStream(ctx, rec, t.cfg.MaxStreamsPerReceiver); err != nil {
		if errors.Is(err, ErrStreamLimit) {
			writeErr(w, http.StatusConflict, "conflict", "stream limit reached for this receiver")
			return
		}
		t.storeErr(w, "create stream", err)
		return
	}
	n := t.backfillStream(ctx, &rec)
	if d.Method == DeliveryPush {
		t.ensurePusher(rec)
	}
	t.cfg.Logger.Info("caep: stream created", "stream", id, "receiver", who.ID, "tenants", strings.Join(who.Tenants, ","),
		"method", d.Method, "events", strings.Join(rec.Config.EventsDelivered, ","), "backfill", n)
	writeJSON(w, http.StatusCreated, rec.Config)
}

// backfillStream queues the logged events of the last EventRetention that the new stream would have
// received (at most MaxQueue, the newest). A failure is logged, not returned: the stream exists and new
// events reach it; only the backlog is missing.
func (t *Transmitter) backfillStream(ctx context.Context, rec *StreamRecord) int {
	if t.cfg.EventRetention <= 0 {
		return 0
	}
	logged, err := t.st.EventsSince(ctx, t.cfg.Now().Add(-t.cfg.EventRetention), t.cfg.MaxQueue)
	if err != nil {
		t.errs.Add(1)
		t.cfg.Logger.Error("caep: backfill: read event log failed", "stream", rec.Config.StreamID, "error", err)
		return 0
	}
	var evs []Event
	for i := range logged {
		if rec.wants(&logged[i].Event) {
			evs = append(evs, logged[i].Event)
		}
	}
	if len(evs) == 0 {
		return 0
	}
	if err := t.enqueue(ctx, rec, evs); err != nil {
		t.cfg.Logger.Error("caep: backfill failed", "stream", rec.Config.StreamID, "error", err)
		return 0
	}
	t.backfill.Add(int64(len(evs)))
	return len(evs)
}

func (t *Transmitter) handleStatus(w http.ResponseWriter, r *http.Request, who *ReceiverIdentity) {
	ctx := r.Context()
	switch r.Method {
	case http.MethodGet:
		s, ok, err := t.ownStream(ctx, r.URL.Query().Get("stream_id"), who)
		if err != nil {
			t.storeErr(w, "get stream", err)
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "not_found", "no such stream")
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"stream_id": s.Config.StreamID, "status": s.Status, "reason": s.Reason})
	case http.MethodPost:
		var req struct {
			StreamID string `json:"stream_id"`
			Status   string `json:"status"`
			Reason   string `json:"reason"`
		}
		if err := decode(r, &req); err != nil {
			writeErr(w, http.StatusBadRequest, "invalid_request", "bad JSON")
			return
		}
		switch req.Status {
		case StatusEnabled, StatusPaused, StatusDisabled:
		default:
			writeErr(w, http.StatusBadRequest, "invalid_request", "bad status")
			return
		}
		if len(req.Reason) > 256 {
			writeErr(w, http.StatusBadRequest, "invalid_request", "reason too long")
			return
		}
		s, ok, err := t.ownStream(ctx, req.StreamID, who)
		if err != nil {
			t.storeErr(w, "get stream", err)
			return
		}
		if !ok {
			writeErr(w, http.StatusNotFound, "not_found", "no such stream")
			return
		}
		s.Status, s.Reason = req.Status, req.Reason
		if err := t.st.UpdateStream(ctx, *s); err != nil {
			t.storeErr(w, "update stream", err)
			return
		}
		if s.Status == StatusDisabled {
			n, err := t.st.ClearQueue(ctx, s.Config.StreamID)
			if err != nil {
				t.storeErr(w, "clear queue", err)
				return
			}
			t.dropped.Add(int64(n))
		} else {
			t.wakePusher(s.Config.StreamID)
		}
		writeJSON(w, http.StatusOK, map[string]string{"stream_id": s.Config.StreamID, "status": s.Status, "reason": s.Reason})
	default:
		w.Header().Set("Allow", "GET, POST")
		writeErr(w, http.StatusMethodNotAllowed, "invalid_request", "method not allowed")
	}
}

func (t *Transmitter) handleVerify(w http.ResponseWriter, r *http.Request, who *ReceiverIdentity) {
	ctx := r.Context()
	var req struct {
		StreamID string `json:"stream_id"`
		State    string `json:"state"`
	}
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "bad JSON")
		return
	}
	if len(req.State) > 256 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "state too long")
		return
	}
	s, ok, err := t.ownStream(ctx, req.StreamID, who)
	if err != nil {
		t.storeErr(w, "get stream", err)
		return
	}
	if !ok {
		writeErr(w, http.StatusNotFound, "not_found", "no such stream")
		return
	}
	now := t.cfg.Now()
	if !s.LastVerify.IsZero() && now.Sub(s.LastVerify) < t.cfg.MinVerificationInterval {
		writeErr(w, http.StatusTooManyRequests, "too_many_requests", "verification requested too often")
		return
	}
	s.LastVerify = now
	if err := t.st.UpdateStream(ctx, *s); err != nil {
		t.storeErr(w, "update stream", err)
		return
	}
	ev := Event{Type: EventVerification, Subject: SubjectID{Format: FormatOpaque, ID: s.Config.StreamID}}
	if req.State != "" {
		ev.Claims = map[string]any{"state": req.State}
	}
	if err := t.enqueue(ctx, s, []Event{ev}); err != nil {
		writeErr(w, http.StatusInternalServerError, "server_error", "could not queue the verification event")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// PollRequest is the RFC 8936 poll request.
type PollRequest struct {
	MaxEvents         int                 `json:"maxEvents,omitempty"`
	ReturnImmediately bool                `json:"returnImmediately"`
	Ack               []string            `json:"ack,omitempty"`
	SetErrs           map[string]SETError `json:"setErrs,omitempty"`
}

// SETError is an RFC 8936 per-SET error.
type SETError struct {
	Err         string `json:"err"`
	Description string `json:"description"`
}

// PollResponse is the RFC 8936 poll response.
type PollResponse struct {
	Sets          map[string]string `json:"sets"`
	MoreAvailable bool              `json:"moreAvailable,omitempty"`
}

// handlePoll serves RFC 8936 polling. Long polling is not supported: the response is always immediate.
// Acknowledged and rejected (setErrs) SETs are removed; others are delivered again on the next poll.
func (t *Transmitter) handlePoll(w http.ResponseWriter, r *http.Request, who *ReceiverIdentity) {
	ctx := r.Context()
	var req PollRequest
	if err := decode(r, &req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid_request", "bad JSON")
		return
	}
	if req.MaxEvents <= 0 || req.MaxEvents > 1000 {
		req.MaxEvents = 100
	}
	if len(req.Ack)+len(req.SetErrs) > 2000 {
		writeErr(w, http.StatusBadRequest, "invalid_request", "too many acknowledgements")
		return
	}
	s, ok, err := t.ownStream(ctx, r.PathValue("id"), who)
	if err != nil {
		t.storeErr(w, "get stream", err)
		return
	}
	if !ok || s.Config.Delivery.Method != DeliveryPoll {
		writeErr(w, http.StatusNotFound, "not_found", "no such poll stream")
		return
	}
	done := slices.Clone(req.Ack)
	for j, e := range req.SetErrs {
		done = append(done, j)
		t.cfg.Logger.Warn("caep: receiver rejected SET", "stream", s.Config.StreamID, "jti", j, "err", e.Err, "description", e.Description)
	}
	if len(done) > 0 {
		n, err := t.st.Ack(ctx, s.Config.StreamID, done)
		if err != nil {
			t.storeErr(w, "ack", err)
			return
		}
		t.delivered.Add(int64(n))
	}
	resp := PollResponse{Sets: map[string]string{}}
	if s.Status == StatusEnabled {
		sets, more, err := t.st.Pending(ctx, s.Config.StreamID, req.MaxEvents)
		if err != nil && !errors.Is(err, ErrStreamNotFound) {
			t.storeErr(w, "pending", err)
			return
		}
		for _, q := range sets {
			resp.Sets[q.JTI] = q.Token
		}
		resp.MoreAvailable = more
	}
	writeJSON(w, http.StatusOK, resp)
}

// ---- push (RFC 8935) -------------------------------------------------------------------------------------

// pushSupervisor keeps one local worker per push stream in the store (each replica runs one; ClaimPush
// keeps a SET on one replica at a time).
func (t *Transmitter) pushSupervisor() {
	defer t.wg.Done()
	tk := time.NewTicker(t.cfg.PushRescan)
	defer tk.Stop()
	for {
		// a pusher started after the list was read (a stream created meanwhile) is not in it: keep it
		t.mu.Lock()
		gen := t.pusherGen
		t.mu.Unlock()
		ctx, cancel := context.WithTimeout(t.ctx, 10*time.Second)
		all, err := t.st.ListStreams(ctx, "")
		cancel()
		if err == nil {
			live := map[string]bool{}
			for _, s := range all {
				if s.Config.Delivery != nil && s.Config.Delivery.Method == DeliveryPush {
					live[s.Config.StreamID] = true
					t.ensurePusher(s)
				}
			}
			t.mu.Lock()
			for id, p := range t.pushers {
				if !live[id] && p.gen <= gen {
					p.cancel()
					delete(t.pushers, id)
				}
			}
			t.mu.Unlock()
		} else if t.ctx.Err() == nil {
			t.cfg.Logger.Warn("caep: push supervisor: list streams failed", "error", err)
		}
		select {
		case <-t.ctx.Done():
			return
		case <-tk.C:
		}
	}
}

func (t *Transmitter) ensurePusher(s StreamRecord) {
	if t.cfg.PushAllowed == nil || s.Config.Delivery == nil || s.Config.Delivery.Method != DeliveryPush {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.ctx.Err() != nil {
		return
	}
	if _, ok := t.pushers[s.Config.StreamID]; ok {
		return
	}
	ctx, cancel := context.WithCancel(t.ctx)
	t.pusherGen++
	p := &pusher{cancel: cancel, gen: t.pusherGen, wake: [2]chan struct{}{make(chan struct{}, 1), make(chan struct{}, 1)}}
	t.pushers[s.Config.StreamID] = p
	t.wg.Add(2)
	go t.pushLoop(ctx, s.Config.StreamID, p, LaneAny)
	go t.pushLoop(ctx, s.Config.StreamID, p, LaneRevocation)
}

func (t *Transmitter) stopPusher(id string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if p, ok := t.pushers[id]; ok {
		p.cancel()
		delete(t.pushers, id)
	}
}

func (t *Transmitter) wakePusher(id string) {
	t.mu.Lock()
	p := t.pushers[id]
	t.mu.Unlock()
	if p != nil {
		for _, w := range p.wake {
			select {
			case w <- struct{}{}:
			default:
			}
		}
	}
}

// pushLeaseMin bounds a claim: longer than one push attempt (PushClient timeout), so a SET is never
// delivered by two replicas at once unless one of them stalls past the lease.
const pushLeaseMin = 30 * time.Second

// pushIdle is how long an idle push loop waits for work when nothing wakes it (another replica's enqueue, a
// lease that expires).
const pushIdle = 5 * time.Second

// pushBackoff is a SET's own retry delay after its n-th failed attempt: 1 s doubling to 1 min.
func pushBackoff(attempts int) time.Duration {
	if attempts < 1 {
		attempts = 1
	}
	if attempts > 7 {
		return time.Minute
	}
	return min(time.Second<<(attempts-1), time.Minute)
}

// pushOutcome classifies a push attempt.
type pushOutcome int

const (
	pushDelivered pushOutcome = iota // 200/202: removed from the queue
	pushPermanent                    // dead-lettered (removed, recorded): see classifyPush
	pushTransient                    // retried later with the SET's own backoff
)

// classifyPush classifies a push answer. Losing a revocation is worse than retrying it, so the rule depends
// on the class:
//   - revocation-class: dead-lettered only on 400 and 422 (the receiver rejected its content, e.g.
//     tenant_unknown); every other failure is retried;
//   - any other SET: dead-lettered on 400, 409, 413, 415 and 422 (the content can never be accepted); every
//     other failure, including 401, 403 and 404 (bad receiver auth, an ingress 404 during a deploy), is retried.
//
// Network errors, timeouts, 5xx, 408, 429 and anything else are retried for both.
func classifyPush(code int, err error, revocation bool) pushOutcome {
	switch {
	case err != nil:
		return pushTransient
	case code == http.StatusOK || code == http.StatusAccepted:
		return pushDelivered
	case code == http.StatusBadRequest || code == http.StatusUnprocessableEntity:
		return pushPermanent
	case !revocation && (code == http.StatusConflict || code == http.StatusRequestEntityTooLarge || code == http.StatusUnsupportedMediaType):
		return pushPermanent
	default:
		return pushTransient
	}
}

// Lane backoff: after consecutive transient failures a push loop pauses before its next claim (base doubling
// to the cap; reset by any answer that is not transient), so a receiver that is down is not hit by every due
// SET at once. The revocation lane's cap is short: when the receiver recovers, a revocation waits at most that.
const (
	laneBackoffBase          = 200 * time.Millisecond
	laneBackoffCapRevocation = time.Second
	laneBackoffCapAny        = 5 * time.Second
)

func laneBackoff(fails int, lane PushLane) time.Duration {
	limit := laneBackoffCapAny
	if lane == LaneRevocation {
		limit = laneBackoffCapRevocation
	}
	if fails < 1 {
		return 0
	}
	if fails > 6 {
		return limit
	}
	return min(laneBackoffBase<<(fails-1), limit)
}

// revocationRetryAlert: a revocation-class SET still failing is logged at ERROR with
// alert=ssf_revocation_retrying on attempts 5, 10, 20, 40, ...
func revocationRetryAlert(attempt int) bool {
	if attempt < 5 || attempt%5 != 0 {
		return false
	}
	n := attempt / 5
	return n&(n-1) == 0
}

// retryLogged: the per-attempt WARN of a retried SET is logged on its first attempt and every 10th (DEBUG
// otherwise).
func retryLogged(attempt int) bool { return attempt == 1 || attempt%10 == 0 }

// pushLoop delivers a push stream's queue (RFC 8935) on one lane. Each replica runs two loops per stream: a
// LaneRevocation loop that claims revocation-class SETs only, oldest first, and a LaneAny loop that claims the
// oldest due SET of any class (no starvation; the claim lease keeps the two from pushing one SET at once). So a
// revocation never waits behind a normal SET in flight, in backoff or queued before it (push does not require
// ordering; receivers apply revocations idempotently).
//
// 200/202 removes the SET; a permanent rejection (classifyPush) dead-letters it (removed, counted, logged once);
// anything else is transient: the SET gets its own not-before (DeferPush, only while this worker still holds
// the claim: the larger of its exponential backoff and the receiver's Retry-After, capped at MaxRetryAfter),
// the lane pauses briefly (laneBackoff), and then moves on to other due SETs. A 429/503 Retry-After is also
// taken as the receiver's: the LaneAny loop pushes nothing until it passes, while the LaneRevocation loop keeps
// pushing revocation-class SETs (a revocation is worth one extra request to a busy receiver; that SET then
// backs off on its own if it is refused too).
func (t *Transmitter) pushLoop(ctx context.Context, id string, p *pusher, lane PushLane) {
	defer t.wg.Done()
	var hold, retryAt time.Time // receiver-wide Retry-After (LaneAny); earliest not-before this loop set
	fails := 0                  // consecutive transient failures on this lane
	idle := func(d time.Duration) bool {
		tm := time.NewTimer(max(d, time.Millisecond))
		defer tm.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-p.wake[lane]:
		case <-tm.C:
		}
		return true
	}
	pause := func(d time.Duration) bool { // not cut short by new work: that is the point
		tm := time.NewTimer(d)
		defer tm.Stop()
		select {
		case <-ctx.Done():
			return false
		case <-tm.C:
			return true
		}
	}
	for {
		s, err := t.st.GetStream(ctx, id)
		if errors.Is(err, ErrStreamNotFound) {
			t.stopPusher(id)
			return
		}
		if err != nil || s.Status != StatusEnabled {
			if !idle(pushIdle) {
				return
			}
			continue
		}
		now := t.cfg.Now()
		if !retryAt.IsZero() && !now.Before(retryAt) {
			retryAt = time.Time{}
		}
		if lane == LaneAny && now.Before(hold) {
			if !idle(hold.Sub(now)) {
				return
			}
			continue
		}
		lease := max(pushLeaseMin, t.cfg.PushClient.Timeout+5*time.Second)
		next, err := t.st.ClaimPush(ctx, id, now, lease, lane)
		if err != nil || next == nil {
			if err != nil && ctx.Err() == nil && !errors.Is(err, ErrStreamNotFound) {
				t.cfg.Logger.Warn("caep: push claim failed", "stream", id, "error", err)
			}
			d := pushIdle
			if !retryAt.IsZero() {
				d = min(d, retryAt.Sub(now))
			}
			if !idle(d) {
				return
			}
			continue
		}
		code, retryAfter, err := t.push(ctx, *s.Config.Delivery, next.Token)
		switch classifyPush(code, err, next.Revocation) {
		case pushDelivered:
			fails = 0
			if n, err := t.st.Ack(ctx, id, []string{next.JTI}); err == nil {
				t.delivered.Add(int64(n))
			}
		case pushPermanent:
			fails = 0
			if _, err := t.st.Ack(ctx, id, []string{next.JTI}); err == nil {
				t.deadLetter(id, next, code)
			}
		default:
			if ctx.Err() != nil {
				return // shutting down: the lease expires and any replica retries
			}
			wait := max(pushBackoff(next.Attempts), retryAfter)
			at := t.cfg.Now().Add(wait)
			if ok, err := t.st.DeferPush(ctx, id, next.JTI, next.LeaseUntil, at); err != nil {
				t.cfg.Logger.Warn("caep: push defer failed; retried when the lease ends", "stream", id, "jti", next.JTI, "error", err)
			} else if !ok {
				t.cfg.Logger.Debug("caep: push defer skipped: the SET was claimed again or removed", "stream", id, "jti", next.JTI)
			}
			if retryAt.IsZero() || at.Before(retryAt) {
				retryAt = at
			}
			if retryAfter > 0 && lane == LaneAny && (code == http.StatusTooManyRequests || code == http.StatusServiceUnavailable) {
				hold = t.cfg.Now().Add(retryAfter)
			}
			fails++
			t.logRetry(id, next, code, err, wait)
			if !pause(laneBackoff(fails, lane)) {
				return
			}
		}
	}
}

// logRetry logs a transient push failure, rate-limited per SET (retryLogged, revocationRetryAlert).
func (t *Transmitter) logRetry(stream string, q *QueuedSET, code int, err error, wait time.Duration) {
	const msg = "caep: push delivery failed; retrying"
	if q.Revocation && revocationRetryAlert(q.Attempts) {
		types, tenant := setSummary(q.Token)
		t.cfg.Logger.Error(msg, "alert", "ssf_revocation_retrying", "stream", stream, "jti", q.JTI, "type", strings.Join(types, ","),
			"tenant", tenant, "code", code, "error", err, "revocation_class", true, "attempt", q.Attempts, "retry_in", wait)
		return
	}
	lvl := slog.LevelDebug
	if retryLogged(q.Attempts) {
		lvl = slog.LevelWarn
	}
	t.cfg.Logger.Log(context.Background(), lvl, msg, "stream", stream, "jti", q.JTI, "code", code, "error", err,
		"revocation_class", q.Revocation, "attempt", q.Attempts, "retry_in", wait)
}

// deadLetter records a SET the receiver rejected permanently (already removed from the queue). A
// revocation-class dead letter means the receiver did not apply a revocation: logged at ERROR with
// alert=ssf_revocation_dead_letter. No tenant filtering here: whatever the receiver refused is recorded.
func (t *Transmitter) deadLetter(stream string, q *QueuedSET, code int) {
	types, tenant := t.recordDeadLetter(stream, q, code, DeadLetterRejected)
	if q.Revocation {
		t.cfg.Logger.Error("caep: push receiver rejected a revocation-class SET permanently; dead-lettered (the receiver did not apply it)",
			"alert", "ssf_revocation_dead_letter", "stream", stream, "jti", q.JTI, "type", strings.Join(types, ","), "tenant", tenant, "code", code)
		return
	}
	t.cfg.Logger.Warn("caep: push receiver rejected SET permanently; dead-lettered", "stream", stream, "jti", q.JTI,
		"type", strings.Join(types, ","), "tenant", tenant, "code", code)
}

// recordDeadLetter counts a dead letter (sts_ssf_push_dead_letter_total{code,class,reason}) and keeps its
// record; it returns the SET's event types and tenant for the log line.
func (t *Transmitter) recordDeadLetter(stream string, q *QueuedSET, code int, reason string) ([]string, string) {
	types, tenant := setSummary(q.Token)
	class := "other"
	if q.Revocation {
		class = "revocation"
	}
	d := DeadLetter{Stream: stream, JTI: q.JTI, Types: types, Tenant: tenant, Code: code, Class: class, Reason: reason, At: t.cfg.Now()}
	t.dlMu.Lock()
	t.dlCounts[[3]string{strconv.Itoa(code), class, reason}]++
	t.deadLetters = append(t.deadLetters, d)
	if len(t.deadLetters) > maxDeadLetters {
		t.deadLetters = slices.Clone(t.deadLetters[len(t.deadLetters)-maxDeadLetters:])
	}
	t.dlMu.Unlock()
	return types, tenant
}

// DeadLetters returns this process's newest dead-lettered push SETs (at most maxDeadLetters), oldest first.
func (t *Transmitter) DeadLetters() []DeadLetter {
	t.dlMu.Lock()
	defer t.dlMu.Unlock()
	return slices.Clone(t.deadLetters)
}

// MaxRetryAfter caps a push receiver's Retry-After.
const MaxRetryAfter = 5 * time.Minute

// parseRetryAfter reads a Retry-After header (RFC 9110 §10.2.3: delay-seconds or an HTTP-date), capped at
// MaxRetryAfter; 0 when absent or invalid.
func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	var d time.Duration
	if n, err := strconv.ParseInt(v, 10, 64); err == nil {
		if n <= 0 {
			return 0
		}
		d = time.Duration(min(n, int64(MaxRetryAfter/time.Second))) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		d = at.Sub(now)
	}
	return max(0, min(d, MaxRetryAfter))
}

func (t *Transmitter) push(ctx context.Context, d Delivery, token string) (int, time.Duration, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.EndpointURL, bytes.NewReader([]byte(token)))
	if err != nil {
		return 0, 0, err
	}
	req.Header.Set("Content-Type", "application/secevent+jwt")
	req.Header.Set("Accept", "application/json")
	if d.AuthorizationHeader != "" {
		req.Header.Set("Authorization", d.AuthorizationHeader)
	}
	resp, err := t.cfg.PushClient.Do(req)
	if err != nil {
		return 0, 0, err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 64<<10))
	// Retry-After is honoured on any failure that is retried (429/503 typically; also a revocation-class SET
	// retried after a 4xx); only 429/503 pause the receiver's normal SETs (pushLoop)
	var ra time.Duration
	if resp.StatusCode >= 400 {
		ra = parseRetryAfter(resp.Header.Get("Retry-After"), t.cfg.Now())
	}
	return resp.StatusCode, ra, nil
}
