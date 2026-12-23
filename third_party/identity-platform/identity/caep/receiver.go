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
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/jwks"
)

// ReceiverConfig configures a polling SSF receiver.
type ReceiverConfig struct {
	// Issuer is the transmitter's issuer (https); its /.well-known/ssf-configuration is read on start.
	Issuer string
	// HTTPClient authenticates the receiver (mTLS with the workload certificate) and trusts the transmitter.
	HTTPClient *http.Client
	// Description names this receiver's stream; an existing stream of the caller with the same description is
	// reused instead of creating another one (restarts do not leak streams).
	Description string
	// EventsRequested (default: session-revoked and credential-change).
	EventsRequested []string
	PollInterval    time.Duration // default 10s
	MaxEvents       int           // default 100
	// Handle is called once per verified SET (verification events are handled internally). It must not block.
	Handle func(*SET)
	Logger *slog.Logger
	Now    func() time.Time
}

// ReceiverStatus is observable state.
type ReceiverStatus struct {
	StreamID  string
	Connected bool      // the last poll succeeded
	LastPoll  time.Time // last successful poll
	Received  int       // SETs verified and handed to Handle
	Rejected  int       // SETs that failed verification
}

// Receiver polls an SSF transmitter (RFC 8936) and verifies every SET against the transmitter's JWKS.
type Receiver struct {
	cfg  ReceiverConfig
	keys *jwks.Cache

	mu       sync.Mutex
	meta     *transmitterMeta
	stream   *StreamConfig
	pending  []string            // jtis to acknowledge on the next poll
	setErrs  map[string]SETError // jtis to reject on the next poll
	status   ReceiverStatus
	verifyAt time.Time
}

type transmitterMeta struct {
	Issuer                string   `json:"issuer"`
	JWKSURI               string   `json:"jwks_uri"`
	ConfigurationEndpoint string   `json:"configuration_endpoint"`
	VerificationEndpoint  string   `json:"verification_endpoint"`
	DeliveryMethods       []string `json:"delivery_methods_supported"`
}

// NewReceiver validates cfg.
func NewReceiver(cfg ReceiverConfig) (*Receiver, error) {
	if !strings.HasPrefix(cfg.Issuer, "https://") {
		return nil, fmt.Errorf("caep: receiver issuer must be https: %q", cfg.Issuer)
	}
	cfg.Issuer = strings.TrimSuffix(cfg.Issuer, "/")
	if cfg.HTTPClient == nil || cfg.Handle == nil {
		return nil, errors.New("caep: receiver needs HTTPClient and Handle")
	}
	if cfg.Description == "" {
		cfg.Description = "identity-platform receiver"
	}
	if len(cfg.EventsRequested) == 0 {
		cfg.EventsRequested = []string{EventSessionRevoked, EventCredentialChange}
	}
	if cfg.PollInterval <= 0 {
		cfg.PollInterval = 10 * time.Second
	}
	if cfg.MaxEvents <= 0 {
		cfg.MaxEvents = 100
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.Default()
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Receiver{cfg: cfg, setErrs: map[string]SETError{},
		keys: jwks.New(jwks.Config{Client: cfg.HTTPClient, MinInterval: 5 * time.Second, Now: cfg.Now})}, nil
}

// Status returns a snapshot.
func (r *Receiver) Status() ReceiverStatus {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.status
}

// Run polls until ctx is done, re-discovering and re-creating the stream after errors (e.g. a transmitter
// restart, which loses in-memory streams).
func (r *Receiver) Run(ctx context.Context) {
	backoff := time.Second
	for {
		_, err := r.PollOnce(ctx)
		wait := r.cfg.PollInterval
		if err != nil {
			r.cfg.Logger.Warn("caep: poll failed", "error", err, "retry_in", backoff)
			wait, backoff = backoff, min(backoff*2, time.Minute)
		} else {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

func (r *Receiver) do(ctx context.Context, method, u string, body any, out any) (int, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, u, rd)
	if err != nil {
		return 0, err
	}
	req.Header.Set("Accept", "application/json")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := r.cfg.HTTPClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if resp.StatusCode/100 != 2 {
		return resp.StatusCode, fmt.Errorf("%s %s: HTTP %d", method, u, resp.StatusCode)
	}
	if out != nil && len(b) > 0 {
		if err := json.Unmarshal(b, out); err != nil {
			return resp.StatusCode, fmt.Errorf("%s %s: %w", method, u, err)
		}
	}
	return resp.StatusCode, nil
}

// ensureStream discovers the transmitter and finds or creates this receiver's poll stream.
func (r *Receiver) ensureStream(ctx context.Context) (*transmitterMeta, *StreamConfig, error) {
	r.mu.Lock()
	m, s := r.meta, r.stream
	r.mu.Unlock()
	if m != nil && s != nil {
		return m, s, nil
	}
	if m == nil {
		var meta transmitterMeta
		if _, err := r.do(ctx, http.MethodGet, r.cfg.Issuer+"/.well-known/ssf-configuration", nil, &meta); err != nil {
			return nil, nil, err
		}
		if meta.Issuer != r.cfg.Issuer || !strings.HasPrefix(meta.JWKSURI, "https://") || !strings.HasPrefix(meta.ConfigurationEndpoint, "https://") {
			return nil, nil, fmt.Errorf("caep: transmitter metadata invalid (issuer %q)", meta.Issuer)
		}
		if !slices.Contains(meta.DeliveryMethods, DeliveryPoll) {
			return nil, nil, errors.New("caep: transmitter does not support poll delivery")
		}
		m = &meta
	}
	var streams []StreamConfig
	if _, err := r.do(ctx, http.MethodGet, m.ConfigurationEndpoint, nil, &streams); err != nil {
		return nil, nil, err
	}
	for i := range streams {
		if streams[i].Description == r.cfg.Description && streams[i].Delivery != nil && streams[i].Delivery.Method == DeliveryPoll {
			s = &streams[i]
			break
		}
	}
	if s == nil {
		var created StreamConfig
		if _, err := r.do(ctx, http.MethodPost, m.ConfigurationEndpoint, StreamConfig{
			EventsRequested: r.cfg.EventsRequested, Delivery: &Delivery{Method: DeliveryPoll}, Description: r.cfg.Description,
		}, &created); err != nil {
			return nil, nil, err
		}
		s = &created
		r.cfg.Logger.Info("caep: stream created", "stream", s.StreamID, "events", strings.Join(s.EventsDelivered, ","))
	}
	if s.Delivery == nil || !strings.HasPrefix(s.Delivery.EndpointURL, "https://") || len(s.Aud) == 0 {
		return nil, nil, errors.New("caep: stream has no https poll endpoint or no aud")
	}
	r.mu.Lock()
	r.meta, r.stream = m, s
	r.status.StreamID = s.StreamID
	r.mu.Unlock()
	return m, s, nil
}

// PollOnce polls (acknowledging what the previous poll delivered) and handles the SETs returned, polling
// again at once while the transmitter reports more available (at most 10 rounds). It returns the number of
// SETs handed to Handle.
func (r *Receiver) PollOnce(ctx context.Context) (int, error) {
	total := 0
	for range 10 {
		n, more, err := r.poll(ctx)
		total += n
		if err != nil || !more {
			return total, err
		}
	}
	return total, nil
}

func (r *Receiver) poll(ctx context.Context) (int, bool, error) {
	m, s, err := r.ensureStream(ctx)
	if err != nil {
		r.setConnected(false)
		return 0, false, err
	}
	r.mu.Lock()
	req := PollRequest{MaxEvents: r.cfg.MaxEvents, ReturnImmediately: true, Ack: r.pending}
	if len(r.setErrs) > 0 {
		req.SetErrs = r.setErrs
	}
	r.mu.Unlock()
	var resp PollResponse
	code, err := r.do(ctx, http.MethodPost, s.Delivery.EndpointURL, req, &resp)
	if err != nil {
		if code == http.StatusNotFound || code == http.StatusUnauthorized {
			r.mu.Lock()
			r.stream, r.pending, r.setErrs = nil, nil, map[string]SETError{} // re-create on the next attempt
			r.mu.Unlock()
		}
		r.setConnected(false)
		return 0, false, err
	}
	r.mu.Lock()
	r.pending, r.setErrs = nil, map[string]SETError{}
	r.mu.Unlock()
	n := 0
	for jti, tok := range resp.Sets {
		set, err := VerifySET(tok, r.keyFunc(ctx, m.JWKSURI), m.Issuer, s.Aud[0], r.cfg.Now())
		r.mu.Lock()
		if err != nil || set.JTI != jti {
			r.status.Rejected++
			r.setErrs[jti] = SETError{Err: "invalid_request", Description: "SET verification failed"}
			r.mu.Unlock()
			r.cfg.Logger.Warn("caep: rejected SET", "jti", jti, "error", err)
			continue
		}
		r.pending = append(r.pending, jti)
		r.mu.Unlock()
		if set.EventType() == EventVerification {
			r.cfg.Logger.Info("caep: verification event received", "stream", s.StreamID, "state", set.ClaimString("state"))
			continue
		}
		r.cfg.Handle(set)
		n++
		r.mu.Lock()
		r.status.Received++
		r.mu.Unlock()
	}
	r.setConnected(true)
	return n, resp.MoreAvailable, nil
}

func (r *Receiver) setConnected(ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.status.Connected = ok
	if ok {
		r.status.LastPoll = r.cfg.Now()
	}
}

func (r *Receiver) keyFunc(ctx context.Context, uri string) KeyFunc {
	return func(kid string) (jose.JSONWebKey, error) { return r.keys.Key(ctx, uri, kid) }
}

// RequestVerification asks the transmitter for a verification event (SSF §8.1.4).
func (r *Receiver) RequestVerification(ctx context.Context, state string) error {
	m, s, err := r.ensureStream(ctx)
	if err != nil {
		return err
	}
	if m.VerificationEndpoint == "" {
		return errors.New("caep: transmitter has no verification endpoint")
	}
	_, err = r.do(ctx, http.MethodPost, m.VerificationEndpoint, map[string]string{"stream_id": s.StreamID, "state": state}, nil)
	return err
}

// PushHandler returns an RFC 8935 push endpoint for a push stream: each SET is verified against jwksURI with
// iss and aud, then handed to handle. Authentication of the transmitter is the SET signature itself; the
// caller may additionally require mTLS on the listener.
func PushHandler(keys *jwks.Cache, jwksURI, iss, aud string, handle func(*SET), now func() time.Time) http.Handler {
	if now == nil {
		now = time.Now
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/secevent+jwt") {
			writeJSON(w, http.StatusBadRequest, SETError{Err: "invalid_request", Description: "content type must be application/secevent+jwt"})
			return
		}
		b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			writeJSON(w, http.StatusBadRequest, SETError{Err: "invalid_request", Description: "read error"})
			return
		}
		set, err := VerifySET(strings.TrimSpace(string(b)), func(kid string) (jose.JSONWebKey, error) {
			return keys.Key(r.Context(), jwksURI, kid)
		}, iss, aud, now())
		if err != nil {
			code := "invalid_request"
			if strings.Contains(err.Error(), "key:") || strings.Contains(err.Error(), "signature") {
				code = "invalid_key"
			} else if strings.Contains(err.Error(), "iss") {
				code = "invalid_issuer"
			} else if strings.Contains(err.Error(), "aud") {
				code = "invalid_audience"
			}
			writeJSON(w, http.StatusBadRequest, SETError{Err: code, Description: "SET verification failed"})
			return
		}
		if set.EventType() != EventVerification {
			handle(set)
		}
		w.WriteHeader(http.StatusAccepted)
	})
}
