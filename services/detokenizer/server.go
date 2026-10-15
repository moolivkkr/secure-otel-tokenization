package main

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// PrincipalHeader carries the caller identity in dev. It is trusted only because the server
// binds to loopback; with Athenz the principal comes from the verified mTLS client certificate.
const PrincipalHeader = "X-Dev-Principal"

const maxBody = 64 << 10

// Server serves both modes:
//   - dev: one tenant ("dev"), identity from PrincipalHeader, static policy; key fetch and data
//     key registration unauthenticated (loopback only). Kept unchanged as the baseline.
//   - athenz: every request authenticated by mTLS + certificate-bound ZTS token; authorization by
//     the caller's Athenz roles; all state scoped to the caller's verified tenant.
type Server struct {
	tenants map[string]*Tenant
	auth    Authenticator
	authz   Authorizer
	audit   *Auditor
	limiter *RateLimiter
	athenz  bool // athenz mode: authenticate every endpoint and bind producers to callers
}

// NewDevServer builds the dev-mode server around one tenant.
func NewDevServer(t *Tenant, policy Authorizer, audit *Auditor, limiter *RateLimiter) *Server {
	t.Name = devTenant
	return &Server{tenants: map[string]*Tenant{devTenant: t}, auth: devAuth{}, authz: policy, audit: audit, limiter: limiter}
}

// NewAthenzServer builds the Athenz-mode server.
func NewAthenzServer(tenants map[string]*Tenant, auth Authenticator, authz Authorizer, audit *Auditor, limiter *RateLimiter) *Server {
	return &Server{tenants: tenants, auth: auth, authz: authz, audit: audit, limiter: limiter, athenz: true}
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/keys/{class}", s.classKeys)
	mux.HandleFunc("POST /v1/deks", s.registerDEK)
	mux.HandleFunc("POST /v1/reveal", s.reveal)
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return mux
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func errorJSON(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// agentCaller authenticates and authorizes an agent-facing request (keys, data key
// registration). In dev mode these are unauthenticated on loopback and use the dev tenant.
func (s *Server) agentCaller(w http.ResponseWriter, r *http.Request, action string) (*Caller, *Tenant, bool) {
	if !s.athenz {
		return &Caller{Tenant: devTenant}, s.tenants[devTenant], true
	}
	c, err := s.auth.Authenticate(r)
	if err != nil {
		errorJSON(w, http.StatusUnauthorized, "authentication failed")
		return nil, nil, false
	}
	if !s.authz.Allowed(c, action, "") {
		errorJSON(w, http.StatusForbidden, "not authorized")
		return nil, nil, false
	}
	t, ok := s.tenants[c.Tenant]
	if !ok {
		errorJSON(w, http.StatusForbidden, "tenant not served here")
		return nil, nil, false
	}
	return c, t, true
}

type classKeysResponse struct {
	Class        string `json:"class"`
	Version      int    `json:"version"`
	KEM          uint16 `json:"kem"`
	RevealPublic string `json:"reveal_public"` // base64
	IndexKey     string `json:"index_key,omitempty"`
}

// classKeys serves the caller's tenant's reveal public key and index key for a class. The index
// key is secret (it lets a holder test guesses against tokens), hence otel-producers only.
func (s *Server) classKeys(w http.ResponseWriter, r *http.Request) {
	_, t, ok := s.agentCaller(w, r, ActionKeys)
	if !ok {
		return
	}
	k, found := t.Agent[r.PathValue("class")]
	if !found {
		errorJSON(w, http.StatusNotFound, "no keys for class")
		return
	}
	writeJSON(w, http.StatusOK, classKeysResponse{Class: k.Class, Version: k.Version, KEM: k.KEM,
		RevealPublic: base64.StdEncoding.EncodeToString(k.Public), IndexKey: base64.StdEncoding.EncodeToString(k.Index)})
}

// registerDEK accepts a wrapped data key after proving it opens with the tenant's keys. In
// Athenz mode the key's Producer must be the caller (principal/instance), so an agent cannot
// register keys in another machine's name.
func (s *Server) registerDEK(w http.ResponseWriter, r *http.Request) {
	c, t, ok := s.agentCaller(w, r, ActionRegister)
	if !ok {
		return
	}
	var dek tokencrypto.WrappedDEK
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&dek); err != nil || dek.ID == "" {
		errorJSON(w, http.StatusBadRequest, "invalid wrapped data key")
		return
	}
	if s.athenz && dek.Producer != c.Producer() {
		errorJSON(w, http.StatusForbidden, "producer does not match the caller identity")
		return
	}
	if err := t.Opener.CheckDEK(dek); err != nil {
		errorJSON(w, http.StatusUnprocessableEntity, "data key does not open with this service's keys")
		return
	}
	created, err := t.Registry.Put(dek)
	if err != nil {
		errorJSON(w, http.StatusConflict, err.Error())
		return
	}
	status := http.StatusOK
	if created {
		status = http.StatusCreated
	}
	writeJSON(w, status, map[string]string{"id": dek.ID})
}

type revealRequest struct {
	Token  string `json:"token"`
	CaseID string `json:"case_id"`
}

type revealResponse struct {
	Value    string `json:"value"`
	Class    string `json:"class"`
	Producer string `json:"producer"`
}

// reveal returns one token's original value to an authorized analyst. Every attempt is audited.
// The token is only looked up in the caller's own tenant, so a token from another tenant is
// simply unknown.
func (s *Server) reveal(w http.ResponseWriter, r *http.Request) {
	rec := AuditRecord{Time: time.Now().UTC(), Outcome: "denied"}
	defer func() { s.audit.Log(rec) }()

	c, err := s.auth.Authenticate(r)
	if err != nil {
		rec.Principal = r.Header.Get(PrincipalHeader) // dev only; empty otherwise
		rec.Reason = "no principal"
		if s.athenz {
			rec.Reason = "authentication failed"
		}
		errorJSON(w, http.StatusUnauthorized, "missing caller identity")
		return
	}
	rec.Tenant, rec.Principal, rec.AuthMethod = c.Tenant, c.Principal, c.Method
	if !s.limiter.Allow(c.Tenant + "/" + c.Principal) {
		rec.Reason = "rate limited"
		errorJSON(w, http.StatusTooManyRequests, "rate limit exceeded")
		return
	}
	var req revealRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&req); err != nil {
		rec.Reason = "bad request"
		errorJSON(w, http.StatusBadRequest, "invalid request body")
		return
	}
	rec.CaseID, rec.TokenSHA256 = req.CaseID, tokenHash(req.Token)
	if req.CaseID == "" {
		rec.Reason = "no case id"
		errorJSON(w, http.StatusBadRequest, "case_id is required")
		return
	}
	p, err := tokencrypto.Parse(req.Token)
	if err != nil {
		rec.Reason = "malformed token"
		errorJSON(w, http.StatusBadRequest, "malformed token")
		return
	}
	rec.Class, rec.KeyVersion, rec.DEKID = p.Class, p.Version, p.DEKID
	// Authorize on the class before any decryption.
	if !s.authz.Allowed(c, ActionReveal, p.Class) {
		rec.Reason = "not authorized for class"
		errorJSON(w, http.StatusForbidden, "not authorized to reveal this class")
		return
	}
	t, ok := s.tenants[c.Tenant]
	if !ok {
		rec.Reason = "tenant not served here"
		errorJSON(w, http.StatusForbidden, "tenant not served here")
		return
	}
	value, _, err := t.Opener.Reveal(req.Token, t.Registry.Get)
	if dek, ok := t.Registry.Get(p.DEKID); ok {
		rec.Producer = dek.Producer
	}
	switch {
	case errors.Is(err, tokencrypto.ErrUnknownDEK):
		rec.Outcome, rec.Reason = "error", "data key not registered"
		errorJSON(w, http.StatusNotFound, "data key not registered (yet)")
	case err != nil:
		rec.Outcome, rec.Reason = "error", "does not decrypt"
		errorJSON(w, http.StatusUnprocessableEntity, "token does not decrypt")
	default:
		rec.Outcome = "revealed"
		writeJSON(w, http.StatusOK, revealResponse{Value: value, Class: p.Class, Producer: rec.Producer})
	}
}
