package main

import (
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

type Server struct {
	opener   *tokencrypto.Opener
	registry *Registry
	authz    Authorizer
	audit    *Auditor
	limiter  *RateLimiter
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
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

// registerDEK accepts a wrapped data key from an agent after proving it opens with our keys.
// Dev: unauthenticated on loopback. Later: the Athenz agent identity must match the producer.
func (s *Server) registerDEK(w http.ResponseWriter, r *http.Request) {
	var dek tokencrypto.WrappedDEK
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(&dek); err != nil || dek.ID == "" {
		errorJSON(w, http.StatusBadRequest, "invalid wrapped data key")
		return
	}
	if err := s.opener.CheckDEK(dek); err != nil {
		errorJSON(w, http.StatusUnprocessableEntity, "data key does not open with this service's keys")
		return
	}
	created, err := s.registry.Put(dek)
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
func (s *Server) reveal(w http.ResponseWriter, r *http.Request) {
	rec := AuditRecord{Time: time.Now().UTC(), Principal: r.Header.Get(PrincipalHeader), Outcome: "denied"}
	defer func() { s.audit.Log(rec) }()

	if rec.Principal == "" {
		rec.Reason = "no principal"
		errorJSON(w, http.StatusUnauthorized, "missing caller identity")
		return
	}
	if !s.limiter.Allow(rec.Principal) {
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
	if !s.authz.Allowed(rec.Principal, "reveal", p.Class) {
		rec.Reason = "not authorized for class"
		errorJSON(w, http.StatusForbidden, "not authorized to reveal this class")
		return
	}
	value, _, err := s.opener.Reveal(req.Token, s.registry.Get)
	if dek, ok := s.registry.Get(p.DEKID); ok {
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
