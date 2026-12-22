package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"slices"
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
	limiter *RateLimiter // single reveals, per caller

	batchLimiter *RateLimiter // batch requests, per caller and user
	indexLimiter *RateLimiter // index requests, per caller and user, at the single-reveal rate
	volume       *VolumeCap   // revealed values, per user

	athenz     bool     // athenz mode: authenticate every endpoint and bind producers to callers
	delegation bool     // on_behalf_of and the delegate grant count
	analysts   []string // athenz: services that may reveal and search as if they were users
}

// NewDevServer builds the dev-mode server around one tenant.
func NewDevServer(t *Tenant, policy Authorizer, audit *Auditor, limiter *RateLimiter) *Server {
	t.Name = devTenant
	return newServer(&Server{tenants: map[string]*Tenant{devTenant: t}, auth: devAuth{}, authz: policy, audit: audit, limiter: limiter,
		delegation: true}) // the header already lets a caller name anyone, so refusing would add nothing
}

// NewAthenzServer builds the Athenz-mode server.
func NewAthenzServer(tenants map[string]*Tenant, auth Authenticator, authz Authorizer, audit *Auditor, limiter *RateLimiter) *Server {
	return newServer(&Server{tenants: tenants, auth: auth, authz: authz, audit: audit, limiter: limiter, athenz: true})
}

// Defaults for SetBatchLimits.
const (
	defaultBatchRate     = 600
	defaultValuesPerHour = 10000
)

func newServer(s *Server) *Server {
	s.indexLimiter = NewRateLimiter(int(s.limiter.perMinute))
	s.SetBatchLimits(defaultBatchRate, defaultValuesPerHour)
	return s
}

// SetBatchLimits sets the batch requests per minute (per caller and user) and the revealed values
// per user in a rolling hour. Call it before serving.
func (s *Server) SetBatchLimits(perMinute, valuesPerHour int) {
	s.batchLimiter, s.volume = NewRateLimiter(perMinute), NewVolumeCap(valuesPerHour)
}

// AllowDelegation lets services with the delegate role act for the user they name. Off by default in
// athenz mode: users come with their own identity. Call it before serving.
func (s *Server) AllowDelegation() { s.delegation = true }

// AllowAnalystServices names device-attested services (without the tenant) that may reveal and search
// besides users. Call it before serving.
func (s *Server) AllowAnalystServices(names []string) { s.analysts = names }

// mayAct is what a caller may do because of what it is, whatever roles its token carries: agents
// fetch and register keys, people reveal and search, services delegate.
func (s *Server) mayAct(c *Caller, action string) bool {
	if action == ActionDelegate {
		return s.delegation && !c.User
	}
	if !s.athenz {
		return true
	}
	person := c.User || slices.ContainsFunc(s.analysts, func(svc string) bool { return c.Principal == c.Tenant+"."+svc })
	switch action {
	case ActionReveal, ActionSearch:
		return person
	case ActionKeys, ActionRegister:
		return !person
	}
	return false
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/keys/{class}", s.classKeys)
	mux.HandleFunc("POST /v1/deks", s.registerDEK)
	mux.HandleFunc("POST /v1/reveal", s.reveal)
	mux.HandleFunc("POST /v1/index", s.index)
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
	if !s.mayAct(c, action) || !s.authz.Allowed(c, action, "") {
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

// authenticate identifies the caller of an analyst-facing request, or answers 401.
func (s *Server) authenticate(w http.ResponseWriter, r *http.Request, rec *AuditRecord) (*Caller, bool) {
	if r.TLS != nil {
		rec.TLSKex = r.TLS.CurveID.String()
	}
	c, err := s.auth.Authenticate(r)
	if err != nil {
		rec.Principal = r.Header.Get(PrincipalHeader) // dev only; empty otherwise
		reason := "no principal"
		if s.athenz {
			rec.Principal, reason = "", "authentication failed"
		}
		s.refuse(w, http.StatusUnauthorized, "missing caller identity", *rec, reason)
		return nil, false
	}
	rec.Tenant, rec.Principal, rec.AuthMethod = c.Tenant, c.Principal, c.Method
	return c, true
}

// callerAllowed decides on the caller's own grants. In athenz mode a tenant with a policy.yaml
// needs a per-class grant to one of the caller's roles; without one, the role alone decides for
// every class.
func (s *Server) callerAllowed(c *Caller, t *Tenant, action, class string) bool {
	if !s.mayAct(c, action) {
		return false
	}
	if s.athenz && t != nil && t.Policy != nil && (action == ActionReveal || action == ActionSearch) {
		return t.Policy.RolesAllowed(c.Roles, action, class)
	}
	return s.authz.Allowed(c, action, class)
}

// userPolicy is where the grants of delegated end users come from; nil means there are none.
func (s *Server) userPolicy(t *Tenant) *Policy {
	if s.athenz {
		return t.Policy
	}
	p, _ := s.authz.(*Policy)
	return p
}

func (s *Server) isDelegate(c *Caller) bool { return s.delegateAllowed(c, anyClass) }

// delegateAllowed reports whether c may act for end users on class. The athenz role covers every
// class; in dev the delegate grant lists them.
func (s *Server) delegateAllowed(c *Caller, class string) bool {
	return s.mayAct(c, ActionDelegate) && s.authz.Allowed(c, ActionDelegate, class)
}

// reveal serves both forms of POST /v1/reveal: {"token","case_id"} and the batch form, which has
// "tokens". Every attempt is audited before it is answered. Tokens are only looked up in the
// caller's own tenant, so a token from another tenant is simply unknown.
func (s *Server) reveal(w http.ResponseWriter, r *http.Request) {
	rec := AuditRecord{Time: time.Now().UTC(), Action: ActionReveal, Outcome: "denied"}
	c, ok := s.authenticate(w, r, &rec)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBatchBody+1))
	var form struct {
		Token      json.RawMessage `json:"token"`
		Tokens     json.RawMessage `json:"tokens"`
		OnBehalfOf json.RawMessage `json:"on_behalf_of"`
	}
	if err == nil && len(body) <= maxBatchBody {
		_ = json.Unmarshal(body, &form) // not JSON: the single form refuses it
		if form.Tokens != nil && form.Token == nil {
			s.revealBatch(w, r, c, body, rec)
			return
		}
	}
	if !s.limiter.Allow(c.Tenant + "/" + c.Principal) {
		s.refuse(w, http.StatusTooManyRequests, "rate limit exceeded", rec, "rate limited")
		return
	}
	switch {
	case len(body) > maxBatchBody:
		s.refuse(w, http.StatusRequestEntityTooLarge, "request too large", rec, "request too large")
	case err != nil:
		s.refuse(w, http.StatusBadRequest, "invalid request body", rec, "bad request")
	case form.Tokens != nil:
		s.refuse(w, http.StatusBadRequest, "send token or tokens, not both", rec, "bad request")
	case form.OnBehalfOf != nil:
		// Ignoring it would reveal under the caller's own grants instead of the user's.
		s.refuse(w, http.StatusBadRequest, "on_behalf_of needs the batch form", rec, "bad request")
	default:
		s.revealOne(w, r, c, body[:min(len(body), maxBody)], rec)
	}
}

// revealOne returns one token's original value to an authorized analyst, under the caller's own
// grants. Being a delegate gives none.
func (s *Server) revealOne(w http.ResponseWriter, r *http.Request, c *Caller, body []byte, rec AuditRecord) {
	var req revealRequest
	if err := json.NewDecoder(bytes.NewReader(body)).Decode(&req); err != nil {
		s.refuse(w, http.StatusBadRequest, "invalid request body", rec, "bad request")
		return
	}
	rec.CaseID = req.CaseID
	if req.CaseID == "" {
		s.refuse(w, http.StatusBadRequest, "case_id is required", rec, "no case id")
		return
	}
	p, err := parseToken(req.Token)
	if err != nil {
		s.refuse(w, http.StatusBadRequest, "malformed token", rec, "malformed token")
		return
	}
	t := s.tenants[c.Tenant]
	rec.fromToken(req.Token, p, nil)
	// Authorize on the class before any decryption.
	if !s.callerAllowed(c, t, ActionReveal, p.Class) {
		s.refuse(w, http.StatusForbidden, "not authorized to reveal this class", rec, "not authorized for class")
		return
	}
	if t == nil {
		s.refuse(w, http.StatusForbidden, "tenant not served here", rec, "tenant not served here")
		return
	}
	release, ok := s.volume.Reserve(volumeKey(c.Tenant, c.Principal), 1)
	if !ok {
		s.refuse(w, http.StatusTooManyRequests, "hourly reveal volume exceeded", rec, "volume cap")
		return
	}
	value, err := t.open(r.Context(), req.Token, p.DEKID)
	rec.fromToken(req.Token, p, t)
	if err != nil {
		release(1)
		var code string
		rec.Outcome, rec.Reason, code = tokenFailure(err)
		switch {
		case isKMSUnavailable(err):
			log.Printf("reveal: %v", err)
			s.refuse(w, http.StatusServiceUnavailable, "key service unavailable", rec, "key service unavailable")
		case r.Context().Err() != nil:
			s.refuse(w, http.StatusServiceUnavailable, "request ended before completion", rec, "request ended before completion")
		case code == errUnknownKey:
			s.refuse(w, http.StatusNotFound, "data key not registered (yet)", rec, rec.Reason)
		default:
			s.refuse(w, http.StatusUnprocessableEntity, "token does not decrypt", rec, rec.Reason)
		}
		return
	}
	rec.Outcome = "revealed"
	if !s.respond(w, http.StatusOK, revealResponse{Value: value, Class: p.Class, Producer: rec.Producer}, rec) {
		release(1)
	}
}
