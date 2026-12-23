package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net/http"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

// Limits of the batch and index requests.
const (
	maxBatchBody   = 8 << 20
	maxBatchTokens = 5000
	maxIndexBody   = 1 << 20
	maxIndexValues = 100
	maxNameLen     = 256 // on_behalf_of, query_id
)

var (
	caseIDPattern = regexp.MustCompile(`^[A-Z][A-Z0-9]{1,15}-[0-9]{1,12}$`)
	classPattern  = regexp.MustCompile(`^[a-z0-9_-]{1,32}$`)
)

// Per-token errors in a batch response.
const (
	errForbidden  = "forbidden"
	errMalformed  = "malformed"
	errUnknownKey = "unknown_key"
	errTampered   = "tampered"
)

type batchRequest struct {
	CaseID     string   `json:"case_id"`
	OnBehalfOf *string  `json:"on_behalf_of"`
	QueryID    string   `json:"query_id"`
	Tokens     []string `json:"tokens"`
}

type batchResult struct {
	Value *string `json:"value,omitempty"`
	Error string  `json:"error,omitempty"`
	Class string  `json:"class,omitempty"`
}

type batchResponse struct {
	Results  []batchResult `json:"results"`
	Revealed int           `json:"revealed"`
	Denied   int           `json:"denied"`
}

type indexRequest struct {
	Class      string   `json:"class"`
	Values     []string `json:"values"`
	OnBehalfOf *string  `json:"on_behalf_of"`
}

type indexResponse struct {
	Indexes []string `json:"indexes"`
}

// parseToken is tokencrypto.Parse plus the class alphabet, so text that is not a class never
// reaches a policy, the audit log or a response as one.
func parseToken(tok string) (*tokencrypto.Parsed, error) {
	p, err := tokencrypto.Parse(tok)
	if err == nil && !classPattern.MatchString(p.Class) {
		err = errors.New("malformed token class")
	}
	if err != nil {
		return nil, err
	}
	return p, nil
}

// decodeStrict decodes exactly one JSON value with only known fields. A misspelt on_behalf_of must
// be an error, not a request for the caller itself.
func decodeStrict(body []byte, v any) error {
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		return err
	}
	if _, err := d.Token(); err != io.EOF {
		return errors.New("trailing data")
	}
	return nil
}

func validName(s string) bool {
	if s == "" || len(s) > maxNameLen || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// respond writes the audit records, then the response. If the records cannot be written nothing
// but 503 is returned, and respond reports false: no value leaves without its audit record.
func (s *Server) respond(w http.ResponseWriter, status int, body any, recs ...AuditRecord) bool {
	if err := s.audit.Log(recs...); err != nil {
		log.Printf("audit log write failed, request refused: %v", err)
		errorJSON(w, http.StatusServiceUnavailable, "audit log unavailable")
		return false
	}
	writeJSON(w, status, body)
	return true
}

func (s *Server) refuse(w http.ResponseWriter, status int, msg string, rec AuditRecord, reason string) {
	rec.Reason = reason
	s.respond(w, status, map[string]string{"error": msg}, rec)
}

// subject is whose grants a request uses: the caller, or the end user a delegate acts for.
type subject struct {
	caller    *Caller
	tenant    *Tenant
	user      string
	delegated bool
}

// resolve decides the subject of a batch or index request; status is 0 or the refusal. A delegate
// must name the end user and has no right of its own here; anyone else must not name one. On
// refusal the subject is the caller, so an unverified name never becomes an audit principal.
func (s *Server) resolve(c *Caller, onBehalfOf *string) (subj subject, status int, reason string) {
	t, served := s.tenants[c.Tenant]
	subj = subject{caller: c, tenant: t, user: c.Principal}
	if onBehalfOf != nil && !validName(*onBehalfOf) {
		return subj, http.StatusBadRequest, "invalid on_behalf_of"
	}
	if !served {
		return subj, http.StatusForbidden, "tenant not served here"
	}
	delegate := s.isDelegate(c)
	switch {
	case onBehalfOf != nil && !s.delegation:
		return subj, http.StatusForbidden, "delegation is not enabled"
	case onBehalfOf == nil && delegate:
		return subj, http.StatusForbidden, "delegate without on_behalf_of"
	case onBehalfOf == nil:
		return subj, 0, ""
	case !delegate:
		return subj, http.StatusForbidden, "caller is not a delegate"
	case s.userPolicy(t) == nil:
		return subj, http.StatusForbidden, "tenant has no policy for delegated users"
	}
	subj.user, subj.delegated = *onBehalfOf, true
	return subj, 0, ""
}

func (s *Server) allowed(subj subject, action, class string) bool {
	if !subj.delegated {
		return s.callerAllowed(subj.caller, subj.tenant, action, class)
	}
	return s.delegateAllowed(subj.caller, class) &&
		s.userPolicy(subj.tenant).Allowed(&Caller{Principal: subj.user}, action, class)
}

// limitKey is the request-rate key. A delegate chooses the user name, so names the policy does not
// know share one key: they have no grants, and must not grow the limiter's map.
func (s *Server) limitKey(subj subject) string {
	user := subj.user
	if subj.delegated && !s.userPolicy(subj.tenant).Knows(user) {
		user = "\x00unknown"
	}
	return subj.caller.Tenant + "\x00" + subj.caller.Principal + "\x00" + user
}

// volumeKey is per user whatever the path, so direct and delegated reveals share one allowance: a
// delegate says "alice", her own certificate "<tenant>.user.alice".
func volumeKey(tenant, user string) string {
	return tenant + "\x00" + strings.TrimPrefix(user, useridentity.Domain(tenant)+".")
}

func (subj subject) record(rec AuditRecord) AuditRecord {
	rec.Principal = subj.user
	if subj.delegated {
		rec.Delegate = subj.caller.Principal
	}
	return rec
}

// revealBatch reveals up to maxBatchTokens tokens for one case. Authorization is per class and
// comes before any decryption; a token that fails gets its own error; the whole request fails if
// the volume cap, KMS or the audit log refuses it.
func (s *Server) revealBatch(w http.ResponseWriter, r *http.Request, c *Caller, body []byte, rec AuditRecord) {
	var req batchRequest
	badBody := decodeStrict(body, &req) != nil || req.Tokens == nil
	if badBody {
		req = batchRequest{}
	}
	subj, status, refusal := s.resolve(c, req.OnBehalfOf)
	rec = subj.record(rec)
	if !s.batchLimiter.Allow(s.limitKey(subj)) {
		s.refuse(w, http.StatusTooManyRequests, "rate limit exceeded", rec, "rate limited")
		return
	}
	if validName(req.QueryID) {
		rec.QueryID = req.QueryID
	}
	validCase := caseIDPattern.MatchString(req.CaseID)
	if validCase {
		rec.CaseID = req.CaseID
	}
	switch {
	case badBody:
		status, refusal = http.StatusBadRequest, "invalid request body"
	case status != 0:
	case !validCase:
		status, refusal = http.StatusBadRequest, "case_id is required and must look like CASE-123"
	case req.QueryID != "" && rec.QueryID == "":
		status, refusal = http.StatusBadRequest, "invalid query_id"
	case len(req.Tokens) > maxBatchTokens:
		status, refusal = http.StatusRequestEntityTooLarge, "too many tokens"
		rec.Count = len(req.Tokens)
	}
	if status != 0 {
		s.refuse(w, status, refusal, rec, refusal)
		return
	}
	t := subj.tenant

	// Parse and authorize everything before decrypting anything.
	resp := batchResponse{Results: make([]batchResult, len(req.Tokens))}
	items := make([]*openItem, len(req.Tokens)) // nil: malformed, later also: not to be decrypted
	parallel(len(items), parallelMin, func(lo, hi int) {
		for i := lo; i < hi; i++ {
			if p, err := parseToken(req.Tokens[i]); err == nil {
				items[i] = &openItem{tok: req.Tokens[i], parsed: p, hash: tokenHash(req.Tokens[i])}
			}
		}
	})
	var open []*openItem
	mayReveal := map[string]bool{}
	deniedByClass := map[string]int{}
	var deniedOrder []string
	for i, it := range items {
		if it == nil {
			resp.Results[i].Error = errMalformed
			continue
		}
		p := it.parsed
		resp.Results[i].Class = p.Class
		ok, seen := mayReveal[p.Class]
		if !seen {
			ok = s.allowed(subj, ActionReveal, p.Class)
			mayReveal[p.Class] = ok
		}
		if !ok {
			if deniedByClass[p.Class] == 0 {
				deniedOrder = append(deniedOrder, p.Class)
			}
			deniedByClass[p.Class]++
			resp.Results[i].Error = errForbidden
			resp.Denied++
			items[i] = nil
			continue
		}
		open = append(open, it)
	}

	release, ok := s.volume.Reserve(volumeKey(c.Tenant, subj.user), len(open))
	if !ok {
		rec.Count = len(open)
		s.refuse(w, http.StatusTooManyRequests, "hourly reveal volume exceeded", rec, "volume cap")
		return
	}
	if err := t.openAll(r.Context(), open); err != nil {
		release(len(open))
		rec.Outcome, rec.Count = "error", len(open)
		reason := "request ended before completion"
		if isKMSUnavailable(err) {
			reason = "key service unavailable"
			log.Printf("reveal: %v", err)
		}
		s.refuse(w, http.StatusServiceUnavailable, reason, rec, reason)
		return
	}

	recs := make([]AuditRecord, 0, len(req.Tokens)+len(deniedOrder))
	for _, class := range deniedOrder {
		d := rec
		d.Class, d.Count, d.Reason = class, deniedByClass[class], "not authorized for class"
		recs = append(recs, d)
	}
	for i, it := range items {
		if it == nil {
			if resp.Results[i].Error == errMalformed {
				// No hash: a malformed "token" may be a clear value, whose hash could be guessed.
				d := rec
				d.Outcome, d.Reason = "error", "malformed token"
				recs = append(recs, d)
			}
			continue
		}
		d := rec
		d.TokenSHA256 = it.hash
		d.fromParsed(it.parsed, t)
		if it.err == nil {
			d.Outcome = "revealed"
			resp.Results[i].Value = &it.value
			resp.Revealed++
		} else {
			d.Outcome, d.Reason, resp.Results[i].Error = tokenFailure(it.err)
		}
		recs = append(recs, d)
	}
	if s.respond(w, http.StatusOK, resp, recs...) {
		release(len(open) - resp.Revealed)
	} else {
		release(len(open))
	}
}

// tokenFailure maps an error that is the token's (or its data key's) fault.
func tokenFailure(err error) (outcome, reason, code string) {
	switch {
	case errors.Is(err, tokencrypto.ErrUnknownDEK):
		return "error", "data key not registered", errUnknownKey
	case errors.Is(err, tokencrypto.ErrTampered):
		return "error", "does not decrypt", errTampered
	}
	return "error", "data key does not unwrap", errTampered
}

// index returns the deterministic index of known values, so an analyst can search tokenized
// columns. It is a guessing oracle for low-entropy classes, hence its own grant (search), the
// strict per-user rate and an audit record per request. The values are never logged.
func (s *Server) index(w http.ResponseWriter, r *http.Request) {
	rec := AuditRecord{Time: time.Now().UTC(), Action: ActionSearch, Outcome: "denied"}
	c, ok := s.authenticate(w, r, &rec)
	if !ok {
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxIndexBody+1))
	tooBig := len(body) > maxIndexBody
	var req indexRequest
	badBody := !tooBig && (err != nil || decodeStrict(body, &req) != nil || req.Values == nil || !classPattern.MatchString(req.Class))
	if badBody {
		req = indexRequest{}
	}
	subj, status, refusal := s.resolve(c, req.OnBehalfOf)
	rec = subj.record(rec)
	if !s.indexLimiter.Allow(s.limitKey(subj)) {
		s.refuse(w, http.StatusTooManyRequests, "rate limit exceeded", rec, "rate limited")
		return
	}
	rec.Count = len(req.Values)
	switch {
	case tooBig || len(req.Values) > maxIndexValues:
		status, refusal = http.StatusRequestEntityTooLarge, "too many values"
	case badBody:
		status, refusal = http.StatusBadRequest, "invalid request body"
	}
	if status != 0 {
		s.refuse(w, status, refusal, rec, refusal)
		return
	}
	t := subj.tenant
	rec.Class = req.Class
	if !s.allowed(subj, ActionSearch, req.Class) {
		s.refuse(w, http.StatusForbidden, "not authorized to search this class", rec, "not authorized for class")
		return
	}
	key := t.Agent[req.Class].Index
	if len(key) == 0 {
		rec.Outcome = "error"
		s.refuse(w, http.StatusNotFound, "no index key for class", rec, "no index key for class")
		return
	}
	resp := indexResponse{Indexes: make([]string, len(req.Values))}
	for i, v := range req.Values {
		resp.Indexes[i] = tokencrypto.Index(key, req.Class, v)
	}
	rec.Outcome = "indexed"
	s.respond(w, http.StatusOK, resp, rec)
}
