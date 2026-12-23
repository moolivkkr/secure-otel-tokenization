// Package caep implements OpenID Shared Signals Framework 1.0 (SSF) and CAEP 1.0 for identity-platform: a
// transmitter (stream management, poll and push delivery; served by identity/cmd/sts), a receiver library
// (poll client and push handler) and a Denylist that turns received events into "this credential is no
// longer accepted" decisions (used by otel/workloadauthextension).
//
// Security Event Tokens (RFC 8417) are signed RS256 with a dedicated SET key (RSA >= 2048, published in the
// transmitter's JWKS by kid; never a shared HMAC key, never the token-signing key), typ "secevent+jwt", with sub_id at the top level and no exp or sub claim (SSF 1.0 §4.1).
//
// Subjects are SSF complex subjects. Members used here:
//
//	tenant       opaque   tenant slug (always present; a receiver never acts on another tenant's events)
//	application  uri      the workload's SPIFFE ID
//	instance     opaque   Athenz instance id (athenz://instanceid/<provider>/<id>; proprietary member, SSF §3.2)
//	device       opaque   device id (spiffe://<td>/device/<id>; ADR-003 instance ids are "<device-id>-<suffix>")
//	session      opaque   SSO session id (the sid claim: the session certificate serial)
//	user         iss_sub  SSO user
package caep

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
)

// Event type URIs (CAEP 1.0, RISC 1.0, SSF 1.0).
const (
	EventSessionRevoked   = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"
	EventCredentialChange = "https://schemas.openid.net/secevent/caep/event-type/credential-change"
	EventVerification     = "https://schemas.openid.net/secevent/ssf/event-type/verification"
	EventStreamUpdated    = "https://schemas.openid.net/secevent/ssf/event-type/stream-updated"
	// EventAccountDisabled (RISC 1.0): identity disabled one of its OWN principals, every instance of it
	// (FAB-ID-006, ADR-007 §2; entitlement ssf-receiver-v1 §4). Complex subject: exactly the tenant member and
	// the application member (the principal's SPIFFE ID); no instance (an instance revocation is
	// session-revoked), user, session or device (no other issuer's subject is relayed). Revocation-class,
	// platform receivers only (PlatformEvents).
	EventAccountDisabled = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"
)

// The estate's custom event types (issuer-removed, ca-distrusted, trust-domain-removed, the tenant lifecycle
// and trust-registry events) are URNs urn:vertix:secevent:<area>:<event> in eventtypes.go (canonical list:
// platform-architecture integration/event-types.md). Compare event types only through CanonicalEventType.

// SupportedEvents are the event types the transmitter can deliver to every receiver.
var SupportedEvents = []string{EventSessionRevoked, EventCredentialChange, EventVerification, EventStreamUpdated,
	EventIssuerAdded, EventIssuerUpdated, EventIssuerRemoved}

// validateTrustEvent checks a trust-registry event against docs/contracts/trust-registry-events.md §4, §5:
// complex subject with only the tenant; entry_id, tenant_id, slug (= the subject tenant), iss, version,
// status and the full issuer entry (whose id, tenant and iss match); changed_fields on issuer-updated;
// status removed exactly on issuer-removed.
func validateTrustEvent(e *Event) error {
	name := e.Type[strings.LastIndex(e.Type, ":")+1:]
	if e.Subject.Format != FormatComplex || e.Subject.TenantID() == "" {
		return fmt.Errorf("caep: %s needs a complex subject with a tenant member", name)
	}
	str := func(k string) string { s, _ := e.Claims[k].(string); return s }
	for _, k := range []string{"entry_id", "tenant_id", "slug", "iss", "status"} {
		if str(k) == "" {
			return fmt.Errorf("caep: %s needs %s", name, k)
		}
	}
	if str("slug") != e.Subject.TenantID() {
		return fmt.Errorf("caep: %s slug %q is not the subject tenant %q", name, str("slug"), e.Subject.TenantID())
	}
	switch v := e.Claims["version"].(type) {
	case int64:
		if v <= 0 {
			return fmt.Errorf("caep: %s needs a positive version", name)
		}
	case int:
		if v <= 0 {
			return fmt.Errorf("caep: %s needs a positive version", name)
		}
	case float64:
		if v <= 0 {
			return fmt.Errorf("caep: %s needs a positive version", name)
		}
	default:
		return fmt.Errorf("caep: %s needs version", name)
	}
	issuer, ok := e.Claims["issuer"].(map[string]any)
	if !ok {
		return fmt.Errorf("caep: %s needs the issuer entry object", name)
	}
	if id, _ := issuer["id"].(string); id != str("entry_id") {
		return fmt.Errorf("caep: %s issuer.id differs from entry_id", name)
	}
	if t, _ := issuer["tenant"].(string); t != str("slug") {
		return fmt.Errorf("caep: %s issuer.tenant differs from slug", name)
	}
	if iss, _ := issuer["iss"].(string); iss != str("iss") {
		return fmt.Errorf("caep: %s issuer.iss differs from iss", name)
	}
	if (e.Type == EventIssuerRemoved) != (str("status") == "removed") {
		return fmt.Errorf("caep: %s with status %q", name, str("status"))
	}
	if e.Type == EventIssuerUpdated && e.Claims["changed_fields"] == nil {
		return fmt.Errorf("caep: %s needs changed_fields", name)
	}
	return nil
}

// TenantLifecycleEvents are the six tenant lifecycle types (docs/contracts/tenant-lifecycle-events.md).
var TenantLifecycleEvents = []string{EventTenantCreated, EventTenantUpdated, EventTenantSuspended, EventTenantReactivated,
	EventTenantDeprovisioning, EventTenantDeleted}

// PlatformEvents are delivered only to platform receivers (ReceiverIdentity.Platform: authenticated by a
// platform-CA certificate; docs/contracts/tenant-lifecycle-events.md §2 "Who receives"): the tenant lifecycle
// events and RISC account-disabled (entitlement ssf-receiver-v1 §4). Tenant workload streams never get them,
// not even for their own tenant.
var PlatformEvents = append(slices.Clone(TenantLifecycleEvents), EventAccountDisabled)

// IsTenantLifecycleEvent reports whether t (in any accepted form) is one of the six tenant lifecycle types.
func IsTenantLifecycleEvent(t string) bool {
	switch CanonicalEventType(t) {
	case EventTenantCreated, EventTenantUpdated, EventTenantSuspended, EventTenantReactivated, EventTenantDeprovisioning, EventTenantDeleted:
		return true
	}
	return false
}

// SETType is the JWS typ of a Security Event Token (RFC 8417 §2.3).
const SETType = "secevent+jwt"

// Subject identifier formats (RFC 9493 and SSF complex).
const (
	FormatOpaque  = "opaque"
	FormatURI     = "uri"
	FormatIssSub  = "iss_sub"
	FormatComplex = "complex"
)

// SubjectID is an SSF subject identifier (simple or complex).
type SubjectID struct {
	Format string `json:"format"`
	ID     string `json:"id,omitempty"`
	URI    string `json:"uri,omitempty"`
	Iss    string `json:"iss,omitempty"`
	Sub    string `json:"sub,omitempty"`

	Tenant      *SubjectID `json:"tenant,omitempty"`
	User        *SubjectID `json:"user,omitempty"`
	Device      *SubjectID `json:"device,omitempty"`
	Session     *SubjectID `json:"session,omitempty"`
	Application *SubjectID `json:"application,omitempty"`
	Instance    *SubjectID `json:"instance,omitempty"`
}

// Opaque builds an opaque simple subject.
func Opaque(id string) *SubjectID {
	if id == "" {
		return nil
	}
	return &SubjectID{Format: FormatOpaque, ID: id}
}

// URISubject builds a uri simple subject.
func URISubject(u string) *SubjectID {
	if u == "" {
		return nil
	}
	return &SubjectID{Format: FormatURI, URI: u}
}

// TenantID returns the tenant member's id ("" when absent).
func (s SubjectID) TenantID() string {
	if s.Tenant != nil {
		return s.Tenant.ID
	}
	return ""
}

func memberValue(m *SubjectID) string {
	if m == nil {
		return ""
	}
	switch m.Format {
	case FormatOpaque:
		return m.ID
	case FormatURI:
		return m.URI
	case FormatIssSub:
		return m.Iss + "|" + m.Sub
	}
	return ""
}

// SET is a decoded Security Event Token.
type SET struct {
	Issuer   string                    `json:"iss"`
	JTI      string                    `json:"jti"`
	IssuedAt int64                     `json:"iat"`
	Audience audience                  `json:"aud"`
	TxnID    string                    `json:"txn,omitempty"`
	SubID    SubjectID                 `json:"sub_id"`
	Events   map[string]map[string]any `json:"events"`
}

// audience marshals as a string when single (SSF allows string or array).
type audience []string

func (a audience) MarshalJSON() ([]byte, error) {
	if len(a) == 1 {
		return json.Marshal(a[0])
	}
	return json.Marshal([]string(a))
}

func (a *audience) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err == nil {
		*a = audience{s}
		return nil
	}
	var l []string
	if err := json.Unmarshal(b, &l); err != nil {
		return err
	}
	*a = l
	return nil
}

// EventType returns the SET's single event type in canonical form (CanonicalEventType): a legacy
// https://schemas.vertixcybersolutions.com type is reported as its URN.
func (s *SET) EventType() string {
	for k := range s.Events {
		return CanonicalEventType(k)
	}
	return ""
}

// Claims returns the SET's single event's claims.
func (s *SET) Claims() map[string]any {
	for _, v := range s.Events {
		return v
	}
	return nil
}

// ClaimString returns a string event claim.
func (s *SET) ClaimString(name string) string {
	v, _ := s.Claims()[name].(string)
	return v
}

// Event is what a signal source hands the transmitter.
type Event struct {
	Type             string
	Subject          SubjectID // complex; Subject.Tenant is required for CAEP events
	Timestamp        time.Time
	InitiatingEntity string // admin | user | policy | system
	ReasonAdmin      string
	Claims           map[string]any // event-specific (credential_type, change_type, x509_issuer, x509_serial, ...)
	TxnID            string
	// Revocation: the source's own revocation-class decision (not part of the SET). Honoured for event types
	// whose class varies (issuer-updated: the trust registry knows whether a change lowers trust,
	// trust-registry-events.md §7a), so a widening issuer-updated never takes the revocation push lane; nil
	// infers the class from the type (an issuer-updated is then revocation-class). A fixed-class type ignores it.
	Revocation *bool
}

// class is the QueuedSET.Class the source declared.
func (e *Event) class() SETClass {
	switch {
	case e.Revocation == nil:
		return ClassInferred
	case *e.Revocation:
		return ClassRevocation
	default:
		return ClassNormal
	}
}

// Validate checks the event is deliverable.
func (e *Event) Validate() error {
	switch e.Type {
	case EventSessionRevoked, EventCredentialChange:
		if e.Subject.Format != FormatComplex || e.Subject.TenantID() == "" {
			return errors.New("caep: event subject must be complex with a tenant member")
		}
		if e.Type == EventCredentialChange {
			ct, _ := e.Claims["credential_type"].(string)
			ch, _ := e.Claims["change_type"].(string)
			if ct == "" || ch == "" {
				return errors.New("caep: credential-change needs credential_type and change_type")
			}
		}
	case EventAccountDisabled:
		// docs/ssf-profile.md §6, §7 (entitlement ssf-receiver-v1 §4): exactly tenant + application, the SPIFFE
		// ID of identity's own principal. An instance member would make it an instance revocation (that is
		// session-revoked; the receiver answers 400); a user, session or device member names another issuer's
		// subject or another set.
		s := e.Subject
		if s.Format != FormatComplex || s.TenantID() == "" {
			return errors.New("caep: account-disabled needs a complex subject with a tenant member")
		}
		if s.Application == nil || s.Application.Format != FormatURI || !strings.HasPrefix(s.Application.URI, "spiffe://") {
			return errors.New("caep: account-disabled needs an application member (uri, the principal's SPIFFE ID)")
		}
		if s.Instance != nil || s.User != nil || s.Session != nil || s.Device != nil {
			return errors.New("caep: account-disabled names only the tenant and the principal (application); no instance, user, session or device")
		}
	case EventIssuerAdded, EventIssuerUpdated, EventIssuerRemoved:
		if err := validateTrustEvent(e); err != nil {
			return err
		}
	case EventCADistrusted:
		if e.Subject.Format != FormatComplex || e.Subject.TenantID() == "" {
			return errors.New("caep: ca-distrusted needs a complex subject with a tenant member")
		}
		sn, _ := e.Claims["x509_serial"].(string)
		dn, _ := e.Claims["ca_subject"].(string)
		if sn == "" || dn == "" {
			return errors.New("caep: ca-distrusted needs x509_serial and ca_subject")
		}
	case EventTrustDomainRemoved:
		if e.Subject.Format != FormatComplex || e.Subject.TenantID() == "" {
			return errors.New("caep: trust-domain-removed needs a complex subject with a tenant member")
		}
		if td, _ := e.Claims["trust_domain"].(string); td == "" {
			return errors.New("caep: trust-domain-removed needs trust_domain")
		}
	case EventTenantCreated, EventTenantUpdated, EventTenantSuspended, EventTenantReactivated, EventTenantDeprovisioning, EventTenantDeleted:
		// docs/contracts/tenant-lifecycle-events.md §4-5: a complex subject with only the tenant member (the
		// slug); the payload carries the canonical id, the version and the full Tenant object.
		if e.Subject.Format != FormatComplex || e.Subject.TenantID() == "" {
			return errors.New("caep: tenant lifecycle events need a complex subject with a tenant member")
		}
		if e.Subject.User != nil || e.Subject.Device != nil || e.Subject.Session != nil || e.Subject.Application != nil || e.Subject.Instance != nil {
			return errors.New("caep: tenant lifecycle event subjects carry only the tenant member")
		}
		if id, _ := e.Claims["tenant_id"].(string); id == "" {
			return errors.New("caep: tenant lifecycle events need tenant_id")
		}
		if slug, _ := e.Claims["slug"].(string); slug != e.Subject.TenantID() {
			return errors.New("caep: tenant lifecycle event slug must equal the subject's tenant")
		}
		if st, _ := e.Claims["status"].(string); st == "" {
			return errors.New("caep: tenant lifecycle events need status")
		}
		if _, ok := e.Claims["version"]; !ok {
			return errors.New("caep: tenant lifecycle events need version")
		}
		if _, ok := e.Claims["tenant"]; !ok {
			return errors.New("caep: tenant lifecycle events need the tenant object")
		}
	case EventVerification, EventStreamUpdated:
	default:
		if IsLegacyEventType(e.Type) {
			// emitters send the URN only (platform-architecture integration/event-types.md)
			return fmt.Errorf("caep: legacy event type %q is not emitted; use %s", e.Type, CanonicalEventType(e.Type))
		}
		return fmt.Errorf("caep: unsupported event type %q", e.Type)
	}
	switch e.InitiatingEntity {
	case "", "admin", "user", "policy", "system":
	default:
		return fmt.Errorf("caep: bad initiating_entity %q", e.InitiatingEntity)
	}
	return nil
}

// payload builds the SET claims for one audience.
func (e *Event) payload(iss string, aud []string, jti string, now time.Time) ([]byte, error) {
	claims := map[string]any{}
	for k, v := range e.Claims {
		claims[k] = v
	}
	ts := e.Timestamp
	if ts.IsZero() {
		ts = now
	}
	if e.Type != EventVerification && e.Type != EventStreamUpdated {
		claims["event_timestamp"] = ts.Unix()
	}
	if e.InitiatingEntity != "" {
		claims["initiating_entity"] = e.InitiatingEntity
	}
	if e.ReasonAdmin != "" {
		claims["reason_admin"] = map[string]string{"en": e.ReasonAdmin}
	}
	txn := e.TxnID
	if txn == "" {
		txn = jti
	}
	return json.Marshal(SET{Issuer: iss, JTI: jti, IssuedAt: now.Unix(), Audience: aud, TxnID: txn, SubID: e.Subject,
		Events: map[string]map[string]any{e.Type: claims}})
}

// NewJTI returns a random token id.
func NewJTI() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// ErrInvalidSET wraps every SET verification failure.
var ErrInvalidSET = errors.New("caep: invalid SET")

// SETAlgorithms is the SET signature allowlist: RS256 only (ADR-005 S5: SETs are signed with a dedicated
// per-transmitter RSA >= 2048 key, separate from token-signing keys). ES256, none and every other alg are
// refused.
var SETAlgorithms = []jose.SignatureAlgorithm{jose.RS256}

// minSETRSABits is the smallest accepted SET verification key.
const minSETRSABits = 2048

// KeyFunc returns the verification key for a kid.
type KeyFunc func(kid string) (jose.JSONWebKey, error)

// VerifySET verifies a compact SET: typ secevent+jwt, signature by key(kid), iss, aud containing aud (when
// non-empty), jti, iat not in the future (60 s skew), exactly one event, no exp and no sub claim.
func VerifySET(token string, key KeyFunc, iss, aud string, now time.Time) (*SET, error) {
	fail := func(f string, a ...any) (*SET, error) {
		return nil, fmt.Errorf("%w: %s", ErrInvalidSET, fmt.Sprintf(f, a...))
	}
	jws, err := jose.ParseSigned(token, SETAlgorithms)
	if err != nil {
		return fail("parse: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return fail("want one signature")
	}
	h := jws.Signatures[0].Header
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); !strings.EqualFold(typ, SETType) && !strings.EqualFold(typ, "application/"+SETType) {
		return fail("typ %q is not %s", typ, SETType)
	}
	if h.KeyID == "" {
		return fail("no kid")
	}
	k, err := key(h.KeyID)
	if err != nil {
		return fail("key: %v", err)
	}
	if h.Algorithm != string(jose.RS256) {
		return fail("alg %q is not RS256", h.Algorithm)
	}
	if k.Algorithm != "" && k.Algorithm != h.Algorithm {
		return fail("alg %q does not match key alg %q", h.Algorithm, k.Algorithm)
	}
	if k.Use != "" && k.Use != "sig" {
		return fail("key use %q is not sig", k.Use)
	}
	rk, ok := k.Key.(*rsa.PublicKey)
	if !ok || rk.N.BitLen() < minSETRSABits {
		return fail("SET key %q is not an RSA public key of at least %d bits", h.KeyID, minSETRSABits)
	}
	body, err := jws.Verify(k)
	if err != nil {
		return fail("signature: %v", err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(body, &raw); err != nil {
		return fail("claims: %v", err)
	}
	if _, ok := raw["exp"]; ok {
		return fail("exp must not be present")
	}
	if _, ok := raw["sub"]; ok {
		return fail("sub must not be present (sub_id is used)")
	}
	var s SET
	if err := json.Unmarshal(body, &s); err != nil {
		return fail("claims: %v", err)
	}
	if s.Issuer != iss {
		return fail("iss %q", s.Issuer)
	}
	if aud != "" {
		ok := false
		for _, a := range s.Audience {
			ok = ok || a == aud
		}
		if !ok {
			return fail("aud does not contain %q (received %q)", aud, s.Audience)
		}
	}
	if s.JTI == "" {
		return fail("no jti")
	}
	if s.IssuedAt == 0 || time.Unix(s.IssuedAt, 0).After(now.Add(60*time.Second)) {
		return fail("bad iat")
	}
	if len(s.Events) != 1 {
		return fail("want exactly one event, have %d", len(s.Events))
	}
	// Every receiver path verifies here: the event type is normalised once, so a legacy-form SET is handled
	// exactly like its URN (accepted until LegacyEventTypesAcceptedUntil).
	for k, v := range s.Events {
		if c := CanonicalEventType(k); c != k {
			s.Events = map[string]map[string]any{c: v}
		}
	}
	return &s, nil
}

// NormalizeSerial returns a certificate serial as lower-case hex without leading zeros or separators, so
// "00:AB:01", "ab01" and big.Int{0xab01} compare equal (the CLM stores serials as lower-case hex).
func NormalizeSerial(s string) string {
	s = strings.ToLower(strings.NewReplacer(":", "", " ", "", "-", "").Replace(s))
	s = strings.TrimLeft(s, "0")
	if s == "" {
		return "0"
	}
	return s
}

// SerialHex formats a certificate serial as NormalizeSerial does.
func SerialHex(n *big.Int) string {
	if n == nil {
		return ""
	}
	return NormalizeSerial(n.Text(16))
}
