package principal

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// SchemaVersion is the Principal schema every producer writes (ADR-006 §1, Principal v2; amends ADR-002 §2).
// A Principal with any other schema_version fails Validate, so a v1 document (no kind) is never accepted.
const SchemaVersion = 2

// Kind is the Principal v2 kind (ADR-006 §1, board T3). It is REQUIRED and must come from something the
// issuer signed: a claim written by our own issuer (the STS mint, a JWT-SVID), the Athenz instance provider
// in a verified certificate (CertKind), or the trust-registry principal_kind of an external issuer
// (user or workload only, Q8). It is never taken from an unsigned input. An empty kind is denied by every
// verifier (Validate returns ErrNoKind).
type Kind string

// The Principal v2 kinds (closed enumeration, ADR-006 §1).
const (
	KindUser     Kind = "user"
	KindWorkload Kind = "workload"
	KindDevice   Kind = "device"
	KindAgent    Kind = "agent"
)

// Kinds lists every valid kind.
var Kinds = []Kind{KindUser, KindWorkload, KindDevice, KindAgent}

// Valid reports whether k is one of the defined kinds.
func (k Kind) Valid() bool {
	switch k {
	case KindUser, KindWorkload, KindDevice, KindAgent:
		return true
	}
	return false
}

// ParseKind returns the Kind for s ("" or an unknown value is an error).
func ParseKind(s string) (Kind, error) {
	k := Kind(s)
	if s == "" {
		return "", ErrNoKind
	}
	if !k.Valid() {
		return "", fmt.Errorf("%w: %q", ErrInvalidKind, s)
	}
	return k, nil
}

// ErrNoKind: the credential yields no Principal v2 kind. Every verifier denies it (T3: "empty kind → deny").
var ErrNoKind = errors.New("principal: no kind (Principal v2 requires an issuer-signed kind; denied)")

// ErrInvalidKind: a kind outside the closed enumeration.
var ErrInvalidKind = errors.New("principal: invalid kind")

// Actor is the delegation-chain view of a Principal (ADR-006 §1): the OUTERMOST RFC 8693 "act" level of the
// verified token only (the current actor). Nested levels stay in the token; consumers that need them read
// the token's act chain, never this view.
type Actor struct {
	Sub  string `json:"sub"`
	Iss  string `json:"iss,omitempty"`
	Kind Kind   `json:"kind"`
}

// Agent is the AI-agent block, REQUIRED when kind is agent and forbidden otherwise (ADR-006 §1, §2): the
// signed Agent Manifest's definition (name@version), its digest and the mandatory human sponsor.
type Agent struct {
	Def     string `json:"def"`     // "<name>@<version>"
	Digest  string `json:"digest"`  // "sha256:<64 lower-case hex>"
	Sponsor string `json:"sponsor"` // the sponsoring user principal
}

var (
	agentDefRe    = regexp.MustCompile(`^[a-z0-9]([a-z0-9._-]{0,62}[a-z0-9])?@[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)
	agentDigestRe = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
)

// Validate checks the agent block's syntax.
func (a *Agent) Validate() error {
	if a == nil {
		return errors.New("principal: kind agent without an agent block (def, digest, sponsor)")
	}
	if !agentDefRe.MatchString(a.Def) {
		return fmt.Errorf("principal: agent.def %q is not <name>@<version>", a.Def)
	}
	if !agentDigestRe.MatchString(a.Digest) {
		return fmt.Errorf("principal: agent.digest %q is not sha256:<hex>", a.Digest)
	}
	if strings.TrimSpace(a.Sponsor) == "" {
		return errors.New("principal: agent.sponsor is required (a human sponsor is mandatory)")
	}
	return nil
}

// Validate checks the actor view.
func (a *Actor) Validate() error {
	if a == nil {
		return nil
	}
	if a.Sub == "" {
		return errors.New("principal: actor without sub")
	}
	if a.Kind == "" {
		return errors.New("principal: actor without kind (denied)")
	}
	if !a.Kind.Valid() {
		return fmt.Errorf("principal: actor has invalid kind %q", a.Kind)
	}
	return nil
}

// ActorFromAct builds the Actor view from a verified token's RFC 8693 "act" claim (its outermost level). It
// returns nil for a nil claim and an error for a malformed one or one without a valid kind.
func ActorFromAct(act map[string]any) (*Actor, error) {
	if act == nil {
		return nil, nil
	}
	sub, _ := act["sub"].(string)
	iss, _ := act["iss"].(string)
	kind, _ := act["kind"].(string)
	a := &Actor{Sub: sub, Iss: iss, Kind: Kind(kind)}
	if err := a.Validate(); err != nil {
		return nil, err
	}
	return a, nil
}

// Ext is the adapter extension of a Principal: provider-specific detail filled by the adapter that verified
// the credential (the Athenz adapter today: ADR-003 SANs and scope roles; the generic OIDC adapter fills Name
// and Roles from its claim mapping). It is NOT part of the IdP-neutral Principal v2 schema: it is serialised
// under "ext", never crosses a platform boundary (D23: tokens that cross carry no roles), and consumers use
// it only for display, audit and as PDP input, never as the identity. It is embedded so existing callers
// keep reading p.Name, p.InstanceID, p.Host and p.Roles.
type Ext struct {
	// Name is the provider principal: the Athenz service "acme.cyber-otel", an OIDC sub.
	Name string `json:"name,omitempty"`
	// InstanceID and Host come from the verified client certificate (athenz://instanceid/<provider>/<id>,
	// athenz://hostname/<host>; ADR-003). Empty when the caller presented no such certificate.
	InstanceID string `json:"instance_id,omitempty"`
	Host       string `json:"host,omitempty"`
	// Roles granted by the token (Athenz scope role names without the "<domain>:role." prefix; the generic
	// OIDC adapter's roles_claim).
	Roles []string `json:"roles,omitempty"`
}
