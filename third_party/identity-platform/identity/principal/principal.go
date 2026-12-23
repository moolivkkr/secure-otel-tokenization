// Package principal defines the provider-neutral Principal that every
// verifier produces (ADR-002 §2). Consumers and AuthZEN requests see only
// this structure, never provider-specific claims.
package principal

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
)

// AuthMethod is how the caller proved its identity.
type AuthMethod string

const (
	// AuthMTLS: the identity came from a verified mTLS client certificate only.
	AuthMTLS AuthMethod = "mtls"
	// AuthBoundToken: a token whose cnf.x5t#S256 matched the presented client certificate.
	AuthBoundToken AuthMethod = "bound_token"
	// AuthBearer: a token that is not bound to the transport.
	AuthBearer AuthMethod = "bearer"
)

// Valid reports whether m is one of the defined methods.
func (m AuthMethod) Valid() bool {
	switch m {
	case AuthMTLS, AuthBoundToken, AuthBearer:
		return true
	}
	return false
}

// Assurance levels. They are strings so adapters can add finer levels, but
// these are the ones the platform reasons about.
const (
	AssuranceNone           = "none"
	AssuranceService        = "service"         // workload identity issued by a trusted CA/issuer
	AssuranceDeviceAttested = "device-attested" // bootstrap proved with a device certificate whose key is CA-attested as hardware-resident (FAB-ID-002)
	// AssuranceDeviceFile: bootstrap proved with a device certificate whose key has NO hardware provenance (a
	// PEM file / software key). Only an instance provider running the dev-only DEVICE_KEY_POLICY=allow-software
	// produces it; qa and prod refuse such attestations (FAB-ID-002). It ranks as low as AssuranceService.
	AssuranceDeviceFile    = "device-file"
	AssuranceTPMAttested   = "tpm-attested"   // instance attested by a TPM 2.0 (EK chain + credential activation + quote)
	AssuranceK8sAttested   = "k8s-attested"   // pod attested by a Kubernetes projected service-account token
	AssuranceCloudAttested = "cloud-attested" // VM attested by a cloud instance identity document (AWS/GCP/Azure)
)

// Principal is the one internal identity structure: Principal v2 (ADR-006 §1, amending ADR-002 §2). The
// IdP-neutral core is every field except Ext. Field names (Go and JSON) are the estate's Principal v2 names;
// identity sdk/go Peer and the OTel client.Info.Auth attributes use the same names
// (docs/contracts/principal-v2.md, integration K4).
type Principal struct {
	// SchemaVersion is always SchemaVersion (2) for a Principal a verifier produced.
	SchemaVersion int `json:"schema_version"`
	// Kind is required and issuer-signed; empty → deny (see Kind).
	Kind       Kind              `json:"kind"`
	Tenant     string            `json:"tenant"`
	SPIFFEID   string            `json:"spiffe_id"`
	Issuer     string            `json:"issuer"`
	AuthMethod AuthMethod        `json:"auth_method"`
	CNFX5TS256 string            `json:"cnf_x5t_s256,omitempty"`
	CNFJKT     string            `json:"cnf_jkt,omitempty"` // RFC 9449 DPoP key thumbprint (hop-1 user tokens)
	Assurance  string            `json:"assurance"`
	Attributes map[string]string `json:"attributes,omitempty"`
	// Actor is the outermost RFC 8693 act of the verified token (nil: not delegated).
	Actor *Actor `json:"actor,omitempty"`
	// Agent is required when Kind is agent and absent otherwise.
	Agent *Agent `json:"agent,omitempty"`
	// Ext is the adapter extension (not part of the IdP-neutral schema; see Ext).
	Ext `json:"ext,omitzero"`
}

// HasRole reports whether the principal holds role (Ext.Roles: provider roles, PDP input only).
func (p *Principal) HasRole(role string) bool {
	if p == nil {
		return false
	}
	for _, r := range p.Roles {
		if r == role {
			return true
		}
	}
	return false
}

// Validate checks the structural invariants every verifier must uphold.
func (p *Principal) Validate() error {
	if p == nil {
		return errors.New("principal: nil")
	}
	if !ValidTenant(p.Tenant) {
		return fmt.Errorf("principal: invalid tenant %q", p.Tenant)
	}
	id, err := ParseSPIFFEID(p.SPIFFEID)
	if err != nil {
		return fmt.Errorf("principal: %w", err)
	}
	_ = id
	if p.Issuer == "" {
		return errors.New("principal: empty issuer")
	}
	if !p.AuthMethod.Valid() {
		return fmt.Errorf("principal: invalid auth_method %q", p.AuthMethod)
	}
	switch {
	case p.CNFX5TS256 != "" && p.CNFJKT != "":
		return errors.New("principal: both cnf_x5t_s256 and cnf_jkt set")
	case p.AuthMethod == AuthBoundToken && p.CNFX5TS256 == "" && p.CNFJKT == "":
		return errors.New("principal: bound_token without cnf_x5t_s256 or cnf_jkt")
	case p.AuthMethod != AuthBoundToken && (p.CNFX5TS256 != "" || p.CNFJKT != ""):
		return errors.New("principal: cnf set but auth_method is not bound_token")
	}
	if p.Assurance == "" {
		return errors.New("principal: empty assurance")
	}
	return p.ValidateV2()
}

// ValidateV2 checks the Principal v2 invariants (ADR-006 §1): schema_version 2; a kind (empty → ErrNoKind,
// which every verifier turns into a deny); the agent block exactly when the kind is agent; a well-formed
// actor view.
func (p *Principal) ValidateV2() error {
	if p == nil {
		return errors.New("principal: nil")
	}
	if p.SchemaVersion != SchemaVersion {
		return fmt.Errorf("principal: schema_version %d is not %d", p.SchemaVersion, SchemaVersion)
	}
	if p.Kind == "" {
		return ErrNoKind
	}
	if !p.Kind.Valid() {
		return fmt.Errorf("%w: %q", ErrInvalidKind, p.Kind)
	}
	if p.Kind == KindAgent {
		if err := p.Agent.Validate(); err != nil {
			return err
		}
	} else if p.Agent != nil {
		return fmt.Errorf("principal: agent block on a %s principal", p.Kind)
	}
	return p.Actor.Validate()
}

// Attr returns an attribute or "".
func (p *Principal) Attr(k string) string {
	if p == nil || p.Attributes == nil {
		return ""
	}
	return p.Attributes[k]
}

// CertThumbprint returns base64url(SHA-256(DER)) of a certificate, the
// RFC 8705 §3.1 x5t#S256 value.
func CertThumbprint(cert *x509.Certificate) string {
	if cert == nil {
		return ""
	}
	sum := sha256.Sum256(cert.Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

var tenantRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidTenant reports whether s is a valid tenant slug (a single DNS label,
// lower case), which is also an Athenz top-level domain name.
func ValidTenant(s string) bool { return tenantRe.MatchString(s) }

// TenantFromAthenzDomain returns the top-level label of an Athenz domain
// (ADR-002 §4a: the top-level domain is the tenant slug).
func TenantFromAthenzDomain(domain string) (string, error) {
	if domain == "" {
		return "", errors.New("empty athenz domain")
	}
	top, _, _ := strings.Cut(domain, ".")
	if !ValidTenant(top) {
		return "", fmt.Errorf("athenz domain %q has invalid top-level label", domain)
	}
	return top, nil
}

// TrustDomainFor returns the derived SPIFFE trust domain <tenant>.<base>.
func TrustDomainFor(tenant, base string) string {
	return tenant + "." + strings.TrimSuffix(base, ".")
}

// SPIFFEID is a parsed spiffe:// URI.
type SPIFFEID struct {
	TrustDomain string
	Path        string // starts with "/"
}

func (s SPIFFEID) String() string { return "spiffe://" + s.TrustDomain + s.Path }

var tdRe = regexp.MustCompile(`^[a-z0-9._-]+$`)

// ParseSPIFFEID parses and validates a SPIFFE ID per the SPIFFE ID spec:
// lower-case trust domain, non-empty path, no query/fragment/userinfo/port,
// no empty, "." or ".." segments.
func ParseSPIFFEID(s string) (SPIFFEID, error) {
	if !strings.HasPrefix(s, "spiffe://") {
		return SPIFFEID{}, fmt.Errorf("not a spiffe id: %q", s)
	}
	u, err := url.Parse(s)
	if err != nil {
		return SPIFFEID{}, fmt.Errorf("invalid spiffe id: %w", err)
	}
	if u.User != nil || u.Port() != "" || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" {
		return SPIFFEID{}, fmt.Errorf("spiffe id %q has forbidden components", s)
	}
	if !tdRe.MatchString(u.Host) {
		return SPIFFEID{}, fmt.Errorf("spiffe id %q has invalid trust domain", s)
	}
	if u.Path == "" || u.Path == "/" || u.RawPath != "" {
		return SPIFFEID{}, fmt.Errorf("spiffe id %q has invalid path", s)
	}
	for _, seg := range strings.Split(u.Path[1:], "/") {
		if seg == "" || seg == "." || seg == ".." {
			return SPIFFEID{}, fmt.Errorf("spiffe id %q has invalid path segment", s)
		}
	}
	return SPIFFEID{TrustDomain: u.Host, Path: u.Path}, nil
}

// SPIFFEIDsFromCert returns every spiffe:// URI SAN in the certificate.
func SPIFFEIDsFromCert(cert *x509.Certificate) []string {
	if cert == nil {
		return nil
	}
	var out []string
	for _, u := range cert.URIs {
		if u.Scheme == "spiffe" {
			out = append(out, u.String())
		}
	}
	return out
}

// SingleSPIFFEID returns the certificate's only SPIFFE ID; a certificate
// with zero or several is rejected (the X509-SVID spec allows exactly one).
func SingleSPIFFEID(cert *x509.Certificate) (SPIFFEID, error) {
	ids := SPIFFEIDsFromCert(cert)
	if len(ids) != 1 {
		return SPIFFEID{}, fmt.Errorf("certificate must carry exactly one spiffe URI SAN, has %d", len(ids))
	}
	return ParseSPIFFEID(ids[0])
}

// WorkloadSPIFFEID builds spiffe://<td>/ns/<namespace>/sa/<athenzService>
// (ADR-002 §4 service-cert shape; athenzService is "<domain>.<service>").
func WorkloadSPIFFEID(trustDomain, namespace, athenzService string) string {
	return "spiffe://" + trustDomain + "/ns/" + namespace + "/sa/" + athenzService
}
