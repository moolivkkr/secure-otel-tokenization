// Package adapter defines the four provider-neutral adapter interfaces of
// ADR-002 §1 (Attestor, CredentialIssuer, TokenProvider, Verifier) and the
// capability model used to refuse tenant requirements a provider cannot meet.
package adapter

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"github.com/vertix/identity-platform/identity/principal"
)

// Capability names (ADR-002 §1).
type Capability string

const (
	CapMTLSClientAuth  Capability = "mtls_client_auth"
	CapCertBoundTokens Capability = "cert_bound_tokens"
	CapTokenExchange   Capability = "token_exchange"
	CapAttestation     Capability = "attestation"
)

// AllCapabilities lists every known capability.
var AllCapabilities = []Capability{CapMTLSClientAuth, CapCertBoundTokens, CapTokenExchange, CapAttestation}

// ParseCapability validates a capability name.
func ParseCapability(s string) (Capability, error) {
	for _, c := range AllCapabilities {
		if string(c) == s {
			return c, nil
		}
	}
	return "", fmt.Errorf("unknown capability %q", s)
}

// Capabilities is what an adapter declares it can do.
type Capabilities struct {
	MTLSClientAuth  bool `json:"mtls_client_auth"`
	CertBoundTokens bool `json:"cert_bound_tokens"`
	TokenExchange   bool `json:"token_exchange"`
	Attestation     bool `json:"attestation"`
}

// Has reports whether c includes capability n. Unknown names are never held.
func (c Capabilities) Has(n Capability) bool {
	switch n {
	case CapMTLSClientAuth:
		return c.MTLSClientAuth
	case CapCertBoundTokens:
		return c.CertBoundTokens
	case CapTokenExchange:
		return c.TokenExchange
	case CapAttestation:
		return c.Attestation
	}
	return false
}

// ErrMissingCapability is wrapped by Require errors.
var ErrMissingCapability = errors.New("adapter lacks required capability")

// Require returns an error naming every needed capability that caps does not
// have. There is no silent downgrade: callers must treat the error as a
// configuration failure.
func Require(caps Capabilities, needed []Capability) error {
	var missing []string
	seen := map[Capability]bool{}
	for _, n := range needed {
		if seen[n] {
			continue
		}
		seen[n] = true
		if !caps.Has(n) {
			missing = append(missing, string(n))
		}
	}
	if len(missing) == 0 {
		return nil
	}
	sort.Strings(missing)
	return fmt.Errorf("%w: %s", ErrMissingCapability, strings.Join(missing, ", "))
}

// Evidence is what an Attestor examines.
type Evidence struct {
	Format     string            // e.g. "device-cert-jws"
	Data       []byte            // provider-specific evidence (never logged)
	Domain     string            // requested Athenz domain / namespace
	Service    string            // requested service
	InstanceID string            // instance id the credential will carry
	Attributes map[string]string // unsigned context from the requester (e.g. ZTS)
}

// Attestation is a successful attestation.
type Attestation struct {
	Tenant     string
	Subject    string // e.g. device id
	SPIFFEID   string // the attested identity's SPIFFE ID (e.g. device ID)
	Assurance  string
	NotAfter   time.Time // evidence credential expiry
	Attributes map[string]string
}

// Attestor proves what a workload or device is before any credential exists.
type Attestor interface {
	Capabilities() Capabilities
	Attest(ctx context.Context, ev Evidence) (*Attestation, error)
}

// CredentialIssuer issues SPIFFE-shaped X.509 workload certificates.
type CredentialIssuer interface {
	Capabilities() Capabilities
	IssueX509(ctx context.Context, csrDER []byte, subject principal.Principal) ([]*x509.Certificate, error)
}

// TokenRequest describes the token a caller wants.
type TokenRequest struct {
	Scope    string // provider scope syntax (Athenz: "<domain>:domain", "<domain>:role.<r>")
	Audience string // optional, provider dependent
}

// Token is an access token held in memory only. String() never reveals it.
type Token struct {
	Value     string
	TokenType string
	Expiry    time.Time
	Scope     string
}

// String redacts the token value so it cannot leak through %v logging.
func (t Token) String() string {
	return fmt.Sprintf("Token{type=%s expiry=%s scope=%q value=REDACTED}", t.TokenType, t.Expiry.UTC().Format(time.RFC3339), t.Scope)
}

// GoString redacts too (for %#v).
func (t Token) GoString() string { return t.String() }

// TokenProvider obtains access tokens for the calling workload.
type TokenProvider interface {
	Capabilities() Capabilities
	Token(ctx context.Context, req TokenRequest) (Token, error)
}

// CertTokenProvider is a TokenProvider whose tokens are fetched over mTLS with, and so bound to, a client
// certificate the caller names. Clients rotating their certificate use TokenFor to hold tokens for both the
// previous and the new certificate (otel workloadauth previous_cert_window).
type CertTokenProvider interface {
	TokenProvider
	TokenFor(ctx context.Context, req TokenRequest, cert *tls.Certificate) (Token, error)
}

// ErrCSRUnsupported: the issuer's provider generates the workload key itself (the SPIRE agent behind the
// SPIFFE Workload API), so it cannot certify a caller's CSR. Use the issuer's SVIDSource side instead.
var ErrCSRUnsupported = errors.New("adapter: issuer does not accept CSRs (the provider generates the workload key)")

// X509SVID is an X.509-SVID with its private key, held in memory only (ADR-002 §3).
type X509SVID struct {
	ID     string              // the leaf's single spiffe:// URI SAN
	Chain  []*x509.Certificate // leaf first, then intermediates
	Key    crypto.Signer       // the leaf's private key
	Bundle []*x509.Certificate // X.509 authorities of ID's trust domain
}

// TLSCertificate returns the SVID as a tls.Certificate with Leaf set.
func (s *X509SVID) TLSCertificate() *tls.Certificate {
	c := &tls.Certificate{PrivateKey: s.Key, Leaf: s.Chain[0]}
	for _, x := range s.Chain {
		c.Certificate = append(c.Certificate, x.Raw)
	}
	return c
}

// SVIDSource is the CredentialIssuer shape of providers whose agent generates the workload key and pushes
// rotated SVIDs (SPIRE through the SPIFFE Workload API). Current never returns an expired SVID.
type SVIDSource interface {
	Capabilities() Capabilities
	Current() (*X509SVID, error)
}

// Presentation is what a server saw from a caller.
type Presentation struct {
	Token string // may be empty for pure mTLS
	// PeerCertificates is the client chain as presented (leaf first).
	PeerCertificates []*x509.Certificate
}

// Verifier turns a presented credential into a Principal. Implementations
// fail closed: any error means no Principal.
type Verifier interface {
	Capabilities() Capabilities
	Verify(ctx context.Context, p Presentation) (*principal.Principal, error)
}
