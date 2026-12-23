// Package verify routes a presented credential to the provider adapter that owns it (ADR-002 §1): the
// trust registry entry selected by the token's iss (or, for JWT-SVIDs, the sub's trust domain) names the
// provider, and that provider's Verifier produces the Principal. Callers depend on this package and the
// Principal only, never on a provider.
package verify

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"
)

// Mux is an adapter.Verifier that dispatches by registry provider.
type Mux struct {
	src       registry.Source
	providers map[string]adapter.Verifier
	mtls      adapter.Verifier
}

var _ adapter.Verifier = (*Mux)(nil)

// NewMux: providers maps registry provider names to their verifiers; mtls (may be nil) verifies callers
// that present a client certificate and no token.
func NewMux(src registry.Source, providers map[string]adapter.Verifier, mtls adapter.Verifier) (*Mux, error) {
	if src == nil || len(providers) == 0 {
		return nil, errors.New("verify: a registry source and at least one provider are required")
	}
	return &Mux{src: src, providers: providers, mtls: mtls}, nil
}

// Capabilities is the union of the providers' capabilities; what a given tenant gets is fixed per
// registry entry when the registry is loaded.
func (m *Mux) Capabilities() adapter.Capabilities {
	var c adapter.Capabilities
	for _, v := range m.providers {
		p := v.Capabilities()
		c.MTLSClientAuth = c.MTLSClientAuth || p.MTLSClientAuth
		c.CertBoundTokens = c.CertBoundTokens || p.CertBoundTokens
		c.TokenExchange = c.TokenExchange || p.TokenExchange
		c.Attestation = c.Attestation || p.Attestation
	}
	return c
}

var anyAlg = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.RS384, jose.RS512,
	jose.PS256, jose.PS384, jose.PS512, jose.EdDSA}

// Provider returns the registry provider that owns a token (from unverified claims; the selected
// verifier re-checks everything).
func (m *Mux) Provider(token string) (string, error) {
	tok, err := jwt.ParseSigned(token, anyAlg)
	if err != nil {
		return "", fmt.Errorf("verify: parse token: %w", err)
	}
	var c jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&c); err != nil {
		return "", fmt.Errorf("verify: token claims: %w", err)
	}
	reg := m.src.Current()
	provs := map[string]bool{}
	if strings.HasPrefix(c.Subject, "spiffe://") {
		if id, err := principal.ParseSPIFFEID(c.Subject); err == nil {
			for _, e := range reg.IssuersForTrustDomain(id.TrustDomain) {
				if e.Provider == "spiffe-jwt" && (c.Issuer == "" || c.Issuer == e.Issuer) {
					provs[e.Provider] = true
				}
			}
		}
	}
	if len(provs) == 0 && c.Issuer != "" {
		for _, e := range reg.IssuersByIss(c.Issuer) {
			provs[e.Provider] = true
		}
	}
	switch len(provs) {
	case 0:
		return "", fmt.Errorf("verify: %w: iss=%q", registry.ErrNotFound, c.Issuer)
	case 1:
		for p := range provs {
			return p, nil
		}
	}
	return "", fmt.Errorf("verify: issuer %q is registered under several providers", c.Issuer)
}

// Verify implements adapter.Verifier.
func (m *Mux) Verify(ctx context.Context, p adapter.Presentation) (*principal.Principal, error) {
	if p.Token == "" {
		if m.mtls == nil {
			return nil, errors.New("verify: no token presented")
		}
		return m.mtls.Verify(ctx, p)
	}
	prov, err := m.Provider(p.Token)
	if err != nil {
		return nil, err
	}
	v, ok := m.providers[prov]
	if !ok {
		return nil, fmt.Errorf("verify: no verifier for provider %q", prov)
	}
	return v.Verify(ctx, p)
}
