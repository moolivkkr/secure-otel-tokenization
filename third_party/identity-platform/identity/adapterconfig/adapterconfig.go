// Package adapterconfig selects the client-side adapters of ADR-002 §1 by name, the way the trust registry
// selects verifiers: a token provider (athenz, oidc, spire-jwt) and a credential source (files written by
// identity-agent, or a SPIRE agent's Workload API). Required capabilities are checked twice, both at
// configuration time: Validate checks them against what the chosen provider can ever do (no network), and
// Build checks them against what the configured server actually supports (OIDC discovery metadata). A
// requirement a provider cannot meet is an error; there is no silent downgrade.
//
// The structs carry json and mapstructure tags so services (JSON files) and the OpenTelemetry collector
// (YAML) use the same shapes. Keys and certificates are never configured here: callers pass them at Build
// time as in-memory values (ADR-002 §3).
package adapterconfig

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/oauthclient"
)

// Token provider names.
const (
	ProviderAthenz   = athenz.ProviderName      // ZTS /oauth2/token over mTLS (default)
	ProviderOIDC     = oauthclient.ProviderName // any OIDC/OAuth AS (mTLS or private_key_jwt)
	ProviderSPIREJWT = "spire-jwt"              // JWT-SVIDs from a SPIRE agent (bearer)
)

// Credential source names.
const (
	SourceFiles = "files" // certificate + key files written by identity-agent (default)
	SourceSPIRE = "spire" // X509-SVIDs from a SPIRE agent's Workload API (spire.ProviderName)
)

// SPIRE adapter capabilities, the same values as spire.IssuerCapabilities and spire.JWTCapabilities (a test
// pins them; they are repeated so this package does not import the SPIFFE client library).
var (
	SPIREIssuerCapabilities = adapter.Capabilities{MTLSClientAuth: true, Attestation: true}
	SPIREJWTCapabilities    = adapter.Capabilities{}
)

// TokenProvider selects and configures the token provider.
type TokenProvider struct {
	// Provider: athenz (default), oidc or spire-jwt.
	Provider string `json:"provider" mapstructure:"provider"`
	// RequiredCapabilities the deployment needs (mtls_client_auth, cert_bound_tokens, token_exchange,
	// attestation). cert_bound_tokens implies mtls_client_auth.
	RequiredCapabilities []string `json:"required_capabilities" mapstructure:"required_capabilities"`
	Athenz               Athenz   `json:"athenz" mapstructure:"athenz"`
	OIDC                 OIDC     `json:"oidc" mapstructure:"oidc"`
}

// Athenz configures the ZTS token provider.
type Athenz struct {
	ZTSURL    string `json:"zts_url" mapstructure:"zts_url"`
	ExpiresIn int    `json:"expires_in" mapstructure:"expires_in"`
}

// OIDC configures the generic OIDC/OAuth token provider (oauthclient.Config).
type OIDC struct {
	Issuer            string        `json:"issuer" mapstructure:"issuer"`
	ClientID          string        `json:"client_id" mapstructure:"client_id"`
	AuthMethod        string        `json:"auth_method" mapstructure:"auth_method"` // tls_client_auth | self_signed_tls_client_auth | private_key_jwt
	SigningAlg        string        `json:"signing_alg" mapstructure:"signing_alg"`
	KeyID             string        `json:"key_id" mapstructure:"key_id"`
	AssertionAudience string        `json:"assertion_audience" mapstructure:"assertion_audience"` // token_endpoint | issuer
	AssertionLifetime time.Duration `json:"assertion_lifetime" mapstructure:"assertion_lifetime"`
	Scope             string        `json:"scope" mapstructure:"scope"`
	Resources         []string      `json:"resources" mapstructure:"resources"`
}

// CredentialSource selects where the workload certificate comes from.
type CredentialSource struct {
	// Provider: files (default) or spire.
	Provider             string   `json:"provider" mapstructure:"provider"`
	RequiredCapabilities []string `json:"required_capabilities" mapstructure:"required_capabilities"`
	SPIRE                SPIRE    `json:"spire" mapstructure:"spire"`
}

// SPIRE configures the SPIRE Workload API source (spire.Config).
type SPIRE struct {
	// Socket: unix:///path or /path (default $SPIFFE_ENDPOINT_SOCKET).
	Socket      string `json:"socket" mapstructure:"socket"`
	TrustDomain string `json:"trust_domain" mapstructure:"trust_domain"`
	Tenant      string `json:"tenant" mapstructure:"tenant"`
	SPIFFEID    string `json:"spiffe_id" mapstructure:"spiffe_id"`
}

// ParseCapabilities parses capability names; cert_bound_tokens adds mtls_client_auth (as the registry does).
func ParseCapabilities(names []string) ([]adapter.Capability, error) {
	var out []adapter.Capability
	for _, n := range names {
		c, err := adapter.ParseCapability(n)
		if err != nil {
			return nil, err
		}
		if !slices.Contains(out, c) {
			out = append(out, c)
		}
	}
	if slices.Contains(out, adapter.CapCertBoundTokens) && !slices.Contains(out, adapter.CapMTLSClientAuth) {
		out = append(out, adapter.CapMTLSClientAuth)
	}
	return out, nil
}

// MaxCapabilities is the most a provider can ever offer; Validate refuses requirements beyond it. The OIDC
// provider's real set depends on its auth method and the server's metadata (checked at Build).
func MaxCapabilities(provider string) (adapter.Capabilities, error) {
	switch provider {
	case "", ProviderAthenz:
		return athenz.Capabilities, nil
	case ProviderOIDC:
		return adapter.Capabilities{MTLSClientAuth: true, CertBoundTokens: true}, nil
	case ProviderSPIREJWT:
		return SPIREJWTCapabilities, nil
	case SourceSPIRE:
		return SPIREIssuerCapabilities, nil
	case SourceFiles:
		return adapter.Capabilities{MTLSClientAuth: true}, nil
	}
	return adapter.Capabilities{}, fmt.Errorf("adapterconfig: unknown provider %q", provider)
}

// Validate checks the configuration without network access.
func (c *TokenProvider) Validate() error {
	req, err := ParseCapabilities(c.RequiredCapabilities)
	if err != nil {
		return fmt.Errorf("adapterconfig: required_capabilities: %w", err)
	}
	most, err := MaxCapabilities(c.Provider)
	if err != nil {
		return err
	}
	if err := adapter.Require(most, req); err != nil {
		return fmt.Errorf("adapterconfig: token provider %q: %w", c.provider(), err)
	}
	switch c.provider() {
	case ProviderAthenz:
		if u, err := url.Parse(c.Athenz.ZTSURL); err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("adapterconfig: athenz.zts_url must be an absolute https URL")
		}
	case ProviderOIDC:
		o := c.OIDC
		switch oauthclient.AuthMethod(o.AuthMethod) {
		case oauthclient.AuthTLSClient, oauthclient.AuthSelfSignedTLSClient:
			if o.SigningAlg != "" || o.KeyID != "" {
				return fmt.Errorf("adapterconfig: oidc.signing_alg/key_id apply only to private_key_jwt")
			}
		case oauthclient.AuthPrivateKeyJWT:
			// mtls_client_auth / cert_bound_tokens need a Certificate at Build (private_key_jwt over mTLS)
		case "client_secret_basic", "client_secret_post", "client_secret_jwt", "none":
			return fmt.Errorf("adapterconfig: oidc.auth_method %s: %w", o.AuthMethod, oauthclient.ErrSecretAuth)
		default:
			return fmt.Errorf("adapterconfig: oidc.auth_method %q (want tls_client_auth, self_signed_tls_client_auth or private_key_jwt)", o.AuthMethod)
		}
		if u, err := url.Parse(o.Issuer); err != nil || u.Scheme != "https" || u.Host == "" {
			return errors.New("adapterconfig: oidc.issuer must be an absolute https URL")
		}
		if o.ClientID == "" {
			return errors.New("adapterconfig: oidc.client_id is required")
		}
	case ProviderSPIREJWT:
		// the audience comes with each token request; the SVID source is configured separately
	}
	return nil
}

func (c *TokenProvider) provider() string {
	if c.Provider == "" {
		return ProviderAthenz
	}
	return c.Provider
}

// Runtime is what a token provider needs at Build time, held in memory by the caller.
type Runtime struct {
	// RootCAs verifies ZTS or the OAuth server (athenz, oidc).
	RootCAs *x509.CertPool
	// Certificate returns the current workload certificate (athenz: required; oidc: required for the mTLS
	// methods, optional with private_key_jwt).
	Certificate func() (*tls.Certificate, error)
	// Signer signs private_key_jwt assertions (oidc private_key_jwt: required), e.g. a TPM key from
	// keys.OpenDevice.
	Signer crypto.Signer
	// SVIDs is the SPIRE source (spire-jwt: required): a *spire.Issuer, e.g. from spiresource.Build.
	SVIDs JWTSVIDSource
}

// JWTSVIDSource issues JWT-SVID token providers (implemented by *spire.Issuer). It is an interface so this
// package, and the OpenTelemetry collector that imports it, do not depend on the SPIFFE client library.
type JWTSVIDSource interface {
	JWTTokenProvider(required []adapter.Capability) (adapter.TokenProvider, error)
}

// BuildTokenProvider validates c and returns the selected provider. For oidc it runs discovery and fails
// when the server's metadata does not support the configuration or a required capability.
func BuildTokenProvider(ctx context.Context, c TokenProvider, rt Runtime) (adapter.TokenProvider, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	req, _ := ParseCapabilities(c.RequiredCapabilities)
	switch c.provider() {
	case ProviderAthenz:
		if rt.Certificate == nil || rt.RootCAs == nil {
			return nil, errors.New("adapterconfig: athenz needs a Certificate source and RootCAs")
		}
		return athenz.NewTokenProvider(athenz.TokenProviderConfig{ZTSURL: c.Athenz.ZTSURL, RootCAs: rt.RootCAs,
			Certificate: rt.Certificate, ExpiresIn: c.Athenz.ExpiresIn})
	case ProviderOIDC:
		o := c.OIDC
		return oauthclient.NewDiscovered(ctx, oauthclient.Config{Issuer: o.Issuer, ClientID: o.ClientID,
			AuthMethod: oauthclient.AuthMethod(o.AuthMethod), Certificate: rt.Certificate, Signer: rt.Signer,
			SigningAlg: o.SigningAlg, KeyID: o.KeyID, AssertionAudience: o.AssertionAudience,
			AssertionLifetime: o.AssertionLifetime, Scope: o.Scope, Resources: o.Resources,
			RequiredCapabilities: req, RootCAs: rt.RootCAs})
	case ProviderSPIREJWT:
		if rt.SVIDs == nil {
			return nil, errors.New("adapterconfig: spire-jwt needs a SPIRE credential source")
		}
		return rt.SVIDs.JWTTokenProvider(req)
	}
	return nil, fmt.Errorf("adapterconfig: unknown token provider %q", c.Provider)
}

// Validate checks the credential source without network access.
func (c *CredentialSource) Validate() error {
	req, err := ParseCapabilities(c.RequiredCapabilities)
	if err != nil {
		return fmt.Errorf("adapterconfig: required_capabilities: %w", err)
	}
	p := c.Provider
	if p == "" {
		p = SourceFiles
	}
	most, err := MaxCapabilities(p)
	if err != nil {
		return err
	}
	if err := adapter.Require(most, req); err != nil {
		return fmt.Errorf("adapterconfig: credential source %q: %w", p, err)
	}
	if p == SourceSPIRE && (c.SPIRE.TrustDomain == "" || c.SPIRE.Tenant == "") {
		return errors.New("adapterconfig: spire.trust_domain and spire.tenant are required")
	}
	if p == SourceFiles && c.SPIRE != (SPIRE{}) {
		return errors.New("adapterconfig: spire settings given but provider is not spire")
	}
	return nil
}
