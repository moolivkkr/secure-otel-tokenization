// Package oauthclient is the generic OIDC/OAuth 2.0 TokenProvider (ADR-002 §1 "Generic OIDC/OAuth (mTLS or
// private_key_jwt)", FAB-ID-013): the client_credentials grant against any authorization server found by
// discovery (OpenID Connect Discovery 1.0, or RFC 8414 metadata), with the client authenticated by
//
//   - tls_client_auth / self_signed_tls_client_auth (RFC 8705 §2): the workload certificate over mTLS, or
//   - private_key_jwt (RFC 7523 §2.2, OIDC Core §9): a JWT assertion signed with a caller-supplied
//     crypto.Signer (a device/TPM key or the workload key; this package never reads a key file).
//
// Client secrets are refused (ADR-002 §3): client_secret_basic, client_secret_post, client_secret_jwt and
// none are configuration errors. Tokens are cached in memory per (scope, resources, client certificate) and
// refreshed before expiry. Capabilities are declared from the configuration and confirmed against the
// server's metadata at configuration time; a required capability the server cannot meet is an error, never
// a silent downgrade.
package oauthclient

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"
)

// ProviderName is the adapter name, the same as the generic OIDC verifier's registry provider.
const ProviderName = "oidc"

// AuthMethod is a token endpoint client authentication method (RFC 8414 token_endpoint_auth_methods_supported).
type AuthMethod string

// Supported methods. There is deliberately no secret-based method.
const (
	AuthTLSClient           AuthMethod = "tls_client_auth"             // RFC 8705 §2.1 (PKI)
	AuthSelfSignedTLSClient AuthMethod = "self_signed_tls_client_auth" // RFC 8705 §2.2
	AuthPrivateKeyJWT       AuthMethod = "private_key_jwt"             // RFC 7523 §2.2
)

func (m AuthMethod) mtls() bool { return m == AuthTLSClient || m == AuthSelfSignedTLSClient }

// ErrSecretAuth: a client-secret (or unauthenticated) method was configured. ADR-002 §3 forbids them.
var ErrSecretAuth = errors.New("oauthclient: client secret authentication is not supported (ADR-002 §3: use tls_client_auth, self_signed_tls_client_auth or private_key_jwt)")

// ErrMetadata: the server's metadata does not support this client's configuration.
var ErrMetadata = errors.New("oauthclient: authorization server metadata does not support the configuration")

// Config configures a TokenProvider.
type Config struct {
	// Issuer is the authorization server's issuer identifier (https). Discovery fetches
	// <Issuer>/.well-known/openid-configuration and, when that is 404, the RFC 8414
	// /.well-known/oauth-authorization-server<path> document; the advertised issuer must equal Issuer.
	Issuer string
	// ClientID is the registered client id (iss/sub of a private_key_jwt assertion, client_id parameter).
	ClientID string
	// AuthMethod is required: tls_client_auth, self_signed_tls_client_auth or private_key_jwt.
	AuthMethod AuthMethod
	// Certificate returns the current client certificate (its PrivateKey a crypto.Signer in memory or
	// hardware). Required for the mTLS methods. Optional with private_key_jwt: when set, the token request
	// also goes over mTLS so the server can bind the token to the certificate (RFC 8705 §3). Called on every
	// token request, so rotation is picked up.
	Certificate func() (*tls.Certificate, error)
	// Signer signs private_key_jwt assertions (required for, and only allowed with, private_key_jwt).
	Signer crypto.Signer
	// SigningAlg overrides the assertion algorithm (default by key: ES256/ES384/ES512, RS256, EdDSA; PS256
	// may be chosen for RSA). It must be in the server's token_endpoint_auth_signing_alg_values_supported
	// when the server lists them.
	SigningAlg string
	// KeyID is the optional "kid" header of the assertion (the key's id in the client's registered JWKS).
	KeyID string
	// AssertionAudience: "token_endpoint" (default; OIDC Core §9) or "issuer" (RFC 7523bis recommendation).
	AssertionAudience string
	// AssertionLifetime of each assertion (default 60s, at most 5m). Each request gets a fresh jti.
	AssertionLifetime time.Duration
	// Scope is the default scope when a TokenRequest has none (space-separated; may be empty).
	Scope string
	// Resources are default RFC 8707 resource indicators (absolute URIs, no fragment) used when a
	// TokenRequest has no Audience. A TokenRequest.Audience is sent as the single resource instead.
	Resources []string
	// RequiredCapabilities the deployment needs (e.g. cert_bound_tokens). New fails when the configuration
	// cannot provide one; Discover fails when the server's metadata does not confirm one.
	RequiredCapabilities []adapter.Capability
	// RootCAs verifies the authorization server's TLS certificate. Required.
	RootCAs *x509.CertPool
	// RefreshMargin: refresh this long before expiry (default 5m, capped at half the token lifetime).
	RefreshMargin time.Duration
	// MetadataTTL: how long discovered metadata is reused (default 1h). A failed refresh keeps the previous
	// metadata until twice the TTL, then token requests fail.
	MetadataTTL time.Duration
	// Timeout per HTTP request (default 15s).
	Timeout time.Duration
	// Now and Transport are for tests (the transport's TLS client config is replaced).
	Now       func() time.Time
	Transport *http.Transport
}

// Metadata is the subset of RFC 8414 / OIDC discovery metadata the client uses.
type Metadata struct {
	Issuer                       string   `json:"issuer"`
	TokenEndpoint                string   `json:"token_endpoint"`
	TokenEndpointAuthMethods     []string `json:"token_endpoint_auth_methods_supported"`
	TokenEndpointAuthSigningAlgs []string `json:"token_endpoint_auth_signing_alg_values_supported"`
	GrantTypesSupported          []string `json:"grant_types_supported"`
	CertificateBoundAccessTokens bool     `json:"tls_client_certificate_bound_access_tokens"`
	MTLSEndpointAliases          struct {
		TokenEndpoint string `json:"token_endpoint"`
	} `json:"mtls_endpoint_aliases"`
}

// TokenProvider implements adapter.TokenProvider and adapter.CertTokenProvider.
type TokenProvider struct {
	cfg      Config
	declared adapter.Capabilities // from the configuration

	mdMu     sync.Mutex
	md       *Metadata
	mdAt     time.Time
	caps     adapter.Capabilities // declared, narrowed by metadata
	tokenURL string               // token endpoint used for requests (the mTLS alias when presenting a cert)

	mu    sync.Mutex
	cache map[string]*cacheEntry
}

type cacheEntry struct {
	mu      sync.Mutex
	tok     adapter.Token
	refresh time.Time
}

var (
	_ adapter.TokenProvider     = (*TokenProvider)(nil)
	_ adapter.CertTokenProvider = (*TokenProvider)(nil)
)

const (
	maxBodyBytes        = 256 << 10
	defaultAssertionTTL = 60 * time.Second
	maxAssertionTTL     = 5 * time.Minute
)

// New validates cfg without network access. The declared capabilities are mtls_client_auth and
// cert_bound_tokens when a client certificate is configured; token_exchange and attestation are never
// declared. A RequiredCapabilities entry outside the declared set is an error (adapter.ErrMissingCapability).
func New(cfg Config) (*TokenProvider, error) {
	switch cfg.AuthMethod {
	case AuthTLSClient, AuthSelfSignedTLSClient, AuthPrivateKeyJWT:
	case "client_secret_basic", "client_secret_post", "client_secret_jwt", "none":
		return nil, fmt.Errorf("%w (got %s)", ErrSecretAuth, cfg.AuthMethod)
	case "":
		return nil, errors.New("oauthclient: AuthMethod is required")
	default:
		return nil, fmt.Errorf("oauthclient: unknown AuthMethod %q", cfg.AuthMethod)
	}
	u, err := url.Parse(cfg.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
		return nil, fmt.Errorf("oauthclient: Issuer must be an https URL without query or fragment: %q", cfg.Issuer)
	}
	if cfg.ClientID == "" {
		return nil, errors.New("oauthclient: ClientID is required")
	}
	if cfg.RootCAs == nil {
		return nil, errors.New("oauthclient: RootCAs is required")
	}
	if cfg.AuthMethod.mtls() && cfg.Certificate == nil {
		return nil, fmt.Errorf("oauthclient: %s requires a client Certificate", cfg.AuthMethod)
	}
	if cfg.AuthMethod == AuthPrivateKeyJWT {
		if cfg.Signer == nil {
			return nil, errors.New("oauthclient: private_key_jwt requires a Signer")
		}
		alg, err := assertionAlg(cfg.Signer, cfg.SigningAlg)
		if err != nil {
			return nil, err
		}
		cfg.SigningAlg = alg
	} else if cfg.Signer != nil || cfg.SigningAlg != "" || cfg.KeyID != "" {
		return nil, fmt.Errorf("oauthclient: Signer/SigningAlg/KeyID are only used with private_key_jwt, not %s", cfg.AuthMethod)
	}
	switch cfg.AssertionAudience {
	case "":
		cfg.AssertionAudience = "token_endpoint"
	case "token_endpoint", "issuer":
	default:
		return nil, fmt.Errorf("oauthclient: AssertionAudience %q (want token_endpoint or issuer)", cfg.AssertionAudience)
	}
	if cfg.AssertionLifetime == 0 {
		cfg.AssertionLifetime = defaultAssertionTTL
	}
	if cfg.AssertionLifetime < 0 || cfg.AssertionLifetime > maxAssertionTTL {
		return nil, fmt.Errorf("oauthclient: AssertionLifetime must be in (0, %s]", maxAssertionTTL)
	}
	for _, r := range cfg.Resources {
		if err := validResource(r); err != nil {
			return nil, err
		}
	}
	if err := validScope(cfg.Scope); err != nil {
		return nil, err
	}
	if cfg.RefreshMargin <= 0 {
		cfg.RefreshMargin = 5 * time.Minute
	}
	if cfg.MetadataTTL <= 0 {
		cfg.MetadataTTL = time.Hour
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	declared := adapter.Capabilities{MTLSClientAuth: cfg.Certificate != nil, CertBoundTokens: cfg.Certificate != nil}
	if err := adapter.Require(declared, cfg.RequiredCapabilities); err != nil {
		return nil, fmt.Errorf("oauthclient: %w", err)
	}
	return &TokenProvider{cfg: cfg, declared: declared, caps: declared, cache: map[string]*cacheEntry{}}, nil
}

// NewDiscovered is New followed by Discover: the configuration-time check against the server's metadata.
func NewDiscovered(ctx context.Context, cfg Config) (*TokenProvider, error) {
	p, err := New(cfg)
	if err != nil {
		return nil, err
	}
	if _, err := p.Discover(ctx); err != nil {
		return nil, err
	}
	return p, nil
}

// Capabilities implements adapter.TokenProvider: the declared set, narrowed by the server's metadata once
// discovered (cert_bound_tokens needs tls_client_certificate_bound_access_tokens: true).
func (p *TokenProvider) Capabilities() adapter.Capabilities {
	p.mdMu.Lock()
	defer p.mdMu.Unlock()
	return p.caps
}

// Discover fetches (or returns the cached) server metadata and checks that it supports this client: the
// advertised issuer equals Config.Issuer, the token endpoint is https, the auth method and assertion
// algorithm are listed, client_credentials is a supported grant (when grant_types_supported is present),
// and every required capability is confirmed.
func (p *TokenProvider) Discover(ctx context.Context) (*Metadata, error) {
	p.mdMu.Lock()
	defer p.mdMu.Unlock()
	now := p.cfg.Now()
	if p.md != nil && now.Sub(p.mdAt) < p.cfg.MetadataTTL {
		return p.md, nil
	}
	md, err := p.fetchMetadata(ctx)
	if err == nil {
		var caps adapter.Capabilities
		var tokenURL string
		if caps, tokenURL, err = p.check(md); err == nil {
			p.md, p.mdAt, p.caps, p.tokenURL = md, now, caps, tokenURL
			return md, nil
		}
		// A server that stopped supporting the configuration is a hard failure, not stale-tolerated.
		p.md = nil
		return nil, err
	}
	if p.md != nil && now.Sub(p.mdAt) < 2*p.cfg.MetadataTTL {
		return p.md, nil // transient failure: keep the last good metadata for one more TTL
	}
	p.md = nil
	return nil, err
}

func (p *TokenProvider) check(md *Metadata) (adapter.Capabilities, string, error) {
	if md.Issuer != p.cfg.Issuer {
		return adapter.Capabilities{}, "", fmt.Errorf("%w: issuer %q is not the configured %q", ErrMetadata, md.Issuer, p.cfg.Issuer)
	}
	if err := httpsURL(md.TokenEndpoint); err != nil {
		return adapter.Capabilities{}, "", fmt.Errorf("%w: token_endpoint: %v", ErrMetadata, err)
	}
	// RFC 8414 §2: an absent token_endpoint_auth_methods_supported means client_secret_basic only.
	if !slices.Contains(md.TokenEndpointAuthMethods, string(p.cfg.AuthMethod)) {
		return adapter.Capabilities{}, "", fmt.Errorf("%w: token_endpoint_auth_methods_supported %v lacks %s", ErrMetadata, md.TokenEndpointAuthMethods, p.cfg.AuthMethod)
	}
	if p.cfg.AuthMethod == AuthPrivateKeyJWT && len(md.TokenEndpointAuthSigningAlgs) > 0 && !slices.Contains(md.TokenEndpointAuthSigningAlgs, p.cfg.SigningAlg) {
		return adapter.Capabilities{}, "", fmt.Errorf("%w: token_endpoint_auth_signing_alg_values_supported %v lacks %s", ErrMetadata, md.TokenEndpointAuthSigningAlgs, p.cfg.SigningAlg)
	}
	if len(md.GrantTypesSupported) > 0 && !slices.Contains(md.GrantTypesSupported, "client_credentials") {
		return adapter.Capabilities{}, "", fmt.Errorf("%w: grant_types_supported %v lacks client_credentials", ErrMetadata, md.GrantTypesSupported)
	}
	caps := p.declared
	caps.CertBoundTokens = caps.CertBoundTokens && md.CertificateBoundAccessTokens
	if err := adapter.Require(caps, p.cfg.RequiredCapabilities); err != nil {
		return adapter.Capabilities{}, "", fmt.Errorf("oauthclient: server %s: %w", p.cfg.Issuer, err)
	}
	tokenURL := md.TokenEndpoint
	if p.cfg.Certificate != nil && md.MTLSEndpointAliases.TokenEndpoint != "" {
		if err := httpsURL(md.MTLSEndpointAliases.TokenEndpoint); err != nil {
			return adapter.Capabilities{}, "", fmt.Errorf("%w: mtls_endpoint_aliases.token_endpoint: %v", ErrMetadata, err)
		}
		tokenURL = md.MTLSEndpointAliases.TokenEndpoint // RFC 8705 §5
	}
	return caps, tokenURL, nil
}

// fetchMetadata tries OIDC discovery, then RFC 8414 when the first answers 404.
func (p *TokenProvider) fetchMetadata(ctx context.Context) (*Metadata, error) {
	u, _ := url.Parse(p.cfg.Issuer)
	oidcURL := strings.TrimSuffix(p.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	rfcURL := (&url.URL{Scheme: "https", Host: u.Host, Path: "/.well-known/oauth-authorization-server" + strings.TrimSuffix(u.Path, "/")}).String()
	client := p.httpClient(nil)
	defer client.CloseIdleConnections()
	var lastErr error
	for _, mu := range []string{oidcURL, rfcURL} {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, mu, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Accept", "application/json")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("oauthclient: discovery %s: %w", mu, err)
		}
		body, err := readBody(resp)
		if err != nil {
			return nil, fmt.Errorf("oauthclient: discovery %s: %w", mu, err)
		}
		if resp.StatusCode == http.StatusNotFound {
			lastErr = fmt.Errorf("oauthclient: discovery %s: HTTP 404", mu)
			continue
		}
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("oauthclient: discovery %s: HTTP %d", mu, resp.StatusCode)
		}
		var md Metadata
		if err := json.Unmarshal(body, &md); err != nil {
			return nil, fmt.Errorf("oauthclient: discovery %s: malformed metadata", mu)
		}
		return &md, nil
	}
	return nil, lastErr
}

// Token implements adapter.TokenProvider with the configured certificate (if any).
func (p *TokenProvider) Token(ctx context.Context, req adapter.TokenRequest) (adapter.Token, error) {
	var cert *tls.Certificate
	if p.cfg.Certificate != nil {
		c, err := p.cfg.Certificate()
		if err != nil {
			return adapter.Token{}, fmt.Errorf("oauthclient: client certificate: %w", err)
		}
		cert = c
	}
	return p.tokenFor(ctx, req, cert)
}

// TokenFor implements adapter.CertTokenProvider: a token requested over mTLS with cert (and so bound to it
// when the server binds tokens). Only for configurations with a Certificate source.
func (p *TokenProvider) TokenFor(ctx context.Context, req adapter.TokenRequest, cert *tls.Certificate) (adapter.Token, error) {
	if p.cfg.Certificate == nil {
		return adapter.Token{}, errors.New("oauthclient: TokenFor needs a configuration with a client Certificate")
	}
	return p.tokenFor(ctx, req, cert)
}

func (p *TokenProvider) tokenFor(ctx context.Context, req adapter.TokenRequest, cert *tls.Certificate) (adapter.Token, error) {
	scope := req.Scope
	if scope == "" {
		scope = p.cfg.Scope
	}
	if err := validScope(scope); err != nil {
		return adapter.Token{}, err
	}
	resources := p.cfg.Resources
	if req.Audience != "" {
		if err := validResource(req.Audience); err != nil {
			return adapter.Token{}, err
		}
		resources = []string{req.Audience}
	}
	var leaf *x509.Certificate
	if p.cfg.Certificate != nil {
		if cert == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
			return adapter.Token{}, errors.New("oauthclient: client certificate incomplete")
		}
		leaf = cert.Leaf
		if leaf == nil {
			var err error
			if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
				return adapter.Token{}, fmt.Errorf("oauthclient: parse client certificate: %w", err)
			}
		}
	}
	key := scope + "\x00" + strings.Join(resources, " ") + "\x00" + principal.CertThumbprint(leaf)

	p.mu.Lock()
	e, ok := p.cache[key]
	if !ok {
		e = &cacheEntry{}
		p.cache[key] = e
	}
	p.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := p.cfg.Now()
	if e.tok.Value != "" && now.Before(e.refresh) {
		return e.tok, nil
	}
	tok, err := p.fetch(ctx, cert, leaf, scope, resources)
	if err != nil {
		return adapter.Token{}, err // never fall back to a token past its refresh point
	}
	margin := p.cfg.RefreshMargin
	if lifetime := tok.Expiry.Sub(now); margin > lifetime/2 {
		margin = lifetime / 2
	}
	e.tok, e.refresh = tok, tok.Expiry.Add(-margin)
	p.evictExpired(now)
	return tok, nil
}

func (p *TokenProvider) evictExpired(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.cache {
		if e.mu.TryLock() {
			if e.tok.Value != "" && !now.Before(e.tok.Expiry) {
				delete(p.cache, k)
			}
			e.mu.Unlock()
		}
	}
}

// TokenError is an RFC 6749 §5.2 error response.
type TokenError struct {
	Status      int
	Code        string // e.g. invalid_client, invalid_scope, invalid_target
	Description string
}

func (e *TokenError) Error() string {
	return fmt.Sprintf("oauthclient: token request failed: HTTP %d %s: %s", e.Status, e.Code, e.Description)
}

type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

func (p *TokenProvider) fetch(ctx context.Context, cert *tls.Certificate, leaf *x509.Certificate, scope string, resources []string) (adapter.Token, error) {
	md, err := p.Discover(ctx)
	if err != nil {
		return adapter.Token{}, err
	}
	p.mdMu.Lock()
	tokenURL, caps := p.tokenURL, p.caps
	p.mdMu.Unlock()

	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", p.cfg.ClientID)
	if scope != "" {
		form.Set("scope", scope)
	}
	for _, r := range resources {
		form.Add("resource", r)
	}
	if p.cfg.AuthMethod == AuthPrivateKeyJWT {
		aud := md.TokenEndpoint // the endpoint the server advertises, also when posting to the mTLS alias
		if p.cfg.AssertionAudience == "issuer" {
			aud = md.Issuer
		}
		a, err := p.assertion(aud)
		if err != nil {
			return adapter.Token{}, err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", a)
	}

	client := p.httpClient(cert)
	defer client.CloseIdleConnections()
	start := p.cfg.Now()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return adapter.Token{}, err
	}
	hreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hreq.Header.Set("Accept", "application/json")
	resp, err := client.Do(hreq)
	if err != nil {
		return adapter.Token{}, fmt.Errorf("oauthclient: token request: %w", err)
	}
	body, err := readBody(resp)
	if err != nil {
		return adapter.Token{}, fmt.Errorf("oauthclient: token response: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		return adapter.Token{}, tokenError(resp.StatusCode, body)
	}
	var tr tokenResponse
	if err := json.Unmarshal(body, &tr); err != nil {
		return adapter.Token{}, errors.New("oauthclient: malformed token response")
	}
	if tr.AccessToken == "" {
		return adapter.Token{}, errors.New("oauthclient: token response without access_token")
	}
	// RFC 8705 §3: certificate-bound tokens keep token_type Bearer. DPoP or other types are not ours.
	if !strings.EqualFold(tr.TokenType, "Bearer") {
		return adapter.Token{}, fmt.Errorf("oauthclient: unexpected token_type %q", tr.TokenType)
	}
	claims := jwtClaims(tr.AccessToken) // nil for an opaque token
	var expiry time.Time
	switch {
	case tr.ExpiresIn > 0:
		expiry = start.Add(time.Duration(tr.ExpiresIn) * time.Second)
	case claims != nil && claims.Exp > 0:
		expiry = time.Unix(claims.Exp, 0)
	default:
		return adapter.Token{}, errors.New("oauthclient: token response without expires_in (and no exp to cache by)")
	}
	if !expiry.After(start) {
		return adapter.Token{}, errors.New("oauthclient: token already expired")
	}
	// Binding check on JWT access tokens (opaque tokens rely on the metadata confirmation): a cnf for another
	// certificate is always refused; a missing cnf is refused when bound tokens are required.
	if claims != nil && leaf != nil {
		switch got := claims.Cnf.X5T; {
		case got != "" && got != principal.CertThumbprint(leaf):
			return adapter.Token{}, errors.New("oauthclient: token is bound to a different certificate (cnf x5t#S256)")
		case got == "" && caps.CertBoundTokens && requires(p.cfg.RequiredCapabilities, adapter.CapCertBoundTokens):
			return adapter.Token{}, errors.New("oauthclient: cert_bound_tokens required but the token carries no cnf x5t#S256")
		}
	}
	got := tr.Scope
	if got == "" {
		got = scope
	}
	return adapter.Token{Value: tr.AccessToken, TokenType: "Bearer", Expiry: expiry, Scope: got}, nil
}

func requires(req []adapter.Capability, c adapter.Capability) bool { return slices.Contains(req, c) }

// httpClient: one fixed certificate (or none) per request and no connection reuse, so a token is bound to
// exactly the certificate it is cached under. Redirects are never followed.
func (p *TokenProvider) httpClient(cert *tls.Certificate) *http.Client {
	var tr *http.Transport
	if p.cfg.Transport != nil {
		tr = p.cfg.Transport.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	tc := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: p.cfg.RootCAs}
	if cert != nil {
		c := *cert
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil }
	}
	tr.TLSClientConfig = tc
	tr.DisableKeepAlives = true
	return &http.Client{Transport: tr, Timeout: p.cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

func readBody(resp *http.Response) ([]byte, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodyBytes {
		return nil, errors.New("response too large")
	}
	return body, nil
}

// tokenError parses an RFC 6749 §5.2 error body; it never echoes arbitrary bodies.
func tokenError(status int, body []byte) error {
	var e struct {
		Error            string `json:"error"`
		ErrorDescription string `json:"error_description"`
	}
	_ = json.Unmarshal(body, &e)
	code, desc := e.Error, e.ErrorDescription
	if code == "" {
		code = "unknown_error"
	}
	if len(code) > 64 {
		code = code[:64]
	}
	if len(desc) > 200 {
		desc = desc[:200]
	}
	return &TokenError{Status: status, Code: code, Description: desc}
}

type accessClaims struct {
	Exp int64 `json:"exp"`
	Cnf struct {
		X5T string `json:"x5t#S256"`
	} `json:"cnf"`
}

// jwtClaims decodes (without verifying: the client is not the audience) a JWT access token's payload, or
// returns nil for an opaque token.
func jwtClaims(tok string) *accessClaims {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil
	}
	var c accessClaims
	if json.Unmarshal(raw, &c) != nil {
		return nil
	}
	return &c
}

func httpsURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Fragment != "" {
		return fmt.Errorf("%q is not an absolute https URL", s)
	}
	return nil
}

// validResource checks an RFC 8707 §2 resource indicator: an absolute URI without a fragment.
func validResource(r string) error {
	u, err := url.Parse(r)
	if err != nil || !u.IsAbs() || u.Fragment != "" || strings.Contains(r, "#") {
		return fmt.Errorf("oauthclient: resource %q must be an absolute URI without a fragment (RFC 8707)", r)
	}
	return nil
}

// validScope checks RFC 6749 §3.3 scope-token characters.
func validScope(s string) error {
	for _, tok := range strings.Split(s, " ") {
		for _, c := range tok {
			if c != 0x21 && (c < 0x23 || c > 0x5B) && (c < 0x5D || c > 0x7E) {
				return fmt.Errorf("oauthclient: scope %q has an invalid character", s)
			}
		}
	}
	if strings.Contains(s, "  ") || strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") {
		return fmt.Errorf("oauthclient: scope %q has empty scope tokens", s)
	}
	return nil
}
