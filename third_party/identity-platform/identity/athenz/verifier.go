package athenz

import (
	"context"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/jwks"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"
	"github.com/vertix/identity-platform/identity/revocation"
)

// ProviderName is the registry provider name of this adapter.
const ProviderName = "athenz"

// AllowedAlgorithms is the signature allowlist. "none" and HS* are never
// accepted (go-jose refuses to parse algorithms outside this list).
var AllowedAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.RS256, jose.PS256}

// VerifierConfig configures the ZTS access-token verifier.
type VerifierConfig struct {
	// Registry is a static trust registry; RegistrySource (e.g. registry.Dynamic) takes precedence.
	Registry       *registry.Registry
	RegistrySource registry.Source
	// DeviceAttestedProviders: instance providers whose athenz://instanceid/<provider>/ SAN on a verified
	// client certificate yields assurance "device-attested" (default: sys.auth.vertix-device). Other vertix
	// providers map through principal.ProviderAssurance (vertix-docker device-attested, vertix-tpm
	// tpm-attested, vertix-k8s k8s-attested, vertix-cloud cloud-attested).
	DeviceAttestedProviders []string
	// HTTPClient fetches JWKS (its TLS config must trust the ZTS server).
	// Default: a client with a 10s timeout and system roots.
	HTTPClient *http.Client
	// ClockSkew tolerance for exp/iat/nbf (default 60s).
	ClockSkew time.Duration
	// JWKSRefreshInterval: minimum time between JWKS fetches per URI, which
	// rate-limits unknown-kid refreshes (default 30s).
	JWKSRefreshInterval time.Duration
	// JWKSCacheTTL: refresh a key set older than this (default 1h).
	JWKSCacheTTL time.Duration
	// JWKSMaxStale: refuse to use a key set not refreshed for this long
	// (default 24h).
	JWKSMaxStale time.Duration
	// Namespace for derived SPIFFE IDs (default "default").
	Namespace string
	// Revocation: revocation checking of presented client certificate chains (default disabled).
	Revocation RevocationConfig
	// Agents resolves the Principal v2 agent block of an AI-agent instance (sys.auth.vertix-agent certificate)
	// from the agent registry's signed manifest (ADR-006 §2; FAB-ID-008). nil: kind=agent principals are denied
	// (an agent without its block is invalid, ADR-006 §1).
	Agents func(ctx context.Context, tenant, spiffeID string) (*principal.Agent, error)
	Now    func() time.Time
}

// agentBlock fills pr.Agent for a kind=agent principal (nil resolver or registry error: left empty, so
// Validate denies it).
func (v *Verifier) agentBlock(ctx context.Context, pr *principal.Principal) error {
	if pr.Kind != principal.KindAgent {
		return nil
	}
	if v.cfg.Agents == nil {
		return errors.New("kind agent: no agent registry configured, so the agent block cannot be established (denied)")
	}
	a, err := v.cfg.Agents(ctx, pr.Tenant, pr.SPIFFEID)
	if err != nil {
		return fmt.Errorf("kind agent: agent registry: %w", err)
	}
	pr.Agent = a
	return nil
}

// RevocationMode selects client-certificate revocation checking (shared with the oidc verifier).
type RevocationMode = revocation.Mode

const (
	// RevocationDisabled: no revocation check (default).
	RevocationDisabled = revocation.ModeDisabled
	// RevocationFailClosed: a revoked certificate is refused, and so is one whose status cannot be
	// determined (responder down, no OCSP/CRL location, bad response).
	RevocationFailClosed = revocation.ModeFailClosed
	// RevocationFailOpen: a revoked certificate is refused; one whose status cannot be determined is
	// accepted and reported through OnUnavailable.
	RevocationFailOpen = revocation.ModeFailOpen
)

// RevocationScope selects which certificates of the verified chain are checked.
type RevocationScope = revocation.Scope

const (
	// RevocationScopeChain (default): the leaf and every intermediate that publishes revocation info.
	RevocationScopeChain = revocation.ScopeChain
	// RevocationScopeLeaf: the leaf only.
	RevocationScopeLeaf = revocation.ScopeLeaf
)

// RevocationConfig configures client-certificate revocation checking (revocation.Policy). A revoked
// certificate is always refused when checking is enabled; Mode decides what happens when the status is
// unknown.
type RevocationConfig = revocation.Policy

// Verifier implements adapter.Verifier for ZTS access tokens and plain
// mTLS callers. Every error is final: there is no fallback path.
type Verifier struct {
	cfg  VerifierConfig
	src  registry.Source
	keys *keyCache
}

var _ adapter.Verifier = (*Verifier)(nil)

// NewVerifier validates the configuration.
func NewVerifier(cfg VerifierConfig) (*Verifier, error) {
	var src registry.Source = cfg.RegistrySource
	if src == nil && cfg.Registry != nil {
		src = cfg.Registry
	}
	if src == nil {
		return nil, errors.New("athenz: verifier requires a registry")
	}
	if len(cfg.DeviceAttestedProviders) == 0 {
		cfg.DeviceAttestedProviders = []string{principal.DeviceAttestationProvider}
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 60 * time.Second
	}
	if cfg.JWKSRefreshInterval <= 0 {
		cfg.JWKSRefreshInterval = 30 * time.Second
	}
	if cfg.JWKSCacheTTL <= 0 {
		cfg.JWKSCacheTTL = time.Hour
	}
	if cfg.JWKSMaxStale <= 0 {
		cfg.JWKSMaxStale = 24 * time.Hour
	}
	if cfg.Namespace == "" {
		cfg.Namespace = "default"
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if err := cfg.Revocation.Normalize(cfg.Now); err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	return &Verifier{cfg: cfg, src: src, keys: &keyCache{c: jwks.New(jwks.Config{
		Client: cfg.HTTPClient, TTL: cfg.JWKSCacheTTL, MaxStale: cfg.JWKSMaxStale,
		MinInterval: cfg.JWKSRefreshInterval, Now: cfg.Now,
	})}}, nil
}

// Capabilities implements adapter.Verifier.
func (v *Verifier) Capabilities() adapter.Capabilities { return Capabilities }

// athenzClaims are the non-registered claims we read.
type athenzClaims struct {
	Scope    string         `json:"scope"`
	Scp      []string       `json:"scp"`
	ClientID string         `json:"client_id"`
	UID      string         `json:"uid"`
	Cnf      map[string]any `json:"cnf"`
}

// Verify verifies a ZTS access token (and the presented client certificate
// when there is one) and returns the Principal.
func (v *Verifier) Verify(ctx context.Context, p adapter.Presentation) (*principal.Principal, error) {
	if p.Token == "" {
		return v.VerifyMTLS(ctx, p.PeerCertificates)
	}
	tok, err := jwt.ParseSigned(p.Token, AllowedAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("athenz: parse token: %w", err)
	}
	if len(tok.Headers) != 1 {
		return nil, errors.New("athenz: token must have exactly one signature")
	}
	hdr := tok.Headers[0]
	if hdr.KeyID == "" {
		return nil, errors.New("athenz: token header has no kid")
	}
	typ, _ := hdr.ExtraHeaders[jose.HeaderType].(string)
	if t := strings.ToLower(typ); t != "at+jwt" && t != "application/at+jwt" {
		return nil, fmt.Errorf("athenz: token typ %q is not at+jwt", typ)
	}

	// Unverified read of iss/aud only to find the registry entry and key.
	var unsafe jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&unsafe); err != nil {
		return nil, fmt.Errorf("athenz: token claims: %w", err)
	}
	if len(unsafe.Audience) != 1 {
		return nil, errors.New("athenz: token must have exactly one audience (the Athenz domain)")
	}
	domain := unsafe.Audience[0]
	tenant, err := principal.TenantFromAthenzDomain(domain)
	if err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	reg := v.src.Current()
	entry, err := reg.Lookup(tenant, unsafe.Issuer)
	if err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	if entry.Provider != ProviderName {
		return nil, fmt.Errorf("athenz: issuer %q is not an athenz issuer", entry.Issuer)
	}

	jwk, err := v.lookupKey(ctx, entry, hdr.KeyID)
	if err != nil {
		return nil, err
	}
	if jwk.Algorithm != "" && jwk.Algorithm != hdr.Algorithm {
		return nil, fmt.Errorf("athenz: token alg %q does not match key alg %q", hdr.Algorithm, jwk.Algorithm)
	}
	var std jwt.Claims
	var ext athenzClaims
	all := map[string]any{}
	if err := tok.Claims(jwk.Key, &std, &ext, &all); err != nil {
		return nil, fmt.Errorf("athenz: token signature: %w", err)
	}
	if err := v.checkStandard(entry, &std); err != nil {
		return nil, err
	}

	// Client certificate: verified against the issuer's X.509 bundle.
	leaf, certErr := v.verifyPeer(ctx, entry.X509Roots, p.PeerCertificates)
	if len(p.PeerCertificates) > 0 && certErr != nil {
		return nil, fmt.Errorf("athenz: client certificate: %w", certErr)
	}
	if entry.Requires(adapter.CapMTLSClientAuth) && leaf == nil {
		return nil, errors.New("athenz: tenant requires mTLS but no verified client certificate was presented")
	}

	pr := &principal.Principal{
		SchemaVersion: principal.SchemaVersion,
		Tenant:        tenant,
		Issuer:        entry.Issuer,
		Assurance:     principal.AssuranceService,
		Attributes:    map[string]string{},
	}
	cnf, hasCnf := "", ext.Cnf != nil
	if hasCnf {
		s, ok := ext.Cnf["x5t#S256"].(string)
		if !ok || s == "" {
			return nil, errors.New("athenz: cnf claim without x5t#S256")
		}
		cnf = s
	}
	switch {
	case hasCnf:
		if leaf == nil {
			return nil, errors.New("athenz: certificate-bound token presented without a verified client certificate")
		}
		got := principal.CertThumbprint(leaf)
		if subtle.ConstantTimeCompare([]byte(got), []byte(cnf)) != 1 {
			return nil, errors.New("athenz: token cnf x5t#S256 does not match the presented client certificate")
		}
		pr.AuthMethod, pr.CNFX5TS256 = principal.AuthBoundToken, cnf
	case entry.RequireBoundTokens():
		return nil, errors.New("athenz: tenant requires certificate-bound tokens; token has no cnf")
	default:
		pr.AuthMethod = principal.AuthBearer
	}

	id, err := v.spiffeID(entry, tenant, std.Subject, leaf)
	if err != nil {
		return nil, err
	}
	pr.SPIFFEID = id

	pr.Attributes["athenz.domain"] = domain
	pr.Attributes["athenz.principal"] = std.Subject
	pr.Name = std.Subject
	if sc := scopeString(ext); sc != "" {
		pr.Attributes["athenz.scope"] = sc
		pr.Roles = rolesFromScope(sc, domain)
	}
	if leaf != nil {
		pr.InstanceID, pr.Host = certInstance(leaf)
		// Only a token bound to this certificate inherits its assurance; a bearer token does not.
		if pr.AuthMethod == principal.AuthBoundToken {
			pr.Assurance = principal.CertAssurance(leaf, v.cfg.DeviceAttestedProviders...)
		}
		// Principal v2 kind (ADR-006 §1): the instance provider ZTS signed into the verified certificate, which
		// spiffeID above proved names the token's subject. A token presented without a certificate yields no
		// kind and is denied below.
		pr.Kind = principal.CertKind(leaf, v.cfg.DeviceAttestedProviders...)
	}
	for claim, attr := range entry.ClaimMapping {
		if s, ok := claimString(all[claim]); ok {
			pr.Attributes[attr] = s
		}
	}
	if err := entry.CheckKind(pr.Kind); err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	if err := v.agentBlock(ctx, pr); err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	if err := pr.Validate(); err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	return pr, nil
}

func (v *Verifier) lookupKey(ctx context.Context, entry *registry.Issuer, kid string) (jose.JSONWebKey, error) {
	if entry.JWKSURI == "" {
		for _, k := range entry.StaticKeys {
			if k.KeyID == kid {
				return k, nil
			}
		}
		return jose.JSONWebKey{}, fmt.Errorf("%w %q", ErrUnknownKID, kid)
	}
	return v.keys.key(ctx, entry.JWKSURI, kid)
}

func (v *Verifier) checkStandard(entry *registry.Issuer, c *jwt.Claims) error {
	now := v.cfg.Now()
	skew := v.cfg.ClockSkew
	if c.Issuer != entry.Issuer {
		return errors.New("athenz: iss mismatch")
	}
	if len(c.Audience) != 1 || !entry.AudienceAllowed(c.Audience[0]) {
		return errors.New("athenz: aud not accepted for tenant")
	}
	if c.Expiry == nil {
		return errors.New("athenz: token has no exp")
	}
	if c.IssuedAt == nil {
		return errors.New("athenz: token has no iat")
	}
	if c.Subject == "" {
		return errors.New("athenz: token has no sub")
	}
	if now.After(c.Expiry.Time().Add(skew)) {
		return errors.New("athenz: token expired")
	}
	if c.IssuedAt.Time().After(now.Add(skew)) {
		return errors.New("athenz: token iat is in the future")
	}
	if c.NotBefore != nil && c.NotBefore.Time().After(now.Add(skew)) {
		return errors.New("athenz: token not yet valid")
	}
	if !c.Expiry.Time().After(c.IssuedAt.Time()) {
		return errors.New("athenz: token exp is not after iat")
	}
	return nil
}

// spiffeID prefers the SPIFFE ID in the verified client certificate; when
// there is no certificate (bearer) it derives
// spiffe://<trust-domain>/ns/<namespace>/sa/<sub>. Cross-tenant identities
// are refused either way.
func (v *Verifier) spiffeID(entry *registry.Issuer, tenant, sub string, leaf *x509.Certificate) (string, error) {
	subTenant, err := principal.TenantFromAthenzDomain(sub)
	if err != nil || !ValidDomain(sub) || !strings.Contains(sub, ".") {
		return "", fmt.Errorf("athenz: invalid token sub %q", sub)
	}
	if subTenant != tenant {
		return "", fmt.Errorf("athenz: principal %q is not in tenant %q", sub, tenant)
	}
	if leaf != nil && len(principal.SPIFFEIDsFromCert(leaf)) > 0 {
		id, err := principal.SingleSPIFFEID(leaf)
		if err != nil {
			return "", fmt.Errorf("athenz: client certificate: %w", err)
		}
		if id.TrustDomain != entry.TrustDomain {
			return "", fmt.Errorf("athenz: client certificate trust domain %q is not tenant %q's", id.TrustDomain, tenant)
		}
		segs := strings.Split(strings.TrimPrefix(id.Path, "/"), "/")
		if len(segs) != 4 || segs[0] != "ns" || segs[2] != "sa" || segs[3] != sub {
			return "", fmt.Errorf("athenz: client certificate SPIFFE ID does not name token subject %q", sub)
		}
		return id.String(), nil
	}
	return principal.WorkloadSPIFFEID(entry.TrustDomain, v.cfg.Namespace, sub), nil
}

// VerifyMTLS builds a Principal from a client certificate alone. The
// certificate's single SPIFFE ID selects the tenant through its registered
// trust domain and must chain to that issuer's X.509 bundle.
func (v *Verifier) VerifyMTLS(ctx context.Context, chain []*x509.Certificate) (*principal.Principal, error) {
	if len(chain) == 0 {
		return nil, errors.New("athenz: no credentials presented")
	}
	id, err := principal.SingleSPIFFEID(chain[0])
	if err != nil {
		return nil, fmt.Errorf("athenz: client certificate: %w", err)
	}
	reg := v.src.Current()
	tenant, ok := reg.TenantForTrustDomain(id.TrustDomain)
	if !ok {
		return nil, fmt.Errorf("athenz: trust domain %q is not registered", id.TrustDomain)
	}
	var lastErr error = errors.New("no issuer with an X.509 bundle for this trust domain")
	for _, entry := range reg.IssuersForTrustDomain(id.TrustDomain) {
		if entry.Provider != ProviderName || entry.X509Roots == nil {
			continue
		}
		if entry.RequireBoundTokens() {
			lastErr = errors.New("tenant requires certificate-bound tokens; mTLS alone is not accepted")
			continue
		}
		if _, err := v.verifyPeer(ctx, entry.X509Roots, chain); err != nil {
			lastErr = err
			continue
		}
		pr := &principal.Principal{
			SchemaVersion: principal.SchemaVersion, Kind: principal.CertKind(chain[0], v.cfg.DeviceAttestedProviders...),
			Tenant: tenant, SPIFFEID: id.String(), Issuer: entry.Issuer,
			AuthMethod: principal.AuthMTLS, Assurance: principal.CertAssurance(chain[0], v.cfg.DeviceAttestedProviders...),
			Ext: principal.Ext{Name: chain[0].Subject.CommonName},
		}
		pr.InstanceID, pr.Host = certInstance(chain[0])
		// A bare X.509-SVID (no instance provider) has no kind: denied (ADR-006 §1).
		if err := entry.CheckKind(pr.Kind); err != nil {
			return nil, fmt.Errorf("athenz: %w", err)
		}
		if err := v.agentBlock(ctx, pr); err != nil {
			return nil, fmt.Errorf("athenz: %w", err)
		}
		if err := pr.Validate(); err != nil {
			return nil, fmt.Errorf("athenz: %w", err)
		}
		return pr, nil
	}
	return nil, fmt.Errorf("athenz: client certificate: %w", lastErr)
}

// verifyPeer verifies a presented chain (leaf first) for client auth and, when enabled, its
// revocation status.
func (v *Verifier) verifyPeer(ctx context.Context, roots *x509.CertPool, chain []*x509.Certificate) (*x509.Certificate, error) {
	if len(chain) == 0 {
		return nil, errors.New("none presented")
	}
	if roots == nil {
		return nil, errors.New("no X.509 bundle configured for issuer")
	}
	inter := x509.NewCertPool()
	for _, c := range chain[1:] {
		inter.AddCert(c)
	}
	chains, err := chain[0].Verify(x509.VerifyOptions{
		Roots: roots, Intermediates: inter, CurrentTime: v.cfg.Now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, err
	}
	if err := v.checkRevocation(ctx, chains[0]); err != nil {
		return nil, err
	}
	return chain[0], nil
}

// checkRevocation applies RevocationConfig to a verified chain (leaf first, anchor last).
func (v *Verifier) checkRevocation(ctx context.Context, verified []*x509.Certificate) error {
	return v.cfg.Revocation.CheckChain(ctx, verified)
}

// rolesFromScope turns an Athenz scope ("readers otel-producers" or "<domain>:role.readers ...") into
// role names.
func rolesFromScope(scope, domain string) []string {
	var out []string
	for _, r := range strings.Fields(scope) {
		r = strings.TrimPrefix(r, domain+":role.")
		if r != "" && !strings.Contains(r, ":") {
			out = append(out, r)
		}
	}
	return out
}

// certInstance returns the instance id and host from a certificate's Athenz URI SANs.
func certInstance(c *x509.Certificate) (instanceID, host string) {
	for _, u := range c.URIs {
		if u.Scheme != "athenz" {
			continue
		}
		path := strings.Trim(u.Path, "/")
		switch u.Host {
		case "instanceid":
			if i := strings.LastIndex(path, "/"); i >= 0 {
				instanceID = path[i+1:]
			}
		case "hostname":
			host = path
		}
	}
	return instanceID, host
}

func scopeString(c athenzClaims) string {
	if c.Scope != "" {
		return c.Scope
	}
	return strings.Join(c.Scp, " ")
}

func claimString(v any) (string, bool) {
	switch t := v.(type) {
	case string:
		return t, true
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64), true
	case bool:
		return strconv.FormatBool(t), true
	case []any:
		parts := make([]string, 0, len(t))
		for _, e := range t {
			s, ok := e.(string)
			if !ok {
				return "", false
			}
			parts = append(parts, s)
		}
		return strings.Join(parts, " "), true
	}
	return "", false
}
