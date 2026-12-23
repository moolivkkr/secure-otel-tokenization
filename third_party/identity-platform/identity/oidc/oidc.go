// Package oidc is the generic token verifier adapter (ADR-002 §1, "any issuer by iss + discovery/JWKS,
// SPIFFE trust bundle"). It proves the Principal contract is provider neutral: a JWT from any OIDC/OAuth
// issuer in the trust registry, or a SPIFFE JWT-SVID, verifies into the same principal.Principal the
// Athenz adapter produces.
//
// Two registry provider names select the mode:
//
//   - "oidc": the entry is found by the token's iss. When several tenants trust one issuer, the entry's
//     tenant_claim (e.g. the vertix SSO's "tenant_id") selects the tenant, and it must always equal the
//     tenant when set. iss, sub, aud, exp and iat are required. A cnf.x5t#S256 claim (RFC 8705) must match
//     the verified client certificate; a token without cnf is refused when the tenant requires
//     cert_bound_tokens. Other confirmation methods (cnf.jkt, DPoP) are refused: the proof is not visible
//     here, and accepting such a token as a bearer token would be a silent downgrade.
//   - "spiffe-jwt": JWT-SVID (SPIFFE JWT-SVID spec): sub is the SPIFFE ID, its trust domain selects the
//     tenant, aud must contain an accepted audience, exp is required; iss is optional but must equal the
//     entry's iss when present. JWT-SVIDs carry no confirmation claim, so the provider declares no
//     cert_bound_tokens capability and a tenant cannot require it for this issuer.
//
// Explicit typing (RFC 8725 §3.11): an "oidc" entry accepts the JOSE typ values of its token_types:
// "at+jwt" (RFC 9068 access tokens, the default) and, only when the entry lists "jwt", "JWT" or no typ
// (OIDC ID tokens, legacy untyped access tokens). So an ID token is not accepted as an access token unless
// the registry says this issuer's untyped tokens are acceptable. A JWT-SVID's typ must be absent, "JWT" or
// "JOSE" (SPIFFE JWT-SVID §3); an at+jwt access token never verifies as a JWT-SVID. The accepted class is
// reported in Principal attribute "oidc.token_type" ("access_token" or "jwt"; "jwt-svid" for JWT-SVIDs).
//
// A presented client certificate chain is verified against the entry's X.509 bundle and, when
// Config.Revocation enables it, its revocation status (OCSP/CRL; same modes as the athenz verifier).
//
// Keys come from the entry's jwks_uri (cached, see package jwks) or its static JWKS. Only asymmetric
// algorithms are accepted; a JWK's alg must match the token's.
package oidc

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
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

// Registry provider names.
const (
	ProviderName        = "oidc"
	JWTSVIDProviderName = "spiffe-jwt"
)

// Capabilities of the generic OIDC adapter: client certificates are verified against the entry's X.509
// bundle and cnf.x5t#S256 binding is checked. No token exchange, no attestation.
var Capabilities = adapter.Capabilities{MTLSClientAuth: true, CertBoundTokens: true}

// JWTSVIDCapabilities: JWT-SVIDs are bearer tokens (no confirmation claim in the spec).
var JWTSVIDCapabilities = adapter.Capabilities{}

// AllowedAlgorithms is the signature allowlist ("none" and HS* are never parsed).
var AllowedAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.ES512, jose.RS256, jose.RS384,
	jose.RS512, jose.PS256, jose.PS384, jose.PS512, jose.EdDSA}

// Config configures the verifier.
type Config struct {
	// Registry (static) or RegistrySource (e.g. registry.Dynamic; takes precedence).
	Registry       *registry.Registry
	RegistrySource registry.Source
	HTTPClient     *http.Client  // fetches JWKS (default: 10s timeout, system roots)
	ClockSkew      time.Duration // default 60s
	JWKS           jwks.Config   // cache tuning; Client and Now default to HTTPClient and Now
	Now            func() time.Time
	// Revocation: revocation checking of presented client certificate chains (default disabled; the
	// same policy, and preferably the same Checker, as the athenz verifier's). When enabled, a revoked
	// certificate is always refused, and fail-closed (the usual choice) also refuses an undeterminable one.
	Revocation revocation.Policy
}

// Verifier implements adapter.Verifier for generic OIDC JWTs and JWT-SVIDs.
type Verifier struct {
	cfg  Config
	src  registry.Source
	keys *jwks.Cache
}

var _ adapter.Verifier = (*Verifier)(nil)

// New validates cfg.
func New(cfg Config) (*Verifier, error) {
	var src registry.Source = cfg.RegistrySource
	if src == nil && cfg.Registry != nil {
		src = cfg.Registry
	}
	if src == nil {
		return nil, errors.New("oidc: verifier requires a registry")
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 60 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.JWKS.Client == nil {
		cfg.JWKS.Client = cfg.HTTPClient
	}
	if cfg.JWKS.Now == nil {
		cfg.JWKS.Now = cfg.Now
	}
	if err := cfg.Revocation.Normalize(cfg.Now); err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	return &Verifier{cfg: cfg, src: src, keys: jwks.New(cfg.JWKS)}, nil
}

// Capabilities implements adapter.Verifier (the oidc mode's; spiffe-jwt entries are limited at registry load).
func (v *Verifier) Capabilities() adapter.Capabilities { return Capabilities }

type extClaims struct {
	Cnf map[string]any `json:"cnf"`
}

// Verify verifies a token (and the presented client certificate, if any) into a Principal.
func (v *Verifier) Verify(ctx context.Context, p adapter.Presentation) (*principal.Principal, error) {
	if p.Token == "" {
		return nil, errors.New("oidc: no token presented")
	}
	tok, err := jwt.ParseSigned(p.Token, AllowedAlgorithms)
	if err != nil {
		return nil, fmt.Errorf("oidc: parse token: %w", err)
	}
	if len(tok.Headers) != 1 {
		return nil, errors.New("oidc: token must have exactly one signature")
	}
	hdr := tok.Headers[0]
	if hdr.KeyID == "" {
		return nil, errors.New("oidc: token header has no kid")
	}
	var unsafe jwt.Claims
	unsafeAll := map[string]any{}
	if err := tok.UnsafeClaimsWithoutVerification(&unsafe, &unsafeAll); err != nil {
		return nil, fmt.Errorf("oidc: token claims: %w", err)
	}
	reg := v.src.Current()
	entry, svid, err := v.findEntry(reg, &unsafe, unsafeAll)
	if err != nil {
		return nil, err
	}

	tokenType, err := checkTyp(entry, hdr, svid)
	if err != nil {
		return nil, err
	}

	jwk, err := v.lookupKey(ctx, entry, hdr.KeyID)
	if err != nil {
		return nil, err
	}
	if jwk.Algorithm != "" && jwk.Algorithm != hdr.Algorithm {
		return nil, fmt.Errorf("oidc: token alg %q does not match key alg %q", hdr.Algorithm, jwk.Algorithm)
	}
	var std jwt.Claims
	var ext extClaims
	all := map[string]any{}
	if err := tok.Claims(jwk.Key, &std, &ext, &all); err != nil {
		return nil, fmt.Errorf("oidc: token signature: %w", err)
	}
	if err := v.checkStandard(entry, &std, svid); err != nil {
		return nil, err
	}
	if entry.TenantClaim != "" {
		if s, _ := all[entry.TenantClaim].(string); s != entry.Tenant {
			return nil, fmt.Errorf("oidc: claim %q does not name tenant %q", entry.TenantClaim, entry.Tenant)
		}
	}

	leaf, certErr := v.verifyPeer(ctx, entry.X509Roots, p.PeerCertificates)
	if len(p.PeerCertificates) > 0 && certErr != nil {
		return nil, fmt.Errorf("oidc: client certificate: %w", certErr)
	}
	if entry.Requires(adapter.CapMTLSClientAuth) && leaf == nil {
		return nil, errors.New("oidc: tenant requires mTLS but no verified client certificate was presented")
	}
	// ADR-006 §3 rule 6: the identity STS is the one delegated issuer, and it verifies its own tokens; an
	// act/may_act-bearing token is never accepted through this adapter.
	if all["act"] != nil || all["may_act"] != nil {
		return nil, errors.New("oidc: token carries act or may_act; delegated tokens are accepted only from the identity STS (ADR-006 §3 rule 6)")
	}
	// Principal v2 kind (T3, Q8): a JWT-SVID's comes from the kind claim our own issuer (the STS mint) signed;
	// an external issuer's only from its registry entry's principal_kind, and a token that claims another kind
	// is refused. Either way it must be a kind the entry declares (Issuer.CheckKind).
	claimedKind, _ := all["kind"].(string)
	var kind principal.Kind
	if svid {
		kind = principal.Kind(claimedKind)
		if err := entry.CheckKind(kind); err != nil {
			return nil, fmt.Errorf("oidc: %w", err)
		}
	} else if kind, err = entry.ExternalKind(claimedKind); err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	pr := &principal.Principal{SchemaVersion: principal.SchemaVersion, Kind: kind, Tenant: entry.Tenant, Issuer: entry.Issuer,
		Ext: principal.Ext{Name: std.Subject}, Assurance: entry.Assurance,
		Attributes: map[string]string{"oidc.sub": std.Subject, "oidc.token_type": tokenType}}
	if pr.Assurance == "" {
		pr.Assurance = principal.AssuranceService
	}
	switch {
	case ext.Cnf != nil:
		x5t, ok := ext.Cnf["x5t#S256"].(string)
		if !ok || x5t == "" || len(ext.Cnf) != 1 {
			return nil, errors.New("oidc: only cnf.x5t#S256 confirmation is supported")
		}
		if leaf == nil {
			return nil, errors.New("oidc: certificate-bound token presented without a verified client certificate")
		}
		if subtle.ConstantTimeCompare([]byte(principal.CertThumbprint(leaf)), []byte(x5t)) != 1 {
			return nil, errors.New("oidc: token cnf x5t#S256 does not match the presented client certificate")
		}
		pr.AuthMethod, pr.CNFX5TS256 = principal.AuthBoundToken, x5t
	case entry.RequireBoundTokens():
		return nil, errors.New("oidc: tenant requires certificate-bound tokens; token has no cnf")
	default:
		pr.AuthMethod = principal.AuthBearer
	}

	if svid {
		pr.SPIFFEID = std.Subject // checked in findEntry and checkStandard
		pr.Attributes["spiffe.aud"] = strings.Join(std.Audience, " ")
	} else {
		pr.SPIFFEID = DeriveSPIFFEID(entry.TrustDomain, std.Subject)
	}
	if entry.RolesClaim != "" {
		pr.Roles = roles(all[entry.RolesClaim])
	}
	// contract ClaimMapping.groups_claim: group names (string or array) -> attribute "groups" (PDP input only)
	if entry.GroupsClaim != "" {
		if g := roles(all[entry.GroupsClaim]); len(g) > 0 {
			pr.Attributes["groups"] = strings.Join(g, " ")
		}
	}
	for claim, attr := range entry.ClaimMapping {
		if s, ok := claimString(all[claim]); ok {
			pr.Attributes[attr] = s
		}
	}
	// sid (OIDC session id; the vertix SSO puts the session certificate serial there) is always kept: CAEP
	// session-revoked events (SSO logout, CRITICAL step-up) are matched against it (caep.Credential.SessionID).
	if _, mapped := pr.Attributes["sid"]; !mapped {
		if s, ok := all["sid"].(string); ok && s != "" && len(s) <= 128 {
			pr.Attributes["sid"] = s
		}
	}
	if err := pr.Validate(); err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	return pr, nil
}

// findEntry selects the registry entry from unverified claims; every selection is re-checked after the
// signature is verified (iss, aud, sub, tenant claim).
func (v *Verifier) findEntry(reg *registry.Registry, c *jwt.Claims, all map[string]any) (*registry.Issuer, bool, error) {
	if strings.HasPrefix(c.Subject, "spiffe://") {
		id, err := principal.ParseSPIFFEID(c.Subject)
		if err != nil {
			return nil, false, fmt.Errorf("oidc: %w", err)
		}
		var cands []*registry.Issuer
		for _, e := range reg.IssuersForTrustDomain(id.TrustDomain) {
			if e.Provider == JWTSVIDProviderName && (c.Issuer == "" || c.Issuer == e.Issuer) {
				cands = append(cands, e)
			}
		}
		switch len(cands) {
		case 1:
			return cands[0], true, nil
		case 0:
			if c.Issuer == "" {
				return nil, false, fmt.Errorf("%w: no JWT-SVID issuer for trust domain %q", registry.ErrNotFound, id.TrustDomain)
			}
			// fall through: an OIDC issuer may use SPIFFE IDs as subjects
		default:
			return nil, false, fmt.Errorf("oidc: several JWT-SVID issuers for trust domain %q; token must carry iss", id.TrustDomain)
		}
	}
	if c.Issuer == "" {
		return nil, false, errors.New("oidc: token has no iss")
	}
	var cands []*registry.Issuer
	for _, e := range reg.IssuersByIss(c.Issuer) {
		if e.Provider == ProviderName {
			cands = append(cands, e)
		}
	}
	if len(cands) == 0 {
		return nil, false, fmt.Errorf("%w: iss=%q", registry.ErrNotFound, c.Issuer)
	}
	if tc := cands[0].TenantClaim; tc != "" {
		t, _ := all[tc].(string)
		if !principal.ValidTenant(t) {
			return nil, false, fmt.Errorf("oidc: claim %q is not a tenant", tc)
		}
		e, err := reg.Lookup(t, c.Issuer)
		if err != nil {
			return nil, false, fmt.Errorf("oidc: %w", err)
		}
		if e.Provider != ProviderName {
			return nil, false, fmt.Errorf("oidc: issuer %q is not an oidc issuer for tenant %q", c.Issuer, t)
		}
		return e, false, nil
	}
	if len(cands) > 1 {
		return nil, false, fmt.Errorf("oidc: issuer %q is trusted by several tenants; configure tenant_claim", c.Issuer)
	}
	return cands[0], false, nil
}

func (v *Verifier) lookupKey(ctx context.Context, entry *registry.Issuer, kid string) (jose.JSONWebKey, error) {
	if entry.JWKSURI == "" {
		for _, k := range entry.StaticKeys {
			if k.KeyID == kid {
				return k, nil
			}
		}
		return jose.JSONWebKey{}, fmt.Errorf("oidc: %w %q", jwks.ErrUnknownKID, kid)
	}
	k, err := v.keys.Key(ctx, entry.JWKSURI, kid)
	if err != nil {
		return jose.JSONWebKey{}, fmt.Errorf("oidc: %w", err)
	}
	return k, nil
}

func (v *Verifier) checkStandard(entry *registry.Issuer, c *jwt.Claims, svid bool) error {
	now, skew := v.cfg.Now(), v.cfg.ClockSkew
	if svid {
		if c.Issuer != "" && c.Issuer != entry.Issuer {
			return errors.New("oidc: iss mismatch")
		}
		id, err := principal.ParseSPIFFEID(c.Subject)
		if err != nil || id.TrustDomain != entry.TrustDomain {
			return errors.New("oidc: JWT-SVID sub is not in the tenant's trust domain")
		}
	} else {
		if c.Issuer != entry.Issuer {
			return errors.New("oidc: iss mismatch")
		}
		if c.IssuedAt == nil {
			return errors.New("oidc: token has no iat")
		}
	}
	if c.Subject == "" {
		return errors.New("oidc: token has no sub")
	}
	audOK := false
	for _, a := range c.Audience {
		if entry.AudienceAllowed(a) {
			audOK = true
			break
		}
	}
	if !audOK {
		return errors.New("oidc: aud not accepted for tenant")
	}
	if c.Expiry == nil {
		return errors.New("oidc: token has no exp")
	}
	if now.After(c.Expiry.Time().Add(skew)) {
		return errors.New("oidc: token expired")
	}
	if c.IssuedAt != nil {
		if c.IssuedAt.Time().After(now.Add(skew)) {
			return errors.New("oidc: token iat is in the future")
		}
		if !c.Expiry.Time().After(c.IssuedAt.Time()) {
			return errors.New("oidc: token exp is not after iat")
		}
	}
	if c.NotBefore != nil && c.NotBefore.Time().After(now.Add(skew)) {
		return errors.New("oidc: token not yet valid")
	}
	return nil
}

var segRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

// DeriveSPIFFEID maps an OIDC subject into the tenant's trust domain: spiffe://<td>/oidc/<sub>, or the sub
// itself when it is already a SPIFFE ID in <td>. A sub that is not a valid SPIFFE path segment (e.g.
// "auth0|123", an e-mail address) becomes "s-" + base64url(SHA-256(sub)) truncated to 32 characters; the raw
// sub is kept in Principal.Name and attribute "oidc.sub". Two issuers of one tenant can produce the same
// derived ID; consumers that trust several issuers per tenant must key on (Issuer, SPIFFEID).
func DeriveSPIFFEID(trustDomain, sub string) string {
	if id, err := principal.ParseSPIFFEID(sub); err == nil && id.TrustDomain == trustDomain {
		return id.String()
	}
	return "spiffe://" + trustDomain + "/oidc/" + SubjectSegment(sub)
}

// SubjectSegment is the single SPIFFE path segment for an OIDC sub: the sub itself when it is a valid segment not
// starting with "s-", else "s-" + 32 base64url characters of its SHA-256 (never contains "/").
func SubjectSegment(sub string) string {
	// a verbatim "s-…" sub is hashed too, so it can never equal another sub's hashed segment (SR-22-7)
	if !segRe.MatchString(sub) || sub == "." || sub == ".." || strings.HasPrefix(sub, "s-") {
		sum := sha256.Sum256([]byte(sub))
		return "s-" + base64.RawURLEncoding.EncodeToString(sum[:])[:32]
	}
	return sub
}

// checkTyp enforces explicit typing for the entry's mode and returns the accepted token class.
func checkTyp(entry *registry.Issuer, hdr jose.Header, svid bool) (string, error) {
	raw, present := hdr.ExtraHeaders[jose.HeaderType]
	typ, isString := raw.(string)
	if present && !isString {
		return "", errors.New("oidc: token typ header is not a string")
	}
	// RFC 7515 §4.1.9: the "application/" prefix may be omitted; media types are case-insensitive.
	t := strings.TrimPrefix(strings.ToLower(typ), "application/")
	if svid {
		if t == "" || t == "jwt" || t == "jose" {
			return "jwt-svid", nil
		}
		return "", fmt.Errorf("oidc: JWT-SVID typ %q is not JWT or JOSE", typ)
	}
	types := entry.TokenTypes
	if len(types) == 0 {
		types = []string{registry.TokenTypeAccess}
	}
	switch {
	case t == "at+jwt" && slices.Contains(types, registry.TokenTypeAccess):
		return registry.TokenTypeAccess, nil
	case (t == "" || t == "jwt") && slices.Contains(types, registry.TokenTypeJWT):
		return registry.TokenTypeJWT, nil
	}
	return "", fmt.Errorf("oidc: token typ %q not accepted for issuer %q (token_types %v)", typ, entry.Issuer, types)
}

// verifyPeer verifies a presented chain (leaf first) for client auth against roots and, when enabled,
// its revocation status.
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
	chains, err := chain[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: inter, CurrentTime: v.cfg.Now(),
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, err
	}
	if err := v.cfg.Revocation.CheckChain(ctx, chains[0]); err != nil {
		return nil, err
	}
	return chain[0], nil
}

func roles(v any) []string {
	switch t := v.(type) {
	case string:
		return strings.Fields(t)
	case []any:
		var out []string
		for _, e := range t {
			if s, ok := e.(string); ok && s != "" {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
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
