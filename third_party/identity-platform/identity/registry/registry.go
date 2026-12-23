// Package registry is the per-tenant trust registry (ADR-002 §2): for each
// tenant, the token/certificate issuers it trusts, how to get their keys,
// accepted audiences, the X.509 bundle for mTLS, the tenant's SPIFFE trust
// domain, claim mapping and required capabilities. Lookups are by
// (tenant, iss). Loading fails on any inconsistency, including a required
// capability the issuer's provider adapter cannot meet.
package registry

import (
	"bytes"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"
)

// Config is the JSON shape of the registry.
type Config struct {
	Tenants []TenantConfig `json:"tenants"`
}

// TenantConfig lists the issuers one tenant trusts.
type TenantConfig struct {
	Tenant string `json:"tenant"`
	// ID is the canonical tenant id (TenantDirectory Tenant.id); default the interim TenantID(slug).
	ID      string         `json:"id,omitempty"`
	Issuers []IssuerConfig `json:"issuers"`
}

// IssuerConfig is one trusted issuer.
type IssuerConfig struct {
	Issuer   string `json:"iss"`
	Provider string `json:"provider"` // adapter name, e.g. "athenz"
	// Exactly one of JWKSURI (https) or JWKS (static) must be set.
	JWKSURI string          `json:"jwks_uri,omitempty"`
	JWKS    json.RawMessage `json:"jwks,omitempty"`
	// Audiences the tenant's verifiers accept (Athenz: the domain names).
	Audiences []string `json:"audiences"`
	// X509BundlePEM: CA certificates for client certificates issued to this
	// issuer's workloads (Athenz: the ZTS/CLM CA bundle). Required when
	// mtls_client_auth or cert_bound_tokens is required.
	X509BundlePEM string `json:"x509_bundle_pem,omitempty"`
	// SPIFFETrustDomain is the tenant's trust domain for this issuer
	// (derived <tenant>.<base> or a registered customer-owned one).
	SPIFFETrustDomain string `json:"spiffe_trust_domain"`
	// ClaimMapping maps token claim names to Principal attribute names.
	ClaimMapping map[string]string `json:"claim_mapping,omitempty"`
	// RequiredCapabilities e.g. ["mtls_client_auth","cert_bound_tokens"].
	RequiredCapabilities []string `json:"required_capabilities,omitempty"`
	// AudienceSubdomains also accepts any audience "<a>.<label>..." below a configured audience (Athenz
	// sub-domains of the tenant domain, e.g. "acme.payments" under "acme").
	AudienceSubdomains bool `json:"audience_subdomains,omitempty"`
	// TenantClaim (generic OIDC): a claim whose value must equal the tenant; it also selects the tenant
	// when several tenants trust one issuer (e.g. the SSO's "tenant_id").
	TenantClaim string `json:"tenant_claim,omitempty"`
	// TenantClaimValue: what TenantClaim holds (contract TenantBinding.claim_value): "slug" (the only value this
	// registry version supports; the verifiers compare the claim with the tenant slug). Empty: not stated (the
	// contract default, slug). Only with TenantClaim.
	TenantClaimValue string `json:"tenant_claim_value,omitempty"`
	// GroupsClaim (generic OIDC): claim holding group names (string or array), mapped to the Principal attribute
	// "groups" (contract ClaimMapping.groups_claim; PDP input only).
	GroupsClaim string `json:"groups_claim,omitempty"`
	// RolesClaim (generic OIDC): claim holding the caller's roles (string, space-separated, or array).
	RolesClaim string `json:"roles_claim,omitempty"`
	// Assurance (generic OIDC/JWT-SVID): the Principal assurance for this issuer's tokens (default
	// "service"). Never taken from a token claim.
	Assurance string `json:"assurance,omitempty"`
	// TokenTypes (generic OIDC): the JWT types this issuer's tokens may have, checked against the JOSE
	// "typ" header (RFC 8725 §3.11) so one kind of token cannot be replayed as another:
	//   - "access_token" (default): typ "at+jwt" / "application/at+jwt" (RFC 9068 access tokens);
	//   - "jwt": typ "JWT" or no typ (OIDC ID tokens, legacy untyped access tokens such as the vertix
	//     SSO's). Only list it for an issuer whose ID tokens must be accepted (e.g. as STS subject tokens)
	//     or that mints untyped access tokens: such an issuer's ID tokens for a client in Audiences then
	//     verify too.
	// Ignored for spiffe-jwt (JWT-SVID typ is fixed by the SPIFFE spec: absent, "JWT" or "JOSE").
	TokenTypes []string `json:"token_types,omitempty"`

	// ID is the entry's stable id (trust-registry IssuerEntry.id, a UUID). Default: a name-based UUID of
	// (tenant, iss) (EntryID), the same on every replica and restart. Set a new one when re-registering a
	// (tenant, iss) that was removed: receivers never revive a removed id.
	ID string `json:"id,omitempty"`
	// DisplayName: operator label (display only).
	DisplayName string `json:"display_name,omitempty"`
	// PrincipalKind (Q8; contract 1.1.0): the Principal v2 kind every subject of an EXTERNAL issuer gets, user
	// or workload. Never set on an athenz or spiffe-jwt entry (422 PRINCIPAL_KIND_NOT_ALLOWED). An external
	// entry without it verifies signatures but yields no kind, so its tokens are denied.
	PrincipalKind string `json:"principal_kind,omitempty"`
	// ChangeControl: the step-up + dual-control approval record; required on every external entry.
	ChangeControl *ChangeControl `json:"change_control,omitempty"`
}

// Token types for IssuerConfig.TokenTypes.
const (
	TokenTypeAccess = "access_token"
	TokenTypeJWT    = "jwt"
)

// Issuer is a validated, ready-to-use registry entry.
type Issuer struct {
	Tenant       string
	Issuer       string
	Provider     string
	JWKSURI      string
	StaticKeys   []jose.JSONWebKey // public keys only
	Audiences    []string
	X509Roots    *x509.CertPool // nil when no bundle configured
	TrustDomain  string
	ClaimMapping map[string]string
	Required     []adapter.Capability

	AudienceSubdomains bool
	TenantClaim        string
	TenantClaimValue   string // "" or "slug"
	RolesClaim         string
	GroupsClaim        string
	Assurance          string   // "" means principal.AssuranceService
	TokenTypes         []string // generic OIDC; never empty after Load (default [TokenTypeAccess])
	// ValidUntil: the entry is not used after this time (dynamic sources set it from the age of the
	// material it was built from; zero: no expiry).
	ValidUntil time.Time
	// Origin: where the entry came from when that is not the registry source itself: OriginExternalFile for an
	// entry of registry.external_file merged into the dynamic registry (External). Empty otherwise.
	Origin string
	// ValidFrom: the entry is not used before this time (an admin-managed entry scheduled to start later; zero:
	// no start). Config and dynamic entries never set it.
	ValidFrom time.Time

	// ID is the stable entry id (IssuerConfig.ID or EntryID(tenant, iss)).
	ID          string
	DisplayName string
	// PrincipalKind of an external issuer (empty for our own issuers and for an external entry registered
	// without one, whose tokens are therefore denied).
	PrincipalKind principal.Kind
	ChangeControl *ChangeControl
	// Status is StatusActive or StatusDisabled (StatusReason says why). Only active, live entries are used.
	Status       string
	StatusReason string

	// Published material, kept to render the contract IssuerEntry (Entry) and to diff snapshots.
	jwksRaw      json.RawMessage
	x509PEM      string
	bundleURL    string
	providerCaps adapter.Capabilities
}

// Entry statuses (trust-registry.openapi.yaml EntryStatus).
const (
	StatusActive   = "active"
	StatusDisabled = "disabled"
	StatusRemoved  = "removed"
)

// Requires reports whether the tenant requires capability c for this issuer.
func (i *Issuer) Requires(c adapter.Capability) bool {
	for _, r := range i.Required {
		if r == c {
			return true
		}
	}
	return false
}

// RequireBoundTokens is shorthand for Requires(cert_bound_tokens).
func (i *Issuer) RequireBoundTokens() bool { return i.Requires(adapter.CapCertBoundTokens) }

// AudienceAllowed reports whether aud is one of the configured audiences (or, with AudienceSubdomains,
// a dot-separated sub-name of one).
func (i *Issuer) AudienceAllowed(aud string) bool {
	if aud == "" {
		return false
	}
	for _, a := range i.Audiences {
		if a == aud || (i.AudienceSubdomains && strings.HasPrefix(aud, a+".") && !strings.HasSuffix(aud, ".")) {
			return true
		}
	}
	return false
}

type key struct{ tenant, iss string }

// Registry is immutable after Load and safe for concurrent use.
type Registry struct {
	issuers      map[key]*Issuer
	trustDomains map[string]string // trust domain -> tenant
	tenantIDs    map[string]string // tenant slug -> canonical id (when configured)
	now          func() time.Time  // nil: entries never expire
	// unknown: (tenant, iss) a dynamic source lists but whose material it has not obtained (a bundle never
	// fetched since the replica started). Such a tenant has no entry here, like an absent one (fail closed),
	// but its absence says nothing about the tenant: it is unknown, not removed. unknownAll: no tenant is known
	// (the tenant list or the issuer discovery never loaded). A static registry sets neither.
	unknown    map[key]bool
	unknownAll bool
	// listed (a dynamic source only; nil for a static registry): every tenant on the last loaded tenant list,
	// with or without an entry (a never-fetched, unparsable or duplicate-trust-domain tenant is listed too).
	// TenantListed reads it. Shared read-only between the snapshots built on it (Union, External).
	listed map[string]bool
	// extGen / extDigest: the external issuer file's generation and digest (ExternalSet) when this snapshot is
	// a base merged with one (External; an empty file included), else 0.
	extGen, extDigest int64
	// extIncomplete: an external file entry was not used because the base registry does not list its tenant
	// (ExternalUnknownTenant): on a replica whose tenant list is still loading this is transient, so the
	// snapshot is not complete for the external file's config rows (ExternalIncomplete).
	extIncomplete bool
	// anchors (a Union snapshot only): each tenant's own base entries (config/dynamic, not external). An
	// admin-managed entry (OriginAdmin) is live only while one of its tenant's anchors is live, so an offboarded,
	// stale or withdrawn tenant never keeps trusting admin entries.
	anchors map[string][]*Issuer
}

// ExternalIncomplete reports whether an external file entry was left out because its tenant is not (yet) listed:
// a replica publishing into the persistent store then leaves the stored config rows as they are instead of
// removing them (a removed id is never reused).
func (r *Registry) ExternalIncomplete() bool { return r != nil && r.extIncomplete }

// ExternalGeneration reports the generation and content digest of the external issuer file merged into this
// snapshot (0, 0 without one): what the snapshot's config entries were rendered from.
func (r *Registry) ExternalGeneration() (gen, digest int64) {
	if r == nil {
		return 0, 0
	}
	return r.extGen, r.extDigest
}

// UnknownTenants reports the tenants whose material this snapshot does not know: all (nothing loaded yet), or
// the sorted tenants that are listed but whose material was never fetched. They have no entry, but were not
// removed: a replica publishing into the persistent store keeps their stored rows unchanged
// (trustreg.Snapshot.UnknownTenants).
func (r *Registry) UnknownTenants() (all bool, tenants []string) {
	if r == nil {
		return false, nil
	}
	if r.unknownAll {
		return true, nil
	}
	seen := map[string]bool{}
	for k := range r.unknown {
		if !seen[k.tenant] {
			seen[k.tenant] = true
			tenants = append(tenants, k.tenant)
		}
	}
	sort.Strings(tenants)
	return false, tenants
}

// TenantListed reports whether the snapshot can say if tenant is still a tenant of the registry source
// (decided) and whether it is (listed). Not decided while nothing is loaded (UnknownTenants all). A dynamic
// source decides from its tenant list (an entry is not needed: a tenant whose bundle failed to parse is still
// listed); a static registry from its configured entries (any issuer of the tenant, any status).
func (r *Registry) TenantListed(tenant string) (decided, listed bool) {
	if r == nil || r.unknownAll {
		return false, false
	}
	if r.listed != nil {
		return true, r.listed[tenant]
	}
	for k := range r.issuers {
		if k.tenant == tenant {
			return true, true
		}
	}
	for k := range r.unknown {
		if k.tenant == tenant {
			return true, true
		}
	}
	return true, false
}

// SharedKnown is Shared counting the unknown (listed, never fetched) registrations of iss too, so the shared
// member a replica renders does not depend on which bundles it has fetched (trust_registry mode publish, where
// every replica must render the same entries). Shared is unchanged (mode off).
func (r *Registry) SharedKnown(iss string) bool {
	n := 0
	for k := range r.issuers {
		if k.iss == iss {
			n++
		}
	}
	for k := range r.unknown {
		if _, ok := r.issuers[k]; !ok && k.iss == iss {
			n++
		}
	}
	return n > 1
}

// TenantID returns the canonical id of a tenant: the configured one, else the interim name-based TenantID.
func (r *Registry) TenantID(slug string) string {
	if r != nil {
		if id, ok := r.tenantIDs[slug]; ok {
			return id
		}
	}
	return TenantID(slug)
}

// CanonicalTenantID returns a tenant's canonical TenantDirectory id only when one is configured explicitly
// (TenantRef.ID / the registry file's id) and is not the interim TenantID(slug), which is derived from the slug
// and so collides when a slug is reused. ok is false otherwise: callers that key by tenant id (the deny cache's
// tenant entries, ssf-profile §9) then fall back to the slug.
func (r *Registry) CanonicalTenantID(slug string) (string, bool) {
	if r == nil {
		return "", false
	}
	id, ok := r.tenantIDs[slug]
	if !ok || id == "" || id == TenantID(slug) {
		return "", false
	}
	return id, true
}

// All returns every entry of the snapshot, live or not (active, disabled, or past valid_until), sorted by
// (tenant, iss): what the trust events and a read API publish. Verifiers use Lookup and friends, which
// return only active, live entries.
func (r *Registry) All() []*Issuer {
	if r == nil {
		return nil
	}
	out := make([]*Issuer, 0, len(r.issuers))
	for _, i := range r.issuers {
		out = append(out, i)
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Tenant != out[b].Tenant {
			return out[a].Tenant < out[b].Tenant
		}
		return out[a].Issuer < out[b].Issuer
	})
	return out
}

// Live reports whether the entry is used now (active and inside its validity window).
func (r *Registry) Live(i *Issuer) bool { return r != nil && r.live(i) }

// Shared reports whether iss is registered (any status) to more than one tenant.
func (r *Registry) Shared(iss string) bool {
	n := 0
	for k := range r.issuers {
		if k.iss == iss {
			n++
		}
	}
	return n > 1
}

// Source supplies the current registry. A static *Registry is its own Source; a dynamic source swaps
// in a new snapshot on every reload. Callers take one snapshot per verification.
type Source interface {
	Current() *Registry
}

// Current implements Source for a static registry.
func (r *Registry) Current() *Registry { return r }

func (r *Registry) live(i *Issuer) bool {
	if !r.liveSelf(i) {
		return false
	}
	if i.Origin != OriginAdmin {
		return true
	}
	for _, a := range r.anchors[i.Tenant] {
		if r.liveSelf(a) {
			return true
		}
	}
	return false
}

func (r *Registry) liveSelf(i *Issuer) bool {
	return i != nil && (i.Status == "" || i.Status == StatusActive) &&
		(i.ValidUntil.IsZero() || r.now == nil || r.now().Before(i.ValidUntil)) &&
		(i.ValidFrom.IsZero() || r.now == nil || !r.now().Before(i.ValidFrom))
}

// Tenants returns the tenants with at least one live issuer, sorted.
func (r *Registry) Tenants() []string {
	if r == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for k, i := range r.issuers {
		if r.live(i) && i.Origin != OriginExternalFile && i.Origin != OriginAdmin && !seen[k.tenant] { // an external or admin entry never makes a tenant live
			seen[k.tenant] = true
			out = append(out, k.tenant)
		}
	}
	sort.Strings(out)
	return out
}

// TenantIssuer is one (tenant, issuer) pair of the registry.
type TenantIssuer struct{ Tenant, Issuer string }

// Issuers returns every live (tenant, issuer) pair, sorted.
func (r *Registry) Issuers() []TenantIssuer {
	if r == nil {
		return nil
	}
	var out []TenantIssuer
	for k, i := range r.issuers {
		if r.live(i) {
			out = append(out, TenantIssuer{Tenant: k.tenant, Issuer: k.iss})
		}
	}
	sort.Slice(out, func(a, b int) bool {
		if out[a].Tenant != out[b].Tenant {
			return out[a].Tenant < out[b].Tenant
		}
		return out[a].Issuer < out[b].Issuer
	})
	return out
}

// IssuersByIss returns every live entry for iss, across tenants, sorted by tenant.
func (r *Registry) IssuersByIss(iss string) []*Issuer {
	if r == nil {
		return nil
	}
	var out []*Issuer
	for k, i := range r.issuers {
		if k.iss == iss && r.live(i) {
			out = append(out, i)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Tenant < out[b].Tenant })
	return out
}

// EntriesByIss returns every entry for iss across tenants, live or not (active, disabled, expired, any
// principal_kind), sorted by tenant. A verifier that must know whether the registry holds an iss at all (hop 1:
// the registry wins over a static bootstrap even when its entry is disabled) uses it; acceptance still needs Live.
func (r *Registry) EntriesByIss(iss string) []*Issuer {
	if r == nil {
		return nil
	}
	var out []*Issuer
	for k, i := range r.issuers {
		if k.iss == iss {
			out = append(out, i)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Tenant < out[b].Tenant })
	return out
}

// ErrNotFound is returned by Lookup for an unknown (tenant, iss).
var ErrNotFound = errors.New("registry: no such issuer for tenant")

// Lookup returns the issuer entry for (tenant, iss).
func (r *Registry) Lookup(tenant, iss string) (*Issuer, error) {
	if r == nil {
		return nil, ErrNotFound
	}
	i, ok := r.issuers[key{tenant, iss}]
	if !ok || !r.live(i) {
		return nil, fmt.Errorf("%w: tenant=%q iss=%q", ErrNotFound, tenant, iss)
	}
	return i, nil
}

// TenantForTrustDomain returns the tenant a SPIFFE trust domain is registered to.
func (r *Registry) TenantForTrustDomain(td string) (string, bool) {
	if r == nil {
		return "", false
	}
	t, ok := r.trustDomains[td]
	if !ok || len(r.IssuersForTrustDomain(td)) == 0 {
		return "", false
	}
	return t, true
}

// IssuersForTrustDomain returns every issuer entry registered for a SPIFFE
// trust domain (used to verify plain mTLS callers, which carry no iss).
func (r *Registry) IssuersForTrustDomain(td string) []*Issuer {
	if r == nil {
		return nil
	}
	var out []*Issuer
	for _, i := range r.issuers {
		if i.TrustDomain == td && r.live(i) && i.Origin != OriginExternalFile && i.Origin != OriginAdmin { // never through an external or admin entry
			out = append(out, i)
		}
	}
	sort.Slice(out, func(a, b int) bool { return out[a].Issuer < out[b].Issuer })
	return out
}

// ProviderCapabilities maps provider adapter names to what they support.
type ProviderCapabilities map[string]adapter.Capabilities

var tdRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]*[a-z0-9])?$`)

// Load validates cfg and builds a Registry.
func Load(cfg Config, caps ProviderCapabilities) (*Registry, error) {
	if len(cfg.Tenants) == 0 {
		return nil, errors.New("registry: no tenants configured")
	}
	return load(cfg, caps)
}

func load(cfg Config, caps ProviderCapabilities) (*Registry, error) {
	r := &Registry{issuers: map[key]*Issuer{}, trustDomains: map[string]string{}, tenantIDs: map[string]string{}}
	seenTenant, seenID := map[string]bool{}, map[string]bool{}
	for ti, tc := range cfg.Tenants {
		if !principal.ValidTenant(tc.Tenant) {
			return nil, fmt.Errorf("registry: tenants[%d]: invalid tenant %q", ti, tc.Tenant)
		}
		if seenTenant[tc.Tenant] {
			return nil, fmt.Errorf("registry: duplicate tenant %q", tc.Tenant)
		}
		seenTenant[tc.Tenant] = true
		if len(tc.Issuers) == 0 {
			return nil, fmt.Errorf("registry: tenant %q has no issuers", tc.Tenant)
		}
		if tc.ID != "" {
			if !uuidRe.MatchString(tc.ID) {
				return nil, fmt.Errorf("registry: tenant %q: id %q is not a lower-case UUID", tc.Tenant, tc.ID)
			}
			r.tenantIDs[tc.Tenant] = tc.ID
		}
		for ii, ic := range tc.Issuers {
			iss, err := buildIssuer(tc.Tenant, ic, caps)
			if err != nil {
				return nil, fmt.Errorf("registry: tenant %q issuers[%d]: %w", tc.Tenant, ii, err)
			}
			k := key{tc.Tenant, iss.Issuer}
			if _, dup := r.issuers[k]; dup {
				return nil, fmt.Errorf("registry: tenant %q: duplicate iss %q", tc.Tenant, iss.Issuer)
			}
			if owner, ok := r.trustDomains[iss.TrustDomain]; ok && owner != tc.Tenant {
				return nil, fmt.Errorf("registry: trust domain %q registered to both %q and %q", iss.TrustDomain, owner, tc.Tenant)
			}
			if seenID[iss.ID] {
				return nil, fmt.Errorf("registry: tenant %q iss %q: entry id %s used twice", tc.Tenant, iss.Issuer, iss.ID)
			}
			seenID[iss.ID] = true
			r.trustDomains[iss.TrustDomain] = tc.Tenant
			r.issuers[k] = iss
		}
	}
	return r, nil
}

func buildIssuer(tenant string, ic IssuerConfig, caps ProviderCapabilities) (*Issuer, error) {
	return buildIssuerWith(tenant, ic, caps, false)
}

// buildIssuerWith builds an entry. adminManaged: the entry comes from the trust-registry admin write path, whose
// approved change request (step-up + dual control, checked by the admin service before the store applied it) is
// the change control; such an entry carries no config-time ChangeControl record.
func buildIssuerWith(tenant string, ic IssuerConfig, caps ProviderCapabilities, adminManaged bool) (*Issuer, error) {
	if ic.Issuer == "" {
		return nil, errors.New("empty iss")
	}
	pc, ok := caps[ic.Provider]
	if !ok {
		return nil, fmt.Errorf("unknown provider %q", ic.Provider)
	}
	var required []adapter.Capability
	for _, s := range ic.RequiredCapabilities {
		c, err := adapter.ParseCapability(s)
		if err != nil {
			return nil, err
		}
		required = append(required, c)
	}
	// cert-bound tokens are meaningless without mTLS client auth.
	if containsCap(required, adapter.CapCertBoundTokens) && !containsCap(required, adapter.CapMTLSClientAuth) {
		required = append(required, adapter.CapMTLSClientAuth)
	}
	if err := adapter.Require(pc, required); err != nil {
		return nil, fmt.Errorf("provider %q: %w", ic.Provider, err)
	}
	// Q8: principal_kind only on external entries and only user / workload (422 on the admin path).
	if err := CheckPrincipalKindWrite(ic.Provider, ic.PrincipalKind); err != nil {
		return nil, err
	}
	// Step-up + dual control behind every external (customer IdP) entry.
	if !OwnProvider(ic.Provider) && !adminManaged {
		if err := ic.ChangeControl.Validate(); err != nil {
			return nil, err
		}
	}
	id := ic.ID
	if id == "" {
		id = EntryID(tenant, ic.Issuer)
	} else if !uuidRe.MatchString(id) {
		return nil, fmt.Errorf("id %q is not a lower-case UUID", id)
	}
	iss := &Issuer{
		Tenant:             tenant,
		Issuer:             ic.Issuer,
		Provider:           ic.Provider,
		ClaimMapping:       ic.ClaimMapping,
		Required:           required,
		AudienceSubdomains: ic.AudienceSubdomains,
		TenantClaim:        ic.TenantClaim,
		TenantClaimValue:   ic.TenantClaimValue,
		RolesClaim:         ic.RolesClaim,
		GroupsClaim:        ic.GroupsClaim,
		Assurance:          ic.Assurance,
		ID:                 id,
		DisplayName:        ic.DisplayName,
		PrincipalKind:      principal.Kind(ic.PrincipalKind),
		ChangeControl:      ic.ChangeControl,
		Status:             StatusActive,
		jwksRaw:            ic.JWKS,
		x509PEM:            ic.X509BundlePEM,
		providerCaps:       pc,
	}
	for _, t := range ic.TokenTypes {
		switch t {
		case TokenTypeAccess, TokenTypeJWT:
			if !slices.Contains(iss.TokenTypes, t) {
				iss.TokenTypes = append(iss.TokenTypes, t)
			}
		default:
			return nil, fmt.Errorf("invalid token type %q (access_token or jwt)", t)
		}
	}
	if len(iss.TokenTypes) == 0 {
		iss.TokenTypes = []string{TokenTypeAccess}
	}
	switch ic.TenantClaimValue {
	case "":
	case "slug":
		if ic.TenantClaim == "" {
			return nil, errors.New("tenant_claim_value needs tenant_claim")
		}
	default:
		return nil, fmt.Errorf("tenant_claim_value %q is not supported (slug only)", ic.TenantClaimValue)
	}
	switch ic.Assurance {
	case "", principal.AssuranceService, principal.AssuranceDeviceAttested, principal.AssuranceTPMAttested:
	default:
		return nil, fmt.Errorf("invalid assurance %q", ic.Assurance)
	}
	hasURI, hasStatic := ic.JWKSURI != "", len(bytes.TrimSpace(ic.JWKS)) > 0 && string(bytes.TrimSpace(ic.JWKS)) != "null"
	switch {
	case hasURI && hasStatic:
		return nil, errors.New("set only one of jwks_uri or jwks")
	case !hasURI && !hasStatic:
		return nil, errors.New("one of jwks_uri or jwks is required")
	case hasURI:
		u, err := url.Parse(ic.JWKSURI)
		if err != nil || u.Scheme != "https" || u.Host == "" {
			return nil, fmt.Errorf("jwks_uri must be an absolute https URL: %q", ic.JWKSURI)
		}
		iss.JWKSURI = ic.JWKSURI
	default:
		keys, err := ParsePublicJWKS(ic.JWKS)
		if err != nil {
			return nil, err
		}
		if len(keys) == 0 {
			return nil, errors.New("static jwks has no usable keys")
		}
		iss.StaticKeys = keys
	}
	if len(ic.Audiences) == 0 {
		return nil, errors.New("audiences required")
	}
	for _, a := range ic.Audiences {
		if a == "" {
			return nil, errors.New("empty audience")
		}
	}
	iss.Audiences = append([]string(nil), ic.Audiences...)
	if !tdRe.MatchString(ic.SPIFFETrustDomain) {
		return nil, fmt.Errorf("invalid spiffe_trust_domain %q", ic.SPIFFETrustDomain)
	}
	iss.TrustDomain = ic.SPIFFETrustDomain
	if ic.X509BundlePEM != "" {
		pool, n, err := ParsePEMBundle([]byte(ic.X509BundlePEM))
		if err != nil {
			return nil, fmt.Errorf("x509_bundle_pem: %w", err)
		}
		if n == 0 {
			return nil, errors.New("x509_bundle_pem has no certificates")
		}
		iss.X509Roots = pool
	}
	if iss.X509Roots == nil && containsCap(required, adapter.CapMTLSClientAuth) {
		return nil, errors.New("x509_bundle_pem required when mtls_client_auth or cert_bound_tokens is required")
	}
	for c, a := range ic.ClaimMapping {
		if c == "" || a == "" {
			return nil, errors.New("claim_mapping entries must be non-empty")
		}
		if ReservedAttribute(a) {
			return nil, fmt.Errorf("claim_mapping target %q is reserved (set by the STS itself, never from a token claim)", a)
		}
	}
	return iss, nil
}

// ReservedAttribute: Principal attribute names the STS sets itself and acts on (the SSO session id a session
// revocation matches, hop-1's tenant binding); a claim_mapping may never target them (SR-N16-R4-4).
func ReservedAttribute(name string) bool {
	switch name {
	case "sid", "tenant_claim", "tenant_canonical_id":
		return true
	}
	return false
}

func containsCap(cs []adapter.Capability, c adapter.Capability) bool {
	for _, x := range cs {
		if x == c {
			return true
		}
	}
	return false
}

// LoadJSON parses JSON (unknown fields are rejected) and calls Load.
func LoadJSON(data []byte, caps ProviderCapabilities) (*Registry, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var cfg Config
	if err := dec.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("registry: parse: %w", err)
	}
	return Load(cfg, caps)
}

// LoadFile reads a JSON registry file.
func LoadFile(path string, caps ProviderCapabilities) (*Registry, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("registry: %w", err)
	}
	return LoadJSON(b, caps)
}

// ParsePEMBundle parses every CERTIFICATE block; any other block type or an
// unparsable certificate is an error (a half-loaded bundle is not accepted).
func ParsePEMBundle(data []byte) (*x509.CertPool, int, error) {
	pool := x509.NewCertPool()
	n := 0
	rest := data
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, 0, fmt.Errorf("unexpected PEM block %q", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, 0, fmt.Errorf("parse certificate: %w", err)
		}
		pool.AddCert(c)
		n++
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, 0, errors.New("trailing non-PEM data in bundle")
	}
	return pool, n, nil
}

// ParsePublicJWKS parses a JWKS document key by key. Keys that cannot be
// parsed (e.g. an unknown kty) and keys whose use is not "sig" or "jwt-svid"
// are skipped; private or symmetric keys and signing keys without a kid are
// rejected outright because their presence signals a misconfiguration. A
// SPIFFE bundle document therefore yields its JWT-SVID keys.
func ParsePublicJWKS(data []byte) ([]jose.JSONWebKey, error) {
	var doc struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("jwks: %w", err)
	}
	var out []jose.JSONWebKey
	for _, raw := range doc.Keys {
		var k jose.JSONWebKey
		if err := k.UnmarshalJSON(raw); err != nil {
			continue // unsupported key type: ignore, never trust partially
		}
		if !k.IsPublic() {
			return nil, fmt.Errorf("jwks: key %q is private or symmetric", k.KeyID)
		}
		// "sig" (OIDC/ZTS) and "jwt-svid" (SPIFFE bundle) keys sign tokens; anything else (e.g. a SPIFFE
		// bundle's "x509-svid" CA keys) is not a token key.
		if k.Use != "" && k.Use != "sig" && k.Use != "jwt-svid" {
			continue
		}
		if k.KeyID == "" {
			return nil, errors.New("jwks: key without kid")
		}
		out = append(out, k)
	}
	return out, nil
}
