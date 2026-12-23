package registry

import (
	"crypto/sha1" //nolint:gosec // RFC 9562 name-based UUIDv5 requires SHA-1; not used for security
	"encoding/hex"
	"encoding/json"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// namespace UUID for the registry's name-based ids (a fixed random UUID, RFC 9562 §5.5).
var registryNS = [16]byte{0x5f, 0x0e, 0x2c, 0x8a, 0x91, 0x3b, 0x4d, 0x6e, 0xa7, 0x12, 0xc4, 0x58, 0x0b, 0xe3, 0x9d, 0x71}

func uuid5(name string) string {
	h := sha1.New() //nolint:gosec
	h.Write(registryNS[:])
	h.Write([]byte(name))
	s := h.Sum(nil)[:16]
	s[6] = (s[6] & 0x0f) | 0x50
	s[8] = (s[8] & 0x3f) | 0x80
	b := hex.EncodeToString(s)
	return b[0:8] + "-" + b[8:12] + "-" + b[12:16] + "-" + b[16:20] + "-" + b[20:32]
}

// EntryID is the default entry id: a name-based UUID (v5) of (tenant, iss), identical on every replica and
// restart until the persistent registry store assigns random ids (trust-registry-events.md §9).
func EntryID(tenant, iss string) string { return uuid5("entry\x00" + tenant + "\x00" + iss) }

// DynamicEntryID is the id of a dynamic-source entry of the given generation (TenantRef.Generation): EntryID for
// generation 0 (so existing ids are unchanged), else a name-based UUID of (tenant, iss, generation). Every
// replica derives the same id from the same generation; a new generation never reuses a tombstoned id.
func DynamicEntryID(tenant, iss string, generation int64) string {
	if generation <= 0 {
		return EntryID(tenant, iss)
	}
	return uuid5("entry\x00" + tenant + "\x00" + iss + "\x00generation\x00" + strconv.FormatInt(generation, 10))
}

// TenantID is the interim canonical tenant id: a name-based UUID of the slug, used until the TenantDirectory
// (FAB-ID-012) publishes the real one; a TenantRef id overrides it.
func TenantID(slug string) string { return uuid5("tenant\x00" + slug) }

// IssuerEntry is the published trust-registry entry (trust-registry.openapi.yaml IssuerEntry). Entry renders
// it from an Issuer; the trust events carry it in their issuer member.
type IssuerEntry struct {
	ID            string          `json:"id"`
	TenantID      string          `json:"tenant_id"`
	Tenant        string          `json:"tenant"`
	Iss           string          `json:"iss"`
	Provider      string          `json:"provider"`
	PrincipalKind string          `json:"principal_kind,omitempty"`
	DisplayName   string          `json:"display_name,omitempty"`
	Shared        bool            `json:"shared"`
	Status        string          `json:"status"`
	StatusReason  string          `json:"status_reason,omitempty"`
	Keys          EntryKeys       `json:"keys"`
	X509Trust     *EntryX509Trust `json:"x509_trust,omitempty"`
	TrustDomain   string          `json:"trust_domain"`
	TokenTypes    []string        `json:"token_types"`
	Audiences     EntryAudiences  `json:"audiences"`
	TenantBinding EntryBinding    `json:"tenant_binding"`
	ClaimMapping  EntryClaims     `json:"claim_mapping"`
	Binding       EntryPoP        `json:"binding"`
	Assurance     EntryAssurance  `json:"assurance"`
	Capabilities  EntryCaps       `json:"capabilities"`
	ValidFrom     string          `json:"valid_from"`
	ValidUntil    string          `json:"valid_until,omitempty"`
	CreatedAt     string          `json:"created_at"`
	UpdatedAt     string          `json:"updated_at"`
	RemovedAt     string          `json:"removed_at,omitempty"`
	Version       int64           `json:"version"`
}

// EntryKeys is KeySource. DiscoveryURL is informational (the issuer's OIDC discovery / RFC 8414 metadata
// document, already resolved into JWKSURI): no verifier takes keys from it, and it is never key material.
type EntryKeys struct {
	DiscoveryURL string          `json:"discovery_url,omitempty"`
	JWKSURI      string          `json:"jwks_uri,omitempty"`
	JWKS         json.RawMessage `json:"jwks,omitempty"`
}

// EntryX509Trust is X509Trust.
type EntryX509Trust struct {
	TrustDomain        string `json:"trust_domain"`
	BundleEndpointURL  string `json:"bundle_endpoint_url,omitempty"`
	X509AuthoritiesPEM string `json:"x509_authorities_pem,omitempty"`
}

// EntryAudiences is AudienceRule.
type EntryAudiences struct {
	Values []string `json:"values"`
	Match  string   `json:"match"`
}

// EntryBinding is TenantBinding.
type EntryBinding struct {
	Source string `json:"source"`
	Claim  string `json:"claim,omitempty"`
	// ClaimValue: slug or id (contract default slug); rendered only when the entry states it.
	ClaimValue string `json:"claim_value,omitempty"`
}

// EntryClaims is ClaimMapping.
type EntryClaims struct {
	SubjectClaim string            `json:"subject_claim"`
	SPIFFEID     string            `json:"spiffe_id"`
	RolesClaim   string            `json:"roles_claim,omitempty"`
	GroupsClaim  string            `json:"groups_claim,omitempty"`
	Attributes   map[string]string `json:"attributes,omitempty"`
}

// EntryPoP is Binding.
type EntryPoP struct {
	CNFRequired       string `json:"cnf_required"`
	ClientCertificate string `json:"client_certificate"`
}

// EntryAssurance is Assurance.
type EntryAssurance struct {
	Level             string            `json:"level"`
	InstanceProviders map[string]string `json:"instance_providers,omitempty"`
}

// EntryCaps is Capabilities.
type EntryCaps struct {
	Provider []string `json:"provider"`
	Required []string `json:"required"`
}

func capNames(c adapter.Capabilities) []string {
	var out []string
	if c.MTLSClientAuth {
		out = append(out, string(adapter.CapMTLSClientAuth))
	}
	if c.CertBoundTokens {
		out = append(out, string(adapter.CapCertBoundTokens))
	}
	if c.TokenExchange {
		out = append(out, string(adapter.CapTokenExchange))
	}
	if c.Attestation {
		out = append(out, string(adapter.CapAttestation))
	}
	return out
}

func rfc3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339)
}

// X509PEM returns the entry's inline X.509 authorities (PEM; the dynamic source's last fetched bundle).
func (i *Issuer) X509PEM() string { return i.x509PEM }

// Entry renders the issuer as the contract IssuerEntry. tenantID is the canonical tenant id, shared whether
// another tenant also trusts this iss; the bookkeeping members (created_at, updated_at, version) are filled by
// the caller (TrustEvents).
func (i *Issuer) Entry(tenantID string, shared bool) IssuerEntry {
	e := IssuerEntry{
		ID: i.ID, TenantID: tenantID, Tenant: i.Tenant, Iss: i.Issuer, Provider: i.Provider,
		PrincipalKind: string(i.PrincipalKind), DisplayName: i.DisplayName, Shared: shared,
		Status: i.Status, StatusReason: i.StatusReason, TrustDomain: i.TrustDomain,
		ValidUntil: rfc3339(i.ValidUntil),
	}
	if e.Status == "" {
		e.Status = StatusActive
	}
	if i.JWKSURI != "" {
		e.Keys.JWKSURI = i.JWKSURI
	} else {
		e.Keys.JWKS = i.jwksRaw
	}
	switch {
	case i.bundleURL != "":
		e.X509Trust = &EntryX509Trust{TrustDomain: i.TrustDomain, BundleEndpointURL: i.bundleURL}
	case i.x509PEM != "":
		e.X509Trust = &EntryX509Trust{TrustDomain: i.TrustDomain, X509AuthoritiesPEM: i.x509PEM}
	}
	switch i.Provider {
	case ProviderSPIFFEJWT:
		e.TokenTypes = []string{"jwt-svid"}
	case ProviderAthenz:
		e.TokenTypes = []string{TokenTypeAccess}
	default:
		e.TokenTypes = slices.Clone(i.TokenTypes)
	}
	e.Audiences = EntryAudiences{Values: slices.Clone(i.Audiences), Match: "exact"}
	if i.AudienceSubdomains {
		e.Audiences.Match = "athenz_subdomain"
	}
	switch {
	case i.Provider == ProviderAthenz:
		e.TenantBinding.Source = "audience"
	case i.Provider == ProviderSPIFFEJWT:
		e.TenantBinding.Source = "trust_domain"
	case i.TenantClaim != "":
		e.TenantBinding = EntryBinding{Source: "claim", Claim: i.TenantClaim, ClaimValue: i.TenantClaimValue}
	default:
		e.TenantBinding.Source = "issuer"
	}
	e.ClaimMapping = EntryClaims{SubjectClaim: "sub", RolesClaim: i.RolesClaim, GroupsClaim: i.GroupsClaim}
	switch i.Provider {
	case ProviderAthenz:
		e.ClaimMapping.SPIFFEID = "athenz_service"
	case ProviderSPIFFEJWT:
		e.ClaimMapping.SPIFFEID = "sub"
	default:
		e.ClaimMapping.SPIFFEID = "oidc_path"
	}
	if len(i.ClaimMapping) > 0 {
		e.ClaimMapping.Attributes = map[string]string{}
		for c, a := range i.ClaimMapping {
			e.ClaimMapping.Attributes[c] = a
		}
	}
	e.Binding = EntryPoP{CNFRequired: "none", ClientCertificate: "optional"}
	if i.RequireBoundTokens() {
		e.Binding.CNFRequired = "x5t#S256"
	}
	if i.Requires(adapter.CapMTLSClientAuth) {
		e.Binding.ClientCertificate = "required"
	}
	e.Assurance.Level = i.Assurance
	if e.Assurance.Level == "" {
		e.Assurance.Level = principal.AssuranceService
	}
	if i.Provider == ProviderAthenz {
		e.Assurance.InstanceProviders = map[string]string{}
		for p, l := range principal.ProviderAssurance {
			e.Assurance.InstanceProviders[p] = l
		}
	}
	e.Capabilities.Provider = capNames(i.providerCaps)
	if e.Capabilities.Provider == nil {
		e.Capabilities.Provider = []string{}
	}
	e.Capabilities.Required = []string{}
	for _, c := range i.Required {
		e.Capabilities.Required = append(e.Capabilities.Required, string(c))
	}
	sort.Strings(e.Capabilities.Required)
	return e
}
