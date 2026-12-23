package registry

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"sort"
	"sync"
	"sync/atomic"

	"github.com/vertix/identity-platform/identity/principal"
)

// ---- external issuer file (registry.external_file) -----------------------------------------------------------
//
// The dynamic registry builds every tenant's entry for our own per-environment issuer from a template; a
// customer IdP (an external provider: a tenant's Okta, Entra or Keycloak, with a principal_kind) is never part
// of that template (NewDynamic). Until the trust-registry admin write path serves them (registry.Union), such
// entries can come from a config file next to the dynamic registry: config-time dual control (changecontrol.go),
// the record travels with the entry and the file changes only through a reviewed commit.

// OriginExternalFile is Issuer.Origin of an entry loaded from the external issuer file.
const OriginExternalFile = "external_file"

// ExternalConfig is the JSON shape of the external issuer file.
type ExternalConfig struct {
	// Generation is the file's config generation, required, >= 1, raised on every edit. The trust-registry
	// store keeps the highest generation applied, and a replica holding a lower one never writes or removes the
	// file's rows (trustreg.Snapshot.ConfigGeneration): a rolling deploy cannot revert or remove what a newer
	// file published. A reload with a lower generation, or the same generation with different content, is
	// refused (ValidateExternalGeneration).
	Generation int64            `json:"generation"`
	Tenants    []ExternalTenant `json:"tenants"`
}

// ExternalTenant lists one tenant's external issuers. The tenant must be one the base registry lists; its
// canonical id is the base registry's (the TenantDirectory's), never the file's.
type ExternalTenant struct {
	Tenant  string         `json:"tenant"`
	Issuers []IssuerConfig `json:"issuers"`
}

// ExternalSet is a validated external issuer file (immutable).
type ExternalSet struct {
	reg    *Registry
	gen    int64
	digest int64
}

// Generation is the file's config generation (0 for a nil set).
func (s *ExternalSet) Generation() int64 {
	if s == nil {
		return 0
	}
	return s.gen
}

// Digest identifies the file's content, its generation excluded (63 bits of SHA-256 over the file's `tenants`
// value in canonical JSON, never 0; 0 for a nil set; externalDigest). Two files of one generation with different digests are an edit that did not raise
// the generation.
func (s *ExternalSet) Digest() int64 {
	if s == nil {
		return 0
	}
	return s.digest
}

// Len is the number of entries.
func (s *ExternalSet) Len() int {
	if s == nil || s.reg == nil {
		return 0
	}
	return len(s.reg.issuers)
}

// Registry returns the set as a registry (for ValidateTransition and tests).
func (s *ExternalSet) Registry() *Registry {
	if s == nil {
		return nil
	}
	return s.reg
}

// LoadExternalJSON parses and validates an external issuer file (unknown fields are rejected). Every entry must
// be external (an own provider, athenz or spiffe-jwt, is refused: those come from the dynamic registry) and
// passes the registry's own validation, change_control included (buildIssuer). Within the file, no (tenant, iss)
// and no entry id twice, no trust domain for two tenants, and every entry of one iss has the same tenant binding
// (a consumer cannot select a tenant of a shared iss whose entries disagree on how). An empty tenant list is a
// valid, empty set. Any failure refuses the whole file.
//
// Security pins: an entry's spiffe_trust_domain must be its own tenant's derived <tenant>.<trustDomainSuffix>
// (never another tenant's, listed or not), and it carries no X.509 trust (x509_bundle_pem): client certificates are
// never mapped through an external entry. Entry ids default to ExternalEntryID (their own namespace, never a
// dynamic entry's id); an explicit id must not be the name-based EntryID of its (tenant, iss).
func LoadExternalJSON(data []byte, caps ProviderCapabilities, trustDomainSuffix string) (*ExternalSet, error) {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var ec ExternalConfig
	if err := dec.Decode(&ec); err != nil {
		return nil, fmt.Errorf("registry: external file: parse: %w", err)
	}
	if ec.Generation < 1 {
		return nil, fmt.Errorf("registry: external file: generation is required and must be >= 1 (got %d); raise it on every edit", ec.Generation)
	}
	digest, err := externalDigest(data)
	if err != nil {
		return nil, fmt.Errorf("registry: external file: %w", err)
	}
	if trustDomainSuffix == "" {
		trustDomainSuffix = "vertix.internal"
	}
	cfg := Config{}
	for ti, t := range ec.Tenants {
		issuers := make([]IssuerConfig, len(t.Issuers))
		for ii, ic := range t.Issuers {
			where := fmt.Sprintf("registry: external file: tenant %q issuers[%d] (tenants[%d])", t.Tenant, ii, ti)
			switch td := principal.TrustDomainFor(t.Tenant, trustDomainSuffix); {
			case OwnProvider(ic.Provider):
				return nil, fmt.Errorf("%s: provider %q is one of our own issuers; only external issuer entries are allowed here", where, ic.Provider)
			case ic.SPIFFETrustDomain != td:
				return nil, fmt.Errorf("%s: spiffe_trust_domain %q must be the tenant's own %q", where, ic.SPIFFETrustDomain, td)
			case ic.X509BundlePEM != "":
				return nil, fmt.Errorf("%s: x509_bundle_pem is not allowed on an external entry (certificates are never mapped through one)", where)
			case ic.ID != "" && ic.ID == EntryID(t.Tenant, ic.Issuer):
				return nil, fmt.Errorf("%s: id %s is the name-based registry id of (tenant, iss); set another id or leave it empty", where, ic.ID)
			case ic.ID == "":
				ic.ID = ExternalEntryID(t.Tenant, ic.Issuer)
			}
			issuers[ii] = ic
		}
		cfg.Tenants = append(cfg.Tenants, TenantConfig{Tenant: t.Tenant, Issuers: issuers})
	}
	reg, err := load(cfg, caps)
	if err != nil {
		return nil, fmt.Errorf("registry: external file: %w", err)
	}
	for _, i := range reg.issuers {
		i.Origin = OriginExternalFile
	}
	if err := sameBindingPerIss(reg.All()); err != nil {
		return nil, fmt.Errorf("registry: external file: %w", err)
	}
	return &ExternalSet{reg: reg, gen: ec.Generation, digest: digest}, nil
}

// externalDigest is ExternalSet.Digest of a file: 63 bits (never 0) of SHA-256 over the file's own `tenants`
// value in canonical JSON (decoded generically and re-encoded: object keys sorted, no whitespace, numbers as
// written). It depends on the file's bytes only, never on this binary's Go types, so a release that adds or
// renames an IssuerConfig field does not change the digest of an unchanged file.
func externalDigest(data []byte) (int64, error) {
	var top map[string]json.RawMessage
	if err := json.Unmarshal(data, &top); err != nil {
		return 0, fmt.Errorf("parse: %w", err)
	}
	dec := json.NewDecoder(bytes.NewReader(top["tenants"]))
	dec.UseNumber()
	var v any
	if len(top["tenants"]) > 0 {
		if err := dec.Decode(&v); err != nil {
			return 0, fmt.Errorf("parse: %w", err)
		}
	}
	canon, err := json.Marshal(v)
	if err != nil {
		return 0, err
	}
	sum := sha256.Sum256(canon)
	d := int64(binary.BigEndian.Uint64(sum[:8]) &^ (1 << 63))
	if d == 0 {
		d = 1
	}
	return d, nil
}

// LoadExternalFile reads an external issuer file.
func LoadExternalFile(path string, caps ProviderCapabilities, trustDomainSuffix string) (*ExternalSet, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("registry: external file: %w", err)
	}
	return LoadExternalJSON(b, caps, trustDomainSuffix)
}

// ExternalEntryID is the default id of an external-file entry: a name-based UUID of (tenant, iss) in its own
// namespace, so it never equals a dynamic entry's id (EntryID / DynamicEntryID) of any generation.
func ExternalEntryID(tenant, iss string) string { return uuid5("external\x00" + tenant + "\x00" + iss) }

// ValidateExternalTransition is ValidateTransition for the external file (a principal_kind change needs its own
// approved operation).
func ValidateExternalTransition(old, next *ExternalSet) error {
	return ValidateTransition(old.Registry(), next.Registry())
}

// ValidateExternalGeneration checks a reload of the external file against the set the replica holds (old nil:
// nothing loaded yet, anything goes): a lower generation is refused (it would publish an older file over a newer
// one), and so is the same generation with different content (an edit must raise the generation, else replicas
// holding either version cannot tell which one is newer).
func ValidateExternalGeneration(old, next *ExternalSet) error {
	if old == nil || next == nil {
		return nil
	}
	switch {
	case next.gen < old.gen:
		return fmt.Errorf("registry: external file: generation %d is lower than the loaded %d; a file never goes back (raise the generation above %d, also to roll back)",
			next.gen, old.gen, old.gen)
	case next.gen == old.gen && next.digest != old.digest:
		return fmt.Errorf("registry: external file: content changed but generation is still %d; raise the generation on every edit", next.gen)
	}
	return nil
}

// binding is how a verified token names its tenant (contract TenantBinding).
func binding(i *Issuer) EntryBinding {
	return i.Entry("", false).TenantBinding
}

// sameBindingPerIss: every entry of one iss has the same provider and tenant binding (source, claim,
// claim_value).
func sameBindingPerIss(all []*Issuer) error {
	first := map[string]*Issuer{}
	for _, i := range all {
		f, ok := first[i.Issuer]
		if !ok {
			first[i.Issuer] = i
			continue
		}
		if f.Provider != i.Provider || binding(f) != binding(i) {
			return fmt.Errorf("iss %q: tenants %q and %q disagree on provider or tenant_binding (%s %+v vs %s %+v); every entry of one iss must bind the tenant the same way",
				i.Issuer, f.Tenant, i.Tenant, f.Provider, binding(f), i.Provider, binding(i))
		}
	}
	return nil
}

// Refusal reasons of External (an external entry it does not serve).
const (
	ExternalUnknownTenant = "unknown_tenant" // the base registry does not list the tenant
	ExternalDuplicate     = "duplicate"      // the base registry has an entry (or an unfetched one) for the same (tenant, iss), or uses the iss itself
	ExternalTrustDomain   = "trust_domain"   // the entry's trust domain belongs to another tenant in the base registry
)

// External is a Source serving a base source (the dynamic registry) plus the entries of the external issuer
// file. The base always wins: an external entry is not served when its tenant is unknown to the base (the base
// lists no entry for it, fetched or not), when the base holds the same (tenant, iss) or uses the iss for any
// tenant (an external entry never overrides or shadows one of our own), or when its trust domain belongs to
// another tenant. Each refusal is logged once. The merged snapshot is rebuilt only when the base snapshot or the
// set changes.
type External struct {
	base Source
	log  *slog.Logger
	set  atomic.Pointer[ExternalSet]

	cache atomic.Pointer[externalCache]
	mu    sync.Mutex
	seen  map[string]bool
}

type externalCache struct {
	base    *Registry
	set     *ExternalSet
	reg     *Registry
	refused map[string]int
}

// NewExternal returns an External over base with no entries (log nil: discarded).
func NewExternal(base Source, log *slog.Logger) *External {
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &External{base: base, log: log, seen: map[string]bool{}}
}

// Set replaces the external entries; the next Current serves them.
func (x *External) Set(s *ExternalSet) {
	x.set.Store(s)
	x.mu.Lock()
	defer x.mu.Unlock()
	x.rebuild(x.base.Current(), s) // refusals are logged now
}

// Entries returns the current set (nil before the first Set).
func (x *External) Entries() *ExternalSet { return x.set.Load() }

// Current implements Source.
func (x *External) Current() *Registry {
	base, set := x.base.Current(), x.set.Load()
	if set == nil {
		return base
	}
	if c := x.cache.Load(); c != nil && c.base == base && c.set == set {
		return c.reg
	}
	x.mu.Lock()
	defer x.mu.Unlock()
	if c := x.cache.Load(); c != nil && c.base == base && c.set == set {
		return c.reg
	}
	return x.rebuild(base, set).reg
}

// Refused returns the number of external entries not served now, by reason.
func (x *External) Refused() map[string]int {
	x.Current()
	out := map[string]int{}
	if c := x.cache.Load(); c != nil && c.set == x.set.Load() {
		for k, v := range c.refused {
			out[k] = v
		}
	}
	return out
}

func (x *External) rebuild(base *Registry, set *ExternalSet) *externalCache {
	c := &externalCache{base: base, set: set, refused: map[string]int{}}
	if set == nil || base == nil {
		c.reg = base
		x.cache.Store(c)
		return c
	}
	r := &Registry{issuers: map[key]*Issuer{}, trustDomains: map[string]string{}, tenantIDs: map[string]string{}, now: base.now,
		unknown: map[key]bool{}, unknownAll: base.unknownAll, listed: base.listed, extGen: set.gen, extDigest: set.digest}
	known, baseIss := map[string]bool{}, map[string]bool{}
	for k, v := range base.issuers {
		r.issuers[k] = v
		known[k.tenant], baseIss[k.iss] = true, true
	}
	for k, v := range base.unknown {
		r.unknown[k] = v
		known[k.tenant], baseIss[k.iss] = true, true
	}
	for k, v := range base.trustDomains {
		r.trustDomains[k] = v
	}
	for k, v := range base.tenantIDs {
		r.tenantIDs[k] = v
	}
	refuse := func(i *Issuer, reason, detail string) {
		c.refused[reason]++
		id := i.ID + "\x00" + reason
		if !x.seen[id] {
			x.seen[id] = true
			x.log.Error("registry: external issuer entry not used", "reason", reason, "entry_id", i.ID, "tenant", i.Tenant,
				"iss", i.Issuer, "detail", detail)
		}
	}
	ents := set.reg.All()
	sort.Slice(ents, func(a, b int) bool {
		if ents[a].Tenant != ents[b].Tenant {
			return ents[a].Tenant < ents[b].Tenant
		}
		return ents[a].Issuer < ents[b].Issuer
	})
	for _, i := range ents {
		switch owner, ok := base.trustDomains[i.TrustDomain]; {
		case !known[i.Tenant]:
			r.extIncomplete = true
			refuse(i, ExternalUnknownTenant, "the registry (tenant list / TenantDirectory) does not list tenant "+i.Tenant)
		case baseIss[i.Issuer]:
			refuse(i, ExternalDuplicate, "the dynamic registry uses this iss; an external entry never overrides it")
		case ok && owner != i.Tenant:
			refuse(i, ExternalTrustDomain, "trust domain "+i.TrustDomain+" is registered to tenant "+owner)
		default:
			// verification by iss and publication only: an external entry never enters the trust-domain index and
			// never makes its tenant live (Registry.Tenants, IssuersForTrustDomain skip it)
			r.issuers[key{i.Tenant, i.Issuer}] = i
		}
	}
	c.reg = r
	x.cache.Store(c)
	return c
}
