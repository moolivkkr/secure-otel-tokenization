package registry

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"slices"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// ---- admin-managed entries ---------------------------------------------------------------------------------

// IssuerFromEntry builds a verifier entry from a published IssuerEntry of the trust-registry store (an
// admin-managed row: trustreg.SourceAdmin). The entry passes the same validation as a configured one (provider
// capabilities, principal_kind, keys, audiences, trust domain, X.509 bundle), except the config-time
// ChangeControl record: an admin row exists only through an approved change request, which is its change
// control. Status and status_reason are kept (a disabled entry is never live); valid_until is kept; valid_from
// is kept only when it is after created_at (a start scheduled by the administrator: the store sets valid_from
// to the apply time otherwise, and honouring that would make a replica whose clock lags refuse a new entry for
// the skew). A removed entry is an error: removal is absence.
func IssuerFromEntry(e IssuerEntry, caps ProviderCapabilities) (*Issuer, error) {
	switch e.Status {
	case StatusActive, StatusDisabled:
	default:
		return nil, fmt.Errorf("registry: entry %s has status %q", e.ID, e.Status)
	}
	if e.ID == "" || !uuidRe.MatchString(e.ID) {
		return nil, fmt.Errorf("registry: entry id %q is not a lower-case UUID", e.ID)
	}
	ic := IssuerConfig{
		ID: e.ID, Issuer: e.Iss, Provider: e.Provider, JWKSURI: e.Keys.JWKSURI, Audiences: e.Audiences.Values,
		SPIFFETrustDomain: e.TrustDomain, ClaimMapping: e.ClaimMapping.Attributes, RolesClaim: e.ClaimMapping.RolesClaim,
		RequiredCapabilities: e.Capabilities.Required, DisplayName: e.DisplayName, PrincipalKind: e.PrincipalKind,
		GroupsClaim: e.ClaimMapping.GroupsClaim,
	}
	if j := bytes.TrimSpace(e.Keys.JWKS); len(j) > 0 && string(j) != "null" {
		ic.JWKS = e.Keys.JWKS
	}
	switch e.Audiences.Match {
	case "", "exact":
	case "athenz_subdomain":
		ic.AudienceSubdomains = true
	default:
		return nil, fmt.Errorf("registry: entry %s: unknown audiences.match %q", e.ID, e.Audiences.Match)
	}
	switch e.TenantBinding.Source {
	case "claim":
		if e.TenantBinding.Claim == "" {
			return nil, fmt.Errorf("registry: entry %s: tenant_binding claim without a claim name", e.ID)
		}
		ic.TenantClaim, ic.TenantClaimValue = e.TenantBinding.Claim, e.TenantBinding.ClaimValue
	case "issuer", "audience", "trust_domain", "":
	default:
		return nil, fmt.Errorf("registry: entry %s: unknown tenant_binding.source %q", e.ID, e.TenantBinding.Source)
	}
	if l := e.Assurance.Level; l != "" {
		ic.Assurance = l
	}
	if e.Provider != ProviderAthenz && e.Provider != ProviderSPIFFEJWT {
		ic.TokenTypes = e.TokenTypes // the rendered token types of a generic issuer are its configuration
	}
	if x := e.X509Trust; x != nil {
		if x.X509AuthoritiesPEM == "" {
			// a bundle endpoint is fetched by the dynamic source only; an admin entry must carry its authorities
			return nil, fmt.Errorf("registry: entry %s: x509_trust without x509_authorities_pem is not supported for an admin-managed entry", e.ID)
		}
		ic.X509BundlePEM = x.X509AuthoritiesPEM
	}
	i, err := buildIssuerWith(e.Tenant, ic, caps, true)
	if err != nil {
		return nil, fmt.Errorf("registry: entry %s: %w", e.ID, err)
	}
	i.Status, i.StatusReason = e.Status, e.StatusReason
	if e.ValidUntil != "" {
		if i.ValidUntil, err = time.Parse(time.RFC3339, e.ValidUntil); err != nil {
			return nil, fmt.Errorf("registry: entry %s: valid_until: %w", e.ID, err)
		}
	}
	if e.ValidFrom != "" {
		vf, err := time.Parse(time.RFC3339, e.ValidFrom)
		if err != nil {
			return nil, fmt.Errorf("registry: entry %s: valid_from: %w", e.ID, err)
		}
		if ca, err := time.Parse(time.RFC3339, e.CreatedAt); err != nil || vf.After(ca) {
			i.ValidFrom = vf
		}
	}
	return i, nil
}

// ---- Union --------------------------------------------------------------------------------------------------

// Overlay is a set of admin-managed entries to serve next to a base source (Union.SetOverlay).
type Overlay struct {
	// Entries: every admin entry not removed (active or disabled), each with its store version.
	Entries []OverlayEntry
	// FreshUntil: no entry of this overlay is live after this time (the last successful store refresh plus the
	// staleness bound). Zero: not bounded (tests only).
	FreshUntil time.Time
	// Version: the store's registry version the overlay was read at (informational).
	Version int64
}

// OverlayEntry is one admin entry of an Overlay.
type OverlayEntry struct {
	Issuer   *Issuer
	TenantID string // the entry's canonical tenant id
	Version  int64
}

// Collision reasons (UnionStats.Collisions): an admin entry the union does not serve.
const (
	// CollisionKeyOwned: the base (config / dynamic) source has, or lists without material, an entry for the
	// same (tenant, iss). The base wins for its own keys.
	CollisionKeyOwned = "key_owned"
	// CollisionTrustDomain: the entry's trust domain belongs to another tenant (in the base, or in another
	// tenant's admin entry: then neither is served).
	CollisionTrustDomain = "trust_domain"
	// CollisionDuplicate: two admin entries for one (tenant, iss) (only during a transition the store never
	// commits: at most one live row per (tenant, iss)); the newer version is served.
	CollisionDuplicate = "duplicate"
	// CollisionUnknownTenant: the base does not list the entry's tenant (offboarded, or not loaded yet; with
	// nothing loaded at all no admin entry is served).
	CollisionUnknownTenant = "unknown_tenant"
	// CollisionBaseIss: another tenant's base entry uses the entry's iss.
	CollisionBaseIss = "base_iss"
	// CollisionReservedIss: the iss is reserved to other tenants (the STS's hop-1 user issuers: a static
	// user_issuers entry or a user_issuer_policies entry names its tenants; SR-22-1 defence in depth).
	CollisionReservedIss = "reserved_iss"
)

// UnionStats are a Union's gauges and counters.
type UnionStats struct {
	Loaded   int // admin entries served (any status)
	Active   int // of which active (live status; valid_until / freshness not applied)
	Disabled int
	// Collisions: admin entries not served now, by reason (gauge).
	Collisions map[string]int
	// CollisionsTotal: distinct (entry, version, reason) collisions detected since start (counter).
	CollisionsTotal map[string]int64
	// FreshUntil of the current overlay.
	FreshUntil time.Time
	Version    int64
}

// OriginAdmin is Issuer.Origin of an admin-managed entry served by a Union.
const OriginAdmin = "admin_store"

// Union is a Source serving a base source (the static file or the dynamic registry) plus an overlay of
// admin-managed entries from the trust-registry store. The base always wins: an admin entry whose (tenant, iss)
// the base holds, whose iss another tenant's base entry uses, or whose trust domain the base registers to another
// tenant is not served, nor one whose tenant the base does not list (offboarded) or any while the base has loaded
// nothing (logged once, counted). A served admin entry is verifiable by iss only while its tenant has live base
// material, and never makes a tenant live. Without an overlay, Current returns the base snapshot itself.
//
// The merged snapshot is rebuilt only when the base snapshot or the overlay changes; between rebuilds, expiry
// (valid_until, the overlay's FreshUntil) is evaluated per lookup against Now.
type Union struct {
	base Source
	now  func() time.Time
	log  *slog.Logger

	ov    atomic.Pointer[Overlay]
	cache atomic.Pointer[unionCache]

	reserved atomic.Pointer[map[string][]string] // iss -> the only tenants whose admin entries may use it

	mu       sync.Mutex // serialises rebuilds and guards the collision bookkeeping
	seen     map[string]bool
	colTotal map[string]int64
}

type unionCache struct {
	base  *Registry
	ov    *Overlay
	reg   *Registry
	stats UnionStats
}

// NewUnion returns a Union over base (now nil: time.Now; log nil: discarded). It serves base unchanged until
// SetOverlay.
func NewUnion(base Source, now func() time.Time, log *slog.Logger) *Union {
	if now == nil {
		now = time.Now
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Union{base: base, now: now, log: log, seen: map[string]bool{}, colTotal: map[string]int64{}}
}

// SetReservedIssuers reserves each iss to the listed tenants: an admin entry of another tenant for it is not
// served (CollisionReservedIss). The STS reserves its hop-1 user issuers, which live outside the base registry, so
// the base-owned iss rule does not cover them.
func (u *Union) SetReservedIssuers(m map[string][]string) {
	cp := map[string][]string{}
	for k, v := range m {
		cp[k] = append([]string(nil), v...)
	}
	u.reserved.Store(&cp)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.cache.Store(nil)
	u.rebuild(u.base.Current(), u.ov.Load())
}

// SetOverlay replaces the admin entries (nil: none). The next Current serves them.
func (u *Union) SetOverlay(o *Overlay) {
	u.ov.Store(o)
	u.mu.Lock()
	defer u.mu.Unlock()
	u.rebuild(u.base.Current(), o) // collisions are logged now, not at the next lookup
}

// Current implements Source.
func (u *Union) Current() *Registry {
	base, ov := u.base.Current(), u.ov.Load()
	if ov == nil {
		return base
	}
	if c := u.cache.Load(); c != nil && c.base == base && c.ov == ov {
		return c.reg
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if c := u.cache.Load(); c != nil && c.base == base && c.ov == ov {
		return c.reg
	}
	return u.rebuild(base, ov).reg
}

// Stats returns the gauges of the current merged snapshot and the collision counters.
func (u *Union) Stats() UnionStats {
	u.Current()
	u.mu.Lock()
	defer u.mu.Unlock()
	var st UnionStats
	if c := u.cache.Load(); c != nil && c.ov == u.ov.Load() {
		st = c.stats
	}
	cols := map[string]int{}
	for k, v := range st.Collisions {
		cols[k] = v
	}
	st.Collisions = cols
	st.CollisionsTotal = map[string]int64{}
	for k, v := range u.colTotal {
		st.CollisionsTotal[k] = v
	}
	return st
}

// rebuild merges base and ov (u.mu held) and caches the result.
func (u *Union) rebuild(base *Registry, ov *Overlay) *unionCache {
	c := &unionCache{base: base, ov: ov, stats: UnionStats{Collisions: map[string]int{}}}
	if ov == nil {
		c.reg = base
		u.cache.Store(c)
		return c
	}
	r := &Registry{issuers: map[key]*Issuer{}, trustDomains: map[string]string{}, tenantIDs: map[string]string{}, now: u.now,
		unknown: map[key]bool{}, anchors: map[string][]*Issuer{}}
	// known: the tenants the base lists (with or without fetched material); baseIss: every iss the base uses
	known, baseIss := map[string]bool{}, map[string][]string{}
	if base != nil {
		for k, v := range base.issuers {
			r.issuers[k] = v
			known[k.tenant] = true
			baseIss[k.iss] = append(baseIss[k.iss], k.tenant)
			if v.Origin == "" { // the tenant's own config/dynamic material, never an external entry
				r.anchors[k.tenant] = append(r.anchors[k.tenant], v)
			}
		}
		for k, v := range base.trustDomains {
			r.trustDomains[k] = v
		}
		for k, v := range base.tenantIDs {
			r.tenantIDs[k] = v
		}
		for k, v := range base.unknown {
			r.unknown[k] = v
			known[k.tenant] = true
			baseIss[k.iss] = append(baseIss[k.iss], k.tenant)
		}
		r.unknownAll = base.unknownAll
		r.listed = base.listed
	}
	collide := func(e OverlayEntry, reason, detail string) {
		c.stats.Collisions[reason]++
		id := fmt.Sprintf("%s\x00%d\x00%s", e.Issuer.ID, e.Version, reason)
		if !u.seen[id] {
			u.seen[id] = true
			u.colTotal[reason]++
			u.log.Warn("trust-registry: admin entry not used (collision)", "reason", reason, "entry_id", e.Issuer.ID,
				"tenant", e.Issuer.Tenant, "iss", e.Issuer.Issuer, "version", e.Version, "detail", detail)
		}
	}
	// One entry per (tenant, iss): the newest version.
	byKey := map[key]OverlayEntry{}
	ents := append([]OverlayEntry(nil), ov.Entries...)
	sort.Slice(ents, func(a, b int) bool { return ents[a].Version < ents[b].Version })
	for _, e := range ents {
		if e.Issuer == nil {
			continue
		}
		k := key{e.Issuer.Tenant, e.Issuer.Issuer}
		if old, ok := byKey[k]; ok {
			collide(old, CollisionDuplicate, "superseded by entry "+e.Issuer.ID)
		}
		byKey[k] = e
	}
	// Trust domains claimed by admin entries of several tenants: none of them is served.
	tdTenants := map[string]map[string]bool{}
	for k, e := range byKey {
		if tdTenants[e.Issuer.TrustDomain] == nil {
			tdTenants[e.Issuer.TrustDomain] = map[string]bool{}
		}
		tdTenants[e.Issuer.TrustDomain][k.tenant] = true
	}
	keys := make([]key, 0, len(byKey))
	for k := range byKey {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(a, b int) bool {
		if keys[a].tenant != keys[b].tenant {
			return keys[a].tenant < keys[b].tenant
		}
		return keys[a].iss < keys[b].iss
	})
	for _, k := range keys {
		e := byKey[k]
		if base == nil || base.unknownAll {
			collide(e, CollisionUnknownTenant, "the base registry has not loaded its tenant list / discovery: no admin entry is served")
			continue
		}
		if !known[k.tenant] {
			collide(e, CollisionUnknownTenant, "the registry (tenant list / TenantDirectory) does not list tenant "+k.tenant)
			continue
		}
		if _, owned := r.issuers[k]; owned || base.unknown[k] {
			collide(e, CollisionKeyOwned, "the config/dynamic registry owns this (tenant, iss)")
			continue
		}
		if ts := baseIss[k.iss]; len(ts) > 0 {
			collide(e, CollisionBaseIss, "the config/dynamic registry uses this iss for tenant "+ts[0])
			continue
		}
		if rv := u.reserved.Load(); rv != nil {
			if ts, ok := (*rv)[k.iss]; ok && !slices.Contains(ts, k.tenant) {
				collide(e, CollisionReservedIss, "the STS reserves this iss to tenants "+strings.Join(ts, ","))
				continue
			}
		}
		td := e.Issuer.TrustDomain
		if owner, ok := r.trustDomains[td]; ok && owner != k.tenant {
			collide(e, CollisionTrustDomain, "trust domain "+td+" is registered to tenant "+owner)
			continue
		}
		if len(tdTenants[td]) > 1 {
			collide(e, CollisionTrustDomain, "trust domain "+td+" is claimed by admin entries of several tenants")
			continue
		}
		i := *e.Issuer // the freshness bound is the overlay's, not the entry's
		if !ov.FreshUntil.IsZero() && (i.ValidUntil.IsZero() || ov.FreshUntil.Before(i.ValidUntil)) {
			i.ValidUntil = ov.FreshUntil
		}
		// Verification by iss only, and only while the tenant has live base material (Registry.live): an admin
		// entry never enters the trust-domain index, never sets the tenant id and never makes its tenant live
		// (Tenants, IssuersForTrustDomain skip it), like an external entry.
		i.Origin = OriginAdmin
		r.issuers[k] = &i
		c.stats.Loaded++
		if i.Status == StatusDisabled {
			c.stats.Disabled++
		} else {
			c.stats.Active++
		}
	}
	c.stats.FreshUntil, c.stats.Version = ov.FreshUntil, ov.Version
	c.reg = r
	u.cache.Store(c)
	return c
}
