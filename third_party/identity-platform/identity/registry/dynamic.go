package registry

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"
)

// TenantRef is one entry of the platform's tenant list.
type TenantRef struct {
	Tenant string `json:"tenant"`
	// TrustDomain overrides the derived <tenant>.<TrustDomainSuffix> (a customer-owned trust domain
	// registered with the CLM).
	TrustDomain string `json:"trust_domain,omitempty"`
	// ID is the canonical tenant id (TenantDirectory Tenant.id, a UUID). Default: the interim TenantID(slug).
	ID string `json:"id,omitempty"`
	// Generation of the tenant's dynamic entries (default 0): their entry id is DynamicEntryID(tenant, iss,
	// generation). The STS (trust_registry mode publish) raises it in its shared state when the persistent store
	// tombstones the entry (the tenant was offboarded), so a re-onboarded tenant gets a new id, the same on
	// every replica: the store never reuses an id.
	Generation int64 `json:"generation,omitempty"`
}

// TenantList is the JSON document a tenant list source serves:
//
//	{"tenants":[{"tenant":"acme"},{"tenant":"beta","trust_domain":"beta.example.com"}]}
type TenantList struct {
	Tenants []TenantRef `json:"tenants"`
}

// TenantLister returns the tenants the platform has onboarded. It is the only input that decides which
// tenants exist: a tenant absent from the list is unknown, and verification for it fails closed.
type TenantLister interface {
	Tenants(ctx context.Context) ([]TenantRef, error)
}

// StaticTenants is a fixed list (tests, single-tenant deployments).
type StaticTenants []TenantRef

// Tenants implements TenantLister.
func (s StaticTenants) Tenants(context.Context) ([]TenantRef, error) {
	return append([]TenantRef(nil), s...), nil
}

// FileTenants reads a TenantList JSON file on every call (e.g. a mounted ConfigMap, which kubelet updates
// in place).
type FileTenants string

// Tenants implements TenantLister.
func (f FileTenants) Tenants(context.Context) ([]TenantRef, error) {
	b, err := os.ReadFile(string(f))
	if err != nil {
		return nil, fmt.Errorf("tenant list: %w", err)
	}
	return ParseTenantList(b)
}

// HTTPTenants GETs a TenantList document (HTTP 200 only, 1 MiB limit). The client carries the TLS
// configuration (server roots and, if the endpoint requires it, a client certificate).
type HTTPTenants struct {
	URL    string
	Client *http.Client
}

// Tenants implements TenantLister.
func (h HTTPTenants) Tenants(ctx context.Context) ([]TenantRef, error) {
	b, err := getDoc(ctx, h.Client, h.URL)
	if err != nil {
		return nil, fmt.Errorf("tenant list: %w", err)
	}
	return ParseTenantList(b)
}

// ParseTenantList parses and validates a TenantList document (unknown fields, invalid or duplicate
// tenants and invalid trust domains are errors: a half-understood list is not used).
func ParseTenantList(b []byte) ([]TenantRef, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var doc TenantList
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("tenant list: %w", err)
	}
	if doc.Tenants == nil {
		return nil, errors.New("tenant list: missing \"tenants\"")
	}
	seen := map[string]bool{}
	for _, t := range doc.Tenants {
		if !principal.ValidTenant(t.Tenant) {
			return nil, fmt.Errorf("tenant list: invalid tenant %q", t.Tenant)
		}
		if seen[t.Tenant] {
			return nil, fmt.Errorf("tenant list: duplicate tenant %q", t.Tenant)
		}
		seen[t.Tenant] = true
		if t.TrustDomain != "" && !tdRe.MatchString(t.TrustDomain) {
			return nil, fmt.Errorf("tenant list: tenant %q: invalid trust_domain %q", t.Tenant, t.TrustDomain)
		}
		if t.ID != "" && !uuidRe.MatchString(t.ID) {
			return nil, fmt.Errorf("tenant list: tenant %q: id %q is not a lower-case UUID", t.Tenant, t.ID)
		}
		if t.Generation < 0 {
			return nil, fmt.Errorf("tenant list: tenant %q: negative generation", t.Tenant)
		}
	}
	return doc.Tenants, nil
}

// DynamicConfig configures a Dynamic registry: one issuer template applied to every listed tenant
// (ADR-002 §4a: one shared ZTS per environment, a CA per tenant).
type DynamicConfig struct {
	Tenants TenantLister // required

	Provider string // provider adapter name (default "athenz")
	// DiscoveryURL: OIDC discovery document of the issuer (ZTS: <zts>/zts/v1/.well-known/openid-configuration).
	// Its "issuer" and "jwks_uri" are used unless Issuer/JWKSURI are set. Required unless both are set.
	DiscoveryURL string
	// Issuer pins the expected issuer; with DiscoveryURL, discovery must advertise exactly this value.
	Issuer string
	// JWKSURI overrides the discovery jwks_uri (https).
	JWKSURI string
	// JWKSQuery is appended to a discovered jwks_uri that lacks it (Athenz default "rfc=true": RFC curve
	// names from ZTS /oauth2/keys).
	JWKSQuery string
	// BundleURL: SPIFFE bundle endpoint template; "{trust_domain}" and "{tenant}" are substituted, e.g.
	// https://protocol.pki-dev.svc.cluster.local:9443/spiffe/bundle/{trust_domain} or
	// https://{tenant}-pki.dev.vertix.internal/spiffe/bundle. Required.
	BundleURL string
	// TrustDomainSuffix derives <tenant>.<suffix> when the list gives no trust domain (default
	// "vertix.internal", ADR-003).
	TrustDomainSuffix string
	// Audiences of each tenant's entry: the tenant slug, plus its Athenz sub-domains unless
	// ExactAudience is set.
	ExactAudience        bool
	RequiredCapabilities []string
	ClaimMapping         map[string]string

	Capabilities ProviderCapabilities // required
	// HTTPClient fetches discovery, bundles and an HTTPTenants list unless that has its own client.
	HTTPClient *http.Client
	// RefreshInterval between reloads when the last one succeeded (default 5m); RetryInterval after a
	// failed one (default 30s).
	RefreshInterval time.Duration
	RetryInterval   time.Duration
	// MaxStale: a tenant's entry is withdrawn once its tenant list, discovery or bundle data has not been
	// refreshed successfully for this long (default 1h). Failures in between keep the last good data.
	MaxStale time.Duration
	Now      func() time.Time
	Logger   *slog.Logger
}

// Dynamic is a registry Source that rebuilds its snapshot from the tenant list, the issuer's discovery
// document and each tenant's SPIFFE bundle. Unknown tenants have no entry and fail closed; data that
// could not be refreshed is used for at most MaxStale.
type Dynamic struct {
	cfg DynamicConfig
	cur atomic.Pointer[Registry]

	mu      sync.Mutex // serialises reloads
	tenants []TenantRef
	listAt  time.Time
	issuer  string
	jwksURI string
	discAt  time.Time
	bundles map[string]bundleState // by trust domain
	// noBundle: listed tenants whose bundle endpoint answered HTTP 404 (the CLM publishes no bundle for the
	// trust domain, e.g. a leftover test tenant), by tenant. Not a reload failure: logged once per transition,
	// counted in noBundleN, retried fast only during the onboarding grace (bundleGraceActive).
	noBundle  map[string]noBundleState
	noBundleN atomic.Int64
	lastErr   error
	lastLoad  time.Time
	// retrySoon: the last reload wants Run to come back after RetryInterval (a failure, or a 404 still in its
	// onboarding grace).
	retrySoon bool
	// retry: a Reload called from outside Run that failed, or saw a 404 bundle in its onboarding grace (e.g.
	// right after a tenant is onboarded, before the CLM has registered its trust domain), asks Run to retry
	// after RetryInterval instead of sleeping out the
	// RefreshInterval it chose after its own last (successful) reload.
	retry chan struct{}
	subs  []func(*Registry)
}

// Subscribe calls fn with every snapshot Reload publishes, synchronously and in order (under the reload
// lock). fn must not call Reload.
func (d *Dynamic) Subscribe(fn func(*Registry)) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.subs = append(d.subs, fn)
}

type bundleState struct {
	pem string
	n   int
	at  time.Time
}

// noBundleState is one tenant's "no bundle published" episode: since the first 404 of the episode.
type noBundleState struct {
	td    string
	since time.Time
}

// errNoBundle marks a bundle endpoint answering HTTP 404: the CLM has no bundle for the trust domain.
var errNoBundle = errors.New("no bundle published")

// httpStatusError is a non-200 answer from getDoc.
type httpStatusError struct {
	url  string
	code int
}

func (e *httpStatusError) Error() string { return fmt.Sprintf("GET %s: HTTP %d", e.url, e.code) }

// TrustRefreshMargin: the persistent trust registry rewrites a dynamic entry whose only change is a later
// valid_until only once the stored valid_until is within this margin (trustevents.RefreshMargin, i16).
const TrustRefreshMargin = 15 * time.Minute

// ReceiverReconcileInterval: the longest interval at which a trust-registry receiver reconciles with
// changed_since (trust-registry-events.md §6.5 rule 5).
const ReceiverReconcileInterval = 5 * time.Minute

// CheckRefreshTiming refuses a refresh interval that, with the receivers' reconcile interval, does not fit in
// TrustRefreshMargin: the stored valid_until is rewritten at the first refresh inside the margin (up to one
// refresh interval late) and a polling receiver learns it up to one reconcile interval later, so both together
// must stay under the margin or a receiver can fail closed before the rewrite reaches it. The STS checks it at
// config load (cmd/sts Config.validate), where the dynamic registry feeds the trust registry; NewDynamic does
// not (other embedders, and tests, run without a trust registry).
func CheckRefreshTiming(refresh time.Duration) error {
	if refresh+ReceiverReconcileInterval >= TrustRefreshMargin {
		return fmt.Errorf("registry: refresh_interval %v plus the receiver reconcile interval %v must be under the trust-registry refresh margin %v (use a refresh_interval under %v)",
			refresh, ReceiverReconcileInterval, TrustRefreshMargin, TrustRefreshMargin-ReceiverReconcileInterval)
	}
	return nil
}

// NewDynamic validates cfg. The registry is empty (every lookup fails) until the first Reload.
func NewDynamic(cfg DynamicConfig) (*Dynamic, error) {
	if cfg.Tenants == nil {
		return nil, errors.New("registry: dynamic source requires a tenant list")
	}
	if cfg.Provider == "" {
		cfg.Provider = "athenz"
	}
	if _, ok := cfg.Capabilities[cfg.Provider]; !ok {
		return nil, fmt.Errorf("registry: unknown provider %q", cfg.Provider)
	}
	// The template is platform configuration for our own per-environment issuer. A customer IdP (external
	// provider) is registered per tenant with a principal_kind and an approved change_control, never through a
	// template.
	if !OwnProvider(cfg.Provider) {
		return nil, fmt.Errorf("registry: dynamic source provider %q is not one of our own issuers (athenz, spiffe-jwt)", cfg.Provider)
	}
	if cfg.DiscoveryURL == "" && (cfg.Issuer == "" || cfg.JWKSURI == "") {
		return nil, errors.New("registry: dynamic source needs discovery_url, or both issuer and jwks_uri")
	}
	for name, u := range map[string]string{"discovery_url": cfg.DiscoveryURL, "jwks_uri": cfg.JWKSURI} {
		if u != "" && !isHTTPS(u) {
			return nil, fmt.Errorf("registry: %s must be an absolute https URL: %q", name, u)
		}
	}
	if !strings.Contains(cfg.BundleURL, "{trust_domain}") && !strings.Contains(cfg.BundleURL, "{tenant}") {
		return nil, errors.New("registry: bundle_url must contain {trust_domain} or {tenant}")
	}
	if !isHTTPS(strings.NewReplacer("{trust_domain}", "x", "{tenant}", "x").Replace(cfg.BundleURL)) {
		return nil, fmt.Errorf("registry: bundle_url must be an absolute https URL: %q", cfg.BundleURL)
	}
	if cfg.Provider == "athenz" && cfg.JWKSQuery == "" {
		cfg.JWKSQuery = "rfc=true"
	}
	if cfg.TrustDomainSuffix == "" {
		cfg.TrustDomainSuffix = "vertix.internal"
	}
	if cfg.HTTPClient == nil {
		cfg.HTTPClient = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.RefreshInterval <= 0 {
		cfg.RefreshInterval = 5 * time.Minute
	}
	if cfg.RetryInterval <= 0 {
		cfg.RetryInterval = 30 * time.Second
	}
	if cfg.MaxStale <= 0 {
		cfg.MaxStale = time.Hour
	}
	if cfg.MaxStale < cfg.RefreshInterval {
		return nil, errors.New("registry: max_stale must be at least the refresh interval")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.Logger == nil {
		cfg.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	// Validate the issuer template once so a misconfiguration fails at start, not per tenant.
	for _, c := range cfg.RequiredCapabilities {
		if _, err := adapter.ParseCapability(c); err != nil {
			return nil, fmt.Errorf("registry: %w", err)
		}
	}
	var req []adapter.Capability
	for _, c := range cfg.RequiredCapabilities {
		req = append(req, adapter.Capability(c))
	}
	if err := adapter.Require(cfg.Capabilities[cfg.Provider], req); err != nil {
		return nil, fmt.Errorf("registry: provider %q: %w", cfg.Provider, err)
	}
	for c, a := range cfg.ClaimMapping {
		if c == "" || a == "" {
			return nil, errors.New("registry: claim_mapping entries must be non-empty")
		}
	}
	d := &Dynamic{cfg: cfg, bundles: map[string]bundleState{}, noBundle: map[string]noBundleState{}, retry: make(chan struct{}, 1)}
	d.cur.Store(&Registry{issuers: map[key]*Issuer{}, trustDomains: map[string]string{}, tenantIDs: map[string]string{}, now: cfg.Now,
		unknownAll: true})
	return d, nil
}

func isHTTPS(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Host != ""
}

// Current implements Source.
func (d *Dynamic) Current() *Registry { return d.cur.Load() }

// Status reports the last reload.
type Status struct {
	LastReload time.Time
	Tenants    []string // tenants with a live entry now
	// NoBundle: listed tenants whose bundle endpoint answered HTTP 404 on the last reload (sorted). They are
	// not in Err.
	NoBundle []string
	Err      error // nil when the last reload refreshed everything (a 404 bundle is not a failure)
}

// Status returns the state after the last reload.
func (d *Dynamic) Status() Status {
	d.mu.Lock()
	defer d.mu.Unlock()
	nb := make([]string, 0, len(d.noBundle))
	for t := range d.noBundle {
		nb = append(nb, t)
	}
	sort.Strings(nb)
	return Status{LastReload: d.lastLoad, Tenants: d.Current().Tenants(), NoBundle: nb, Err: d.lastErr}
}

// NoBundleTenants is the number of listed tenants whose bundle endpoint answered HTTP 404 on the last reload.
// It does not wait for a reload in progress (for /metrics).
func (d *Dynamic) NoBundleTenants() int { return int(d.noBundleN.Load()) }

// bundleGraceActive: a 404 episode younger than one RefreshInterval (a tenant just onboarded whose trust domain
// the CLM has not registered yet) is retried at RetryInterval; an older one (a tenant that has no bundle, e.g. a
// leftover test tenant) only at the regular refresh.
func (d *Dynamic) bundleGraceActive(now time.Time) bool {
	for _, nb := range d.noBundle {
		if now.Sub(nb.since) < d.cfg.RefreshInterval {
			return true
		}
	}
	return false
}

// Reload refreshes the tenant list, discovery and every listed tenant's bundle, then publishes a new
// snapshot. It always publishes the best snapshot it can (failed parts keep their last good data within
// MaxStale) and returns every failure joined.
//
// A bundle endpoint answering HTTP 404 is not a failure but the state "tenant has no bundle": nothing is
// published for that trust domain that was not published before. A tenant never fetched stays without an
// entry (unknown, fail closed, as for any fetch error); a tenant whose bundle was fetched before keeps that
// last good bundle until MaxStale, then is published source_stale, exactly as for any other fetch error (a
// 404 is not authoritative absence, docs/sts.md C27). The state is logged once per transition and counted
// (NoBundleTenants); it asks for a fast retry only during its onboarding grace (bundleGraceActive).
func (d *Dynamic) Reload(ctx context.Context) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	var errs []error
	now := d.cfg.Now()

	if list, err := d.cfg.Tenants.Tenants(ctx); err != nil {
		errs = append(errs, err)
	} else {
		d.tenants, d.listAt = list, now
	}
	if d.cfg.DiscoveryURL == "" {
		d.issuer, d.jwksURI, d.discAt = d.cfg.Issuer, d.cfg.JWKSURI, now
	} else if iss, jw, err := d.discover(ctx); err != nil {
		errs = append(errs, err)
	} else {
		d.issuer, d.jwksURI, d.discAt = iss, jw, now
	}

	// Fetch bundles for the listed tenants; forget bundles of tenants no longer listed.
	want, listed := map[string]bool{}, map[string]bool{}
	for _, t := range d.tenants {
		td := d.trustDomain(t)
		want[td], listed[t.Tenant] = true, true
		pemStr, n, err := d.fetchBundle(ctx, t.Tenant, td)
		if errors.Is(err, errNoBundle) {
			if _, ok := d.noBundle[t.Tenant]; !ok {
				_, kept := d.bundles[td]
				d.noBundle[t.Tenant] = noBundleState{td: td, since: now}
				d.cfg.Logger.Warn("registry: tenant has no bundle (HTTP 404); none trusted for its trust domain",
					"tenant", t.Tenant, "trust_domain", td, "last_good_kept_until_max_stale", kept)
			}
			continue
		}
		if nb, ok := d.noBundle[t.Tenant]; ok && (err == nil || nb.td != td) {
			delete(d.noBundle, t.Tenant)
			if err == nil {
				d.cfg.Logger.Info("registry: tenant bundle published again", "tenant", t.Tenant, "trust_domain", td)
			}
		}
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %q: %w", t.Tenant, err))
			continue
		}
		d.bundles[td] = bundleState{pem: pemStr, n: n, at: now}
	}
	for td := range d.bundles {
		if !want[td] {
			delete(d.bundles, td)
		}
	}
	for tn := range d.noBundle {
		if !listed[tn] {
			delete(d.noBundle, tn)
		}
	}
	d.noBundleN.Store(int64(len(d.noBundle)))

	reg, berrs := d.build(now)
	errs = append(errs, berrs...)
	d.cur.Store(reg)
	// Subscribers (the trust-event tracker) see every published snapshot at once, in order, on the replica
	// that built it: the revocation fast lane starts here.
	for _, fn := range d.subs {
		fn(reg)
	}
	d.lastLoad, d.lastErr = now, errors.Join(errs...)
	d.retrySoon = d.lastErr != nil || d.bundleGraceActive(now)
	if d.retrySoon {
		select {
		case d.retry <- struct{}{}:
		default:
		}
	}
	if d.lastErr != nil {
		d.cfg.Logger.Warn("registry: reload incomplete; failed parts keep their last good data until max_stale",
			"error", d.lastErr, "tenants", reg.Tenants())
	} else {
		d.cfg.Logger.Info("registry: reloaded", "tenants", reg.Tenants())
	}
	return d.lastErr
}

// Run reloads until ctx is done: every RefreshInterval, or RetryInterval after a failed reload (or one that
// saw a 404 bundle still in its onboarding grace). It loads immediately unless Reload has already run (then
// it waits for the next interval).
func (d *Dynamic) Run(ctx context.Context) {
	d.mu.Lock()
	loaded, failed := !d.lastLoad.IsZero(), d.retrySoon
	d.mu.Unlock()
	for {
		if !loaded {
			_ = d.Reload(ctx)
			d.mu.Lock()
			failed = d.retrySoon
			d.mu.Unlock()
			select { // Run's own failure is already reflected in failed
			case <-d.retry:
			default:
			}
		}
		loaded = false
		wait := d.cfg.RefreshInterval
		if failed {
			wait = d.cfg.RetryInterval
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-t.C:
		case <-d.retry: // an outside Reload failed: retry after RetryInterval
			t.Stop()
			loaded, failed = true, true
		}
	}
}

func (d *Dynamic) trustDomain(t TenantRef) string {
	if t.TrustDomain != "" {
		return t.TrustDomain
	}
	return principal.TrustDomainFor(t.Tenant, d.cfg.TrustDomainSuffix)
}

// build assembles a snapshot. A tenant is included only with a list entry, discovery data and a bundle,
// each refreshed within MaxStale; its entry expires when the oldest of the three reaches MaxStale.
func (d *Dynamic) build(now time.Time) (*Registry, []error) {
	r := &Registry{issuers: map[key]*Issuer{}, trustDomains: map[string]string{}, tenantIDs: map[string]string{}, now: d.cfg.Now,
		unknown: map[key]bool{}}
	var errs []error
	fresh := func(at time.Time) bool { return !at.IsZero() && now.Sub(at) < d.cfg.MaxStale }
	// Stale material withdraws trust but keeps the entry, published disabled with status_reason source_stale,
	// so receivers get issuer-updated (not issuer-removed) and the entry id survives until the material
	// returns (trust-registry-events.md §9). Only an entry whose tenant left the list, or whose material was
	// never obtained, is absent. Material never obtained is also recorded as unknown (Registry.UnknownTenants):
	// absent here (fail closed), but not a removal of the tenant, which only the tenant list decides.
	stale := false
	if d.listAt.IsZero() || d.discAt.IsZero() {
		r.unknownAll = true
		return r, []error{errors.New("tenant list or issuer discovery never loaded: no tenants trusted")}
	}
	if !fresh(d.listAt) {
		errs = append(errs, errors.New("tenant list is stale: no tenants trusted"))
		stale = true
	}
	if !fresh(d.discAt) {
		errs = append(errs, errors.New("issuer discovery is stale: no tenants trusted"))
		stale = true
	}
	// A trust domain claimed by two tenants trusts neither.
	owners := map[string][]string{}
	r.listed = make(map[string]bool, len(d.tenants))
	for _, t := range d.tenants {
		td := d.trustDomain(t)
		owners[td] = append(owners[td], t.Tenant)
		r.listed[t.Tenant] = true
	}
	for _, t := range d.tenants {
		td := d.trustDomain(t)
		if len(owners[td]) > 1 {
			errs = append(errs, fmt.Errorf("trust domain %q listed for tenants %v: none trusted", td, owners[td]))
			continue
		}
		b, ok := d.bundles[td]
		if !ok {
			r.unknown[key{t.Tenant, d.issuer}] = true // never fetched (fetch error reported, or 404 no bundle): unknown
			continue
		}
		aud := []string{t.Tenant}
		ic := IssuerConfig{
			Issuer: d.issuer, Provider: d.cfg.Provider, JWKSURI: d.jwksURI, Audiences: aud,
			X509BundlePEM: b.pem, SPIFFETrustDomain: td, ClaimMapping: d.cfg.ClaimMapping,
			RequiredCapabilities: d.cfg.RequiredCapabilities, AudienceSubdomains: !d.cfg.ExactAudience,
		}
		if t.Generation > 0 {
			ic.ID = DynamicEntryID(t.Tenant, d.issuer, t.Generation)
		}
		iss, err := buildIssuer(t.Tenant, ic, d.cfg.Capabilities)
		if err != nil {
			errs = append(errs, fmt.Errorf("tenant %q: %w", t.Tenant, err))
			continue
		}
		oldest := d.listAt
		for _, at := range []time.Time{d.discAt, b.at} {
			if at.Before(oldest) {
				oldest = at
			}
		}
		iss.ValidUntil = oldest.Add(d.cfg.MaxStale)
		iss.bundleURL = d.bundleURL(t.Tenant, td)
		if stale || !fresh(b.at) {
			iss.Status, iss.StatusReason = StatusDisabled, "source_stale"
		}
		r.issuers[key{t.Tenant, iss.Issuer}] = iss
		r.trustDomains[td] = t.Tenant
		if t.ID != "" {
			r.tenantIDs[t.Tenant] = t.ID
		}
	}
	return r, errs
}

func (d *Dynamic) discover(ctx context.Context) (string, string, error) {
	b, err := getDoc(ctx, d.cfg.HTTPClient, d.cfg.DiscoveryURL)
	if err != nil {
		return "", "", fmt.Errorf("discovery: %w", err)
	}
	var doc struct {
		Issuer  string `json:"issuer"`
		JWKSURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return "", "", fmt.Errorf("discovery: %w", err)
	}
	if doc.Issuer == "" {
		return "", "", errors.New("discovery: no issuer")
	}
	if d.cfg.Issuer != "" && doc.Issuer != d.cfg.Issuer {
		return "", "", fmt.Errorf("discovery: issuer %q is not the configured %q", doc.Issuer, d.cfg.Issuer)
	}
	jw := d.cfg.JWKSURI
	if jw == "" {
		if !isHTTPS(doc.JWKSURI) {
			return "", "", fmt.Errorf("discovery: jwks_uri must be an absolute https URL: %q", doc.JWKSURI)
		}
		jw = withQuery(doc.JWKSURI, d.cfg.JWKSQuery)
	}
	return doc.Issuer, jw, nil
}

// withQuery adds q ("k=v&...") to u for every key u does not already carry.
func withQuery(u, q string) string {
	if q == "" {
		return u
	}
	pu, err := url.Parse(u)
	if err != nil {
		return u
	}
	add, err := url.ParseQuery(q)
	if err != nil {
		return u
	}
	have := pu.Query()
	for k, vs := range add {
		if _, ok := have[k]; !ok {
			have[k] = vs
		}
	}
	pu.RawQuery = have.Encode()
	return pu.String()
}

// fetchBundle GETs the tenant's SPIFFE bundle (JWKS, keys with use "x509-svid" and one x5c each) and
// returns its X.509 authorities as PEM.
func (d *Dynamic) bundleURL(tenant, td string) string {
	return strings.NewReplacer("{trust_domain}", url.PathEscape(td), "{tenant}", url.PathEscape(tenant)).Replace(d.cfg.BundleURL)
}

func (d *Dynamic) fetchBundle(ctx context.Context, tenant, td string) (string, int, error) {
	u := d.bundleURL(tenant, td)
	b, err := getDoc(ctx, d.cfg.HTTPClient, u)
	if err != nil {
		var se *httpStatusError
		if errors.As(err, &se) && se.code == http.StatusNotFound {
			return "", 0, fmt.Errorf("bundle: %w: %w", errNoBundle, err)
		}
		return "", 0, fmt.Errorf("bundle: %w", err)
	}
	certs, err := ParseSPIFFEBundle(b)
	if err != nil {
		return "", 0, fmt.Errorf("bundle %s: %w", td, err)
	}
	var buf bytes.Buffer
	for _, c := range certs {
		_ = pem.Encode(&buf, &pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})
	}
	return buf.String(), len(certs), nil
}

// ParseSPIFFEBundle returns the X.509 authorities of a SPIFFE bundle document (SPIFFE Trust Domain and
// Bundle spec: JWKS whose "x509-svid" keys carry exactly one x5c certificate). Other key uses (e.g.
// "jwt-svid") are ignored; an x509-svid key with zero or several certificates is an error.
func ParseSPIFFEBundle(b []byte) ([]*x509.Certificate, error) {
	var doc struct {
		Keys []struct {
			Use string   `json:"use"`
			X5C []string `json:"x5c"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(b, &doc); err != nil {
		return nil, err
	}
	var out []*x509.Certificate
	for _, k := range doc.Keys {
		if k.Use != "x509-svid" {
			continue
		}
		if len(k.X5C) != 1 {
			return nil, errors.New("x509-svid key must carry exactly one certificate")
		}
		der, err := decodeStdBase64(k.X5C[0])
		if err != nil {
			return nil, fmt.Errorf("x5c: %w", err)
		}
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, fmt.Errorf("x5c: %w", err)
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("no x509-svid authorities")
	}
	sort.SliceStable(out, func(a, b int) bool { return out[a].NotBefore.Before(out[b].NotBefore) })
	return out, nil
}

func getDoc(ctx context.Context, client *http.Client, u string) ([]byte, error) {
	if client == nil {
		client = &http.Client{Timeout: 10 * time.Second}
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, &httpStatusError{url: u, code: resp.StatusCode}
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20+1))
	if err != nil {
		return nil, err
	}
	if len(b) > 1<<20 {
		return nil, fmt.Errorf("GET %s: document too large", u)
	}
	return b, nil
}

func decodeStdBase64(s string) ([]byte, error) { return base64.StdEncoding.DecodeString(s) }
