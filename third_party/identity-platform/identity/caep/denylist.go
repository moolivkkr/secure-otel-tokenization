package caep

import (
	"crypto/x509"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Credential is what a verifier knows about an authenticated caller, for Denylist matching.
type Credential struct {
	Tenant     string
	SPIFFEID   string
	InstanceID string
	SessionID  string              // SSO sid (session certificate serial), when the token carried one
	Chain      []*x509.Certificate // presented client chain, leaf first (may be empty)
	// IssuedAt: when the credential being checked was issued (a JWT's iat, an X.509 certificate's NotBefore;
	// LeafIssuedAt). Zero means unknown: a re-enable cut-off entry (AddCutoff) then refuses it (fail closed).
	IssuedAt time.Time
	// TenantID: the authenticated tenant's canonical TenantDirectory id, set only when the verifier's tenant list
	// carries one explicitly (registry.Registry.CanonicalTenantID; never the interim TenantID(slug)). A deny-cache
	// tenant entry with a tenant_id matches by it when set, else by Tenant (ssf-profile §9, document version 3).
	TenantID string
}

// LeafIssuedAt is the issued-at of a presented certificate chain: the leaf's NotBefore (zero without a leaf).
func LeafIssuedAt(chain []*x509.Certificate) time.Time {
	if len(chain) == 0 || chain[0] == nil {
		return time.Time{}
	}
	return chain[0].NotBefore
}

// ReasonReenableCutoff is the reason Denied reports for a re-enable cut-off entry (AddCutoff).
const ReasonReenableCutoff = "reenable-cutoff"

type denyEntry struct {
	tenant, application, instance, device, session string
	serial                                         string
	issuer                                         dnWant // x509_issuer as sent + its key (key "": serial alone)
	// ca-distrusted: a chain through the CA (its certificate by serial + subject, or a certificate it issued)
	caSerial  string
	caSubject dnWant
	// trust-domain-removed: every SPIFFE ID in the trust domain
	trustDomain string
	// notBefore (re-enable cut-off, AddCutoff): the entry refuses only credentials issued before it, and
	// credentials whose issued-at is unknown
	notBefore time.Time
	// tenantWide (deny-cache tenant entry, §9 version 3): every credential of the tenant; tenantID (optional) is its
	// canonical id, matched against Credential.TenantID when both are set, else the slug is matched
	tenantWide bool
	tenantID   string
	until      time.Time
	reason     string
}

// Denylist holds the effects of received CAEP events: credentials matching a revoked subject are refused
// until the entry expires (TTL; set it to at least the longest credential lifetime it guards, e.g. the 24 h
// workload certificate cap). It is how a verifier "drops" principals it would otherwise keep accepting
// until a cache (OCSP, JWKS) or the credential itself expires.
type Denylist struct {
	ttl time.Duration
	max int // 0: unbounded (NewUnboundedDenylist)
	now func() time.Time
	log *slog.Logger

	mu      sync.RWMutex
	entries []denyEntry
	// index: entry positions by their most selective member, so Denied looks at the few entries that can match
	// a credential instead of scanning the list (N16: the STS's own list is unbounded). ca-distrusted and
	// trust-domain-removed entries name no member but their tenant: they are indexed by tenant (C27: kept while
	// the CA / domain stays distrusted, so a credential examines only its own tenant's, at most the STS's
	// per-tenant trust-pin quota). Only tenant-wide entries (they may match by canonical id) are in scan.
	index   map[string][]int
	scan    []int
	evicted atomic.Uint64
}

// indexKey is an entry's index key ("" = not indexable: scan). Order: application, instance, session,
// serial, device; every one of them must match for the entry to match (conjunction), so any one is a sound key.
func (e *denyEntry) indexKey() string {
	switch {
	case e.application != "":
		return "a\x00" + e.tenant + "\x00" + e.application
	case e.instance != "":
		return "i\x00" + e.tenant + "\x00" + e.instance
	case e.session != "":
		return "s\x00" + e.tenant + "\x00" + NormalizeSerial(e.session)
	case e.serial != "":
		return "n\x00" + e.tenant + "\x00" + e.serial
	case e.device != "":
		return "d\x00" + e.tenant + "\x00" + e.device
	case !e.tenantWide && (e.caSerial != "" || e.trustDomain != ""):
		// every non-tenant-wide entry requires e.tenant == c.Tenant (matchesWith), so the tenant is a sound key
		return "t\x00" + e.tenant
	}
	return ""
}

// candidateKeys are the index keys an entry matching c can have.
func candidateKeys(c Credential) []string {
	keys := make([]string, 0, 5+len(c.Chain))
	keys = append(keys, "t\x00"+c.Tenant)
	if c.SPIFFEID != "" {
		keys = append(keys, "a\x00"+c.Tenant+"\x00"+c.SPIFFEID)
	}
	if c.InstanceID != "" {
		keys = append(keys, "i\x00"+c.Tenant+"\x00"+c.InstanceID)
		// ADR-003: a device entry matches every instance "<device>-<suffix>": each prefix before a "-"
		for i := 0; i < len(c.InstanceID); i++ {
			if c.InstanceID[i] == '-' && i > 0 {
				keys = append(keys, "d\x00"+c.Tenant+"\x00"+c.InstanceID[:i])
			}
		}
	}
	if c.SessionID != "" {
		keys = append(keys, "s\x00"+c.Tenant+"\x00"+NormalizeSerial(c.SessionID))
	}
	for _, cert := range c.Chain {
		if cert != nil && cert.SerialNumber != nil {
			keys = append(keys, "n\x00"+c.Tenant+"\x00"+SerialHex(cert.SerialNumber))
		}
	}
	return keys
}

// addLocked appends e and indexes it.
func (d *Denylist) addLocked(e denyEntry) {
	d.entries = append(d.entries, e)
	d.indexLocked(len(d.entries) - 1)
}

func (d *Denylist) indexLocked(i int) {
	if d.index == nil {
		d.index = map[string][]int{}
	}
	if k := d.entries[i].indexKey(); k != "" {
		d.index[k] = append(d.index[k], i)
	} else {
		d.scan = append(d.scan, i)
	}
}

// reindexLocked rebuilds the index after the entries slice was rewritten (prune, eviction).
func (d *Denylist) reindexLocked() {
	d.index, d.scan = make(map[string][]int, len(d.entries)), nil
	for i := range d.entries {
		d.indexLocked(i)
	}
}

// DefaultDenylistMax is NewDenylist's default capacity.
const DefaultDenylistMax = 100000

// NewDenylist returns a Denylist for RECEIVED signals (ttl default 24h; at most max entries, default
// DefaultDenylistMax). When full, Apply evicts the oldest signal entries (each has a TTL); a re-enable
// cut-off (AddCutoff, no TTL of its own) is never evicted, even if that keeps the list above max. Every
// eviction is counted (Evicted) and logged: an evicted revocation is no longer enforced.
func NewDenylist(ttl time.Duration, max int, log *slog.Logger, now func() time.Time) *Denylist {
	if max <= 0 {
		max = DefaultDenylistMax
	}
	d := NewUnboundedDenylist(ttl, log, now)
	d.max = max
	return d
}

// NewUnboundedDenylist returns a Denylist with no capacity: nothing is ever evicted (entries leave only by
// expiring). It is for a list rebuilt from an authoritative store (the STS's own revocations, principal
// disables, re-enable cut-offs, and the CLM ca-distrusted / trust-domain-removed entries, which the store keeps
// until the bundle / trust registry shows the CA or domain trusted again: C27, sts/trustpin.go), where
// dropping an entry would re-admit a revoked credential (fail open). The ttl applies only to Apply; a list
// rebuilt from a store uses each row's own expiry (ApplyUntil).
// Apply does not prune expired entries from it either (Denied skips them; such a list is rebuilt, not grown).
func NewUnboundedDenylist(ttl time.Duration, log *slog.Logger, now func() time.Time) *Denylist {
	if ttl <= 0 {
		ttl = 24 * time.Hour
	}
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	return &Denylist{ttl: ttl, now: now, log: log}
}

// Evicted is the number of entries dropped because the list was full (always 0 for an unbounded list).
func (d *Denylist) Evicted() uint64 { return d.evicted.Load() }

// Len returns the number of live entries.
func (d *Denylist) Len() int {
	d.mu.RLock()
	defer d.mu.RUnlock()
	return len(d.entries)
}

// Apply records the effect of a verified SET for the list's TTL. It returns false when the SET has no effect
// here (unsupported event, unknown subject members, a subject that would match a whole tenant, a non-revoking
// change) or when a full list had to evict the new entry itself (every older entry is pinned).
func (d *Denylist) Apply(s *SET) bool {
	return d.ApplyUntil(s, d.now().Add(d.ttl))
}

// ApplyUntil is Apply with an explicit expiry instead of the list's TTL: a list rebuilt from a store enforces
// each row until the row's own stored expiry (a principal disable: never), not until "load time + TTL" (N16:
// a replica keeping its last list through a long store outage must not let a disable lapse in memory).
// An until at or before now has no effect (false).
func (d *Denylist) ApplyUntil(s *SET, until time.Time) bool {
	e, ok := d.entryFor(s)
	if !ok {
		return false
	}
	now := d.now()
	if !now.Before(until) {
		return false
	}
	e.until = until
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.max > 0 {
		live := d.entries[:0]
		for _, x := range d.entries {
			if now.Before(x.until) {
				live = append(live, x)
			}
		}
		pruned := len(live) != len(d.entries)
		clear(d.entries[len(live):])
		d.entries = live
		if pruned {
			d.reindexLocked()
		}
	}
	d.addLocked(e)
	if d.evictLocked() {
		d.log.Warn("caep: SET not enforced: the denylist is full of pinned entries", "jti", s.JTI, "max", d.max)
		return false
	}
	d.log.Info("caep: credential denied by signal", "event", e.reason, "tenant", e.tenant, "application", e.application,
		"instance", e.instance, "device", e.device, "session", e.session, "serial", e.serial)
	return true
}

// entryFor validates a SET and returns the entry it would add (until unset).
func (d *Denylist) entryFor(s *SET) (denyEntry, bool) {
	sub := s.SubID
	if sub.Format != FormatComplex || sub.TenantID() == "" {
		d.log.Info("caep: SET ignored: subject is not complex with a tenant", "jti", s.JTI)
		return denyEntry{}, false
	}
	if sub.User != nil {
		// SSO users are identified by (iss, sub); the verifiers here key principals by SPIFFE ID, so a
		// user-only subject cannot be matched safely. Session members are honoured instead.
		if sub.Session == nil && sub.Application == nil {
			d.log.Info("caep: SET ignored: user subjects without a session are not matched here", "jti", s.JTI)
			return denyEntry{}, false
		}
	}
	e := denyEntry{tenant: sub.TenantID(), application: memberValue(sub.Application), instance: memberValue(sub.Instance),
		device: memberValue(sub.Device), session: memberValue(sub.Session), reason: s.EventType()}
	for _, m := range []*SubjectID{sub.Application, sub.Instance, sub.Device, sub.Session} {
		if m != nil && memberValue(m) == "" {
			d.log.Info("caep: SET ignored: unsupported subject member format", "jti", s.JTI)
			return denyEntry{}, false
		}
	}
	switch s.EventType() {
	case EventSessionRevoked, EventAccountDisabled:
		// account-disabled refuses every instance of the named principal (application) like a revocation
	case EventCredentialChange:
		ch := s.ClaimString("change_type")
		if ch != "revoke" && ch != "delete" {
			return denyEntry{}, false
		}
		// The serial names the changed certificate. With a device member it is the DEVICE certificate, which a
		// workload never presents: the device member (instance id prefix) is what matches then.
		if s.ClaimString("credential_type") == "x509" && sub.Device == nil {
			if sn := s.ClaimString("x509_serial"); sn != "" {
				// x509-dn-normalization-v1: the issuer is kept as sent and as its comparison key (x509ref.go)
				e.serial, e.issuer = NormalizeSerial(sn), newDNWant(s.ClaimString("x509_issuer"))
			}
		}
	case EventCADistrusted:
		sn := s.ClaimString("x509_serial")
		e.caSubject = newDNWant(s.ClaimString("ca_subject")) // as sent + x509-dn-normalization-v1 key
		if e.caSubject.key == "" && e.caSubject.sent != "" {
			// SR-Z33DN-4: a ca_subject of only separators/whitespace names no CA; refused, never a wildcard
			d.log.Warn("caep: ca-distrusted SET ignored: ca_subject normalizes to an empty DN", "jti", s.JTI, "tenant", e.tenant)
		}
		if sn == "" || e.caSubject.key == "" {
			return denyEntry{}, false
		}
		e.caSerial = NormalizeSerial(sn)
	case EventTrustDomainRemoved:
		e.trustDomain = strings.ToLower(s.ClaimString("trust_domain"))
		if e.trustDomain == "" || strings.ContainsAny(e.trustDomain, "/:") {
			return denyEntry{}, false
		}
	default:
		return denyEntry{}, false
	}
	if e.application == "" && e.instance == "" && e.device == "" && e.session == "" && e.serial == "" && e.caSerial == "" && e.trustDomain == "" {
		d.log.Info("caep: SET ignored: subject names only a tenant", "jti", s.JTI, "tenant", e.tenant)
		return denyEntry{}, false
	}
	return e, true
}

// AddCutoff records a re-enable cut-off (the STS's principal enable, docs/sts.md "Admin API"): every
// credential of (tenant, spiffeID) issued before notBefore (Credential.IssuedAt < notBefore), or whose
// issued-at is unknown, is refused until until. A credential issued at or after notBefore passes this entry
// (other entries still apply). There is no tolerance for clock skew in the permissive direction. It is never
// the effect of a received SET: Apply ignores cut-offs, so no transmitter can turn a disable into one.
func (d *Denylist) AddCutoff(tenant, spiffeID string, notBefore, until time.Time) bool {
	if tenant == "" || spiffeID == "" || notBefore.IsZero() {
		return false
	}
	now := d.now()
	if !now.Before(until) {
		return false
	}
	e := denyEntry{tenant: tenant, application: spiffeID, notBefore: notBefore, until: until, reason: ReasonReenableCutoff}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.addLocked(e) // never evicts anything: a cut-off is pinned (evictLocked skips it)
	return true
}

// evictLocked drops the oldest evictable entries while a bounded list is above max, and reports whether the
// newest entry (the one just added) was among them. A re-enable cut-off is pinned: it has no TTL of its own,
// and dropping it would revive every credential it guards (fail open).
func (d *Denylist) evictLocked() (newestDropped bool) {
	if d.max <= 0 || len(d.entries) <= d.max {
		return false
	}
	over, last := len(d.entries)-d.max, len(d.entries)-1
	keep := d.entries[:0]
	dropped := 0
	for i, x := range d.entries {
		if dropped < over && x.notBefore.IsZero() {
			dropped++
			newestDropped = newestDropped || i == last
			continue
		}
		keep = append(keep, x)
	}
	clear(d.entries[len(keep):])
	d.entries = keep
	if dropped > 0 {
		d.reindexLocked()
		d.evicted.Add(uint64(dropped))
		d.log.Warn("caep: denylist full: oldest received revocations evicted and no longer enforced", "evicted", dropped, "max", d.max)
	}
	return newestDropped
}

// Denied reports whether c matches a live entry, and that entry's event type. When several match, the oldest
// (first added) wins, as in a linear scan; only the entries indexed under one of c's members (and the few
// unindexable ones) are examined.
func (d *Denylist) Denied(c Credential) (string, bool) {
	now := d.now()
	d.mu.RLock()
	defer d.mu.RUnlock()
	return d.deniedWith(c, now, newChainDNs(c.Chain))
}

// deniedWith is Denied (under d.mu) with the chain's DN keys in dns, shared by every entry examined so each
// certificate DN is keyed at most once per call (SR-Z33DN-2).
func (d *Denylist) deniedWith(c Credential, now time.Time, dns *chainDNs) (string, bool) {
	best := -1
	try := func(i int) {
		if (best < 0 || i < best) && now.Before(d.entries[i].until) && d.entries[i].matchesWith(c, dns, d.log) {
			best = i
		}
	}
	for _, k := range candidateKeys(c) {
		for _, i := range d.index[k] {
			try(i)
		}
	}
	for _, i := range d.scan {
		try(i)
	}
	if best < 0 {
		return "", false
	}
	return d.entries[best].reason, true
}

// logUnparsableDN records the fail-closed choice of certDN: a presented certificate DN that cannot be parsed (or
// exceeds maxCertDNBytes) is treated as matching a DN-scoped deny entry (over-deny) instead of letting the entry
// be skipped. Logged once per DN per Denied call.
func logUnparsableDN(log *slog.Logger, c Credential, reason string) {
	if log != nil {
		log.Warn("caep: presented certificate DN unparsable or oversize: treated as matching the deny entry (fail closed)",
			"tenant", c.Tenant, "spiffe_id", c.SPIFFEID, "reason", reason)
	}
}

// matches is matchesWith over a fresh per-call DN cache.
func (e *denyEntry) matches(c Credential, log *slog.Logger) bool {
	return e.matchesWith(c, newChainDNs(c.Chain), log)
}

// matchesWith: every member the entry names must match (SSF complex subjects are a conjunction). Certificate
// DNs (x509_issuer, ca_subject) compare as x509-dn-normalization-v1 keys or the entry's sent string (dnWant,
// certDN), computed once per call in dns; log receives the unparsable-DN warning.
func (e *denyEntry) matchesWith(c Credential, dns *chainDNs, log *slog.Logger) bool {
	logBad := func() { logUnparsableDN(log, c, e.reason) }
	if e.tenantWide {
		// by canonical id when both sides have one (a reused slug of a deleted tenant is not denied), else by
		// slug (fail closed: a reused slug stays denied until the entry's until)
		if e.tenantID != "" && c.TenantID != "" {
			return e.tenantID == c.TenantID
		}
		return e.tenant == c.Tenant
	}
	if e.tenant != c.Tenant {
		return false
	}
	// re-enable cut-off: a credential issued at or after the enable time passes; an unknown issued-at does not
	if !e.notBefore.IsZero() && !c.IssuedAt.IsZero() && !c.IssuedAt.Before(e.notBefore) {
		return false
	}
	if e.application != "" && e.application != c.SPIFFEID {
		return false
	}
	if e.instance != "" && e.instance != c.InstanceID {
		return false
	}
	// ADR-003: instance ids are "<device-id>-<suffix>".
	if e.device != "" && !strings.HasPrefix(c.InstanceID, e.device+"-") {
		return false
	}
	if e.session != "" && NormalizeSerial(e.session) != NormalizeSerial(c.SessionID) {
		return false
	}
	if e.session != "" && c.SessionID == "" {
		return false
	}
	if e.trustDomain != "" {
		td := ""
		if rest, ok := strings.CutPrefix(c.SPIFFEID, "spiffe://"); ok {
			td, _, _ = strings.Cut(rest, "/")
		}
		if !strings.EqualFold(td, e.trustDomain) {
			return false
		}
	}
	if e.caSerial != "" {
		// The CA's own certificate in the chain, or any certificate it issued (a leaf presented without its
		// chain is matched by its issuer DN; a re-keyed CA with the same DN stays refused until the entry
		// expires: fail closed).
		// DNs compare as certDN against e.caSubject; an unparsable or oversize DN counts as a match.
		hit := false
		for i, cert := range c.Chain {
			if cert == nil {
				continue
			}
			if dns.at(i, false, logBad).matches(e.caSubject) ||
				(SerialHex(cert.SerialNumber) == e.caSerial && dns.at(i, true, logBad).matches(e.caSubject)) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	if e.serial != "" {
		hit := false
		for i, cert := range c.Chain {
			if cert == nil || SerialHex(cert.SerialNumber) != e.serial {
				continue
			}
			if e.issuer.key == "" || dns.at(i, false, logBad).matches(e.issuer) {
				hit = true
				break
			}
		}
		if !hit {
			return false
		}
	}
	return true
}

// ApplyEvent records the effect of an event this process emits itself (the transmitter's own signal
// sources): the same rules as Apply, without a SET round trip. It returns false when the event has no
// effect here.
func (d *Denylist) ApplyEvent(ev Event) bool {
	if ev.Validate() != nil {
		return false
	}
	claims := map[string]any{}
	for k, v := range ev.Claims {
		claims[k] = v
	}
	jti := ev.TxnID
	if jti == "" {
		jti = "local"
	}
	return d.Apply(&SET{JTI: jti, SubID: ev.Subject, Events: map[string]map[string]any{ev.Type: claims}})
}
