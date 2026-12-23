package caep

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
)

// Deny cache: the revocation state a PEP (the workloadauth gateway) enforces, WRITTEN BY THE ENTITLEMENT
// PLATFORM (board ruling T4: gateways and PEP SDKs are never SSF receivers; only the entitlement platform,
// the SSF receiver of every transmitter, writes PEP caches). The PEP pulls it from a file (e.g. a mounted
// ConfigMap/volume the entitlement platform updates) or an https URL, or long-polls the URL (Z33,
// DenyCacheSource.LongPoll). Format (docs/ssf-profile.md "PEP deny cache"):
//
//	{"version": 1, "generated_at": "2026-10-16T08:00:00Z",
//	 "entries": [{"tenant": "acme", "device": "dev42", "event": "<CAEP event type URI>", "until": "2026-10-17T08:00:00Z"},
//	             {"tenant": "acme", "session": "5f3a9c01", "until": "..."},
//	             {"tenant": "acme", "x509_serial": "7f01", "x509_issuer": "CN=acme device CA", "until": "..."}]}
//
// Matching is the Denylist's: the tenant always, every named member (application = SPIFFE ID, instance,
// device = every instance "<device>-*", session = sid, x509_serial/x509_issuer = a certificate of the
// presented chain). An entry naming only a tenant is refused (it would deny a whole tenant).
//
// x509_issuer (and a ca-distrusted SET's ca_subject) is compared with the presented certificate's DN as an
// entitlement x509-dn-normalization-v1 key (NormalizeIssuerDN, x509ref.go) on both sides, so the writer may send
// the DN raw (pkix.Name.String(), as CLM does) or already normalized; x509_serial as NormalizeSerial. The key is a
// fixed point since entitlement 7fa6b93 (SR-Z33DN-1), and the sent string is also compared with the certificate's
// keys as is (defence in depth), so a pre-normalized x509_issuer matches. The key sorts RDNs, which only
// over-denies within one tenant. A presented DN that cannot be parsed counts as matching (over-deny, logged), never as a skip.
//
// Version 2 (Z33) adds the entry member "issued_before" (RFC 3339): the entry then refuses only matching
// credentials issued before it (Credential.IssuedAt < issued_before, no tolerance in the accepting direction)
// and those whose issued-at is unknown (zero): the STS's N15 re-enable cut-off, carried to the PEP. A writer
// emits version 2 only when an entry has issued_before; a version 1 document carrying it is invalid. Version
// 2 also requires the document member "incarnation" (a decimal uint64 counter, as a JSON string; entitlement
// D-032).
//
// Until and backdating (R2-7): "until" is compared with the PEP's clock (Now): an entry is enforced while
// Now < until, an entry whose until has passed is dropped when a document is loaded and stops matching at its
// until even without a reload; there is no skew tolerance and no TTL of the PEP's. The writer sets until to
// the revocation's end (for a cut-off: at least the longest credential lifetime after issued_before) and never
// backdates it. issued_before is compared with the credential's issued-at (a JWT's iat, the presented leaf
// certificate's NotBefore), never with the PEP's clock. CAs backdate NotBefore (Vault PKI's default
// not_before_duration: issue time - 30 s), so a certificate issued within that window after the cut-off still
// carries a NotBefore before issued_before and is refused: re-fetch credentials at least the CA's backdating
// window plus clock skew after the enable. A writer never moves issued_before back to compensate (that would
// re-admit credentials issued before the cut-off).
//
// The parser is strict (SR-Z33-7): exact member names (no case folding), no duplicate members, no null
// values, "entries" required and an array, no trailing data, no member value with surrounding whitespace or
// control characters, x509_issuer only with x509_serial, issued_before not before 2020-01-01.
//
// Tenant entries (§9 version 3, Z10b, agreed AuthN/AuthZ 2026-10-19): {"tenant": "<slug>", "tenant_id":
// "<canonical id>", "scope": "tenant", "until": "..."} denies every credential of the tenant until "until".
// "scope" is required and must be "tenant"; "tenant_id" is optional; "event" may be present (logs); no other
// member. Document version 3 is everything version 2 allows (incarnation required, issued_before) plus tenant
// entries; the writer serves it only to a PEP that asked (the request carries ?v=3:
// DenyCacheSource.TenantEntries, ParseDenyCacheTenant), which then accepts versions 1, 2 and 3. A PEP that did
// not ask (ParseDenyCache) accepts versions 1 and 2 only: a version 3 document is an unknown version (previous
// list kept). A tenant entry in a version 1 or 2 document makes the whole document invalid. Matching
// (Denylist): by tenant id when the entry has one and the PEP knows the authenticated tenant's canonical
// TenantDirectory id (Credential.TenantID, never the interim TenantID(slug)), otherwise by slug.

// Document versions: DenyCacheVersion (1), DenyCacheVersionCutoff (2, adds the entry member issued_before,
// requires incarnation) and DenyCacheVersionTenant (3, version 2 plus tenant entries, only when negotiated
// with ?v=3). Any other version is invalid.
const (
	DenyCacheVersion       = 1
	DenyCacheVersionCutoff = 2
	// DenyCacheVersionTenant is the version that may carry tenant entries (a superset of version 2).
	DenyCacheVersionTenant = 3
	// DenyCacheScopeTenant is the only accepted "scope" value: a tenant entry.
	DenyCacheScopeTenant = "tenant"
	// DenyCacheTenantQuery is the query parameter (and value) a PEP adds to the deny-cache URL to receive
	// document version 3 (tenant entries): ?v=3.
	DenyCacheTenantQuery, DenyCacheTenantQueryValue = "v", "3"
	// ReasonDenyCacheTenant is the Denied reason of a tenant entry without an event.
	ReasonDenyCacheTenant = "deny-cache-tenant"
)

// minIssuedBefore: an issued_before earlier than this is a writer bug (or the zero time in disguise).
var minIssuedBefore = time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC)

// DenyCacheDocument is the cache file.
type DenyCacheDocument struct {
	Version     int       `json:"version"`
	GeneratedAt time.Time `json:"generated_at"`
	// Incarnation (Z33, entitlement D-032): a decimal uint64 counter (as a JSON string, e.g. "3") the writer
	// raises for each lineage of its revocation state and never reuses: a database restore (PITR) mints
	// max(restored, floor)+1, after which versions may be lower. Required in versions 2 and 3; optional in version 1
	// in file and poll mode only; a long-poll 200 must carry it in any version (SR-Z33R2-1). Canonical form only
	// (ParseDenyCacheIncarnation).
	Incarnation string           `json:"incarnation,omitempty"`
	Entries     []DenyCacheEntry `json:"entries"`
}

// ParseDenyCacheIncarnation parses an incarnation in its only accepted form: decimal digits, no sign, no
// leading zeros (except "0" itself), no whitespace, at most math.MaxUint64.
func ParseDenyCacheIncarnation(s string) (uint64, error) {
	if s == "" || len(s) > 20 || (len(s) > 1 && s[0] == '0') {
		return 0, fmt.Errorf("incarnation %q is not a canonical decimal uint64", s)
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, fmt.Errorf("incarnation %q is not a canonical decimal uint64", s)
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("incarnation %q is not a canonical decimal uint64 (out of range)", s)
	}
	return n, nil
}

// DenyCacheEntry is one revoked subject.
type DenyCacheEntry struct {
	Tenant      string `json:"tenant"`
	Application string `json:"application,omitempty"`
	Instance    string `json:"instance,omitempty"`
	Device      string `json:"device,omitempty"`
	Session     string `json:"session,omitempty"`
	X509Serial  string `json:"x509_serial,omitempty"`
	X509Issuer  string `json:"x509_issuer,omitempty"`
	Event       string `json:"event,omitempty"` // the event type that caused it (logs)
	// IssuedBefore (versions 2 and 3 only): the entry refuses only matching credentials issued before this instant,
	// and those whose issued-at is unknown. It narrows an entry, so it never stands alone: an entry naming
	// only a tenant and issued_before is invalid like a tenant-only entry.
	IssuedBefore *time.Time `json:"issued_before,omitempty"`
	// TenantID and Scope (tenant entries, version 3 with ?v=3 only): Scope "tenant" makes the entry deny every
	// credential of the tenant; TenantID is the tenant's canonical TenantDirectory id (optional).
	TenantID string    `json:"tenant_id,omitempty"`
	Scope    string    `json:"scope,omitempty"`
	Until    time.Time `json:"until"`
}

var (
	denyCacheTopKeys   = map[string]bool{"version": true, "generated_at": true, "incarnation": true, "entries": true}
	denyCacheEntryKeys = map[string]bool{"tenant": true, "application": true, "instance": true, "device": true, "session": true,
		"x509_serial": true, "x509_issuer": true, "event": true, "issued_before": true, "tenant_id": true, "scope": true, "until": true}
)

// strictDenyCacheJSON walks the document's tokens: exact member names, no duplicates, no nulls, no nested
// values except "entries" (an array of entry objects), "entries" present, nothing after the document.
func strictDenyCacheJSON(b []byte) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	hasEntries := false
	err := walkJSONObject(dec, denyCacheTopKeys, func(key string) error {
		if key != "entries" {
			return nil
		}
		hasEntries = true
		t, err := dec.Token()
		if err != nil {
			return err
		}
		if d, ok := t.(json.Delim); !ok || d != '[' {
			return errors.New(`"entries" must be an array`)
		}
		for dec.More() {
			if err := walkJSONObject(dec, denyCacheEntryKeys, nil); err != nil {
				return fmt.Errorf("entry: %w", err)
			}
		}
		_, err = dec.Token() // ']'
		return err
	})
	if err != nil {
		return err
	}
	if !hasEntries {
		return errors.New(`"entries" is required`)
	}
	if _, err := dec.Token(); err != io.EOF {
		return errors.New("trailing data after the document")
	}
	return nil
}

// walkJSONObject reads one object; nested(key) consumes the value of a key it handles (returning nil without
// reading anything leaves a scalar value to this function).
func walkJSONObject(dec *json.Decoder, allowed map[string]bool, nested func(string) error) error {
	t, err := dec.Token()
	if err != nil {
		return err
	}
	if d, ok := t.(json.Delim); !ok || d != '{' {
		return errors.New("expected an object")
	}
	seen := map[string]bool{}
	for dec.More() {
		t, err := dec.Token()
		if err != nil {
			return err
		}
		key, _ := t.(string)
		if !allowed[key] {
			return fmt.Errorf("unknown member %q", key)
		}
		if seen[key] {
			return fmt.Errorf("duplicate member %q", key)
		}
		seen[key] = true
		if nested != nil && key == "entries" {
			if err := nested(key); err != nil {
				return err
			}
			continue
		}
		v, err := dec.Token()
		if err != nil {
			return err
		}
		switch v.(type) {
		case nil:
			return fmt.Errorf("member %q is null", key)
		case json.Delim:
			return fmt.Errorf("member %q must be a scalar", key)
		}
	}
	_, err = dec.Token() // '}'
	return err
}

// cleanMember: a present member value without surrounding whitespace or control characters.
func cleanMember(v string) bool {
	if v != strings.TrimSpace(v) {
		return false
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return false
		}
	}
	return true
}

// ParseDenyCache validates a cache document (see the strict rules above; also a version other than 1 or 2,
// issued_before in a version 1 document, a version 2 document without a canonical decimal incarnation, an entry without
// a tenant or naming only a tenant make the whole document invalid: the previous one stays in force). It is the
// parser of a PEP that did not ask for tenant entries: a version 3 document is an unknown version, and a tenant
// entry (or a "scope"/"tenant_id" member) is invalid.
func ParseDenyCache(b []byte) (*DenyCacheDocument, error) { return parseDenyCache(b, false) }

// ParseDenyCacheTenant is ParseDenyCache for a PEP that asked for tenant entries (?v=3): it also accepts
// version 3 documents (version 2 rules, incarnation required), which may carry tenant entries ({"tenant",
// optional "tenant_id", "scope": "tenant", "until"}, optional "event"). A tenant entry in a version 1 or 2
// document, a "scope" other than "tenant", a tenant entry with any other member, or a "scope"/"tenant_id" on
// an entry naming a subject makes the whole document invalid.
func ParseDenyCacheTenant(b []byte) (*DenyCacheDocument, error) { return parseDenyCache(b, true) }

func parseDenyCache(b []byte, tenantEntries bool) (*DenyCacheDocument, error) {
	if err := strictDenyCacheJSON(b); err != nil {
		return nil, fmt.Errorf("deny cache: %w", err)
	}
	var doc DenyCacheDocument
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("deny cache: %w", err)
	}
	if doc.Version != DenyCacheVersion && doc.Version != DenyCacheVersionCutoff &&
		(!tenantEntries || doc.Version != DenyCacheVersionTenant) {
		return nil, fmt.Errorf("deny cache: unsupported version %d", doc.Version)
	}
	if doc.Incarnation != "" {
		if _, err := ParseDenyCacheIncarnation(doc.Incarnation); err != nil {
			return nil, fmt.Errorf("deny cache: %w", err)
		}
	}
	if doc.Version >= DenyCacheVersionCutoff && doc.Incarnation == "" {
		return nil, fmt.Errorf("deny cache: version %d requires incarnation", doc.Version)
	}
	for i, e := range doc.Entries {
		if e.Tenant == "" || e.Until.IsZero() {
			return nil, fmt.Errorf("deny cache: entry %d: tenant and until are required", i)
		}
		for _, v := range []string{e.Tenant, e.Application, e.Instance, e.Device, e.Session, e.X509Serial, e.X509Issuer, e.Event,
			e.TenantID, e.Scope} {
			if !cleanMember(v) {
				return nil, fmt.Errorf("deny cache: entry %d: member value %q has surrounding whitespace or control characters", i, v)
			}
		}
		subject := e.Application != "" || e.Instance != "" || e.Device != "" || e.Session != "" || e.X509Serial != "" ||
			e.X509Issuer != "" || e.IssuedBefore != nil
		if e.Scope != "" || e.TenantID != "" {
			switch {
			case !tenantEntries:
				return nil, fmt.Errorf("deny cache: entry %d: scope/tenant_id (a tenant entry) not requested (no ?%s=%s)", i,
					DenyCacheTenantQuery, DenyCacheTenantQueryValue)
			case doc.Version != DenyCacheVersionTenant:
				return nil, fmt.Errorf("deny cache: entry %d: a tenant entry needs document version %d", i, DenyCacheVersionTenant)
			case e.Scope != DenyCacheScopeTenant:
				return nil, fmt.Errorf("deny cache: entry %d: scope %q (want %q, required on a tenant entry)", i, e.Scope, DenyCacheScopeTenant)
			case subject:
				return nil, fmt.Errorf("deny cache: entry %d: a tenant entry (scope %q) names a subject member", i, DenyCacheScopeTenant)
			}
			continue
		}
		if e.X509Issuer != "" && e.X509Serial == "" {
			return nil, fmt.Errorf("deny cache: entry %d: x509_issuer without x509_serial", i)
		}
		if e.IssuedBefore != nil {
			if doc.Version < DenyCacheVersionCutoff {
				return nil, fmt.Errorf("deny cache: entry %d: issued_before needs document version %d", i, DenyCacheVersionCutoff)
			}
			if e.IssuedBefore.Before(minIssuedBefore) {
				return nil, fmt.Errorf("deny cache: entry %d: issued_before %s is before %s", i,
					e.IssuedBefore.UTC().Format(time.RFC3339), minIssuedBefore.Format(time.RFC3339))
			}
		}
		if e.Application == "" && e.Instance == "" && e.Device == "" && e.Session == "" && e.X509Serial == "" {
			return nil, fmt.Errorf("deny cache: entry %d names only a tenant", i)
		}
	}
	return &doc, nil
}

// DenylistFromCache builds a Denylist from a cache document (expired entries skipped).
func DenylistFromCache(doc *DenyCacheDocument, log *slog.Logger, now func() time.Time) *Denylist {
	d := NewDenylist(time.Hour, len(doc.Entries)+1, log, now)
	t := d.now()
	for _, e := range doc.Entries {
		if !t.Before(e.Until) {
			continue
		}
		de := denyEntry{tenant: e.Tenant, application: e.Application, instance: e.Instance, device: e.Device, session: e.Session,
			issuer: newDNWant(e.X509Issuer), until: e.Until, reason: CanonicalEventType(e.Event)}
		if e.Scope == DenyCacheScopeTenant {
			de = denyEntry{tenant: e.Tenant, tenantID: e.TenantID, tenantWide: true, until: e.Until, reason: CanonicalEventType(e.Event)}
			if de.reason == "" {
				de.reason = ReasonDenyCacheTenant
			}
		}
		if e.X509Serial != "" {
			de.serial = NormalizeSerial(e.X509Serial)
		}
		if e.IssuedBefore != nil {
			// the Denylist's cut-off (AddCutoff, N15): refuses IssuedAt < notBefore and a zero IssuedAt
			de.notBefore = *e.IssuedBefore
		}
		if de.reason == "" {
			de.reason = "deny-cache"
		}
		d.addLocked(de)
	}
	return d
}

// entriesDigest fingerprints a document's entry SET (a same-version refetch must carry the same entries): each
// entry is serialised with its times in UTC, the serialisations are sorted, and the sorted list is hashed with
// length prefixes, so the order of the entries (and the zone their times are written in) does not matter
// (R2-5).
func entriesDigest(doc *DenyCacheDocument) [32]byte {
	ser := make([][]byte, 0, len(doc.Entries))
	for _, e := range doc.Entries {
		e.Until = e.Until.UTC()
		if e.IssuedBefore != nil {
			ib := e.IssuedBefore.UTC()
			e.IssuedBefore = &ib
		}
		b, _ := json.Marshal(e)
		ser = append(ser, b)
	}
	sort.Slice(ser, func(i, j int) bool { return bytes.Compare(ser[i], ser[j]) < 0 })
	h := sha256.New()
	var n [8]byte
	for _, b := range ser {
		binary.BigEndian.PutUint64(n[:], uint64(len(b)))
		h.Write(n[:])
		h.Write(b)
	}
	var out [32]byte
	h.Sum(out[:0])
	return out
}

// Fail-closed reasons (C134, the PEP counterpart of the STS's N16): Denied reports them for EVERY credential
// while the revocation state is unknown. A PEP that enforced "nothing is revoked" before its first load (or
// on a list it can no longer refresh) would accept every revoked credential, so it refuses instead. They are
// availability refusals, not credential errors (DenyCacheUnavailableReason): the gateway answers gRPC
// UNAVAILABLE (retryable) and fails its readiness probe rather than telling the caller it is revoked.
const (
	// ReasonDenyCacheNotLoaded: no load has succeeded since the source was created.
	ReasonDenyCacheNotLoaded = "deny-cache-not-loaded"
	// ReasonDenyCacheStale: the last successful load is older than MaxStale.
	ReasonDenyCacheStale = "deny-cache-stale"
	// DefaultDenyCacheInterval is DenyCacheSource.Interval's default (the entitlement pull period).
	DefaultDenyCacheInterval = 5 * time.Second
	// DefaultDenyCacheMaxStale is DenyCacheSource.MaxStale's default: 60 missed 5 s pulls.
	DefaultDenyCacheMaxStale = 5 * time.Minute
	// MaxDenyCacheMaxStale bounds MaxStale: a revocation written by entitlement must reach the PEP within
	// this, or the PEP stops answering (an hour is also the STS's own staleness default, N16).
	MaxDenyCacheMaxStale = time.Hour
)

// Long-poll contract (Z33, docs/ssf-profile.md §9 "Long-poll"): GET <url>?after=<n> with If-None-Match:
// "<incarnation>.<n>" (an incarnation is always held once a version is: every long-poll 200 carries one).
// The server answers at once when its revocation-set version is above n, else holds at most
// DenyCacheLongPollHold and answers 304 (only when n is its current version). Both 200 and 304 carry
// DenyCacheVersionHeader (and ETag "<n>") and DenyCacheIncarnationHeader; a 304 also carries
// DenyCacheGeneratedAtHeader, which counts for the content age (never for the rollback mark).
const (
	DenyCacheVersionHeader     = "Deny-Cache-Version"
	DenyCacheGeneratedAtHeader = "Deny-Cache-Generated-At"
	// DenyCacheIncarnationHeader carries the writer's incarnation (a canonical decimal uint64) on every 200
	// and 304; a 200's must equal the body's incarnation.
	DenyCacheIncarnationHeader = "Deny-Cache-Incarnation"
	// DenyCacheLongPollHold is the server's maximum hold (it may answer sooner).
	DenyCacheLongPollHold = 30 * time.Second
	// DenyCacheLongPollTimeout is the per-request timeout in long-poll mode (above the hold).
	DenyCacheLongPollTimeout = 40 * time.Second
	// DenyCacheBackoffMin / DenyCacheBackoffMax: the long-poll error backoff (full jitter, doubling from
	// min, capped at max, reset on success). The cap keeps a revocation within ~1 s of the server recovering.
	DenyCacheBackoffMin = 100 * time.Millisecond
	DenyCacheBackoffMax = time.Second
	// DenyCacheHotLoopPause is the minimum gap between request starts after a response that did not advance
	// (incarnation, version): an early 304, a same-version refetch, or an error. A response that advances
	// is followed by the next request at once. It bounds a misbehaving server to ~4 requests/s.
	DenyCacheHotLoopPause = 250 * time.Millisecond
	// DenyCacheIncarnationRefetchFloor (R2-3) is the minimum gap between the starts of two consecutive full
	// refetches triggered by a 304 naming another incarnation, so a server flapping between incarnations
	// cannot drive a hot loop of full-document fetches.
	DenyCacheIncarnationRefetchFloor = 50 * time.Millisecond
	// DefaultDenyCacheRefetchInterval: in long-poll mode a request without "after" is sent this often, so a
	// server stuck answering 304 at an old version is noticed (DenyCacheSource.RefetchInterval).
	DefaultDenyCacheRefetchInterval = 10 * time.Minute
)

// ErrDenyCacheRollback marks a rejected document or response that would move the cache backwards (a lower
// version within an incarnation, an incarnation not greater than the held one, or with CheckContentAge an older
// generated_at at the same position): the previous list stays in force and the response does not count as a
// successful load.
var ErrDenyCacheRollback = errors.New("deny cache: rollback rejected")

// ErrDenyCacheContract marks a response that breaks the long-poll contract without moving backwards: a 200 at
// the version and incarnation held (outside a refetch), or a refetch at that position with other entries.
// The previous list stays and the response does not count as a load.
var ErrDenyCacheContract = errors.New("deny cache: long-poll contract violation")

// DenyCacheUnavailableReason reports a Denied reason that means "the deny cache is unknown" (not loaded, stale):
// the caller answers "temporarily unavailable" (gRPC UNAVAILABLE, HTTP 503) rather than a credential error.
func DenyCacheUnavailableReason(reason string) bool {
	return reason == ReasonDenyCacheNotLoaded || reason == ReasonDenyCacheStale
}

// ValidateDenyCacheTiming checks a refresh interval and staleness bound (zero = the default): MaxStale must
// cover at least two refresh intervals (one failed pull must not flip the PEP to refusing) and must not
// exceed MaxDenyCacheMaxStale.
func ValidateDenyCacheTiming(interval, maxStale time.Duration) error {
	if interval < 0 || maxStale < 0 {
		return errors.New("deny cache: interval and max_stale must not be negative")
	}
	if interval == 0 {
		interval = DefaultDenyCacheInterval
	}
	if maxStale == 0 {
		maxStale = DefaultDenyCacheMaxStale
	}
	if maxStale < 2*interval {
		return fmt.Errorf("deny cache: max_stale %s must be at least twice the refresh interval %s", maxStale, interval)
	}
	if maxStale > MaxDenyCacheMaxStale {
		return fmt.Errorf("deny cache: max_stale %s exceeds %s", maxStale, MaxDenyCacheMaxStale)
	}
	return nil
}

// ValidateDenyCacheLongPollTiming checks max_stale in long-poll mode (zero = the default): a healthy server
// answers at least every DenyCacheLongPollHold, so max_stale must cover two holds.
func ValidateDenyCacheLongPollTiming(maxStale time.Duration) error {
	return ValidateDenyCacheTiming(DenyCacheLongPollHold, maxStale)
}

// DenyCacheStats are the source's counters and ages (the gateway exports them on its health endpoint's
// /metrics).
type DenyCacheStats struct {
	IncarnationChanges int64     // accepted incarnation changes (writer restored its state)
	RollbacksRejected  int64     // responses or documents rejected for going backwards
	HotLoopPauses      int64     // requests delayed by the minimum re-poll gap after a non-advancing response
	ContractViolations int64     // ErrDenyCacheContract responses
	LastSuccess        time.Time // last successful load (zero: none)
	LastVersionChange  time.Time // long-poll: last time (incarnation, version) advanced (zero: none)
}

// DenyCacheSource pulls the entitlement-written deny cache from File or URL every Interval, or (LongPoll)
// long-polls URL and re-polls as soon as each response that advances arrives.
//
// Fail closed (C134): until the first successful Load, Denied refuses every credential
// (ReasonDenyCacheNotLoaded); when the last successful Load is older than MaxStale it refuses every credential
// again (ReasonDenyCacheStale) until a Load succeeds. A failed Load never drops the previous list. Entries are
// enforced until their own "until" (no TTL of the PEP's: the cache document is the authority). Readiness:
// Ready() = Loaded() && !Stale().
type DenyCacheSource struct {
	File     string
	URL      string
	Client   *http.Client  // for URL (TLS roots, client certificate, server pinning); redirects are never followed
	Interval time.Duration // default DefaultDenyCacheInterval (poll mode only)
	// LongPoll (Z33; URL only): long-poll URL instead of pulling every Interval.
	//
	// Ordering is by (incarnation, version) only. Within an incarnation a higher version is applied, a lower
	// one is rejected (ErrDenyCacheRollback), and a 200 at the version held is a contract violation
	// (ErrDenyCacheContract; the list stays, not a load) except on the periodic refetch, where it confirms the
	// held list (same entries) like a 304. A 304 must carry the version and incarnation held; it refreshes
	// MaxStale and, through DenyCacheGeneratedAtHeader, the content age, never the rollback mark.
	//
	// Incarnation (DenyCacheIncarnationHeader and the body's "incarnation", which must be equal; a canonical
	// decimal uint64 counter, entitlement D-032) is mandatory on every 200 and 304, the first load included
	// (SR-Z33R2-1): a 200 without it is refused (nothing held, no last-success or gauge advance, error backoff),
	// a 304 without it is an error, and a 304 while none is held is an error (never a refetch). So a long-poll
	// PEP never holds a list without an incarnation. A different incarnation is accepted only from a full 200,
	// only when it is strictly greater than the held one, and only with a fresh generated_at (present, within
	// MaxStale of Now, at most DenyCacheMaxFutureSkew ahead). It is then applied whatever its version and
	// resets the version and generated_at marks; it is logged at WARN (at most every 5 s) and counted. A lower
	// (or, at another version, equal) incarnation is a rollback: the held list stays, error backoff; an accepted
	// incarnation above any the writer will reach (e.g. a writer that lost its incarnation floor) is cleared only
	// by restarting the gateway (the marks are in memory only). Requests
	// send the held incarnation in If-None-Match ("<incarnation>.<version>"). A 304 naming another incarnation
	// than the held one is followed at once by a full refetch (no "after"), whose 200 decides by the rules
	// above; consecutive such refetches start at least DenyCacheIncarnationRefetchFloor apart.
	//
	// Pacing: after a response that advances (incarnation, version) the next request goes out at once; after
	// any other response the next request starts at least DenyCacheHotLoopPause after the previous one (counted);
	// errors back off with full jitter from DenyCacheBackoffMin to DenyCacheBackoffMax, never sooner than
	// DenyCacheHotLoopPause after the previous request started (the error floor). Every RefetchInterval a request
	// without "after" is sent. Each request is bounded by DenyCacheLongPollTimeout, whatever Client.Timeout says.
	LongPoll bool
	// RefetchInterval (LongPoll; default DefaultDenyCacheRefetchInterval).
	RefetchInterval time.Duration
	// MaxStale (default DefaultDenyCacheMaxStale; ValidateDenyCacheTiming): after this long without a
	// successful load, Denied refuses every credential (ReasonDenyCacheStale) and Ready is false.
	MaxStale time.Duration
	// CheckContentAge (SR-C134-3; off until the writer heartbeats): the document's generated_at is checked too.
	// A document without generated_at or with one more than DenyCacheMaxFutureSkew ahead of Now is rejected;
	// in file and poll mode (no versions) one older than the last accepted document's (a rollback or a
	// replayed old copy) is rejected too (the previous list stays); and the cache is Stale when the content
	// age (the newest accepted generated_at, or a 304's DenyCacheGeneratedAtHeader) is older than MaxStale,
	// even while loads succeed (a writer that stopped). In long-poll mode a 304's header is required.
	//
	// Recovery from a rollback wedge (file/poll mode): when both the writer's and this PEP's clocks were ahead
	// and a document stamped in that future was accepted, every later document looks like a rollback once the
	// clocks are corrected; the source keeps refusing them (and goes stale after MaxStale). Only a restart of
	// the process clears the remembered generated_at; /readyz is a readiness probe, never a liveness probe, so
	// nothing restarts it automatically.
	CheckContentAge bool
	// TenantEntries (§9 version 3, Z10b): ask for document version 3 by adding ?v=3 to every URL request (poll
	// and long-poll) and accept versions 1, 2 and 3, tenant entries only in version 3 (ParseDenyCacheTenant).
	// Off: ParseDenyCache, so a version 3 document or a tenant entry is invalid (the previous list stays). Denied matches them against Credential.Tenant
	// and Credential.TenantID.
	TenantEntries bool
	Logger        *slog.Logger
	// Now (default time.Now) must return times that carry Go's monotonic clock reading, as time.Now does:
	// staleness (MaxStale) is measured with Now().Sub(last successful load). An injected clock without one
	// (a time.Date value, a Round(0)ed time) measures on the wall clock, so a backwards wall-clock step while
	// the source is wedged (every load failing) could keep it "fresh": fail open. Test clocks only.
	Now func() time.Time

	once       sync.Once
	httpClient *http.Client             // Client without redirects
	pollClient *http.Client             // LongPoll: httpClient with the long-poll timeout
	cur        atomic.Pointer[Denylist] // nil until the first successful Load
	// lastOK: when the last successful Load happened, as read from Now. With the default Now (time.Now) it
	// carries Go's monotonic clock reading, so staleness (Now().Sub(lastOK)) is immune to wall-clock steps
	// (SR-C134-4); it is never reduced to a Unix timestamp, which would drop that reading.
	lastOK    atomic.Pointer[time.Time]
	contentAt atomic.Pointer[time.Time] // content age: newest accepted generated_at or 304 header
	verAt     atomic.Pointer[time.Time] // when (incarnation, version) last advanced
	ver       atomic.Uint64             // LongPoll: the last version accepted
	haveVer   atomic.Bool               // LongPoll: ver is set
	inc       atomic.Pointer[string]    // incarnation of the last accepted document (nil/"" = none)
	lastSeen  atomic.Value              // string: generated_at of the last loaded document (logs)

	contentStaleShown atomic.Bool // CheckContentAge: the "content too old" error was logged

	incChanges, rollbacks, hotLoops, violations atomic.Int64

	// writer state (wmu): the rollback mark, the held entries' digest
	wmu     sync.Mutex
	genMark time.Time
	digest  [32]byte

	// incarnation-triggered refetch pacing (R2-3)
	irMu sync.Mutex
	irAt time.Time // start of the last refetch triggered by a 304 naming another incarnation

	logMu   sync.Mutex
	logLast map[string]time.Time
	logSupp map[string]int
}

// DenyCacheMaxFutureSkew bounds how far a document's generated_at (or a 304's header) may be ahead of the
// PEP's clock (a far-future value would never go stale and would make every
// later one look like a rollback).
const DenyCacheMaxFutureSkew = time.Minute

// defaults fills unset fields once (Denied, Stale and Run may run concurrently).
func (s *DenyCacheSource) defaults() {
	s.once.Do(func() {
		if s.Interval <= 0 {
			s.Interval = DefaultDenyCacheInterval
		}
		if s.MaxStale <= 0 {
			s.MaxStale = DefaultDenyCacheMaxStale
		}
		if s.RefetchInterval <= 0 {
			s.RefetchInterval = DefaultDenyCacheRefetchInterval
		}
		if s.Logger == nil {
			s.Logger = slog.Default()
		}
		if s.Now == nil {
			s.Now = time.Now
		}
		if s.Client == nil {
			s.Client = &http.Client{Timeout: 10 * time.Second}
		}
		hc := *s.Client
		// SR-Z33-4: never follow a redirect (a 3xx is an error): the pinned, authenticated server must answer
		hc.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
		s.httpClient = &hc
		pc := hc
		pc.Timeout = DenyCacheLongPollTimeout
		s.pollClient = &pc
		s.logLast, s.logSupp = map[string]time.Time{}, map[string]int{}
	})
}

// CloseIdleConnections closes the source's idle HTTP connections (on shutdown).
func (s *DenyCacheSource) CloseIdleConnections() {
	s.defaults()
	s.httpClient.CloseIdleConnections()
}

// Stats returns the source's counters and ages.
func (s *DenyCacheSource) Stats() DenyCacheStats {
	st := DenyCacheStats{IncarnationChanges: s.incChanges.Load(), RollbacksRejected: s.rollbacks.Load(),
		HotLoopPauses: s.hotLoops.Load(), ContractViolations: s.violations.Load()}
	if p := s.lastOK.Load(); p != nil {
		st.LastSuccess = *p
	}
	if p := s.verAt.Load(); p != nil {
		st.LastVersionChange = *p
	}
	return st
}

// Incarnation returns the incarnation of the last accepted document ("" when none was given).
func (s *DenyCacheSource) Incarnation() string {
	if p := s.inc.Load(); p != nil {
		return *p
	}
	return ""
}

// Version reports the last long-poll version accepted (ok false before the first one).
func (s *DenyCacheSource) Version() (uint64, bool) { return s.ver.Load(), s.haveVer.Load() }

// limited reports whether a log line of class may be written now (at most one per 5 s per class) and how
// many were suppressed since the last one.
func (s *DenyCacheSource) limited(class string) (bool, int) {
	s.logMu.Lock()
	defer s.logMu.Unlock()
	now := time.Now()
	if last, ok := s.logLast[class]; ok && now.Sub(last) < 5*time.Second {
		s.logSupp[class]++
		return false, 0
	}
	n := s.logSupp[class]
	s.logLast[class], s.logSupp[class] = now, 0
	return true, n
}

// Load fetches and applies the cache once. In LongPoll mode it is one long-poll round trip (without a
// version yet it is answered at once; with one it may be held up to DenyCacheLongPollHold).
func (s *DenyCacheSource) Load(ctx context.Context) error {
	s.defaults()
	if (s.File == "") == (s.URL == "") {
		return errors.New("deny cache: set exactly one of file and url")
	}
	if s.LongPoll {
		if s.URL == "" {
			return errors.New("deny cache: long-poll needs url")
		}
		_, err := s.poll(ctx, false)
		return err
	}
	var b []byte
	var err error
	if s.File != "" {
		b, err = os.ReadFile(s.File)
	} else {
		b, err = s.get(ctx)
	}
	if err != nil {
		return fmt.Errorf("deny cache: %w", err)
	}
	_, err = s.apply(b, nil)
	return err
}

// checkStamp applies the CheckContentAge presence and future-skew rules to a generated_at (or 304 header).
func (s *DenyCacheSource) checkStamp(g, now time.Time) error {
	if !s.CheckContentAge {
		return nil
	}
	switch {
	case g.IsZero():
		return errors.New("deny cache: generated_at is required (content age checked)")
	case g.After(now.Add(DenyCacheMaxFutureSkew)):
		return fmt.Errorf("deny cache: generated_at %s is in the future", g.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

// checkBackwards (CheckContentAge, file and poll mode): a generated_at older than the rollback mark.
func (s *DenyCacheSource) checkBackwards(g time.Time) error {
	if s.CheckContentAge && !s.genMark.IsZero() && g.Before(s.genMark) {
		s.rollbacks.Add(1)
		return fmt.Errorf("%w: generated_at %s goes backwards (last accepted %s); if the writer's clock was ahead and has been "+
			"corrected, only a restart of the gateway clears this (readiness is not a liveness probe)", ErrDenyCacheRollback,
			g.UTC().Format(time.RFC3339Nano), s.genMark.UTC().Format(time.RFC3339Nano))
	}
	return nil
}

func (s *DenyCacheSource) rollback(format string, args ...any) error {
	s.rollbacks.Add(1)
	return fmt.Errorf("%w: "+format, append([]any{ErrDenyCacheRollback}, args...)...)
}

func (s *DenyCacheSource) violation(format string, args ...any) error {
	s.violations.Add(1)
	return fmt.Errorf("%w: "+format, append([]any{ErrDenyCacheContract}, args...)...)
}

// raiseContent moves the content age forward to g (never back), or sets it (reset) on an incarnation change.
func (s *DenyCacheSource) raiseContent(g time.Time, reset bool) {
	if p := s.contentAt.Load(); !reset && p != nil && !g.After(*p) {
		return
	}
	s.contentAt.Store(&g)
}

// lpMeta is what a long-poll 200 adds to its body.
type lpMeta struct {
	ver     uint64
	inc     string // DenyCacheIncarnationHeader, validated ("" = absent)
	refetch bool   // the request carried no "after"
	// sent / headers / body: wall-clock times of the request, its response headers and the end of its body
	// (logged with "deny cache loaded": which side of the long poll a version's latency was spent on)
	sent, headers, body time.Time
}

// parseIncarnationHeader validates DenyCacheIncarnationHeader ("" when absent). The value must be the
// canonical decimal form exactly (no surrounding whitespace beyond what HTTP strips, no sign, no leading zeros).
func parseIncarnationHeader(h http.Header) (string, error) {
	vs := h.Values(DenyCacheIncarnationHeader)
	if len(vs) == 0 {
		return "", nil
	}
	if len(vs) > 1 {
		return "", fmt.Errorf("deny cache: %d %s headers", len(vs), DenyCacheIncarnationHeader)
	}
	if _, err := ParseDenyCacheIncarnation(vs[0]); err != nil {
		return "", fmt.Errorf("deny cache: %s: %w", DenyCacheIncarnationHeader, err)
	}
	return vs[0], nil
}

// mustIncarnation is the numeric value of an incarnation already validated (by ParseDenyCache or
// parseIncarnationHeader).
func mustIncarnation(s string) uint64 {
	n, _ := ParseDenyCacheIncarnation(s)
	return n
}

// apply validates a document body (and, from a long-poll 200, its headers) and makes it current. Nothing is
// stored unless every check passes, so a rejected document never refreshes the last successful load. advanced
// reports that (incarnation, version) moved forward (long-poll).
func (s *DenyCacheSource) apply(b []byte, lp *lpMeta) (advanced bool, err error) {
	parse := ParseDenyCache
	if s.TenantEntries {
		parse = ParseDenyCacheTenant
	}
	doc, err := parse(b)
	if err != nil {
		return false, err
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	now := s.Now()
	held := s.Incarnation()
	if lp != nil && lp.inc != doc.Incarnation {
		return false, fmt.Errorf("deny cache: %s %q disagrees with the body's incarnation %q", DenyCacheIncarnationHeader, lp.inc, doc.Incarnation)
	}
	if lp != nil && doc.Incarnation == "" {
		// SR-Z33R2-1 (entitlement D-032): the incarnation is mandatory in long-poll mode, from the first load
		// on, so a long-poll PEP never holds a list without one (no v1 -> incarnation migration state).
		return false, fmt.Errorf("deny cache: long-poll 200 without %s and body incarnation (required, entitlement D-032)",
			DenyCacheIncarnationHeader)
	}
	if held != "" && doc.Incarnation == "" {
		return false, fmt.Errorf("deny cache: document without incarnation (incarnation %s held)", held)
	}
	prevVer, hadVer := s.Version()
	changed := held != "" && doc.Incarnation != held
	g := doc.GeneratedAt
	switch {
	case changed:
		if mustIncarnation(doc.Incarnation) < mustIncarnation(held) {
			// never go back to an older lineage (a replica on a pre-restore incarnation, a replayed response)
			return false, s.rollback("incarnation %s is lower than the held %s; keeping the held list; if the writer's "+
				"incarnation was reset below the held one (e.g. a writer that lost its incarnation floor), only a restart of the "+
				"gateway clears this (readiness is not a liveness probe)", doc.Incarnation, held)
		}
		// A new incarnation resets the marks, so it must prove it is current: a fresh generated_at, whatever
		// CheckContentAge says (a restored-but-old document is refused).
		switch {
		case g.IsZero():
			return false, fmt.Errorf("deny cache: incarnation change to %s without generated_at", doc.Incarnation)
		case g.After(now.Add(DenyCacheMaxFutureSkew)):
			return false, fmt.Errorf("deny cache: incarnation change to %s with generated_at %s in the future", doc.Incarnation,
				g.UTC().Format(time.RFC3339Nano))
		case now.Round(0).Sub(g) > s.MaxStale:
			return false, fmt.Errorf("deny cache: incarnation change to %s with generated_at %s older than max_stale %s (a restored old document)",
				doc.Incarnation, g.UTC().Format(time.RFC3339Nano), s.MaxStale)
		}
	case lp != nil:
		if err := s.checkStamp(g, now); err != nil {
			return false, err
		}
		if hadVer {
			switch {
			case lp.ver < prevVer:
				return false, s.rollback("version %d goes backwards (last accepted %d, incarnation %q); the previous list stays in force; "+
					"if the writer's version store was reset without a new incarnation, only a restart of the gateway clears this "+
					"(readiness is not a liveness probe)", lp.ver, prevVer, held)
			case lp.ver == prevVer && !lp.refetch:
				return false, s.violation("200 at the version held (%d, incarnation %q); keeping the held list", lp.ver, held)
			case lp.ver == prevVer:
				// periodic refetch at the held position: it must carry the held entries; it confirms them
				if entriesDigest(doc) != s.digest {
					return false, s.violation("refetch at the version held (%d) carries other entries; keeping the held list", lp.ver)
				}
				s.raiseContent(g, false)
				s.lastOK.Store(&now)
				s.noteContentAge(now)
				return false, nil
			}
		}
	default: // file / poll mode: generated_at is the only order
		if err := s.checkStamp(g, now); err != nil {
			return false, err
		}
		if err := s.checkBackwards(g); err != nil {
			return false, err
		}
	}
	dl := DenylistFromCache(doc, s.Logger, s.Now)
	if changed || g.After(s.genMark) {
		s.genMark = g
	}
	s.raiseContent(g, changed)
	s.digest = entriesDigest(doc)
	if lp != nil {
		advanced = !hadVer || changed || lp.ver > prevVer
		s.ver.Store(lp.ver)
		s.haveVer.Store(true)
		if advanced {
			s.verAt.Store(&now)
		}
	}
	inc := doc.Incarnation
	s.inc.Store(&inc)
	// lastOK before cur: a reader that sees the new list never sees it as stale
	s.lastOK.Store(&now)
	s.cur.Store(dl)
	s.noteContentAge(now)
	if changed {
		s.incChanges.Add(1)
		if ok, supp := s.limited("incarnation"); ok {
			args := []any{"old_incarnation", held, "new_incarnation", inc, "generated_at", g.UTC().Format(time.RFC3339Nano), "suppressed", supp}
			if lp != nil {
				args = append(args, "old_version", prevVer, "new_version", lp.ver)
			}
			s.Logger.Warn("caep: deny cache writer incarnation changed (state restored); accepted the full document and reset the version high-water mark", args...)
		}
	}
	if gs := g.UTC().Format(time.RFC3339Nano); gs != s.lastSeen.Load() {
		s.lastSeen.Store(gs)
		args := []any{"entries", len(doc.Entries), "generated_at", gs, "doc_version", doc.Version, "incarnation", inc}
		if lp != nil {
			args = append(args, "version", lp.ver)
			if !lp.sent.IsZero() {
				args = append(args, "request_sent", lp.sent.UTC().Format(time.RFC3339Nano),
					"response_headers", lp.headers.UTC().Format(time.RFC3339Nano),
					"response_body", lp.body.UTC().Format(time.RFC3339Nano),
					"applied", time.Now().UTC().Format(time.RFC3339Nano))
			}
		}
		s.Logger.Info("caep: deny cache loaded", args...)
	}
	return advanced, nil
}

// noteContentAge logs (once per episode) that the accepted content is older than MaxStale.
func (s *DenyCacheSource) noteContentAge(now time.Time) {
	if !s.CheckContentAge {
		return
	}
	if s.contentTooOld(now) {
		if !s.contentStaleShown.Swap(true) {
			args := []any{"max_stale", s.MaxStale}
			if p := s.contentAt.Load(); p != nil {
				args = append(args, "generated_at", p.UTC().Format(time.RFC3339Nano))
			}
			s.Logger.Error("caep: deny cache content older than max_stale (the writer stopped its heartbeat); refusing every credential and not ready", args...)
		}
	} else {
		s.contentStaleShown.Store(false)
	}
}

// requestURL is URL with ?v=3 added when the source asks for tenant entries (TenantEntries).
func (s *DenyCacheSource) requestURL() (*url.URL, error) {
	u, err := url.Parse(s.URL)
	if err != nil {
		return nil, err
	}
	if s.TenantEntries {
		q := u.Query()
		q.Set(DenyCacheTenantQuery, DenyCacheTenantQueryValue)
		u.RawQuery = q.Encode()
	}
	return u, nil
}

func (s *DenyCacheSource) get(ctx context.Context) ([]byte, error) {
	u, err := s.requestURL()
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 32<<20))
}

// poll is one long-poll round trip: 200 applies the document, 304 confirms the current one. refetch omits
// "after" (and If-None-Match). advanced reports that (incarnation, version) moved forward.
func (s *DenyCacheSource) poll(ctx context.Context, refetch bool) (advanced bool, err error) {
	u, err := s.requestURL()
	if err != nil {
		return false, fmt.Errorf("deny cache: %w", err)
	}
	seen, have := s.Version()
	conditional := have && !refetch
	if conditional {
		q := u.Query()
		q.Set("after", strconv.FormatUint(seen, 10))
		u.RawQuery = q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return false, fmt.Errorf("deny cache: %w", err)
	}
	if conditional {
		// R2-2: the server can tell whether the PEP is on its incarnation. A version is held only after a
		// long-poll 200, which always carries an incarnation (SR-Z33R2-1), so one is always held here.
		req.Header.Set("If-None-Match", `"`+s.Incarnation()+"."+strconv.FormatUint(seen, 10)+`"`)
	}
	sent := time.Now()
	resp, err := s.pollClient.Do(req)
	if err != nil {
		return false, fmt.Errorf("deny cache: %w", err)
	}
	headers := time.Now()
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotModified {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return false, fmt.Errorf("deny cache: HTTP %d", resp.StatusCode)
	}
	v, err := strconv.ParseUint(strings.TrimSpace(resp.Header.Get(DenyCacheVersionHeader)), 10, 64)
	if err != nil {
		return false, fmt.Errorf("deny cache: HTTP %d without a valid %s header", resp.StatusCode, DenyCacheVersionHeader)
	}
	inc, err := parseIncarnationHeader(resp.Header)
	if err != nil {
		return false, err
	}
	if resp.StatusCode == http.StatusOK {
		b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
		if err != nil {
			return false, fmt.Errorf("deny cache: %w", err)
		}
		return s.apply(b, &lpMeta{ver: v, inc: inc, refetch: !conditional, sent: sent, headers: headers, body: time.Now()})
	}
	// 304: the document we hold is still current
	if !conditional || !s.Loaded() {
		return false, errors.New("deny cache: 304 before any document was loaded (or to a request without after)")
	}
	// SR-Z33R2-1: a 304 must name an incarnation, and one must be held (always true after a long-poll 200);
	// without one held a 304 is an error, never a refetch (no refetch loop at an incarnation never adopted).
	held := s.Incarnation()
	if inc == "" {
		return false, fmt.Errorf("deny cache: 304 without %s (required, entitlement D-032)", DenyCacheIncarnationHeader)
	}
	if held == "" {
		return false, fmt.Errorf("deny cache: 304 of incarnation %s, but no incarnation is held", inc)
	}
	if inc != held {
		// R2-2: the server is on another incarnation than ours. A 304 never changes the incarnation (only a full
		// 200 does): drain this one and refetch the full document at once (no "after"); its 200 decides
		// (a greater incarnation with a fresh generated_at is applied, a lower one is a rollback).
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
		return s.incarnationRefetch(ctx, inc, held)
	}
	s.wmu.Lock()
	defer s.wmu.Unlock()
	if v < seen {
		return false, s.rollback("304 version %d goes backwards (last accepted %d); if the writer's version store was reset without a "+
			"new incarnation, only a restart of the gateway clears this (readiness is not a liveness probe)", v, seen)
	}
	if v != seen {
		return false, fmt.Errorf("deny cache: 304 with version %d, above the version held %d", v, seen)
	}
	now := s.Now()
	var gen *time.Time
	if h := resp.Header.Get(DenyCacheGeneratedAtHeader); h != "" {
		// RFC 3339 UTC, e.g. 2026-10-18T09:12:03.457Z (fractional seconds accepted)
		g, err := time.Parse(time.RFC3339, h)
		if err != nil {
			return false, fmt.Errorf("deny cache: 304 %s: %w", DenyCacheGeneratedAtHeader, err)
		}
		gen = &g
	} else if s.CheckContentAge {
		return false, fmt.Errorf("deny cache: 304 without %s (content age checked)", DenyCacheGeneratedAtHeader)
	}
	if gen != nil {
		if err := s.checkStamp(*gen, now); err != nil {
			return false, err
		}
		s.raiseContent(*gen, false) // content age only, never the rollback mark (SR-Z33-1)
	}
	s.lastOK.Store(&now)
	s.noteContentAge(now)
	return false, nil
}

// incarnationRefetch is the full refetch after a 304 naming incarnation inc while held is held (R2-2), paced
// so that two such refetches start at least DenyCacheIncarnationRefetchFloor apart (R2-3).
func (s *DenyCacheSource) incarnationRefetch(ctx context.Context, inc, held string) (bool, error) {
	s.irMu.Lock()
	wait := DenyCacheIncarnationRefetchFloor - time.Since(s.irAt)
	if s.irAt.IsZero() {
		wait = 0
	}
	if wait > 0 && !sleepCtx(ctx, wait) {
		s.irMu.Unlock()
		return false, fmt.Errorf("deny cache: %w", ctx.Err())
	}
	s.irAt = time.Now()
	s.irMu.Unlock()
	if ok, supp := s.limited("inc-refetch"); ok {
		s.Logger.Warn("caep: deny cache 304 names another incarnation; refetching the full document",
			"held_incarnation", held, "server_incarnation", inc, "suppressed", supp)
	}
	advanced, err := s.poll(ctx, true)
	if err != nil {
		return false, fmt.Errorf("deny cache: refetch after a 304 of incarnation %s (held %s): %w", inc, held, err)
	}
	return advanced, nil
}

// Run reloads every Interval (LongPoll: re-polls after every response, paced) until ctx is done.
func (s *DenyCacheSource) Run(ctx context.Context) {
	s.defaults()
	if s.LongPoll {
		s.runLongPoll(ctx)
		return
	}
	t := time.NewTicker(s.Interval)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if err := s.Load(ctx); err != nil && ctx.Err() == nil {
				s.logLoadError(err)
			}
		}
	}
}

func sleepCtx(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (s *DenyCacheSource) runLongPoll(ctx context.Context) {
	var backoff time.Duration
	lastRefetch := time.Now() // the first load carried no "after"
	for ctx.Err() == nil {
		refetch := time.Since(lastRefetch) >= s.RefetchInterval
		start := time.Now()
		advanced, err := s.poll(ctx, refetch)
		if refetch {
			lastRefetch = time.Now()
		}
		if err == nil {
			backoff = 0
			if advanced {
				continue // re-poll at once with the version just seen
			}
			// SR-Z33-D-2/D-3: a response that did not advance (an early 304, a refetch confirmation) paces
			if gap := DenyCacheHotLoopPause - time.Since(start); gap > 0 {
				s.hotLoops.Add(1)
				if ok, supp := s.limited("pause"); ok {
					v, _ := s.Version()
					s.Logger.Warn("caep: deny cache server answered without a change sooner than the minimum re-poll gap; pacing",
						"version", v, "gap", DenyCacheHotLoopPause, "pauses_total", s.hotLoops.Load(), "suppressed", supp)
				}
				if !sleepCtx(ctx, gap) {
					return
				}
			}
			continue
		}
		if ctx.Err() != nil {
			return
		}
		s.logLoadError(err)
		backoff = nextDenyCacheBackoff(backoff)
		wait := time.Duration(rand.Int64N(int64(backoff) + 1)) // full jitter: [0, backoff]
		if gap := DenyCacheHotLoopPause - time.Since(start); gap > wait {
			wait = gap
		}
		if !sleepCtx(ctx, wait) {
			return
		}
	}
}

// nextDenyCacheBackoff doubles the long-poll error backoff from DenyCacheBackoffMin up to DenyCacheBackoffMax.
func nextDenyCacheBackoff(b time.Duration) time.Duration {
	if b <= 0 {
		return DenyCacheBackoffMin
	}
	return min(2*b, DenyCacheBackoffMax)
}

// logLoadError logs a failed load: a rollback or contract violation always at ERROR, otherwise by state, each
// class at most every 5 s (a long-poll outage retries up to 4 times a second).
func (s *DenyCacheSource) logLoadError(err error) {
	class := "warn"
	switch {
	case errors.Is(err, ErrDenyCacheRollback):
		class = "rollback"
	case errors.Is(err, ErrDenyCacheContract):
		class = "contract"
	case !s.Loaded():
		class = "not-loaded"
	case s.Stale():
		class = "stale"
	}
	ok, suppressed := s.limited("error-" + class)
	if !ok {
		return
	}
	switch class {
	case "rollback":
		s.Logger.Error("caep: deny cache rollback rejected; keeping the previous list", "error", err, "suppressed", suppressed)
	case "contract":
		s.Logger.Error("caep: deny cache server broke the long-poll contract; keeping the previous list", "error", err,
			"violations_total", s.violations.Load(), "suppressed", suppressed)
	case "not-loaded":
		s.Logger.Error("caep: deny cache still not loaded; refusing every credential and not ready", "error", err, "suppressed", suppressed)
	case "stale":
		s.Logger.Error("caep: deny cache stale; refusing every credential and not ready", "error", err, "max_stale", s.MaxStale,
			"suppressed", suppressed)
	default:
		s.Logger.Warn("caep: deny cache reload failed; keeping the previous list", "error", err, "suppressed", suppressed)
	}
}

// Loaded reports that a Load has succeeded at least once.
func (s *DenyCacheSource) Loaded() bool { return s.cur.Load() != nil }

// Stale reports that no Load has succeeded within MaxStale (or, with CheckContentAge, that the content age is
// older than MaxStale). A source that never loaded is stale too (so a consumer checking only Stale also fails
// closed); Loaded tells the two apart.
func (s *DenyCacheSource) Stale() bool {
	s.defaults()
	ok := s.lastOK.Load()
	if ok == nil {
		return true
	}
	now := s.Now()
	if now.Sub(*ok) > s.MaxStale {
		return true
	}
	return s.CheckContentAge && s.contentTooOld(now)
}

// contentTooOld: the content age (newest accepted generated_at or 304 header) is older than MaxStale (wall
// clock: generated_at is the writer's wall time).
func (s *DenyCacheSource) contentTooOld(now time.Time) bool {
	g := s.contentAt.Load()
	return g == nil || now.Round(0).Sub(*g) > s.MaxStale
}

// Ready is the readiness of a PEP enforcing this cache: loaded and not stale. While it is false Denied refuses
// every credential.
func (s *DenyCacheSource) Ready() bool { return s.Loaded() && !s.Stale() }

// Denied implements the PEP check against the last loaded cache. Before the first successful Load it refuses
// every credential (ReasonDenyCacheNotLoaded), and so it does when that load is older than MaxStale
// (ReasonDenyCacheStale): fail closed, never "nothing is revoked". DenyCacheUnavailableReason tells these
// apart from a revocation.
func (s *DenyCacheSource) Denied(c Credential) (string, bool) {
	d := s.cur.Load()
	if d == nil {
		return ReasonDenyCacheNotLoaded, true
	}
	if s.Stale() {
		return ReasonDenyCacheStale, true
	}
	return d.Denied(c)
}
