package caep

// Estate custom security-event types (RFC 8417 SETs). Canonical list, owners and rules:
// platform-architecture integration/event-types.md (user decision 2026-10-16: URN namespace
// urn:vertix:secevent:<area>:<event>, never a web domain; the area is the owning contract). Standard CAEP /
// RISC / SSF types (https://schemas.openid.net/...) are in set.go and unchanged.

// Trust-registry events (docs/contracts/trust-registry-events.md). identity-sts is the sole sender.
const (
	EventIssuerAdded   = "urn:vertix:secevent:trust:issuer-added"
	EventIssuerUpdated = "urn:vertix:secevent:trust:issuer-updated"
	// EventIssuerRemoved: an issuer left the tenant's trust registry (complex subject with the tenant member,
	// claim issuer; docs/ssf-profile.md "Event types"). Revocation-class (Q7).
	EventIssuerRemoved = "urn:vertix:secevent:trust:issuer-removed"
)

// Tenant lifecycle events (docs/contracts/tenant-lifecycle-events.md). identity-sts is the sole sender; they
// land with the TenantDirectory implementation (Phase 2).
const (
	EventTenantCreated        = "urn:vertix:secevent:tenant:created"
	EventTenantUpdated        = "urn:vertix:secevent:tenant:updated"
	EventTenantSuspended      = "urn:vertix:secevent:tenant:suspended"
	EventTenantReactivated    = "urn:vertix:secevent:tenant:reactivated"
	EventTenantDeprovisioning = "urn:vertix:secevent:tenant:deprovisioning"
	EventTenantDeleted        = "urn:vertix:secevent:tenant:deleted"
)

// The CLM's trust events (pki-platform clm/internal/ssfset; docs/ssf-profile.md "Event types"), complex
// subject with the tenant member. Revocation-class (Q7). The CLM is the sole sender; received by the STS for
// its own state (never relayed).
const (
	// EventCADistrusted: claims ca_id, ca_subject (DN), x509_serial (the CA certificate's).
	EventCADistrusted = "urn:vertix:secevent:pki:ca-distrusted"
	// EventTrustDomainRemoved: claim trust_domain.
	EventTrustDomainRemoved = "urn:vertix:secevent:pki:trust-domain-removed"
)

// LegacyEventTypesAcceptedUntil: the retired https://schemas.vertixcybersolutions.com/secevent/... forms are a
// legacy form accepted until 2026-11-15 (one release after the 2026-10-16 switch), then refused. Receivers
// normalise them to the URN on input (CanonicalEventType); emitters send the URN only (Event.Validate refuses
// a legacy type).
//
// TODO(event-types): after 2026-11-15 delete legacyEventTypes so the legacy form is refused, per
// platform-architecture integration/event-types.md "Migration".
const LegacyEventTypesAcceptedUntil = "2026-11-15"

const legacyEventTypeBase = "https://schemas.vertixcybersolutions.com/secevent/"

// legacyEventTypes maps every retired https form that was specified or sent to its URN. issuer-updated was
// specified under /tenant/ and issuer-removed sent under /trust/: both are the trust area now.
var legacyEventTypes = map[string]string{
	legacyEventTypeBase + "pki/event-type/ca-distrusted":            EventCADistrusted,
	legacyEventTypeBase + "pki/event-type/trust-domain-removed":     EventTrustDomainRemoved,
	legacyEventTypeBase + "trust/event-type/issuer-removed":         EventIssuerRemoved,
	legacyEventTypeBase + "tenant/event-type/issuer-added":          EventIssuerAdded,
	legacyEventTypeBase + "tenant/event-type/issuer-updated":        EventIssuerUpdated,
	legacyEventTypeBase + "tenant/event-type/issuer-removed":        EventIssuerRemoved,
	legacyEventTypeBase + "tenant/event-type/tenant-created":        EventTenantCreated,
	legacyEventTypeBase + "tenant/event-type/tenant-updated":        EventTenantUpdated,
	legacyEventTypeBase + "tenant/event-type/tenant-suspended":      EventTenantSuspended,
	legacyEventTypeBase + "tenant/event-type/tenant-reactivated":    EventTenantReactivated,
	legacyEventTypeBase + "tenant/event-type/tenant-deprovisioning": EventTenantDeprovisioning,
	legacyEventTypeBase + "tenant/event-type/tenant-deleted":        EventTenantDeleted,
}

// CanonicalEventType returns the canonical form of an event type: a legacy
// https://schemas.vertixcybersolutions.com type becomes its urn:vertix:secevent URN (until
// LegacyEventTypesAcceptedUntil); every other value is returned unchanged. Every comparison of event types
// (receivers, the STS inbound allowlist, the Denylist, stream event lists, stored events) goes through it.
func CanonicalEventType(t string) string {
	if u, ok := legacyEventTypes[t]; ok {
		return u
	}
	return t
}

// IsLegacyEventType reports whether t is a retired https://schemas.vertixcybersolutions.com form that
// CanonicalEventType still maps.
func IsLegacyEventType(t string) bool {
	_, ok := legacyEventTypes[t]
	return ok
}

// canonicalEventTypes returns ts in canonical form, without duplicates.
func canonicalEventTypes(ts []string) []string {
	if ts == nil {
		return nil
	}
	out := make([]string, 0, len(ts))
	for _, t := range ts {
		c := CanonicalEventType(t)
		dup := false
		for _, o := range out {
			dup = dup || o == c
		}
		if !dup {
			out = append(out, c)
		}
	}
	return out
}
