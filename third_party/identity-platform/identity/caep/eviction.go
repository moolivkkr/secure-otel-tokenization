package caep

import (
	"encoding/base64"
	"encoding/json"
	"sort"
	"strings"
)

// Queue overflow never evicts a revocation-class SET (ADR-007 §2 "never drops a revocation"; integration
// event-types.md, RC column). Only SETs whose every event is a resync hint or SSF control event may be evicted
// when a stream's queue is over MaxQueue; everything else, including an unknown type, is kept. RISC
// account-disabled is revocation-class and deliberately absent.
var evictableEventTypes = map[string]bool{
	EventVerification:      true,
	EventStreamUpdated:     true,
	EventTenantCreated:     true,
	EventTenantUpdated:     true,
	EventTenantReactivated: true,
	EventIssuerAdded:       true,
}

// EvictableEventType reports whether an event type may be evicted on queue overflow (legacy forms canonicalized).
func EvictableEventType(t string) bool { return evictableEventTypes[CanonicalEventType(t)] }

// evictableSET reports whether a queued compact-JWS SET may be evicted on overflow: its payload names at least one
// event and every event is evictable. The payload is read without verifying the signature (it is our own queued
// token); anything unreadable is kept.
func evictableSET(token string) bool {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return false
	}
	var p struct {
		Events map[string]json.RawMessage `json:"events"`
	}
	if json.Unmarshal(raw, &p) != nil || len(p.Events) == 0 {
		return false
	}
	for t := range p.Events {
		if !EvictableEventType(t) {
			return false
		}
	}
	return true
}

// revocationClassSET reports whether a queued SET is revocation-class by its event types alone: the same list
// as eviction, read the other way (event-types.md RC column): anything that is not purely resync hints / SSF
// control, including an unknown type or an unreadable token, is revocation-class. Conservative by design: an
// issuer-updated SET is revocation-class here although only some are (trust-registry-events.md §7a); the
// registry's own decision, when the source passed it (Event.Revocation -> QueuedSET.Class), is applied by
// queuedRevocation. Push claims revocation-class SETs first and on a lane of their own (ClaimPush).
func revocationClassSET(token string) bool { return !evictableSET(token) }

// classVariableEventTypes: event types whose class is the source's decision, not the type's (an issuer-updated
// is revocation-class only when it lowers trust, trust-registry-events.md §7a; backlog N12). Every other type
// has a fixed class that a declared class never changes.
var classVariableEventTypes = map[string]bool{EventIssuerUpdated: true}

// fixedRevocationSET reports whether a queued SET is revocation-class whatever class its source declared: it
// names a revocation-class event whose class does not vary, or it is unreadable.
func fixedRevocationSET(token string) bool {
	types, ok := setEventTypes(token)
	if !ok || len(types) == 0 {
		return true
	}
	for _, t := range types {
		c := CanonicalEventType(t)
		if !evictableEventTypes[c] && !classVariableEventTypes[c] {
			return true
		}
	}
	return false
}

// queuedRevocation is the class a store records at Enqueue: the token's (revocationClassSET), except that a
// SET whose only revocation-class events are class-variable (issuer-updated) takes the class its source
// declared (ClassNormal: not revocation-class). ClassRevocation always is.
func queuedRevocation(q QueuedSET) bool {
	switch {
	case q.Class == ClassRevocation:
		return true
	case q.Class == ClassNormal && !fixedRevocationSET(q.Token):
		return false
	default:
		return revocationClassSET(q.Token)
	}
}

// setEventTypes reads a queued SET's event types without verifying it (our own token).
func setEventTypes(token string) ([]string, bool) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, false
	}
	var p struct {
		Events map[string]json.RawMessage `json:"events"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return nil, false
	}
	out := make([]string, 0, len(p.Events))
	for t := range p.Events {
		out = append(out, t)
	}
	return out, true
}

// setSummary reads a queued SET's event types (sorted) and subject tenant for logs, without verifying it (our own
// token); empty when unreadable.
func setSummary(token string) (types []string, tenant string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return nil, ""
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return nil, ""
	}
	var p struct {
		Events map[string]json.RawMessage `json:"events"`
		SubID  SubjectID                  `json:"sub_id"`
	}
	if json.Unmarshal(raw, &p) != nil {
		return nil, ""
	}
	for t := range p.Events {
		types = append(types, t)
	}
	sort.Strings(types)
	return types, p.SubID.TenantID()
}
