package registry

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// ChangeControl is the record of the step-up + dual-control approval behind an external (customer IdP)
// entry (trust-registry.openapi.yaml IssuerEntry.principal_kind x-admin-requirements; trust-registry-events.md
// §1): adding an external issuer entry, and setting, changing or removing its principal_kind, take effect only
// after the requesting administrator completed step-up for that operation and a second, distinct
// administrator approved it.
//
// Until the registry service with its admin write path exists (Phase 2, with the TenantDirectory), this is
// config-time dual control: the record travels with the entry in the registry configuration, which is itself
// changed only through a reviewed commit. The registry refuses (fails the load, keeping the previous
// registry) an external entry without a complete record, a record whose requester approved their own change,
// a step-up older than StepUpMaxAge at request time, and a principal_kind change that reuses the previous
// operation id. The operation id is the SET txn of the change's trust events.
type ChangeControl struct {
	OperationID string    `json:"operation_id"`
	RequestedBy string    `json:"requested_by"`
	RequestedAt time.Time `json:"requested_at"`
	StepUp      StepUp    `json:"step_up"`
	ApprovedBy  string    `json:"approved_by"`
	ApprovedAt  time.Time `json:"approved_at"`
	Reason      string    `json:"reason"`
}

// StepUp is the requester's fresh strong re-authentication for the operation: the acr of that
// authentication and its time (OIDC auth_time).
type StepUp struct {
	ACR      string    `json:"acr"`
	AuthTime time.Time `json:"auth_time"`
}

// StepUpMaxAge: the requester's step-up must have happened at most this long before the request.
const StepUpMaxAge = 5 * time.Minute

// Validate checks the record on its own (requester ≠ approver, step-up freshness, ordering).
func (c *ChangeControl) Validate() error {
	if c == nil {
		return &Problem{Type: ProblemChangeControlRequired, Title: "step-up and dual control required", Status: 422,
			Code: "CHANGE_CONTROL_REQUIRED", Detail: "change_control is required for an external issuer entry"}
	}
	var errs []string
	if strings.TrimSpace(c.OperationID) == "" {
		errs = append(errs, "operation_id is required")
	}
	if strings.TrimSpace(c.RequestedBy) == "" || strings.TrimSpace(c.ApprovedBy) == "" {
		errs = append(errs, "requested_by and approved_by are required")
	} else if strings.EqualFold(strings.TrimSpace(c.RequestedBy), strings.TrimSpace(c.ApprovedBy)) {
		errs = append(errs, "the requester cannot approve their own change (dual control)")
	}
	if c.RequestedAt.IsZero() || c.ApprovedAt.IsZero() {
		errs = append(errs, "requested_at and approved_at are required")
	} else if c.ApprovedAt.Before(c.RequestedAt) {
		errs = append(errs, "approved_at is before requested_at")
	}
	switch {
	case strings.TrimSpace(c.StepUp.ACR) == "" || c.StepUp.AuthTime.IsZero():
		errs = append(errs, "step_up.acr and step_up.auth_time are required")
	case !c.RequestedAt.IsZero() && c.StepUp.AuthTime.After(c.RequestedAt):
		errs = append(errs, "step_up.auth_time is after requested_at")
	case !c.RequestedAt.IsZero() && c.RequestedAt.Sub(c.StepUp.AuthTime) > StepUpMaxAge:
		errs = append(errs, fmt.Sprintf("step-up is older than %s at request time", StepUpMaxAge))
	}
	if strings.TrimSpace(c.Reason) == "" {
		errs = append(errs, "reason is required (audit)")
	}
	if len(errs) > 0 {
		return &Problem{Type: ProblemChangeControlRequired, Title: "step-up and dual control required", Status: 422,
			Code: "CHANGE_CONTROL_REQUIRED", Detail: strings.Join(errs, "; ")}
	}
	return nil
}

// ValidateTransition checks that every change from old to next that needs approval carries its own: an
// external entry whose principal_kind was set, changed or removed must carry a change_control with a new
// operation id (a kind change is never smuggled under the approval of an earlier change). A nil old (first
// load) passes. Callers keep the previous registry when it fails.
func ValidateTransition(old, next *Registry) error {
	if old == nil || next == nil {
		return nil
	}
	var errs []error
	for k, n := range next.issuers {
		o, ok := old.issuers[k]
		if !ok || OwnProvider(n.Provider) || o.PrincipalKind == n.PrincipalKind {
			continue
		}
		if n.ChangeControl == nil || (o.ChangeControl != nil && o.ChangeControl.OperationID == n.ChangeControl.OperationID) {
			errs = append(errs, fmt.Errorf("registry: tenant %q iss %q: principal_kind %q -> %q needs a new approved change_control operation",
				k.tenant, k.iss, o.PrincipalKind, n.PrincipalKind))
		}
	}
	return errors.Join(errs...)
}
