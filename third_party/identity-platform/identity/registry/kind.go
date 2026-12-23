package registry

import (
	"errors"
	"fmt"
	"slices"

	"github.com/vertix/identity-platform/identity/principal"
)

// Provider names the registry itself must know to classify entries (the adapters own the constants; these
// are the same strings, kept here because the adapters import this package).
const (
	ProviderAthenz    = "athenz"
	ProviderOIDC      = "oidc"
	ProviderSPIFFEJWT = "spiffe-jwt"
)

// OwnProvider reports whether provider is one of the estate's own issuers, which sign the Principal v2 kind in
// the credential (trust-registry.openapi.yaml 1.1.0 "Principal kind"): athenz (the instance provider in the
// ZTS-signed certificate) and spiffe-jwt (the kind claim the STS mint writes). Every other provider is
// external: its subjects get their kind only from the entry's principal_kind.
func OwnProvider(provider string) bool {
	return provider == ProviderAthenz || provider == ProviderSPIFFEJWT
}

// ExternalPrincipalKinds is the closed set an external entry's principal_kind may hold (Q8): never agent
// or device.
var ExternalPrincipalKinds = []principal.Kind{principal.KindUser, principal.KindWorkload}

// ownProviderKinds are the kinds each own issuer may sign (an issuer may only assert its declared kinds):
//   - athenz: workload (device, docker, k8s, cloud, tpm instance providers) and agent (sys.auth.vertix-agent);
//   - spiffe-jwt: the STS mint, which writes the subject's kind: user (a hop-1 user subject re-issued as a
//     JWT-SVID), workload and agent.
//
// No issuer asserts device today (ADR-006 lists it; no producer exists), so a device Principal is denied
// everywhere until one is registered here.
var ownProviderKinds = map[string][]principal.Kind{
	ProviderAthenz:    {principal.KindWorkload, principal.KindAgent},
	ProviderSPIFFEJWT: {principal.KindUser, principal.KindWorkload, principal.KindAgent},
}

// ErrKindNotAllowed: the credential's kind is not one its issuer's registry entry declares (Q8, FAB-ID-004).
var ErrKindNotAllowed = errors.New("registry: principal kind not allowed for this issuer")

// AllowedKinds returns the kinds this issuer may assert: the entry's principal_kind for an external issuer
// (none when it has no principal_kind: its tokens are denied), the provider's declared set for our own
// issuers.
func (i *Issuer) AllowedKinds() []principal.Kind {
	if i == nil {
		return nil
	}
	if !OwnProvider(i.Provider) {
		if i.PrincipalKind == "" {
			return nil
		}
		return []principal.Kind{i.PrincipalKind}
	}
	return slices.Clone(ownProviderKinds[i.Provider])
}

// CheckKind is the registry's kind gate, called by every verifier after it has determined the credential's
// kind: an empty kind is principal.ErrNoKind (deny), a kind the issuer does not declare is ErrKindNotAllowed
// (deny).
func (i *Issuer) CheckKind(k principal.Kind) error {
	if k == "" {
		if i != nil && !OwnProvider(i.Provider) && i.PrincipalKind == "" {
			return fmt.Errorf("%w: external issuer %q has no principal_kind in the trust registry", principal.ErrNoKind, i.Issuer)
		}
		return principal.ErrNoKind
	}
	if !k.Valid() {
		return fmt.Errorf("%w: %q", principal.ErrInvalidKind, k)
	}
	if !slices.Contains(i.AllowedKinds(), k) {
		return fmt.Errorf("%w: issuer %q (provider %s) may assert %v, not %q", ErrKindNotAllowed, i.Issuer, i.Provider, i.AllowedKinds(), k)
	}
	return nil
}

// ExternalKind returns the kind an external issuer's subjects get, checked against a kind claim the token
// may carry: the kind comes from the entry only (V18), and a token that claims a different kind is refused
// (stricter than ignoring it: an issuer may only assert its declared kind; mismatch → deny).
func (i *Issuer) ExternalKind(claimed string) (principal.Kind, error) {
	k := i.PrincipalKind
	if err := i.CheckKind(k); err != nil {
		return "", err
	}
	if claimed != "" && principal.Kind(claimed) != k {
		return "", fmt.Errorf("%w: token claims kind %q but issuer %q is registered as principal_kind %q", ErrKindNotAllowed, claimed, i.Issuer, k)
	}
	return k, nil
}

// Problem is an RFC 9457 problem returned by the registry's write-side validation (the admin write path;
// static and dynamic configuration loads return it wrapped in their error).
type Problem struct {
	Type   string `json:"type"`
	Title  string `json:"title"`
	Status int    `json:"status"`
	Detail string `json:"detail,omitempty"`
	Code   string `json:"code"`
}

func (p *Problem) Error() string {
	return fmt.Sprintf("%s (%d %s): %s", p.Title, p.Status, p.Code, p.Detail)
}

// Problem types of the admin write path (trust-registry.openapi.yaml IssuerEntry.principal_kind
// x-admin-requirements; change control: trust-registry-events.md §1).
const (
	ProblemPrincipalKindNotAllowed = "https://schemas.vertixcybersolutions.com/problems/trust-registry/principal-kind-not-allowed"
	ProblemChangeControlRequired   = "https://schemas.vertixcybersolutions.com/problems/trust-registry/change-control-required"
)

// CheckPrincipalKindWrite validates principal_kind for an entry of provider: allowed only on an external
// entry and only user or workload. Anything else is 422 PRINCIPAL_KIND_NOT_ALLOWED (nothing is published and
// no event is emitted).
func CheckPrincipalKindWrite(provider, principalKind string) error {
	if principalKind == "" {
		return nil
	}
	bad := func(detail string) error {
		return &Problem{Type: ProblemPrincipalKindNotAllowed, Title: "principal_kind not allowed", Status: 422,
			Code: "PRINCIPAL_KIND_NOT_ALLOWED", Detail: detail}
	}
	if OwnProvider(provider) {
		return bad(fmt.Sprintf("principal_kind is never set on a %s entry: our own issuers sign kind in the credential", provider))
	}
	if !slices.Contains(ExternalPrincipalKinds, principal.Kind(principalKind)) {
		return bad(fmt.Sprintf("principal_kind %q: an external issuer may only be registered as user or workload (never agent or device)", principalKind))
	}
	return nil
}
