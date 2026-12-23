package revocation

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"time"
)

// Mode selects client-certificate revocation checking for a verifier.
type Mode string

const (
	// ModeDisabled: no revocation check.
	ModeDisabled Mode = "disabled"
	// ModeFailClosed: a revoked certificate is refused, and so is one whose status cannot be determined
	// (responder down, no OCSP/CRL location, bad response).
	ModeFailClosed Mode = "fail-closed"
	// ModeFailOpen: a revoked certificate is refused; one whose status cannot be determined is accepted
	// and reported through Policy.OnUnavailable.
	ModeFailOpen Mode = "fail-open"
)

// Scope selects which certificates of a verified chain are checked.
type Scope string

const (
	// ScopeChain (default): the leaf and every intermediate. An intermediate that names no OCSP responder
	// and no CRL distribution point cannot be checked and is skipped; the leaf must be checkable.
	ScopeChain Scope = "chain"
	// ScopeLeaf: the leaf only.
	ScopeLeaf Scope = "leaf"
)

// Policy is the revocation policy a certificate verifier applies to a verified client chain. Every
// verifier that accepts client certificates (athenz, oidc) uses it, so the modes behave identically.
// A revoked certificate is always refused when checking is enabled; Mode decides what happens when the
// status is unknown.
type Policy struct {
	Mode  Mode
	Scope Scope
	// Checker defaults to NewHTTPChecker: OCSP (AIA) then CRL (CDP), 5s timeout, OCSP answers cached
	// until min(nextUpdate, 5m), CRLs re-fetched every 5m.
	Checker Checker
	// OnUnavailable is called in fail-open mode when a certificate's status could not be determined.
	OnUnavailable func(cert *x509.Certificate, err error)
}

// Normalize validates p and fills its defaults: an empty Mode is ModeDisabled, an empty Scope is
// ScopeChain, and an enabled policy without a Checker gets an HTTPChecker using now.
func (p *Policy) Normalize(now func() time.Time) error {
	switch p.Mode {
	case "":
		p.Mode = ModeDisabled
	case ModeDisabled, ModeFailClosed, ModeFailOpen:
	default:
		return fmt.Errorf("invalid revocation mode %q (disabled, fail-closed or fail-open)", p.Mode)
	}
	switch p.Scope {
	case "":
		p.Scope = ScopeChain
	case ScopeChain, ScopeLeaf:
	default:
		return fmt.Errorf("invalid revocation scope %q (chain or leaf)", p.Scope)
	}
	if p.Mode != ModeDisabled && p.Checker == nil {
		p.Checker = NewHTTPChecker(Options{Now: now})
	}
	return nil
}

// Enabled reports whether p checks anything.
func (p *Policy) Enabled() bool { return p.Mode != "" && p.Mode != ModeDisabled }

// CheckChain applies p to a verified chain (leaf first, anchor last, as returned by
// x509.Certificate.Verify). It returns nil when checking is disabled.
func (p *Policy) CheckChain(ctx context.Context, verified []*x509.Certificate) error {
	if !p.Enabled() {
		return nil
	}
	if p.Checker == nil {
		return fmt.Errorf("%w: no revocation checker configured", ErrUnavailable)
	}
	for i := 0; i+1 < len(verified); i++ {
		cert := verified[i]
		if i > 0 {
			if p.Scope == ScopeLeaf {
				break
			}
			if len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0 {
				continue // an intermediate that publishes no revocation information
			}
		}
		err := p.Checker.Check(ctx, cert, verified[i+1])
		switch {
		case err == nil:
		case errors.Is(err, ErrRevoked):
			return fmt.Errorf("certificate %d in chain (serial %x) is revoked: %w", i, cert.SerialNumber, ErrRevoked)
		case p.Mode == ModeFailOpen:
			if p.OnUnavailable != nil {
				p.OnUnavailable(cert, err)
			}
		default:
			return fmt.Errorf("certificate %d in chain: %w", i, err)
		}
	}
	return nil
}
