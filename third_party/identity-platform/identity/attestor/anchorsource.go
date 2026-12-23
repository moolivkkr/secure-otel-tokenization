package attestor

import (
	"context"
	"crypto/x509"
	"fmt"
	"sync"
	"time"

	"github.com/vertix/identity-platform/identity/principal"
)

// AnchorSource supplies a tenant's device trust anchors on demand (e.g. the tenant's SPIFFE bundle from
// pki-platform), so onboarding a tenant needs no provider restart. Static Config.Tenants take precedence.
type AnchorSource interface {
	Anchors(ctx context.Context, tenant, trustDomain string) ([]*x509.Certificate, error)
}

const (
	defaultAnchorTTL         = 5 * time.Minute
	defaultAnchorNegativeTTL = 30 * time.Second
)

type anchorEntry struct {
	state   tenantState
	err     error
	expires time.Time
}

type anchorCache struct {
	mu      sync.Mutex
	entries map[string]anchorEntry
}

// dynamicTenant resolves a tenant through cfg.AnchorSource, cached; any error fails closed.
func (a *Attestor) dynamicTenant(ctx context.Context, tenant string) (tenantState, error) {
	now := a.cfg.Now()
	a.anchors.mu.Lock()
	if e, ok := a.anchors.entries[tenant]; ok && now.Before(e.expires) {
		a.anchors.mu.Unlock()
		return e.state, e.err
	}
	a.anchors.mu.Unlock()

	td := principal.TrustDomainFor(tenant, a.cfg.BaseDomain)
	certs, err := a.cfg.AnchorSource.Anchors(ctx, tenant, td)
	var st tenantState
	if err == nil && len(certs) == 0 {
		err = fmt.Errorf("no anchors")
	}
	if err == nil {
		pool := x509.NewCertPool()
		for _, c := range certs {
			pool.AddCert(c)
		}
		st = tenantState{trustDomain: td, roots: pool}
	}
	ttl := a.cfg.AnchorTTL
	if ttl <= 0 {
		ttl = defaultAnchorTTL
	}
	if err != nil {
		ttl = defaultAnchorNegativeTTL
	}
	a.anchors.mu.Lock()
	if a.anchors.entries == nil {
		a.anchors.entries = map[string]anchorEntry{}
	}
	a.anchors.entries[tenant] = anchorEntry{state: st, err: err, expires: now.Add(ttl)}
	a.anchors.mu.Unlock()
	return st, err
}
