package ztslocal

import (
	"context"
	"crypto/x509"
	"encoding/json"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/vertix/identity-platform/identity/attestor"
	"github.com/vertix/identity-platform/identity/attestor/instance"
	"github.com/vertix/identity-platform/identity/principal"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

const maxAttestation = 64 << 10

// userProvider is sys.auth.vertix-user (lakehouse/CONTRACTS.md 6.3): it confirms an instance of
// <tenant>.user.<name> to the holder of that very user's long-term certificate, and nothing else. It is
// also the reference for the real provider, docs/proposals/user-workload-identity.md.
type userProvider struct {
	baseDomain string
	roots      map[string]*x509.CertPool // by tenant
	fresh      *attestor.Attestor        // age and single use of attestations, as for devices
}

func (userProvider) Name() string { return useridentity.Provider }

// Confirm implements instance.Provider.
func (p userProvider) Confirm(ctx context.Context, r instance.Request) (*instance.Result, error) {
	tenant, err := instance.TenantOf(r.Domain)
	if err != nil {
		return nil, err
	}
	roots, ok := p.roots[tenant]
	if !ok {
		return nil, instance.Reject(instance.ReasonUnknownTenant, "tenant %q", tenant)
	}
	if len(r.AttestationData) > maxAttestation {
		return nil, instance.Reject(instance.ReasonMalformed, "attestation too large")
	}
	jws, err := jose.ParseSignedCompact(r.AttestationData, attestor.AllowedAlgorithms)
	if err != nil || len(jws.Signatures) != 1 {
		return nil, instance.Reject(instance.ReasonMalformed, "not a compact JWS with an allowed algorithm")
	}

	// Who signed: a person of this tenant, with a certificate from its CA.
	chains, err := jws.Signatures[0].Protected.Certificates(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil {
		return nil, instance.Reject(instance.ReasonChain, "%v", err)
	}
	leaf := chains[0][0]
	trustDomain := principal.TrustDomainFor(tenant, p.baseDomain)
	certTD, name, err := useridentity.FromLongTerm(leaf)
	if err != nil {
		return nil, instance.Reject(instance.ReasonTenant, "%v", err)
	}
	if certTD != trustDomain {
		return nil, instance.Reject(instance.ReasonTenant, "certificate of %q, not %q", certTD, trustDomain)
	}
	payload, err := jws.Verify(leaf.PublicKey)
	if err != nil {
		return nil, instance.Reject(instance.ReasonSignature, "")
	}

	// What for: only that person's own service.
	if r.Domain != useridentity.Domain(tenant) || r.Service != name {
		return nil, instance.Reject(instance.ReasonNotAllowed, "user %q may not be %s.%s", name, r.Domain, r.Service)
	}
	if !useridentity.InstanceBelongsTo(r.InstanceID, name) {
		return nil, instance.Reject(instance.ReasonInstanceBinding, "instance id is not %s-<16 hex digits>", name)
	}
	var c struct {
		Domain     string `json:"domain"`
		Service    string `json:"service"`
		InstanceID string `json:"instance_id"`
		CSRPK      string `json:"csr_pk"`
		IAT        *int64 `json:"iat"`
		JTI        string `json:"jti"`
		Aud        string `json:"aud"`
	}
	if json.Unmarshal(payload, &c) != nil {
		return nil, instance.Reject(instance.ReasonMalformed, "payload")
	}
	if c.Aud != useridentity.Provider || c.Domain != r.Domain || c.Service != r.Service || c.InstanceID != r.InstanceID {
		return nil, instance.Reject(instance.ReasonClaims, "signed for another provider, service or instance")
	}
	iat, err := p.fresh.CheckFreshness(c.JTI, c.IAT)
	if err != nil {
		return nil, err
	}
	if _, err := instance.CheckCSRKey(r, c.CSRPK, true); err != nil {
		return nil, err
	}

	// What the certificate will say. A person has no host, so no DNS name and no host name at all.
	if len(r.SANDNS) != 0 {
		return nil, instance.Reject(instance.ReasonClaims, "a user certificate has no DNS names")
	}
	if err := instance.CheckCSR(instance.Binding{Provider: useridentity.Provider, BaseDomain: p.baseDomain, TrustDomain: trustDomain,
		Domain: r.Domain, Service: r.Service, InstanceID: r.InstanceID}, r); err != nil {
		return nil, err
	}

	// Last, so that only an attestation that is right in every other way uses up its jti.
	if err := p.fresh.ConsumeJTI(ctx, tenant, "user/"+name, c.JTI, iat); err != nil {
		return nil, err
	}
	return &instance.Result{Tenant: tenant, InstanceID: r.InstanceID, Subject: name, Assurance: principal.AssuranceService,
		CSRKeyBound: true, NotAfter: leaf.NotAfter}, nil
}
