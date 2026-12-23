package attestor

import (
	"context"

	"github.com/vertix/identity-platform/identity/attestor/instance"
)

// DeviceProvider exposes the device-certificate Attestor as an instance.Provider (sys.auth.vertix-device).
type DeviceProvider struct{ A *Attestor }

var _ instance.Provider = DeviceProvider{}

// Name implements instance.Provider.
func (d DeviceProvider) Name() string { return d.A.cfg.Provider }

// Confirm implements instance.Provider.
func (d DeviceProvider) Confirm(ctx context.Context, r instance.Request) (*instance.Result, error) {
	res, err := d.A.Attest(ctx, Request{
		AttestationData: r.AttestationData, Domain: r.Domain, Service: r.Service, InstanceID: r.InstanceID,
		CSRPublicKeyPEM: r.CSRPublicKeyPEM, SANURIs: r.SANURIs, SANDNS: r.SANDNS,
		Hostname: r.Hostname, CertHostname: r.CertHostname,
	})
	if err != nil {
		return nil, err
	}
	return &instance.Result{
		Tenant: res.Tenant, InstanceID: r.InstanceID, Subject: res.DeviceID, Assurance: res.Assurance,
		Hosts: res.DeviceDNSNames, SSHHosts: res.DeviceDNSNames, CSRKeyBound: res.CSRKeyBound, NotAfter: res.NotAfter,
		Claims: map[string]string{"device_id": res.DeviceID, "device_cert_x5t_s256": res.CertSHA256},
	}, nil
}

// NewMemoryReplayStore returns the in-process ReplayStore (max entries, perDevice outstanding jtis per
// device key). Single replica only; see ReplayStore.
func NewMemoryReplayStore(max, perDevice int) ReplayStore {
	if max <= 0 {
		max = 100000
	}
	if perDevice <= 0 {
		perDevice = 64
	}
	return newReplayCache(max, perDevice)
}
