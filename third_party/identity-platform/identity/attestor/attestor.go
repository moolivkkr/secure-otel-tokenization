// Package attestor verifies device-certificate attestation data: a compact
// JWS signed by the device private key whose x5c header carries the device
// certificate chain (ADR-002 §1, the reusable attestor library). It is not
// Athenz-specific; the Athenz instance provider is one caller.
//
// Attestation format (JWS compact serialization):
//
//	header:  {"alg":"ES256|ES384|PS256|RS256|EdDSA","x5c":[leaf, intermediates...]}
//	payload: {"domain":"acme.payments","service":"agent","instance_id":"<id>",
//	          "csr_pk":"<base64url(SHA-256(CSR SubjectPublicKeyInfo DER))>",
//	          "iat":<unix seconds>,"jti":"<unique>","aud":"<provider name>"}
//
// Tenant binding rule: the device leaf must carry exactly one URI SAN
// spiffe://<trust-domain>/device/<device-id>, where <trust-domain> is the
// tenant's configured trust domain (default <tenant>.<base-domain>) and the
// tenant is the top-level label of the requested Athenz domain.
//
// Device key provenance rule (FAB-ID-002): the device leaf must carry the certificatePolicies OID
// principal.DeviceKeyHardwarePolicyOID (stamped by the CLM only after verifying at enrollment that the key is
// hardware-resident). Without it the attestation is refused (DeviceKeyRequireHardware, the default); only the
// dev-only DeviceKeyAllowSoftware policy accepts it, with the lower assurance principal.AssuranceDeviceFile.
//
// Instance binding rule (ADR-003, instance = device id + boot id): the instance id must be
// "<device-id>-<suffix>", where <device-id> is the attested device's SPIFFE path segment, so a device can
// only register or refresh instances named after itself.
package attestor

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/attestor/instance"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"
)

// AllowedAlgorithms for attestation JWS. No "none", no HMAC.
var AllowedAlgorithms = []jose.SignatureAlgorithm{jose.ES256, jose.ES384, jose.PS256, jose.RS256, jose.EdDSA}

// CSRKeyBinding controls the csr_pk check.
type CSRKeyBinding string

const (
	// CSRKeyRequired: the requester must supply the CSR public key and it must
	// match csr_pk. Default.
	CSRKeyRequired CSRKeyBinding = "required"
	// CSRKeyIfPresent: compare when the CSR public key is supplied, otherwise
	// rely on jti single use + max age + the other bindings. Needed for an
	// HTTPS-scheme Athenz provider, because ZTS sends csrPublicKey only to
	// class-scheme providers (see README).
	CSRKeyIfPresent CSRKeyBinding = "if-present"
)

// RevocationMode controls revocation checking.
type RevocationMode string

const (
	RevocationFailClosed RevocationMode = "fail-closed" // default
	RevocationDisabled   RevocationMode = "disabled"
)

// DeviceKeyPolicy controls whether a device key without hardware provenance is accepted (FAB-ID-002).
type DeviceKeyPolicy string

const (
	// DeviceKeyRequireHardware refuses a device certificate that does not carry
	// principal.DeviceKeyHardwarePolicyOID (ReasonDeviceKey). Default; the only policy for qa and prod.
	DeviceKeyRequireHardware DeviceKeyPolicy = "require-hardware"
	// DeviceKeyAllowSoftware accepts it with assurance principal.AssuranceDeviceFile. Development only: the
	// instance provider refuses to start with it unless the environment is dev AND APP_ENV=dev.
	DeviceKeyAllowSoftware DeviceKeyPolicy = "allow-software"
)

// ParseDeviceKeyPolicy parses a DEVICE_KEY_POLICY value ("" = DeviceKeyRequireHardware).
func ParseDeviceKeyPolicy(s string) (DeviceKeyPolicy, error) {
	switch p := DeviceKeyPolicy(strings.TrimSpace(s)); p {
	case "":
		return DeviceKeyRequireHardware, nil
	case DeviceKeyRequireHardware, DeviceKeyAllowSoftware:
		return p, nil
	default:
		return "", fmt.Errorf("device key policy %q must be %s or %s", s, DeviceKeyRequireHardware, DeviceKeyAllowSoftware)
	}
}

// HardwareKeyAttested reports whether a (verified) device certificate carries the CA's hardware key
// provenance marker principal.DeviceKeyHardwarePolicyOID.
func HardwareKeyAttested(leaf *x509.Certificate) bool { return principal.HardwareKeyAttested(leaf) }

// TenantConfig holds one tenant's device trust anchors.
type TenantConfig struct {
	Tenant string
	// TrustDomain of device URI SANs; default <tenant>.<BaseDomain>.
	TrustDomain string
	// AnchorsPEM: CA certificates device certs must chain to.
	AnchorsPEM []byte
}

// Config configures an Attestor.
type Config struct {
	Provider      string // expected aud, e.g. "sys.auth.vertix-device"
	BaseDomain    string // e.g. "dev.vertix.internal"
	Tenants       []TenantConfig
	MaxAge        time.Duration // default 5m
	ClockSkew     time.Duration // default 30s, for iat in the future
	CSRKeyBinding CSRKeyBinding // default required
	Revocation    RevocationMode
	// DeviceKeyPolicy: default DeviceKeyRequireHardware (FAB-ID-002).
	DeviceKeyPolicy DeviceKeyPolicy
	// RevocationChecker defaults to NewHTTPRevocationChecker(nil).
	RevocationChecker RevocationChecker
	ReplayCacheSize   int // default 100000
	// ReplayPerDevice bounds the unexpired jtis one device may hold in the replay cache (default 64), so
	// one device cannot fill it and lock the others out. Ignored when ReplayStore is set.
	ReplayPerDevice int
	// ReplayStore replaces the in-process replay cache, e.g. with a store shared by all replicas (see
	// ReplayStore for the HA requirements).
	ReplayStore ReplayStore
	// AnchorSource, when set, supplies anchors for tenants not in Tenants (cached for AnchorTTL,
	// default 5m; failures for 30s and refused).
	AnchorSource AnchorSource
	AnchorTTL    time.Duration
	Now          func() time.Time
}

type tenantState struct {
	trustDomain string
	roots       *x509.CertPool
}

// Attestor verifies attestation data. Safe for concurrent use.
type Attestor struct {
	cfg     Config
	tenants map[string]tenantState
	anchors anchorCache
	replay  ReplayStore
}

// Request is one attestation to check.
type Request struct {
	AttestationData string // compact JWS (never logged)
	Domain          string
	Service         string
	InstanceID      string   // the instance id the requester (ZTS) will put in the cert
	CSRPublicKeyPEM string   // ZTS attribute csrPublicKey (PEM SPKI), may be empty
	SANURIs         []string // ZTS attribute sanURI (CSR URI SANs), may be empty
	SANDNS          []string // ZTS attribute sanDNS (CSR DNS SANs), may be empty
	Hostname        string   // ZTS attribute hostname (InstanceRegisterInformation.hostname), may be empty
	CertHostname    string   // ZTS attribute certHostname (CSR athenz://hostname/ value), may be empty
}

// Result describes a successful attestation.
type Result struct {
	Tenant         string
	DeviceID       string
	DeviceSPIFFEID string
	Assurance      string
	NotAfter       time.Time
	CertSHA256     string // x5t#S256 of the device leaf
	CSRKeyBound    bool   // csr_pk was compared with the CSR public key
	// DeviceDNSNames are the device certificate's DNS SANs: host names the device proved at enrollment
	// (issued under the tenant's CLM policy). The provider may attest them as SSH host principals.
	DeviceDNSNames []string
}

// Error is an attestation rejection with a stable reason code (instance.Error, shared by all providers).
type Error = instance.Error

func reject(reason, format string, a ...any) error { return instance.Reject(reason, format, a...) }

// Reason codes (see package instance).
const (
	ReasonMalformed       = instance.ReasonMalformed
	ReasonUnknownTenant   = instance.ReasonUnknownTenant
	ReasonChain           = instance.ReasonChain
	ReasonTenant          = instance.ReasonTenant
	ReasonSignature       = instance.ReasonSignature
	ReasonClaims          = instance.ReasonClaims
	ReasonStale           = instance.ReasonStale
	ReasonReplay          = instance.ReasonReplay
	ReasonCSRKey          = instance.ReasonCSRKey
	ReasonRevoked         = instance.ReasonRevoked
	ReasonRevocation      = instance.ReasonRevocation
	ReasonInstanceBinding = instance.ReasonInstanceBinding
	ReasonReplayQuota     = instance.ReasonReplayQuota
	ReasonDeviceKey       = instance.ReasonDeviceKey
)

const maxAttestationBytes = 64 << 10

var deviceIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`)

// instanceSuffixRe is the part of an instance id after "<device-id>-" (one DNS label's worth: the
// instance id appears in the <instance-id>.instanceid.athenz.<td> DNS SAN).
var instanceSuffixRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,62})$`)

// InstanceBoundToDevice reports whether instanceID is "<deviceID>-<suffix>" with a non-empty suffix of
// letters, digits and hyphens (at most 63 characters, not starting with a hyphen).
func InstanceBoundToDevice(instanceID, deviceID string) bool {
	suffix, ok := strings.CutPrefix(instanceID, deviceID+"-")
	return ok && deviceID != "" && instanceSuffixRe.MatchString(suffix)
}

// New validates cfg and parses trust anchors.
func New(cfg Config) (*Attestor, error) {
	if cfg.Provider == "" {
		return nil, errors.New("attestor: Provider required")
	}
	if cfg.BaseDomain == "" {
		return nil, errors.New("attestor: BaseDomain required")
	}
	if cfg.MaxAge <= 0 {
		cfg.MaxAge = 5 * time.Minute
	}
	if cfg.ClockSkew <= 0 {
		cfg.ClockSkew = 30 * time.Second
	}
	switch cfg.CSRKeyBinding {
	case "":
		cfg.CSRKeyBinding = CSRKeyRequired
	case CSRKeyRequired, CSRKeyIfPresent:
	default:
		return nil, fmt.Errorf("attestor: invalid CSRKeyBinding %q", cfg.CSRKeyBinding)
	}
	switch cfg.Revocation {
	case "":
		cfg.Revocation = RevocationFailClosed
	case RevocationFailClosed, RevocationDisabled:
	default:
		return nil, fmt.Errorf("attestor: invalid Revocation mode %q", cfg.Revocation)
	}
	if cfg.DeviceKeyPolicy == "" {
		cfg.DeviceKeyPolicy = DeviceKeyRequireHardware
	}
	if _, err := ParseDeviceKeyPolicy(string(cfg.DeviceKeyPolicy)); err != nil {
		return nil, fmt.Errorf("attestor: %w", err)
	}
	if cfg.Revocation == RevocationFailClosed && cfg.RevocationChecker == nil {
		cfg.RevocationChecker = NewHTTPRevocationChecker(nil)
	}
	if cfg.ReplayCacheSize <= 0 {
		cfg.ReplayCacheSize = 100000
	}
	if cfg.ReplayPerDevice <= 0 {
		cfg.ReplayPerDevice = 64
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	// Zero tenants is allowed: every attestation is then refused (unknown tenant) until anchors exist.
	a := &Attestor{cfg: cfg, tenants: map[string]tenantState{}, replay: cfg.ReplayStore}
	if a.replay == nil {
		a.replay = newReplayCache(cfg.ReplayCacheSize, cfg.ReplayPerDevice)
	}
	tds := map[string]string{}
	for _, t := range cfg.Tenants {
		if !principal.ValidTenant(t.Tenant) {
			return nil, fmt.Errorf("attestor: invalid tenant %q", t.Tenant)
		}
		if _, dup := a.tenants[t.Tenant]; dup {
			return nil, fmt.Errorf("attestor: duplicate tenant %q", t.Tenant)
		}
		pool, n, err := registry.ParsePEMBundle(t.AnchorsPEM)
		if err != nil {
			return nil, fmt.Errorf("attestor: tenant %q anchors: %w", t.Tenant, err)
		}
		if n == 0 {
			return nil, fmt.Errorf("attestor: tenant %q has no trust anchors", t.Tenant)
		}
		td := t.TrustDomain
		if td == "" {
			td = principal.TrustDomainFor(t.Tenant, cfg.BaseDomain)
		}
		if _, err := principal.ParseSPIFFEID("spiffe://" + td + "/x"); err != nil {
			return nil, fmt.Errorf("attestor: tenant %q: invalid trust domain %q", t.Tenant, td)
		}
		if other, dup := tds[td]; dup {
			return nil, fmt.Errorf("attestor: trust domain %q used by %q and %q", td, other, t.Tenant)
		}
		tds[td] = t.Tenant
		a.tenants[t.Tenant] = tenantState{trustDomain: td, roots: pool}
	}
	return a, nil
}

type claims struct {
	Domain     string `json:"domain"`
	Service    string `json:"service"`
	InstanceID string `json:"instance_id"`
	CSRPK      string `json:"csr_pk"`
	IAT        *int64 `json:"iat"`
	JTI        string `json:"jti"`
	Aud        string `json:"aud"`
}

// DeviceEvidence is a device-signed JWS whose certificate chain, tenant binding, signature and revocation
// status have been verified (VerifyDevice). The payload is NOT yet checked: the caller owns its claims.
type DeviceEvidence struct {
	Tenant      string
	TrustDomain string
	DeviceID    string
	SPIFFEID    string
	Leaf        *x509.Certificate
	Payload     []byte
	// HardwareKey: the device leaf carries principal.DeviceKeyHardwarePolicyOID (HardwareKeyAttested). The
	// caller applies the policy with CheckDeviceKey.
	HardwareKey bool
}

// VerifyDevice verifies a compact JWS signed by a device key (x5c = device chain) for the tenant of
// domain: chain to the tenant's anchors (clientAuth), device leaf not a CA, exactly one SPIFFE ID
// spiffe://<tenant td>/device/<id>, signature by the leaf key, and (fail-closed) revocation of every
// certificate in the chain. It is shared by the device provider (Attest) and delegated providers such as
// the Docker node agent's (identity/attestor/docker), which sign with the same device key.
func (a *Attestor) VerifyDevice(ctx context.Context, domain, jwsCompact string) (*DeviceEvidence, error) {
	now := a.cfg.Now()
	if jwsCompact == "" || len(jwsCompact) > maxAttestationBytes {
		return nil, reject(ReasonMalformed, "attestation data empty or too large")
	}
	tenant, err := principal.TenantFromAthenzDomain(domain)
	if err != nil {
		return nil, reject(ReasonMalformed, "%v", err)
	}
	ts, ok := a.tenants[tenant]
	if !ok && a.cfg.AnchorSource != nil {
		dts, derr := a.dynamicTenant(ctx, tenant)
		if derr != nil {
			return nil, reject(ReasonUnknownTenant, "tenant %q device trust anchors unavailable: %v", tenant, derr)
		}
		ts, ok = dts, true
	}
	if !ok {
		return nil, reject(ReasonUnknownTenant, "tenant %q has no device trust anchors", tenant)
	}

	jws, err := jose.ParseSignedCompact(jwsCompact, AllowedAlgorithms)
	if err != nil {
		return nil, reject(ReasonMalformed, "jws: %v", err)
	}
	if len(jws.Signatures) != 1 {
		return nil, reject(ReasonMalformed, "exactly one signature required")
	}
	hdr := jws.Signatures[0].Protected
	chains, err := hdr.Certificates(x509.VerifyOptions{
		Roots:       ts.roots,
		CurrentTime: now,
		KeyUsages:   []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	})
	if err != nil {
		return nil, reject(ReasonChain, "%v", err)
	}
	chain := chains[0]
	leaf := chain[0]
	if leaf.IsCA {
		return nil, reject(ReasonChain, "device certificate is a CA")
	}

	devID, err := principal.SingleSPIFFEID(leaf)
	if err != nil {
		return nil, reject(ReasonTenant, "%v", err)
	}
	if devID.TrustDomain != ts.trustDomain {
		return nil, reject(ReasonTenant, "device trust domain %q is not tenant %q's (%q)", devID.TrustDomain, tenant, ts.trustDomain)
	}
	id, found := strings.CutPrefix(devID.Path, "/device/")
	if !found || !deviceIDRe.MatchString(id) {
		return nil, reject(ReasonTenant, "device SPIFFE ID path must be /device/<id>")
	}

	payload, err := jws.Verify(leaf.PublicKey)
	if err != nil {
		return nil, reject(ReasonSignature, "signature does not verify with the device certificate key")
	}
	if a.cfg.Revocation == RevocationFailClosed {
		for i := 0; i+1 < len(chain); i++ {
			if err := a.cfg.RevocationChecker.Check(ctx, chain[i], chain[i+1]); err != nil {
				if errors.Is(err, ErrRevoked) {
					return nil, reject(ReasonRevoked, "certificate %d in chain is revoked", i)
				}
				return nil, reject(ReasonRevocation, "%v", err)
			}
		}
	}
	return &DeviceEvidence{Tenant: tenant, TrustDomain: ts.trustDomain, DeviceID: id, SPIFFEID: devID.String(),
		Leaf: leaf, Payload: payload, HardwareKey: HardwareKeyAttested(leaf)}, nil
}

// CheckDeviceKey applies the device key policy (FAB-ID-002) to verified evidence and returns the assurance
// the attestation earns: AssuranceDeviceAttested for a hardware-attested device key, AssuranceDeviceFile
// for any other key under DeviceKeyAllowSoftware (dev only), otherwise a ReasonDeviceKey rejection. Callers
// run it after their own claim and binding checks (so a refusal for another reason keeps its own reason
// code) and before ConsumeJTI.
func (a *Attestor) CheckDeviceKey(ev *DeviceEvidence) (string, error) {
	switch {
	case ev == nil:
		return "", reject(ReasonMalformed, "no device evidence")
	case ev.HardwareKey:
		return principal.AssuranceDeviceAttested, nil
	case a.cfg.DeviceKeyPolicy == DeviceKeyAllowSoftware:
		return principal.AssuranceDeviceFile, nil
	}
	return "", reject(ReasonDeviceKey, "device certificate carries no hardware key provenance (certificate policy %s): "+
		"a device-attested identity must not rest on a software or file-held device key", principal.DeviceKeyHardwarePolicyOID)
}

// DeviceKeyPolicy is the configured device key policy.
func (a *Attestor) DeviceKeyPolicy() DeviceKeyPolicy { return a.cfg.DeviceKeyPolicy }

// Attest runs every check; any failure returns an *Error and no Result.
func (a *Attestor) Attest(ctx context.Context, req Request) (*Result, error) {
	now := a.cfg.Now()
	if req.AttestationData == "" || len(req.AttestationData) > maxAttestationBytes {
		return nil, reject(ReasonMalformed, "attestation data empty or too large")
	}
	if req.InstanceID == "" {
		return nil, reject(ReasonMalformed, "request has no instance id")
	}
	ev, err := a.VerifyDevice(ctx, req.Domain, req.AttestationData)
	if err != nil {
		return nil, err
	}
	tenant, id, leaf := ev.Tenant, ev.DeviceID, ev.Leaf
	var c claims
	if err := json.Unmarshal(ev.Payload, &c); err != nil {
		return nil, reject(ReasonMalformed, "payload is not a JSON object")
	}
	if c.Aud != a.cfg.Provider {
		return nil, reject(ReasonClaims, "aud %q is not this provider", c.Aud)
	}
	if c.Domain != req.Domain || c.Service != req.Service {
		return nil, reject(ReasonClaims, "domain/service do not match the request")
	}
	if c.InstanceID != req.InstanceID {
		return nil, reject(ReasonClaims, "instance_id does not match the request")
	}
	if !InstanceBoundToDevice(req.InstanceID, id) {
		return nil, reject(ReasonInstanceBinding, "instance id must be %q followed by a suffix (letters, digits, hyphens)", id+"-")
	}
	iat, err := a.checkJTIAndIAT(c.JTI, c.IAT, now)
	if err != nil {
		return nil, err
	}
	if len(c.CSRPK) != 43 {
		return nil, reject(ReasonMalformed, "csr_pk must be base64url(SHA-256) (43 chars)")
	}
	bound, err := instance.CheckCSRKey(instance.Request{CSRPublicKeyPEM: req.CSRPublicKeyPEM}, c.CSRPK, a.cfg.CSRKeyBinding == CSRKeyRequired)
	if err != nil {
		return nil, err
	}
	if err := instance.CheckCSR(instance.Binding{
		Provider: a.cfg.Provider, BaseDomain: a.cfg.BaseDomain, TrustDomain: ev.TrustDomain,
		Domain: req.Domain, Service: req.Service, InstanceID: req.InstanceID, Hosts: leaf.DNSNames,
	}, instance.Request{SANURIs: req.SANURIs, SANDNS: req.SANDNS, Hostname: req.Hostname, CertHostname: req.CertHostname}); err != nil {
		return nil, err
	}
	// Device key provenance (FAB-ID-002) after the claim and binding checks, so their refusals keep their
	// own reason codes.
	assurance, err := a.CheckDeviceKey(ev)
	if err != nil {
		return nil, err
	}
	// Replay check last and atomically, so a jti is consumed only by an
	// attestation that passed every other check.
	if err := a.ConsumeJTI(ctx, tenant, id, c.JTI, iat); err != nil {
		return nil, err
	}

	return &Result{
		Tenant:         tenant,
		DeviceID:       id,
		DeviceSPIFFEID: ev.SPIFFEID,
		Assurance:      assurance,
		NotAfter:       leaf.NotAfter,
		CertSHA256:     principal.CertThumbprint(leaf),
		CSRKeyBound:    bound,
		DeviceDNSNames: append([]string(nil), leaf.DNSNames...),
	}, nil
}

func (a *Attestor) checkJTIAndIAT(jti string, iatp *int64, now time.Time) (time.Time, error) {
	if jti == "" || len(jti) > 256 {
		return time.Time{}, reject(ReasonMalformed, "jti missing or too long")
	}
	if iatp == nil {
		return time.Time{}, reject(ReasonMalformed, "iat missing")
	}
	iat := time.Unix(*iatp, 0)
	if iat.After(now.Add(a.cfg.ClockSkew)) {
		return time.Time{}, reject(ReasonStale, "iat is in the future")
	}
	if now.Sub(iat) > a.cfg.MaxAge {
		return time.Time{}, reject(ReasonStale, "attestation older than %s", a.cfg.MaxAge)
	}
	return iat, nil
}

// CheckFreshness validates jti and iat against MaxAge/ClockSkew (for delegated providers) and returns iat.
func (a *Attestor) CheckFreshness(jti string, iat *int64) (time.Time, error) {
	return a.checkJTIAndIAT(jti, iat, a.cfg.Now())
}

// ConsumeJTI records the attestation jti of a device in the replay store (single use until it could no
// longer pass the max-age check); a replay or a full store is refused.
func (a *Attestor) ConsumeJTI(ctx context.Context, tenant, deviceID, jti string, iat time.Time) error {
	if err := a.replay.Add(ctx, tenant+"|"+deviceID, tenant+"|"+deviceID+"|"+jti, iat.Add(a.cfg.MaxAge+a.cfg.ClockSkew), a.cfg.Now()); err != nil {
		if errors.Is(err, ErrReplayQuota) {
			return reject(ReasonReplayQuota, "%v", err)
		}
		return reject(ReasonReplay, "%v", err)
	}
	return nil
}

// BaseDomain is the configured identity base domain.
func (a *Attestor) BaseDomain() string { return a.cfg.BaseDomain }

// SPKIThumbprint returns base64url(SHA-256(SubjectPublicKeyInfo DER)).
func SPKIThumbprint(spkiDER []byte) string { return instance.SPKIThumbprint(spkiDER) }

// SPKIThumbprintFromPEM parses a "PUBLIC KEY" PEM (as Athenz
// Crypto.extractX509CSRPublicKey produces) and returns its thumbprint.
func SPKIThumbprintFromPEM(p string) (string, error) { return instance.SPKIThumbprintFromPEM(p) }

// CSRThumbprint returns the csr_pk value for a DER CSR (helper for clients).
func CSRThumbprint(csrDER []byte) (string, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return "", err
	}
	return SPKIThumbprint(csr.RawSubjectPublicKeyInfo), nil
}

// AdapterAttestor exposes an Attestor through adapter.Attestor.
type AdapterAttestor struct{ A *Attestor }

var _ adapter.Attestor = AdapterAttestor{}

// EvidenceFormat is the adapter.Evidence format handled here.
const EvidenceFormat = "device-cert-jws"

// Capabilities implements adapter.Attestor.
func (AdapterAttestor) Capabilities() adapter.Capabilities {
	return adapter.Capabilities{Attestation: true}
}

// Attest implements adapter.Attestor. Attributes use the Athenz InstanceProvider names csrPublicKey,
// sanURI, sanDNS (comma separated), hostname and certHostname, so the ADR-003 host checks apply to every
// caller, not only the Athenz provider.
func (x AdapterAttestor) Attest(ctx context.Context, ev adapter.Evidence) (*adapter.Attestation, error) {
	if ev.Format != EvidenceFormat {
		return nil, reject(ReasonMalformed, "unsupported evidence format %q", ev.Format)
	}
	req := Request{
		AttestationData: string(ev.Data), Domain: ev.Domain, Service: ev.Service, InstanceID: ev.InstanceID,
		CSRPublicKeyPEM: ev.Attributes["csrPublicKey"],
		Hostname:        ev.Attributes["hostname"], CertHostname: ev.Attributes["certHostname"],
	}
	if s := ev.Attributes["sanURI"]; s != "" {
		req.SANURIs = strings.Split(s, ",")
	}
	if s := ev.Attributes["sanDNS"]; s != "" {
		req.SANDNS = strings.Split(s, ",")
	}
	r, err := x.A.Attest(ctx, req)
	if err != nil {
		return nil, err
	}
	return &adapter.Attestation{
		Tenant: r.Tenant, Subject: r.DeviceID, SPIFFEID: r.DeviceSPIFFEID, Assurance: r.Assurance, NotAfter: r.NotAfter,
		Attributes: map[string]string{"device_cert_x5t_s256": r.CertSHA256, "csr_key_bound": fmt.Sprint(r.CSRKeyBound),
			"device_key_hardware": fmt.Sprint(r.Assurance == principal.AssuranceDeviceAttested)},
	}, nil
}
