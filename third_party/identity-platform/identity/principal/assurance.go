package principal

import (
	"crypto/x509"
	"strings"
)

// DeviceAttestationProvider is the vertix device instance provider (ADR-003). It confirms an instance only
// after a successful device attestation (identity/attestor: device certificate chain, revocation, tenant and
// instance binding). ZTS writes the confirming provider into the workload certificate as
// athenz://instanceid/<provider>/<instance-id> and refuses a CSR naming another provider, so a verified
// ZTS-issued certificate carrying this provider is the signal that its instance was device-attested.
const DeviceAttestationProvider = "sys.auth.vertix-device"

// Vertix instance providers beyond the device provider (identity/attestor/*, ADR-002 §1, ADR-003 runtimes).
const (
	DockerAttestationProvider = "sys.auth.vertix-docker" // container attested by a node agent holding the host device key
	K8sAttestationProvider    = "sys.auth.vertix-k8s"    // pod attested by a projected service-account token
	CloudAttestationProvider  = "sys.auth.vertix-cloud"  // VM attested by AWS IID / GCP identity token / Azure attested data
	TPMAttestationProvider    = "sys.auth.vertix-tpm"    // host attested by TPM 2.0 EK chain + credential activation + quote
)

// ProviderAssurance maps each vertix instance provider to the HIGHEST assurance level its attestation can
// prove. A Docker container's identity is delegated from the host's device certificate, so it is at most
// device-attested. For device-attested providers CertAssurance additionally requires the provider-verified
// assurance marker (AssuranceURI, FAB-ID-002); without it the certificate is device-file.
var ProviderAssurance = map[string]string{
	DeviceAttestationProvider: AssuranceDeviceAttested,
	DockerAttestationProvider: AssuranceDeviceAttested,
	K8sAttestationProvider:    AssuranceK8sAttested,
	CloudAttestationProvider:  AssuranceCloudAttested,
	TPMAttestationProvider:    AssuranceTPMAttested,
}

// AgentAttestationProvider is the instance provider of AI-agent instances (ADR-006 §1, §2; FAB-ID-008): its
// certificates give kind agent.
const AgentAttestationProvider = "sys.auth.vertix-agent"

// ProviderKind maps each vertix instance provider to the Principal v2 kind its certificates give (ADR-006 §1
// "Where kind comes from"): sys.auth.vertix-agent gives agent; device, docker, k8s, cloud and tpm give
// workload (ADR-003 "agents" are node and telemetry agents, kind workload). Any other provider, and a
// certificate with no instance provider (a bare X.509-SVID), gives no kind and is denied.
var ProviderKind = map[string]Kind{
	AgentAttestationProvider:  KindAgent,
	DeviceAttestationProvider: KindWorkload,
	DockerAttestationProvider: KindWorkload,
	K8sAttestationProvider:    KindWorkload,
	CloudAttestationProvider:  KindWorkload,
	TPMAttestationProvider:    KindWorkload,
}

// CertKind maps a VERIFIED Athenz workload certificate to its Principal v2 kind from the single
// athenz://instanceid/<provider>/<id> URI SAN (ZTS writes the confirming provider; see CertAssurance for the
// trust assumption). extraWorkloadProviders are further providers an operator configured as device-attested
// (athenz VerifierConfig.DeviceAttestedProviders): they give workload. Anything else gives "" (deny).
func CertKind(c *x509.Certificate, extraWorkloadProviders ...string) Kind {
	p := InstanceProvider(c)
	if p == "" {
		return ""
	}
	if k, ok := ProviderKind[p]; ok {
		return k
	}
	for _, x := range extraWorkloadProviders {
		if p == x {
			return KindWorkload
		}
	}
	return ""
}

// DeviceKeyHardwarePolicyOID is the certificatePolicies OID a device certificate carries when its issuing CA
// (the CLM) verified at enrollment that the device private key is hardware-resident and non-exportable (TPM
// 2.0 fixedTPM key, PKCS#11 token key). It is the device key's provenance evidence (FAB-ID-002): the device
// attestor gives AssuranceDeviceAttested only to device certificates carrying it. Contract with pki-platform:
// the CLM stamps it only after hardware key attestation and never copies it from a CSR. Arc 59999 is the
// estate's private-enterprise placeholder (pki-platform uses .4 for CA custody levels and .5 for PQC).
const DeviceKeyHardwarePolicyOID = "1.3.6.1.4.1.59999.6.1"

// HardwareKeyAttested reports whether a device certificate carries the CA's hardware key provenance marker
// DeviceKeyHardwarePolicyOID. Only meaningful for a certificate whose chain the caller verified (the device
// attestor); an agent uses it on its own device certificate to decide which assurance marker to request.
func HardwareKeyAttested(leaf *x509.Certificate) bool {
	if leaf == nil {
		return false
	}
	want, err := x509.ParseOID(DeviceKeyHardwarePolicyOID)
	if err != nil {
		return false
	}
	for _, p := range leaf.Policies {
		if p.Equal(want) {
			return true
		}
	}
	return false
}

// AssuranceURIPrefix is the prefix of the assurance marker URI SAN, urn:vertix:assurance:<level>
// (FAB-ID-002). It carries the instance provider's attestation result into the ZTS-issued workload
// certificate: stock ZTS (1.12.47) copies the CSR's URI SANs into the certificate and forwards every one of
// them to the instance provider (attribute sanURI), but writes nothing from the provider's answer into the
// certificate. So the agent requests the level it expects, and the instance provider refuses the
// registration or refresh unless the marker equals the assurance it attested (cmd/instance-provider,
// instance.CheckAssuranceMarker). The verifier (CertAssurance) honours the marker only on a certificate
// whose single athenz://instanceid URI names a device-attested provider, and only to tell device-attested
// from device-file: a marker never raises a certificate above its provider's level, and a missing or
// ambiguous marker means device-file (fail closed). urn:vertix is the estate's private namespace (same
// status as the private-enterprise arc 59999); ZTS accepts the URI because athenz.zts.validate_cert_uri_schemes
// is off (its default); turning it on refuses every CSR carrying the marker.
const AssuranceURIPrefix = "urn:vertix:assurance:"

// AssuranceURI is the marker URI SAN for an assurance level.
func AssuranceURI(level string) string { return AssuranceURIPrefix + level }

// AssuranceMarker returns the level named by the single assurance marker among uris (CSR or certificate URI
// SANs, as strings). No marker gives ("", true); more than one marker (even the same one twice), or a
// malformed one (empty level, a ':' in the level, not exactly the lower-case prefix), gives ("", false).
func AssuranceMarker(uris []string) (level string, ok bool) {
	n := 0
	for _, raw := range uris {
		raw = strings.TrimSpace(raw)
		if !strings.HasPrefix(strings.ToLower(raw), AssuranceURIPrefix) {
			continue
		}
		n++
		l, found := strings.CutPrefix(raw, AssuranceURIPrefix)
		if !found || l == "" || strings.ContainsAny(l, ": /") {
			return "", false
		}
		level = l
	}
	if n > 1 {
		return "", false
	}
	return level, true
}

// certAssuranceMarker is AssuranceMarker over a certificate's URI SANs.
func certAssuranceMarker(c *x509.Certificate) (string, bool) {
	uris := make([]string, 0, len(c.URIs))
	for _, u := range c.URIs {
		uris = append(uris, u.String())
	}
	return AssuranceMarker(uris)
}

// AssuranceRank orders the levels for "at least" policies: none < service = device-file < k8s/cloud-attested <
// device-attested < tpm-attested. Unknown levels rank 0 (as none).
func AssuranceRank(level string) int {
	switch level {
	case AssuranceService, AssuranceDeviceFile:
		return 1
	case AssuranceK8sAttested, AssuranceCloudAttested:
		return 2
	case AssuranceDeviceAttested:
		return 3
	case AssuranceTPMAttested:
		return 4
	}
	return 0
}

// InstanceProvider returns the provider named by the certificate's single athenz://instanceid/<provider>/<id>
// URI SAN, or "" when there is none, more than one, or it is malformed.
func InstanceProvider(c *x509.Certificate) string {
	if c == nil {
		return ""
	}
	provider, n := "", 0
	for _, u := range c.URIs {
		if u.Scheme != "athenz" || u.Host != "instanceid" {
			continue
		}
		n++
		p, id, ok := strings.Cut(strings.TrimPrefix(u.Path, "/"), "/")
		if !ok || p == "" || id == "" || strings.Contains(id, "/") {
			return ""
		}
		provider = p
	}
	if n != 1 {
		return ""
	}
	return provider
}

// CertAssurance maps a VERIFIED workload certificate (chain checked against the tenant's ZTS/CLM issuing
// CA by the caller) to an assurance level from its single athenz://instanceid/<provider>/<id> URI SAN:
// device-attested level when the provider is one of deviceProviders (default: DeviceAttestationProvider),
// else the provider's ProviderAssurance level (tpm-, k8s-, cloud-attested), otherwise AssuranceService. Use it
// only for principals proven by that certificate (mTLS, or a token bound to it via cnf x5t#S256), never for
// plain bearer tokens.
//
// Device key provenance (FAB-ID-002): a device-attested level is AssuranceDeviceAttested only when the
// certificate also carries exactly one assurance marker AssuranceURI(AssuranceDeviceAttested), which the
// instance provider verified equals its attestation result (hardware-resident device key). Otherwise it is
// AssuranceDeviceFile (a dev software key under DEVICE_KEY_POLICY=allow-software, or a provider that does not
// verify the marker), so a PDP can require device-attested and refuse file-key instances.
//
// Trust assumption: only ZTS can obtain certificates with athenz://instanceid URIs from the tenant's
// issuing CA (the CLM policy for that CA must not let EST/device enrollments request athenz:// URIs), and
// ZTS obtains them only after the named provider confirmed the CSR, including its URI SANs.
func CertAssurance(c *x509.Certificate, deviceProviders ...string) string {
	if len(deviceProviders) == 0 {
		deviceProviders = []string{DeviceAttestationProvider}
	}
	p := InstanceProvider(c)
	if p == "" {
		return AssuranceService
	}
	level, ok := ProviderAssurance[p]
	for _, d := range deviceProviders {
		if p == d {
			level, ok = AssuranceDeviceAttested, true
		}
	}
	if !ok {
		return AssuranceService
	}
	if level == AssuranceDeviceAttested {
		if m, ok := certAssuranceMarker(c); !ok || m != AssuranceDeviceAttested {
			return AssuranceDeviceFile
		}
	}
	return level
}
