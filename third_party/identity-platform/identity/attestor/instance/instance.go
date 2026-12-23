// Package instance is the provider-neutral contract between the Athenz instance-provider service and
// the attestors behind it (device certificate, Docker node agent, Kubernetes PSAT, cloud instance identity,
// TPM 2.0). One HTTPS service hosts several Athenz providers; it routes each InstanceConfirmation to the
// Provider whose Name matches InstanceConfirmation.provider.
//
// It also holds the ADR-003 CSR checks every provider applies once it knows the attested tenant, instance
// and host names (CheckCSR), so the SAN rules are written once.
package instance

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/vertix/identity-platform/identity/principal"
)

// Request is one InstanceConfirmation as an attestor sees it. AttestationData is never logged.
type Request struct {
	Provider        string
	Domain          string
	Service         string
	AttestationData string
	InstanceID      string   // attribute instanceId
	CSRPublicKeyPEM string   // attribute csrPublicKey (class-scheme providers only), may be empty
	SANURIs         []string // attribute sanURI
	SANDNS          []string // attribute sanDNS
	Hostname        string   // attribute hostname
	CertHostname    string   // attribute certHostname
	// Refresh is true for POST /refresh (ZTS has already authenticated the caller with the instance's
	// current certificate), false for a first registration.
	Refresh bool
}

// Athenz InstanceProvider attribute names.
const (
	AttrInstanceID   = "instanceId"
	AttrCSRPublicKey = "csrPublicKey"
	AttrSanURI       = "sanURI"
	AttrSanDNS       = "sanDNS"
	AttrHostname     = "hostname"
	AttrCertHostname = "certHostname"
)

// FromAttributes builds a Request from InstanceConfirmation fields.
func FromAttributes(provider, domain, service, data string, attrs map[string]string, refresh bool) Request {
	r := Request{Provider: provider, Domain: domain, Service: service, AttestationData: data,
		InstanceID: attrs[AttrInstanceID], CSRPublicKeyPEM: attrs[AttrCSRPublicKey],
		Hostname: attrs[AttrHostname], CertHostname: attrs[AttrCertHostname], Refresh: refresh}
	if v := attrs[AttrSanURI]; v != "" {
		r.SANURIs = strings.Split(v, ",")
	}
	if v := attrs[AttrSanDNS]; v != "" {
		r.SANDNS = strings.Split(v, ",")
	}
	return r
}

// Result is a successful attestation.
type Result struct {
	Tenant     string
	InstanceID string
	// Subject is what was attested: device id, pod UID, container id, cloud instance id, EK hash.
	Subject   string
	Assurance string // principal.Assurance*
	// Hosts are the fully qualified host names the evidence proves (lower case). CheckCSR has already
	// limited the request's host names and DNS SANs to these.
	Hosts []string
	// SSHHosts may be attested to ZTS as SSH host principals (device provider only).
	SSHHosts    []string
	CSRKeyBound bool
	// NotAfter is when the evidence credential expires (zero if it has no expiry).
	NotAfter time.Time
	// Claims are non-secret attributes for audit logs (namespace, image digest, account, ...).
	Claims map[string]string
}

// Provider attests instances for one Athenz provider name.
type Provider interface {
	Name() string
	Confirm(ctx context.Context, req Request) (*Result, error)
}

// Error is an attestation rejection with a stable reason code (metrics label). Messages never contain
// attestation data or keys.
type Error struct {
	Reason string
	Detail string
}

func (e *Error) Error() string {
	if e.Detail == "" {
		return "attestation rejected: " + e.Reason
	}
	return "attestation rejected: " + e.Reason + ": " + e.Detail
}

// Reject returns an *Error.
func Reject(reason, format string, a ...any) error {
	return &Error{Reason: reason, Detail: fmt.Sprintf(format, a...)}
}

// Reason codes shared by all providers (providers may add their own).
const (
	ReasonMalformed       = "malformed"
	ReasonUnknownTenant   = "unknown_tenant"
	ReasonChain           = "untrusted_device_cert"
	ReasonTenant          = "tenant_mismatch"
	ReasonSignature       = "bad_signature"
	ReasonClaims          = "claim_mismatch"
	ReasonStale           = "stale"
	ReasonReplay          = "replay"
	ReasonCSRKey          = "csr_key_mismatch"
	ReasonRevoked         = "revoked"
	ReasonRevocation      = "revocation_unavailable"
	ReasonInstanceBinding = "instance_not_device_bound"
	ReasonReplayQuota     = "replay_quota"
	ReasonNotAllowed      = "not_allowed"          // tenant policy does not allow this account/namespace/image/TPM
	ReasonUnavailable     = "verifier_unavailable" // a dependency (API server, JWKS, nonce store) failed: fail closed
	ReasonNonce           = "bad_nonce"
	// ReasonDeviceKey: the device certificate carries no hardware key provenance and the provider requires it
	// (FAB-ID-002: a device-attested identity must not rest on a software / file-held device key).
	ReasonDeviceKey = "device_key_not_hardware"
	// ReasonAssuranceMarker: the CSR's assurance marker URI SAN (principal.AssuranceURI) is malformed,
	// repeated, or names a level other than the one the provider attested (FAB-ID-002).
	ReasonAssuranceMarker = "assurance_marker"
)

// CheckAssuranceMarker holds the CSR's assurance marker (principal.AssuranceURI, a URI SAN that ZTS copies
// into the workload certificate) to the assurance the provider attested: at most one marker, and it must name
// exactly that level. A CSR without a marker passes: the verifier (principal.CertAssurance) then reads a
// device-provider certificate as device-file, so omitting it can only lower the certificate's assurance.
// The instance-provider service applies it to every provider's result, on registration and refresh.
func CheckAssuranceMarker(req Request, attested string) error {
	level, ok := principal.AssuranceMarker(req.SANURIs)
	switch {
	case !ok:
		return Reject(ReasonAssuranceMarker, "CSR carries a malformed or more than one assurance marker URI")
	case level != "" && level != attested:
		return Reject(ReasonAssuranceMarker, "CSR assurance marker %q does not match the attested assurance %q", level, attested)
	}
	return nil
}

// Binding is what a provider has proven about the requested instance; CheckCSR holds the request to it.
type Binding struct {
	Provider    string
	BaseDomain  string // e.g. vertix.internal (service DNS <service>.<domain-with-dashes>.<base>)
	TrustDomain string // tenant SPIFFE trust domain
	Domain      string
	Service     string
	InstanceID  string
	Hosts       []string // attested host names (FQDN)
}

// CheckCSR enforces ADR-003 on the attributes ZTS forwards:
//   - hostname / certHostname / athenz://hostname/<h> must be an attested host;
//   - every DNS SAN is the service name, the instance name (<instance>.instanceid.athenz.<td>) or an
//     attested host;
//   - every spiffe:// URI is in the tenant's trust domain; athenz://instanceid/<provider>/<id> names this
//     provider and the attested instance.
func CheckCSR(b Binding, req Request) error {
	attested := map[string]bool{}
	for _, h := range b.Hosts {
		attested[strings.ToLower(h)] = true
	}
	for _, h := range []string{req.Hostname, req.CertHostname} {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" && !attested[h] {
			return Reject(ReasonClaims, "host name %q is not attested", h)
		}
	}
	for _, raw := range req.SANURIs {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil {
			return Reject(ReasonClaims, "unparsable CSR URI SAN")
		}
		switch u.Scheme {
		case "spiffe":
			id, err := principal.ParseSPIFFEID(raw)
			if err != nil {
				return Reject(ReasonClaims, "CSR SPIFFE URI: %v", err)
			}
			if id.TrustDomain != b.TrustDomain {
				return Reject(ReasonTenant, "CSR SPIFFE trust domain %q is not the tenant's", id.TrustDomain)
			}
		case "athenz":
			switch u.Host {
			case "instanceid":
				if u.Path != "/"+b.Provider+"/"+b.InstanceID {
					return Reject(ReasonClaims, "CSR instanceid URI does not match provider/instance")
				}
			case "hostname":
				if h := strings.ToLower(strings.Trim(u.Path, "/")); !attested[h] {
					return Reject(ReasonClaims, "athenz://hostname/%s is not attested", h)
				}
			}
		}
	}
	serviceDNS := strings.ToLower(b.Service + "." + strings.ReplaceAll(b.Domain, ".", "-") + "." + strings.Trim(b.BaseDomain, "."))
	instanceDNS := strings.ToLower(b.InstanceID + ".instanceid.athenz." + b.TrustDomain)
	for _, d := range req.SANDNS {
		d = strings.ToLower(strings.TrimSpace(d))
		if d == "" || d == serviceDNS || d == instanceDNS || attested[d] {
			continue
		}
		return Reject(ReasonClaims, "CSR DNS name %q is neither the service, the instance nor an attested host", d)
	}
	return nil
}

// SPKIThumbprint returns base64url(SHA-256(SubjectPublicKeyInfo DER)) (the csr_pk value).
func SPKIThumbprint(spkiDER []byte) string {
	sum := sha256.Sum256(spkiDER)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// SPKIThumbprintFromPEM parses a single "PUBLIC KEY" PEM block and returns its thumbprint.
func SPKIThumbprintFromPEM(p string) (string, error) {
	b, rest := pem.Decode([]byte(p))
	if b == nil || b.Type != "PUBLIC KEY" || len(strings.TrimSpace(string(rest))) != 0 {
		return "", errors.New("expected a single PUBLIC KEY PEM block")
	}
	if _, err := x509.ParsePKIXPublicKey(b.Bytes); err != nil {
		return "", err
	}
	return SPKIThumbprint(b.Bytes), nil
}

// CheckCSRKey compares the evidence's csr_pk with the CSR public key ZTS forwarded. It returns bound=true
// when they were compared and matched; when ZTS sent no key it fails if required, else returns false.
func CheckCSRKey(req Request, csrPK string, required bool) (bool, error) {
	if req.CSRPublicKeyPEM == "" {
		if required {
			return false, Reject(ReasonCSRKey, "CSR public key not supplied by requester and binding is required")
		}
		return false, nil
	}
	want, err := SPKIThumbprintFromPEM(req.CSRPublicKeyPEM)
	if err != nil {
		return false, Reject(ReasonCSRKey, "csr public key: %v", err)
	}
	if subtle.ConstantTimeCompare([]byte(want), []byte(csrPK)) != 1 {
		return false, Reject(ReasonCSRKey, "csr_pk does not match the CSR public key")
	}
	return true, nil
}

var dnsLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

// ValidLabel reports whether s is one lower-case DNS label.
func ValidLabel(s string) bool { return dnsLabelRe.MatchString(s) }

// HostInZone returns <label>.<tenant>.<base> (ADR-003 machine name) or "" when label is not a valid DNS
// label after lower-casing.
func HostInZone(label, tenant, base string) string {
	label = strings.ToLower(label)
	if !ValidLabel(label) {
		return ""
	}
	return label + "." + tenant + "." + strings.Trim(base, ".")
}

// TenantTrustDomain returns the tenant's trust domain: an override from tds, else <tenant>.<base>.
func TenantTrustDomain(tenant, base string, tds map[string]string) string {
	if td := tds[tenant]; td != "" {
		return td
	}
	return principal.TrustDomainFor(tenant, base)
}

// TenantOf returns the tenant of an Athenz domain, as a rejection on failure.
func TenantOf(domain string) (string, error) {
	t, err := principal.TenantFromAthenzDomain(domain)
	if err != nil {
		return "", Reject(ReasonMalformed, "%v", err)
	}
	return t, nil
}

func jsonUnmarshal(b []byte, v any) error { return json.Unmarshal(b, v) }
