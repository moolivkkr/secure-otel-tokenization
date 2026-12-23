package athenz

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/attestor"
	"github.com/vertix/identity-platform/identity/principal"
)

// IssuerCapabilities of InstanceIssuer: the certificates it obtains are mTLS client certificates, and ZTS
// issues them only after the instance provider attested the caller. Tokens (and so cert-bound tokens) are
// the TokenProvider's job; token exchange is not implemented.
var IssuerCapabilities = adapter.Capabilities{MTLSClientAuth: true, Attestation: true}

// AttestationRequest is what an InstanceIssuer asks its attestation function to sign for.
type AttestationRequest struct {
	Provider, Domain, Service, InstanceID string
	CSRPublicKey                          crypto.PublicKey
}

// InstanceIssuerConfig configures an InstanceIssuer.
type InstanceIssuerConfig struct {
	ZTSURL   string         // e.g. https://zts.dev.vertix.internal/zts/v1
	RootCAs  *x509.CertPool // verifies the ZTS server certificate
	Provider string         // instance provider (default principal.DeviceAttestationProvider)
	// Attest returns the provider's attestationData for one request (e.g. DeviceAttestation). Required.
	Attest func(ctx context.Context, req AttestationRequest) (string, error)
	// Current returns the instance's current certificate (nil when it has none). With a certificate the
	// issuer refreshes (POST /instance/{provider}/{domain}/{service}/{id}, authenticated with it); without
	// one it registers (POST /instance). Default: always register.
	Current       func() (*tls.Certificate, error)
	ExpiryMinutes int           // requested lifetime (ZTS and the CLM may lower it); 0: server default
	Timeout       time.Duration // per request (default 30s)
	Transport     *http.Transport
	// DeviceID is the attested device's id (DeviceIDFromCert of the device certificate). The device provider
	// accepts only instance ids "<device-id>-<suffix>" (attestor.InstanceBoundToDevice), so with DeviceID set
	// a subject InstanceID of another form is refused before ZTS is called, and an empty one becomes
	// DeviceInstanceID(DeviceID, BootID), the id agentid uses for the same device and boot.
	DeviceID string
	BootID   string
	Now      func() time.Time
}

// ErrInstanceRevoked: ZTS refused (HTTP 403/404) to refresh an instance whose current certificate was still
// valid: the instance was revoked (kill switch, k8s/identity/revoke-instance.sh). As with agentid.ErrRevoked,
// the issuer then refuses every further refresh AND registration for that instance id; a new instance needs
// operator action. Registration happens again only when the current certificate has expired.
var ErrInstanceRevoked = errors.New("athenz: instance revoked (ZTS refused the refresh)")

var deviceIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,128}$`) // attestor's device id rule

// DeviceInstanceID returns "<deviceID>-<16 hex of SHA-256(bootID)>", the device-bound instance id format of
// agentid (stable within one boot, new after a reboot; the raw boot id is not published).
func DeviceInstanceID(deviceID, bootID string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(bootID)))
	return deviceID + "-" + hex.EncodeToString(sum[:8])
}

// DeviceIDFromCert returns the <id> of a device certificate's single spiffe://<td>/device/<id> URI SAN.
func DeviceIDFromCert(leaf *x509.Certificate) (string, error) {
	if leaf == nil {
		return "", errors.New("athenz: no device certificate")
	}
	var ids []string
	for _, u := range leaf.URIs {
		if u.Scheme != "spiffe" {
			continue
		}
		id, ok := strings.CutPrefix(u.Path, "/device/")
		if !ok || !deviceIDRe.MatchString(id) {
			return "", fmt.Errorf("athenz: device SPIFFE ID %q is not spiffe://<td>/device/<id>", u)
		}
		ids = append(ids, id)
	}
	if len(ids) != 1 {
		return "", fmt.Errorf("athenz: device certificate must carry exactly one SPIFFE URI SAN (has %d)", len(ids))
	}
	return ids[0], nil
}

// InstanceIssuer implements adapter.CredentialIssuer over the ZTS instance API (the same register/refresh
// calls agentid makes), so callers holding their own key and CSR can obtain a CLM-signed workload
// certificate through the provider-neutral interface. Nothing is written to disk.
type InstanceIssuer struct {
	cfg     InstanceIssuerConfig
	mu      sync.Mutex
	revoked map[string]error // instance id -> wrapped ErrInstanceRevoked (sticky)
}

var _ adapter.CredentialIssuer = (*InstanceIssuer)(nil)

// NewInstanceIssuer validates cfg.
func NewInstanceIssuer(cfg InstanceIssuerConfig) (*InstanceIssuer, error) {
	u, err := url.Parse(cfg.ZTSURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("athenz: ZTSURL must be an absolute https URL: %q", cfg.ZTSURL)
	}
	if cfg.RootCAs == nil || cfg.Attest == nil {
		return nil, errors.New("athenz: issuer requires RootCAs and Attest")
	}
	cfg.ZTSURL = strings.TrimRight(cfg.ZTSURL, "/")
	if cfg.Provider == "" {
		cfg.Provider = principal.DeviceAttestationProvider
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.ExpiryMinutes < 0 {
		return nil, errors.New("athenz: negative ExpiryMinutes")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.DeviceID != "" && !deviceIDRe.MatchString(cfg.DeviceID) {
		return nil, fmt.Errorf("athenz: invalid DeviceID %q", cfg.DeviceID)
	}
	return &InstanceIssuer{cfg: cfg, revoked: map[string]error{}}, nil
}

// Revoked returns the sticky revocation error (wrapping ErrInstanceRevoked) for an instance id, or nil.
func (i *InstanceIssuer) Revoked(instanceID string) error {
	i.mu.Lock()
	defer i.mu.Unlock()
	return i.revoked[instanceID]
}

// Capabilities implements adapter.CredentialIssuer.
func (i *InstanceIssuer) Capabilities() adapter.Capabilities { return IssuerCapabilities }

// IssueX509 registers or refreshes the instance named by subject with the given CSR and returns the issued
// chain (leaf first, intermediates; self-signed roots dropped). With a current certificate that is still
// valid it refreshes; with none, or an expired one, it registers. A 403/404 refresh answer for a valid
// certificate marks the instance revoked (ErrInstanceRevoked) and nothing more is attempted for it.
// subject must carry Name ("<domain>.<service>", equal to the CSR CN) and InstanceID (or DeviceID must be
// configured, see InstanceIssuerConfig); the CSR must carry the matching
// athenz://instanceid/<provider>/<id> URI and, when subject.SPIFFEID is set, exactly that SPIFFE ID. Host
// becomes the request hostname. The leaf must certify the CSR's key.
func (i *InstanceIssuer) IssueX509(ctx context.Context, csrDER []byte, subject principal.Principal) ([]*x509.Certificate, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("athenz: csr: %w", err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("athenz: csr signature: %w", err)
	}
	dot := strings.LastIndex(subject.Name, ".")
	if dot <= 0 || dot == len(subject.Name)-1 || !ValidDomain(subject.Name) {
		return nil, fmt.Errorf("athenz: subject name %q is not <domain>.<service>", subject.Name)
	}
	domain, service := subject.Name[:dot], subject.Name[dot+1:]
	if csr.Subject.CommonName != subject.Name {
		return nil, fmt.Errorf("athenz: csr CN %q is not %q", csr.Subject.CommonName, subject.Name)
	}
	tenant, err := principal.TenantFromAthenzDomain(domain)
	if err != nil {
		return nil, fmt.Errorf("athenz: %w", err)
	}
	if subject.Tenant != "" && subject.Tenant != tenant {
		return nil, fmt.Errorf("athenz: %q is not in tenant %q", subject.Name, subject.Tenant)
	}
	if subject.InstanceID == "" && i.cfg.DeviceID != "" {
		subject.InstanceID = DeviceInstanceID(i.cfg.DeviceID, i.cfg.BootID)
	}
	if subject.InstanceID == "" || strings.ContainsAny(subject.InstanceID, "/?#") {
		return nil, errors.New("athenz: subject needs a valid InstanceID")
	}
	if i.cfg.DeviceID != "" && !attestor.InstanceBoundToDevice(subject.InstanceID, i.cfg.DeviceID) {
		return nil, fmt.Errorf("athenz: instance id %q is not bound to device %q (<device-id>-<suffix>)", subject.InstanceID, i.cfg.DeviceID)
	}
	if err := i.Revoked(subject.InstanceID); err != nil {
		return nil, err
	}
	wantInst := "athenz://instanceid/" + i.cfg.Provider + "/" + subject.InstanceID
	var spiffe []string
	hasInst := false
	for _, u := range csr.URIs {
		switch {
		case u.String() == wantInst:
			hasInst = true
		case u.Scheme == "spiffe":
			spiffe = append(spiffe, u.String())
		}
	}
	if !hasInst {
		return nil, fmt.Errorf("athenz: csr lacks URI %s", wantInst)
	}
	namespace := ""
	if subject.SPIFFEID != "" {
		if len(spiffe) != 1 || spiffe[0] != subject.SPIFFEID {
			return nil, fmt.Errorf("athenz: csr SPIFFE URIs %v are not exactly %s", spiffe, subject.SPIFFEID)
		}
		id, err := principal.ParseSPIFFEID(subject.SPIFFEID)
		if err != nil {
			return nil, fmt.Errorf("athenz: %w", err)
		}
		if segs := strings.Split(strings.TrimPrefix(id.Path, "/"), "/"); len(segs) == 4 && segs[0] == "ns" && segs[2] == "sa" {
			namespace = segs[1]
		}
	}

	att, err := i.cfg.Attest(ctx, AttestationRequest{Provider: i.cfg.Provider, Domain: domain, Service: service,
		InstanceID: subject.InstanceID, CSRPublicKey: csr.PublicKey})
	if err != nil {
		return nil, fmt.Errorf("athenz: attestation: %w", err)
	}
	var cur *tls.Certificate
	if i.cfg.Current != nil {
		if cur, err = i.cfg.Current(); err != nil {
			return nil, fmt.Errorf("athenz: current certificate: %w", err)
		}
	}
	if cur != nil && !i.cfg.Now().Before(certNotAfter(cur)) {
		cur = nil // expired: it cannot authenticate a refresh; register again with a fresh attestation
	}
	body := map[string]any{"attestationData": att,
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csrDER}))}
	if subject.Host != "" {
		body["hostname"] = subject.Host
	}
	if namespace != "" {
		body["namespace"] = namespace
	}
	if i.cfg.ExpiryMinutes > 0 {
		body["expiryTime"] = i.cfg.ExpiryMinutes
	}
	u, want, op := i.cfg.ZTSURL+"/instance", http.StatusCreated, "register"
	if cur != nil {
		u = fmt.Sprintf("%s/instance/%s/%s/%s/%s", i.cfg.ZTSURL, url.PathEscape(i.cfg.Provider), url.PathEscape(domain),
			url.PathEscape(service), url.PathEscape(subject.InstanceID))
		want, op = http.StatusOK, "refresh"
	} else {
		body["provider"], body["domain"], body["service"] = i.cfg.Provider, domain, service
	}
	raw, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := i.client(cur).Do(req)
	if err != nil {
		return nil, fmt.Errorf("athenz: ZTS %s: %w", op, err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != want {
		err := fmt.Errorf("athenz: ZTS %s: HTTP %d: %.300s", op, resp.StatusCode, data)
		if cur != nil && (resp.StatusCode == http.StatusForbidden || resp.StatusCode == http.StatusNotFound) {
			err = fmt.Errorf("%w: %w", ErrInstanceRevoked, err)
			i.mu.Lock()
			i.revoked[subject.InstanceID] = err
			i.mu.Unlock()
		}
		return nil, err
	}
	var idn struct {
		X509Certificate string `json:"x509Certificate"`
	}
	if err := json.Unmarshal(data, &idn); err != nil {
		return nil, fmt.Errorf("athenz: ZTS response: %w", err)
	}
	chain, err := parseChain(idn.X509Certificate)
	if err != nil {
		return nil, err
	}
	if !samePublicKey(chain[0].PublicKey, csr.PublicKey) {
		return nil, errors.New("athenz: issued certificate does not certify the CSR key")
	}
	return chain, nil
}

func (i *InstanceIssuer) client(cert *tls.Certificate) *http.Client {
	tr := &http.Transport{}
	if i.cfg.Transport != nil {
		tr = i.cfg.Transport.Clone()
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: i.cfg.RootCAs, MinVersion: tls.VersionTLS12}
	tr.DisableKeepAlives = true
	if cert != nil {
		c := *cert
		tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil }
	}
	return &http.Client{Timeout: i.cfg.Timeout, Transport: tr}
}

// parseChain parses a PEM chain, keeping the leaf and each intermediate once and dropping self-signed roots.
func parseChain(s string) ([]*x509.Certificate, error) {
	var out []*x509.Certificate
	seen := map[string]bool{}
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" || seen[string(b.Bytes)] {
			continue
		}
		seen[string(b.Bytes)] = true
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("athenz: ZTS certificate: %w", err)
		}
		if len(out) > 0 && bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil {
			continue
		}
		out = append(out, c)
	}
	if len(out) == 0 {
		return nil, errors.New("athenz: ZTS returned no certificate")
	}
	return out, nil
}

func certNotAfter(c *tls.Certificate) time.Time {
	if c.Leaf != nil {
		return c.Leaf.NotAfter
	}
	if len(c.Certificate) > 0 {
		if l, err := x509.ParseCertificate(c.Certificate[0]); err == nil {
			return l.NotAfter
		}
	}
	return time.Time{} // unknown: treated as expired, so the issuer registers
}

func samePublicKey(a, b crypto.PublicKey) bool {
	type equaler interface{ Equal(crypto.PublicKey) bool }
	e, ok := a.(equaler)
	return ok && e.Equal(b)
}

// DeviceAttestation returns an Attest function producing the vertix device provider's attestation (a
// compact JWS signed with the device key, x5c = the device chain; format in identity/README.md, the same
// agentid sends): claims domain, service, instance_id, csr_pk = base64url(SHA-256(CSR SPKI)), iat, jti,
// aud = provider.
func DeviceAttestation(deviceChain []*x509.Certificate, deviceKey crypto.Signer, now func() time.Time) func(context.Context, AttestationRequest) (string, error) {
	if now == nil {
		now = time.Now
	}
	return func(_ context.Context, r AttestationRequest) (string, error) {
		if len(deviceChain) == 0 || deviceKey == nil {
			return "", errors.New("no device credential")
		}
		spki, err := x509.MarshalPKIXPublicKey(r.CSRPublicKey)
		if err != nil {
			return "", err
		}
		sum := sha256.Sum256(spki)
		alg, err := deviceJWSAlg(deviceKey)
		if err != nil {
			return "", err
		}
		x5c := make([]string, 0, len(deviceChain))
		for _, c := range deviceChain {
			x5c = append(x5c, base64.StdEncoding.EncodeToString(c.Raw))
		}
		signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: deviceKey}, (&jose.SignerOptions{}).WithHeader("x5c", x5c))
		if err != nil {
			return "", err
		}
		jti := make([]byte, 16)
		if _, err := rand.Read(jti); err != nil {
			return "", err
		}
		claims, _ := json.Marshal(map[string]any{
			"domain": r.Domain, "service": r.Service, "instance_id": r.InstanceID,
			"csr_pk": base64.RawURLEncoding.EncodeToString(sum[:]),
			"iat":    now().Unix(), "jti": hex.EncodeToString(jti), "aud": r.Provider,
		})
		jws, err := signer.Sign(claims)
		if err != nil {
			return "", err
		}
		return jws.CompactSerialize()
	}
}

func deviceJWSAlg(k crypto.Signer) (jose.SignatureAlgorithm, error) {
	switch pub := k.Public().(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		}
	case *rsa.PublicKey:
		return jose.PS256, nil
	case ed25519.PublicKey:
		return jose.EdDSA, nil
	}
	return "", errors.New("unsupported device key type")
}
