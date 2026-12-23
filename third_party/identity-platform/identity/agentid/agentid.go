// Package agentid gives an agent (e.g. the cyber-otel collector) its Athenz workload identity
// (ADR-002, ADR-003): it attests with the machine's device certificate, registers an instance with ZTS
// through the vertix device provider, keeps the workload key and certificate in memory, refreshes them
// before expiry, and hands out certificate-bound access tokens. Bootstrap itself reads and writes no
// files; the device key is any crypto.Signer (TPM / PKCS#11 via package keys in production). The file
// helpers (LoadDevice, WriteFiles) are development fallbacks and opt-in outputs; WriteFiles targets must
// pass keys.FileOutput.Check (memory-backed) first.
//
// Certificate SANs (ADR-003):
//
//	CN   <tenant>.<service>
//	URI  spiffe://<tenant>.<base>/ns/<namespace>/sa/<tenant>.<service>
//	URI  athenz://instanceid/<provider>/<instance-id>
//	URI  athenz://hostname/<machine>.<tenant>.<base>
//	DNS  <service>.<tenant-with-dashes>.<base>, <machine>.<tenant>.<base>,
//	     <instance-id>.instanceid.athenz.<tenant>.<base>
package agentid

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/keys"
	"github.com/vertix/identity-platform/identity/principal"
)

// DefaultProvider is the vertix device instance provider.
const DefaultProvider = "sys.auth.vertix-device"

// Config describes the agent and how to reach ZTS.
type Config struct {
	ZTSURL  string         // e.g. https://zts.dev.vertix.internal/zts/v1
	RootCAs *x509.CertPool // verifies the ZTS server certificate

	DeviceChain []*x509.Certificate // device certificate, leaf first (+ intermediates); CA roots not needed
	DeviceKey   crypto.Signer       // device private key (TPM/KMS/in-memory); only signs attestations

	Tenant     string // Athenz domain = tenant slug
	Service    string // Athenz service = agent type, e.g. "cyber-otel"
	Machine    string // machine name; must be attested by the device certificate (<machine>.<tenant>.<base>)
	Namespace  string // environment, e.g. "dev" (SPIFFE namespace)
	BaseDomain string // identity base domain; default "vertix.internal"
	Provider   string // default DefaultProvider
	// InstanceID defaults to "<device-id>-<InstanceSuffix(boot id)>" (ADR-003: instance = device id + boot
	// id), so an agent restarted within one boot re-registers the same instance and a reboot starts a new
	// one. <device-id> is the device certificate's spiffe://<td>/device/<id> segment; the provider refuses
	// any instance id that does not start with "<device-id>-".
	InstanceID string
	// BootID overrides the OS boot id (BootID()) the default instance id is derived from.
	BootID string

	// ExpiryMinutes requests a certificate lifetime (InstanceRegister/RefreshInformation.expiryTime); ZTS
	// and the CLM may lower it (provider limit, policy max). 0: the server default.
	ExpiryMinutes int
	// RefreshBefore: refresh this long before the certificate expires (default: a third of its lifetime).
	RefreshBefore time.Duration
	Timeout       time.Duration // per HTTP request (default 30s)
	Logger        *slog.Logger
	Now           func() time.Time
	// Transport is for tests; its TLS client config is replaced.
	Transport *http.Transport
	// OnRefresh, when set, is called after every successful refresh with the new leaf.
	OnRefresh func(leaf *x509.Certificate)
	// ReregisterAfter: when refreshes keep failing with transport/TLS errors (no HTTP answer from ZTS) for
	// this long, fall back to a fresh registration (default 0: only once the certificate has expired).
	// An HTTP refusal (403/404) never triggers a registration: it means the instance was revoked.
	ReregisterAfter time.Duration
	// Attestation, when set, replaces the device-provider attestation (e.g. the node agent's delegated
	// container attestation for sys.auth.vertix-docker). It receives the new CSR public key.
	Attestation func(ctx context.Context, csrKey crypto.PublicKey) (string, error)
	// NewKey creates the key of each new workload certificate (default keys.NewWorkloadKey, in-memory
	// P-256). An HSM/TPM-backed signer may be returned; WriteFiles and Workload API key delivery then refuse
	// it (keys.ErrNotExportable) and the key never leaves the device.
	NewKey func() (crypto.Signer, error)
	// BootstrapRetryFor retries the first registration for this long (backoff 2s..30s) on errors such
	// as a just-onboarded domain ZTS has not synced yet. Default 0: fail immediately.
	BootstrapRetryFor time.Duration
}

// Identity is a registered agent instance.
type Identity struct {
	cfg Config

	mu       sync.RWMutex
	cert     *tls.Certificate
	leaf     *x509.Certificate
	ztsCA    string // x509CertificateSigner from the last response
	tp       *athenz.TokenProvider
	n        int   // successful refreshes
	reregs   int   // successful fallback registrations
	failures int   // failed refresh/re-register attempts
	revoked  error // set when ZTS refused a refresh of a still-valid certificate (kill switch)
	devChain []*x509.Certificate
	devKey   crypto.Signer
	roots    *x509.CertPool
}

// HTTPError is a non-success answer from ZTS.
type HTTPError struct {
	Op     string // "register" or "refresh"
	Status int
	Body   string
}

func (e *HTTPError) Error() string {
	return fmt.Sprintf("agentid: ZTS %s: HTTP %d: %.300s", e.Op, e.Status, e.Body)
}

// Bootstrap validates cfg and registers the instance with ZTS.
func Bootstrap(ctx context.Context, cfg Config) (*Identity, error) {
	if err := cfg.defaults(); err != nil {
		return nil, err
	}
	id := &Identity{cfg: cfg, devChain: cfg.DeviceChain, devKey: cfg.DeviceKey, roots: cfg.RootCAs}
	deadline := cfg.Now().Add(cfg.BootstrapRetryFor)
	backoff := 2 * time.Second
	for {
		_, err := id.issue(ctx, false)
		if err == nil {
			return id, nil
		}
		if cfg.BootstrapRetryFor <= 0 || cfg.Now().Add(backoff).After(deadline) {
			return nil, err
		}
		cfg.Logger.Warn("agentid: registration failed, retrying", "error", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(backoff):
		}
		if backoff < 30*time.Second {
			backoff *= 2
		}
	}
}

func (c *Config) defaults() error {
	if c.ZTSURL == "" || c.RootCAs == nil || len(c.DeviceChain) == 0 || c.DeviceKey == nil {
		return errors.New("agentid: ZTSURL, RootCAs, DeviceChain and DeviceKey are required")
	}
	if c.Tenant == "" || c.Service == "" || c.Machine == "" || c.Namespace == "" {
		return errors.New("agentid: Tenant, Service, Machine and Namespace are required")
	}
	c.ZTSURL = strings.TrimRight(c.ZTSURL, "/")
	if c.BaseDomain == "" {
		c.BaseDomain = "vertix.internal"
	}
	if c.Provider == "" {
		c.Provider = DefaultProvider
	}
	devID, err := DeviceID(c.DeviceChain[0])
	if err != nil {
		return err
	}
	if c.InstanceID == "" {
		boot := c.BootID
		if boot == "" {
			if boot, err = BootID(); err != nil {
				return err
			}
		}
		c.InstanceID = devID + "-" + InstanceSuffix(boot)
	}
	if !instanceBound(c.InstanceID, devID) {
		return fmt.Errorf("agentid: instance id %q must be %q followed by letters, digits or hyphens (max 63)", c.InstanceID, devID+"-")
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	if c.Logger == nil {
		c.Logger = slog.Default()
	}
	if c.Now == nil {
		c.Now = time.Now
	}
	return nil
}

// Principal is the Athenz principal, e.g. "acme.cyber-otel".
func (i *Identity) Principal() string { return i.cfg.Tenant + "." + i.cfg.Service }

// InstanceID is this instance's id (athenz://instanceid/<provider>/<id>).
func (i *Identity) InstanceID() string { return i.cfg.InstanceID }

// Host is the attested machine host name, <machine>.<tenant>.<base>.
func (i *Identity) Host() string { return i.cfg.Machine + "." + i.cfg.Tenant + "." + i.cfg.BaseDomain }

// SPIFFEID is the agent's SPIFFE ID.
func (i *Identity) SPIFFEID() string {
	return fmt.Sprintf("spiffe://%s.%s/ns/%s/sa/%s", i.cfg.Tenant, i.cfg.BaseDomain, i.cfg.Namespace, i.Principal())
}

// Certificate returns the current workload certificate (full chain, key in memory). Suitable for
// tls.Config.GetClientCertificate.
func (i *Identity) Certificate() (*tls.Certificate, error) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	if i.cert == nil {
		return nil, errors.New("agentid: no certificate")
	}
	return i.cert, nil
}

// GetClientCertificate is for tls.Config.GetClientCertificate: every handshake uses the current
// certificate, so refreshes take effect without restarting the client.
func (i *Identity) GetClientCertificate(*tls.CertificateRequestInfo) (*tls.Certificate, error) {
	return i.Certificate()
}

// NotAfter is the current certificate's expiry.
func (i *Identity) NotAfter() time.Time { return i.Leaf().NotAfter }

// Refreshes is the number of successful refreshes since Bootstrap.
func (i *Identity) Refreshes() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.n
}

// Leaf returns the current workload certificate's leaf.
func (i *Identity) Leaf() *x509.Certificate {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.leaf
}

// SignerChainPEM is the CA chain ZTS returned with the last certificate (x509CertificateSigner).
func (i *Identity) SignerChainPEM() string {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.ztsCA
}

// Token returns a certificate-bound access token for scope ("<domain>:domain", "<domain>:role.<r>").
// Tokens are bound to the CURRENT certificate; a refresh starts a new token cache.
func (i *Identity) Token(ctx context.Context, scope string) (adapter.Token, error) {
	i.mu.RLock()
	tp := i.tp
	i.mu.RUnlock()
	return tp.Token(ctx, adapter.TokenRequest{Scope: scope})
}

// Refresh replaces the key and certificate (re-attested) before the current one expires.
func (i *Identity) Refresh(ctx context.Context) error {
	if err := i.Revoked(); err != nil {
		return err
	}
	leaf, err := i.issue(ctx, true)
	if err != nil {
		if refused(err) && i.cfg.Now().Before(i.Leaf().NotAfter) {
			i.mu.Lock()
			i.revoked = fmt.Errorf("%w: %w", ErrRevoked, err)
			i.mu.Unlock()
			return i.revoked
		}
		return err
	}
	if i.cfg.OnRefresh != nil {
		i.cfg.OnRefresh(leaf)
	}
	return nil
}

// Reregister registers the instance again (POST /instance) with a fresh device attestation and a new key,
// for when the current certificate has expired and can no longer authenticate a refresh. It refuses once
// the instance is Revoked.
// The instance id is unchanged. OnRefresh is called on success.
func (i *Identity) Reregister(ctx context.Context) error {
	if err := i.Revoked(); err != nil {
		return err
	}
	leaf, err := i.issue(ctx, false)
	if err != nil {
		return err
	}
	i.mu.Lock()
	i.reregs++
	i.mu.Unlock()
	if i.cfg.OnRefresh != nil {
		i.cfg.OnRefresh(leaf)
	}
	return nil
}

// Reregistrations is the number of successful fallback registrations (Reregister) since Bootstrap.
func (i *Identity) Reregistrations() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.reregs
}

// Failures is the number of failed refresh or re-registration attempts since Bootstrap.
func (i *Identity) Failures() int {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.failures
}

// ErrRevoked: ZTS refused to refresh this instance while its certificate was still valid (HTTP 403/404:
// the certificate record was deleted, e.g. by k8s/identity/revoke-instance.sh, or ZTS/the provider refused
// the refresh). The instance is treated as revoked: no refresh and no new registration is attempted.
var ErrRevoked = errors.New("agentid: instance revoked (ZTS refused the refresh)")

// Revoked returns a non-nil error (wrapping ErrRevoked) once ZTS refused a refresh of a still-valid
// certificate. It never resets; a new instance needs a new process/operator action.
func (i *Identity) Revoked() error {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.revoked
}

// refused: ZTS answered the refresh with 403 or 404.
func refused(err error) bool {
	var he *HTTPError
	return errors.As(err, &he) && (he.Status == http.StatusForbidden || he.Status == http.StatusNotFound)
}

// transportErr: no HTTP answer at all (connection, TLS, timeout).
func transportErr(err error) bool {
	var he *HTTPError
	return !errors.As(err, &he) && !errors.Is(err, ErrRevoked)
}

// Run refreshes the certificate until ctx is done or the instance is revoked. A failed refresh is retried
// with backoff (1s..5m). Registration again (POST /instance, fresh device attestation) happens ONLY when the
// current certificate has expired locally (e.g. after a CLM/ZTS outage longer than the refresh margin), or
// when refreshes have failed with transport/TLS errors for ReregisterAfter. A 403/404 answer to a refresh
// while the certificate is still valid means the instance was revoked (kill switch): Run logs at ERROR,
// Revoked() reports it, and Run returns without registering again.
func (i *Identity) Run(ctx context.Context) {
	backoff := time.Second
	var transportSince time.Time
	for {
		if rev := i.Revoked(); rev != nil {
			i.cfg.Logger.Error("agentid: instance revoked; not refreshing or registering again", "error", rev, "instance", i.InstanceID())
			return
		}
		wait := i.untilRefresh()
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		op, err := "refresh", error(nil)
		expired := !i.cfg.Now().Before(i.Leaf().NotAfter)
		stuck := i.cfg.ReregisterAfter > 0 && !transportSince.IsZero() && i.cfg.Now().Sub(transportSince) >= i.cfg.ReregisterAfter
		if expired || stuck {
			op, err = "reregister", i.Reregister(ctx)
		} else {
			err = i.Refresh(ctx)
		}
		if rev := i.Revoked(); rev != nil {
			i.cfg.Logger.Error("agentid: instance revoked; stopped refreshing and will not register again",
				"error", rev, "instance", i.InstanceID(), "principal", i.Principal(), "not_after", i.Leaf().NotAfter)
			return
		}
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			i.mu.Lock()
			i.failures++
			n := i.failures
			i.mu.Unlock()
			if !transportErr(err) {
				transportSince = time.Time{}
			} else if transportSince.IsZero() {
				transportSince = i.cfg.Now()
			}
			i.cfg.Logger.Warn("agentid: "+op+" failed", "error", err, "retry_in", backoff, "expired", expired,
				"failures_total", n, "instance", i.InstanceID())
			select {
			case <-ctx.Done():
				return
			case <-time.After(backoff):
			}
			if backoff < 5*time.Minute {
				backoff *= 2
			}
			continue
		}
		backoff, transportSince = time.Second, time.Time{}
		msg := "agentid: certificate refreshed"
		if op == "reregister" {
			msg = "agentid: certificate expired; instance registered again"
		}
		i.cfg.Logger.Info(msg, "principal", i.Principal(), "instance", i.InstanceID(),
			"not_after", i.Leaf().NotAfter, "refreshes", i.Refreshes(), "reregistrations", i.Reregistrations())
	}
}

// SetDevice replaces the device certificate chain and key used for later attestations (e.g. after the
// device certificate was renewed on disk). The device id must not change: the instance id is bound to it.
func (i *Identity) SetDevice(chain []*x509.Certificate, key crypto.Signer) error {
	if len(chain) == 0 || key == nil {
		return errors.New("agentid: SetDevice needs a chain and a key")
	}
	if _, err := jwsAlg(key); err != nil {
		return err
	}
	id, err := DeviceID(chain[0])
	if err != nil {
		return err
	}
	if !instanceBound(i.cfg.InstanceID, id) {
		return fmt.Errorf("agentid: new device certificate is for device %q; instance %s needs a restart", id, i.cfg.InstanceID)
	}
	i.mu.Lock()
	i.devChain, i.devKey = append([]*x509.Certificate(nil), chain...), key
	i.mu.Unlock()
	return nil
}

// SetRootCAs replaces the CA pool that verifies ZTS (e.g. after the platform CA bundle changed on disk).
func (i *Identity) SetRootCAs(pool *x509.CertPool) {
	if pool == nil {
		return
	}
	i.mu.Lock()
	i.roots = pool
	i.mu.Unlock()
}

func (i *Identity) device() ([]*x509.Certificate, crypto.Signer, *x509.CertPool) {
	i.mu.RLock()
	defer i.mu.RUnlock()
	return i.devChain, i.devKey, i.roots
}

func (i *Identity) untilRefresh() time.Duration {
	leaf := i.Leaf()
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	before := i.cfg.RefreshBefore
	if before <= 0 || before >= life {
		before = life / 3
	}
	d := leaf.NotAfter.Add(-before).Sub(i.cfg.Now())
	if d < 0 {
		return 0
	}
	return d
}

// issue registers (refresh=false) or refreshes (refresh=true) with a new key and returns the new leaf.
func (i *Identity) issue(ctx context.Context, refresh bool) (*x509.Certificate, error) {
	_, _, roots := i.device()
	newKey := i.cfg.NewKey
	if newKey == nil {
		newKey = keys.NewWorkloadKey
	}
	key, err := newKey()
	if err != nil {
		return nil, err
	}
	if _, err := jwsAlg(key); err != nil { // the CSR and attestation need an ECDSA or RSA key
		return nil, fmt.Errorf("agentid: workload key: %w", err)
	}
	csrPEM, err := i.csr(key)
	if err != nil {
		return nil, err
	}
	var att string
	if i.cfg.Attestation != nil {
		att, err = i.cfg.Attestation(ctx, key.Public())
	} else {
		att, err = i.attestation(key.Public())
	}
	if err != nil {
		return nil, err
	}
	body := map[string]any{"attestationData": att, "csr": string(csrPEM), "hostname": i.Host(), "namespace": i.cfg.Namespace}
	if i.cfg.ExpiryMinutes > 0 {
		body["expiryTime"] = i.cfg.ExpiryMinutes
	}
	var u string
	var client *http.Client
	if refresh {
		u = fmt.Sprintf("%s/instance/%s/%s/%s/%s", i.cfg.ZTSURL, url.PathEscape(i.cfg.Provider),
			url.PathEscape(i.cfg.Tenant), url.PathEscape(i.cfg.Service), url.PathEscape(i.cfg.InstanceID))
		cur, cerr := i.Certificate()
		if cerr != nil {
			return nil, cerr
		}
		client = i.httpClient(cur)
	} else {
		u = i.cfg.ZTSURL + "/instance"
		body["provider"], body["domain"], body["service"] = i.cfg.Provider, i.cfg.Tenant, i.cfg.Service
		client = i.httpClient(nil)
	}
	raw, _ := json.Marshal(body)
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(raw))
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentid: ZTS: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	want := http.StatusCreated
	if refresh {
		want = http.StatusOK
	}
	if resp.StatusCode != want {
		return nil, &HTTPError{Op: map[bool]string{false: "register", true: "refresh"}[refresh], Status: resp.StatusCode, Body: string(data)}
	}
	var idn struct {
		X509Certificate       string `json:"x509Certificate"`
		X509CertificateSigner string `json:"x509CertificateSigner"`
	}
	if err := json.Unmarshal(data, &idn); err != nil {
		return nil, fmt.Errorf("agentid: ZTS response: %w", err)
	}
	chain := cleanChain(pemDERs(idn.X509Certificate))
	if len(chain) == 0 {
		return nil, errors.New("agentid: ZTS returned no certificate")
	}
	leaf, err := x509.ParseCertificate(chain[0])
	if err != nil {
		return nil, err
	}
	if keys.MatchCertificate(leaf, key) != nil {
		return nil, errors.New("agentid: issued certificate does not certify our key")
	}
	cert := &tls.Certificate{Certificate: chain, PrivateKey: key, Leaf: leaf}
	tp, err := athenz.NewTokenProvider(athenz.TokenProviderConfig{ZTSURL: i.cfg.ZTSURL, RootCAs: roots,
		Certificate: func() (*tls.Certificate, error) { return cert, nil }, Timeout: i.cfg.Timeout, Transport: i.cfg.Transport})
	if err != nil {
		return nil, err
	}
	i.mu.Lock()
	i.cert, i.leaf, i.ztsCA, i.tp = cert, leaf, idn.X509CertificateSigner, tp
	if refresh {
		i.n++
	}
	i.mu.Unlock()
	return leaf, nil
}

func (i *Identity) httpClient(cert *tls.Certificate) *http.Client {
	tr := &http.Transport{}
	if i.cfg.Transport != nil {
		tr = i.cfg.Transport.Clone()
	}
	_, _, roots := i.device()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if cert != nil {
		c := *cert
		tr.TLSClientConfig.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil }
	}
	return &http.Client{Timeout: i.cfg.Timeout, Transport: tr}
}

func (i *Identity) csr(key crypto.Signer) ([]byte, error) {
	base, tenant := i.cfg.BaseDomain, i.cfg.Tenant
	sp, err := url.Parse(i.SPIFFEID())
	if err != nil {
		return nil, err
	}
	inst, _ := url.Parse(fmt.Sprintf("athenz://instanceid/%s/%s", i.cfg.Provider, i.cfg.InstanceID))
	hn, _ := url.Parse("athenz://hostname/" + i.Host())
	uris := []*url.URL{sp, inst, hn}
	// FAB-ID-002: request assurance device-attested (the marker URI SAN the instance provider checks against
	// its attestation and the verifier reads) only when the device certificate carries the CA's hardware key
	// provenance marker. Without it the certificate reads device-file, the level a software key gets in dev.
	if chain, _, _ := i.device(); len(chain) > 0 && principal.HardwareKeyAttested(chain[0]) {
		m, _ := url.Parse(principal.AssuranceURI(principal.AssuranceDeviceAttested))
		uris = append(uris, m)
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: i.Principal()},
		DNSNames: []string{
			fmt.Sprintf("%s.%s.%s", i.cfg.Service, strings.ReplaceAll(tenant, ".", "-"), base),
			i.Host(),
			fmt.Sprintf("%s.instanceid.athenz.%s.%s", i.cfg.InstanceID, tenant, base),
		},
		URIs: uris,
	}, key)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}), nil
}

// attestation is the device-signed JWS the vertix device provider verifies (identity/README.md).
func (i *Identity) attestation(csrKey crypto.PublicKey) (string, error) {
	spki, err := x509.MarshalPKIXPublicKey(csrKey)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(spki)
	devChain, devKey, _ := i.device()
	alg, err := jwsAlg(devKey)
	if err != nil {
		return "", err
	}
	x5c := make([]string, 0, len(devChain))
	for _, c := range devChain {
		x5c = append(x5c, base64.StdEncoding.EncodeToString(c.Raw))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: devKey},
		(&jose.SignerOptions{}).WithHeader("x5c", x5c))
	if err != nil {
		return "", err
	}
	jti := make([]byte, 16)
	_, _ = rand.Read(jti)
	claims, _ := json.Marshal(map[string]any{
		"domain": i.cfg.Tenant, "service": i.cfg.Service, "instance_id": i.cfg.InstanceID,
		"csr_pk": base64.RawURLEncoding.EncodeToString(sum[:]),
		"iat":    i.cfg.Now().Unix(), "jti": hex.EncodeToString(jti), "aud": i.cfg.Provider,
	})
	jws, err := signer.Sign(claims)
	if err != nil {
		return "", err
	}
	return jws.CompactSerialize()
}

func jwsAlg(k crypto.Signer) (jose.SignatureAlgorithm, error) {
	switch pub := k.Public().(type) {
	case *ecdsa.PublicKey:
		switch pub.Curve {
		case elliptic.P256():
			return jose.ES256, nil
		case elliptic.P384():
			return jose.ES384, nil
		}
	case interface{ Size() int }:
		return jose.PS256, nil // RSA
	}
	return "", errors.New("agentid: unsupported device key type")
}

// cleanChain keeps the leaf and each intermediate once, dropping self-signed roots (TLS peers never need
// them and duplicated chains waste every handshake).
func cleanChain(ders [][]byte) [][]byte {
	var out [][]byte
	seen := map[string]bool{}
	for i, d := range ders {
		if seen[string(d)] {
			continue
		}
		seen[string(d)] = true
		if i > 0 {
			if c, err := x509.ParseCertificate(d); err == nil && bytes.Equal(c.RawSubject, c.RawIssuer) && c.CheckSignatureFrom(c) == nil {
				continue
			}
		}
		out = append(out, d)
	}
	return out
}

func pemDERs(s string) [][]byte {
	var out [][]byte
	rest := []byte(s)
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			return out
		}
		if b.Type == "CERTIFICATE" {
			out = append(out, b.Bytes)
		}
	}
}
