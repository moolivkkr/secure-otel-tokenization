package agentid

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Dual-cert design (docs/adr-003-amendment-dual-svid.md): the Athenz certificate (three URI SANs) stays the
// agent's identity towards ZTS/Athenz; next to it the agent holds a spec-conformant X509-SVID (exactly one
// URI SAN = SPIFFEID()) from the STS (POST /x509svid), for strict SPIFFE consumers (Workload API, go-spiffe,
// java-spiffe, py-spiffe).
//
// The SVID has its OWN key. The Athenz key authenticates instance refreshes and certificate-bound tokens;
// the SVID key is handed to co-located workloads (Workload API, svid-key.pem). Keeping them apart means a
// workload that obtains the SVID key cannot refresh the ZTS instance or mint Athenz tokens, and the SVID
// can be dropped or rotated without touching the Athenz identity. The STS refuses a CSR with the Athenz key.

// SVID is an X509-SVID and its private key.
type SVID struct {
	Chain []*x509.Certificate // leaf first, without the root
	Key   *ecdsa.PrivateKey
}

// NotAfter is the leaf's expiry.
func (s *SVID) NotAfter() time.Time { return s.Chain[0].NotAfter }

// SVIDConfig configures an SVIDSource.
type SVIDConfig struct {
	URL     string                // STS X509-SVID endpoint, e.g. https://sts.identity-dev.svc.cluster.local:8443/x509svid
	RootCAs func() *x509.CertPool // verifies the STS server certificate (current pool; nil: the Identity's)
	// RefreshBefore: fetch a new SVID this long before the current one expires (default: a third of its lifetime).
	RefreshBefore time.Duration
	Timeout       time.Duration // per request (default 30s)
	Logger        *slog.Logger
	Now           func() time.Time
	// Transport is for tests; its TLS client config is replaced.
	Transport *http.Transport
	// OnUpdate is called after every new SVID, and with nil when the SVID was dropped (revocation, expiry).
	OnUpdate func(*SVID)
}

// SVIDSource obtains and refreshes the agent's X509-SVID, authenticated by the Identity's current Athenz
// certificate.
type SVIDSource struct {
	id  *Identity
	cfg SVIDConfig

	mu      sync.RWMutex
	cur     *SVID
	n       int
	rotated chan struct{}
}

// NewSVIDSource validates cfg.
func NewSVIDSource(id *Identity, cfg SVIDConfig) (*SVIDSource, error) {
	if id == nil {
		return nil, errors.New("agentid: SVIDSource needs an Identity")
	}
	if u, err := url.Parse(cfg.URL); err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("agentid: X509-SVID URL must be https: %q", cfg.URL)
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	if cfg.Logger == nil {
		cfg.Logger = id.cfg.Logger
	}
	if cfg.Now == nil {
		cfg.Now = id.cfg.Now
	}
	return &SVIDSource{id: id, cfg: cfg, rotated: make(chan struct{}, 1)}, nil
}

// Current returns the current SVID (nil: none).
func (s *SVIDSource) Current() *SVID {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cur
}

// Fetches is the number of SVIDs obtained.
func (s *SVIDSource) Fetches() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.n
}

// Rotated tells the source the Athenz certificate changed: a new SVID (capped at the new certificate's
// NotAfter) is fetched at once by Run.
func (s *SVIDSource) Rotated() {
	select {
	case s.rotated <- struct{}{}:
	default:
	}
}

// Drop forgets the SVID (kill switch, expiry) and reports nil to OnUpdate.
func (s *SVIDSource) Drop() {
	s.mu.Lock()
	had := s.cur != nil
	s.cur = nil
	s.mu.Unlock()
	if had && s.cfg.OnUpdate != nil {
		s.cfg.OnUpdate(nil)
	}
}

// Fetch obtains a new SVID with a new key and makes it current.
func (s *SVIDSource) Fetch(ctx context.Context) (*SVID, error) {
	if err := s.id.Revoked(); err != nil {
		return nil, err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	want := s.id.SPIFFEID()
	u, err := url.Parse(want)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{URIs: []*url.URL{u}}, key)
	if err != nil {
		return nil, err
	}
	body, _ := json.Marshal(map[string]string{"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der}))})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, s.cfg.URL, bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	resp, err := s.client().Do(req)
	if err != nil {
		return nil, fmt.Errorf("agentid: X509-SVID: %w", err)
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return nil, &HTTPError{Op: "x509svid", Status: resp.StatusCode, Body: string(data)}
	}
	var out struct {
		SPIFFEID string `json:"spiffe_id"`
		X509SVID string `json:"x509_svid"`
	}
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("agentid: X509-SVID response: %w", err)
	}
	var chain []*x509.Certificate
	for _, d := range cleanChain(pemDERs(out.X509SVID)) {
		c, err := x509.ParseCertificate(d)
		if err != nil {
			return nil, err
		}
		chain = append(chain, c)
	}
	if err := s.check(chain, key, want); err != nil {
		return nil, err
	}
	if err := s.id.Revoked(); err != nil { // revoked while the request was in flight
		return nil, err
	}
	sv := &SVID{Chain: chain, Key: key}
	s.mu.Lock()
	s.cur = sv
	s.n++
	s.mu.Unlock()
	if s.cfg.OnUpdate != nil {
		s.cfg.OnUpdate(sv)
	}
	return sv, nil
}

// check: the STS answered with an X509-SVID for our key and ID that ends with the Athenz certificate.
func (s *SVIDSource) check(chain []*x509.Certificate, key *ecdsa.PrivateKey, want string) error {
	if len(chain) == 0 {
		return errors.New("agentid: X509-SVID: no certificate")
	}
	leaf := chain[0]
	if pub, ok := leaf.PublicKey.(*ecdsa.PublicKey); !ok || !pub.Equal(&key.PublicKey) {
		return errors.New("agentid: X509-SVID does not certify our key")
	}
	if len(leaf.URIs) != 1 || leaf.URIs[0].String() != want || len(leaf.DNSNames) > 0 || len(leaf.IPAddresses) > 0 || len(leaf.EmailAddresses) > 0 {
		return fmt.Errorf("agentid: X509-SVID SANs %v %v, want exactly %s", leaf.URIs, leaf.DNSNames, want)
	}
	if ath := s.id.Leaf(); ath != nil && leaf.NotAfter.After(ath.NotAfter) {
		return errors.New("agentid: X509-SVID outlives the Athenz certificate")
	}
	if !s.cfg.Now().Before(leaf.NotAfter) {
		return errors.New("agentid: X509-SVID already expired")
	}
	return nil
}

func (s *SVIDSource) client() *http.Client {
	tr := &http.Transport{}
	if s.cfg.Transport != nil {
		tr = s.cfg.Transport.Clone()
	}
	var roots *x509.CertPool
	if s.cfg.RootCAs != nil {
		roots = s.cfg.RootCAs()
	}
	if roots == nil {
		_, _, roots = s.id.device()
	}
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12, GetClientCertificate: s.id.GetClientCertificate}
	return &http.Client{Timeout: s.cfg.Timeout, Transport: tr}
}

func (s *SVIDSource) untilRefresh() time.Duration {
	cur := s.Current()
	if cur == nil {
		return 0
	}
	leaf := cur.Chain[0]
	life := leaf.NotAfter.Sub(leaf.NotBefore)
	before := s.cfg.RefreshBefore
	if before <= 0 || before >= life {
		before = life / 3
	}
	return max(leaf.NotAfter.Add(-before).Sub(s.cfg.Now()), 0)
}

// Run keeps the SVID current until ctx is done or the instance is revoked: a new SVID before the current one
// expires and after every Athenz rotation (Rotated). Failures are retried with backoff (1s..5m); an SVID
// that expires meanwhile is dropped (OnUpdate(nil)), never served stale. On revocation the SVID is dropped
// and Run returns.
func (s *SVIDSource) Run(ctx context.Context) {
	backoff := time.Second
	retry := false // the last attempt failed and its backoff has elapsed
	for {
		if s.id.Revoked() != nil {
			s.Drop()
			return
		}
		wait := s.untilRefresh()
		if retry {
			wait = 0
		}
		if cur := s.Current(); cur != nil {
			if left := cur.NotAfter().Sub(s.cfg.Now()); left <= 0 {
				s.cfg.Logger.Error("agentid: X509-SVID expired; dropped until a new one is issued", "spiffe", s.id.SPIFFEID())
				s.Drop()
				wait = 0
			}
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return
		case <-s.rotated:
			t.Stop()
		case <-t.C:
		}
		if s.id.Revoked() != nil {
			s.Drop()
			return
		}
		sv, err := s.Fetch(ctx)
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			s.cfg.Logger.Warn("agentid: X509-SVID fetch failed", "error", err, "retry_in", backoff, "spiffe", s.id.SPIFFEID())
			// Retry after the backoff, or sooner when the current SVID expires (then it is dropped above).
			d := backoff
			if cur := s.Current(); cur != nil {
				d = min(d, max(cur.NotAfter().Sub(s.cfg.Now()), 0))
			}
			t := time.NewTimer(d)
			select {
			case <-ctx.Done():
				t.Stop()
				return
			case <-s.rotated: // a new Athenz certificate: retry at once
				t.Stop()
			case <-t.C:
			}
			if backoff < 5*time.Minute {
				backoff *= 2
			}
			retry = true
			continue
		}
		backoff, retry = time.Second, false
		s.cfg.Logger.Info("agentid: X509-SVID issued", "spiffe", s.id.SPIFFEID(), "not_after", sv.NotAfter(), "fetches", s.Fetches())
	}
}

// SVID file names in the agent's output directory.
const (
	SVIDFile    = "svid.pem"     // X509-SVID chain, leaf first
	SVIDKeyFile = "svid-key.pem" // its PKCS#8 private key
)

// WriteSVIDFiles writes sv into dir as svid.pem and svid-key.pem (0640, group gid when >= 0; key first, each
// via temp file + rename, as WriteFiles). File output is opt-in: callers run keys.FileOutput.Check on dir
// before every call.
func WriteSVIDFiles(dir string, sv *SVID, gid int) error {
	if sv == nil || len(sv.Chain) == 0 || sv.Key == nil {
		return errors.New("agentid: no X509-SVID")
	}
	kd, err := x509.MarshalPKCS8PrivateKey(sv.Key)
	if err != nil {
		return err
	}
	var chain []byte
	for _, c := range sv.Chain {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	if err := writeAtomic(filepath.Join(dir, SVIDKeyFile), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), gid); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, SVIDFile), chain, gid)
}

// RemoveSVIDFiles removes svid.pem and svid-key.pem (the certificate first, so a reader never pairs a
// stale certificate with a missing key).
func RemoveSVIDFiles(dir string) error {
	var errs []string
	for _, n := range []string{SVIDFile, SVIDKeyFile} {
		if err := os.Remove(filepath.Join(dir, n)); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, err.Error())
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}
