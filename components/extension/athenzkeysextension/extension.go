//go:generate go tool mdatagen metadata.yaml

package athenzkeysextension // import "github.com/moolivkkr/opentelemetry-custom/components/extension/athenzkeysextension"

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/athenz"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.uber.org/zap"

	"github.com/moolivkkr/opentelemetry-custom/components/extension/athenzkeysextension/internal/metadata"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// NewFactory returns the athenzkeys extension factory.
func NewFactory() extension.Factory {
	return extension.NewFactory(metadata.Type, createDefaultConfig, create, metadata.ExtensionStability)
}

func createDefaultConfig() component.Config {
	return &Config{CertFile: "/run/identity/cert.pem", KeyFile: "/run/identity/key.pem", Role: "otel-producers", Timeout: 15 * time.Second}
}

func create(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	c := cfg.(*Config)
	// Reloads the files when the identity agent replaces them; keeps the last good pair mid-write.
	return &athenzKeys{cfg: c, logger: set.Logger, cert: athenz.FileCertificate(c.CertFile, c.KeyFile)}, nil
}

type athenzKeys struct {
	cfg      *Config
	logger   *zap.Logger
	cert     func() (*tls.Certificate, error)
	tokens   *athenz.TokenProvider
	scope    string
	client   *http.Client
	producer string

	mu       sync.Mutex
	lastCert []byte // leaf DER of the certificate the pooled connections were opened with
}

var (
	_ tokencrypto.KeyProvider    = (*athenzKeys)(nil)
	_ tokencrypto.ProducerSource = (*athenzKeys)(nil)
)

func readPool(path string) (*x509.CertPool, error) {
	pem, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return pool, nil
}

func (a *athenzKeys) Start(ctx context.Context, _ component.Host) error {
	pair, err := a.cert()
	if err != nil {
		return fmt.Errorf("workload certificate: %w", err)
	}
	leaf := pair.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(pair.Certificate[0]); err != nil {
			return err
		}
	}
	instance := instanceID(leaf)
	if instance == "" {
		return errors.New("workload certificate has no athenz://instanceid SAN")
	}
	a.producer = leaf.Subject.CommonName + "/" + instance

	ztsRoots, err := readPool(a.cfg.ZTSCAFile)
	if err != nil {
		return fmt.Errorf("zts_ca_file: %w", err)
	}
	if a.tokens, err = athenz.NewTokenProvider(athenz.TokenProviderConfig{
		ZTSURL: a.cfg.ZTSURL, Certificate: a.cert, RootCAs: ztsRoots, Timeout: a.cfg.Timeout,
	}); err != nil {
		return err
	}
	if a.scope, err = athenz.RoleScope(a.cfg.Tenant, a.cfg.Role); err != nil {
		return err
	}
	roots, err := readPool(a.cfg.CAFile)
	if err != nil {
		return fmt.Errorf("ca_file: %w", err)
	}
	a.client = &http.Client{Timeout: a.cfg.Timeout, Transport: &http.Transport{TLSClientConfig: &tls.Config{
		// TLS 1.3 with the hybrid post-quantum key exchange P-384 + ML-KEM-1024, nothing weaker.
		RootCAs: roots, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return a.cert() },
	}}}
	// Fail at startup, not on the first log record, if identity or authorization is broken.
	if _, err := a.tokens.Token(ctx, adapter.TokenRequest{Scope: a.scope}); err != nil {
		return fmt.Errorf("access token for %s: %w", a.scope, err)
	}
	a.logger.Info("athenzkeys ready", zap.String("producer", a.producer), zap.String("scope", a.scope))
	return nil
}

func (*athenzKeys) Shutdown(context.Context) error { return nil }

func (a *athenzKeys) Producer() string { return a.producer }

func instanceID(c *x509.Certificate) string {
	for _, u := range c.URIs {
		if u.Scheme == "athenz" && u.Host == "instanceid" {
			p := strings.Trim(u.Path, "/")
			if i := strings.LastIndex(p, "/"); i >= 0 {
				return p[i+1:]
			}
		}
	}
	return ""
}

// do sends an authenticated request. A 401 right after a certificate refresh means the token was
// bound to the previous certificate; the token cache is keyed by certificate thumbprint, so one
// retry fetches a token for the current certificate.
func (a *athenzKeys) do(ctx context.Context, method, path string, body []byte) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		a.dropStaleConnections()
		tok, err := a.tokens.Token(ctx, adapter.TokenRequest{Scope: a.scope})
		if err != nil {
			return nil, fmt.Errorf("access token: %w", err)
		}
		req, err := http.NewRequestWithContext(ctx, method, strings.TrimSuffix(a.cfg.Endpoint, "/")+path, bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+tok.Value)
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		resp, err := a.client.Do(req)
		if err != nil {
			return nil, err
		}
		data, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		switch {
		case resp.StatusCode < 300:
			return data, nil
		case resp.StatusCode == http.StatusUnauthorized && attempt == 0:
			a.client.CloseIdleConnections() // retry on a fresh handshake with the current certificate
			continue
		default:
			return nil, fmt.Errorf("%s %s: %s: %s", method, path, resp.Status, strings.TrimSpace(string(data)))
		}
	}
}

// dropStaleConnections closes pooled connections when the workload certificate has changed.
// TLS presents the client certificate only at handshake, so a kept-alive connection still carries
// the previous certificate while the token is fetched for (bound to) the new one; the server
// would rightly reject that pair.
func (a *athenzKeys) dropStaleConnections() {
	pair, err := a.cert()
	if err != nil || len(pair.Certificate) == 0 {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.lastCert != nil && !bytes.Equal(a.lastCert, pair.Certificate[0]) {
		a.client.CloseIdleConnections()
	}
	a.lastCert = pair.Certificate[0]
}

type classKeysResponse struct {
	Class        string `json:"class"`
	Version      int    `json:"version"`
	KEM          uint16 `json:"kem"`
	RevealPublic string `json:"reveal_public"`
	IndexKey     string `json:"index_key"`
}

func (a *athenzKeys) ClassKeys(ctx context.Context, class string) (*tokencrypto.ClassKeys, error) {
	data, err := a.do(ctx, http.MethodGet, "/v1/keys/"+class, nil)
	if err != nil {
		return nil, err
	}
	var r classKeysResponse
	if err := json.Unmarshal(data, &r); err != nil {
		return nil, err
	}
	if r.Class != class {
		return nil, fmt.Errorf("keys response for class %q, asked %q", r.Class, class)
	}
	return tokencrypto.ParseClassKeys(r.Class, r.Version, r.KEM, r.RevealPublic, r.IndexKey)
}

func (a *athenzKeys) RegisterDEK(ctx context.Context, w tokencrypto.WrappedDEK) error {
	body, err := json.Marshal(w)
	if err != nil {
		return err
	}
	_, err = a.do(ctx, http.MethodPost, "/v1/deks", body)
	return err
}
