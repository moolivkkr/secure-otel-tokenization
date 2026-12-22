package athenzkeysextension

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/extension/extensiontest"

	"github.com/moolivkkr/opentelemetry-custom/components/extension/athenzkeysextension/internal/metadata"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// --- test PKI ---------------------------------------------------------------------------------

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

func newCA(t *testing.T) *ca {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "tenant ca"}, IsCA: true,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	c, _ := x509.ParseCertificate(der)
	return &ca{c, key}
}

// writeWorkload writes an Athenz-style workload cert/key (as identity-agent does) and returns
// the leaf's SHA-256 thumbprint.
func (c *ca) writeWorkload(t *testing.T, dir, instance string) string {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	uris := []*url.URL{{Scheme: "spiffe", Host: "acme.vertix.internal", Path: "/ns/dev/sa/acme.cyber-otel"}}
	if instance != "" {
		uris = append(uris, &url.URL{Scheme: "athenz", Host: "instanceid", Path: "/sys.auth.vertix-device/" + instance})
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "acme.cyber-otel"},
		URIs: uris, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.cert, &key.PublicKey, c.key)
	require.NoError(t, err)
	kder, _ := x509.MarshalPKCS8PrivateKey(key)
	// Key first, then cert, like identity-agent; distinct mtimes so the reload is detected.
	require.NoError(t, os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kder}), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600))
	later := time.Now().Add(time.Duration(time.Now().UnixNano()%1000) * time.Millisecond)
	_ = os.Chtimes(filepath.Join(dir, "cert.pem"), later, later)
	sum := sha256.Sum256(der)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func thumb(r *http.Request) string {
	sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func writePEM(t *testing.T, path string, certs ...*x509.Certificate) {
	var b []byte
	for _, c := range certs {
		b = append(b, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	require.NoError(t, os.WriteFile(path, b, 0o600))
}

// --- fakes ------------------------------------------------------------------------------------

// fakeZTS issues "tokens" that are the thumbprint of the presented client certificate, so the
// fake detokenizer can enforce certificate binding exactly like the real one.
type fakeZTS struct {
	*httptest.Server
	mu     sync.Mutex
	issued int
	deny   bool
}

func newFakeZTS(t *testing.T) *fakeZTS {
	z := &fakeZTS{}
	z.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.Equal(t, "/zts/v1/oauth2/token", r.URL.Path)
		require.NoError(t, r.ParseForm())
		z.mu.Lock()
		defer z.mu.Unlock()
		if z.deny || r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, `{"code":403,"message":"not a member"}`, http.StatusForbidden)
			return
		}
		z.issued++
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "bound:" + thumb(r), "token_type": "Bearer",
			"expires_in": 3600, "scope": r.Form.Get("scope")})
	}))
	z.TLS = tlsRequireClientCert()
	z.StartTLS()
	t.Cleanup(z.Close)
	return z
}

type fakeDetok struct {
	*httptest.Server
	agent     tokencrypto.AgentClassKey
	mu        sync.Mutex
	deks      []tokencrypto.WrappedDEK
	rejected  int
	producers []string
}

func newFakeDetok(t *testing.T) *fakeDetok {
	a, _, err := tokencrypto.GenerateKeysets([]string{"card"}, 3)
	require.NoError(t, err)
	d := &fakeDetok{agent: a.Classes[0]}
	d.Server = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		d.mu.Lock()
		defer d.mu.Unlock()
		if r.Header.Get("Authorization") != "Bearer bound:"+thumb(r) {
			d.rejected++
			http.Error(w, "token not bound to this certificate", http.StatusUnauthorized)
			return
		}
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/v1/keys/card":
			_ = json.NewEncoder(w).Encode(map[string]any{"class": "card", "version": d.agent.Version, "kem": d.agent.KEM,
				"reveal_public": base64.StdEncoding.EncodeToString(d.agent.Public), "index_key": base64.StdEncoding.EncodeToString(d.agent.Index)})
		case r.Method == http.MethodPost && r.URL.Path == "/v1/deks":
			var dek tokencrypto.WrappedDEK
			require.NoError(t, json.NewDecoder(r.Body).Decode(&dek))
			d.deks = append(d.deks, dek)
			w.WriteHeader(http.StatusCreated)
		default:
			http.NotFound(w, r)
		}
	}))
	d.TLS = tlsRequireClientCert()
	d.StartTLS()
	t.Cleanup(d.Close)
	return d
}

type env struct {
	dir string
	ca  *ca
	zts *fakeZTS
	det *fakeDetok
	cfg *Config
}

func newEnv(t *testing.T) *env {
	e := &env{dir: t.TempDir(), ca: newCA(t), zts: newFakeZTS(t), det: newFakeDetok(t)}
	writePEM(t, filepath.Join(e.dir, "zts-ca.pem"), e.zts.Certificate())
	writePEM(t, filepath.Join(e.dir, "detok-ca.pem"), e.det.Certificate())
	cfg := createDefaultConfig().(*Config)
	cfg.CertFile, cfg.KeyFile = filepath.Join(e.dir, "cert.pem"), filepath.Join(e.dir, "key.pem")
	cfg.ZTSURL, cfg.ZTSCAFile = e.zts.URL+"/zts/v1", filepath.Join(e.dir, "zts-ca.pem")
	cfg.Endpoint, cfg.CAFile = e.det.URL, filepath.Join(e.dir, "detok-ca.pem")
	cfg.Tenant = "acme"
	e.cfg = cfg
	return e
}

func (e *env) start(t *testing.T) (*athenzKeys, error) {
	ext, err := NewFactory().Create(context.Background(), extensiontest.NewNopSettings(metadata.Type), e.cfg)
	require.NoError(t, err)
	return ext.(*athenzKeys), ext.Start(context.Background(), componenttest.NewNopHost())
}

// --- tests ------------------------------------------------------------------------------------

func TestKeysRegistrationAndProducer(t *testing.T) {
	e := newEnv(t)
	e.ca.writeWorkload(t, e.dir, "m1-abc")
	a, err := e.start(t)
	require.NoError(t, err)
	assert.Equal(t, "acme.cyber-otel/m1-abc", a.Producer())

	k, err := a.ClassKeys(context.Background(), "card")
	require.NoError(t, err)
	assert.Equal(t, 3, k.Version)
	assert.Len(t, k.IndexKey, 32)

	// The real sealer, driven by this provider: tokenize, then register its data key.
	s := tokencrypto.NewSealer(a, a.Producer(), time.Hour)
	tok, err := s.Tokenize("r", "card", "4111111111111111")
	require.NoError(t, err)
	assert.True(t, strings.HasPrefix(tok, "tok:card:v3:"))
	s.Start()
	require.NoError(t, s.Close(context.Background()))
	require.Len(t, e.det.deks, 1)
	assert.Equal(t, "acme.cyber-otel/m1-abc", e.det.deks[0].Producer)
}

// The identity agent rotates the certificate mid-run: the next request must present the new
// certificate with a token bound to it, without restarting the extension.
func TestCertificateRotation(t *testing.T) {
	e := newEnv(t)
	first := e.ca.writeWorkload(t, e.dir, "m1-abc")
	a, err := e.start(t)
	require.NoError(t, err)
	_, err = a.ClassKeys(context.Background(), "card")
	require.NoError(t, err)

	time.Sleep(20 * time.Millisecond) // distinct mtime
	second := e.ca.writeWorkload(t, e.dir, "m1-abc")
	require.NotEqual(t, first, second)
	_, err = a.ClassKeys(context.Background(), "card")
	require.NoError(t, err)

	assert.Zero(t, e.det.rejected, "no request was sent with a token bound to the old certificate")
	assert.GreaterOrEqual(t, e.zts.issued, 2, "a fresh token was fetched for the new certificate")
}

func TestStartFailures(t *testing.T) {
	t.Run("no instance id SAN", func(t *testing.T) {
		e := newEnv(t)
		e.ca.writeWorkload(t, e.dir, "")
		_, err := e.start(t)
		assert.ErrorContains(t, err, "instanceid")
	})
	t.Run("no certificate yet", func(t *testing.T) {
		e := newEnv(t)
		_, err := e.start(t)
		assert.ErrorContains(t, err, "workload certificate")
	})
	t.Run("ZTS refuses a token (not in otel-producers)", func(t *testing.T) {
		e := newEnv(t)
		e.ca.writeWorkload(t, e.dir, "m1-abc")
		e.zts.deny = true
		_, err := e.start(t)
		assert.ErrorContains(t, err, "access token")
	})
}

func TestValidate(t *testing.T) {
	ok := &Config{CertFile: "c", KeyFile: "k", ZTSURL: "https://zts/zts/v1", ZTSCAFile: "z", Tenant: "acme",
		Role: "otel-producers", Endpoint: "https://detok:8443", CAFile: "ca", Timeout: time.Second}
	require.NoError(t, ok.Validate())
	for name, mut := range map[string]func(c *Config){
		"missing tenant":  func(c *Config) { c.Tenant = "" },
		"http endpoint":   func(c *Config) { c.Endpoint = "http://detok:8443" },
		"http zts":        func(c *Config) { c.ZTSURL = "http://zts" },
		"bad tenant":      func(c *Config) { c.Tenant = "Not A Domain" },
		"missing ca_file": func(c *Config) { c.CAFile = "" },
		"zero timeout":    func(c *Config) { c.Timeout = 0 },
	} {
		c := *ok
		mut(&c)
		assert.Error(t, c.Validate(), name)
	}
}

func tlsRequireClientCert() *tls.Config {
	return &tls.Config{ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024}}
}
