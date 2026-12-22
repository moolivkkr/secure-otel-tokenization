package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys/kmslocal"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// --- test PKI + fake ZTS token minting (no network) -------------------------------------------

const (
	testBase = "vertix.internal"
	testIss  = "https://zts.test/zts/v1"
	testKID  = "zts-test-1"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func newTestCA(t *testing.T, name string) *testCA {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return &testCA{cert: cert, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

// workload issues an Athenz-style workload certificate (ADR-003 SANs).
func (ca *testCA) workload(t *testing.T, tenant, service, instance string) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	name := tenant + "." + service
	uris := []*url.URL{{Scheme: "spiffe", Host: tenant + "." + testBase, Path: "/ns/dev/sa/" + name}}
	if instance != "" {
		uris = append(uris,
			&url.URL{Scheme: "athenz", Host: "instanceid", Path: "/sys.auth.vertix-device/" + instance},
			&url.URL{Scheme: "athenz", Host: "hostname", Path: "/m1." + tenant + "." + testBase})
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), URIs: uris,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type fakeZTS struct{ key *ecdsa.PrivateKey }

func (z *fakeZTS) jwks() json.RawMessage {
	b, _ := json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &z.key.PublicKey, KeyID: testKID, Algorithm: "ES256", Use: "sig"}}})
	return b
}

// token mints a ZTS-style access token for domain/sub with roles, bound to cert (nil = unbound).
func (z *fakeZTS) token(t *testing.T, domain, sub string, roles []string, cert *x509.Certificate, exp time.Duration) string {
	opts := (&jose.SignerOptions{}).WithType("at+jwt")
	s, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: z.key, KeyID: testKID}}, opts)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{
		"iss": testIss, "aud": domain, "sub": sub, "iat": now.Unix(), "exp": now.Add(exp).Unix(),
		"scp": roles, "scope": strings.Join(roles, " "), "client_id": sub, "uid": sub, "ver": 1,
	}
	if cert != nil {
		claims["cnf"] = map[string]any{"x5t#S256": principal.CertThumbprint(cert)}
	}
	tok, err := jwt.Signed(s).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// --- environment: two tenants, real TLS server in athenz mode -----------------------------------

type athenzEnv struct {
	srv   *httptest.Server
	zts   *fakeZTS
	ca    map[string]*testCA
	audit *bytes.Buffer
	agent map[string]map[string]*tokencrypto.ClassKeys // tenant -> class -> keys (as served)
	kms   *kmslocal.Server
}

func newAthenzEnv(t *testing.T) *athenzEnv { return newAthenzEnvWith(t, false) }

// newAthenzEnvWith builds the environment; withKMS puts tenant acme's reveal keys in the local KMS
// (kms.json) instead of service.json. The KMS client is configured only through the standard AWS
// environment (region, endpoint, credentials), exactly as it would be for AWS KMS: an admin
// identity creates the keys, and the service identity, which cannot create keys, loads them.
//
// Not parallel-safe: it sets process environment variables.
func newAthenzEnvWith(t *testing.T, withKMS bool) *athenzEnv {
	zkey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	e := &athenzEnv{zts: &fakeZTS{key: zkey}, ca: map[string]*testCA{}, audit: &bytes.Buffer{}}
	dir := t.TempDir()
	var api kmskeys.API
	if withKMS {
		srv, err := kmslocal.New("", "us-east-1", "000000000000", kmslocal.Policy{
			"AKIDKEYADMIN": {"kms:CreateKey", "kms:GenerateDataKeyWithoutPlaintext"},
			"AKIDDETOK":    {"kms:GetPublicKey", "kms:Decapsulate", "kms:DeriveSharedSecret", "kms:Decrypt"},
		})
		if err != nil {
			t.Fatal(err)
		}
		ts := httptest.NewServer(srv)
		t.Cleanup(ts.Close)
		e.kms = srv
		t.Setenv("AWS_REGION", "us-east-1")
		t.Setenv("AWS_ENDPOINT_URL_KMS", ts.URL)
		t.Setenv("AWS_SECRET_ACCESS_KEY", "local")
		t.Setenv("AWS_CONFIG_FILE", filepath.Join(t.TempDir(), "none"))
		t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(t.TempDir(), "none"))
		t.Setenv("AWS_PROFILE", "")
	}
	var cfg registry.Config
	for _, tenant := range []string{"acme", "beta"} {
		ca := newTestCA(t, tenant+" ca")
		e.ca[tenant] = ca
		cfg.Tenants = append(cfg.Tenants, registry.TenantConfig{Tenant: tenant, Issuers: []registry.IssuerConfig{{
			Issuer: testIss, Provider: athenz.ProviderName, JWKS: e.zts.jwks(), Audiences: []string{tenant},
			X509BundlePEM: string(ca.pem), SPIFFETrustDomain: tenant + "." + testBase,
			RequiredCapabilities: []string{"mtls_client_auth", "cert_bound_tokens"},
		}}})
		td := filepath.Join(dir, "tenants", tenant)
		if err := os.MkdirAll(td, 0o700); err != nil {
			t.Fatal(err)
		}
		if withKMS && tenant == "acme" {
			t.Setenv("AWS_ACCESS_KEY_ID", "AKIDKEYADMIN")
			if err := kmsSetup([]string{"-tenant", tenant, "-out", filepath.Join(td, "kms.json"), "-classes", "card,email"}); err != nil {
				t.Fatal(err)
			}
			continue
		}
		a, s, err := tokencrypto.GenerateKeysets([]string{"card", "email"}, 1)
		if err != nil {
			t.Fatal(err)
		}
		_ = tokencrypto.WriteJSON(filepath.Join(td, "agent.json"), a)
		_ = tokencrypto.WriteJSON(filepath.Join(td, "service.json"), s)
	}
	regPath := filepath.Join(dir, "identity-registry.json")
	b, _ := json.Marshal(cfg)
	if err := os.WriteFile(regPath, b, 0o600); err != nil {
		t.Fatal(err)
	}
	if withKMS {
		t.Setenv("AWS_ACCESS_KEY_ID", "AKIDDETOK")
		c, err := newKMS("", "")
		if err != nil || c == nil {
			t.Fatalf("KMS client from environment: %v", err)
		}
		api = c
	}
	tenants, err := LoadTenants(filepath.Join(dir, "tenants"), api)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := newAthenzAuth(regPath, "", "dev")
	if err != nil {
		t.Fatal(err)
	}
	s := NewAthenzServer(tenants, auth, RoleAuthorizer{Roles: DefaultRoles}, NewAuditor(e.audit), NewRateLimiter(1000))
	e.srv = httptest.NewUnstartedServer(s.Handler())
	e.srv.TLS = pqTLS(&tls.Config{ClientAuth: tls.RequireAnyClientCert})
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

type caller struct {
	cert  *tls.Certificate
	token string
}

func (e *athenzEnv) do(t *testing.T, c caller, method, path string, body any) (int, []byte) {
	tlsCfg := pqTLS(&tls.Config{RootCAs: e.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs})
	if c.cert != nil {
		tlsCfg.Certificates = []tls.Certificate{*c.cert}
	}
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: tlsCfg}}
	var rdr *bytes.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rdr = bytes.NewReader(b)
	} else {
		rdr = bytes.NewReader(nil)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rdr)
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, []byte(err.Error())
	}
	defer resp.Body.Close()
	if resp.TLS == nil || resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != tls.SecP384r1MLKEM1024 {
		t.Errorf("connection not TLS 1.3 with SecP384r1MLKEM1024: %+v", resp.TLS)
	}
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(resp.Body)
	return resp.StatusCode, buf.Bytes()
}

// athenzKeys is what the athenzkeys extension does: fetch class keys and register DEKs over
// mTLS with a bound token.
type athenzKeys struct {
	e        *athenzEnv
	t        *testing.T
	c        caller
	producer string
}

func (k *athenzKeys) ClassKeys(_ context.Context, class string) (*tokencrypto.ClassKeys, error) {
	code, body := k.e.do(k.t, k.c, http.MethodGet, "/v1/keys/"+class, nil)
	if code != 200 {
		return nil, fmt.Errorf("keys: %d %s", code, body)
	}
	var r classKeysResponse
	if err := json.Unmarshal(body, &r); err != nil {
		return nil, err
	}
	pub, _ := base64.StdEncoding.DecodeString(r.RevealPublic)
	idx, _ := base64.StdEncoding.DecodeString(r.IndexKey)
	kem := tokencrypto.DefaultKEM()
	pk, err := kem.NewPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return &tokencrypto.ClassKeys{Class: r.Class, Version: r.Version, RevealPublic: pk, IndexKey: idx}, nil
}

func (k *athenzKeys) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error {
	if code, body := k.e.do(k.t, k.c, http.MethodPost, "/v1/deks", w); code >= 300 {
		return fmt.Errorf("register: %d %s", code, body)
	}
	return nil
}

func TestAthenzModeEndToEnd(t *testing.T) { athenzEndToEnd(t, newAthenzEnv(t)) }

// The same flow with tenant acme's reveal keys in KMS: unwrapping calls KMS Decapsulate and
// DeriveSharedSecret once per data key.
func TestAthenzModeEndToEndKMS(t *testing.T) {
	e := newAthenzEnvWith(t, true)
	athenzEndToEnd(t, e)
	if c := e.kms.Calls(); c["Decapsulate"] == 0 || c["DeriveSharedSecret"] == 0 {
		t.Fatalf("reveal did not go through KMS: %v", c)
	}
}

func athenzEndToEnd(t *testing.T, e *athenzEnv) {
	agentCert := e.ca["acme"].workload(t, "acme", "cyber-otel", "m1-abc")
	agent := caller{&agentCert, e.zts.token(t, "acme", "acme.cyber-otel", []string{"otel-producers"}, agentCert.Leaf, time.Hour)}
	analystCert := e.ca["acme"].workload(t, "acme", "analyst", "ws-analyst-1")
	analyst := caller{&analystCert, e.zts.token(t, "acme", "acme.analyst", []string{"cyber-analyst"}, analystCert.Leaf, time.Hour)}

	// Agent: fetch keys, tokenize, register its DEK (producer = principal/instance).
	keys := &athenzKeys{e: e, t: t, c: agent}
	sealer := tokencrypto.NewSealer(keys, "acme.cyber-otel/m1-abc", time.Hour)
	tok, err := sealer.Tokenize("r", "card", "4111 1111 1111 1111")
	if err != nil {
		t.Fatal(err)
	}
	sealer.Start()
	if err := sealer.Close(context.Background()); err != nil {
		t.Fatal(err)
	}

	// Analyst reveals.
	code, body := e.do(t, analyst, http.MethodPost, "/v1/reveal", revealRequest{Token: tok, CaseID: "CASE-1"})
	var rr revealResponse
	_ = json.Unmarshal(body, &rr)
	if code != 200 || rr.Value != "4111 1111 1111 1111" || rr.Producer != "acme.cyber-otel/m1-abc" {
		t.Fatalf("reveal: %d %s", code, body)
	}
	if !strings.Contains(e.audit.String(), `"tenant":"acme","principal":"acme.analyst","auth_method":"bound-token"`) {
		t.Errorf("audit record lacks tenant/principal/method: %s", e.audit.String())
	}
	if strings.Contains(e.audit.String(), "4111") || strings.Contains(e.audit.String(), tok) {
		t.Fatal("audit log contains the value or token")
	}
}

func TestAthenzModeRejections(t *testing.T) {
	e := newAthenzEnv(t)
	acme, beta := e.ca["acme"], e.ca["beta"]
	agentCert := acme.workload(t, "acme", "cyber-otel", "m1-abc")
	agentTok := e.zts.token(t, "acme", "acme.cyber-otel", []string{"otel-producers"}, agentCert.Leaf, time.Hour)
	analystCert := acme.workload(t, "acme", "analyst", "ws-analyst-1")
	analystTok := e.zts.token(t, "acme", "acme.analyst", []string{"cyber-analyst"}, analystCert.Leaf, time.Hour)
	otherCert := acme.workload(t, "acme", "cyber-otel", "m2-def")
	analystCert2 := acme.workload(t, "acme", "analyst", "ws-analyst-1") // same identity, different key
	betaAnalystCert := beta.workload(t, "beta", "analyst", "ws-analyst-1")
	betaAnalystTok := e.zts.token(t, "beta", "beta.analyst", []string{"cyber-analyst"}, betaAnalystCert.Leaf, time.Hour)
	foreignCert := newTestCA(t, "rogue").workload(t, "acme", "analyst", "ws-analyst-1")

	// A real acme card token to try to reveal.
	keys := &athenzKeys{e: e, t: t, c: caller{&agentCert, agentTok}}
	sealer := tokencrypto.NewSealer(keys, "acme.cyber-otel/m1-abc", time.Hour)
	tok, _ := sealer.Tokenize("r", "card", "4111111111111111")
	sealer.Start()
	_ = sealer.Close(context.Background())
	reveal := revealRequest{Token: tok, CaseID: "CASE-9"}

	cases := []struct {
		name         string
		c            caller
		method, path string
		body         any
		want         int
	}{
		{"no client cert", caller{nil, analystTok}, "POST", "/v1/reveal", reveal, 0}, // handshake fails
		{"cert but no token", caller{&analystCert, ""}, "POST", "/v1/reveal", reveal, 401},
		{"token bound to another cert", caller{&otherCert, analystTok}, "POST", "/v1/reveal", reveal, 401},
		{"stolen token replayed with a same-identity cert (cnf mismatch)", caller{&analystCert2, analystTok}, "POST", "/v1/reveal", reveal, 401},
		{"unbound token", caller{&analystCert, e.zts.token(t, "acme", "acme.analyst", []string{"cyber-analyst"}, nil, time.Hour)}, "POST", "/v1/reveal", reveal, 401},
		{"expired token", caller{&analystCert, e.zts.token(t, "acme", "acme.analyst", []string{"cyber-analyst"}, analystCert.Leaf, -2*time.Hour)}, "POST", "/v1/reveal", reveal, 401},
		{"cert from a foreign CA", caller{&foreignCert, e.zts.token(t, "acme", "acme.analyst", []string{"cyber-analyst"}, foreignCert.Leaf, time.Hour)}, "POST", "/v1/reveal", reveal, 401},
		{"agent may not reveal", caller{&agentCert, agentTok}, "POST", "/v1/reveal", reveal, 403},
		{"analyst may not fetch keys", caller{&analystCert, analystTok}, "GET", "/v1/keys/card", nil, 403},
		{"analyst may not register keys", caller{&analystCert, analystTok}, "POST", "/v1/deks", tokencrypto.WrappedDEK{ID: "x", Producer: "acme.analyst"}, 403},
		{"other tenant's analyst cannot reveal acme token", caller{&betaAnalystCert, betaAnalystTok}, "POST", "/v1/reveal", reveal, 404},
		{"agent registers DEK as another machine", caller{&agentCert, agentTok}, "POST", "/v1/deks", tokencrypto.WrappedDEK{ID: "AAAAAAAAAAAAAAAA", Class: "card", Version: 1, Producer: "acme.cyber-otel/m2-def"}, 403},
		{"keys for unknown class", caller{&agentCert, agentTok}, "GET", "/v1/keys/passport", nil, 404},
		{"analyst reveals", caller{&analystCert, analystTok}, "POST", "/v1/reveal", reveal, 200},
	}
	for _, c := range cases {
		code, body := e.do(t, c.c, c.method, c.path, c.body)
		if code != c.want {
			t.Errorf("%s: got %d (%s), want %d", c.name, code, strings.TrimSpace(string(body)), c.want)
		}
		if c.want != 200 && strings.Contains(string(body), "4111") {
			t.Errorf("%s: response leaks the value", c.name)
		}
	}
}

// A peer that cannot negotiate TLS 1.3 with SecP384r1MLKEM1024 is refused, not downgraded.
func TestTLSRefusesClassicalOrOldPeers(t *testing.T) {
	e := newAthenzEnv(t)
	roots := e.srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
	for name, cfg := range map[string]*tls.Config{
		"TLS 1.2 only":          {RootCAs: roots, MaxVersion: tls.VersionTLS12},
		"classical X25519 only": {RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519}},
		"X25519MLKEM768 only":   {RootCAs: roots, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}},
		"P-384 without ML-KEM":  {RootCAs: roots, CurvePreferences: []tls.CurveID{tls.CurveP384}},
	} {
		c := &http.Client{Transport: &http.Transport{TLSClientConfig: cfg}}
		resp, err := c.Get(e.srv.URL + "/healthz")
		if err == nil {
			resp.Body.Close()
			t.Errorf("%s: connection accepted", name)
		}
	}
}
