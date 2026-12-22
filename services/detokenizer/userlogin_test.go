package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/ztslocal"
)

// localZTS is ztslocal in this process, with example.yaml's tenants.
type localZTS struct{ dir, url string }

func startZTS(t *testing.T) localZTS {
	t.Helper()
	cfg, err := ztslocal.LoadConfig("cmd/ztslocal/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := ztslocal.New(dir, cfg, "https://"+ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: s, TLSConfig: s.TLSConfig()}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })
	return localZTS{dir, "https://" + ln.Addr().String() + "/zts/v1"}
}

func (z localZTS) path(p string) string { return filepath.Join(z.dir, p) }

func (z localZTS) loginAs(t *testing.T, tenant, user string, roles ...string) *loginConfig {
	d := z.path("tenants/" + tenant + "/users/" + user)
	return &loginConfig{userCert: d + "/cert.pem", userKey: d + "/key.pem", ztsURL: z.url, ztsCA: z.path("platform-ca.pem"),
		tenant: tenant, namespace: "dev", out: filepath.Join(t.TempDir(), "cred"), roles: roles, expiry: time.Hour}
}

func loadCaller(t *testing.T, dir string) caller {
	t.Helper()
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "cert.pem"), filepath.Join(dir, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	tok, err := os.ReadFile(filepath.Join(dir, "token"))
	if err != nil {
		t.Fatal(err)
	}
	return caller{&cert, string(tok)}
}

// detokenizerFor is the detokenizer as `serve -mode athenz` builds it, from ztslocal's files.
func detokenizerFor(t *testing.T, z localZTS) *athenzEnv {
	t.Helper()
	dir := t.TempDir()
	for tenant, policy := range map[string]string{"endpoint": userPolicy, "payments": strings.ReplaceAll(userPolicy, "cyber-analyst", "fraud-analyst")} {
		td := filepath.Join(dir, tenant)
		if err := os.Mkdir(td, 0o700); err != nil {
			t.Fatal(err)
		}
		if err := keygen([]string{"-agent", td + "/agent.json", "-service", td + "/service.json", "-classes", "card,email"}); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(td+"/policy.yaml", []byte(policy), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	tenants, err := LoadTenants(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	auth, err := newAthenzAuth(z.path("detokenizer/identity-registry.json"), z.path("platform-ca.pem"), "dev")
	if err != nil {
		t.Fatal(err)
	}
	cert, err := tls.LoadX509KeyPair(z.path("detokenizer/server.pem"), z.path("detokenizer/server.key"))
	if err != nil {
		t.Fatal(err)
	}
	e := &athenzEnv{audit: &bytes.Buffer{}}
	s := NewAthenzServer(tenants, auth, RoleAuthorizer{Roles: DefaultRoles}, NewAuditor(e.audit), NewRateLimiter(1000))
	e.srv = httptest.NewUnstartedServer(s.Handler())
	if e.srv.TLS, err = serverTLS(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}, kexPQRequired); err != nil {
		t.Fatal(err)
	}
	e.srv.StartTLS()
	t.Cleanup(e.srv.Close)
	return e
}

// agentCaller gets the agent's credential with the library identity-agent uses.
func (z localZTS) agentCaller(t *testing.T, tenant string) (caller, string) {
	t.Helper()
	d := z.path("tenants/" + tenant + "/devices/agent-1")
	dev, err := tls.LoadX509KeyPair(d+"/cert.pem", d+"/key.pem")
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := os.ReadFile(z.path("platform-ca.pem"))
	roots, _, err := registry.ParsePEMBundle(ca)
	if err != nil {
		t.Fatal(err)
	}
	p := principal.Principal{Tenant: tenant}
	p.Name, p.InstanceID = tenant+".cyber-otel", athenz.DeviceInstanceID("agent-1", "boot")
	p.SPIFFEID = principal.WorkloadSPIFFEID(tenant+".vertix.internal", "dev", p.Name)
	id, _ := url.Parse(p.SPIFFEID)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: p.Name},
		URIs: []*url.URL{id, {Scheme: "athenz", Host: "instanceid", Path: "/" + principal.DeviceAttestationProvider + "/" + p.InstanceID}}}, key)
	if err != nil {
		t.Fatal(err)
	}
	is, err := athenz.NewInstanceIssuer(athenz.InstanceIssuerConfig{ZTSURL: z.url, RootCAs: roots, DeviceID: "agent-1",
		Attest: athenz.DeviceAttestation([]*x509.Certificate{dev.Leaf}, dev.PrivateKey.(crypto.Signer), nil)})
	if err != nil {
		t.Fatal(err)
	}
	chain, err := is.IssueX509(context.Background(), csr, p)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{Certificate: [][]byte{chain[0].Raw}, PrivateKey: key, Leaf: chain[0]}
	tp, err := athenz.NewTokenProvider(athenz.TokenProviderConfig{ZTSURL: z.url, RootCAs: roots, Certificate: func() (*tls.Certificate, error) { return &cert, nil }})
	if err != nil {
		t.Fatal(err)
	}
	tok, err := tp.Token(context.Background(), adapter.TokenRequest{Scope: tenant + ":role.otel-producers"})
	if err != nil {
		t.Fatal(err)
	}
	return caller{&cert, tok.Value}, p.Name + "/" + p.InstanceID
}

// Everything a user and an agent do, with nothing faked but the CA hierarchy: a device certificate
// becomes the agent that tokenizes, a user certificate the analyst that reveals.
func TestUserLoginEndToEnd(t *testing.T) {
	z := startZTS(t)
	e := detokenizerFor(t, z)
	agent, producer := z.agentCaller(t, "endpoint")
	s := tokencrypto.NewSealer(&athenzKeys{e: e, t: t, c: agent}, producer, time.Hour)
	if err := s.Prepare(context.Background(), []string{"card", "email"}); err != nil {
		t.Fatal(err)
	}
	card, _ := s.Tokenize("r", "card", "4111111111111111")
	email, _ := s.Tokenize("r", "email", "bob@example.com")

	login := func(tenant, user string, roles ...string) caller {
		t.Helper()
		c := z.loginAs(t, tenant, user, roles...)
		if _, err := c.login(context.Background()); err != nil {
			t.Fatal(err)
		}
		return loadCaller(t, c.out)
	}
	alice, tina, frank := login("endpoint", "alice", "cyber-analyst"), login("endpoint", "tina", "soc-tier1"), login("payments", "frank", "fraud-analyst")
	aliceAgain := login("endpoint", "alice", "cyber-analyst")
	longTerm, err := tls.LoadX509KeyPair(z.path("tenants/endpoint/users/alice/cert.pem"), z.path("tenants/endpoint/users/alice/key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name string
		c    caller
		code int
		want string
	}{
		{"alice", alice, 200, "4111111111111111/card bob@example.com/email"},
		{"tina", tina, 200, "!forbidden/card bob@example.com/email"},
		{"other tenant's user", frank, 200, "!unknown_key/card !unknown_key/email"},
		{"alice's token, tina's certificate", caller{tina.cert, alice.token}, 401, ""},
		{"alice's token, her other certificate", caller{aliceAgain.cert, alice.token}, 401, ""},
		{"alice's token, her long-term certificate", caller{&longTerm, alice.token}, 401, ""},
		{"alice's token, agent's certificate", caller{agent.cert, alice.token}, 401, ""},
		{"agent's token, alice's certificate", caller{alice.cert, agent.token}, 401, ""},
		{"stolen token, no certificate", caller{nil, alice.token}, 0, ""},
		{"certificate, no token", caller{alice.cert, ""}, 401, ""},
		{"agent", agent, 200, "!forbidden/card !forbidden/email"},
	} {
		code, body := e.do(t, c.c, "POST", "/v1/reveal", batch("", card, email))
		var r batchResponse
		_ = json.Unmarshal(body, &r)
		if code != c.code || (code == 200 && show(r) != c.want) {
			t.Errorf("%s: %d %s (%s), want %d %s", c.name, code, show(r), body, c.code, c.want)
		}
	}
	if code, body := e.do(t, alice, "GET", "/v1/keys/card", nil); code != 403 {
		t.Errorf("user fetches keys: %d %s", code, body)
	}
	audit := e.audit.String()
	if !strings.Contains(audit, `"principal":"endpoint.user.alice","auth_method":"bound-token"`) || !strings.Contains(audit, `"tls_kex":"SecP384r1MLKEM1024"`) {
		t.Errorf("audit lacks the user or the key exchange: %s", audit)
	}
	for _, secret := range []string{"4111111111111111", "bob@example.com", alice.token, card} {
		if strings.Contains(audit, secret) {
			t.Error("a value or token is in the audit log")
		}
	}
}

func TestUserLoginFiles(t *testing.T) {
	z := startZTS(t)
	c := z.loginAs(t, "endpoint", "alice", "cyber-analyst")
	c.expiry = 5 * time.Minute
	leaf, err := c.login(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if left := time.Until(leaf.NotAfter); left > 5*time.Minute || left < 4*time.Minute {
		t.Errorf("certificate for %s, asked for 5m", left)
	}
	first := loadCaller(t, c.out)
	if _, err := c.login(context.Background()); err != nil {
		t.Fatalf("second login: %v", err)
	}
	if again := loadCaller(t, c.out); again.token == first.token || again.cert.Leaf.Equal(first.cert.Leaf) {
		t.Error("second login kept the first credential")
	}
	long, err := os.ReadFile(c.userKey)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	_ = filepath.WalkDir(c.out, func(p string, d fs.DirEntry, _ error) error {
		st, err := d.Info()
		if err != nil {
			t.Fatal(err)
		}
		if d.IsDir() {
			if st.Mode().Perm() != 0o700 {
				t.Errorf("directory mode %v", st.Mode())
			}
			return nil
		}
		names = append(names, d.Name())
		if st.Mode().Perm() != 0o600 {
			t.Errorf("%s mode %v", d.Name(), st.Mode())
		}
		if b, _ := os.ReadFile(p); bytes.Contains(b, bytes.TrimSpace(long)) {
			t.Errorf("%s holds the long-term key", d.Name())
		}
		return nil
	})
	if got := strings.Join(names, " "); got != "cert.pem key.pem token" {
		t.Errorf("files %q", got)
	}
}

func TestUserLoginRefusals(t *testing.T) {
	z := startZTS(t)
	open := filepath.Join(t.TempDir(), "open")
	_ = os.Mkdir(open, 0o755)
	link := filepath.Join(t.TempDir(), "link")
	_ = os.Symlink(t.TempDir(), link)
	for _, c := range []struct {
		name   string
		change func(*loginConfig)
		want   string
	}{
		{"role not held", func(c *loginConfig) { c.roles = []string{"soc-tier1"} }, "access token"},
		{"one role not held", func(c *loginConfig) { c.roles = []string{"cyber-analyst", "otel-producers"} }, "does not hold role otel-producers"},
		{"role with a scope inside", func(c *loginConfig) { c.roles = []string{"cyber-analyst payments:role.x"} }, "role"},
		{"other tenant", func(c *loginConfig) { c.tenant = "payments" }, "not to tenant payments"},
		{"device certificate", func(c *loginConfig) {
			c.userCert, c.userKey = z.path("tenants/endpoint/devices/agent-1/cert.pem"), z.path("tenants/endpoint/devices/agent-1/key.pem")
		}, "user"},
		{"another user's key", func(c *loginConfig) { c.userKey = z.path("tenants/endpoint/users/tina/key.pem") }, "does not match"},
		{"another CA for ZTS", func(c *loginConfig) { c.ztsCA = z.path("tenants/endpoint/ca.pem") }, "certificate"},
		{"too long", func(c *loginConfig) { c.expiry = 25 * time.Hour }, "-expiry"},
		{"plain http", func(c *loginConfig) { c.ztsURL = strings.Replace(c.ztsURL, "https", "http", 1) }, "https"},
		{"out readable by others", func(c *loginConfig) { c.out = open }, "0700"},
		{"out is a link", func(c *loginConfig) { c.out = link }, "0700"},
		{"out holds the long-term key", func(c *loginConfig) { c.out = filepath.Dir(c.userKey) }, "long-term credential"},
	} {
		cfg := z.loginAs(t, "endpoint", "alice", "cyber-analyst")
		c.change(cfg)
		_, err := cfg.login(context.Background())
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.name, err, c.want)
		}
		if _, err := os.Stat(filepath.Join(cfg.out, "token")); err == nil {
			t.Errorf("%s: wrote a token", c.name)
		}
	}
}

// ztslocal logs who got what, never a token, key or attestation.
func TestNoSecretInZTSLog(t *testing.T) {
	var buf lockedBuffer
	log.SetOutput(&buf)
	defer log.SetOutput(os.Stderr)
	z := startZTS(t)
	c := z.loginAs(t, "endpoint", "alice", "cyber-analyst")
	if _, err := c.login(context.Background()); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, useridentity.Principal("endpoint", "alice")) {
		t.Errorf("log does not name the user: %s", out)
	}
	if strings.Contains(out, "eyJ") || strings.Contains(out, "BEGIN") {
		t.Error("a token, certificate or key is in the log")
	}
}

type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *lockedBuffer) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *lockedBuffer) String() string { l.mu.Lock(); defer l.mu.Unlock(); return l.b.String() }
