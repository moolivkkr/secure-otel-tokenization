package ztslocal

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
	"encoding/pem"
	"io"
	"io/fs"
	"maps"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/principal"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

const (
	user   = useridentity.Provider
	device = principal.DeviceAttestationProvider
)

type env struct {
	*Server
	dir, url string
	roots    *x509.CertPool
}

func start(t *testing.T) *env {
	t.Helper()
	cfg, err := LoadConfig("../../cmd/ztslocal/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	s, err := New(dir, cfg, "https://"+ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	hs := &http.Server{Handler: s, TLSConfig: s.TLSConfig()}
	go func() { _ = hs.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = hs.Close() })
	b, err := os.ReadFile(filepath.Join(dir, "platform-ca.pem"))
	if err != nil {
		t.Fatal(err)
	}
	e := &env{Server: s, dir: dir, url: "https://" + ln.Addr().String() + "/zts/v1", roots: x509.NewCertPool()}
	e.roots.AppendCertsFromPEM(b)
	return e
}

// longTerm loads an issued long-term certificate, e.g. "endpoint/users/alice".
func (e *env) longTerm(t *testing.T, path string) tls.Certificate {
	t.Helper()
	d := filepath.Join(e.dir, "tenants", path)
	c, err := tls.LoadX509KeyPair(filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// forged is a certificate the tenant's CA would issue for tmpl.
func (e *env) forged(t *testing.T, tenant string, tmpl x509.Certificate) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if tmpl.NotAfter.IsZero() {
		tmpl.NotAfter = time.Now().Add(time.Hour)
	}
	der, err := e.tenants[tenant].issue(tmpl, &key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

// attempt is one registration, every part of which a test can get wrong.
type attempt struct {
	signer                            tls.Certificate // signs the attestation
	provider, domain, service, id     string          // of the request
	forProvider, forService, forID    string          // in the attestation; default: the same
	cn, spiffe                        string          // in the CSR; default: right
	extraURI, dns, hostname, csrInstP string
	signedAt                          time.Time
	otherKey                          bool // the attestation is for another CSR key
	attestation                       string
	minutes                           int
	client                            *tls.Certificate // refresh with this certificate
}

func or(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

func (e *env) try(t *testing.T, a *attempt) (status int, body []byte, key *ecdsa.PrivateKey) {
	t.Helper()
	key, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	name := a.domain + "." + a.service
	tenant, _, _ := strings.Cut(a.domain, ".")
	uri := func(s string) *url.URL {
		u, err := url.Parse(s)
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	tmpl := &x509.CertificateRequest{Subject: pkix.Name{CommonName: or(a.cn, name)}, URIs: []*url.URL{
		uri(or(a.spiffe, "spiffe://"+tenant+".vertix.internal/ns/dev/sa/"+name)),
		uri("athenz://instanceid/" + or(a.csrInstP, a.provider) + "/" + a.id)}}
	if a.extraURI != "" {
		tmpl.URIs = append(tmpl.URIs, uri(a.extraURI))
	}
	if a.dns != "" {
		tmpl.DNSNames = []string{a.dns}
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	if err != nil {
		t.Fatal(err)
	}
	if a.attestation == "" {
		signedFor := &key.PublicKey
		if a.otherKey {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			signedFor = &k.PublicKey
		}
		at := a.signedAt
		if at.IsZero() {
			at = time.Now()
		}
		a.attestation, err = athenz.DeviceAttestation([]*x509.Certificate{a.signer.Leaf}, a.signer.PrivateKey.(crypto.Signer), func() time.Time { return at })(
			context.Background(), athenz.AttestationRequest{Provider: or(a.forProvider, a.provider), Domain: a.domain, Service: or(a.forService, a.service),
				InstanceID: or(a.forID, a.id), CSRPublicKey: signedFor})
		if err != nil {
			t.Fatal(err)
		}
	}
	req := map[string]any{"attestationData": a.attestation, "hostname": a.hostname, "expiryTime": a.minutes,
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))}
	path := "/instance"
	if a.client != nil {
		path += "/" + a.provider + "/" + a.domain + "/" + a.service + "/" + a.id
	} else {
		req["provider"], req["domain"], req["service"] = a.provider, a.domain, a.service
	}
	raw, _ := json.Marshal(req)
	status, body = e.post(t, a.client, path, "application/json", raw)
	return status, body, key
}

func (e *env) post(t *testing.T, client *tls.Certificate, path, ctype string, body []byte) (int, []byte) {
	t.Helper()
	cfg := &tls.Config{RootCAs: e.roots}
	if client != nil {
		cfg.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return client, nil }
	}
	resp, err := (&http.Client{Transport: &http.Transport{TLSClientConfig: cfg, DisableKeepAlives: true}}).Post(e.url+path, ctype, bytes.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, out
}

func (e *env) issued(t *testing.T, a attempt) tls.Certificate {
	t.Helper()
	status, body, key := e.try(t, &a)
	var r struct {
		Cert string `json:"x509Certificate"`
	}
	_ = json.Unmarshal(body, &r)
	b, _ := pem.Decode([]byte(r.Cert))
	if status >= 300 || b == nil {
		t.Fatalf("no certificate: %d %s", status, body)
	}
	leaf, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{b.Bytes}, PrivateKey: key, Leaf: leaf}
}

const (
	aliceID  = "alice-0123456789abcdef"
	deviceID = "agent-1-0123456789abcdef"
)

func TestRegistrationAttacks(t *testing.T) {
	e := start(t)
	alice, tina := e.longTerm(t, "endpoint/users/alice"), e.longTerm(t, "endpoint/users/tina")
	payNora, nora := e.longTerm(t, "payments/users/nora"), e.longTerm(t, "endpoint/users/nora")
	machine := e.longTerm(t, "endpoint/devices/agent-1")
	good := attempt{signer: alice, provider: user, domain: "endpoint.user", service: "alice", id: aliceID}
	agent := attempt{signer: machine, provider: device, domain: "endpoint", service: "cyber-otel", id: deviceID}
	with := func(a attempt, change func(*attempt)) attempt { change(&a); return a }

	expired := e.forged(t, "endpoint", with509(longTermTemplate("endpoint.vertix.internal", "user", "alice"), func(c *x509.Certificate) {
		c.NotBefore, c.NotAfter = time.Now().Add(-2*time.Hour), time.Now().Add(-time.Hour)
	}))
	twoNames := e.forged(t, "endpoint", with509(longTermTemplate("endpoint.vertix.internal", "user", "alice"), func(c *x509.Certificate) {
		c.URIs = append(c.URIs, &url.URL{Scheme: "spiffe", Host: "endpoint.vertix.internal", Path: "/device/agent-1"})
	}))
	serverOnly := e.forged(t, "endpoint", with509(longTermTemplate("endpoint.vertix.internal", "user", "alice"), func(c *x509.Certificate) {
		c.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
	}))
	wrongTenant := e.forged(t, "payments", longTermTemplate("endpoint.vertix.internal", "user", "alice")) // payments' CA signs an endpoint name

	for _, c := range []struct {
		name string
		a    attempt
		want string // in the answer; "": accepted
	}{
		{"user", good, ""},
		{"device", agent, ""},

		{"another user's service", with(good, func(a *attempt) { a.signer = tina }), "not_allowed"},
		{"another user's service, own instance id", with(good, func(a *attempt) { a.signer, a.id = tina, "tina-0123456789abcdef" }), "not_allowed"},
		{"another user's instance id", with(good, func(a *attempt) { a.id = "tina-0123456789abcdef" }), "instance_not_device_bound"},
		{"instance id of another form", with(good, func(a *attempt) { a.id = "alice-b-0123456789abcdef" }), "instance_not_device_bound"},
		{"same name, other tenant's certificate", attempt{signer: payNora, provider: user, domain: "endpoint.user", service: "nora", id: "nora-0123456789abcdef"}, "untrusted_device_cert"},
		{"same name, own certificate", attempt{signer: nora, provider: user, domain: "endpoint.user", service: "nora", id: "nora-0123456789abcdef"}, ""},
		{"other tenant's CA for this tenant's user", with(good, func(a *attempt) { a.signer = wrongTenant }), "untrusted_device_cert"},
		{"user as the agent", with(good, func(a *attempt) { a.domain, a.service = "endpoint", "cyber-otel" }), "may not launch"},
		{"user as the agent, device provider", with(agent, func(a *attempt) { a.signer = alice }), "tenant_mismatch"},
		{"device as a user", with(good, func(a *attempt) { a.signer = machine }), "tenant_mismatch"},
		{"device as a user, device provider", with(good, func(a *attempt) { a.signer, a.provider, a.id = machine, device, deviceID }), "may not launch"},
		{"unknown user", attempt{signer: alice, provider: user, domain: "endpoint.user", service: "mallory", id: "mallory-0123456789abcdef"}, "may not launch"},
		{"unknown provider", with(good, func(a *attempt) { a.provider = "sys.auth.vertix-docker" }), "unknown instance provider"},

		{"expired certificate", with(good, func(a *attempt) { a.signer = expired }), "untrusted_device_cert"},
		{"certificate with two names", with(good, func(a *attempt) { a.signer = twoNames }), "tenant_mismatch"},
		{"certificate not for clients", with(good, func(a *attempt) { a.signer = serverOnly }), "untrusted_device_cert"},
		{"certificate without its key", with(good, func(a *attempt) { a.signer.PrivateKey = tina.PrivateKey }), "bad_signature"},
		{"old attestation", with(good, func(a *attempt) { a.signedAt = time.Now().Add(-10 * time.Minute) }), "stale"},
		{"future attestation", with(good, func(a *attempt) { a.signedAt = time.Now().Add(10 * time.Minute) }), "stale"},
		{"attestation for the other provider", with(good, func(a *attempt) { a.forProvider = device }), "claim_mismatch"},
		{"attestation for another service", with(good, func(a *attempt) { a.forService = "tina" }), "claim_mismatch"},
		{"attestation for another instance", with(good, func(a *attempt) { a.forID = "alice-fedcba9876543210" }), "claim_mismatch"},
		{"attestation for another key", with(good, func(a *attempt) { a.otherKey = true }), "csr_key_mismatch"},
		{"no attestation", with(good, func(a *attempt) { a.attestation = "x" }), "malformed"},

		{"CSR names another user", with(good, func(a *attempt) { a.cn = "endpoint.user.tina" }), "CN is not the service"},
		{"CSR has another user's SPIFFE ID", with(good, func(a *attempt) { a.spiffe = "spiffe://endpoint.vertix.internal/ns/dev/sa/endpoint.user.tina" }), "unexpected URI"},
		{"agent CSR has a user's SPIFFE ID", with(agent, func(a *attempt) { a.spiffe = "spiffe://endpoint.vertix.internal/ns/dev/sa/endpoint.user.alice" }), "unexpected URI"},
		{"CSR adds a SPIFFE ID", with(good, func(a *attempt) { a.extraURI = "spiffe://endpoint.vertix.internal/ns/dev/sa/endpoint.cyber-otel" }), "unexpected URI"},
		{"CSR names the other provider", with(good, func(a *attempt) { a.csrInstP = device }), "another instance provider"},
		{"CSR adds an instance", with(good, func(a *attempt) { a.extraURI = "athenz://instanceid/" + device + "/x" }), "unexpected URI"},
		{"CSR claims a hardware key", with(good, func(a *attempt) { a.extraURI = principal.AssuranceURI(principal.AssuranceDeviceAttested) }), "assurance_marker"},
		{"user with a DNS name", with(good, func(a *attempt) { a.dns = "alice.endpoint-user.vertix.internal" }), "claim_mismatch"},
		{"user with a host name", with(good, func(a *attempt) { a.hostname = "agent-1.endpoint.vertix.internal" }), "claim_mismatch"},
		{"user with a certificate host name", with(good, func(a *attempt) { a.extraURI = "athenz://hostname/agent-1.endpoint.vertix.internal" }), "claim_mismatch"},
	} {
		status, body, _ := e.try(t, &c.a)
		if (c.want == "") != (status == http.StatusCreated) || !strings.Contains(string(body), c.want) {
			t.Errorf("%s: %d %.200s, want %q", c.name, status, body, c.want)
		}
	}

	// A captured attestation is useless with the attacker's own key.
	for name, a := range map[string]attempt{"user": good, "device": agent} {
		if status, body, _ := e.try(t, &a); status != http.StatusCreated {
			t.Fatalf("%s: %d %s", name, status, body)
		}
		if status, body, _ := e.try(t, &a); status != http.StatusForbidden || !strings.Contains(string(body), "csr_key_mismatch") {
			t.Errorf("%s: captured attestation with a new key: %d %s", name, status, body)
		}
	}
}

// The same request sent twice: the key matches, so only the used-up jti stops the second.
func TestReplayedRequest(t *testing.T) {
	e := start(t)
	alice := e.longTerm(t, "endpoint/users/alice")
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	csr, _ := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{Subject: pkix.Name{CommonName: "endpoint.user.alice"}, URIs: []*url.URL{
		{Scheme: "spiffe", Host: "endpoint.vertix.internal", Path: "/ns/dev/sa/endpoint.user.alice"},
		{Scheme: "athenz", Host: "instanceid", Path: "/" + user + "/" + aliceID}}}, key)
	att, err := athenz.DeviceAttestation([]*x509.Certificate{alice.Leaf}, alice.PrivateKey.(crypto.Signer), nil)(context.Background(),
		athenz.AttestationRequest{Provider: user, Domain: "endpoint.user", Service: "alice", InstanceID: aliceID, CSRPublicKey: &key.PublicKey})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(map[string]any{"provider": user, "domain": "endpoint.user", "service": "alice", "attestationData": att,
		"csr": string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: csr}))})
	if status, body := e.post(t, nil, "/instance", "application/json", raw); status != http.StatusCreated {
		t.Fatalf("%d %s", status, body)
	}
	if status, body := e.post(t, nil, "/instance", "application/json", raw); status != http.StatusForbidden || !strings.Contains(string(body), "replay") {
		t.Errorf("replayed: %d %s", status, body)
	}
}

func with509(c x509.Certificate, change func(*x509.Certificate)) x509.Certificate {
	change(&c)
	return c
}

func TestLifetimes(t *testing.T) {
	e := start(t)
	short := e.forged(t, "endpoint", with509(longTermTemplate("endpoint.vertix.internal", "user", "alice"), func(c *x509.Certificate) {
		c.NotAfter = time.Now().Add(10 * time.Minute)
	}))
	good := attempt{signer: e.longTerm(t, "endpoint/users/alice"), provider: user, domain: "endpoint.user", service: "alice", id: aliceID}
	for name, c := range map[string]struct {
		signer  tls.Certificate
		minutes int
		want    time.Duration
	}{
		"default":                       {good.signer, 0, time.Hour},
		"asked for less":                {good.signer, 5, 5 * time.Minute},
		"asked for a year":              {good.signer, 525600, 24 * time.Hour},
		"long-term certificate expires": {short, 60, 10 * time.Minute},
	} {
		a := good
		a.signer, a.minutes = c.signer, c.minutes
		cert := e.issued(t, a)
		if d := time.Until(cert.Leaf.NotAfter) - c.want; d > time.Second || d < -5*time.Second {
			t.Errorf("%s: certificate for %s", name, time.Until(cert.Leaf.NotAfter))
		}
		status, _, exp := e.token(t, &cert, "scope=endpoint:role.cyber-analyst&expires_in=999999999")
		if status != 200 || exp.After(cert.Leaf.NotAfter) {
			t.Errorf("%s: token (%d) until %s outlives the certificate, %s", name, status, exp, cert.Leaf.NotAfter)
		}
	}
}

// token returns the status, the roles in the token (or the error) and its expiry.
func (e *env) token(t *testing.T, client *tls.Certificate, form string) (int, string, time.Time) {
	t.Helper()
	status, body := e.post(t, client, "/oauth2/token", "application/x-www-form-urlencoded", []byte("grant_type=client_credentials&"+form))
	var r struct {
		Token string `json:"access_token"`
	}
	_ = json.Unmarshal(body, &r)
	if status != 200 {
		return status, string(body), time.Time{}
	}
	tok, err := jwt.ParseSigned(r.Token, athenz.AllowedAlgorithms)
	if err != nil {
		t.Fatal(err)
	}
	var std jwt.Claims
	var ext struct {
		Roles []string `json:"scp"`
	}
	_ = tok.UnsafeClaimsWithoutVerification(&std, &ext)
	return status, std.Subject + "@" + std.Audience[0] + ":" + strings.Join(ext.Roles, " "), std.Expiry.Time()
}

func TestTokensAndRefresh(t *testing.T) {
	e := start(t)
	aliceLong, machine := e.longTerm(t, "endpoint/users/alice"), e.longTerm(t, "endpoint/devices/agent-1")
	aliceReq := attempt{signer: aliceLong, provider: user, domain: "endpoint.user", service: "alice", id: aliceID}
	agentReq := attempt{signer: machine, provider: device, domain: "endpoint", service: "cyber-otel", id: deviceID}
	alice, agent := e.issued(t, aliceReq), e.issued(t, agentReq)
	expired := e.forged(t, "endpoint", x509.Certificate{Subject: pkix.Name{CommonName: "endpoint.user.alice"}, URIs: alice.Leaf.URIs,
		NotBefore: time.Now().Add(-2 * time.Hour), NotAfter: time.Now().Add(-time.Minute), ExtKeyUsage: alice.Leaf.ExtKeyUsage})
	crossSigned := e.forged(t, "payments", x509.Certificate{Subject: pkix.Name{CommonName: "endpoint.user.alice"}, URIs: alice.Leaf.URIs, ExtKeyUsage: alice.Leaf.ExtKeyUsage})

	for _, c := range []struct {
		name   string
		client *tls.Certificate
		scope  string
		status int
		want   string
	}{
		{"user", &alice, "endpoint:role.cyber-analyst", 200, "endpoint.user.alice@endpoint:cyber-analyst"},
		{"agent", &agent, "endpoint:role.otel-producers", 200, "endpoint.cyber-otel@endpoint:otel-producers"},
		{"all roles", &alice, "endpoint:domain", 200, "endpoint.user.alice@endpoint:cyber-analyst"},
		{"one held, one not", &alice, "endpoint:role.cyber-analyst endpoint:role.otel-producers", 200, "endpoint.user.alice@endpoint:cyber-analyst"},
		{"role not held", &alice, "endpoint:role.soc-tier1", 403, "none of the requested"},
		{"agent asks for an analyst's role", &agent, "endpoint:role.cyber-analyst", 403, "none of the requested"},
		{"other tenant's role", &alice, "payments:role.fraud-analyst", 403, "none of the requested"},
		{"two tenants", &alice, "endpoint:role.cyber-analyst payments:role.fraud-analyst", 400, "one domain"},
		{"no certificate", nil, "endpoint:role.cyber-analyst", 401, "client certificate"},
		{"long-term user certificate", &aliceLong, "endpoint:role.cyber-analyst", 401, "unknown client certificate"},
		{"device certificate", &machine, "endpoint:role.otel-producers", 401, "unknown client certificate"},
		{"expired certificate", &expired, "endpoint:role.cyber-analyst", 401, "not a valid"},
		{"other tenant's CA", &crossSigned, "endpoint:role.cyber-analyst", 401, "not a valid"},
	} {
		status, got, _ := e.token(t, c.client, "scope="+url.QueryEscape(c.scope))
		if status != c.status || !strings.Contains(got, c.want) {
			t.Errorf("%s: %d %s, want %d %s", c.name, status, got, c.status, c.want)
		}
	}

	refresh := func(a attempt, client *tls.Certificate) int {
		a.client = client
		status, _, _ := e.try(t, &a)
		return status
	}
	if got := refresh(aliceReq, &alice); got != 200 {
		t.Errorf("refresh: %d", got)
	}
	if got := refresh(aliceReq, &agent); got != 403 {
		t.Errorf("refresh with another instance's certificate: %d", got)
	}
	if got := refresh(aliceReq, &aliceLong); got != 401 {
		t.Errorf("refresh with the long-term certificate: %d", got)
	}
	if got := refresh(aliceReq, &expired); got != 401 {
		t.Errorf("refresh with an expired certificate: %d", got)
	}
}

func snapshot(t *testing.T, dir string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if st, err := d.Info(); err != nil || st.Mode().Perm() != 0o600 {
			t.Errorf("%s: mode %v, %v", p, st.Mode(), err)
		}
		b, err := os.ReadFile(p)
		rel, _ := filepath.Rel(dir, p)
		files[rel] = string(b)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// The directory is the whole state: a restart, also from a copy in another place, changes no byte of
// it, and a token issued before is still good after.
func TestRestartAndRestore(t *testing.T) {
	cfg, err := LoadConfig("../../cmd/ztslocal/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	dir, restored := t.TempDir(), filepath.Join(t.TempDir(), "restored")
	first, err := New(dir, cfg, "https://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir)
	for name, content := range before {
		if strings.Contains(content, dir) {
			t.Errorf("%s holds the directory's path", name)
		}
	}
	if _, err := New(dir, cfg, "https://127.0.0.1:1"); err != nil {
		t.Fatal(err)
	}
	if after := snapshot(t, dir); !maps.Equal(before, after) {
		t.Error("a restart changed the state")
	}
	archive := filepath.Join(t.TempDir(), "state.tar")
	if err := os.Mkdir(restored, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"-cf", archive, "-C", dir, "."}, {"-xpf", archive, "-C", restored}} {
		if out, err := exec.Command("tar", args...).CombinedOutput(); err != nil {
			t.Fatalf("tar: %v %s", err, out)
		}
	}
	second, err := New(restored, cfg, "https://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	if after := snapshot(t, restored); !maps.Equal(before, after) {
		t.Error("starting from the copy changed the state")
	}
	if !bytes.Equal(first.jwks, second.jwks) {
		t.Error("the token signing key changed")
	}
	for name, content := range before {
		if b, _ := pem.Decode([]byte(content)); b != nil && b.Type == "CERTIFICATE" {
			if c, err := x509.ParseCertificate(b.Bytes); err != nil || time.Until(c.NotAfter) < 365*24*time.Hour {
				t.Errorf("%s: valid for less than a year (%v)", name, err)
			}
		}
	}
}

// What is missing or about to expire is replaced at start, nothing else; keys survive a renewal.
func TestStartRenewsAndAdds(t *testing.T) {
	dir := t.TempDir()
	cfg := &Config{Tenants: map[string]TenantConfig{"endpoint": {Users: map[string][]string{"alice": nil}}}}
	s, err := New(dir, cfg, "https://127.0.0.1:1")
	if err != nil {
		t.Fatal(err)
	}
	before := snapshot(t, dir)
	const alice = "tenants/endpoint/users/alice/"
	pair, err := loadPair(filepath.Join(dir, alice, "cert.pem"), filepath.Join(dir, alice, "key.pem"))
	if err != nil {
		t.Fatal(err)
	}
	old := longTermTemplate("endpoint.vertix.internal", "user", "alice")
	old.NotAfter = time.Now().Add(24 * time.Hour)
	der, err := s.tenants["endpoint"].issue(old, pair.PrivateKey.(*ecdsa.PrivateKey).Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, alice, "cert.pem"), certPEM(der), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg.Tenants["endpoint"].Users["tina"] = nil
	if _, err := New(dir, cfg, "https://127.0.0.1:2"); err != nil { // another port
		t.Fatal(err)
	}
	after := snapshot(t, dir)
	if after[alice+"cert.pem"] == string(certPEM(der)) || after[alice+"key.pem"] != before[alice+"key.pem"] {
		t.Error("alice's certificate was not renewed for the same key")
	}
	if after["tenants/endpoint/users/tina/key.pem"] == "" {
		t.Error("no certificate for the new user")
	}
	if !strings.Contains(after["detokenizer/identity-registry.json"], "https://127.0.0.1:2/zts/v1") {
		t.Error("identity registry has the old address")
	}
	for name := range before {
		if name != alice+"cert.pem" && name != "detokenizer/identity-registry.json" && after[name] != before[name] {
			t.Errorf("%s changed", name)
		}
	}
}

func TestConfigIsStrict(t *testing.T) {
	for name, y := range map[string]string{
		"unknown field": "tenants: {a: {user: {}}}", "no tenants": "tenants: {}", "tenant name": "tenants: {A.b: {}}",
		"user name": "tenants: {a: {users: {a.b: []}}}", "upper-case user": "tenants: {a: {users: {Alice: []}}}",
		"role": "tenants: {a: {users: {b: ['x:y']}}}", "service": "tenants: {a: {services: {user.alice: []}}}", "device": "tenants: {a: {devices: [../x]}}",
	} {
		p := filepath.Join(t.TempDir(), "c.yaml")
		_ = os.WriteFile(p, []byte(y), 0o600)
		if _, err := LoadConfig(p); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
