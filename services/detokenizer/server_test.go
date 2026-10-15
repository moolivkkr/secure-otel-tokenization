package main

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// httpKeys is the agent side for tests: agent keyset + registration over HTTP.
type httpKeys struct {
	keys map[string]*tokencrypto.ClassKeys
	url  string
}

func (h *httpKeys) ClassKeys(_ context.Context, c string) (*tokencrypto.ClassKeys, error) {
	return h.keys[c], nil
}

func (h *httpKeys) RegisterDEK(ctx context.Context, w tokencrypto.WrappedDEK) error {
	resp, err := post(h.url+"/v1/deks", "", w)
	if err != nil {
		return err
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		return &statusErr{resp.StatusCode}
	}
	return nil
}

type statusErr struct{ code int }

func (e *statusErr) Error() string { return http.StatusText(e.code) }

func post(url, principal string, v any) (*http.Response, error) {
	body, _ := json.Marshal(v)
	req, _ := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if principal != "" {
		req.Header.Set(PrincipalHeader, principal)
	}
	return http.DefaultClient.Do(req)
}

type env struct {
	srv    *httptest.Server
	sealer *tokencrypto.Sealer
	audit  *bytes.Buffer
	dir    string
	keys   map[string]*tokencrypto.ClassKeys
}

func newEnv(t *testing.T, rate int) *env {
	t.Helper()
	dir := t.TempDir()
	a, s, err := tokencrypto.GenerateKeysets([]string{"card", "ssn", "email"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	ap, sp := filepath.Join(dir, "agent.json"), filepath.Join(dir, "service.json")
	_ = tokencrypto.WriteJSON(ap, a)
	_ = tokencrypto.WriteJSON(sp, s)
	opener, err := tokencrypto.LoadServiceKeys(sp)
	if err != nil {
		t.Fatal(err)
	}
	reg, err := OpenRegistry(filepath.Join(dir, "registry.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { reg.Close() })
	policy := &Policy{
		Groups: map[string][]string{"cyber-analyst": {"alice", "bob"}, "fraud": {"carol"}},
		Grants: append(DefaultGrants, Grant{Group: "fraud", Action: "reveal", Classes: []string{"card"}}),
	}
	audit := &bytes.Buffer{}
	srv := httptest.NewServer(NewDevServer(&Tenant{Opener: opener, Registry: reg}, policy, NewAuditor(audit), NewRateLimiter(rate)).Handler())
	t.Cleanup(srv.Close)
	keys, _ := tokencrypto.LoadAgentKeys(ap)
	sealer := tokencrypto.NewSealer(&httpKeys{keys: keys, url: srv.URL}, "host-a", time.Hour)
	return &env{srv: srv, sealer: sealer, audit: audit, dir: dir, keys: keys}
}

func (e *env) tokenize(t *testing.T, class, v string) string {
	tok, err := e.sealer.Tokenize("r", class, v)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *env) register(t *testing.T) {
	e.sealer.Start()
	if err := e.sealer.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
}

func (e *env) reveal(t *testing.T, principal, tok, caseID string) (int, revealResponse) {
	resp, err := post(e.srv.URL+"/v1/reveal", principal, revealRequest{Token: tok, CaseID: caseID})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out revealResponse
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func TestRevealFlow(t *testing.T) {
	e := newEnv(t, 100)
	card := e.tokenize(t, "card", "4111 1111 1111 1111")
	ssn := e.tokenize(t, "ssn", "123-45-6789")
	unregistered := ""
	e.register(t)

	// A token whose DEK never reaches the registry.
	other := newEnv(t, 100)
	unregistered = other.tokenize(t, "card", "4111111111111111")

	tampered := card[:len(card)-4] + "AAA~" // alter ciphertext, keep terminator
	cases := []struct {
		name, principal, tok, caseID string
		want                         int
		value                        string
	}{
		{"analyst reveals card", "alice", card, "CASE-1", 200, "4111 1111 1111 1111"},
		{"analyst reveals ssn", "bob", ssn, "CASE-1", 200, "123-45-6789"},
		{"fraud may reveal card", "carol", card, "CASE-2", 200, "4111 1111 1111 1111"},
		{"fraud may not reveal ssn", "carol", ssn, "CASE-2", 403, ""},
		{"non-member denied", "mallory", card, "CASE-3", 403, ""},
		{"no identity", "", card, "CASE-3", 401, ""},
		{"case id required", "alice", card, "", 400, ""},
		{"malformed", "alice", "tok:nope", "CASE-4", 400, ""},
		{"unregistered key", "alice", unregistered, "CASE-4", 404, ""},
		{"tampered", "alice", tampered, "CASE-4", 422, ""},
	}
	for _, c := range cases {
		code, out := e.reveal(t, c.principal, c.tok, c.caseID)
		if code != c.want || out.Value != c.value {
			t.Errorf("%s: got %d %q, want %d %q", c.name, code, out.Value, c.want, c.value)
		}
		if code == 200 && out.Producer != "host-a" {
			t.Errorf("%s: producer %q", c.name, out.Producer)
		}
	}

	// Audit: one record per attempt, never the value or the token.
	lines := strings.Split(strings.TrimSpace(e.audit.String()), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("audit records = %d, want %d", len(lines), len(cases))
	}
	for _, secret := range []string{"4111", "123-45-6789", card, ssn} {
		if strings.Contains(e.audit.String(), secret) {
			t.Fatalf("audit log contains %q", secret)
		}
	}
	var first AuditRecord
	_ = json.Unmarshal([]byte(lines[0]), &first)
	if first.Outcome != "revealed" || first.Principal != "alice" || first.CaseID != "CASE-1" ||
		first.Class != "card" || first.Producer != "host-a" || first.TokenSHA256 != tokenHash(card) {
		t.Errorf("audit record: %+v", first)
	}
}

func TestRateLimit(t *testing.T) {
	e := newEnv(t, 2)
	tok := e.tokenize(t, "email", "bob@example.com")
	e.register(t)
	for i, want := range []int{200, 200, 429} {
		if code, _ := e.reveal(t, "alice", tok, "CASE-1"); code != want {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code, _ := e.reveal(t, "bob", tok, "CASE-1"); code != 200 {
		t.Fatal("rate limit must be per principal")
	}
}

func TestRegistryRules(t *testing.T) {
	e := newEnv(t, 10)
	other := newEnv(t, 10)
	_ = other.tokenize(t, "card", "4111111111111111")
	// Capture the DEK the other environment's agent would register, and send it to e instead.
	var foreign tokencrypto.WrappedDEK
	capture := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewDecoder(r.Body).Decode(&foreign)
		w.WriteHeader(http.StatusCreated)
	}))
	defer capture.Close()
	s := tokencrypto.NewSealer(&httpKeys{keys: other.keys, url: capture.URL}, "x", time.Hour)
	_, _ = s.Tokenize("r", "card", "4111111111111111")
	s.Start()
	_ = s.Close(context.Background())

	resp, _ := post(e.srv.URL+"/v1/deks", "", foreign)
	if resp.StatusCode != http.StatusUnprocessableEntity {
		t.Fatalf("foreign DEK accepted: %d", resp.StatusCode)
	}

	// Own DEK: created, then idempotent, then conflict on altered content.
	var own tokencrypto.WrappedDEK
	s2 := tokencrypto.NewSealer(&httpKeys{keys: e.keys, url: capture.URL}, "x", time.Hour)
	_, _ = s2.Tokenize("r", "card", "4111111111111111")
	s2.Start()
	_ = s2.Close(context.Background())
	own = foreign
	for _, want := range []int{201, 200} {
		if resp, _ := post(e.srv.URL+"/v1/deks", "", own); resp.StatusCode != want {
			t.Fatalf("register own: %d want %d", resp.StatusCode, want)
		}
	}
	reg, err := OpenRegistry(filepath.Join(e.dir, "registry.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer reg.Close()
	if _, ok := reg.Get(own.ID); !ok {
		t.Fatal("registry did not persist")
	}
	altered := own
	altered.Version = 2
	if _, err := reg.Put(altered); err == nil {
		t.Fatal("conflicting re-registration accepted")
	}
}

func TestRequireLoopback(t *testing.T) {
	for addr, ok := range map[string]bool{"127.0.0.1:8480": true, "localhost:1": true, "[::1]:1": true, "0.0.0.0:8480": false, ":8480": false, "10.1.2.3:1": false} {
		if (requireLoopback(addr) == nil) != ok {
			t.Errorf("%s: want ok=%v", addr, ok)
		}
	}
}

func TestLoadPolicyDefaults(t *testing.T) {
	path := filepath.Join(t.TempDir(), "p.yaml")
	_ = os.WriteFile(path, []byte("groups:\n  cyber-analyst: [alice]\n"), 0o600)
	p, err := LoadPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	if !p.Allowed(&Caller{Principal: "alice"}, "reveal", "ssn") || p.Allowed(&Caller{Principal: "bob"}, "reveal", "ssn") || p.Allowed(&Caller{Principal: "alice"}, "export", "ssn") {
		t.Fatal("default grant: cyber-analyst may reveal every class, nothing else")
	}
}

func TestKeygen(t *testing.T) {
	dir := t.TempDir()
	a, s := filepath.Join(dir, "a.json"), filepath.Join(dir, "s.json")
	if err := keygen([]string{"-agent", a, "-service", s, "-classes", "card,email"}); err != nil {
		t.Fatal(err)
	}
	agentFile, _ := os.ReadFile(a)
	if strings.Contains(string(agentFile), "private") {
		t.Fatal("agent keyset must not contain private keys")
	}
	for _, p := range []string{a, s} {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s mode %v, want 0600", p, fi.Mode().Perm())
		}
	}
	if _, err := tokencrypto.LoadServiceKeys(s); err != nil {
		t.Fatal(err)
	}
	if err := keygen([]string{"-agent", a}); err == nil {
		t.Fatal("missing -service accepted")
	}
}
