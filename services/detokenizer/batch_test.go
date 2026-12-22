package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys/kmsfake"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// lakePolicy is the contract's example plus cases the rules need: a delegate limited to one class,
// and a delegate that is also an analyst.
const lakePolicy = `
groups:
  spark-service: [svc.spark-lakehouse]
  narrow-service: [svc.narrow]
  both-service: [svc.both]
  soc-tier1: [tina]
  cyber-analyst: [alice, svc.both]
  nobody: [nora]
grants:
  - {group: spark-service, action: delegate, classes: ["*"]}
  - {group: both-service, action: delegate, classes: ["*"]}
  - {group: narrow-service, action: delegate, classes: [username]}
  - {group: soc-tier1, action: reveal, classes: [username]}
  - {group: soc-tier1, action: search, classes: [username]}
  - {group: cyber-analyst, action: reveal, classes: [username, sid, person_name, email]}
  - {group: cyber-analyst, action: search, classes: [username, sid, email]}
`

const spark = "svc.spark-lakehouse"

// flakyKMS is the in-memory KMS with a switchable outage.
type flakyKMS struct {
	*kmsfake.KMS
	fail  atomic.Pointer[error]
	delay time.Duration
}

func (f *flakyKMS) setErr(err error) {
	if err == nil {
		f.fail.Store(nil)
		return
	}
	f.fail.Store(&err)
}

func (f *flakyKMS) Decapsulate(ctx context.Context, in *kms.DecapsulateInput, o ...func(*kms.Options)) (*kms.DecapsulateOutput, error) {
	time.Sleep(f.delay)
	if e := f.fail.Load(); e != nil {
		return nil, *e
	}
	return f.KMS.Decapsulate(ctx, in, o...)
}

// auditSink is a concurrency-safe audit log that can be made to fail.
type auditSink struct {
	mu   sync.Mutex
	buf  bytes.Buffer
	fail bool
}

func (a *auditSink) Write(p []byte) (int, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		a.buf.Write(p[:len(p)/2]) // disk full halfway
		return len(p) / 2, errors.New("no space left on device")
	}
	return a.buf.Write(p)
}

func (a *auditSink) setFail(v bool) { a.mu.Lock(); a.fail = v; a.mu.Unlock() }
func (a *auditSink) reset()         { a.mu.Lock(); a.buf.Reset(); a.mu.Unlock() }
func (a *auditSink) String() string { a.mu.Lock(); defer a.mu.Unlock(); return a.buf.String() }

func (a *auditSink) records(t testing.TB) []AuditRecord {
	var out []AuditRecord
	for _, l := range strings.Split(strings.TrimSpace(a.String()), "\n") {
		if l == "" {
			continue
		}
		var r AuditRecord
		if err := json.Unmarshal([]byte(l), &r); err != nil {
			t.Fatalf("audit line %q: %v", l, err)
		}
		out = append(out, r)
	}
	return out
}

type lakeEnv struct {
	srv    *httptest.Server
	server *Server
	tenant *Tenant
	kms    *flakyKMS
	audit  *auditSink
}

// newLakeEnv is a dev server on a KMS-backed tenant directory with its own policy.yaml.
func newLakeEnv(t testing.TB) *lakeEnv {
	t.Helper()
	dir := t.TempDir()
	e := &lakeEnv{kms: &flakyKMS{KMS: kmsfake.New()}, audit: &auditSink{}}
	cfg, err := kmskeys.Provision(context.Background(), e.kms, "endpoint", []string{"username", "sid", "person_name", "email", "card"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := tokencrypto.WriteJSON(filepath.Join(dir, "kms.json"), cfg); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "policy.yaml"), []byte(lakePolicy), 0o600); err != nil {
		t.Fatal(err)
	}
	if e.tenant, err = LoadTenant("endpoint", dir, e.kms); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { e.tenant.Close() })
	e.server = NewDevServer(e.tenant, e.tenant.Policy, NewAuditor(e.audit), NewRateLimiter(1000))
	e.srv = httptest.NewServer(e.server.Handler())
	t.Cleanup(e.srv.Close)
	return e
}

// ClassKeys and RegisterDEK make the env a key provider for Sealers, straight to the tenant.
func (e *lakeEnv) ClassKeys(_ context.Context, class string) (*tokencrypto.ClassKeys, error) {
	k, ok := e.tenant.Agent[class]
	if !ok {
		return nil, errors.New("no class")
	}
	pub, err := tokencrypto.DefaultKEM().NewPublicKey(k.Public)
	return &tokencrypto.ClassKeys{Class: class, Version: k.Version, RevealPublic: pub, IndexKey: k.Index}, err
}

func (e *lakeEnv) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error {
	_, err := e.tenant.Registry.Put(w)
	return err
}

// newSealer returns an agent whose data keys are registered.
func (e *lakeEnv) newSealer(t testing.TB) *tokencrypto.Sealer {
	s := tokencrypto.NewSealer(e, "host-a", time.Hour)
	if err := s.Prepare(context.Background(), []string{"username", "sid", "person_name", "email", "card"}); err != nil {
		t.Fatal(err)
	}
	return s
}

func seal(t testing.TB, s *tokencrypto.Sealer, class, v string) string {
	tok, err := s.Tokenize("r", class, v)
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *lakeEnv) call(t testing.TB, principal, path string, body any) (int, string) {
	t.Helper()
	b, ok := body.(string)
	if !ok {
		j, _ := json.Marshal(body)
		b = string(j)
	}
	req, _ := http.NewRequest(http.MethodPost, e.srv.URL+path, strings.NewReader(b))
	req.Header.Set(PrincipalHeader, principal)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Error(err)
		return 0, ""
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(out)
}

func batch(user string, tokens ...string) map[string]any {
	m := map[string]any{"case_id": "CASE-123", "query_id": "q-1", "tokens": tokens}
	if user != "" {
		m["on_behalf_of"] = user
	}
	return m
}

func (e *lakeEnv) batch(t testing.TB, principal string, body any) batchResponse {
	t.Helper()
	code, out := e.call(t, principal, "/v1/reveal", body)
	if code != 200 {
		t.Fatalf("batch: %d %s", code, out)
	}
	var r batchResponse
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatal(err)
	}
	return r
}

// show renders results compactly: value, or !error, with the class.
func show(r batchResponse) string {
	var s []string
	for _, x := range r.Results {
		if x.Value != nil {
			s = append(s, *x.Value+"/"+x.Class)
		} else {
			s = append(s, "!"+x.Error+"/"+x.Class)
		}
	}
	return strings.Join(s, " ")
}

func TestBatchMixed(t *testing.T) {
	e := newLakeEnv(t)
	s := e.newSealer(t)
	user, sid, card := seal(t, s, "username", "alice.johnson"), seal(t, s, "sid", "S-1-5-21-7"), seal(t, s, "card", "4111111111111111")
	foreign := seal(t, newLakeEnv(t).newSealer(t), "username", "other.tenant")
	tampered := user[:len(user)-5] + "AAAA~"
	if tampered == user {
		t.Fatal("not tampered")
	}
	// A card token relabelled as a class the user may reveal: authorized, but must not open, with
	// the data key both cold (registry class mismatch) and warm (class is bound by the AAD).
	relabelled := strings.Replace(card, "tok:card:", "tok:username:", 1)

	r := e.batch(t, spark, batch("alice", user, card, relabelled, foreign, tampered, "alice.johnson", sid, card, "tok:4111 1111:v1:.AAAAAAAAAAAAAAAA."+strings.Repeat("A", 40)+"~", user))
	want := "alice.johnson/username !forbidden/card !tampered/username !unknown_key/username !tampered/username " +
		"!malformed/ S-1-5-21-7/sid !forbidden/card !malformed/ alice.johnson/username"
	if show(r) != want || r.Revealed != 3 || r.Denied != 2 {
		t.Fatalf("got  %s (%d/%d)\nwant %s", show(r), r.Revealed, r.Denied, want)
	}

	recs := e.audit.records(t)
	if len(recs) != 9 { // 8 tokens not denied + 1 denied class
		t.Fatalf("%d audit records: %s", len(recs), e.audit)
	}
	if d := recs[0]; d.Outcome != "denied" || d.Class != "card" || d.Count != 2 || d.TokenSHA256 != "" {
		t.Errorf("denied record %+v", d)
	}
	for _, d := range recs {
		if d.Principal != "alice" || d.Delegate != spark || d.QueryID != "q-1" || d.CaseID != "CASE-123" || d.Action != "reveal" {
			t.Errorf("record %+v", d)
		}
	}
	if d := recs[1]; d.Outcome != "revealed" || d.TokenSHA256 != tokenHash(user) || d.Producer != "host-a" {
		t.Errorf("revealed record %+v", d)
	}
	for _, secret := range []string{"alice.johnson", "S-1-5-21-7", "4111", user, sid, card, tokenHash("alice.johnson")} {
		if strings.Contains(e.audit.String(), secret) {
			t.Errorf("audit log contains %q", secret)
		}
	}

	// Relabelled the other way round, warm: still refused.
	if got := show(e.batch(t, spark, batch("tina", relabelled, sid, user))); got != "!tampered/username !forbidden/sid alice.johnson/username" {
		t.Errorf("tina: %s", got)
	}
	// No grants, unknown user, user of another tenant: nothing.
	for _, u := range []string{"nora", "mallory", "frank", "Alice", spark} {
		if r := e.batch(t, spark, batch(u, user, sid)); r.Revealed != 0 || r.Denied != 2 {
			t.Errorf("%s: %s", u, show(r))
		}
	}
	// A delegate limited to one class cannot pass on the user's other grants.
	if got := show(e.batch(t, "svc.narrow", batch("alice", user, sid))); got != "alice.johnson/username !forbidden/sid" {
		t.Errorf("narrow delegate: %s", got)
	}
	// An analyst may use the batch form directly.
	if got := show(e.batch(t, "tina", batch("", user, sid))); got != "alice.johnson/username !forbidden/sid" {
		t.Errorf("direct: %s", got)
	}
	if got := e.batch(t, spark, batch("alice", []string{}...)); got.Results == nil || len(got.Results) != 0 {
		t.Errorf("empty batch: %+v", got)
	}
}

func TestBatchRefusals(t *testing.T) {
	e := newLakeEnv(t)
	tok := seal(t, e.newSealer(t), "username", "alice.johnson")
	single := map[string]any{"token": tok, "case_id": "CASE-1"}
	with := func(k string, v any) map[string]any {
		m := batch("alice", tok)
		if v == nil {
			delete(m, k)
		} else {
			m[k] = v
		}
		return m
	}
	many := make([]string, 5001)
	cases := []struct {
		name, principal string
		body            any
		want            int
	}{
		{"no identity", "", batch("alice", tok), 401},
		{"both forms", "alice", map[string]any{"token": tok, "tokens": []string{tok}, "case_id": "CASE-1"}, 400},
		{"both forms, null token", "alice", map[string]any{"token": nil, "tokens": []string{tok}, "case_id": "CASE-1"}, 400},
		{"not JSON", spark, `{"tokens":[`, 400},
		{"trailing data", spark, fmt.Sprintf(`{"case_id":"CASE-1","on_behalf_of":"alice","tokens":[%q]}{}`, tok), 400},
		{"misspelt field", "alice", fmt.Sprintf(`{"case_id":"CASE-1","on_behalf":"bob","tokens":[%q]}`, tok), 400},
		{"tokens null", spark, `{"case_id":"CASE-1","on_behalf_of":"alice","tokens":null}`, 400},
		{"tokens a string", spark, with("tokens", tok), 400},
		{"no case", spark, with("case_id", nil), 400},
		{"lower-case case", spark, with("case_id", "case-1"), 400},
		{"case with newline", spark, with("case_id", "CASE-1\n"), 400},
		{"case too long", spark, with("case_id", "CASE-1234567890123"), 400},
		{"empty user", spark, with("on_behalf_of", ""), 400},
		{"user with control character", spark, with("on_behalf_of", "alice\n"), 400},
		{"query id too long", spark, with("query_id", strings.Repeat("x", 257)), 400},
		{"delegate without user", spark, batch("", tok), 403},
		{"delegate without user, also an analyst", "svc.both", batch("", tok), 403},
		{"analyst acts for another user", "alice", batch("tina", tok), 403},
		{"analyst acts for itself", "alice", batch("alice", tok), 403},
		{"user without grants acts for alice", "nora", batch("alice", tok), 403},
		{"delegate, single form", spark, single, 403},
		{"delegate, single form naming a user", spark, map[string]any{"token": tok, "case_id": "CASE-1", "on_behalf_of": "alice"}, 400},
		{"delegate with its own grant, single form", "svc.both", single, 200},
		{"5001 tokens", spark, batch("alice", many...), 413},
		{"over 8 MiB", spark, batch("alice", strings.Repeat("x", 8<<20)), 413},
	}
	for _, c := range cases {
		e.audit.reset()
		code, out := e.call(t, c.principal, "/v1/reveal", c.body)
		if code != c.want {
			t.Errorf("%s: got %d %s, want %d", c.name, code, out, c.want)
		}
		if c.want != 200 && strings.Contains(out, "alice.johnson") {
			t.Errorf("%s: leaks the value", c.name)
		}
		if recs := e.audit.records(t); len(recs) != 1 || (c.want != 200) != (recs[0].Outcome == "denied") {
			t.Errorf("%s: audit %+v", c.name, recs)
		} else if c.want == 403 && c.principal != recs[0].Principal {
			t.Errorf("%s: refusal recorded as %q", c.name, recs[0].Principal)
		}
	}
	if n := e.kms.Calls("Decapsulate"); n != 1 {
		t.Errorf("refused requests reached KMS: %d unwraps, want 1", n)
	}
}

func Test5000TokensInOrder(t *testing.T) {
	e := newLakeEnv(t)
	sealers := []*tokencrypto.Sealer{e.newSealer(t), e.newSealer(t), e.newSealer(t)}
	tokens := make([]string, 5000)
	for i := range tokens {
		class := []string{"username", "sid"}[i%2]
		tokens[i] = seal(t, sealers[i%3], class, fmt.Sprintf("v-%d", i))
	}
	r := e.batch(t, spark, batch("alice", tokens...))
	if len(r.Results) != 5000 || r.Revealed != 5000 {
		t.Fatalf("%d results, %d revealed", len(r.Results), r.Revealed)
	}
	for i, x := range r.Results {
		if x.Value == nil || *x.Value != fmt.Sprintf("v-%d", i) {
			t.Fatalf("result %d: %+v", i, x)
		}
	}
	if n := e.kms.Calls("Decapsulate"); n != 6 {
		t.Errorf("%d unwraps for 6 data keys", n)
	}
	if n := len(e.audit.records(t)); n != 5000 {
		t.Errorf("%d audit records", n)
	}
}

func TestVolumeCap(t *testing.T) {
	e := newLakeEnv(t)
	e.server.SetBatchLimits(100000, 10)
	now := time.Now()
	e.server.volume.now = func() time.Time { return now }
	s := e.newSealer(t)
	tok, card := seal(t, s, "username", "u"), seal(t, s, "card", "4111111111111111")
	n := func(k int) []string { return strings.Split(strings.TrimSuffix(strings.Repeat(tok+" ", k), " "), " ") }
	try := func(want int, principal string, body any) {
		t.Helper()
		if code, out := e.call(t, principal, "/v1/reveal", body); code != want {
			t.Fatalf("got %d %s, want %d", code, out, want)
		}
	}
	try(429, spark, batch("alice", n(11)...)) // all or nothing
	// Denied, malformed and failed tokens do not use the allowance.
	try(200, spark, batch("alice", card, "x", tok[:len(tok)-5]+"AAAA~"))
	try(200, spark, batch("alice", n(9)...))
	try(429, spark, batch("alice", n(2)...))
	try(200, "alice", map[string]any{"token": tok, "case_id": "CASE-1"}) // the 10th, by the single form
	try(429, "alice", map[string]any{"token": tok, "case_id": "CASE-1"})
	try(429, "alice", batch("", tok)) // same allowance without the delegate
	try(200, spark, batch("tina", n(10)...))

	now = now.Add(59 * time.Minute)
	try(429, spark, batch("alice", tok))
	now = now.Add(2 * time.Minute)
	try(200, spark, batch("alice", n(10)...))
	last := e.audit.records(t)
	if d := last[len(last)-11]; d.Outcome != "denied" || d.Reason != "volume cap" || d.Count != 1 {
		t.Errorf("volume refusal record %+v", d)
	}
	now = now.Add(2 * time.Hour)
	try(200, spark, batch("tina", tok))
	if k := len(e.server.volume.users); k != 1 {
		t.Errorf("%d users kept, want 1 (idle ones forgotten)", k)
	}
}

func TestVolumeCapConcurrent(t *testing.T) {
	e := newLakeEnv(t)
	e.server.SetBatchLimits(100000, 100)
	tok := seal(t, e.newSealer(t), "username", "u")
	var ok, over atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Go(func() {
			switch code, out := e.call(t, spark, "/v1/reveal", batch("alice", tok, tok, tok, tok, tok, tok, tok)); code {
			case 200:
				ok.Add(1)
			case 429:
				over.Add(1)
			default:
				t.Errorf("%d %s", code, out)
			}
		})
	}
	wg.Wait()
	if ok.Load() != 14 || over.Load() != 26 { // 14 * 7 = 98 of 100
		t.Fatalf("%d accepted, %d refused", ok.Load(), over.Load())
	}
}

func TestBatchRate(t *testing.T) {
	e := newLakeEnv(t)
	e.server.limiter = NewRateLimiter(1)
	e.server.SetBatchLimits(3, 1000)
	tok := seal(t, e.newSealer(t), "username", "u")
	for i, want := range []int{200, 200, 200, 429} { // not bound by the single-reveal rate
		if code, _ := e.call(t, spark, "/v1/reveal", batch("alice", tok)); code != want {
			t.Fatalf("request %d: %d", i, code)
		}
	}
	if code, _ := e.call(t, spark, "/v1/reveal", batch("tina", tok)); code != 200 {
		t.Fatal("rate must be per user")
	}
	// Invented names share one bucket, so they can neither dodge the rate nor grow the map.
	for i := range 20 {
		e.call(t, spark, "/v1/reveal", batch(fmt.Sprintf("ghost-%d", i), tok))
	}
	if n := len(e.server.batchLimiter.buckets); n != 3 {
		t.Errorf("%d rate buckets, want 3", n)
	}
	l := NewRateLimiter(5)
	now := time.Now()
	l.now = func() time.Time { return now }
	for i := range 100 {
		l.Allow(fmt.Sprint(i))
	}
	now = now.Add(2 * time.Minute)
	l.Allow("x")
	if len(l.buckets) != 1 {
		t.Errorf("%d idle buckets kept", len(l.buckets)-1)
	}
}

func TestAuditFailureReturnsNothing(t *testing.T) {
	e := newLakeEnv(t)
	e.server.SetBatchLimits(1000, 2)
	tok := seal(t, e.newSealer(t), "username", "alice.johnson")
	single := map[string]any{"token": tok, "case_id": "CASE-1"}
	idx := map[string]any{"class": "username", "values": []string{"alice.johnson"}}
	e.audit.setFail(true)
	for range 3 { // more than the volume cap: unreturned values give their allowance back
		for name, c := range map[string]struct {
			path string
			body any
		}{"batch": {"/v1/reveal", batch("", tok, tok)}, "single": {"/v1/reveal", single}, "index": {"/v1/index", idx}} {
			code, out := e.call(t, "alice", c.path, c.body)
			if code != 503 || strings.Contains(out, "alice.johnson") || strings.Contains(out, "indexes") {
				t.Fatalf("%s: %d %s", name, code, out)
			}
		}
	}
	e.audit.setFail(false)
	e.audit.mu.Lock()
	torn := e.audit.buf.Len()
	e.audit.mu.Unlock()
	if r := e.batch(t, "alice", batch("", tok, tok)); r.Revealed != 2 {
		t.Fatalf("after recovery: %+v", r)
	}
	// The records after the failure start on a line of their own.
	good := strings.Split(strings.TrimSpace(e.audit.String()[torn:]), "\n")
	if e.audit.String()[torn] != '\n' || len(good) != 2 || !json.Valid([]byte(good[0])) {
		t.Fatalf("audit after recovery: %q", good)
	}
}

func TestKMSOutageFailsTheRequest(t *testing.T) {
	e := newLakeEnv(t)
	e.server.SetBatchLimits(1000, 2)
	s := e.newSealer(t)
	user, sid := seal(t, s, "username", "alice.johnson"), seal(t, s, "sid", "S-1")
	if r := e.batch(t, "alice", batch("", user)); r.Revealed != 1 {
		t.Fatal(show(r))
	}
	e.server.SetBatchLimits(1000, 2)
	single := map[string]any{"token": sid, "case_id": "CASE-1"}
	for _, outage := range []error{errors.New("connection refused"), &types.DisabledException{}, context.DeadlineExceeded} {
		e.kms.setErr(outage)
		code, out := e.call(t, "alice", "/v1/reveal", batch("", user, sid)) // user's key is cached, sid's is not
		if code != 503 || strings.Contains(out, "alice") {
			t.Fatalf("%v: %d %s", outage, code, out)
		}
		if code, _ := e.call(t, "alice", "/v1/reveal", single); code != 503 {
			t.Fatalf("%v: single %d", outage, code)
		}
	}
	recs := e.audit.records(t)
	if d := recs[len(recs)-2]; d.Outcome != "error" || d.Reason != "key service unavailable" || d.Count != 2 {
		t.Errorf("record %+v", d)
	}
	// KMS saying the ciphertext is bad is the token's fault, not an outage.
	e.kms.setErr(&types.InvalidCiphertextException{})
	if got := show(e.batch(t, "alice", batch("", user, sid))); got != "alice.johnson/username !tampered/sid" {
		t.Fatal(got)
	}
	e.kms.setErr(nil)
	e.server.SetBatchLimits(1000, 2)
	if r := e.batch(t, "alice", batch("", user, sid)); r.Revealed != 2 {
		t.Fatalf("after recovery: %s", show(r))
	}
}

// A registry entry whose wrapped key was altered fails its own tokens only.
func TestCorruptDataKey(t *testing.T) {
	e := newLakeEnv(t)
	s := e.newSealer(t)
	user, sid := seal(t, s, "username", "u"), seal(t, s, "sid", "S-1")
	p, _ := tokencrypto.Parse(sid)
	w, _ := e.tenant.Registry.Get(p.DEKID)
	w.Wrapped = bytes.Clone(w.Wrapped)
	w.Wrapped[len(w.Wrapped)-1] ^= 1
	e.tenant.Registry.deks[p.DEKID] = w
	if got := show(e.batch(t, "alice", batch("", sid, user, sid, sid))); got != "!tampered/sid u/username !tampered/sid !tampered/sid" {
		t.Fatal(got)
	}
	if n := e.kms.Calls("Decapsulate"); n != 2 {
		t.Errorf("%d unwraps, want 2: one per data key", n)
	}
}

func TestConcurrentFirstUseUnwrapsOnce(t *testing.T) {
	e := newLakeEnv(t)
	e.kms.delay = 50 * time.Millisecond
	tok := seal(t, e.newSealer(t), "username", "u")
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			if code, out := e.call(t, spark, "/v1/reveal", batch("alice", tok, tok)); code != 200 || !strings.Contains(out, `"revealed":2`) {
				t.Errorf("%d %s", code, out)
			}
		})
	}
	wg.Wait()
	if n := e.kms.Calls("Decapsulate"); n != 1 {
		t.Fatalf("KMS Decapsulate called %d times, want 1", n)
	}
}

func TestIndex(t *testing.T) {
	e := newLakeEnv(t)
	e.server.indexLimiter = NewRateLimiter(100)
	tok := seal(t, e.newSealer(t), "email", "Bob@Example.com")
	p, _ := tokencrypto.Parse(tok)
	req := func(user, class string, values ...string) map[string]any {
		m := map[string]any{"class": class, "values": values}
		if user != "" {
			m["on_behalf_of"] = user
		}
		return m
	}
	code, out := e.call(t, spark, "/v1/index", req("alice", "email", "bob@example.com", "eve@example.com"))
	var r indexResponse
	_ = json.Unmarshal([]byte(out), &r)
	if code != 200 || len(r.Indexes) != 2 || r.Indexes[0] != p.Index || r.Indexes[1] == p.Index {
		t.Fatalf("%d %s, want index %s first", code, out, p.Index)
	}
	recs := e.audit.records(t)
	if d := recs[0]; len(recs) != 1 || d.Action != "search" || d.Outcome != "indexed" || d.Count != 2 || d.Class != "email" || d.Principal != "alice" || d.Delegate != spark {
		t.Errorf("record %+v", recs)
	}
	hundred := make([]string, 101)
	for i := range hundred {
		hundred[i] = fmt.Sprint("secret-", i)
	}
	for _, c := range []struct {
		name, principal string
		body            any
		want            int
	}{
		{"direct", "tina", req("", "username", "x"), 200},
		{"100 values", "alice", req("", "email", hundred[:100]...), 200},
		{"101 values", "alice", req("", "email", hundred...), 413},
		{"over 1 MiB", "alice", req("", "email", strings.Repeat("s", 1<<20)), 413},
		{"no identity", "", req("", "email", "secret"), 401},
		{"reveal grant is not a search grant", spark, req("alice", "person_name", "secret"), 403},
		{"class not granted", spark, req("tina", "email", "secret"), 403},
		{"no grants", spark, req("nora", "username", "secret"), 403},
		{"delegate without user", spark, req("", "username", "secret"), 403},
		{"not a delegate", "nora", req("alice", "username", "secret"), 403},
		{"bad class", "alice", req("", "secret value", "secret"), 400},
		{"no values", "alice", map[string]any{"class": "email"}, 400},
		{"unknown field", "alice", `{"class":"email","value":["secret"]}`, 400},
	} {
		e.audit.reset()
		if code, out := e.call(t, c.principal, "/v1/index", c.body); code != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, code, out, c.want)
		}
		if recs := e.audit.records(t); len(recs) != 1 {
			t.Errorf("%s: %d audit records", c.name, len(recs))
		}
		if strings.Contains(e.audit.String(), "secret") {
			t.Errorf("%s: input logged: %s", c.name, e.audit)
		}
	}
	e.server.indexLimiter = NewRateLimiter(1)
	for i, want := range []int{200, 429} {
		if code, _ := e.call(t, "alice", "/v1/index", req("", "email", "x")); code != want {
			t.Errorf("rate, request %d: %d", i, code)
		}
	}
}

func TestLoadTenantPolicyIsStrict(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	for name, c := range map[string]struct {
		text string
		ok   bool
	}{
		"contract example": {lakePolicy, true},
		"no grants":        {"groups: {cyber-analyst: [alice]}\n", false}, // LoadPolicy would grant every class
		"misspelt grants":  {"groups: {g: [a]}\ngrant:\n  - {group: g, action: reveal, classes: [card]}\n", false},
		"unknown action":   {"grants:\n  - {group: g, action: revael, classes: [card]}\n", false},
		"no classes":       {"grants:\n  - {group: g, action: reveal}\n", false},
		"empty":            {"", false},
	} {
		_ = os.WriteFile(path, []byte(c.text), 0o600)
		if _, err := LoadTenantPolicy(path); (err == nil) != c.ok {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// BenchmarkBatch5000 is one warm 5000-token batch through the handler: decode, authorize, decrypt,
// audit, encode. No network.
func BenchmarkBatch5000(b *testing.B) {
	e := newLakeEnv(b)
	e.server.SetBatchLimits(1<<30, 1<<40)
	e.server.audit = NewAuditor(io.Discard)
	s := e.newSealer(b)
	tokens := make([]string, 5000)
	for i := range tokens {
		tokens[i] = seal(b, s, []string{"username", "sid"}[i%2], fmt.Sprintf("alice.johnson-%d", i))
	}
	body, _ := json.Marshal(batch("alice", tokens...))
	h := e.server.Handler()
	run := func() {
		req := httptest.NewRequest(http.MethodPost, "/v1/reveal", bytes.NewReader(body))
		req.Header.Set(PrincipalHeader, spark)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, req)
		if w.Code != 200 {
			b.Fatal(w.Code, w.Body)
		}
	}
	run() // unwrap the data keys
	b.SetBytes(int64(len(body)))
	b.ReportAllocs()
	for b.Loop() {
		run()
	}
	b.ReportMetric(float64(b.Elapsed().Microseconds())/float64(b.N)/5000, "us/token")
}
