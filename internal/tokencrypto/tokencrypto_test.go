package tokencrypto

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// memProvider is an in-memory KeyProvider + registry; failN makes the first N registrations fail.
type memProvider struct {
	keys map[string]*ClassKeys
	mu   sync.Mutex
	reg  map[string]WrappedDEK
	fail int
	down bool // every call fails (service unreachable)
	gets int  // ClassKeys calls
}

func (m *memProvider) ClassKeys(_ context.Context, class string) (*ClassKeys, error) {
	m.mu.Lock()
	m.gets++
	down := m.down
	m.mu.Unlock()
	if down {
		return nil, errors.New("service down")
	}
	k, ok := m.keys[class]
	if !ok {
		return nil, errors.New("no keys for class")
	}
	return k, nil
}

func (m *memProvider) RegisterDEK(_ context.Context, w WrappedDEK) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.down {
		return errors.New("service down")
	}
	if m.fail > 0 {
		m.fail--
		return errors.New("registry down")
	}
	m.reg[w.ID] = w
	return nil
}

func (m *memProvider) lookup(id string) (WrappedDEK, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()
	w, ok := m.reg[id]
	return w, ok
}

func setup(t *testing.T, classes ...string) (*memProvider, *Opener) {
	t.Helper()
	dir := t.TempDir()
	a, s, err := GenerateKeysets(classes, 1)
	if err != nil {
		t.Fatal(err)
	}
	ap, sp := filepath.Join(dir, "agent.json"), filepath.Join(dir, "service.json")
	if err := WriteJSON(ap, a); err != nil {
		t.Fatal(err)
	}
	if err := WriteJSON(sp, s); err != nil {
		t.Fatal(err)
	}
	keys, err := LoadAgentKeys(ap)
	if err != nil {
		t.Fatal(err)
	}
	op, err := LoadServiceKeys(sp)
	if err != nil {
		t.Fatal(err)
	}
	return &memProvider{keys: keys, reg: map[string]WrappedDEK{}}, op
}

func TestRoundTrip(t *testing.T) {
	prov, op := setup(t, "card", "email")
	s := NewSealer(prov, "host-a", time.Hour)
	s.Start()
	for _, c := range []struct{ class, v string }{{"card", "4111 1111 1111 1111"}, {"email", "Bob@Example.com"}} {
		tok, err := s.Tokenize("r", c.class, c.v)
		if err != nil {
			t.Fatal(err)
		}
		if !TokenRegexp.MatchString(tok) || TokenRegexp.FindString(tok) != tok {
			t.Fatalf("token does not match TokenRegexp: %s", tok)
		}
		if strings.Contains(tok, c.v) {
			t.Fatalf("token leaks value: %s", tok)
		}
		if err := s.Close(context.Background()); err != nil { // flushes registration
			t.Fatal(err)
		}
		got, p, err := op.Reveal(tok, prov.lookup)
		if err != nil || got != c.v || p.Class != c.class {
			t.Fatalf("reveal %s: got %q %v", c.class, got, err)
		}
		s.Start()
	}
	_ = s.Close(context.Background())
}

func TestIndexDeterministicAcrossMachines(t *testing.T) {
	prov, _ := setup(t, "card")
	a, b := NewSealer(prov, "host-a", time.Hour), NewSealer(prov, "host-b", time.Hour)
	ta, _ := a.Tokenize("r", "card", "4111 1111 1111 1111")
	tb, _ := b.Tokenize("r", "card", "4111-1111-1111-1111") // different spelling, other machine
	pa, _ := Parse(ta)
	pb, _ := Parse(tb)
	if pa.Index == "" || pa.Index != pb.Index {
		t.Fatalf("indexes differ: %q %q", pa.Index, pb.Index)
	}
	if pa.DEKID == pb.DEKID || ta == tb {
		t.Fatal("different machines must use different data keys")
	}
	tc, _ := a.Tokenize("r", "card", "5555 5555 5555 4444")
	if pc, _ := Parse(tc); pc.Index == pa.Index {
		t.Fatal("different values share an index")
	}
}

func TestTamperDetected(t *testing.T) {
	prov, op := setup(t, "card", "ssn")
	s := NewSealer(prov, "h", time.Hour)
	tok, _ := s.Tokenize("r", "card", "4111111111111111")
	s.flush(context.Background())
	p, _ := Parse(tok)
	mutations := map[string]string{
		"class":         strings.Replace(tok, "tok:card:", "tok:ssn:", 1),
		"index":         strings.Replace(tok, ":"+p.Index+".", ":AAAAAAAAAAAAAAAAAAAAAA.", 1),
		"ct":            tok[:len(tok)-3] + flip(tok[len(tok)-3:]),
		"no-terminator": strings.TrimSuffix(tok, Terminator),
		"prefix":        "x" + tok,
	}
	for name, m := range mutations {
		if v, _, err := op.Reveal(m, prov.lookup); err == nil {
			t.Errorf("%s tamper revealed %q", name, v)
		}
	}
}

func flip(s string) string {
	if s[0] == 'A' {
		return "B" + s[1:]
	}
	return "A" + s[1:]
}

func TestAgentCannotRevealWithoutPrivateKey(t *testing.T) {
	prov, _ := setup(t, "card")
	_, otherOpener := setup(t, "card") // a different reveal key pair
	s := NewSealer(prov, "h", time.Hour)
	tok, _ := s.Tokenize("r", "card", "4111111111111111")
	s.flush(context.Background())
	if _, _, err := otherOpener.Reveal(tok, prov.lookup); err == nil {
		t.Fatal("revealed with the wrong private key")
	}
	w, _ := prov.lookup(mustParse(t, tok).DEKID)
	if err := otherOpener.CheckDEK(w); err == nil {
		t.Fatal("registry would accept a DEK wrapped to a different key")
	}
}

func mustParse(t *testing.T, tok string) *Parsed {
	p, err := Parse(tok)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestRotationAndRegistrationRetry(t *testing.T) {
	prov, op := setup(t, "card")
	prov.fail = 2
	s := NewSealer(prov, "h", time.Hour)
	clock := time.Now()
	s.now = func() time.Time { return clock }
	t1, _ := s.Tokenize("r", "card", "4111111111111111")
	t2, _ := s.Tokenize("r", "card", "4111111111111111")
	clock = clock.Add(61 * time.Minute)
	t3, _ := s.Tokenize("r", "card", "4111111111111111")
	if mustParse(t, t1).DEKID != mustParse(t, t2).DEKID || mustParse(t, t1).DEKID == mustParse(t, t3).DEKID {
		t.Fatal("DEK must be reused within the window and rotated after it")
	}
	if n := s.flush(context.Background()); n != 2 || s.Pending() != 2 {
		t.Fatalf("pending after failing flush = %d", n)
	}
	if _, _, err := op.Reveal(t1, prov.lookup); !errors.Is(err, ErrUnknownDEK) {
		t.Fatalf("unregistered DEK: %v", err)
	}
	if n := s.flush(context.Background()); n != 0 {
		t.Fatalf("pending after recovery = %d", n)
	}
	for _, tok := range []string{t1, t3} {
		if v, _, err := op.Reveal(tok, prov.lookup); err != nil || v != "4111111111111111" {
			t.Fatalf("reveal after late registration: %q %v", v, err)
		}
	}
}

func TestNoIndexKey(t *testing.T) {
	prov, op := setup(t, "card")
	prov.keys["card"].IndexKey = nil
	s := NewSealer(prov, "h", time.Hour)
	tok, _ := s.Tokenize("r", "card", "4111111111111111")
	s.flush(context.Background())
	if !strings.HasPrefix(tok, "tok:card:v1:.") || !TokenRegexp.MatchString(tok) {
		t.Fatalf("unexpected token %s", tok)
	}
	if v, _, err := op.Reveal(tok, prov.lookup); err != nil || v != "4111111111111111" {
		t.Fatalf("reveal: %q %v", v, err)
	}
}

func TestUnknownClassFails(t *testing.T) {
	prov, _ := setup(t, "card")
	if _, err := NewSealer(prov, "h", time.Hour).Tokenize("r", "ssn", "123-45-6789"); err == nil {
		t.Fatal("tokenized a class without keys")
	}
}

func TestConcurrentTokenize(t *testing.T) {
	prov, op := setup(t, "card", "email")
	s := NewSealer(prov, "h", time.Hour)
	s.Start()
	var wg sync.WaitGroup
	toks := make([]string, 64)
	for i := range toks {
		wg.Add(1)
		go func() {
			defer wg.Done()
			class := []string{"card", "email"}[i%2]
			toks[i], _ = s.Tokenize("r", class, "v")
		}()
	}
	wg.Wait()
	if err := s.Close(context.Background()); err != nil {
		t.Fatal(err)
	}
	for _, tok := range toks {
		if v, _, err := op.Reveal(tok, prov.lookup); err != nil || v != "v" {
			t.Fatalf("reveal %s: %v", tok, err)
		}
	}
	if len(prov.reg) != 2 {
		t.Fatalf("expected one DEK per class, got %d", len(prov.reg))
	}
}

func BenchmarkTokenize(b *testing.B) {
	prov, _ := setup(&testing.T{}, "card")
	s := NewSealer(prov, "h", time.Hour)
	for b.Loop() {
		s.Tokenize("r", "card", "4111 1111 1111 1111")
	}
}

// Text that directly follows a token must not be read as part of it ("-" and "_" are in the
// base64url alphabet): the terminator makes tokens self-delimiting.
func TestTokenDelimitedFromFollowingText(t *testing.T) {
	prov, op := setup(t, "ssn")
	s := NewSealer(prov, "h", time.Hour)
	tok, _ := s.Tokenize("r", "ssn", "001-01-0001")
	s.flush(context.Background())
	for _, after := range []string{"-", "_", "-x", "abc", "~", ".com", "/path"} {
		text := "id " + tok + after
		got := TokenRegexp.FindString(text)
		if got != tok {
			t.Fatalf("followed by %q: extracted %q", after, got)
		}
		if v, _, err := op.Reveal(got, prov.lookup); err != nil || v != "001-01-0001" {
			t.Fatalf("followed by %q: reveal %q %v", after, v, err)
		}
	}
}

func (m *memProvider) setDown(v bool)    { m.mu.Lock(); m.down = v; m.mu.Unlock() }
func (m *memProvider) classKeyGets() int { m.mu.Lock(); defer m.mu.Unlock(); return m.gets }

// A prepared class registers its DEK before the first token, so every token is revealable at once.
func TestPrepareRegistersBeforeFirstUse(t *testing.T) {
	prov, op := setup(t, "card", "email")
	s := NewSealer(prov, "h", time.Hour)
	if err := s.Prepare(context.Background(), []string{"card", "email"}); err != nil {
		t.Fatal(err)
	}
	tok, err := s.Tokenize("r", "card", "4111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if s.Pending() != 0 {
		t.Fatalf("pending = %d; prepared DEKs must already be registered", s.Pending())
	}
	if v, _, err := op.Reveal(tok, prov.lookup); err != nil || v != "4111111111111111" {
		t.Fatalf("reveal without any flush: %q %v", v, err)
	}
}

func TestPrepareFailsWhenRegistryRefuses(t *testing.T) {
	prov, _ := setup(t, "card")
	prov.fail = 1
	if err := NewSealer(prov, "h", time.Hour).Prepare(context.Background(), []string{"card"}); err == nil {
		t.Fatal("Prepare succeeded although registration failed")
	}
	if err := NewSealer(prov, "h", time.Hour).Prepare(context.Background(), []string{"ssn"}); err == nil {
		t.Fatal("Prepare succeeded for a class without keys")
	}
}

// Rotation of a prepared class happens in the background; the record path only swaps in a DEK
// that is already registered and makes no key-service call.
func TestPreparedRotationOffRecordPath(t *testing.T) {
	prov, op := setup(t, "card")
	s := NewSealer(prov, "h", time.Hour)
	clock := time.Now()
	s.now = func() time.Time { return clock }
	if err := s.Prepare(context.Background(), []string{"card"}); err != nil {
		t.Fatal(err)
	}
	t1, _ := s.Tokenize("r", "card", "4111111111111111")
	clock = clock.Add(time.Hour - s.rotationLead())
	if n := s.prepareNext(context.Background()); n != 0 {
		t.Fatalf("prepareNext missing = %d", n)
	}
	gets := prov.classKeyGets()
	clock = clock.Add(s.rotationLead())
	t2, err := s.Tokenize("r", "card", "4111111111111111")
	if err != nil {
		t.Fatal(err)
	}
	if prov.classKeyGets() != gets {
		t.Fatal("record path called the key service at rotation")
	}
	if mustParse(t, t1).DEKID == mustParse(t, t2).DEKID {
		t.Fatal("DEK not rotated")
	}
	for _, tok := range []string{t1, t2} {
		if v, _, err := op.Reveal(tok, prov.lookup); err != nil || v != "4111111111111111" {
			t.Fatalf("reveal %s: %q %v", tok, v, err)
		}
	}
}

// With the key service down at rotation, the current registered DEK stays in use (tokens remain
// revealable) until MaxAge; after that tokenization fails, so the engine masks (fail closed).
func TestPreparedOutageKeepsKeyThenFailsClosed(t *testing.T) {
	prov, op := setup(t, "card")
	s := NewSealer(prov, "h", time.Hour)
	var warned []string
	s.Warn = func(_, class string, _ error) { warned = append(warned, class) }
	clock := time.Now()
	s.now = func() time.Time { return clock }
	if err := s.Prepare(context.Background(), []string{"card"}); err != nil {
		t.Fatal(err)
	}
	t1, _ := s.Tokenize("r", "card", "4111111111111111")
	prov.setDown(true)
	clock = clock.Add(2 * time.Hour)
	if n := s.prepareNext(context.Background()); n != 1 || len(warned) != 1 {
		t.Fatalf("missing = %d, warnings = %v", n, warned)
	}
	gets := prov.classKeyGets()
	t2, err := s.Tokenize("r", "card", "4111111111111111")
	if err != nil {
		t.Fatalf("overdue key within MaxAge must stay in use: %v", err)
	}
	if prov.classKeyGets() != gets || mustParse(t, t1).DEKID != mustParse(t, t2).DEKID {
		t.Fatal("expected the current DEK, without a key-service call")
	}
	if v, _, err := op.Reveal(t2, prov.lookup); err != nil || v != "4111111111111111" {
		t.Fatalf("reveal during outage: %q %v", v, err)
	}
	clock = clock.Add(s.MaxAge)
	if _, err := s.Tokenize("r", "card", "4111111111111111"); err == nil {
		t.Fatal("DEK used beyond MaxAge")
	}
	prov.setDown(false)
	if n := s.prepareNext(context.Background()); n != 0 {
		t.Fatalf("recovery: missing = %d", n)
	}
	t3, err := s.Tokenize("r", "card", "4111111111111111")
	if err != nil || mustParse(t, t3).DEKID == mustParse(t, t1).DEKID {
		t.Fatalf("after recovery: %v", err)
	}
}
