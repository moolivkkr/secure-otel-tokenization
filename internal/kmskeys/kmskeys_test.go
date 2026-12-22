package kmskeys

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"crypto/x509"
	"testing"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys/kmsfake"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// agent is the agent side: it only ever sees public keys and the index key.
type agent struct {
	keys map[string]*tokencrypto.ClassKeys
	reg  map[string]tokencrypto.WrappedDEK
}

func (a *agent) ClassKeys(_ context.Context, c string) (*tokencrypto.ClassKeys, error) {
	return a.keys[c], nil
}
func (a *agent) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error {
	a.reg[w.ID] = w
	return nil
}
func (a *agent) lookup(id string) (tokencrypto.WrappedDEK, bool) { w, ok := a.reg[id]; return w, ok }

func roundTrip(t *testing.T, api interface {
	API
	ProvisionAPI
}, standIn string) (*agent, *tokencrypto.Opener, []string) {
	t.Helper()
	ctx := context.Background()
	cfg, err := Provision(ctx, api, "acme", []string{"card", "email"}, 1, standIn)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(ctx, api, cfg)
	if err != nil {
		t.Fatal(err)
	}
	op := tokencrypto.NewOpener()
	ag := &agent{keys: map[string]*tokencrypto.ClassKeys{}, reg: map[string]tokencrypto.WrappedDEK{}}
	for _, l := range loaded {
		if l.KEM != tokencrypto.KEMMLKEM1024P384 {
			t.Fatalf("KEM %#x", l.KEM)
		}
		op.AddKey(l.Class, l.Version, l.Private)
		ck, err := tokencrypto.ParseClassKeys(l.Class, l.Version, l.KEM, b64(l.Public), b64(l.Index))
		if err != nil {
			t.Fatal(err)
		}
		ag.keys[l.Class] = ck
	}
	s := tokencrypto.NewSealer(ag, "m1", time.Hour)
	if err := s.Prepare(ctx, []string{"card", "email"}); err != nil {
		t.Fatal(err)
	}
	var toks []string
	for _, v := range []struct{ c, v string }{{"card", "4111 1111 1111 1111"}, {"email", "jane@example.com"}, {"card", "5500 0000 0000 0004"}} {
		tok, err := s.Tokenize("r", v.c, v.v)
		if err != nil {
			t.Fatal(err)
		}
		got, _, err := op.Reveal(tok, ag.lookup)
		if err != nil || got != v.v {
			t.Fatalf("reveal %s: %q %v", v.c, got, err)
		}
		toks = append(toks, tok)
	}
	return ag, op, toks
}

// Both private halves in (fake) KMS: one Decapsulate and one DeriveSharedSecret per data key,
// then the opened key is cached.
func TestRevealThroughKMS(t *testing.T) {
	f := kmsfake.New()
	roundTrip(t, f, "")
	if f.Calls("Decapsulate") != 2 || f.Calls("DeriveSharedSecret") != 2 {
		t.Fatalf("KMS calls %v: want one of each per data key (2 classes)", map[string]int{"Decapsulate": f.Calls("Decapsulate"), "DeriveSharedSecret": f.Calls("DeriveSharedSecret")})
	}
	if f.Calls("Decrypt") != 2 {
		t.Fatalf("index key decrypts %d, want one per class", f.Calls("Decrypt"))
	}
}

// The index key ciphertext is bound to its class: swapping it between classes fails to load.
func TestIndexKeyBoundToClass(t *testing.T) {
	f := kmsfake.New()
	ctx := context.Background()
	cfg, err := Provision(ctx, f, "acme", []string{"card", "email"}, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Classes[0].IndexKeyCiphertext, cfg.Classes[1].IndexKeyCiphertext = cfg.Classes[1].IndexKeyCiphertext, cfg.Classes[0].IndexKeyCiphertext
	if _, err := Load(ctx, f, cfg); err == nil {
		t.Fatal("swapped index keys loaded")
	}
}

// A key of the wrong type or usage is refused at load.
func TestWrongKeyRefused(t *testing.T) {
	f := kmsfake.New()
	ctx := context.Background()
	cfg, err := Provision(ctx, f, "acme", []string{"card"}, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	cfg.Classes[0].ECDHKey, cfg.Classes[0].MLKEMKey = cfg.Classes[0].MLKEMKey, cfg.Classes[0].ECDHKey
	if _, err := Load(ctx, f, cfg); err == nil {
		t.Fatal("swapped key ids loaded")
	}
}

// Another tenant's keys cannot open this tenant's data keys.
func TestOtherTenantCannotOpen(t *testing.T) {
	f := kmsfake.New()
	ag, _, toks := roundTrip(t, f, "")
	cfg, err := Provision(context.Background(), f, "beta", []string{"card", "email"}, 1, "")
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(context.Background(), f, cfg)
	if err != nil {
		t.Fatal(err)
	}
	other := tokencrypto.NewOpener()
	for _, l := range loaded {
		other.AddKey(l.Class, l.Version, l.Private)
	}
	if v, _, err := other.Reveal(toks[0], ag.lookup); err == nil {
		t.Fatalf("other tenant revealed %q", v)
	}
}

func TestParseMLKEMSPKIRejectsOtherAlgorithms(t *testing.T) {
	k, _ := ecdh.P384().GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(k.PublicKey())
	if _, err := ParseMLKEM1024SPKI(der); err == nil {
		t.Fatal("P-384 key parsed as ML-KEM")
	}
	if _, err := ParseMLKEM1024SPKI(append(bytes.Clone(der), 0)); err == nil {
		t.Fatal("trailing data accepted")
	}
}
