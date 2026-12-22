package tokencrypto

import (
	"context"
	"crypto/hpke"
	"path/filepath"
	"testing"
	"time"
)

// setupWith is setup for a given KEM.
func setupWith(t *testing.T, kem hpke.KEM, classes ...string) (*memProvider, *Opener) {
	t.Helper()
	dir := t.TempDir()
	a, s, err := GenerateKeysetsWith(kem, classes, 1)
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

// New data keys are wrapped with the hybrid ML-KEM-1024 + P-384 KEM, and reveal works.
func TestDefaultSuiteIsPostQuantumHybrid(t *testing.T) {
	prov, op := setup(t, "card")
	s := NewSealer(prov, "host-a", time.Hour)
	if err := s.Prepare(context.Background(), []string{"card"}); err != nil {
		t.Fatal(err)
	}
	tok, err := s.Tokenize("r", "card", "4111 1111 1111 1111")
	if err != nil {
		t.Fatal(err)
	}
	if len(prov.reg) != 1 {
		t.Fatalf("want 1 registered key, got %d", len(prov.reg))
	}
	for _, w := range prov.reg {
		if w.KEM != KEMMLKEM1024P384 {
			t.Fatalf("KEM %#x, want %#x", w.KEM, KEMMLKEM1024P384)
		}
		// ML-KEM-1024 ciphertext (1568) + P-384 point (97) + sealed 32-byte key with GCM tag (48).
		if len(w.Wrapped) != 1568+97+48 {
			t.Fatalf("wrapped size %d", len(w.Wrapped))
		}
	}
	if got, _, err := op.Reveal(tok, prov.lookup); err != nil || got != "4111 1111 1111 1111" {
		t.Fatalf("reveal: %q %v", got, err)
	}
}

// Keys wrapped under the original X25519 suite still open after the switch.
func TestLegacyX25519KeysStillOpen(t *testing.T) {
	prov, op := setupWith(t, LegacyKEM(), "card")
	s := NewSealer(prov, "host-a", time.Hour)
	if err := s.Prepare(context.Background(), []string{"card"}); err != nil {
		t.Fatal(err)
	}
	tok, err := s.Tokenize("r", "card", "4111 1111 1111 1111")
	if err != nil {
		t.Fatal(err)
	}
	for _, w := range prov.reg {
		if w.KEM != KEMX25519 {
			t.Fatalf("KEM %#x", w.KEM)
		}
	}
	if got, _, err := op.Reveal(tok, prov.lookup); err != nil || got != "4111 1111 1111 1111" {
		t.Fatalf("reveal: %q %v", got, err)
	}
}

// A wrapped key relabelled with another KEM id does not open (the KDF is bound to the KEM).
func TestKEMLabelBound(t *testing.T) {
	prov, op := setup(t, "card")
	s := NewSealer(prov, "host-a", time.Hour)
	if err := s.Prepare(context.Background(), []string{"card"}); err != nil {
		t.Fatal(err)
	}
	for _, w := range prov.reg {
		w.KEM = KEMX25519
		if err := op.CheckDEK(w); err == nil {
			t.Fatal("relabelled key opened")
		}
	}
}

func BenchmarkWrapDEK(b *testing.B) {
	for _, k := range []struct {
		name string
		kem  hpke.KEM
	}{{"X25519", LegacyKEM()}, {"MLKEM1024P384", DefaultKEM()}} {
		a, _, err := GenerateKeysetsWith(k.kem, []string{"card"}, 1)
		if err != nil {
			b.Fatal(err)
		}
		pub, err := k.kem.NewPublicKey(a.Classes[0].Public)
		if err != nil {
			b.Fatal(err)
		}
		keys := &ClassKeys{Class: "card", Version: 1, RevealPublic: pub}
		b.Run(k.name, func(b *testing.B) {
			for b.Loop() {
				if _, _, err := newDEK(keys, "p", time.Now()); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
