package tokencrypto

import (
	"context"
	"crypto/hpke"
	"testing"
	"time"
)

// Startup cost of Prepare: load the agent keyset, then create, wrap and register one data key per
// class (registration includes the service-side CheckDEK open), for the old and new KEM.
func BenchmarkPrepare5Classes(b *testing.B) {
	classes := []string{"card", "ssn", "email", "iban", "phone"}
	for _, k := range []struct {
		name string
		kem  hpke.KEM
	}{{"X25519", LegacyKEM()}, {"MLKEM1024P384", DefaultKEM()}} {
		b.Run(k.name, func(b *testing.B) {
			a, s, err := GenerateKeysetsWith(k.kem, classes, 1)
			if err != nil {
				b.Fatal(err)
			}
			dir := b.TempDir()
			_ = WriteJSON(dir+"/a.json", a)
			_ = WriteJSON(dir+"/s.json", s)
			op, err := LoadServiceKeys(dir + "/s.json")
			if err != nil {
				b.Fatal(err)
			}
			for b.Loop() {
				keys, err := LoadAgentKeys(dir + "/a.json")
				if err != nil {
					b.Fatal(err)
				}
				prov := &checkingProvider{keys: keys, op: op}
				sl := NewSealer(prov, "p", time.Hour)
				if err := sl.Prepare(context.Background(), classes); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

type checkingProvider struct {
	keys map[string]*ClassKeys
	op   *Opener
}

func (c *checkingProvider) ClassKeys(_ context.Context, cl string) (*ClassKeys, error) { return c.keys[cl], nil }
func (c *checkingProvider) RegisterDEK(_ context.Context, w WrappedDEK) error         { return c.op.CheckDEK(w) }
