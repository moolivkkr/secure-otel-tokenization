package kmskeys

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/mlkem"
	"crypto/rand"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// fakeKMS performs the real ML-KEM-1024, P-384 ECDH and (toy) symmetric operations in memory, so
// the code path the real KMS takes is exercised end to end. Private keys never leave it.
type fakeKMS struct {
	mu    sync.Mutex
	n     int
	mlkem map[string]*mlkem.DecapsulationKey1024
	ec    map[string]*ecdh.PrivateKey
	sym   map[string][]byte
	calls map[string]int
}

func newFake() *fakeKMS {
	return &fakeKMS{mlkem: map[string]*mlkem.DecapsulationKey1024{}, ec: map[string]*ecdh.PrivateKey{}, sym: map[string][]byte{}, calls: map[string]int{}}
}

func (f *fakeKMS) count(op string) { f.mu.Lock(); f.calls[op]++; f.mu.Unlock() }

func (f *fakeKMS) CreateKey(_ context.Context, in *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.n++
	id := fmt.Sprintf("key-%d", f.n)
	switch in.KeySpec {
	case types.KeySpecMlKem1024:
		dk, err := mlkem.GenerateKey1024()
		if err != nil {
			return nil, err
		}
		f.mlkem[id] = dk
	case types.KeySpecEccNistP384:
		k, err := ecdh.P384().GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		f.ec[id] = k
	case types.KeySpecSymmetricDefault:
		k := make([]byte, 32)
		rand.Read(k)
		f.sym[id] = k
	default:
		return nil, fmt.Errorf("unsupported %s", in.KeySpec)
	}
	return &kms.CreateKeyOutput{KeyMetadata: &types.KeyMetadata{KeyId: aws.String(id)}}, nil
}

func ctxString(m map[string]string) string { return fmt.Sprint(m) }

func (f *fakeKMS) GenerateDataKeyWithoutPlaintext(_ context.Context, in *kms.GenerateDataKeyWithoutPlaintextInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyWithoutPlaintextOutput, error) {
	pt := make([]byte, *in.NumberOfBytes)
	rand.Read(pt)
	// Toy "ciphertext": key id | context | plaintext. Good enough to check the context binding.
	return &kms.GenerateDataKeyWithoutPlaintextOutput{CiphertextBlob: []byte(*in.KeyId + "|" + ctxString(in.EncryptionContext) + "|" + string(pt))}, nil
}

func (f *fakeKMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.count("Decrypt")
	parts := strings.SplitN(string(in.CiphertextBlob), "|", 3)
	if len(parts) != 3 || parts[0] != *in.KeyId || parts[1] != ctxString(in.EncryptionContext) {
		return nil, errors.New("InvalidCiphertextException")
	}
	return &kms.DecryptOutput{Plaintext: []byte(parts[2])}, nil
}

func (f *fakeKMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if dk, ok := f.mlkem[*in.KeyId]; ok {
		var s spki
		s.Algorithm.Algorithm = oidMLKEM1024
		b := dk.EncapsulationKey().Bytes()
		s.PublicKey = asn1.BitString{Bytes: b, BitLength: 8 * len(b)}
		der, err := asn1.Marshal(s)
		if err != nil {
			return nil, err
		}
		return &kms.GetPublicKeyOutput{KeySpec: types.KeySpecMlKem1024, KeyUsage: types.KeyUsageTypeEncapsulateDecapsulate, PublicKey: der}, nil
	}
	if k, ok := f.ec[*in.KeyId]; ok {
		der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
		if err != nil {
			return nil, err
		}
		return &kms.GetPublicKeyOutput{KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeKeyAgreement, PublicKey: der}, nil
	}
	return nil, errors.New("NotFoundException")
}

func (f *fakeKMS) DeriveSharedSecret(_ context.Context, in *kms.DeriveSharedSecretInput, _ ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
	f.count("DeriveSharedSecret")
	f.mu.Lock()
	k := f.ec[*in.KeyId]
	f.mu.Unlock()
	pk, err := x509.ParsePKIXPublicKey(in.PublicKey)
	if err != nil {
		return nil, err
	}
	ec, ok := pk.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("peer key %T", pk)
	}
	pub, err := ec.ECDH()
	if err != nil {
		return nil, err
	}
	ss, err := k.ECDH(pub)
	return &kms.DeriveSharedSecretOutput{SharedSecret: ss}, err
}

func (f *fakeKMS) Decapsulate(_ context.Context, in *kms.DecapsulateInput, _ ...func(*kms.Options)) (*kms.DecapsulateOutput, error) {
	f.count("Decapsulate")
	f.mu.Lock()
	dk := f.mlkem[*in.KeyId]
	f.mu.Unlock()
	ss, err := dk.Decapsulate(in.SharedSecretCiphertextBlob)
	return &kms.DecapsulateOutput{SharedSecret: ss}, err
}

// agent is the agent side: it only ever sees public keys and the index key.
type agent struct {
	keys map[string]*tokencrypto.ClassKeys
	reg  map[string]tokencrypto.WrappedDEK
}

func (a *agent) ClassKeys(_ context.Context, c string) (*tokencrypto.ClassKeys, error) { return a.keys[c], nil }
func (a *agent) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error         { a.reg[w.ID] = w; return nil }
func (a *agent) lookup(id string) (tokencrypto.WrappedDEK, bool)                     { w, ok := a.reg[id]; return w, ok }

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
	f := newFake()
	roundTrip(t, f, "")
	if f.calls["Decapsulate"] != 2 || f.calls["DeriveSharedSecret"] != 2 {
		t.Fatalf("KMS calls %v: want one of each per data key (2 classes)", f.calls)
	}
	if f.calls["Decrypt"] != 2 {
		t.Fatalf("index key decrypts %d, want one per class", f.calls["Decrypt"])
	}
}

// The index key ciphertext is bound to its class: swapping it between classes fails to load.
func TestIndexKeyBoundToClass(t *testing.T) {
	f := newFake()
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
	f := newFake()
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
	f := newFake()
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
