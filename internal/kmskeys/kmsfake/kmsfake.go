// Package kmsfake is an in-memory stand-in for AWS KMS for tests. It performs the real ML-KEM-1024,
// P-384 ECDH and (toy) symmetric operations, so code written against KMS runs end to end. Never use
// it outside tests.
package kmsfake

import (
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

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

var oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

type spki struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

// KMS performs the real ML-KEM-1024, P-384 ECDH and (toy) symmetric operations in memory, so
// the code path the real KMS takes is exercised end to end. Private keys never leave it.
type KMS struct {
	mu    sync.Mutex
	n     int
	mlkem map[string]*mlkem.DecapsulationKey1024
	ec    map[string]*ecdh.PrivateKey
	sym   map[string][]byte
	calls map[string]int
}

// New returns an empty in-memory KMS.
func New() *KMS {
	return &KMS{mlkem: map[string]*mlkem.DecapsulationKey1024{}, ec: map[string]*ecdh.PrivateKey{}, sym: map[string][]byte{}, calls: map[string]int{}}
}

// Calls returns how many times op was called.
func (f *KMS) Calls(op string) int { f.mu.Lock(); defer f.mu.Unlock(); return f.calls[op] }

func (f *KMS) count(op string) { f.mu.Lock(); f.calls[op]++; f.mu.Unlock() }

func (f *KMS) CreateKey(_ context.Context, in *kms.CreateKeyInput, _ ...func(*kms.Options)) (*kms.CreateKeyOutput, error) {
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

func (f *KMS) GenerateDataKeyWithoutPlaintext(_ context.Context, in *kms.GenerateDataKeyWithoutPlaintextInput, _ ...func(*kms.Options)) (*kms.GenerateDataKeyWithoutPlaintextOutput, error) {
	pt := make([]byte, *in.NumberOfBytes)
	rand.Read(pt)
	// Toy "ciphertext": key id | context | plaintext. Good enough to check the context binding.
	return &kms.GenerateDataKeyWithoutPlaintextOutput{CiphertextBlob: []byte(*in.KeyId + "|" + ctxString(in.EncryptionContext) + "|" + string(pt))}, nil
}

func (f *KMS) Decrypt(_ context.Context, in *kms.DecryptInput, _ ...func(*kms.Options)) (*kms.DecryptOutput, error) {
	f.count("Decrypt")
	parts := strings.SplitN(string(in.CiphertextBlob), "|", 3)
	if len(parts) != 3 || parts[0] != *in.KeyId || parts[1] != ctxString(in.EncryptionContext) {
		return nil, errors.New("InvalidCiphertextException")
	}
	return &kms.DecryptOutput{Plaintext: []byte(parts[2])}, nil
}

func (f *KMS) GetPublicKey(_ context.Context, in *kms.GetPublicKeyInput, _ ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error) {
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

func (f *KMS) DeriveSharedSecret(_ context.Context, in *kms.DeriveSharedSecretInput, _ ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error) {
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

func (f *KMS) Decapsulate(_ context.Context, in *kms.DecapsulateInput, _ ...func(*kms.Options)) (*kms.DecapsulateOutput, error) {
	f.count("Decapsulate")
	f.mu.Lock()
	dk := f.mlkem[*in.KeyId]
	f.mu.Unlock()
	ss, err := dk.Decapsulate(in.SharedSecretCiphertextBlob)
	return &kms.DecapsulateOutput{SharedSecret: ss}, err
}
