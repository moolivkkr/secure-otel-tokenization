// Package kmskeys holds the detokenization service's reveal private keys in AWS KMS.
//
// Each data class has a hybrid key pair (draft-ietf-hpke-pq MLKEM1024-P384): an ML_KEM_1024 KMS key
// (ENCAPSULATE_DECAPSULATE) and an ECC_NIST_P384 KMS key (KEY_AGREEMENT). Neither private half
// leaves KMS: unwrapping a data key calls KMS Decapsulate and DeriveSharedSecret and gives HPKE the
// two shared secrets. Agents never talk to KMS; they receive the public halves from the service.
//
// The index key (HMAC key served to agents) is stored only as KMS ciphertext under a symmetric
// key and decrypted at start.
package kmskeys

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hpke"
	"crypto/mlkem"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"os"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

// API is the subset of the KMS client used here.
type API interface {
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	DeriveSharedSecret(context.Context, *kms.DeriveSharedSecretInput, ...func(*kms.Options)) (*kms.DeriveSharedSecretOutput, error)
	Decapsulate(context.Context, *kms.DecapsulateInput, ...func(*kms.Options)) (*kms.DecapsulateOutput, error)
	Decrypt(context.Context, *kms.DecryptInput, ...func(*kms.Options)) (*kms.DecryptOutput, error)
}

// Timeout bounds each KMS call made during an unwrap.
var Timeout = 10 * time.Second

// --- P-384 key agreement held in KMS ------------------------------------------------------------

// ecdhKey implements ecdh.KeyExchanger with a KMS KEY_AGREEMENT key.
type ecdhKey struct {
	api   API
	keyID string
	pub   *ecdh.PublicKey
}

func (k *ecdhKey) PublicKey() *ecdh.PublicKey { return k.pub }
func (k *ecdhKey) Curve() ecdh.Curve          { return ecdh.P384() }

func (k *ecdhKey) ECDH(peer *ecdh.PublicKey) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(peer)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	out, err := k.api.DeriveSharedSecret(ctx, &kms.DeriveSharedSecretInput{
		KeyId: aws.String(k.keyID), KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh, PublicKey: spki})
	if err != nil {
		return nil, fmt.Errorf("kms DeriveSharedSecret: %w", err)
	}
	return out.SharedSecret, nil
}

// NewECDH loads a KMS ECC_NIST_P384 KEY_AGREEMENT key.
func NewECDH(ctx context.Context, api API, keyID string) (ecdh.KeyExchanger, error) {
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("kms GetPublicKey %s: %w", keyID, err)
	}
	if out.KeySpec != types.KeySpecEccNistP384 || out.KeyUsage != types.KeyUsageTypeKeyAgreement {
		return nil, fmt.Errorf("key %s is %s/%s, want ECC_NIST_P384/KEY_AGREEMENT", keyID, out.KeySpec, out.KeyUsage)
	}
	pk, err := x509.ParsePKIXPublicKey(out.PublicKey)
	if err != nil {
		return nil, err
	}
	ec, ok := pk.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("key %s: not an EC public key", keyID)
	}
	pub, err := ec.ECDH()
	if err != nil {
		return nil, err
	}
	return &ecdhKey{api: api, keyID: keyID, pub: pub}, nil
}

// --- ML-KEM-1024 held in KMS ----------------------------------------------------------------

// mlkemKey implements crypto.Decapsulator with a KMS ML_KEM_1024 key.
type mlkemKey struct {
	api   API
	keyID string
	ek    *mlkem.EncapsulationKey1024
}

func (k *mlkemKey) Encapsulator() crypto.Encapsulator { return k.ek }

func (k *mlkemKey) Decapsulate(ct []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), Timeout)
	defer cancel()
	out, err := k.api.Decapsulate(ctx, &kms.DecapsulateInput{
		KeyId: aws.String(k.keyID), EncapsulationAlgorithm: types.EncapsulationAlgorithmSpecMlKem, SharedSecretCiphertextBlob: ct})
	if err != nil {
		return nil, fmt.Errorf("kms Decapsulate: %w", err)
	}
	return out.SharedSecret, nil
}

// oidMLKEM1024 is id-alg-ml-kem-1024 (NIST CSOR 2.16.840.1.101.3.4.4.3).
var oidMLKEM1024 = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 4, 3}

type spki struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

// ParseMLKEM1024SPKI parses a DER SubjectPublicKeyInfo holding an ML-KEM-1024 encapsulation key.
func ParseMLKEM1024SPKI(der []byte) (*mlkem.EncapsulationKey1024, error) {
	var s spki
	rest, err := asn1.Unmarshal(der, &s)
	if err != nil {
		return nil, fmt.Errorf("ML-KEM public key: %w", err)
	}
	if len(rest) != 0 {
		return nil, errors.New("ML-KEM public key: trailing data")
	}
	if !s.Algorithm.Algorithm.Equal(oidMLKEM1024) {
		return nil, fmt.Errorf("public key algorithm %v, want ML-KEM-1024", s.Algorithm.Algorithm)
	}
	return mlkem.NewEncapsulationKey1024(s.PublicKey.Bytes)
}

// NewMLKEM loads a KMS ML_KEM_1024 ENCAPSULATE_DECAPSULATE key.
func NewMLKEM(ctx context.Context, api API, keyID string) (crypto.Decapsulator, error) {
	out, err := api.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String(keyID)})
	if err != nil {
		return nil, fmt.Errorf("kms GetPublicKey %s: %w", keyID, err)
	}
	if out.KeySpec != types.KeySpecMlKem1024 {
		return nil, fmt.Errorf("key %s is %s, want ML_KEM_1024", keyID, out.KeySpec)
	}
	ek, err := ParseMLKEM1024SPKI(out.PublicKey)
	if err != nil {
		return nil, err
	}
	return &mlkemKey{api: api, keyID: keyID, ek: ek}, nil
}

// NewMLKEMStandIn loads a software ML-KEM-1024 key from a 64-byte seed file. DEV ONLY: it exists
// because the local KMS emulator has no ML-KEM; the private key is then on disk.
func NewMLKEMStandIn(seedFile string) (crypto.Decapsulator, error) {
	seed, err := os.ReadFile(seedFile)
	if err != nil {
		return nil, err
	}
	return mlkem.NewDecapsulationKey1024(seed)
}

// --- Class keys ---------------------------------------------------------------------------

// Class is one data class's KMS key references.
type Class struct {
	Class   string `json:"class"`
	Version int    `json:"version"`
	// MLKEMKey is the ML_KEM_1024 KMS key id or ARN.
	MLKEMKey string `json:"mlkem_key,omitempty"`
	// MLKEMStandInSeed: DEV ONLY, a seed file used instead of MLKEMKey.
	MLKEMStandInSeed string `json:"mlkem_standin_seed,omitempty"`
	// ECDHKey is the ECC_NIST_P384 KEY_AGREEMENT KMS key id or ARN.
	ECDHKey string `json:"ecdh_key"`
	// IndexKeyCiphertext is the index key encrypted under IndexKEK.
	IndexKeyCiphertext []byte `json:"index_key_ciphertext"`
}

// Config is a tenant's kms.json.
type Config struct {
	// IndexKEK is the symmetric KMS key the index keys are encrypted under.
	IndexKEK string  `json:"index_kek"`
	Classes  []Class `json:"classes"`
}

// Loaded is one class ready to serve: the KMS-backed private key, the public key agents seal to,
// and the index key.
type Loaded struct {
	Class, KEMName string
	Version        int
	Private        hpke.PrivateKey
	Public         []byte
	KEM            uint16
	Index          []byte
	StandIn        bool
}

// Load resolves every class of cfg against KMS.
func Load(ctx context.Context, api API, cfg *Config) ([]Loaded, error) {
	var out []Loaded
	for _, c := range cfg.Classes {
		var (
			pq  crypto.Decapsulator
			err error
		)
		switch {
		case c.MLKEMKey != "":
			pq, err = NewMLKEM(ctx, api, c.MLKEMKey)
		case c.MLKEMStandInSeed != "":
			pq, err = NewMLKEMStandIn(c.MLKEMStandInSeed)
		default:
			err = errors.New("no ML-KEM key")
		}
		if err != nil {
			return nil, fmt.Errorf("class %s: %w", c.Class, err)
		}
		t, err := NewECDH(ctx, api, c.ECDHKey)
		if err != nil {
			return nil, fmt.Errorf("class %s: %w", c.Class, err)
		}
		priv, err := hpke.NewHybridPrivateKey(pq, t)
		if err != nil {
			return nil, fmt.Errorf("class %s: %w", c.Class, err)
		}
		dec, err := api.Decrypt(ctx, &kms.DecryptInput{KeyId: aws.String(cfg.IndexKEK), CiphertextBlob: c.IndexKeyCiphertext,
			EncryptionContext: map[string]string{"purpose": "otel-tok-index", "class": c.Class}})
		if err != nil {
			return nil, fmt.Errorf("class %s index key: %w", c.Class, err)
		}
		if len(dec.Plaintext) < 32 {
			return nil, fmt.Errorf("class %s: index key shorter than 32 bytes", c.Class)
		}
		out = append(out, Loaded{Class: c.Class, Version: c.Version, Private: priv, Public: priv.PublicKey().Bytes(),
			KEM: priv.KEM().ID(), Index: dec.Plaintext, StandIn: c.MLKEMKey == "", KEMName: "MLKEM1024-P384"})
	}
	if len(out) == 0 {
		return nil, errors.New("kms config has no classes")
	}
	return out, nil
}
