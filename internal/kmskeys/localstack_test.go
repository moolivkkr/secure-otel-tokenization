package kmskeys

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
)

func emulator(t *testing.T) *kms.Client {
	ep := os.Getenv("KMS_ENDPOINT")
	if ep == "" {
		t.Skip("KMS_ENDPOINT not set")
	}
	return kms.New(kms.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep),
		Credentials: credentials.NewStaticCredentialsProvider("test", "test", "")})
}

// TestLocalStackProvisionAndLoad checks, against a KMS emulator (KMS_ENDPOINT), what the emulator
// models faithfully: key creation with the right spec and usage, public keys in SubjectPublicKeyInfo
// form, and index keys generated without plaintext and bound to their class by encryption context.
// ML-KEM uses the software stand-in (the community emulator has no ML_KEM key spec).
func TestLocalStackProvisionAndLoad(t *testing.T) {
	cl := emulator(t)
	ctx := context.Background()
	cfg, err := Provision(ctx, cl, "acme", []string{"card", "email"}, 1, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(ctx, cl, cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, l := range loaded {
		if len(l.Index) != 32 || len(l.Public) != 1568+97 {
			t.Fatalf("class %s: index %d bytes, public %d bytes", l.Class, len(l.Index), len(l.Public))
		}
	}
	cfg.Classes[0].IndexKeyCiphertext, cfg.Classes[1].IndexKeyCiphertext = cfg.Classes[1].IndexKeyCiphertext, cfg.Classes[0].IndexKeyCiphertext
	if _, err := Load(ctx, cl, cfg); err == nil {
		t.Fatal("index keys swapped between classes loaded")
	}
}

// TestLocalStackECDHMatchesAWS reports whether the emulator's DeriveSharedSecret returns the raw
// ECDH shared secret, as AWS KMS documents. LocalStack (2025-10 community image) runs HKDF over it,
// so an end-to-end unwrap cannot be tested there; the test skips with that finding.
func TestLocalStackECDHMatchesAWS(t *testing.T) {
	cl := emulator(t)
	ctx := context.Background()
	k, err := cl.CreateKey(ctx, &kms.CreateKeyInput{KeySpec: types.KeySpecEccNistP384, KeyUsage: types.KeyUsageTypeKeyAgreement})
	if err != nil {
		t.Fatal(err)
	}
	pk, err := cl.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: k.KeyMetadata.KeyId})
	if err != nil {
		t.Fatal(err)
	}
	p, err := x509.ParsePKIXPublicKey(pk.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := p.(*ecdsa.PublicKey).ECDH()
	mine, _ := ecdh.P384().GenerateKey(rand.Reader)
	local, _ := mine.ECDH(kp)
	der, _ := x509.MarshalPKIXPublicKey(mine.PublicKey())
	out, err := cl.DeriveSharedSecret(ctx, &kms.DeriveSharedSecretInput{KeyId: k.KeyMetadata.KeyId,
		KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh, PublicKey: der})
	if err != nil {
		t.Fatal(err)
	}
	if string(out.SharedSecret) != string(local) {
		t.Skip("emulator DeriveSharedSecret is not the raw ECDH secret (LocalStack applies HKDF); unwrap through it is untestable here")
	}
}
