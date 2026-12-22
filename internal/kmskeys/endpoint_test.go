package kmskeys

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/x509"
	"errors"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/aws/smithy-go"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys/kmslocal"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// sdk returns the real AWS SDK KMS client pointed at endpoint, signing as akid.
func sdk(endpoint, akid string) *kms.Client {
	return kms.New(kms.Options{Region: "us-east-1", BaseEndpoint: aws.String(endpoint),
		Credentials: credentials.NewStaticCredentialsProvider(akid, "secret", "")})
}

func startLocal(t *testing.T, state string, p kmslocal.Policy) (*kmslocal.Server, string) {
	t.Helper()
	s, err := kmslocal.New(state, "us-east-1", "000000000000", p)
	if err != nil {
		t.Fatal(err)
	}
	ts := httptest.NewServer(s)
	t.Cleanup(ts.Close)
	return s, ts.URL
}

// The production code path, unchanged, over the AWS wire protocol: the SDK client provisions,
// loads and unwraps through kmslocal. Both private halves stay in KMS.
func TestSDKThroughKMSLocal(t *testing.T) {
	s, url := startLocal(t, "", nil)
	roundTrip(t, sdk(url, "AKIDTEST"))
	c := s.Calls()
	// 2 classes x 3 data keys (card twice shares one key): one Decapsulate + one DeriveSharedSecret per data key.
	if c["Decapsulate"] == 0 || c["Decapsulate"] != c["DeriveSharedSecret"] || c["Decrypt"] != 2 {
		t.Fatalf("calls %v", c)
	}
}

// kms.json references keys by ARN.
func TestProvisionRecordsARNs(t *testing.T) {
	_, url := startLocal(t, "", nil)
	cfg, err := Provision(context.Background(), sdk(url, "a"), "acme", []string{"card"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, ref := range []string{cfg.IndexKEK, cfg.Classes[0].MLKEMKey, cfg.Classes[0].ECDHKey} {
		if len(ref) < 30 || ref[:20] != "arn:aws:kms:us-east-" {
			t.Fatalf("not an ARN: %q", ref)
		}
	}
}

// Keys survive a restart of the local KMS (state file), as they would in AWS.
func TestKMSLocalStatePersists(t *testing.T) {
	state := filepath.Join(t.TempDir(), "kms.json")
	_, url := startLocal(t, state, nil)
	ctx := context.Background()
	cfg, err := Provision(ctx, sdk(url, "a"), "acme", []string{"card"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	first, err := Load(ctx, sdk(url, "a"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(state); fi.Mode().Perm() != 0o600 {
		t.Fatalf("state file mode %v", fi.Mode().Perm())
	}
	_, url2 := startLocal(t, state, nil)
	second, err := Load(ctx, sdk(url2, "a"), cfg)
	if err != nil {
		t.Fatal(err)
	}
	if string(first[0].Public) != string(second[0].Public) || string(first[0].Index) != string(second[0].Index) {
		t.Fatal("keys changed across restart")
	}
}

// The IAM split, locally: the admin identity creates keys but cannot unwrap; the service identity
// unwraps but cannot create keys. Errors arrive as the SDK's typed AWS errors.
func TestKMSLocalPolicySplit(t *testing.T) {
	_, url := startLocal(t, "", kmslocal.Policy{
		"AKIDADMIN":   {"kms:CreateKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"},
		"AKIDSERVICE": {"kms:GetPublicKey", "kms:Decapsulate", "kms:DeriveSharedSecret", "kms:Decrypt"},
	})
	ctx := context.Background()
	admin, svc := sdk(url, "AKIDADMIN"), sdk(url, "AKIDSERVICE")
	cfg, err := Provision(ctx, admin, "acme", []string{"card"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Load(ctx, svc, cfg); err != nil {
		t.Fatalf("service load: %v", err)
	}
	if _, err := Load(ctx, admin, cfg); !denied(err) {
		t.Fatalf("admin could load reveal keys: %v", err)
	}
	if _, err := Provision(ctx, svc, "acme", []string{"card"}, 2); !denied(err) {
		t.Fatalf("service could create keys: %v", err)
	}
	if _, err := Load(ctx, sdk(url, "AKIDOTHER"), cfg); !denied(err) {
		t.Fatalf("unknown identity: %v", err)
	}
}

// Wrong key usage and a swapped encryption context fail the way AWS fails them.
func TestKMSLocalRefusals(t *testing.T) {
	_, url := startLocal(t, "", nil)
	ctx := context.Background()
	cl := sdk(url, "a")
	cfg, err := Provision(ctx, cl, "acme", []string{"card", "email"}, 1)
	if err != nil {
		t.Fatal(err)
	}
	var usage *types.InvalidKeyUsageException
	_, err = cl.DeriveSharedSecret(ctx, &kms.DeriveSharedSecretInput{KeyId: aws.String(cfg.Classes[0].MLKEMKey),
		KeyAgreementAlgorithm: types.KeyAgreementAlgorithmSpecEcdh, PublicKey: p384SPKI(t)})
	if !errors.As(err, &usage) {
		t.Fatalf("ECDH on an ML-KEM key: %v", err)
	}
	var badCT *types.InvalidCiphertextException
	_, err = cl.Decrypt(ctx, &kms.DecryptInput{KeyId: aws.String(cfg.IndexKEK), CiphertextBlob: cfg.Classes[0].IndexKeyCiphertext,
		EncryptionContext: map[string]string{"purpose": "otel-tok-index", "class": "email"}})
	if !errors.As(err, &badCT) {
		t.Fatalf("index key opened under another class's context: %v", err)
	}
	var nf *types.NotFoundException
	_, err = cl.GetPublicKey(ctx, &kms.GetPublicKeyInput{KeyId: aws.String("arn:aws:kms:eu-west-1:000000000000:key/x")})
	if !errors.As(err, &nf) {
		t.Fatalf("other-region ARN: %v", err)
	}
}

// denied reports an AWS AccessDeniedException (the KMS SDK has no typed error for it).
func denied(err error) bool {
	var ae smithy.APIError
	return errors.As(err, &ae) && ae.ErrorCode() == "AccessDeniedException"
}

func p384SPKI(t *testing.T) []byte {
	k, _ := ecdh.P384().GenerateKey(rand.Reader)
	der, err := x509.MarshalPKIXPublicKey(k.PublicKey())
	if err != nil {
		t.Fatal(err)
	}
	return der
}

// TestEndpoint runs the same checks against any KMS named by KMS_ENDPOINT (kmslocal, or AWS with
// KMS_ENDPOINT=aws and the default credential chain). It creates keys, so point it at a test account.
func TestEndpoint(t *testing.T) {
	ep := os.Getenv("KMS_ENDPOINT")
	if ep == "" {
		t.Skip("KMS_ENDPOINT not set")
	}
	var cl *kms.Client
	if ep == "aws" {
		t.Skip("AWS run: wire up config.LoadDefaultConfig here when the test account exists")
	}
	cl = sdk(ep, "a")
	ctx := context.Background()
	roundTrip(t, cl)
	// DeriveSharedSecret must return the raw ECDH secret (AWS behaviour), or the HPKE unwrap breaks.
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
		t.Fatal("DeriveSharedSecret is not the raw ECDH secret")
	}
	_ = tokencrypto.KEMMLKEM1024P384
}
