package keys

import (
	"crypto"
	"crypto/ecdsa"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"sync"

	"github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
)

// TPMSigner is a crypto.Signer for an ECC signing key held by a TPM 2.0 at a persistent handle
// (0x81000000-0x81FFFFFF). The private key never leaves the TPM. The key must be an unrestricted
// signing key (sign, not decrypt, not restricted) on NIST P-256 or P-384; provision it with e.g.
// tpm2_createprimary/tpm2_create + tpm2_evictcontrol and have the device certificate issued for its
// public key. Safe for concurrent use (commands are serialized).
type TPMSigner struct {
	mu   sync.Mutex
	tpm  transport.TPM
	h    tpm2.TPMHandle
	name tpm2.TPM2BName
	auth []byte
	pub  *ecdsa.PublicKey
}

// TPM persistent handle range (TPM 2.0 Part 2, 7.6).
const (
	tpmPersistentFirst = 0x81000000
	tpmPersistentLast  = 0x81FFFFFF
)

// NewTPMSigner reads the key at handle from tpm and checks it is usable as a device signing key. auth is
// the key's authValue (nil for none).
func NewTPMSigner(tpm transport.TPM, handle uint32, auth []byte) (*TPMSigner, error) {
	if handle < tpmPersistentFirst || handle > tpmPersistentLast {
		return nil, fmt.Errorf("keys: TPM handle %#x is not a persistent handle (0x81000000-0x81FFFFFF)", handle)
	}
	rp, err := tpm2.ReadPublic{ObjectHandle: tpm2.TPMHandle(handle)}.Execute(tpm)
	if err != nil {
		return nil, fmt.Errorf("keys: TPM ReadPublic %#x: %w", handle, err)
	}
	pub, err := rp.OutPublic.Contents()
	if err != nil {
		return nil, fmt.Errorf("keys: TPM public area: %w", err)
	}
	a := pub.ObjectAttributes
	if pub.Type != tpm2.TPMAlgECC || !a.SignEncrypt || a.Decrypt || a.Restricted {
		return nil, fmt.Errorf("keys: TPM key %#x is not an unrestricted ECC signing key", handle)
	}
	if !a.FixedTPM || !a.SensitiveDataOrigin {
		return nil, fmt.Errorf("keys: TPM key %#x must be fixedTPM and TPM-generated (sensitiveDataOrigin)", handle)
	}
	k, err := tpm2.Pub(*pub)
	if err != nil {
		return nil, fmt.Errorf("keys: TPM public key: %w", err)
	}
	ek, ok := k.(*ecdsa.PublicKey)
	if !ok || (ek.Curve.Params().BitSize != 256 && ek.Curve.Params().BitSize != 384) {
		return nil, fmt.Errorf("keys: TPM key %#x: only P-256 and P-384 are supported", handle)
	}
	return &TPMSigner{tpm: tpm, h: tpm2.TPMHandle(handle), name: rp.Name, auth: auth, pub: ek}, nil
}

// Public implements crypto.Signer.
func (s *TPMSigner) Public() crypto.PublicKey { return s.pub }

// Sign implements crypto.Signer: digest is signed by the TPM with ECDSA and returned ASN.1 DER encoded.
func (s *TPMSigner) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var alg tpm2.TPMIAlgHash
	switch opts.HashFunc() {
	case crypto.SHA256:
		alg = tpm2.TPMAlgSHA256
	case crypto.SHA384:
		alg = tpm2.TPMAlgSHA384
	case crypto.SHA512:
		alg = tpm2.TPMAlgSHA512
	default:
		return nil, fmt.Errorf("keys: TPM signer: unsupported hash %v", opts.HashFunc())
	}
	if len(digest) != opts.HashFunc().Size() {
		return nil, errors.New("keys: TPM signer: digest length does not match the hash")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rsp, err := tpm2.Sign{
		KeyHandle: tpm2.AuthHandle{Handle: s.h, Name: s.name, Auth: tpm2.PasswordAuth(s.auth)},
		Digest:    tpm2.TPM2BDigest{Buffer: digest},
		InScheme: tpm2.TPMTSigScheme{Scheme: tpm2.TPMAlgECDSA,
			Details: tpm2.NewTPMUSigScheme(tpm2.TPMAlgECDSA, &tpm2.TPMSSchemeHash{HashAlg: alg})},
		Validation: tpm2.TPMTTKHashCheck{Tag: tpm2.TPMSTHashCheck, Hierarchy: tpm2.TPMRHNull},
	}.Execute(s.tpm)
	if err != nil {
		return nil, fmt.Errorf("keys: TPM sign: %w", err)
	}
	sig, err := rsp.Signature.Signature.ECDSA()
	if err != nil {
		return nil, fmt.Errorf("keys: TPM sign: %w", err)
	}
	return asn1.Marshal(struct{ R, S *big.Int }{
		new(big.Int).SetBytes(sig.SignatureR.Buffer), new(big.Int).SetBytes(sig.SignatureS.Buffer)})
}
