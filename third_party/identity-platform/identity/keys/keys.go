// Package keys holds the private-key custody rules of the identity agents (ADR-002 §3: no secrets on
// disk). Every private key is a crypto.Signer, so callers never depend on where it lives:
//
//   - Workload keys (NewWorkloadKey) are generated and kept in process memory. They reach other processes
//     through the SPIFFE Workload API (identity/workloadapi) by default. Writing one to a file is an
//     explicit opt-in (FileOutput) that is refused unless the target directory is memory-backed (tmpfs or
//     ramfs, proven with statfs on Linux).
//   - The device key (OpenDevice) signs attestations only. Its production sources are a TPM 2.0 key at a
//     persistent handle (TPMSigner) or a PKCS#11 token (RegisterPKCS11); a PEM file is a development
//     fallback that is logged as such, so "device-attested" never silently means "file-held".
package keys

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
)

// ErrNotExportable is returned when a key's private part cannot be serialized (hardware-backed keys).
var ErrNotExportable = errors.New("keys: private key is not exportable")

// NewWorkloadKey generates an in-memory ECDSA P-256 workload key. It is never written anywhere by this
// package; see FileOutput for the opt-in file path.
func NewWorkloadKey() (crypto.Signer, error) {
	return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
}

// MarshalPKCS8PEM serializes a software key as a "PRIVATE KEY" PEM block, for delivery over the Workload
// API or an opt-in memory-backed file. Hardware-backed signers return ErrNotExportable.
func MarshalPKCS8PEM(s crypto.Signer) ([]byte, error) {
	switch s.(type) {
	case *ecdsa.PrivateKey, *rsa.PrivateKey, ed25519.PrivateKey:
	default:
		return nil, fmt.Errorf("%w (%T)", ErrNotExportable, s)
	}
	der, err := x509.MarshalPKCS8PrivateKey(s)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), nil
}

// LoadCertChain reads a PEM certificate chain (leaf first). Non-certificate blocks are skipped.
func LoadCertChain(path string) ([]*x509.Certificate, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var chain []*x509.Certificate
	for {
		var b *pem.Block
		b, data = pem.Decode(data)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			continue
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		chain = append(chain, c)
	}
	if len(chain) == 0 {
		return nil, fmt.Errorf("%s: no certificate", path)
	}
	return chain, nil
}

// LoadPEMSigner reads a private key PEM file (SEC 1 EC or PKCS#8). This is the development fallback for
// the device key; production uses a TPM or PKCS#11 signer (OpenDevice).
func LoadPEMSigner(path string) (crypto.Signer, error) {
	kd, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	b, _ := pem.Decode(kd)
	if b == nil {
		return nil, fmt.Errorf("%s: no PEM key", path)
	}
	if k, err := x509.ParseECPrivateKey(b.Bytes); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(b.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%s: unsupported key", path)
	}
	s, ok := k.(crypto.Signer)
	if !ok {
		return nil, fmt.Errorf("%s: not a signing key", path)
	}
	return s, nil
}

// MatchCertificate reports an error unless s holds the private key for cert's public key.
func MatchCertificate(cert *x509.Certificate, s crypto.Signer) error {
	pub, ok := cert.PublicKey.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || s == nil || !pub.Equal(s.Public()) {
		return errors.New("keys: private key does not match the certificate")
	}
	return nil
}
