package agentid

import (
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/vertix/identity-platform/identity/keys"
)

// DeviceKeyPolicy says whether LoadDevice may load a software (PEM file) device key. The values are the
// instance provider's DEVICE_KEY_POLICY values (identity/attestor DeviceKeyPolicy), so one name means the
// same thing on both sides (FAB-ID-002).
type DeviceKeyPolicy string

const (
	// DeviceKeyRequireHardware refuses a PEM device key (ErrSoftwareDeviceKey). The default ("").
	DeviceKeyRequireHardware DeviceKeyPolicy = "require-hardware"
	// DeviceKeyAllowSoftware loads it. Pass it only for the agents' dev escape (keys.ResolveDevicePolicy:
	// ALLOW_FILE_DEVICE_KEY=true with NAMESPACE=dev and APP_ENV=dev); the instance provider gives such a key
	// assurance device-file at best, and only under its own dev-only allow-software policy.
	DeviceKeyAllowSoftware DeviceKeyPolicy = "allow-software"
)

// ErrSoftwareDeviceKey: LoadDevice was asked to load a PEM device key without DeviceKeyAllowSoftware.
var ErrSoftwareDeviceKey = errors.New("agentid: a PEM file device key is a software key: refused unless the dev escape " +
	"(device key policy allow-software: ALLOW_FILE_DEVICE_KEY=true with NAMESPACE=dev and APP_ENV=dev) is set; " +
	"use a TPM or PKCS#11 device key (keys.OpenDevice) (FAB-ID-002)")

// LoadDevice reads a device certificate chain (PEM, leaf first) and its private key from a PEM file (EC,
// PKCS#8). A file-held key is a software key, so it is refused (ErrSoftwareDeviceKey) unless policy is
// DeviceKeyAllowSoftware, the dev escape: production agents open the key from a TPM or PKCS#11 token with
// keys.OpenDevice (keys.LoadCertChain for the chain). An empty policy is DeviceKeyRequireHardware.
func LoadDevice(certPath, keyPath string, policy DeviceKeyPolicy) ([]*x509.Certificate, crypto.Signer, error) {
	switch policy {
	case "", DeviceKeyRequireHardware:
		return nil, nil, ErrSoftwareDeviceKey
	case DeviceKeyAllowSoftware:
	default:
		return nil, nil, fmt.Errorf("agentid: device key policy %q must be %s or %s", policy, DeviceKeyRequireHardware, DeviceKeyAllowSoftware)
	}
	chain, err := keys.LoadCertChain(certPath)
	if err != nil {
		return nil, nil, err
	}
	key, err := keys.LoadPEMSigner(keyPath)
	if err != nil {
		return nil, nil, err
	}
	if err := keys.MatchCertificate(chain[0], key); err != nil {
		return nil, nil, fmt.Errorf("%s does not match %s", keyPath, certPath)
	}
	return chain, key, nil
}

// WriteFiles writes the current workload certificate (full chain) and key into dir as cert.pem and
// key.pem (mode 0640, group gid when >= 0), each via a temp file + rename so readers never see a partial
// file. The key is written first; cert.pem's mtime marks a complete pair.
//
// File output is opt-in (ADR-002 §3: no secrets on disk): callers must check dir with
// keys.FileOutput.Check (memory-backed, statfs on Linux) before every call; the default delivery is the
// SPIFFE Workload API.
func (i *Identity) WriteFiles(dir string, gid int) error {
	cert, err := i.Certificate()
	if err != nil {
		return err
	}
	kd, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return err
	}
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	if err := writeAtomic(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), gid); err != nil {
		return err
	}
	return writeAtomic(filepath.Join(dir, "cert.pem"), chain, gid)
}

// writeAtomic writes data to path via a temp file in the same directory and a rename.
func writeAtomic(path string, data []byte, gid int) error {
	f, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if err := f.Chmod(0o640); err != nil {
		f.Close()
		return err
	}
	if gid >= 0 {
		if err := f.Chown(-1, gid); err != nil {
			f.Close()
			return err
		}
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// WriteFileAtomic is writeAtomic for callers (e.g. the tenant CA bundle).
func WriteFileAtomic(path string, data []byte, gid int) error { return writeAtomic(path, data, gid) }
