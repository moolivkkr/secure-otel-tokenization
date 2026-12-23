package keys

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strconv"
	"strings"
	"sync"

	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpm2/transport/linuxtpm"
)

// Device key sources.
const (
	SourceTPM    = "tpm"    // TPM 2.0 key at a persistent handle (production)
	SourcePKCS11 = "pkcs11" // PKCS#11 token, through a registered opener (production)
	SourceFile   = "file"   // PEM file (development fallback, logged)
)

// DeviceConfig selects where the device private key lives.
type DeviceConfig struct {
	Source string // SourceTPM, SourcePKCS11 or SourceFile ("" = SourceFile; agents resolve it with ResolveDevicePolicy, default tpm)

	// RequireHardware refuses SourceFile (agents: true unless ResolveDevicePolicy's dev file escape applies).
	RequireHardware bool

	KeyFile string // SourceFile: the PEM private key

	TPMPath   string // SourceTPM: resource manager device (default /dev/tpmrm0)
	TPMHandle uint32 // SourceTPM: persistent handle of the signing key, e.g. 0x81000002
	TPMAuth   []byte // SourceTPM: the key's authValue (nil: none)
	// OpenTPM overrides opening TPMPath (tests: the TPM simulator).
	OpenTPM func(path string) (transport.TPMCloser, error)

	// SourcePKCS11: passed to the opener registered with RegisterPKCS11.
	PKCS11Module, PKCS11Token, PKCS11KeyLabel, PKCS11PIN string
}

// DefaultSource is the agents' default device key source: the TPM (FAB-ID-002, hardware by default).
const DefaultSource = SourceTPM

// DevicePolicyInput is an agent's raw device key settings (environment / flags), resolved by
// ResolveDevicePolicy.
type DevicePolicyInput struct {
	Source          string // DEVICE_KEY_SOURCE ("" = DefaultSource)
	RequireHardware string // REQUIRE_HARDWARE_KEY ("" = true unless the dev file escape applies)
	AllowFile       string // ALLOW_FILE_DEVICE_KEY ("" = false): the explicit dev flag for a file-held key
	Environment     string // the agent's environment (its SPIFFE namespace, NAMESPACE)
	AppEnv          string // APP_ENV of the agent's process
}

// ResolveDevicePolicy applies the agents' device key rules (FAB-ID-002: a device-attested identity must not
// rest on a software file key outside dev) and returns the source and whether hardware is required:
//
//   - the source defaults to the TPM and hardware is required by default;
//   - a PEM file (SourceFile) is allowed only when ALLOW_FILE_DEVICE_KEY=true AND the environment is dev AND
//     APP_ENV=dev (the STS dev-only switch pattern); then RequireHardware defaults to false;
//   - ALLOW_FILE_DEVICE_KEY=true or REQUIRE_HARDWARE_KEY=false outside that dev case is a startup error, so a
//     copied dev setting cannot downgrade a qa or prod agent.
//
// The server side enforces the same rule independently (identity/attestor DeviceKeyPolicy).
func ResolveDevicePolicy(in DevicePolicyInput) (source string, requireHardware bool, err error) {
	source = strings.TrimSpace(in.Source)
	if source == "" {
		source = DefaultSource
	}
	switch source {
	case SourceTPM, SourcePKCS11, SourceFile:
	default:
		return "", false, fmt.Errorf("DEVICE_KEY_SOURCE %q must be tpm, pkcs11 or file", in.Source)
	}
	allowFile := false
	if v := strings.TrimSpace(in.AllowFile); v != "" {
		if allowFile, err = strconv.ParseBool(v); err != nil {
			return "", false, errors.New("ALLOW_FILE_DEVICE_KEY must be a boolean")
		}
	}
	dev := in.Environment == "dev" && in.AppEnv == "dev"
	devEscape := allowFile && dev
	if allowFile && !dev {
		return "", false, fmt.Errorf("ALLOW_FILE_DEVICE_KEY=true is dev only (NAMESPACE=dev and APP_ENV=dev; got NAMESPACE=%q APP_ENV=%q): "+
			"qa and prod device keys must be hardware-backed (DEVICE_KEY_SOURCE tpm or pkcs11)", in.Environment, in.AppEnv)
	}
	requireHardware = !devEscape
	if v := strings.TrimSpace(in.RequireHardware); v != "" {
		if requireHardware, err = strconv.ParseBool(v); err != nil {
			return "", false, errors.New("REQUIRE_HARDWARE_KEY must be a boolean")
		}
		if !requireHardware && !devEscape {
			return "", false, errors.New("REQUIRE_HARDWARE_KEY=false is dev only: it needs ALLOW_FILE_DEVICE_KEY=true with NAMESPACE=dev and APP_ENV=dev")
		}
	}
	if source == SourceFile && requireHardware {
		if devEscape {
			return "", false, errors.New("REQUIRE_HARDWARE_KEY=true refuses DEVICE_KEY_SOURCE=file")
		}
		return "", false, errors.New("DEVICE_KEY_SOURCE=file refused: a device-attested identity must not rest on a file-held key (FAB-ID-002); " +
			"use DEVICE_KEY_SOURCE tpm (with TPM_HANDLE) or pkcs11, or in development set ALLOW_FILE_DEVICE_KEY=true with NAMESPACE=dev and APP_ENV=dev")
	}
	return source, requireHardware, nil
}

// Device is an opened device key.
type Device struct {
	Signer         crypto.Signer
	Source         string
	HardwareBacked bool
	closer         io.Closer
}

// Close releases the TPM / token session.
func (d *Device) Close() error {
	if d == nil || d.closer == nil {
		return nil
	}
	return d.closer.Close()
}

// PKCS11Opener opens a PKCS#11 signer. No PKCS#11 binding is linked into this module (it needs cgo and a
// vendor module); a build that has one registers it with RegisterPKCS11.
type PKCS11Opener func(cfg DeviceConfig) (crypto.Signer, io.Closer, error)

var (
	pkcs11Mu     sync.RWMutex
	pkcs11Opener PKCS11Opener
)

// RegisterPKCS11 installs the PKCS#11 opener used for SourcePKCS11.
func RegisterPKCS11(o PKCS11Opener) {
	pkcs11Mu.Lock()
	defer pkcs11Mu.Unlock()
	pkcs11Opener = o
}

// ErrPKCS11Unavailable: SourcePKCS11 was requested but no opener is registered.
var ErrPKCS11Unavailable = errors.New("keys: PKCS#11 support is not linked into this binary (RegisterPKCS11)")

// OpenDevice opens the device signer. When chain is non-empty the signer must match chain[0]. A file
// source is logged at warn level on every open: the resulting "device-attested" identity rests on a
// file-held key, not hardware.
func OpenDevice(cfg DeviceConfig, chain []*x509.Certificate, log *slog.Logger) (*Device, error) {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	var d *Device
	switch cfg.Source {
	case SourceTPM:
		path := cfg.TPMPath
		if path == "" {
			path = "/dev/tpmrm0"
		}
		open := cfg.OpenTPM
		if open == nil {
			open = linuxtpm.Open
		}
		t, err := open(path)
		if err != nil {
			return nil, fmt.Errorf("keys: open TPM %s: %w", path, err)
		}
		s, err := NewTPMSigner(t, cfg.TPMHandle, cfg.TPMAuth)
		if err != nil {
			_ = t.Close()
			return nil, err
		}
		d = &Device{Signer: s, Source: SourceTPM, HardwareBacked: true, closer: t}
		log.Info("keys: device key in TPM", "tpm", path, "handle", fmt.Sprintf("%#x", cfg.TPMHandle))
	case SourcePKCS11:
		pkcs11Mu.RLock()
		o := pkcs11Opener
		pkcs11Mu.RUnlock()
		if o == nil {
			return nil, ErrPKCS11Unavailable
		}
		s, c, err := o(cfg)
		if err != nil {
			return nil, fmt.Errorf("keys: PKCS#11: %w", err)
		}
		d = &Device{Signer: s, Source: SourcePKCS11, HardwareBacked: true, closer: c}
		log.Info("keys: device key in PKCS#11 token", "module", cfg.PKCS11Module, "token", cfg.PKCS11Token, "key", cfg.PKCS11KeyLabel)
	case SourceFile, "":
		if cfg.RequireHardware {
			return nil, errors.New("keys: a hardware device key is required; the PEM file source is a development fallback")
		}
		if cfg.KeyFile == "" {
			return nil, errors.New("keys: device key file not set")
		}
		s, err := LoadPEMSigner(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		d = &Device{Signer: s, Source: SourceFile}
		log.Warn("keys: device key loaded from a PEM file (development fallback): device attestation rests on a file-held key, not hardware",
			"file", cfg.KeyFile, "dev_fallback", true)
	default:
		return nil, fmt.Errorf("keys: unknown device key source %q (tpm, pkcs11 or file)", cfg.Source)
	}
	if len(chain) > 0 {
		if err := MatchCertificate(chain[0], d.Signer); err != nil {
			_ = d.Close()
			return nil, fmt.Errorf("device key does not match the device certificate: %w", err)
		}
	}
	return d, nil
}
