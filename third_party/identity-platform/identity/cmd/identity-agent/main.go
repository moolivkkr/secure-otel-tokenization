// Command identity-agent is the per-machine identity service (ADR-003): it attests with the machine's
// device certificate, registers the agent's Athenz instance with ZTS (identity/agentid) and keeps the
// workload certificate in a memory-backed directory for co-located agents that can only read files
// (e.g. the OpenTelemetry collector's configtls cert_file/key_file with reload_interval):
//
//	<out>/cert.pem   workload certificate, full chain (leaf first)       0640, group --file-gid
//	<out>/key.pem    its private key (PKCS#8)                            0640, group --file-gid
//	<out>/ca.pem     the tenant's CA bundle (verifies peer workload certs)
//	<out>/svid.pem      with --x509-svid-url: the spec-conformant X509-SVID (exactly one URI SAN, the
//	                    SPIFFE ID; its own key), from the STS, for strict SPIFFE consumers   0640, --file-gid
//	<out>/svid-key.pem  its private key (PKCS#8)                                        0640, --file-gid
//	<out>/bundle.pem    with --x509-svid-url: the trust domain's X.509 authorities (verifies SVIDs)
//	<out>/ready      created after the first successful write
//	<out>/revoked    written when ZTS refuses a refresh of a valid certificate (instance revoked): the
//	                 agent removes cert.pem/key.pem/svid*.pem/ready, exits 1, and refuses to start while it exists
//
// With --workload-api-socket the same identity is also served over the SPIFFE Workload API (gRPC on a
// Unix domain socket, identity/workloadapi): FetchX509SVID/FetchX509Bundles stream the certificate and
// the tenant CA bundle and push every rotation, FetchJWTBundles/ValidateJWTSVID use the tenant bundle's
// jwt-svid keys, and FetchJWTSVID is delegated to --jwt-svid-url (the STS; Unimplemented when unset).
// Callers are authorized by peer uid/gid (--workload-api-allow-uids/-gids; SO_PEERCRED on Linux). The
// file output is unchanged.
//
// Dual-cert design (docs/adr-003-amendment-dual-svid.md): the Athenz certificate has three URI SANs, which
// strict SPIFFE libraries reject. With --x509-svid-url (the STS POST /x509svid) the agent also obtains a
// spec-conformant X509-SVID with its own key after every Athenz issue/refresh (and before it expires), and
// the Workload API serves THAT SVID instead of the Athenz certificate; svid.pem/svid-key.pem/bundle.pem
// are written for file consumers. The kill switch drops it with the Athenz certificate.
//
// Key files (cert.pem/key.pem, svid.pem/svid-key.pem) are opt-in (--key-files; default on only without
// --workload-api-socket) and written only into a memory-backed directory (keys.FileOutput, checked before
// every write; --allow-non-memory-out for development). With key files off the identity is delivered over
// the Workload API only. The device key comes from --device-key-source: tpm (the default, with --tpm-handle)
// or pkcs11; hardware is required by default (FAB-ID-002). The file --device-key is a development fallback,
// accepted only with --allow-file-device-key (ALLOW_FILE_DEVICE_KEY=true) AND --namespace dev AND APP_ENV=dev;
// anywhere else the agent refuses to start (keys.ResolveDevicePolicy).
//
// Files are replaced atomically on every refresh (well before expiry). Tokens are never written: agents
// fetch certificate-bound tokens in-process (athenz.FileCertificate + athenz.TokenProvider).
// <out> must be memory-backed (tmpfs / emptyDir medium Memory). Exits non-zero only if no first
// certificate can be obtained within --bootstrap-timeout.
//
// The instance id is <device-id>-<hash of the OS boot id> (ADR-003), so a restart within one boot keeps
// the instance. Only when the certificate has expired locally (or refreshes fail with transport errors
// for --reregister-after) does the agent register again with a fresh attestation; a 403/404 refresh
// answer for a valid certificate means the instance was revoked and the agent stops (see <out>/revoked). The device certificate/key and the ZTS CA bundle are re-read
// when they change on disk (checked every --reload-interval).
package main

import (
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/agentid"
	"github.com/vertix/identity-platform/identity/keys"
	"github.com/vertix/identity-platform/identity/workloadapi"
)

// options is the validated command line / environment.
type options struct {
	DeviceCert, DeviceKey, ZTSCA string
	Device                       keys.DeviceConfig // where the device private key lives (file, tpm, pkcs11)
	// KeyFiles: write cert.pem/key.pem (and svid.pem/svid-key.pem) for file-only consumers. Opt-in: default
	// on only without --workload-api-socket. The directory must be memory-backed (keys.FileOutput) unless
	// AllowNonMemoryOut (development).
	KeyFiles                 bool
	AllowNonMemoryOut        bool
	ZTSURL, Tenant, Service  string
	Machine, Namespace, Base string
	Provider, BundleURL, Out string
	BootID                   string
	FileGID                  int
	BootstrapTimeout         time.Duration
	ExpiryMinutes            int
	RefreshBefore            time.Duration
	ReregisterAfter          time.Duration
	ReloadInterval           time.Duration
	BundleInterval           time.Duration
	WorkloadAPISocket        string
	WorkloadAPIAllow         workloadapi.Allowlist
	JWTSVIDURL               string
	X509SVIDURL              string
}

// parseOptions reads flags (args, without the program name) with environment defaults. A malformed
// environment value is an error, not silently the default.
func parseOptions(args []string, getenv func(string) string) (*options, error) {
	var errs []error
	env := func(k, def string) string {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
		return def
	}
	envInt := func(k string, def int) int {
		v := env(k, "")
		if v == "" {
			return def
		}
		n, err := strconv.Atoi(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not an integer", k, v))
			return def
		}
		return n
	}
	envDur := func(k string, def time.Duration) time.Duration {
		v := env(k, "")
		if v == "" {
			return def
		}
		d, err := time.ParseDuration(v)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %q is not a duration", k, v))
			return def
		}
		return d
	}
	envIDs := func(k string) string { return env(k, "") }
	o := &options{}
	var allowUIDs, allowGIDs, tpmHandle, requireHW, allowFileKey, keyFiles, allowNonMem string
	fs := flag.NewFlagSet("identity-agent", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.StringVar(&o.DeviceCert, "device-cert", env("DEVICE_CERT", "/etc/identity/device/cert.pem"), "device certificate chain (PEM)")
	fs.StringVar(&o.DeviceKey, "device-key", env("DEVICE_KEY", "/etc/identity/device/key.pem"), "device private key (PEM; --device-key-source file, dev only)")
	fs.StringVar(&o.Device.Source, "device-key-source", env("DEVICE_KEY_SOURCE", keys.DefaultSource), "device key source: tpm (default), pkcs11 or file (dev only)")
	fs.StringVar(&o.Device.TPMPath, "tpm-path", env("TPM_PATH", "/dev/tpmrm0"), "TPM resource manager device")
	fs.StringVar(&tpmHandle, "tpm-handle", env("TPM_HANDLE", ""), "persistent handle of the TPM device key, e.g. 0x81000002")
	fs.StringVar(&requireHW, "require-hardware-key", env("REQUIRE_HARDWARE_KEY", ""), "refuse a file-held device key (default true; false only with the dev file escape)")
	fs.StringVar(&allowFileKey, "allow-file-device-key", env("ALLOW_FILE_DEVICE_KEY", ""), "allow --device-key-source file (dev only: needs --namespace dev and APP_ENV=dev)")
	fs.StringVar(&keyFiles, "key-files", env("KEY_FILES", ""), "write cert.pem/key.pem (and svid*.pem) into --out (default: true without --workload-api-socket, false with it)")
	fs.StringVar(&allowNonMem, "allow-non-memory-out", env("ALLOW_NON_MEMORY_OUT", "false"), "allow key files in a directory not proven memory-backed (development only)")
	fs.StringVar(&o.ZTSCA, "zts-ca", env("ZTS_CA", "/etc/identity/device/platform-ca.pem"), "CA bundle for ZTS and the CLM bundle endpoint")
	fs.StringVar(&o.ZTSURL, "zts-url", env("ZTS_URL", ""), "ZTS base URL, e.g. https://zts.dev.vertix.internal/zts/v1")
	fs.StringVar(&o.Tenant, "tenant", env("TENANT", ""), "tenant (Athenz domain)")
	fs.StringVar(&o.Service, "service", env("SERVICE", "cyber-otel"), "agent type (Athenz service)")
	fs.StringVar(&o.Machine, "machine", env("MACHINE", ""), "machine name (attested by the device certificate)")
	fs.StringVar(&o.Namespace, "namespace", env("NAMESPACE", ""), "environment (SPIFFE namespace)")
	fs.StringVar(&o.Base, "base-domain", env("BASE_DOMAIN", "vertix.internal"), "identity base domain")
	fs.StringVar(&o.Provider, "provider", env("PROVIDER", agentid.DefaultProvider), "Athenz instance provider")
	fs.StringVar(&o.BundleURL, "bundle-url", env("BUNDLE_URL", ""), "tenant SPIFFE bundle URL (writes ca.pem); empty: skip")
	fs.StringVar(&o.Out, "out", env("OUT_DIR", "/run/identity"), "memory-backed output directory")
	fs.StringVar(&o.BootID, "boot-id", env("BOOT_ID", ""), "boot id the instance id is derived from (default: the OS boot id)")
	fs.IntVar(&o.FileGID, "file-gid", envInt("FILE_GID", -1), "group id for cert.pem/key.pem (e.g. the otel group); -1: unchanged")
	fs.DurationVar(&o.BootstrapTimeout, "bootstrap-timeout", envDur("BOOTSTRAP_TIMEOUT", 5*time.Minute), "how long to retry the first registration")
	fs.IntVar(&o.ExpiryMinutes, "cert-expiry-minutes", envInt("CERT_EXPIRY_MINUTES", 0), "requested certificate lifetime in minutes (0: server default; e.g. 15 for rotation tests)")
	fs.DurationVar(&o.RefreshBefore, "refresh-before", envDur("REFRESH_BEFORE", 0), "refresh this long before expiry (0: a third of the lifetime)")
	fs.DurationVar(&o.ReregisterAfter, "reregister-after", envDur("REREGISTER_AFTER", 0), "register again when refreshes keep failing this long (0: only on expiry or ZTS 403/404)")
	fs.DurationVar(&o.ReloadInterval, "reload-interval", envDur("RELOAD_INTERVAL", 30*time.Second), "how often to check the device cert/key and ZTS CA files for changes")
	fs.DurationVar(&o.BundleInterval, "bundle-interval", envDur("BUNDLE_INTERVAL", 10*time.Minute), "how often to refresh ca.pem from --bundle-url")
	fs.StringVar(&o.WorkloadAPISocket, "workload-api-socket", env("WORKLOAD_API_SOCKET", ""), "serve the SPIFFE Workload API on this Unix socket; empty: files only")
	fs.StringVar(&allowUIDs, "workload-api-allow-uids", envIDs("WORKLOAD_API_ALLOW_UIDS"), "comma-separated uids allowed to call the Workload API")
	fs.StringVar(&allowGIDs, "workload-api-allow-gids", envIDs("WORKLOAD_API_ALLOW_GIDS"), "comma-separated gids allowed to call the Workload API")
	fs.StringVar(&o.JWTSVIDURL, "jwt-svid-url", env("JWT_SVID_URL", ""), "STS JWT-SVID endpoint for FetchJWTSVID; empty: Unimplemented")
	fs.StringVar(&o.X509SVIDURL, "x509-svid-url", env("X509_SVID_URL", ""), "STS X509-SVID endpoint (dual-cert: svid.pem and the Workload API SVID); empty: none")
	if err := fs.Parse(args); err != nil {
		return nil, err
	}
	var err error
	if o.WorkloadAPIAllow.UIDs, err = parseIDs(allowUIDs); err != nil {
		errs = append(errs, fmt.Errorf("--workload-api-allow-uids: %w", err))
	}
	if o.WorkloadAPIAllow.GIDs, err = parseIDs(allowGIDs); err != nil {
		errs = append(errs, fmt.Errorf("--workload-api-allow-gids: %w", err))
	}
	if o.WorkloadAPISocket != "" && o.WorkloadAPIAllow.Empty() {
		errs = append(errs, errors.New("--workload-api-socket needs --workload-api-allow-uids or --workload-api-allow-gids"))
	}
	if o.WorkloadAPISocket == "" && (!o.WorkloadAPIAllow.Empty() || o.JWTSVIDURL != "") {
		errs = append(errs, errors.New("--workload-api-allow-*/--jwt-svid-url need --workload-api-socket"))
	}
	if o.JWTSVIDURL != "" && !strings.HasPrefix(o.JWTSVIDURL, "https://") {
		errs = append(errs, errors.New("--jwt-svid-url must be https://"))
	}
	if o.X509SVIDURL != "" && !strings.HasPrefix(o.X509SVIDURL, "https://") {
		errs = append(errs, errors.New("--x509-svid-url must be https://"))
	}
	if o.AllowNonMemoryOut, err = strconv.ParseBool(allowNonMem); err != nil {
		errs = append(errs, errors.New("--allow-non-memory-out / ALLOW_NON_MEMORY_OUT must be a boolean"))
	}
	o.KeyFiles = o.WorkloadAPISocket == ""
	if keyFiles != "" {
		if o.KeyFiles, err = strconv.ParseBool(keyFiles); err != nil {
			errs = append(errs, errors.New("--key-files / KEY_FILES must be a boolean"))
		}
	}
	if !o.KeyFiles && o.WorkloadAPISocket == "" {
		errs = append(errs, errors.New("--key-files=false needs --workload-api-socket (the identity would be delivered nowhere)"))
	}
	o.Device.KeyFile = o.DeviceKey
	// FAB-ID-002: hardware device key by default; a file key only with the explicit dev escape.
	if src, hw, perr := keys.ResolveDevicePolicy(keys.DevicePolicyInput{Source: o.Device.Source, RequireHardware: requireHW,
		AllowFile: allowFileKey, Environment: o.Namespace, AppEnv: strings.TrimSpace(getenv("APP_ENV"))}); perr != nil {
		errs = append(errs, perr)
	} else {
		o.Device.Source, o.Device.RequireHardware = src, hw
	}
	if o.Device.Source == keys.SourceTPM {
		h, err := strconv.ParseUint(strings.TrimPrefix(strings.ToLower(tpmHandle), "0x"), 16, 32)
		if err != nil {
			errs = append(errs, errors.New("--tpm-handle / TPM_HANDLE must be a hex persistent handle (e.g. 0x81000002) with DEVICE_KEY_SOURCE=tpm "+
				"(the default; development file keys need ALLOW_FILE_DEVICE_KEY=true, NAMESPACE=dev and APP_ENV=dev)"))
		}
		o.Device.TPMHandle = uint32(h)
	}
	if fs.NArg() > 0 {
		errs = append(errs, fmt.Errorf("unexpected arguments %v", fs.Args()))
	}
	if o.ZTSURL == "" || o.Tenant == "" || o.Machine == "" || o.Namespace == "" {
		errs = append(errs, errors.New("--zts-url, --tenant, --machine and --namespace are required"))
	}
	if o.ZTSURL != "" && !strings.HasPrefix(o.ZTSURL, "https://") {
		errs = append(errs, errors.New("--zts-url must be https://"))
	}
	if o.BundleURL != "" && !strings.HasPrefix(o.BundleURL, "https://") {
		errs = append(errs, errors.New("--bundle-url must be https://"))
	}
	if o.FileGID < -1 {
		errs = append(errs, errors.New("--file-gid must be -1 or a group id"))
	}
	if o.BootstrapTimeout <= 0 || o.ReloadInterval <= 0 || o.BundleInterval <= 0 {
		errs = append(errs, errors.New("--bootstrap-timeout, --reload-interval and --bundle-interval must be positive"))
	}
	if o.ExpiryMinutes < 0 || o.RefreshBefore < 0 || o.ReregisterAfter < 0 {
		errs = append(errs, errors.New("--cert-expiry-minutes, --refresh-before and --reregister-after must not be negative"))
	}
	if len(errs) > 0 {
		return nil, errors.Join(errs...)
	}
	return o, nil
}

// parseIDs parses a comma-separated list of non-negative uids/gids.
func parseIDs(s string) ([]int, error) {
	var out []int
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f == "" {
			continue
		}
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return nil, fmt.Errorf("%q is not a uid/gid", f)
		}
		out = append(out, n)
	}
	return out, nil
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	o, err := parseOptions(os.Args[1:], os.Getenv)
	if err != nil {
		log.Error("identity-agent: configuration", "error", err)
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if err := run(ctx, log, o); err != nil {
		log.Error("identity-agent: fatal", "error", err)
		os.Exit(1)
	}
}

func loadPool(path string) (*x509.CertPool, error) {
	pemCA, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(pemCA) {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return roots, nil
}

// revokedMarker is written into <out> when ZTS refuses to refresh a still-valid certificate (the instance
// was revoked). While it exists the agent refuses to start, so a container restart cannot silently
// re-register the revoked instance. An operator removes it (or the pod/tmpfs is recreated).
const revokedMarker = "revoked"

func run(ctx context.Context, log *slog.Logger, o *options) error {
	if b, err := os.ReadFile(filepath.Join(o.Out, revokedMarker)); err == nil {
		return fmt.Errorf("instance was revoked (%s: %s); not registering again until an operator removes the marker",
			filepath.Join(o.Out, revokedMarker), strings.TrimSpace(string(b)))
	}
	chain, err := keys.LoadCertChain(o.DeviceCert)
	if err != nil {
		return err
	}
	dev, err := keys.OpenDevice(o.Device, chain, log)
	if err != nil {
		return err
	}
	defer func() { _ = dev.Close() }()
	key := dev.Signer
	out := keys.FileOutput{Dir: o.Out, GID: o.FileGID, AllowNonMemory: o.AllowNonMemoryOut, Logger: log}
	// writeKeys runs the memory-backing check before every key-file write; with --key-files off it writes nothing.
	writeKeys := func(w func() error) error {
		if !o.KeyFiles {
			return nil
		}
		if err := out.Check(); err != nil {
			return err
		}
		return w()
	}
	pool, err := loadPool(o.ZTSCA)
	if err != nil {
		return err
	}
	var roots atomic.Pointer[x509.CertPool]
	roots.Store(pool)
	if err := os.MkdirAll(o.Out, 0o750); err != nil {
		return err
	}

	var src *workloadapi.Source // nil: no Workload API
	if o.WorkloadAPISocket != "" {
		src = workloadapi.NewSource()
	}
	var id *agentid.Identity
	var svids *agentid.SVIDSource // nil: no X509-SVID (the Workload API serves the Athenz certificate)
	var svidMu sync.Mutex         // orders SVID file/Workload API updates against the kill switch
	killed := false
	publish := func() { // the Athenz certificate, when it is what the Workload API serves
		if src == nil || svids != nil {
			return
		}
		cert, err := id.Certificate()
		if err == nil {
			err = publishSVID(src, cert)
		}
		if err != nil {
			log.Error("identity-agent: publish SVID to the Workload API", "error", err)
		}
	}
	onSVID := func(sv *agentid.SVID) {
		svidMu.Lock()
		defer svidMu.Unlock()
		if sv == nil || killed {
			if src != nil {
				src.ClearX509SVID()
			}
			if err := agentid.RemoveSVIDFiles(o.Out); err != nil {
				log.Warn("identity-agent: remove X509-SVID files", "error", err)
			}
			return
		}
		if err := writeKeys(func() error { return agentid.WriteSVIDFiles(o.Out, sv, o.FileGID) }); err != nil {
			log.Error("identity-agent: write X509-SVID files", "error", err)
		}
		if src != nil {
			if err := src.SetX509SVID(sv.Chain, sv.Key); err != nil {
				log.Error("identity-agent: publish X509-SVID to the Workload API", "error", err)
			}
		}
	}
	write := func() {
		if err := writeKeys(func() error { return id.WriteFiles(o.Out, o.FileGID) }); err != nil {
			log.Error("identity-agent: write certificate files", "error", err)
		}
		publish()
		if svids != nil {
			svids.Rotated() // a new SVID, bound to the new Athenz certificate
		}
	}
	bctx, cancel := context.WithTimeout(ctx, o.BootstrapTimeout)
	defer cancel()
	id, err = agentid.Bootstrap(bctx, agentid.Config{ZTSURL: o.ZTSURL, RootCAs: pool, DeviceChain: chain, DeviceKey: key,
		Tenant: o.Tenant, Service: o.Service, Machine: o.Machine, Namespace: o.Namespace, BaseDomain: o.Base, Provider: o.Provider,
		BootID: o.BootID, Logger: log, BootstrapRetryFor: o.BootstrapTimeout, OnRefresh: func(*x509.Certificate) { write() },
		ExpiryMinutes: o.ExpiryMinutes, RefreshBefore: o.RefreshBefore, ReregisterAfter: o.ReregisterAfter})
	if err != nil {
		return fmt.Errorf("no first certificate: %w", err)
	}
	if err := writeKeys(func() error { return id.WriteFiles(o.Out, o.FileGID) }); err != nil {
		return err
	}
	caPath := filepath.Join(o.Out, "ca.pem")
	var tb *tenantBundle
	if o.BundleURL != "" {
		if tb, err = writeBundle(ctx, o.BundleURL, pool, caPath); err != nil {
			return fmt.Errorf("tenant bundle: %w", err)
		}
	}
	if (src != nil || o.X509SVIDURL != "") && tb == nil { // no tenant bundle URL: trust the CA chain ZTS returned
		signers := parsePEMCerts([]byte(id.SignerChainPEM()))
		if len(signers) == 0 {
			return errors.New("workload API / X509-SVID: no --bundle-url and ZTS returned no signer chain")
		}
		tb = &tenantBundle{X509: signers}
	}
	if o.X509SVIDURL != "" {
		if err := writeX509BundlePEM(filepath.Join(o.Out, bundleFile), tb.X509); err != nil {
			return err
		}
		if svids, err = agentid.NewSVIDSource(id, agentid.SVIDConfig{URL: o.X509SVIDURL, RootCAs: roots.Load, Logger: log,
			RefreshBefore: o.RefreshBefore, OnUpdate: onSVID}); err != nil {
			return err
		}
		// The first SVID is not a start condition (the Athenz identity is): Run keeps retrying.
		if sv, err := svids.Fetch(bctx); err != nil {
			log.Warn("identity-agent: first X509-SVID not obtained yet; retrying in the background", "error", err)
		} else {
			log.Info("identity-agent: X509-SVID issued", "spiffe", id.SPIFFEID(), "not_after", sv.NotAfter())
		}
	}
	var serveDone chan error
	srvCtx, stopServer := context.WithCancel(ctx)
	defer stopServer()
	if src != nil {
		publish()
		publishBundle(src, tb, log)
		srv, err := workloadapi.New(workloadapi.Config{Source: src, Allow: o.WorkloadAPIAllow, Logger: log,
			JWTMinter: jwtMinter(o.JWTSVIDURL, id, roots.Load)})
		if err != nil {
			return err
		}
		ln, err := workloadapi.Listen(o.WorkloadAPISocket)
		if err != nil {
			return fmt.Errorf("workload API socket: %w", err)
		}
		serveDone = make(chan error, 1)
		go func() { serveDone <- srv.Serve(srvCtx, ln) }()
		log.Info("identity-agent: Workload API serving", "socket", o.WorkloadAPISocket,
			"allow_uids", o.WorkloadAPIAllow.UIDs, "allow_gids", o.WorkloadAPIAllow.GIDs, "jwt_svid", o.JWTSVIDURL != "",
			"x509_svid", map[bool]string{true: "dual-cert X509-SVID", false: "ADR-003 Athenz certificate"}[svids != nil])
	}
	stopWorkloadAPI := func() {
		stopServer()
		if serveDone != nil {
			if err := <-serveDone; err != nil {
				log.Warn("identity-agent: Workload API server", "error", err)
			}
			serveDone = nil
		}
	}
	defer stopWorkloadAPI()
	if err := os.WriteFile(filepath.Join(o.Out, "ready"), []byte(time.Now().UTC().Format(time.RFC3339)+"\n"), 0o644); err != nil {
		return err
	}
	log.Info("identity-agent: ready", "principal", id.Principal(), "instance", id.InstanceID(), "spiffe", id.SPIFFEID(),
		"not_after", id.NotAfter(), "out", o.Out)

	if o.BundleURL != "" {
		go func() { // keep ca.pem current (CA rotation)
			t := time.NewTicker(o.BundleInterval)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					tb, err := writeBundle(ctx, o.BundleURL, roots.Load(), caPath)
					if err != nil {
						log.Warn("identity-agent: tenant bundle refresh failed", "error", err)
						continue
					}
					if src != nil {
						publishBundle(src, tb, log)
					}
					if svids != nil {
						if err := writeX509BundlePEM(filepath.Join(o.Out, bundleFile), tb.X509); err != nil {
							log.Warn("identity-agent: bundle.pem refresh failed", "error", err)
						}
					}
				}
			}
		}()
	}
	keyPath := o.DeviceKey
	var hwKey crypto.Signer
	if dev.Source != keys.SourceFile { // a TPM/PKCS#11 key does not change on disk: reload the chain only
		keyPath, hwKey = "", dev.Signer
	}
	rl := newReloader(o.DeviceCert, keyPath, o.ZTSCA, id, func(p *x509.CertPool) { roots.Store(p) }, log)
	rl.hwKey = hwKey
	if !o.Device.RequireHardware { // the dev file-key escape (keys.ResolveDevicePolicy)
		rl.keyPolicy = agentid.DeviceKeyAllowSoftware
	}
	go func() {
		t := time.NewTicker(o.ReloadInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				rl.check()
			}
		}
	}()
	if svids != nil {
		go svids.Run(ctx) // returns on revocation or ctx; never writes after the kill switch (killed)
	}
	id.Run(ctx) // refreshes until SIGTERM or revocation; OnRefresh rewrites the files
	if rev := id.Revoked(); rev != nil {
		// Kill switch: stop serving the revoked credentials (Athenz certificate and X509-SVID) and fail loudly
		// (non-zero exit, marker file).
		svidMu.Lock()
		killed = true
		svidMu.Unlock()
		if svids != nil {
			svids.Drop()
			svids.Rotated() // wake Run: it sees the revocation and returns
		}
		stopWorkloadAPI()
		for _, n := range []string{"ready", "cert.pem", "key.pem", agentid.SVIDFile, agentid.SVIDKeyFile} {
			_ = os.Remove(filepath.Join(o.Out, n))
		}
		_ = agentid.WriteFileAtomic(filepath.Join(o.Out, revokedMarker),
			[]byte(time.Now().UTC().Format(time.RFC3339)+" instance "+id.InstanceID()+" revoked: "+rev.Error()+"\n"), -1)
		return fmt.Errorf("instance %s revoked: %w", id.InstanceID(), rev)
	}
	log.Info("identity-agent: stopping")
	return nil
}

// deviceTarget is what the reloader updates (an *agentid.Identity).
type deviceTarget interface {
	SetDevice([]*x509.Certificate, crypto.Signer) error
	SetRootCAs(*x509.CertPool)
}

type fileStamp struct {
	mod  time.Time
	size int64
}

func stamp(path string) fileStamp {
	st, err := os.Stat(path) // follows symlinks: a Kubernetes Secret update swaps ..data
	if err != nil {
		return fileStamp{}
	}
	return fileStamp{st.ModTime(), st.Size()}
}

// reloader re-reads the device certificate/key and the ZTS CA bundle when they change on disk (a renewed
// device certificate, a rotated platform CA). An unreadable or inconsistent new file is logged and the
// previous material stays in use; it is retried on the next change.
type reloader struct {
	cert, key, ca string
	target        deviceTarget
	onRoots       func(*x509.CertPool)
	log           *slog.Logger
	dev           [2]fileStamp
	caLast        fileStamp
	hwKey         crypto.Signer // non-nil: the device key is in hardware; only the chain is re-read
	// keyPolicy lets agentid.LoadDevice re-read a PEM device key: DeviceKeyAllowSoftware only for the dev
	// file-key escape (keys.ResolveDevicePolicy left RequireHardware false); "" refuses it (FAB-ID-002).
	keyPolicy agentid.DeviceKeyPolicy
}

func newReloader(cert, key, ca string, t deviceTarget, onRoots func(*x509.CertPool), log *slog.Logger) *reloader {
	return &reloader{cert: cert, key: key, ca: ca, target: t, onRoots: onRoots, log: log,
		dev: [2]fileStamp{stamp(cert), stamp(key)}, caLast: stamp(ca)}
}

// check reloads what changed; it reports whether the device and the CA were reloaded.
func (r *reloader) check() (device, ca bool) {
	if cur := [2]fileStamp{stamp(r.cert), stamp(r.key)}; cur != r.dev {
		var chain []*x509.Certificate
		var key crypto.Signer
		var err error
		if r.hwKey != nil {
			if chain, err = keys.LoadCertChain(r.cert); err == nil {
				key, err = r.hwKey, keys.MatchCertificate(chain[0], r.hwKey)
			}
		} else {
			chain, key, err = agentid.LoadDevice(r.cert, r.key, r.keyPolicy)
		}
		if err == nil {
			err = r.target.SetDevice(chain, key)
		}
		if err != nil {
			r.log.Warn("identity-agent: device certificate changed but cannot be used; keeping the previous one", "error", err)
		} else {
			r.dev, device = cur, true
			r.log.Info("identity-agent: device certificate reloaded", "not_after", chain[0].NotAfter)
		}
	}
	if cur := stamp(r.ca); cur != r.caLast {
		pool, err := loadPool(r.ca)
		if err != nil {
			r.log.Warn("identity-agent: ZTS CA bundle changed but cannot be used; keeping the previous one", "error", err)
		} else {
			r.target.SetRootCAs(pool)
			if r.onRoots != nil {
				r.onRoots(pool)
			}
			r.caLast, ca = cur, true
			r.log.Info("identity-agent: ZTS CA bundle reloaded")
		}
	}
	return device, ca
}

// tenantBundle is the tenant's SPIFFE bundle: X.509 authorities (x509-svid keys) and JWT authorities
// (jwt-svid keys).
type tenantBundle struct {
	X509 []*x509.Certificate
	JWT  jose.JSONWebKeySet
}

// writeBundle fetches the tenant's SPIFFE bundle (JWKS) and writes its x509 authorities as PEM, atomically
// (temp file + rename); on any error the previous ca.pem is left untouched.
func writeBundle(ctx context.Context, u string, roots *x509.CertPool, path string) (*tenantBundle, error) {
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	c := &http.Client{Timeout: 15 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}
	resp, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var doc struct {
		Keys []jose.JSONWebKey `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	tb := &tenantBundle{}
	var pemOut []byte
	for _, k := range doc.Keys {
		switch {
		case k.Use == "x509-svid" && len(k.Certificates) == 1:
			pemOut = append(pemOut, pemCert(k.Certificates[0])...)
			tb.X509 = append(tb.X509, k.Certificates[0])
		case k.Use == "jwt-svid" && k.KeyID != "" && k.IsPublic():
			tb.JWT.Keys = append(tb.JWT.Keys, k)
		}
	}
	if len(pemOut) == 0 {
		return nil, errors.New("bundle has no x509-svid authorities")
	}
	return tb, agentid.WriteFileAtomic(path, pemOut, -1)
}

// bundleFile holds the trust domain's X.509 authorities next to svid.pem (dual-cert file output).
const bundleFile = "bundle.pem"

func writeX509BundlePEM(path string, certs []*x509.Certificate) error {
	if len(certs) == 0 {
		return errors.New("no X.509 authorities for bundle.pem")
	}
	var out []byte
	for _, c := range certs {
		out = append(out, pemCert(c)...)
	}
	return agentid.WriteFileAtomic(path, out, -1)
}

// publishSVID publishes the agent's current certificate (chain + key) to the Workload API.
func publishSVID(src *workloadapi.Source, cert *tls.Certificate) error {
	key, ok := cert.PrivateKey.(crypto.Signer)
	if !ok {
		return fmt.Errorf("private key %T is not a crypto.Signer", cert.PrivateKey)
	}
	chain := make([]*x509.Certificate, 0, len(cert.Certificate))
	for _, der := range cert.Certificate {
		c, err := x509.ParseCertificate(der)
		if err != nil {
			return err
		}
		chain = append(chain, c)
	}
	return src.SetX509SVID(chain, key)
}

func publishBundle(src *workloadapi.Source, tb *tenantBundle, log *slog.Logger) {
	if err := src.SetX509Bundle(tb.X509); err != nil {
		log.Error("identity-agent: publish X.509 bundle to the Workload API", "error", err)
	}
	if len(tb.JWT.Keys) > 0 {
		if err := src.SetJWTBundle(tb.JWT); err != nil {
			log.Error("identity-agent: publish JWT bundle to the Workload API", "error", err)
		}
	}
}

// jwtMinter returns the STS JWT-SVID client, or nil (FetchJWTSVID answers Unimplemented).
func jwtMinter(u string, id *agentid.Identity, roots func() *x509.CertPool) workloadapi.JWTMinter {
	if u == "" {
		return nil
	}
	return &workloadapi.HTTPMinter{URL: u, GetClientCertificate: id.GetClientCertificate, RootCAs: roots}
}

func parsePEMCerts(b []byte) []*x509.Certificate {
	var out []*x509.Certificate
	for {
		var blk *pem.Block
		blk, b = pem.Decode(b)
		if blk == nil {
			return out
		}
		if blk.Type != "CERTIFICATE" {
			continue
		}
		if c, err := x509.ParseCertificate(blk.Bytes); err == nil {
			out = append(out, c)
		}
	}
}

func pemCert(c *x509.Certificate) []byte {
	return pemEncode("CERTIFICATE", c.Raw)
}
