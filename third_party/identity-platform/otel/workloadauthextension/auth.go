package workloadauthextension

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"go.opentelemetry.io/collector/client"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension/extensionauth"
	"go.uber.org/zap"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/peer"
	"google.golang.org/grpc/status"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/adapterconfig"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/caep"
	"github.com/vertix/identity-platform/identity/keys"
	"github.com/vertix/identity-platform/identity/oidc"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"
	"github.com/vertix/identity-platform/identity/revocation"
	"github.com/vertix/identity-platform/identity/verify"
)

type workloadAuth struct {
	cfg *Config
	log *zap.Logger

	tp      adapter.CertTokenProvider // client: athenz or oidc (adapterconfig)
	certs   *certTracker
	signKey *keys.Device // client, oidc private_key_jwt: the TPM signing key

	ver    adapter.Verifier // server: provider mux (athenz, oidc, spiffe-jwt)
	dyn    *registry.Dynamic
	reg    registry.Source // server: the trust registry (canonical tenant ids for deny-cache tenant entries)
	cancel context.CancelFunc
	done   chan struct{}

	deny       denySource            // server with caep: the deny cache (or the interim SSF receiver's denylist)
	denyCache  *caep.DenyCacheSource // the deny cache when configured (readiness)
	health     *http.Server          // caep.deny_cache.health_endpoint
	healthDone chan struct{}
	healthAddr string // the bound address (port 0 resolved)
	recv       *caep.Receiver
	caepCancel context.CancelFunc
	caepDone   chan struct{}
}

// providerCaps are the registry providers the gateway can verify.
var providerCaps = registry.ProviderCapabilities{athenz.ProviderName: athenz.Capabilities,
	oidc.ProviderName: oidc.Capabilities, oidc.JWTSVIDProviderName: oidc.JWTSVIDCapabilities}

func newAuth(cfg *Config, log *zap.Logger) (*workloadAuth, error) {
	return &workloadAuth{cfg: cfg, log: log}, nil
}

func loadPool(path string) (*x509.CertPool, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	if !p.AppendCertsFromPEM(b) {
		return nil, fmt.Errorf("%s: no certificates", path)
	}
	return p, nil
}

// startClient builds the configured token provider (identity adapterconfig: athenz or oidc). For oidc this
// runs discovery, so a server that cannot meet the configuration or a required capability fails Start.
func (a *workloadAuth) startClient(ctx context.Context) error {
	caFile := a.cfg.ZTSCA
	if a.cfg.Provider == adapterconfig.ProviderOIDC {
		caFile = a.cfg.OIDC.CAFile
	}
	roots, err := loadPool(caFile)
	if err != nil {
		return err
	}
	a.certs = newCertTracker(athenz.FileCertificate(a.cfg.CertFile, a.cfg.KeyFile), a.cfg.PreviousCertWindow, time.Now)
	rt := adapterconfig.Runtime{RootCAs: roots,
		Certificate: func() (*tls.Certificate, error) { c, _, err := a.certs.get(); return c, err }}
	if a.cfg.Provider == adapterconfig.ProviderOIDC && a.cfg.OIDC.AuthMethod == "private_key_jwt" {
		sk := a.cfg.OIDC.SigningKey
		dev, err := keys.OpenDevice(keys.DeviceConfig{Source: keys.SourceTPM, RequireHardware: true, TPMPath: sk.TPMPath,
			TPMHandle: sk.TPMHandle}, nil, slog.New(zapslogHandler{a.log}))
		if err != nil {
			return fmt.Errorf("workloadauth client: private_key_jwt signing key: %w", err)
		}
		a.signKey, rt.Signer = dev, dev.Signer
	}
	if ctx == nil {
		ctx = context.Background()
	}
	bctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	tp, err := adapterconfig.BuildTokenProvider(bctx, a.cfg.tokenProvider(), rt)
	if err != nil {
		return err
	}
	ctp, ok := tp.(adapter.CertTokenProvider)
	if !ok {
		return fmt.Errorf("workloadauth client: provider %q cannot bind tokens to the client certificate", a.cfg.Provider)
	}
	a.tp = ctp
	c := tp.Capabilities()
	a.log.Info("workloadauth: client token provider", zap.String("provider", a.cfg.tokenProvider().Provider),
		zap.Bool("mtls_client_auth", c.MTLSClientAuth), zap.Bool("cert_bound_tokens", c.CertBoundTokens))
	return nil
}

func (a *workloadAuth) Start(ctx context.Context, _ component.Host) error {
	if a.cfg.isClient() {
		if err := a.startClient(ctx); err != nil {
			return err
		}
	}
	if a.cfg.isServer() {
		if err := a.startServer(); err != nil {
			return err
		}
	}
	return nil
}

func tlsClient(roots *x509.CertPool, cert func() (*tls.Certificate, error)) *http.Client {
	tc := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tc.GetClientCertificate = func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert() }
	}
	return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}
}

func (a *workloadAuth) startServer() error {
	roots, err := loadPool(a.cfg.JWKSCA)
	if err != nil {
		return err
	}
	hc := tlsClient(roots, nil)
	var src registry.Source
	if a.cfg.RegistryFile != "" {
		reg, err := registry.LoadFile(a.cfg.RegistryFile, providerCaps)
		if err != nil {
			return err
		}
		src = reg
	} else {
		if a.dyn, err = a.dynamicRegistry(roots); err != nil {
			return err
		}
		src = a.dyn
		// The first load is synchronous so the log shows the trusted tenants; a failure is not fatal:
		// unknown tenants fail closed and the reload loop retries every retry_interval.
		if err := a.dyn.Reload(context.Background()); err != nil {
			a.log.Warn("workloadauth: initial trust registry load incomplete; affected tenants are refused until it succeeds", zap.Error(err))
		}
		ctx, cancel := context.WithCancel(context.Background())
		a.cancel, a.done = cancel, make(chan struct{})
		go func() { defer close(a.done); a.dyn.Run(ctx) }()
	}
	a.reg = src
	// One revocation policy (and checker cache) for every verifier that accepts client certificates, so
	// a revoked certificate is refused whether it comes with a ZTS, OIDC or JWT-SVID token.
	rev := a.revocation()
	av, err := athenz.NewVerifier(athenz.VerifierConfig{RegistrySource: src, HTTPClient: hc, Revocation: rev})
	if err != nil {
		return err
	}
	ov, err := oidc.New(oidc.Config{RegistrySource: src, HTTPClient: hc, Revocation: rev})
	if err != nil {
		return err
	}
	a.ver, err = verify.NewMux(src, map[string]adapter.Verifier{athenz.ProviderName: av, oidc.ProviderName: ov, oidc.JWTSVIDProviderName: ov}, nil)
	if err != nil {
		return err
	}
	if a.cfg.CAEP.DenyCache.enabled() {
		return a.startDenyCache(roots)
	}
	if a.cfg.CAEP.enabled() {
		return a.startCAEP(roots)
	}
	// SR-C134-1: a server without caep.deny_cache enforces no PEP revocation signals at all (only OCSP/CRL per
	// revocation.mode and certificate expiry); say so loudly once.
	a.log.Warn("workloadauth: no PEP deny-cache revocation: caep.deny_cache is not configured, so CAEP revocations " +
		"(session, device, instance, certificate) are not enforced here; only revocation.mode OCSP/CRL and credential expiry apply")
	return nil
}

// denySource is the revocation state the gateway enforces.
type denySource interface {
	Denied(caep.Credential) (string, bool)
}

// denyCacheFirstLoadTimeout bounds the synchronous first deny cache load at Start (a variable for tests).
var denyCacheFirstLoadTimeout = 10 * time.Second

// denyCacheClient is the deny cache's HTTPS client: roots verify the server, cert is the gateway's client
// certificate, redirects are never followed (SR-Z33-4). With serverSPIFFEID (SR-Z33-2) the server is pinned:
// its leaf certificate must carry exactly one URI SAN, equal to serverSPIFFEID, and be issued DIRECTLY by one
// of the roots (no intermediate), on top of the usual chain and hostname verification.
func denyCacheClient(roots *x509.CertPool, cert func() (*tls.Certificate, error), serverSPIFFEID string) *http.Client {
	c := tlsClient(roots, cert)
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	if serverSPIFFEID != "" {
		tc := c.Transport.(*http.Transport).TLSClientConfig
		tc.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("workloadauth deny cache: server presented no certificate")
			}
			leaf := cs.PeerCertificates[0]
			if len(leaf.URIs) != 1 || leaf.URIs[0].String() != serverSPIFFEID {
				ids := make([]string, 0, len(leaf.URIs))
				for _, u := range leaf.URIs {
					ids = append(ids, u.String())
				}
				return fmt.Errorf("workloadauth deny cache: server URI SANs %v, want exactly %s", ids, serverSPIFFEID)
			}
			if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}}); err != nil {
				return fmt.Errorf("workloadauth deny cache: server certificate is not issued directly by a ca_file anchor: %w", err)
			}
			return nil
		}
	}
	return c
}

// ageSeconds formats the age of t for a gauge ("-1" when t is zero).
func ageSeconds(t time.Time) string {
	if t.IsZero() {
		return "-1"
	}
	return strconv.FormatFloat(time.Since(t).Seconds(), 'f', 3, 64)
}

// startDenyCache pulls the entitlement-written deny cache (the PEP cache; the gateway is never an SSF
// receiver), by polling (mode poll) or long-polling entitlement (mode longpoll, Z33: a revocation lands within
// ~1 s). A first load failure is not fatal: the source retries (every refresh_interval, or with the long-poll
// backoff of at most 1 s), and until a load
// succeeds (or while the last one is older than max_stale) every authenticated caller is answered gRPC
// UNAVAILABLE and Ready is false (C134: fail closed). A health_endpoint that cannot be bound fails Start.
func (a *workloadAuth) startDenyCache(jwksRoots *x509.CertPool) error {
	dc := a.cfg.CAEP.DenyCache
	src := &caep.DenyCacheSource{File: dc.File, URL: dc.URL, Interval: dc.RefreshInterval, MaxStale: dc.MaxStale,
		LongPoll: dc.longPoll(), CheckContentAge: dc.RequireHeartbeat,
		// §9 document version 3 (Z10b): request tenant entries (?v=3; versions 1, 2 and 3 accepted) and
		// enforce them against the authenticated tenant
		TenantEntries: true,
		Logger:        slog.New(zapslogHandler{a.log})}
	if dc.URL != "" {
		roots := jwksRoots
		if dc.CAFile != "" {
			var err error
			if roots, err = loadPool(dc.CAFile); err != nil {
				return err
			}
		}
		var cert func() (*tls.Certificate, error)
		if dc.CertFile != "" {
			cert = athenz.FileCertificate(dc.CertFile, dc.KeyFile)
		}
		src.Client = denyCacheClient(roots, cert, dc.ServerSPIFFEID)
	}
	if dc.HealthEndpoint != "" {
		if err := a.startHealth(dc.HealthEndpoint, src); err != nil {
			return err
		}
	}
	// the first load is bounded (a long-poll request may otherwise take its full 40 s timeout at Start)
	firstCtx, firstCancel := context.WithTimeout(context.Background(), denyCacheFirstLoadTimeout)
	err := src.Load(firstCtx)
	firstCancel()
	if err != nil {
		a.log.Error("workloadauth: deny cache not loaded yet; answering every caller UNAVAILABLE and not ready until it loads; retrying",
			zap.Error(err))
	}
	a.deny, a.denyCache = src, src
	ctx, cancel := context.WithCancel(context.Background())
	a.caepCancel, a.caepDone = cancel, make(chan struct{})
	go func() { defer close(a.caepDone); src.Run(ctx) }()
	mode := dc.Mode
	if mode == "" {
		mode = DenyCacheModePoll
	}
	a.log.Info("workloadauth: deny cache source started", zap.String("file", dc.File), zap.String("url", dc.URL),
		zap.String("mode", mode))
	return nil
}

// Ready reports whether the server can enforce revocations: with caep.deny_cache, the cache is loaded and not
// older than max_stale (caep.DenyCacheSource.Ready). Without a deny cache it is always true.
func (a *workloadAuth) Ready() bool {
	return a.denyCache == nil || a.denyCache.Ready()
}

// startHealth serves the deny cache readiness on addr: GET /readyz (and /) answers 200 when the cache is loaded
// and fresh, 503 otherwise, with {"ready","loaded","stale"}.
func (a *workloadAuth) startHealth(addr string, src *caep.DenyCacheSource) error {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("workloadauth caep.deny_cache.health_endpoint: %w", err)
	}
	h := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		loaded, stale := src.Loaded(), src.Stale()
		ready := loaded && !stale
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		if !ready {
			w.WriteHeader(http.StatusServiceUnavailable)
		}
		_, _ = fmt.Fprintf(w, `{"ready":%t,"loaded":%t,"stale":%t}`+"\n", ready, loaded, stale)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/metrics", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		st := src.Stats()
		ready := 0
		if src.Ready() {
			ready = 1
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		w.Header().Set("Cache-Control", "no-store")
		_, _ = fmt.Fprintf(w, "# HELP workloadauth_deny_cache_ready 1 when the deny cache is loaded and fresh.\n"+
			"# TYPE workloadauth_deny_cache_ready gauge\nworkloadauth_deny_cache_ready %d\n"+
			"# HELP workloadauth_deny_cache_incarnation_changes_total Writer incarnation changes accepted (entitlement restored its state).\n"+
			"# TYPE workloadauth_deny_cache_incarnation_changes_total counter\nworkloadauth_deny_cache_incarnation_changes_total %d\n"+
			"# HELP workloadauth_deny_cache_rollbacks_rejected_total Documents or 304s rejected for going backwards.\n"+
			"# TYPE workloadauth_deny_cache_rollbacks_rejected_total counter\nworkloadauth_deny_cache_rollbacks_rejected_total %d\n"+
			"# HELP workloadauth_deny_cache_hotloop_pauses_total Long-polls delayed by the 250 ms minimum gap after a response that did not advance.\n"+
			"# TYPE workloadauth_deny_cache_hotloop_pauses_total counter\nworkloadauth_deny_cache_hotloop_pauses_total %d\n"+
			"# HELP workloadauth_deny_cache_contract_violations_total Server answers that broke the long-poll contract (200 at the held version).\n"+
			"# TYPE workloadauth_deny_cache_contract_violations_total counter\nworkloadauth_deny_cache_contract_violations_total %d\n"+
			"# HELP workloadauth_deny_cache_last_success_age_seconds Seconds since the last successful load (-1: never).\n"+
			"# TYPE workloadauth_deny_cache_last_success_age_seconds gauge\nworkloadauth_deny_cache_last_success_age_seconds %s\n"+
			"# HELP workloadauth_deny_cache_seconds_since_version_change Long-poll: seconds since the (incarnation, version) last advanced (-1: never).\n"+
			"# TYPE workloadauth_deny_cache_seconds_since_version_change gauge\nworkloadauth_deny_cache_seconds_since_version_change %s\n",
			ready, st.IncarnationChanges, st.RollbacksRejected, st.HotLoopPauses, st.ContractViolations,
			ageSeconds(st.LastSuccess), ageSeconds(st.LastVersionChange))
	})
	mux.HandleFunc("/readyz", h)
	mux.HandleFunc("/{$}", h)
	// SR-C134-5: every phase bounded, so idle or slow clients cannot pin connections on the probe port
	a.health = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second,
		WriteTimeout: 5 * time.Second, IdleTimeout: 30 * time.Second}
	a.healthAddr = ln.Addr().String()
	a.healthDone = make(chan struct{})
	go func() {
		defer close(a.healthDone)
		if err := a.health.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			a.log.Error("workloadauth: deny cache health endpoint stopped", zap.Error(err))
		}
	}()
	a.log.Info("workloadauth: deny cache health endpoint", zap.String("addr", ln.Addr().String()))
	return nil
}

// startCAEP subscribes to the STS's SSF transmitter. A transmitter that is down is not fatal: the receiver
// retries with backoff and verification keeps working (OCSP/CRL still apply); only the fast path is lost.
func (a *workloadAuth) startCAEP(jwksRoots *x509.CertPool) error {
	c := a.cfg.CAEP
	roots := jwksRoots
	if c.CAFile != "" {
		var err error
		if roots, err = loadPool(c.CAFile); err != nil {
			return err
		}
	}
	desc := c.StreamDescription
	if desc == "" {
		desc = "workloadauth"
	}
	logger := slog.New(zapslogHandler{a.log})
	dl := caep.NewDenylist(c.DenyTTL, 0, logger, nil)
	a.deny = dl
	var err error
	a.recv, err = caep.NewReceiver(caep.ReceiverConfig{Issuer: c.Transmitter, Description: desc, PollInterval: c.PollInterval,
		HTTPClient: tlsClient(roots, athenz.FileCertificate(c.CertFile, c.KeyFile)), Logger: logger,
		Handle: func(s *caep.SET) { dl.Apply(s) }})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	a.caepCancel, a.caepDone = cancel, make(chan struct{})
	go func() { defer close(a.caepDone); a.recv.Run(ctx) }()
	a.log.Warn("workloadauth: INTERIM CAEP SSF receiver started (caep.interim_receiver; removed in Phase 3: use caep.deny_cache)",
		zap.String("transmitter", c.Transmitter), zap.String("stream", desc))
	return nil
}

func (a *workloadAuth) dynamicRegistry(jwksRoots *x509.CertPool) (*registry.Dynamic, error) {
	d := a.cfg.Registry
	roots := jwksRoots
	if d.CAFile != "" {
		var err error
		if roots, err = loadPool(d.CAFile); err != nil {
			return nil, err
		}
	}
	hc := tlsClient(roots, nil)
	var lister registry.TenantLister = registry.FileTenants(d.TenantsFile)
	if d.TenantsURL != "" {
		lc := hc
		if d.TenantsCertFile != "" {
			lc = tlsClient(roots, athenz.FileCertificate(d.TenantsCertFile, d.TenantsKeyFile))
		}
		lister = registry.HTTPTenants{URL: d.TenantsURL, Client: lc}
	}
	req := d.RequiredCapabilities
	if len(req) == 0 {
		req = []string{string(adapter.CapMTLSClientAuth), string(adapter.CapCertBoundTokens)}
	}
	return registry.NewDynamic(registry.DynamicConfig{
		Tenants: lister, Provider: athenz.ProviderName, DiscoveryURL: d.DiscoveryURL, Issuer: d.Issuer, JWKSURI: d.JWKSURI,
		BundleURL: d.BundleURL, TrustDomainSuffix: d.TrustDomainSuffix, RequiredCapabilities: req,
		Capabilities: providerCaps, HTTPClient: hc, RefreshInterval: d.RefreshInterval, RetryInterval: d.RetryInterval,
		MaxStale: d.MaxStale, Logger: slog.New(zapslogHandler{a.log}),
	})
}

// revocation maps the revocation config onto the verifier's.
func (a *workloadAuth) revocation() athenz.RevocationConfig {
	rc := a.cfg.Revocation
	if rc.Mode == "" {
		rc.Mode = string(athenz.RevocationFailClosed) // default (README)
	}
	if rc.Mode == string(athenz.RevocationDisabled) {
		a.log.Warn("workloadauth: client certificate revocation checking is disabled")
		return athenz.RevocationConfig{Mode: athenz.RevocationDisabled}
	}
	a.log.Info("workloadauth: client certificate revocation checking enabled", zap.String("mode", rc.Mode),
		zap.String("scope", rc.Scope), zap.Duration("cache_max", rc.CacheMax))
	return athenz.RevocationConfig{
		Mode:    athenz.RevocationMode(rc.Mode),
		Scope:   athenz.RevocationScope(rc.Scope),
		Checker: revocation.NewHTTPChecker(revocation.Options{Timeout: rc.Timeout, OCSPCacheMax: rc.CacheMax, CRLRefreshInterval: rc.CacheMax}),
		OnUnavailable: func(c *x509.Certificate, err error) {
			a.log.Warn("workloadauth: revocation status unavailable; accepted (fail-open)",
				zap.String("subject", c.Subject.CommonName), zap.String("serial", c.SerialNumber.Text(16)), zap.Error(err))
		},
	}
}

func (a *workloadAuth) Shutdown(context.Context) error {
	if a.cancel != nil {
		a.cancel()
		<-a.done
	}
	if a.caepCancel != nil {
		a.caepCancel()
		<-a.caepDone
	}
	if a.denyCache != nil {
		a.denyCache.CloseIdleConnections()
	}
	if a.health != nil {
		_ = a.health.Close()
		<-a.healthDone
	}
	if a.signKey != nil {
		return a.signKey.Close()
	}
	return nil
}

// ---- client: extensionauth.GRPCClient + HTTPClient ----------------------------------------------------------

// prevTokenHeader carries the token bound to the previous certificate during a rotation window.
const prevTokenHeader = "x-workload-token-prev"

// tokens returns the token for the current certificate and, within the rotation window, the token for the
// previous certificate (empty otherwise). A failure to get the previous token only drops it.
func (a *workloadAuth) tokens(ctx context.Context) (string, string, error) {
	if a.tp == nil {
		return "", "", errors.New("workloadauth: client not configured")
	}
	cur, prev, err := a.certs.get()
	if err != nil {
		return "", "", err
	}
	req := adapter.TokenRequest{Scope: a.cfg.Scope}
	t, err := a.tp.TokenFor(ctx, req, cur)
	if err != nil {
		return "", "", err
	}
	if prev == nil {
		return t.Value, "", nil
	}
	pt, err := a.tp.TokenFor(ctx, req, prev)
	if err != nil {
		a.log.Warn("workloadauth: no token for the previous certificate", zap.Error(err))
		return t.Value, "", nil
	}
	return t.Value, pt.Value, nil
}

// PerRPCCredentials implements extensionauth.GRPCClient.
func (a *workloadAuth) PerRPCCredentials() (credentials.PerRPCCredentials, error) {
	return perRPC{a}, nil
}

type perRPC struct{ a *workloadAuth }

func (p perRPC) GetRequestMetadata(ctx context.Context, _ ...string) (map[string]string, error) {
	tok, prev, err := p.a.tokens(ctx)
	if err != nil {
		return nil, err
	}
	md := map[string]string{"authorization": "Bearer " + tok}
	if prev != "" {
		md[prevTokenHeader] = prev
	}
	return md, nil
}

func (perRPC) RequireTransportSecurity() bool { return true }

// RoundTripper implements extensionauth.HTTPClient.
func (a *workloadAuth) RoundTripper(base http.RoundTripper) (http.RoundTripper, error) {
	return roundTripper{a: a, base: base}, nil
}

type roundTripper struct {
	a    *workloadAuth
	base http.RoundTripper
}

func (rt roundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	tok, prev, err := rt.a.tokens(req.Context())
	if err != nil {
		return nil, err
	}
	r := req.Clone(req.Context())
	r.Header.Set("Authorization", "Bearer "+tok)
	if prev != "" {
		r.Header.Set(prevTokenHeader, prev)
	}
	return rt.base.RoundTrip(r)
}

// ---- server: extensionauth.Server ------------------------------------------------------------------------------

// Authenticate verifies the caller's mTLS chain and certificate-bound token (OTLP/gRPC).
func (a *workloadAuth) Authenticate(ctx context.Context, headers map[string][]string) (context.Context, error) {
	if a.ver == nil {
		return ctx, errors.New("workloadauth: server not configured")
	}
	tok := bearer(headers)
	if tok == "" {
		return ctx, errors.New("workloadauth: missing bearer token")
	}
	var chain []*x509.Certificate
	if p, ok := peer.FromContext(ctx); ok {
		if ti, ok := p.AuthInfo.(credentials.TLSInfo); ok {
			chain = ti.State.PeerCertificates
		}
	}
	if len(chain) == 0 {
		return ctx, errors.New("workloadauth: no verified client certificate (mTLS over OTLP/gRPC is required)")
	}
	pr, err := a.ver.Verify(ctx, adapter.Presentation{Token: tok, PeerCertificates: chain})
	if err != nil {
		// During a client certificate rotation the connection may present the previous certificate; the
		// client then also sends that certificate's token. Each token is verified against the PRESENTED
		// chain, so a token bound to any other certificate still fails.
		if prev := header(headers, prevTokenHeader); prev != "" {
			if ppr, perr := a.ver.Verify(ctx, adapter.Presentation{Token: prev, PeerCertificates: chain}); perr == nil {
				pr, err = ppr, nil
			}
		}
	}
	if err != nil {
		a.log.Info("workloadauth: rejected", zap.String("reason", err.Error()))
		return ctx, fmt.Errorf("workloadauth: %w", err)
	}
	// Authorization before the deny check (SR-C134-6): a caller this gateway would refuse anyway gets that
	// refusal, never UNAVAILABLE (which invites retries) or a revocation answer.
	if a.cfg.RequiredRole == "" && !a.cfg.AllowAnyRole {
		return ctx, errors.New("workloadauth: no required_role configured (and allow_any_role not set)")
	}
	if a.cfg.RequiredRole != "" && !pr.HasRole(a.cfg.RequiredRole) {
		return ctx, fmt.Errorf("workloadauth: %s lacks role %s in tenant %s", pr.Name, a.cfg.RequiredRole, pr.Tenant)
	}
	if a.deny != nil {
		// pr.Tenant is the tenant of the VERIFIED credential (registry lookup by issuer / trust domain), never a
		// header; its canonical id only when the tenant list sets one (not the interim TenantID(slug))
		if ev, denied := a.deny.Denied(caep.Credential{Tenant: pr.Tenant, TenantID: a.canonicalTenantID(pr.Tenant),
			SPIFFEID: pr.SPIFFEID, InstanceID: pr.InstanceID, SessionID: pr.Attr("sid"), Chain: chain,
			IssuedAt: caep.LeafIssuedAt(chain)}); denied {
			if caep.DenyCacheUnavailableReason(ev) {
				// C134: the revocation state is unknown (cache not loaded, or older than max_stale): refuse, but
				// as UNAVAILABLE (exporters retry and queue) and not as a revocation of this caller.
				a.log.Warn("workloadauth: refused: deny cache unavailable", zap.String("tenant", pr.Tenant),
					zap.String("principal", pr.Name), zap.String("reason", ev))
				return ctx, status.Error(codes.Unavailable, "workloadauth: revocation state unavailable ("+ev+"); retry later")
			}
			a.log.Info("workloadauth: rejected by CAEP signal", zap.String("tenant", pr.Tenant), zap.String("principal", pr.Name),
				zap.String("instance_id", pr.InstanceID), zap.String("event", ev))
			return ctx, errors.New("workloadauth: credential revoked (CAEP)")
		}
	}
	info := client.FromContext(ctx)
	info.Auth = authData{pr}
	return client.NewContext(ctx, info), nil
}

// canonicalTenantID is the tenant's canonical TenantDirectory id from the current trust registry, or "" when the
// tenant list carries none (or only the interim TenantID(slug)): deny-cache tenant entries then match by slug.
func (a *workloadAuth) canonicalTenantID(tenant string) string {
	if a.reg == nil {
		return ""
	}
	id, _ := a.reg.Current().CanonicalTenantID(tenant)
	return id
}

func header(h map[string][]string, name string) string {
	for k, vs := range h {
		if strings.EqualFold(k, name) && len(vs) > 0 {
			return strings.TrimSpace(vs[0])
		}
	}
	return ""
}

func bearer(h map[string][]string) string {
	for k, vs := range h {
		if !strings.EqualFold(k, "authorization") {
			continue
		}
		for _, v := range vs {
			if t, ok := strings.CutPrefix(v, "Bearer "); ok {
				return strings.TrimSpace(t)
			}
		}
	}
	return ""
}

// authData exposes the Principal v2 to processors (e.g. attributes from_context: auth.tenant). Attribute names
// are the Principal v2 JSON names (docs/contracts/principal-v2.md, integration K4), the nested members
// flattened with a dot: schema_version, kind, tenant, spiffe_id, issuer, auth_method, assurance,
// cnf_x5t_s256, cnf_jkt, actor.sub, actor.iss, actor.kind, agent.def, agent.digest, agent.sponsor, ext.name,
// ext.instance_id, ext.host, ext.roles (comma-joined). The v1 names principal/subject, instance_id, host and
// roles remain as deprecated aliases of the ext.* attributes until 2026-12-31 (not listed by
// GetAttributeNames).
type authData struct{ p *principal.Principal }

var authAttrs = []string{"schema_version", "kind", "tenant", "spiffe_id", "issuer", "auth_method", "assurance", "cnf_x5t_s256",
	"cnf_jkt", "actor.sub", "actor.iss", "actor.kind", "agent.def", "agent.digest", "agent.sponsor",
	"ext.name", "ext.instance_id", "ext.host", "ext.roles"}

func (d authData) GetAttributeNames() []string { return authAttrs }

func (d authData) GetAttribute(name string) any {
	p := d.p
	switch name {
	case "schema_version":
		return strconv.Itoa(p.SchemaVersion)
	case "kind":
		return string(p.Kind)
	case "tenant":
		return p.Tenant
	case "spiffe_id":
		return p.SPIFFEID
	case "issuer":
		return p.Issuer
	case "auth_method":
		return string(p.AuthMethod)
	case "assurance":
		return p.Assurance
	case "cnf_x5t_s256":
		return p.CNFX5TS256
	case "cnf_jkt":
		return p.CNFJKT
	case "actor.sub", "actor.iss", "actor.kind":
		if p.Actor == nil {
			return ""
		}
		return map[string]string{"actor.sub": p.Actor.Sub, "actor.iss": p.Actor.Iss, "actor.kind": string(p.Actor.Kind)}[name]
	case "agent.def", "agent.digest", "agent.sponsor":
		if p.Agent == nil {
			return ""
		}
		return map[string]string{"agent.def": p.Agent.Def, "agent.digest": p.Agent.Digest, "agent.sponsor": p.Agent.Sponsor}[name]
	case "ext.name", "principal", "subject": // principal, subject: deprecated v1 aliases
		return p.Name
	case "ext.instance_id", "instance_id":
		return p.InstanceID
	case "ext.host", "host":
		return p.Host
	case "ext.roles", "roles":
		return strings.Join(p.Roles, ",")
	}
	return nil
}

// ---- certificate rotation tracking ----------------------------------------------------------------------------

// certTracker follows the certificate files and remembers the previous certificate for `window` after a
// rotation (or until it expires), so the client can send a token for each.
type certTracker struct {
	load   func() (*tls.Certificate, error)
	window time.Duration
	now    func() time.Time

	mu        sync.Mutex
	cur, prev *tls.Certificate
	prevUntil time.Time
}

func newCertTracker(load func() (*tls.Certificate, error), window time.Duration, now func() time.Time) *certTracker {
	return &certTracker{load: load, window: window, now: now}
}

// get returns the current certificate and, within the rotation window, the previous one (else nil).
func (t *certTracker) get() (*tls.Certificate, *tls.Certificate, error) {
	c, err := t.load()
	t.mu.Lock()
	defer t.mu.Unlock()
	if err != nil && t.cur == nil {
		return nil, nil, err
	}
	now := t.now()
	if err == nil && c != t.cur {
		if t.cur != nil && t.window > 0 {
			t.prev, t.prevUntil = t.cur, now.Add(t.window)
		}
		t.cur = c
	}
	if t.prev != nil && (!now.Before(t.prevUntil) || (t.prev.Leaf != nil && !now.Before(t.prev.Leaf.NotAfter))) {
		t.prev = nil
	}
	return t.cur, t.prev, nil
}

var (
	_ extensionauth.Server     = (*workloadAuth)(nil)
	_ extensionauth.GRPCClient = (*workloadAuth)(nil)
	_ extensionauth.HTTPClient = (*workloadAuth)(nil)
)

// zapslogHandler forwards the registry's slog records to the collector's zap logger.
type zapslogHandler struct{ l *zap.Logger }

func (h zapslogHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h zapslogHandler) WithAttrs([]slog.Attr) slog.Handler       { return h }
func (h zapslogHandler) WithGroup(string) slog.Handler            { return h }
func (h zapslogHandler) Handle(_ context.Context, r slog.Record) error {
	fields := make([]zap.Field, 0, r.NumAttrs())
	r.Attrs(func(a slog.Attr) bool { fields = append(fields, zap.Any(a.Key, a.Value.Any())); return true })
	switch {
	case r.Level >= slog.LevelError:
		h.l.Error(r.Message, fields...)
	case r.Level >= slog.LevelWarn:
		h.l.Warn(r.Message, fields...)
	default:
		h.l.Info(r.Message, fields...)
	}
	return nil
}
