// Package workloadauthextension authenticates OpenTelemetry agents to the gateway with their Athenz
// workload identity (ADR-002, ADR-003):
//
//   - client (agent exporters): sends a certificate-bound ZTS access token as "Authorization: Bearer";
//     the token is fetched over mTLS with the workload certificate identity-agent writes (cert_file/key_file),
//     the same files the exporter's TLS uses.
//   - server (gateway receivers, OTLP/gRPC): verifies the client's mTLS chain against the tenant bundle and
//     the token's cnf binding to that certificate, requires a role, and puts the Principal (tenant,
//     principal, instance, host, SPIFFE ID, roles) into client.Info.Auth for processors/routing.
//
// Collector v0.163.0 gives HTTP auth extensions no TLS state, so the server side supports OTLP/gRPC; an
// HTTP request with a certificate-bound token is refused (no peer certificate to bind to).
package workloadauthextension

import (
	"errors"
	"fmt"
	"net"
	"net/url"
	"reflect"
	"strings"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/adapterconfig"
	"github.com/vertix/identity-platform/identity/caep"
)

// Config for both roles; a collector uses the client fields on agents and the server fields on gateways.
type Config struct {
	// --- client ---
	ZTSURL   string `mapstructure:"zts_url"`   // e.g. https://zts.dev.vertix.internal/zts/v1
	ZTSCA    string `mapstructure:"zts_ca"`    // CA bundle verifying ZTS (platform CA)
	CertFile string `mapstructure:"cert_file"` // workload cert chain written by identity-agent
	KeyFile  string `mapstructure:"key_file"`
	Scope    string `mapstructure:"scope"` // e.g. "acme:role.otel-producers" (oidc: optional, the AS's scope syntax)
	// Provider selects the token provider (ADR-002 §1, FAB-ID-013): "athenz" (default; zts_url, zts_ca) or
	// "oidc" (any OIDC/OAuth server by discovery: the oidc block). spire-jwt is refused here: JWT-SVIDs are
	// bearer tokens and the gateway requires certificate-bound tokens.
	Provider string `mapstructure:"provider"`
	// OIDC configures provider "oidc".
	OIDC OIDCClientConfig `mapstructure:"oidc"`
	// RequiredCapabilities of the client's token provider (default with oidc: cert_bound_tokens, which implies
	// mtls_client_auth). Start fails when the provider or the server's metadata cannot meet one.
	RequiredCapabilities []string `mapstructure:"required_capabilities"`
	// PreviousCertWindow: after cert_file changes (rotation), keep sending — next to the token for the new
	// certificate — a token bound to the PREVIOUS certificate, in the x-workload-token-prev header, for this
	// long. TLS presents the client certificate only at the handshake, so during the window some live
	// connections present the old certificate and new ones the new certificate; the per-RPC credential
	// cannot tell which. The server checks each token against the certificate the connection actually
	// presented, so binding is not relaxed. Deployment contract:
	//   previous_cert_window >= exporter tls.reload_interval + gateway keepalive max_connection_age
	//                           + max_connection_age_grace + margin      (default 15m)
	PreviousCertWindow time.Duration `mapstructure:"previous_cert_window"`

	// --- server ---
	// RegistryFile: identity-platform trust registry JSON (static; read once at start). Exactly one of
	// registry_file and registry (dynamic) must be set on a server.
	RegistryFile string `mapstructure:"registry_file"`
	// Registry: dynamic trust registry (tenants discovered from a platform tenant list, ZTS OIDC discovery
	// and each tenant's CLM SPIFFE bundle; reloaded periodically, fail closed for unknown or stale tenants).
	Registry DynamicRegistryConfig `mapstructure:"registry"`
	// JWKSCA verifies the TLS servers the extension fetches from (ZTS JWKS, and with a dynamic registry the
	// discovery, bundle and tenant-list endpoints unless registry.ca_file is set): the platform CA.
	JWKSCA string `mapstructure:"jwks_ca"`
	// RequiredRole: role the caller must hold in its own tenant (e.g. "otel-producers"). Required on a
	// server unless AllowAnyRole is set explicitly.
	RequiredRole string `mapstructure:"required_role"`
	// AllowAnyRole accepts any authenticated caller of any trusted tenant, whatever its roles. Must be set
	// explicitly; it is an error together with required_role.
	AllowAnyRole bool `mapstructure:"allow_any_role"`
	// Revocation: revocation checking of the client certificate chain (OCSP from the certificate's AIA,
	// CRL distribution points as fallback). Default fail-closed.
	Revocation RevocationConfig `mapstructure:"revocation"`
	// CAEP: revocation signals (server role only). The gateway is a PEP, never an SSF receiver (board ruling
	// T4): it enforces the deny cache the entitlement platform writes (caep.deny_cache: file or url). The
	// legacy SSF receiver of the identity STS is available only behind caep.interim_receiver: true and is
	// REMOVED IN PHASE 3, once the entitlement platform's PEP cache exists. Either way, matching principals
	// are dropped at once instead of when the OCSP cache (revocation.cache_max) or the credential expires.
	CAEP CAEPConfig `mapstructure:"caep"`
}

// OIDCClientConfig configures the generic OIDC/OAuth token provider (identity adapterconfig.OIDC). The token
// request always goes over mTLS with cert_file/key_file, so the token is bound to the certificate the
// exporter presents. Client secrets are refused (ADR-002 §3).
type OIDCClientConfig struct {
	adapterconfig.OIDC `mapstructure:",squash"`
	// CAFile verifies the authorization server (required).
	CAFile string `mapstructure:"ca_file"`
	// SigningKey: the hardware key that signs private_key_jwt assertions (auth_method private_key_jwt only).
	SigningKey SigningKeyConfig `mapstructure:"signing_key"`
}

// SigningKeyConfig locates a private_key_jwt signing key in hardware (identity keys.OpenDevice with
// RequireHardware; a PEM key file is not accepted).
type SigningKeyConfig struct {
	Source    string `mapstructure:"source"`     // "tpm"
	TPMPath   string `mapstructure:"tpm_path"`   // default /dev/tpmrm0
	TPMHandle uint32 `mapstructure:"tpm_handle"` // persistent handle, e.g. 0x81000003
}

// CAEPConfig selects the source of the gateway's revocation denylist.
type CAEPConfig struct {
	// DenyCache: the entitlement-written PEP deny cache (identity/caep DenyCacheSource; docs/ssf-profile.md
	// "PEP deny cache"). The default source.
	DenyCache DenyCacheConfig `mapstructure:"deny_cache"`
	// InterimReceiver: true enables the legacy SSF poll receiver of the identity STS below (Transmitter ...).
	// Default false; removed in Phase 3.
	InterimReceiver bool `mapstructure:"interim_receiver"`
	// Transmitter: the STS issuer URL, e.g. https://sts.identity-dev.svc.cluster.local:8443 (interim only).
	Transmitter string `mapstructure:"transmitter"`
	// CAFile verifies the STS (default jwks_ca).
	CAFile string `mapstructure:"ca_file"`
	// CertFile/KeyFile: the client certificate the gateway presents to the STS (a platform certificate
	// allowlisted in the STS's ssf.platform_receivers, or a tenant workload certificate). Re-read on change.
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
	// StreamDescription names the stream; replicas sharing it share one stream (default "workloadauth").
	// Give each replica its own description: a poll stream delivers each event to ONE poller.
	StreamDescription string `mapstructure:"stream_description"`
	// PollInterval (default 10s) bounds how long a revocation takes to reach this gateway.
	PollInterval time.Duration `mapstructure:"poll_interval"`
	// DenyTTL: how long a revoked subject stays refused (default 24h, the workload certificate cap).
	DenyTTL time.Duration `mapstructure:"deny_ttl"`
}

// DenyCacheConfig locates the deny cache: exactly one of File (e.g. a volume the entitlement platform
// updates) and URL (https; CAFile/CertFile/KeyFile for TLS and mTLS).
type DenyCacheConfig struct {
	File     string `mapstructure:"file"`
	URL      string `mapstructure:"url"`
	CAFile   string `mapstructure:"ca_file"`
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
	// Mode: "poll" (default; File or URL re-read every refresh_interval) or "longpoll" (Z33; URL only: the
	// entitlement long-poll endpoint, GET <url>?after=<version>; the gateway re-polls as soon as each answer
	// arrives, so a revocation reaches it within ~1 s; errors back off 100 ms..1 s; refresh_interval is not
	// used; max_stale must cover two 30 s holds). docs/ssf-profile.md §9.
	Mode string `mapstructure:"mode"`
	// ServerSPIFFEID pins the server (SR-Z33-2): its leaf certificate must carry exactly this one URI SAN and be
	// issued directly by a ca_file anchor. Required in longpoll mode (entitlement:
	// spiffe://platform.vertix.internal/ns/<env>/sa/entitlement.controlplane); optional in poll mode with an
	// https url; needs ca_file.
	ServerSPIFFEID  string        `mapstructure:"server_spiffe_id"`
	RefreshInterval time.Duration `mapstructure:"refresh_interval"` // default 5s (poll mode)
	// MaxStale (default 5m; at least 2 x refresh_interval, or 60s in longpoll mode; at most 1h): with no
	// successful load (longpoll: no 200 or 304) for longer,
	// the gateway refuses every authenticated caller with gRPC UNAVAILABLE (retryable) and is not ready,
	// until a load succeeds. Before the first successful load it does the same (C134: fail closed).
	MaxStale time.Duration `mapstructure:"max_stale"`
	// HealthEndpoint (optional, e.g. "0.0.0.0:13134"): serves GET /readyz (and /): 200 when the cache is
	// loaded and fresh, 503 otherwise, for the pod's readinessProbe. Never a livenessProbe: a restart loses
	// the last good list and the gateway refuses again until its first load.
	HealthEndpoint string `mapstructure:"health_endpoint"`
	// RequireHeartbeat (default false until entitlement rewrites the cache periodically; SR-C134-3): the
	// document's generated_at must be present, not in the future, never go backwards (a rollback is rejected
	// and the previous list kept), and not be older than max_stale, or the gateway answers UNAVAILABLE and is
	// not ready, even while the file or URL still reads fine (caep.DenyCacheSource.CheckContentAge).
	RequireHeartbeat bool `mapstructure:"require_heartbeat"`
}

func (c *DenyCacheConfig) enabled() bool { return c.File != "" || c.URL != "" }

// Deny cache modes (DenyCacheConfig.Mode).
const (
	DenyCacheModePoll     = "poll"
	DenyCacheModeLongPoll = "longpoll"
)

func (c *DenyCacheConfig) longPoll() bool { return c.Mode == DenyCacheModeLongPoll }

// configured: any field is set (a block with options but neither file nor url would silently disable the cache).
func (c *DenyCacheConfig) configured() bool { return *c != DenyCacheConfig{} }

func (c *CAEPConfig) enabled() bool { return c.Transmitter != "" && c.InterimReceiver }

// DynamicRegistryConfig configures the dynamic trust registry (identity registry.DynamicConfig).
type DynamicRegistryConfig struct {
	// TenantsFile: tenant list JSON {"tenants":[{"tenant":"acme"},{"tenant":"beta","trust_domain":"..."}]},
	// typically a mounted ConfigMap (re-read on every reload). Exactly one of tenants_file / tenants_url.
	TenantsFile string `mapstructure:"tenants_file"`
	// TenantsURL: HTTPS endpoint serving the same document.
	TenantsURL string `mapstructure:"tenants_url"`
	// TenantsCertFile/TenantsKeyFile: optional client certificate for tenants_url (re-read when they change).
	TenantsCertFile string `mapstructure:"tenants_cert_file"`
	TenantsKeyFile  string `mapstructure:"tenants_key_file"`
	// DiscoveryURL: ZTS OIDC discovery, e.g. https://zts.dev.vertix.internal/zts/v1/.well-known/openid-configuration.
	DiscoveryURL string `mapstructure:"discovery_url"`
	// Issuer pins the expected issuer (discovery must advertise it); JWKSURI overrides discovery's jwks_uri.
	// Without discovery_url both are required.
	Issuer  string `mapstructure:"issuer"`
	JWKSURI string `mapstructure:"jwks_uri"`
	// BundleURL: CLM SPIFFE bundle endpoint template with {trust_domain} and/or {tenant}, e.g.
	// https://protocol.pki-dev.svc.cluster.local:9443/spiffe/bundle/{trust_domain}.
	BundleURL string `mapstructure:"bundle_url"`
	// TrustDomainSuffix: tenants without an explicit trust_domain get <tenant>.<suffix> (default vertix.internal).
	TrustDomainSuffix string `mapstructure:"trust_domain_suffix"`
	// RequiredCapabilities of every tenant entry (default mtls_client_auth, cert_bound_tokens).
	RequiredCapabilities []string `mapstructure:"required_capabilities"`
	// RefreshInterval between reloads (default 5m); RetryInterval after a failed reload (default 30s);
	// MaxStale: data not refreshed for this long is withdrawn and its tenants fail closed (default 1h).
	RefreshInterval time.Duration `mapstructure:"refresh_interval"`
	RetryInterval   time.Duration `mapstructure:"retry_interval"`
	MaxStale        time.Duration `mapstructure:"max_stale"`
	// CAFile verifies discovery, bundle and tenant-list servers (default jwks_ca).
	CAFile string `mapstructure:"ca_file"`
}

func (d *DynamicRegistryConfig) enabled() bool {
	return d.TenantsFile != "" || d.TenantsURL != "" || d.DiscoveryURL != "" || d.BundleURL != ""
}

// RevocationConfig configures client-certificate revocation checking on the server side.
type RevocationConfig struct {
	// Mode: "fail-closed" (default: refuse revoked and status-unknown certificates), "fail-open" (refuse
	// revoked; accept status-unknown and log a warning) or "disabled" (must be set explicitly).
	Mode string `mapstructure:"mode"`
	// Scope: "chain" (default: leaf and every intermediate that publishes revocation info) or "leaf".
	Scope string `mapstructure:"scope"`
	// CacheMax bounds how long an OCSP answer is reused (never past its nextUpdate) and how often a CRL
	// is re-fetched, i.e. how long a revocation can take to be enforced (default 5m).
	CacheMax time.Duration `mapstructure:"cache_max"`
	// Timeout per OCSP/CRL request (default 5s).
	Timeout time.Duration `mapstructure:"timeout"`
}

func (c *Config) isClient() bool { return c.ZTSURL != "" || c.Provider != "" }

// tokenProvider is the identity adapterconfig selection for the client role.
func (c *Config) tokenProvider() adapterconfig.TokenProvider {
	tp := adapterconfig.TokenProvider{Provider: c.Provider, RequiredCapabilities: c.RequiredCapabilities,
		Athenz: adapterconfig.Athenz{ZTSURL: c.ZTSURL}, OIDC: c.OIDC.OIDC}
	if tp.Provider == adapterconfig.ProviderOIDC && tp.RequiredCapabilities == nil {
		tp.RequiredCapabilities = []string{string(adapter.CapCertBoundTokens)}
	}
	return tp
}

func (c *Config) validateClient() error {
	if c.CertFile == "" || c.KeyFile == "" {
		return errors.New("workloadauth client: cert_file and key_file are required")
	}
	switch c.Provider {
	case "", adapterconfig.ProviderAthenz:
		if c.ZTSURL == "" || c.ZTSCA == "" || c.Scope == "" {
			return errors.New("workloadauth client: zts_url, zts_ca, cert_file, key_file and scope are required")
		}
		if !reflect.DeepEqual(c.OIDC, OIDCClientConfig{}) {
			return errors.New("workloadauth client: oidc settings need provider: oidc")
		}
	case adapterconfig.ProviderOIDC:
		if c.ZTSURL != "" || c.ZTSCA != "" {
			return errors.New("workloadauth client: zts_url/zts_ca apply to provider athenz, not oidc")
		}
		if c.OIDC.CAFile == "" {
			return errors.New("workloadauth client: oidc.ca_file is required")
		}
		pk := c.OIDC.AuthMethod == "private_key_jwt"
		switch {
		case pk && c.OIDC.SigningKey.Source != "tpm":
			return errors.New("workloadauth client: private_key_jwt needs oidc.signing_key.source: tpm (no key files, ADR-002 §3)")
		case pk && c.OIDC.SigningKey.TPMHandle == 0:
			return errors.New("workloadauth client: oidc.signing_key.tpm_handle is required")
		case !pk && c.OIDC.SigningKey != (SigningKeyConfig{}):
			return errors.New("workloadauth client: oidc.signing_key applies only to private_key_jwt")
		}
	case adapterconfig.ProviderSPIREJWT:
		return errors.New("workloadauth client: provider spire-jwt is not supported: JWT-SVIDs are bearer tokens and the gateway requires certificate-bound tokens (use oidc with the SVID as cert_file)")
	default:
		return fmt.Errorf("workloadauth client: provider %q (want athenz or oidc)", c.Provider)
	}
	tp := c.tokenProvider()
	if err := tp.Validate(); err != nil {
		return fmt.Errorf("workloadauth client: %w", err)
	}
	return nil
}
func (c *Config) isServer() bool { return c.RegistryFile != "" || c.Registry.enabled() }

// Validate checks that at least one role is fully configured.
func (c *Config) Validate() error {
	if !c.isClient() && !c.isServer() {
		return errors.New("workloadauth: configure the client (zts_url, ...) or the server (registry_file or registry)")
	}
	if c.isClient() {
		if err := c.validateClient(); err != nil {
			return err
		}
	}
	if c.isServer() {
		if c.JWKSCA == "" {
			return errors.New("workloadauth server: jwks_ca is required")
		}
		if c.RegistryFile != "" && c.Registry.enabled() {
			return errors.New("workloadauth server: set registry_file or registry, not both")
		}
		if err := c.Registry.validate(); err != nil {
			return err
		}
		switch {
		case c.RequiredRole == "" && !c.AllowAnyRole:
			return errors.New("workloadauth server: required_role is required (or set allow_any_role: true explicitly)")
		case c.RequiredRole != "" && c.AllowAnyRole:
			return errors.New("workloadauth server: required_role and allow_any_role are mutually exclusive")
		}
	}
	switch c.Revocation.Mode {
	case "", "disabled", "fail-closed", "fail-open":
	default:
		return fmt.Errorf("workloadauth: revocation.mode %q (want disabled, fail-closed or fail-open)", c.Revocation.Mode)
	}
	switch c.Revocation.Scope {
	case "", "chain", "leaf":
	default:
		return fmt.Errorf("workloadauth: revocation.scope %q (want chain or leaf)", c.Revocation.Scope)
	}
	if c.CAEP.Transmitter != "" && !c.CAEP.InterimReceiver {
		return errors.New("workloadauth caep: the gateway is not an SSF receiver any more; use caep.deny_cache (entitlement-written), " +
			"or set caep.interim_receiver: true for the legacy STS receiver (removed in Phase 3)")
	}
	if dc := c.CAEP.DenyCache; dc.configured() && !dc.enabled() {
		// SR-C134-2: options without a source would run the gateway with no deny cache at all
		return errors.New("workloadauth caep.deny_cache: options are set but neither file nor url: set exactly one (or remove the block)")
	}
	if dc := c.CAEP.DenyCache; dc.enabled() {
		if !c.isServer() {
			return errors.New("workloadauth caep: only the server role enforces the deny cache")
		}
		if (dc.File == "") == (dc.URL == "") {
			return errors.New("workloadauth caep.deny_cache: set exactly one of file and url")
		}
		if dc.URL != "" && !strings.HasPrefix(dc.URL, "https://") {
			return errors.New("workloadauth caep.deny_cache: url must be https")
		}
		if (dc.CertFile == "") != (dc.KeyFile == "") || dc.RefreshInterval < 0 || dc.MaxStale < 0 {
			return errors.New("workloadauth caep.deny_cache: cert_file/key_file go together; intervals must not be negative")
		}
		switch dc.Mode {
		case "", DenyCacheModePoll:
			if err := caep.ValidateDenyCacheTiming(dc.RefreshInterval, dc.MaxStale); err != nil {
				return fmt.Errorf("workloadauth caep.deny_cache: %w", err)
			}
		case DenyCacheModeLongPoll:
			if dc.URL == "" {
				return errors.New("workloadauth caep.deny_cache: mode longpoll needs url (the entitlement long-poll endpoint)")
			}
			if dc.RefreshInterval != 0 {
				return errors.New("workloadauth caep.deny_cache: refresh_interval is not used in mode longpoll (remove it)")
			}
			if err := caep.ValidateDenyCacheLongPollTiming(dc.MaxStale); err != nil {
				return fmt.Errorf("workloadauth caep.deny_cache (longpoll): %w", err)
			}
			if dc.ServerSPIFFEID == "" {
				return errors.New("workloadauth caep.deny_cache: mode longpoll needs server_spiffe_id (the entitlement controlplane's SPIFFE ID)")
			}
		default:
			return fmt.Errorf("workloadauth caep.deny_cache: mode %q: want poll or longpoll", dc.Mode)
		}
		if dc.ServerSPIFFEID != "" {
			if dc.URL == "" {
				return errors.New("workloadauth caep.deny_cache: server_spiffe_id applies to url only")
			}
			if u, err := url.Parse(dc.ServerSPIFFEID); err != nil || u.Scheme != "spiffe" || u.Host == "" || u.RawQuery != "" || u.Fragment != "" {
				return fmt.Errorf("workloadauth caep.deny_cache: server_spiffe_id %q is not a SPIFFE ID", dc.ServerSPIFFEID)
			}
			if dc.CAFile == "" {
				return errors.New("workloadauth caep.deny_cache: server_spiffe_id needs ca_file (the anchors that issue the server certificate directly)")
			}
		}
		if dc.HealthEndpoint != "" {
			if _, port, err := net.SplitHostPort(dc.HealthEndpoint); err != nil || port == "" {
				return fmt.Errorf("workloadauth caep.deny_cache: health_endpoint %q: want host:port", dc.HealthEndpoint)
			}
		}
	}
	if c.CAEP.enabled() {
		if !c.isServer() {
			return errors.New("workloadauth caep: only the server role consumes CAEP signals")
		}
		if !strings.HasPrefix(c.CAEP.Transmitter, "https://") {
			return errors.New("workloadauth caep: transmitter must be an https URL")
		}
		if c.CAEP.CertFile == "" || c.CAEP.KeyFile == "" {
			return errors.New("workloadauth caep: cert_file and key_file are required (the STS authenticates receivers by mTLS)")
		}
		if c.CAEP.PollInterval < 0 || c.CAEP.DenyTTL < 0 {
			return errors.New("workloadauth caep: intervals must not be negative")
		}
	}
	if c.Revocation.CacheMax < 0 || c.Revocation.Timeout < 0 {
		return errors.New("workloadauth: revocation.cache_max and revocation.timeout must not be negative")
	}
	return nil
}

func (d *DynamicRegistryConfig) validate() error {
	if !d.enabled() {
		return nil
	}
	if (d.TenantsFile == "") == (d.TenantsURL == "") {
		return errors.New("workloadauth registry: set exactly one of tenants_file and tenants_url")
	}
	if (d.TenantsCertFile == "") != (d.TenantsKeyFile == "") {
		return errors.New("workloadauth registry: tenants_cert_file and tenants_key_file go together")
	}
	if d.BundleURL == "" {
		return errors.New("workloadauth registry: bundle_url is required")
	}
	if d.DiscoveryURL == "" && (d.Issuer == "" || d.JWKSURI == "") {
		return errors.New("workloadauth registry: discovery_url, or both issuer and jwks_uri, are required")
	}
	if d.RefreshInterval < 0 || d.RetryInterval < 0 || d.MaxStale < 0 {
		return errors.New("workloadauth registry: intervals must not be negative")
	}
	return nil
}
