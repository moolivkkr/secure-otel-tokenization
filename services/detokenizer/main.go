// Command detokenizer is the DEV detokenization service: it registers agents' wrapped data keys
// and reveals tokens to authorized analysts, auditing every attempt (FR-TOKEN-06, D-002/D-003
// drafts). Identity is a header and keys are static files until the Athenz/Vault platform exists,
// so it refuses to listen anywhere but loopback.
//
//	detokenizer keygen -agent agent-keys.json -service service-keys.json [-classes card,ssn,...]
//	detokenizer serve  -keys service-keys.json -policy policy.yaml [-listen 127.0.0.1:8480]
//	detokenizer serve  -tenant-dir dir [-policy policy.yaml] (dir/kms.json: reveal keys in KMS; dir/policy.yaml)
//	detokenizer kms-setup -tenant t -out dir/kms.json        (key administrator)
//	detokenizer agent-keyset -tenant-dir dir -out agent.json (dev collector key file, from KMS)
//	detokenizer user-login -user-cert F -user-key F ... -out dir (short-lived credential of a person)
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"runtime/debug"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: detokenizer keygen|kms-setup|agent-keyset|serve|user-login|reveal [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	case "reveal":
		err = revealCmd(os.Args[2:])
	case "user-login":
		err = userLogin(os.Args[2:])
	case "kms-setup":
		err = kmsSetup(os.Args[2:])
	case "agent-keyset":
		err = agentKeyset(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	agent := fs.String("agent", "", "agent keyset output (public + index keys)")
	service := fs.String("service", "", "service keyset output (reveal private keys)")
	classes := fs.String("classes", "card,ssn,email,iban,phone", "comma-separated data classes")
	version := fs.Int("version", 1, "key version")
	_ = fs.Parse(args)
	if *agent == "" || *service == "" {
		return errors.New("keygen: -agent and -service are required")
	}
	a, s, err := tokencrypto.GenerateKeysets(strings.Split(*classes, ","), *version)
	if err != nil {
		return err
	}
	if err := tokencrypto.WriteJSON(*agent, a); err != nil {
		return err
	}
	return tokencrypto.WriteJSON(*service, s)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	mode := fs.String("mode", "dev", "dev (static keys, header identity, loopback) | athenz (mTLS + bound tokens, per-tenant)")
	listen := fs.String("listen", "127.0.0.1:8480", "listen address (dev: loopback only)")
	// dev
	keys := fs.String("keys", "", "dev: service keyset (reveal private keys)")
	agentKeys := fs.String("agent-keys", "", "dev: optional agent keyset, served by GET /v1/keys")
	policyPath := fs.String("policy", "", "dev: authorization policy (groups + grants); default: policy.yaml in -tenant-dir")
	registryPath := fs.String("registry", "", "dev: append-only wrapped data key registry (JSONL); empty = memory only")
	tenantDir := fs.String("tenant-dir", "", "dev: one tenant directory (kms.json or service.json, registry.jsonl), instead of -keys/-registry")
	// athenz
	tenantsDir := fs.String("tenants-dir", "", "athenz: one directory per tenant with service.json, agent.json, registry.jsonl")
	tlsCert := fs.String("tls-cert", "", "athenz: server certificate chain (PEM)")
	tlsKey := fs.String("tls-key", "", "athenz: server private key (PEM)")
	idRegistry := fs.String("identity-registry", "", "athenz: identity registry JSON (tenants, ZTS issuers, CA bundles)")
	ztsCA := fs.String("zts-ca", "", "athenz: CA bundle trusted when fetching ZTS JWKS")
	namespace := fs.String("namespace", "dev", "athenz: SPIFFE namespace of callers")
	tlsKex := fs.String("tls-kex", kexPQRequired, "athenz: pq-required (SecP384r1MLKEM1024 only) | pq-preferred (classical P-384 for clients without it)")
	delegation := fs.Bool("allow-delegation", false, "athenz: let services with role reveal-delegate act for the user in on_behalf_of (dev mode always does)")
	analystServices := fs.String("analyst-services", "", "athenz: comma-separated services that may reveal and search besides users; any device of the tenant can be such a service")
	kmsRegion := fs.String("kms-region", "", "AWS region of the KMS keys in tenants' kms.json (default: AWS_REGION / profile)")
	kmsEndpoint := fs.String("kms-endpoint", "", "KMS endpoint override, local KMS only (default: AWS_ENDPOINT_URL_KMS, else AWS)")
	// both
	auditPath := fs.String("audit", "", "audit log (JSONL); empty = stdout")
	rate := fs.Int("rate", 30, "single reveals per minute per principal; also index requests per minute per user")
	batchRate := fs.Int("batch-rate", defaultBatchRate, "batch reveal requests per minute per delegate and user")
	valuesPerHour := fs.Int("values-per-hour", defaultValuesPerHour, "values one user may reveal in a rolling hour")
	_ = fs.Parse(args)

	if *batchRate < 1 || *valuesPerHour < 1 {
		return errors.New("serve: -batch-rate and -values-per-hour must be at least 1")
	}

	var auditOut io.Writer = os.Stdout
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		auditOut = f
	}
	audit, limiter := NewAuditor(auditOut), NewRateLimiter(*rate)

	var (
		srv       *Server
		tlsConfig *tls.Config
		banner    string
	)
	switch *mode {
	case "dev":
		if err := requireLoopback(*listen); err != nil {
			return err
		}
		var policy *Policy
		var err error
		if *policyPath != "" || *tenantDir == "" {
			if policy, err = LoadPolicy(*policyPath); err != nil {
				return err
			}
		}
		var t *Tenant
		if *tenantDir != "" {
			if t, err = loadTenantDir(*tenantDir, *kmsRegion, *kmsEndpoint); err != nil {
				return err
			}
		} else {
			opener, err := tokencrypto.LoadServiceKeys(*keys)
			if err != nil {
				return err
			}
			reg, err := OpenRegistry(*registryPath)
			if err != nil {
				return err
			}
			t = &Tenant{Opener: opener, Registry: reg, Agent: map[string]tokencrypto.AgentClassKey{}}
		}
		defer t.Close()
		if policy == nil {
			if policy = t.Policy; policy == nil {
				return fmt.Errorf("no -policy given and no policy.yaml in %s", *tenantDir)
			}
		}
		if *agentKeys != "" {
			if err := loadAgentInto(t, *agentKeys); err != nil {
				return err
			}
		}
		srv = NewDevServer(t, policy, audit, limiter)
		banner = "DEV detokenizer (header identity: not for production)"
	case "athenz":
		var api kmskeys.API
		if c, err := newKMS(*kmsRegion, *kmsEndpoint); err != nil {
			return err
		} else if c != nil {
			api = c
		}
		tenants, err := LoadTenants(*tenantsDir, api)
		if err != nil {
			return err
		}
		defer func() {
			for _, t := range tenants {
				_ = t.Close()
			}
		}()
		for _, w := range policyWarnings(tenants) {
			log.Printf("WARNING: %s", w)
		}
		auth, err := newAthenzAuth(*idRegistry, *ztsCA, *namespace)
		if err != nil {
			return err
		}
		cert, err := tls.LoadX509KeyPair(*tlsCert, *tlsKey)
		if err != nil {
			return fmt.Errorf("server certificate: %w", err)
		}
		// The handshake only requires a client certificate; athenz.Verifier verifies the chain
		// against the caller's tenant bundle, together with the bound token, on every request.
		tlsConfig, err = serverTLS(&tls.Config{Certificates: []tls.Certificate{cert}, ClientAuth: tls.RequireAnyClientCert}, *tlsKex)
		if err != nil {
			return err
		}
		srv = NewAthenzServer(tenants, auth, RoleAuthorizer{Roles: DefaultRoles}, audit, limiter)
		if *delegation {
			log.Print("WARNING: -allow-delegation: a service with role reveal-delegate can act for any user")
			srv.AllowDelegation()
		}
		if *analystServices != "" {
			log.Printf("WARNING: -analyst-services: %s may reveal without a user identity", *analystServices)
			srv.AllowAnalystServices(strings.Split(*analystServices, ","))
		}
		banner = fmt.Sprintf("detokenizer (athenz mode, %d tenants)", len(tenants))
	default:
		return fmt.Errorf("unknown -mode %q", *mode)
	}

	srv.SetBatchLimits(*batchRate, *valuesPerHour)
	// A 5000-token batch allocates about 18 MB and little of it stays, so the default setting collects
	// garbage during nearly every batch. The limit keeps memory bounded when many arrive at once.
	if os.Getenv("GOGC") == "" && os.Getenv("GOMEMLIMIT") == "" {
		debug.SetGCPercent(400)
		debug.SetMemoryLimit(1 << 30)
	}

	hs := &http.Server{Addr: *listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: time.Minute, IdleTimeout: 2 * time.Minute, TLSConfig: tlsConfig}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Printf("%s listening on %s", banner, *listen)
	var err error
	if tlsConfig != nil {
		err = hs.ListenAndServeTLS("", "")
	} else {
		err = hs.ListenAndServe()
	}
	if !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// policyWarnings lists what an operator should know about athenz tenants' policies.
func policyWarnings(tenants map[string]*Tenant) []string {
	var out []string
	for name, t := range tenants {
		if t.Policy == nil {
			out = append(out, fmt.Sprintf("tenant %s has no policy.yaml: role %s reveals EVERY class; delegation and search are refused",
				name, DefaultRoles[ActionReveal]))
			continue
		}
		for _, g := range t.Policy.Grants {
			if g.Action == ActionDelegate && !slices.Contains(g.Classes, "*") {
				out = append(out, fmt.Sprintf("tenant %s: the classes of the delegate grant to %q are ignored in athenz mode: role %s delegates every class",
					name, g.Group, DefaultRoles[ActionDelegate]))
			}
		}
	}
	slices.Sort(out)
	return out
}

func loadAgentInto(t *Tenant, path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var ks tokencrypto.AgentKeyset
	if err := json.Unmarshal(data, &ks); err != nil {
		return err
	}
	for _, k := range ks.Classes {
		if cur, ok := t.Agent[k.Class]; !ok || k.Version > cur.Version {
			t.Agent[k.Class] = k
		}
	}
	return nil
}

// newAthenzAuth builds the verifier from the identity registry (tenants, ZTS issuer, JWKS, CA
// bundles) and the CA used to fetch JWKS from ZTS.
func newAthenzAuth(registryPath, ztsCAPath, namespace string) (Authenticator, error) {
	reg, err := registry.LoadFile(registryPath, registry.ProviderCapabilities{athenz.ProviderName: athenz.Capabilities})
	if err != nil {
		return nil, fmt.Errorf("identity registry: %w", err)
	}
	client := &http.Client{Timeout: 10 * time.Second}
	if ztsCAPath != "" {
		pem, err := os.ReadFile(ztsCAPath)
		if err != nil {
			return nil, err
		}
		pool, _, err := registry.ParsePEMBundle(pem)
		if err != nil {
			return nil, fmt.Errorf("zts ca: %w", err)
		}
		client.Transport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	}
	v, err := athenz.NewVerifier(athenz.VerifierConfig{Registry: reg, HTTPClient: client, Namespace: namespace,
		// The library does not know the user provider yet and refuses unknown ones. This lists it as a
		// device provider, so its users get the wrong kind there; isUser decides that here.
		DeviceAttestedProviders: []string{principal.DeviceAttestationProvider, useridentity.Provider}})
	if err != nil {
		return nil, err
	}
	return athenzAuth{v: v}, nil
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("dev detokenizer must listen on loopback, got %q", addr)
	}
	return nil
}
