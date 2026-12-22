// Package ztslocal is a development stand-in for Athenz ZTS, the vertix instance providers and the
// certificate authority behind them. It speaks the parts of the ZTS protocol that the identity
// library uses, and applies the provider rules of lakehouse/CONTRACTS.md 6.3, so that the
// detokenizer, user-login, identity-agent and the collector run unchanged against it.
//
// NEVER FOR PRODUCTION: CA, user and device keys are files in one directory, nothing is revoked,
// device keys need no hardware, and whoever can edit the configuration file grants every role.
package ztslocal

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/attestor"
	"github.com/vertix/identity-platform/identity/attestor/instance"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

const (
	maxBody        = 256 << 10
	defaultMinutes = 60 // certificates and tokens
	maxMinutes     = 24 * 60
)

// Server is the stand-in. Create it with New.
type Server struct {
	cfg       *Config
	issuer    string
	tenants   map[string]*authority
	providers map[string]instance.Provider
	members   map[string]map[string][]string // tenant -> role -> principals
	signer    jose.Signer
	jwks      []byte
	server    tls.Certificate
	mux       *http.ServeMux
}

// New opens or creates the state in dir and writes the files listed in cmd/ztslocal. baseURL is where
// the server will be reached, https://127.0.0.1:<port>; it becomes the token issuer.
func New(dir string, cfg *Config, baseURL string) (*Server, error) {
	if err := cfg.check(); err != nil {
		return nil, err
	}
	s := &Server{cfg: cfg, issuer: baseURL + "/zts/v1", tenants: map[string]*authority{}, members: map[string]map[string][]string{}}
	if err := os.MkdirAll(filepath.Join(dir, "detokenizer"), 0o700); err != nil {
		return nil, err
	}
	platform, err := openCA(filepath.Join(dir, "platform-ca"), "platform CA")
	if err != nil {
		return nil, err
	}
	for name, base := range map[string]string{"zts": filepath.Join(dir, "zts"), "detokenizer": filepath.Join(dir, "detokenizer", "server")} {
		if err := platform.ensure(base+".pem", base+".key", serverTemplate(name)); err != nil {
			return nil, err
		}
	}
	if s.server, err = tls.LoadX509KeyPair(filepath.Join(dir, "zts.pem"), filepath.Join(dir, "zts.key")); err != nil {
		return nil, err
	}
	// The key is all that matters of this pair: it signs tokens.
	if err := platform.ensure(filepath.Join(dir, "token-signing.pem"), filepath.Join(dir, "token-signing.key"), x509.Certificate{Subject: pkix.Name{CommonName: "token signing"}}); err != nil {
		return nil, err
	}
	if err := s.openSigner(filepath.Join(dir, "token-signing.pem"), filepath.Join(dir, "token-signing.key")); err != nil {
		return nil, err
	}

	anchors := []attestor.TenantConfig{}
	roots := map[string]*x509.CertPool{}
	for tenant, t := range cfg.Tenants {
		td, base := principal.TrustDomainFor(tenant, cfg.BaseDomain), filepath.Join(dir, "tenants", tenant)
		if err := os.MkdirAll(base, 0o700); err != nil {
			return nil, err
		}
		ca, err := openCA(filepath.Join(base, "ca"), tenant+" CA")
		if err != nil {
			return nil, err
		}
		s.tenants[tenant], roots[tenant] = ca, pool(ca)
		anchors = append(anchors, attestor.TenantConfig{Tenant: tenant, TrustDomain: td, AnchorsPEM: ca.pem})
		longTerm := func(kind, name string) error {
			d := filepath.Join(base, kind+"s", name)
			return ca.ensure(filepath.Join(d, "cert.pem"), filepath.Join(d, "key.pem"), longTermTemplate(td, kind, name))
		}
		members := map[string][]string{}
		for user, held := range t.Users {
			if err := longTerm("user", user); err != nil {
				return nil, err
			}
			for _, r := range held {
				members[r] = append(members[r], useridentity.Principal(tenant, user))
			}
		}
		for service, held := range t.Services {
			for _, r := range held {
				members[r] = append(members[r], tenant+"."+service)
			}
		}
		for _, d := range t.Devices {
			if err := longTerm("device", d); err != nil {
				return nil, err
			}
		}
		s.members[tenant] = members
	}
	devices, err := attestor.New(attestor.Config{Provider: principal.DeviceAttestationProvider, BaseDomain: cfg.BaseDomain, Tenants: anchors,
		DeviceKeyPolicy: attestor.DeviceKeyAllowSoftware, Revocation: attestor.RevocationDisabled}) // keys are files, no OCSP here
	if err != nil {
		return nil, err
	}
	s.providers = map[string]instance.Provider{
		principal.DeviceAttestationProvider: attestor.DeviceProvider{A: devices},
		useridentity.Provider:               userProvider{baseDomain: cfg.BaseDomain, roots: roots, fresh: devices},
	}
	if err := s.writeRegistry(filepath.Join(dir, "detokenizer", "identity-registry.json")); err != nil {
		return nil, err
	}
	s.mux = http.NewServeMux()
	s.mux.HandleFunc("POST /zts/v1/instance", s.register)
	s.mux.HandleFunc("POST /zts/v1/instance/{provider}/{domain}/{service}/{id}", s.refresh)
	s.mux.HandleFunc("POST /zts/v1/oauth2/token", s.token)
	s.mux.HandleFunc("GET /zts/v1/oauth2/keys", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(s.jwks)
	})
	s.mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	return s, nil
}

// TLSConfig asks for a client certificate without requiring one: registration has none yet.
func (s *Server) TLSConfig() *tls.Config {
	return &tls.Config{MinVersion: tls.VersionTLS12, Certificates: []tls.Certificate{s.server}, ClientAuth: tls.RequestClientCert}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxBody)
	s.mux.ServeHTTP(w, r)
}

func (s *Server) openSigner(certPath, keyPath string) error {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return err
	}
	key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return errors.New("token signing key is not ECDSA")
	}
	thumb, err := (&jose.JSONWebKey{Key: &key.PublicKey}).Thumbprint(crypto.SHA256) // of the key, so it outlives the certificate
	if err != nil {
		return err
	}
	kid := base64.RawURLEncoding.EncodeToString(thumb)
	s.jwks, err = json.Marshal(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: kid, Algorithm: string(jose.ES256), Use: "sig"}}})
	if err != nil {
		return err
	}
	s.signer, err = jose.NewSigner(jose.SigningKey{Algorithm: jose.ES256, Key: jose.JSONWebKey{Key: key, KeyID: kid}}, (&jose.SignerOptions{}).WithType("at+jwt"))
	return err
}

// writeRegistry writes what the detokenizer needs to trust this server (serve -identity-registry).
func (s *Server) writeRegistry(path string) error {
	var c registry.Config
	for tenant, ca := range s.tenants {
		c.Tenants = append(c.Tenants, registry.TenantConfig{Tenant: tenant, Issuers: []registry.IssuerConfig{{
			Issuer: s.issuer, Provider: athenz.ProviderName, JWKSURI: s.issuer + "/oauth2/keys?rfc=true", Audiences: []string{tenant},
			X509BundlePEM: string(ca.pem), SPIFFETrustDomain: principal.TrustDomainFor(tenant, s.cfg.BaseDomain),
			RequiredCapabilities: []string{"mtls_client_auth", "cert_bound_tokens"},
		}}})
	}
	slices.SortFunc(c.Tenants, func(a, b registry.TenantConfig) int { return strings.Compare(a.Tenant, b.Tenant) })
	data, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

// refusal is an error the client is told, in the Athenz shape.
type refusal struct {
	status int
	msg    string
}

func (r refusal) Error() string { return r.msg }

func refuse(status int, msg string) error { return refusal{status, msg} }

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, err error) {
	r := refusal{http.StatusInternalServerError, "internal error"}
	errors.As(err, &r)
	writeJSON(w, r.status, map[string]any{"code": r.status, "message": r.msg})
}

type instanceRequest struct {
	Provider        string `json:"provider"`
	Domain          string `json:"domain"`
	Service         string `json:"service"`
	AttestationData string `json:"attestationData"`
	CSR             string `json:"csr"`
	Hostname        string `json:"hostname"`
	ExpiryTime      int    `json:"expiryTime"` // minutes

	instanceID string // refresh: the one in the path
}

func (s *Server) register(w http.ResponseWriter, r *http.Request) {
	var req instanceRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeError(w, refuse(http.StatusBadRequest, "malformed request"))
		return
	}
	s.instance(w, r, http.StatusCreated, &req)
}

// refresh replaces the certificate of an instance. The current one authenticates the request and must
// be that instance's; the attestation is checked again in full.
func (s *Server) refresh(w http.ResponseWriter, r *http.Request) {
	var req instanceRequest
	if json.NewDecoder(r.Body).Decode(&req) != nil {
		writeError(w, refuse(http.StatusBadRequest, "malformed request"))
		return
	}
	req.Provider, req.Domain, req.Service, req.instanceID = r.PathValue("provider"), r.PathValue("domain"), r.PathValue("service"), r.PathValue("id")
	leaf, _, err := s.authenticate(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if leaf.Subject.CommonName != req.Domain+"."+req.Service || !slices.Contains(uris(leaf.URIs), instanceURI(req.Provider, req.instanceID)) {
		writeError(w, refuse(http.StatusForbidden, "the client certificate is not this instance's"))
		return
	}
	s.instance(w, r, http.StatusOK, &req)
}

func (s *Server) instance(w http.ResponseWriter, r *http.Request, status int, req *instanceRequest) {
	name := req.Domain + "." + req.Service
	cert, id, err := s.issue(r.Context(), req)
	if err != nil {
		log.Printf("%s %q by %q refused: %v", r.Method, name, req.Provider, err)
		var rej *instance.Error
		if errors.As(err, &rej) { // like the real provider: the reason only
			err = refuse(http.StatusForbidden, "attestation rejected: "+rej.Reason)
		}
		writeError(w, err)
		return
	}
	log.Printf("certificate for %s, instance %s", name, id)
	tenant, _ := principal.TenantFromAthenzDomain(req.Domain)
	writeJSON(w, status, map[string]string{"provider": req.Provider, "name": name, "instanceId": id,
		"x509Certificate": string(cert), "x509CertificateSigner": string(s.tenants[tenant].pem)})
}

// mayLaunch is the launch policy of the tenant's domain in ZMS: devices run the tenant's services,
// the user provider runs its users.
func (s *Server) mayLaunch(provider, domain, service string) (tenant string, ok bool) {
	tenant, err := principal.TenantFromAthenzDomain(domain)
	if err != nil {
		return "", false
	}
	t := s.cfg.Tenants[tenant]
	switch {
	case provider == principal.DeviceAttestationProvider && domain == tenant:
		_, ok = t.Services[service]
	case provider == useridentity.Provider && domain == useridentity.Domain(tenant):
		_, ok = t.Users[service]
	}
	return tenant, ok
}

// issue checks the request the way ZTS does, asks the provider, and signs.
func (s *Server) issue(ctx context.Context, req *instanceRequest) (certificate []byte, id string, err error) {
	provider, ok := s.providers[req.Provider]
	if !ok {
		return nil, "", refuse(http.StatusForbidden, "unknown instance provider")
	}
	tenant, ok := s.mayLaunch(req.Provider, req.Domain, req.Service)
	if !ok {
		return nil, "", refuse(http.StatusForbidden, "the provider may not launch this service")
	}
	name := req.Domain + "." + req.Service
	block, _ := pem.Decode([]byte(req.CSR))
	if block == nil {
		return nil, "", refuse(http.StatusBadRequest, "no CSR")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil || csr.CheckSignature() != nil {
		return nil, "", refuse(http.StatusBadRequest, "invalid CSR")
	}
	spiffe := principal.WorkloadSPIFFEID(principal.TrustDomainFor(tenant, s.cfg.BaseDomain), s.cfg.Namespace, name)
	id, host, err := csrNames(csr, req.Provider, name, spiffe)
	if err != nil {
		return nil, "", refuse(http.StatusBadRequest, err.Error())
	}
	if req.instanceID != "" && id != req.instanceID {
		return nil, "", refuse(http.StatusForbidden, "the CSR is for another instance")
	}
	pub, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, "", refuse(http.StatusBadRequest, "invalid CSR key")
	}
	confirm := instance.Request{Provider: req.Provider, Domain: req.Domain, Service: req.Service, AttestationData: req.AttestationData,
		InstanceID: id, CSRPublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pub})),
		SANURIs: uris(csr.URIs), SANDNS: csr.DNSNames, Hostname: req.Hostname, CertHostname: host, Refresh: req.instanceID != ""}
	res, err := provider.Confirm(ctx, confirm)
	if err != nil {
		return nil, "", err
	}
	if err := instance.CheckAssuranceMarker(confirm, res.Assurance); err != nil {
		return nil, "", err
	}
	minutes := req.ExpiryTime
	if minutes <= 0 {
		minutes = defaultMinutes
	}
	notAfter := time.Now().Add(time.Duration(min(minutes, maxMinutes)) * time.Minute)
	if res.NotAfter.Before(notAfter) { // not longer than the long-term certificate behind it
		notAfter = res.NotAfter
	}
	der, err := s.tenants[tenant].issue(x509.Certificate{Subject: pkix.Name{CommonName: name}, URIs: csr.URIs, DNSNames: csr.DNSNames,
		NotAfter: notAfter, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, csr.PublicKey)
	if err != nil {
		return nil, "", err
	}
	return certPEM(der), id, nil
}

// csrNames checks that a CSR names exactly the service asked for, and returns its instance and host.
func csrNames(csr *x509.CertificateRequest, provider, name, spiffe string) (id, host string, err error) {
	if csr.Subject.CommonName != name {
		return "", "", errors.New("the CSR's CN is not the service")
	}
	if len(csr.IPAddresses) != 0 || len(csr.EmailAddresses) != 0 {
		return "", "", errors.New("the CSR has IP or email names")
	}
	nSPIFFE := 0
	for _, u := range csr.URIs {
		switch {
		case u.Scheme == "spiffe" && u.String() == spiffe:
			nSPIFFE++
		case u.Scheme == "athenz" && u.Host == "instanceid" && id == "":
			var ok bool
			if id, ok = strings.CutPrefix(u.String(), instanceURI(provider, "")); !ok || id == "" || strings.Contains(id, "/") {
				return "", "", errors.New("the CSR names another instance provider")
			}
		case u.Scheme == "athenz" && u.Host == "hostname" && host == "":
			host = strings.TrimPrefix(u.Path, "/")
		case strings.HasPrefix(u.String(), principal.AssuranceURIPrefix): // CheckAssuranceMarker
		default:
			return "", "", errors.New("the CSR has an unexpected URI name")
		}
	}
	if nSPIFFE != 1 || id == "" {
		return "", "", errors.New("the CSR needs exactly the SPIFFE ID of the service and one instance id")
	}
	return id, host, nil
}

func instanceURI(provider, id string) string { return "athenz://instanceid/" + provider + "/" + id }

// authenticate identifies the caller by its workload certificate; TLS has proved that it holds the
// key. A long-term certificate has the same CA but no instance, and gets nowhere.
func (s *Server) authenticate(r *http.Request) (*x509.Certificate, string, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, "", refuse(http.StatusUnauthorized, "client certificate required")
	}
	leaf := r.TLS.PeerCertificates[0]
	name := leaf.Subject.CommonName
	tenant, err := principal.TenantFromAthenzDomain(name)
	ca := s.tenants[tenant]
	if err != nil || ca == nil {
		return nil, "", refuse(http.StatusUnauthorized, "unknown client certificate")
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool(ca), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	if err != nil || principal.InstanceProvider(leaf) == "" ||
		!slices.Contains(uris(leaf.URIs), principal.WorkloadSPIFFEID(principal.TrustDomainFor(tenant, s.cfg.BaseDomain), s.cfg.Namespace, name)) {
		return nil, "", refuse(http.StatusUnauthorized, "not a valid workload certificate")
	}
	return leaf, name, nil
}

// token issues an access token bound to the caller's certificate, with those of the requested roles
// that the caller holds.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	leaf, name, err := s.authenticate(r)
	if err != nil {
		writeError(w, err)
		return
	}
	if err := r.ParseForm(); err != nil || r.PostForm.Get("grant_type") != "client_credentials" {
		writeError(w, refuse(http.StatusBadRequest, "grant_type must be client_credentials"))
		return
	}
	domain, roles, complete, err := s.grant(name, r.PostForm.Get("scope"))
	if err != nil {
		log.Printf("token for %s refused: %v", name, err)
		writeError(w, err)
		return
	}
	seconds := defaultMinutes * 60
	if v := r.PostForm.Get("expires_in"); v != "" {
		if seconds, err = strconv.Atoi(v); err != nil || seconds <= 0 {
			writeError(w, refuse(http.StatusBadRequest, "invalid expires_in"))
			return
		}
	}
	now := time.Now()
	seconds = min(seconds, maxMinutes*60, int(leaf.NotAfter.Sub(now)/time.Second))
	if seconds <= 0 {
		writeError(w, refuse(http.StatusUnauthorized, "the client certificate is about to expire"))
		return
	}
	scope := make([]string, len(roles))
	for i, role := range roles {
		scope[i] = domain + ":role." + role
	}
	tok, err := jwt.Signed(s.signer).Claims(map[string]any{"ver": 1, "iss": s.issuer, "aud": domain, "sub": name, "client_id": name, "uid": name,
		"iat": now.Unix(), "exp": now.Unix() + int64(seconds), "scp": roles, "scope": strings.Join(roles, " "),
		"cnf": map[string]string{"x5t#S256": principal.CertThumbprint(leaf)}}).Serialize()
	if err != nil {
		writeError(w, err)
		return
	}
	resp := map[string]any{"access_token": tok, "token_type": "Bearer", "expires_in": seconds}
	if !complete {
		resp["scope"] = strings.Join(scope, " ")
	}
	log.Printf("token for %s: %s", name, strings.Join(scope, " "))
	writeJSON(w, http.StatusOK, resp)
}

// grant resolves a scope ("<domain>:role.<r> ..." or "<domain>:domain", one domain) to the roles that
// name holds; complete is false if it asked for more.
func (s *Server) grant(name, scope string) (domain string, roles []string, complete bool, err error) {
	if athenz.ValidateScope(scope) != nil {
		return "", nil, false, refuse(http.StatusBadRequest, "invalid scope")
	}
	complete = true
	for _, e := range strings.Fields(scope) {
		d, what, _ := strings.Cut(e, ":")
		if domain != "" && d != domain {
			return "", nil, false, refuse(http.StatusBadRequest, "a scope may name one domain only")
		}
		domain = d
		role, isRole := strings.CutPrefix(what, "role.")
		switch {
		case isRole && slices.Contains(s.members[d][role], name):
			roles = append(roles, role)
		case what == "domain":
			for r, members := range s.members[d] {
				if slices.Contains(members, name) {
					roles = append(roles, r)
				}
			}
		default:
			complete = false
		}
	}
	slices.Sort(roles)
	if roles = slices.Compact(roles); len(roles) == 0 {
		return "", nil, false, refuse(http.StatusForbidden, name+" holds none of the requested roles")
	}
	return domain, roles, complete, nil
}

func uris[U fmt.Stringer](us []U) []string {
	out := make([]string, len(us))
	for i, u := range us {
		out[i] = u.String()
	}
	return out
}
