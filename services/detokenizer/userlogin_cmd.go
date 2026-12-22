package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"
	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/principal"
	"github.com/vertix/identity-platform/identity/registry"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

const (
	maxLogin   = 24 * time.Hour
	loginSlack = 5 * time.Second // clock and rounding differences with ZTS
)

type loginConfig struct {
	userCert, userKey, ztsURL, ztsCA string
	tenant, namespace, out           string
	roles                            []string
	expiry                           time.Duration
}

// userLogin turns a person's long-term certificate into a short-lived credential, the way an agent
// uses its device certificate: an attestation signed with the long-term key gets a certificate for a
// new key from ZTS, and that certificate gets an access token bound to it. Only the new key,
// certificate and token are written, so whoever receives the directory never has the long-term key.
//
//	detokenizer user-login -user-cert cert.pem -user-key key.pem -zts-url URL -zts-ca ca.pem \
//	    -tenant T -role cyber-analyst -out DIR [-expiry 60m]
func userLogin(args []string) error {
	fs := flag.NewFlagSet("user-login", flag.ExitOnError)
	var c loginConfig
	fs.StringVar(&c.userCert, "user-cert", "", "long-term user certificate (PEM)")
	fs.StringVar(&c.userKey, "user-key", "", "its private key (PEM); used here only, never copied")
	fs.StringVar(&c.ztsURL, "zts-url", "", "ZTS base URL")
	fs.StringVar(&c.ztsCA, "zts-ca", "", "CA bundle for the ZTS server")
	fs.StringVar(&c.tenant, "tenant", "", "Athenz domain (tenant)")
	roles := fs.String("role", "", "comma-separated roles to request")
	fs.StringVar(&c.namespace, "namespace", "dev", "SPIFFE namespace of the workload certificate")
	fs.StringVar(&c.out, "out", "", "directory for cert.pem, key.pem and token (0700)")
	fs.DurationVar(&c.expiry, "expiry", time.Hour, "lifetime of the credential, 1m to 24h")
	_ = fs.Parse(args)
	for name, v := range map[string]string{"user-cert": c.userCert, "user-key": c.userKey, "zts-url": c.ztsURL,
		"zts-ca": c.ztsCA, "tenant": c.tenant, "role": *roles, "out": c.out} {
		if v == "" {
			return fmt.Errorf("user-login: -%s is required", name)
		}
	}
	c.roles = strings.Split(*roles, ",")
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	leaf, err := c.login(ctx)
	if err != nil {
		return fmt.Errorf("user-login: %w", err)
	}
	fmt.Printf("%s with %s until %s: %s\n", leaf.Subject.CommonName, strings.Join(c.roles, ", "), leaf.NotAfter.Local().Format(time.RFC3339), c.out)
	return nil
}

func (c *loginConfig) login(ctx context.Context) (*x509.Certificate, error) {
	if c.expiry < time.Minute || c.expiry > maxLogin {
		return nil, fmt.Errorf("-expiry must be from 1m to %s", maxLogin)
	}
	scope := make([]string, len(c.roles))
	for i, r := range c.roles {
		var err error
		if scope[i], err = athenz.RoleScope(c.tenant, r); err != nil {
			return nil, err
		}
	}
	long, err := tls.LoadX509KeyPair(c.userCert, c.userKey)
	if err != nil {
		return nil, fmt.Errorf("long-term credential: %w", err)
	}
	trustDomain, name, err := useridentity.FromLongTerm(long.Leaf)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", c.userCert, err)
	}
	if !strings.HasPrefix(trustDomain, c.tenant+".") {
		return nil, fmt.Errorf("%s belongs to %s, not to tenant %s", c.userCert, trustDomain, c.tenant)
	}
	if now := time.Now(); now.After(long.Leaf.NotAfter) || now.Before(long.Leaf.NotBefore) {
		return nil, fmt.Errorf("%s is valid from %s to %s only", c.userCert, long.Leaf.NotBefore.Format(time.RFC3339), long.Leaf.NotAfter.Format(time.RFC3339))
	}
	caPEM, err := os.ReadFile(c.ztsCA)
	if err != nil {
		return nil, err
	}
	ztsRoots, n, err := registry.ParsePEMBundle(caPEM)
	if err != nil || n == 0 {
		return nil, fmt.Errorf("%s has no usable CA certificate", c.ztsCA)
	}
	if err := c.prepareOut(); err != nil { // before ZTS issues anything
		return nil, err
	}

	cert, err := c.certificate(ctx, long, trustDomain, name, ztsRoots)
	if err != nil {
		return nil, err
	}
	token, err := c.token(ctx, cert, strings.Join(scope, " "), ztsRoots)
	if err != nil {
		return nil, err
	}
	return cert.Leaf, c.write(cert, token)
}

// certificate registers a new instance of the user with ZTS. Every login is its own instance, with a
// random id, so the audit log and a revocation can tell them apart.
func (c *loginConfig) certificate(ctx context.Context, long tls.Certificate, trustDomain, name string, ztsRoots *x509.CertPool) (*tls.Certificate, error) {
	longKey, ok := long.PrivateKey.(crypto.Signer)
	if !ok {
		return nil, errors.New("the long-term key cannot sign")
	}
	chain := make([]*x509.Certificate, len(long.Certificate))
	for i, der := range long.Certificate {
		var err error
		if chain[i], err = x509.ParseCertificate(der); err != nil {
			return nil, fmt.Errorf("%s: %w", c.userCert, err)
		}
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	var suffix [8]byte
	if _, err := rand.Read(suffix[:]); err != nil {
		return nil, err
	}
	subject := principal.Principal{Tenant: c.tenant}
	subject.Name = useridentity.Principal(c.tenant, name)
	subject.InstanceID = name + "-" + hex.EncodeToString(suffix[:])
	subject.SPIFFEID = principal.WorkloadSPIFFEID(trustDomain, c.namespace, subject.Name)
	spiffe, err := url.Parse(subject.SPIFFEID)
	if err != nil {
		return nil, err
	}
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: subject.Name},
		URIs:    []*url.URL{spiffe, {Scheme: "athenz", Host: "instanceid", Path: "/" + useridentity.Provider + "/" + subject.InstanceID}},
	}, key)
	if err != nil {
		return nil, err
	}
	issuer, err := athenz.NewInstanceIssuer(athenz.InstanceIssuerConfig{ZTSURL: c.ztsURL, RootCAs: ztsRoots,
		Provider: useridentity.Provider, ExpiryMinutes: int(c.expiry / time.Minute),
		// The attestation format is the device provider's; its audience is this provider, so neither
		// provider accepts one made for the other.
		Attest: athenz.DeviceAttestation(chain, longKey, nil)})
	if err != nil {
		return nil, err
	}
	issued, err := issuer.IssueX509(ctx, csr, subject)
	if err != nil {
		return nil, err
	}
	leaf := issued[0]
	id, err := principal.SingleSPIFFEID(leaf)
	if err != nil || id.String() != subject.SPIFFEID || leaf.Subject.CommonName != subject.Name || principal.InstanceProvider(leaf) != useridentity.Provider {
		return nil, fmt.Errorf("ZTS issued a certificate that does not name %s", subject.Name)
	}
	if leaf.NotAfter.After(time.Now().Add(c.expiry + time.Minute)) {
		return nil, fmt.Errorf("ZTS issued a certificate until %s, longer than -expiry %s: refused", leaf.NotAfter.Format(time.RFC3339), c.expiry)
	}
	cert := &tls.Certificate{PrivateKey: key, Leaf: leaf}
	for _, x := range issued {
		cert.Certificate = append(cert.Certificate, x.Raw)
	}
	return cert, nil
}

// token gets the access token and checks what the caller relies on: it does not outlive the
// certificate, and it holds every role asked for (ZTS drops those the user does not have).
func (c *loginConfig) token(ctx context.Context, cert *tls.Certificate, scope string, ztsRoots *x509.CertPool) (string, error) {
	left := time.Until(cert.Leaf.NotAfter) - loginSlack
	if left < time.Second {
		return "", errors.New("ZTS issued a certificate that expires at once")
	}
	tp, err := athenz.NewTokenProvider(athenz.TokenProviderConfig{ZTSURL: c.ztsURL, RootCAs: ztsRoots, ExpiresIn: int(left / time.Second),
		Certificate: func() (*tls.Certificate, error) { return cert, nil }})
	if err != nil {
		return "", err
	}
	at, err := tp.Token(ctx, adapter.TokenRequest{Scope: scope})
	if err != nil {
		return "", fmt.Errorf("access token for %s: %w", scope, err)
	}
	parsed, err := jwt.ParseSigned(at.Value, athenz.AllowedAlgorithms)
	if err != nil {
		return "", errors.New("ZTS returned an access token that is not a signed JWT")
	}
	// Unverified: the detokenizer verifies it. This only spares the user a confusing 401 or 403 later.
	var std jwt.Claims
	var ext struct {
		Roles []string `json:"scp"`
	}
	if err := parsed.UnsafeClaimsWithoutVerification(&std, &ext); err != nil || std.Expiry == nil {
		return "", errors.New("ZTS returned an access token without readable claims")
	}
	if std.Expiry.Time().After(cert.Leaf.NotAfter) {
		return "", errors.New("ZTS returned an access token that outlives its certificate: refused")
	}
	for _, r := range c.roles {
		if !slices.Contains(ext.Roles, r) && !slices.Contains(ext.Roles, c.tenant+":role."+r) {
			return "", fmt.Errorf("%s does not hold role %s in %s", cert.Leaf.Subject.CommonName, r, c.tenant)
		}
	}
	return at.Value, nil
}

// prepareOut makes the output directory and refuses one that others can read, or that holds the
// long-term credential: the directory goes to Spark, and key.pem there would be overwritten.
func (c *loginConfig) prepareOut() error {
	if err := os.MkdirAll(c.out, 0o700); err != nil {
		return err
	}
	st, err := os.Lstat(c.out)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm()&0o077 != 0 {
		return fmt.Errorf("-out %s must be a directory with mode 0700", c.out)
	}
	out, err := realPath(c.out)
	if err != nil {
		return err
	}
	for _, f := range []string{c.userCert, c.userKey} {
		f, err := realPath(f)
		if err != nil {
			return err
		}
		if rel, err := filepath.Rel(out, f); err == nil && filepath.IsLocal(rel) {
			return fmt.Errorf("-out %s holds the long-term credential: choose another directory", c.out)
		}
	}
	return nil
}

func realPath(p string) (string, error) {
	p, err := filepath.Abs(p)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(p)
}

// write replaces the three files. All are complete on disk before the first rename, and the key goes
// first as in identity-agent, so a reader sees a mixed set only between two renames.
func (c *loginConfig) write(cert *tls.Certificate, token string) error {
	keyDER, err := x509.MarshalPKCS8PrivateKey(cert.PrivateKey)
	if err != nil {
		return err
	}
	var chain []byte
	for _, der := range cert.Certificate {
		chain = append(chain, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})...)
	}
	files := []struct {
		name string
		data []byte
		tmp  string
	}{
		{name: "key.pem", data: pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})},
		{name: "cert.pem", data: chain},
		{name: "token", data: []byte(token)},
	}
	for i := range files {
		f, err := os.CreateTemp(c.out, "."+files[i].name+".*") // 0600
		if err != nil {
			return err
		}
		defer os.Remove(f.Name()) // gone after the rename
		_, err = f.Write(files[i].data)
		if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
			return err
		}
		files[i].tmp = f.Name()
	}
	for _, f := range files {
		if err := os.Rename(f.tmp, filepath.Join(c.out, f.name)); err != nil {
			return err
		}
	}
	return nil
}
