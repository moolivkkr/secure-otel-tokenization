package ztslocal

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"io/fs"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"time"
)

const (
	// Long, so that a saved directory still works when it is used again much later.
	caLife       = 10 * 365 * 24 * time.Hour
	longTermLife = 2 * 365 * 24 * time.Hour
	renewBefore  = 7 * 24 * time.Hour // long-term and server certificates, at start
	backdate     = time.Minute        // tolerated clock difference
)

type authority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func serial() (*big.Int, error) { return rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 126)) }

func certPEM(der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

// loadPair returns nil without an error if there is no such pair yet.
func loadPair(certPath, keyPath string) (*tls.Certificate, error) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return &pair, err
}

func writePair(certPath, keyPath string, der []byte, key *ecdsa.PrivateKey) error {
	kd, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd}), 0o600); err != nil {
		return err
	}
	return os.WriteFile(certPath, certPEM(der), 0o600)
}

// openCA loads the CA in <base>.pem and <base>.key, or creates it.
func openCA(base, name string) (*authority, error) {
	certPath, keyPath := base+".pem", base+".key"
	pair, err := loadPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", certPath, err)
	}
	if pair != nil {
		key, ok := pair.PrivateKey.(*ecdsa.PrivateKey)
		if !ok || !pair.Leaf.IsCA || time.Now().After(pair.Leaf.NotAfter) {
			return nil, fmt.Errorf("%s is not a valid CA: delete the directory to start again", certPath)
		}
		return &authority{cert: pair.Leaf, key: key, pem: certPEM(pair.Leaf.Raw)}, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{SerialNumber: sn, Subject: pkix.Name{CommonName: name, Organization: []string{"ztslocal, development only"}},
		NotBefore: now.Add(-backdate), NotAfter: now.Add(caLife), IsCA: true, BasicConstraintsValid: true,
		MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return &authority{cert: cert, key: key, pem: certPEM(der)}, writePair(certPath, keyPath, der, key)
}

// issue signs an end-entity certificate for pub. It never outlives the CA.
func (ca *authority) issue(tmpl x509.Certificate, pub any) ([]byte, error) {
	sn, err := serial()
	if err != nil {
		return nil, err
	}
	tmpl.SerialNumber, tmpl.KeyUsage, tmpl.BasicConstraintsValid = sn, x509.KeyUsageDigitalSignature, true
	if tmpl.NotBefore.IsZero() {
		tmpl.NotBefore = time.Now().Add(-backdate)
	}
	if tmpl.NotAfter.After(ca.cert.NotAfter) {
		tmpl.NotAfter = ca.cert.NotAfter
	}
	return x509.CreateCertificate(rand.Reader, &tmpl, ca.cert, pub, ca.key)
}

// ensure keeps the certificate at the path if it still fits tmpl, else issues a new one, for the same
// key if there is one: the token signing key must survive the renewal of its certificate.
func (ca *authority) ensure(certPath, keyPath string, tmpl x509.Certificate) error {
	pair, err := loadPair(certPath, keyPath)
	if err == nil && pair != nil && ca.fits(pair.Leaf, &tmpl) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(certPath), 0o700); err != nil {
		return err
	}
	var key *ecdsa.PrivateKey
	if err == nil && pair != nil {
		key, _ = pair.PrivateKey.(*ecdsa.PrivateKey)
	}
	if key == nil {
		if key, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
			return err
		}
	}
	tmpl.NotAfter = time.Now().Add(longTermLife)
	der, err := ca.issue(tmpl, &key.PublicKey)
	if err != nil {
		return err
	}
	return writePair(certPath, keyPath, der, key)
}

func (ca *authority) fits(c, tmpl *x509.Certificate) bool {
	return c.CheckSignatureFrom(ca.cert) == nil && time.Until(c.NotAfter) > renewBefore &&
		c.Subject.CommonName == tmpl.Subject.CommonName &&
		slices.Equal(c.DNSNames, tmpl.DNSNames) &&
		slices.EqualFunc(c.URIs, tmpl.URIs, func(a, b *url.URL) bool { return a.String() == b.String() })
}

// serverTemplate is a local TLS server, also as containers on this machine reach it.
func serverTemplate(name string) x509.Certificate {
	return x509.Certificate{Subject: pkix.Name{CommonName: name}, DNSNames: []string{"localhost", "host.docker.internal"},
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1).To4()}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
}

// longTermTemplate is a certificate with one identity, spiffe://<trust domain>/<kind>/<name>.
func longTermTemplate(trustDomain, kind, name string) x509.Certificate {
	t := x509.Certificate{Subject: pkix.Name{CommonName: name},
		URIs:        []*url.URL{{Scheme: "spiffe", Host: trustDomain, Path: "/" + kind + "/" + name}},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	if kind == "device" { // the host name its services may use
		t.DNSNames = []string{name + "." + trustDomain}
	}
	return t
}

func pool(ca *authority) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}
