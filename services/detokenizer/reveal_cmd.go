package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/athenz"
)

// revealCmd is the analyst client: it presents the analyst's Athenz workload certificate and a
// ZTS access token bound to it (scope <tenant>:role.cyber-analyst) and reveals one token.
//
//	detokenizer reveal -cert cert.pem -key key.pem -zts-url URL -zts-ca ca.pem -tenant T \
//	    -endpoint https://detokenizer:8443 -ca server-ca.pem -case CASE-1 -token 'tok:...~'
func revealCmd(args []string) error {
	fs := flag.NewFlagSet("reveal", flag.ExitOnError)
	certPath := fs.String("cert", "", "analyst workload certificate chain (PEM)")
	keyPath := fs.String("key", "", "analyst workload key (PEM)")
	ztsURL := fs.String("zts-url", "", "ZTS base URL")
	ztsCA := fs.String("zts-ca", "", "CA bundle for the ZTS server")
	tenant := fs.String("tenant", "", "Athenz domain (tenant)")
	role := fs.String("role", "cyber-analyst", "role to request")
	endpoint := fs.String("endpoint", "", "detokenizer base URL (https)")
	caPath := fs.String("ca", "", "CA bundle for the detokenizer server")
	caseID := fs.String("case", "", "case id (required)")
	token := fs.String("token", "", "token to reveal (tok:...~)")
	_ = fs.Parse(args)
	if *token == "" || *caseID == "" {
		return errors.New("reveal: -token and -case are required")
	}
	pool := func(path string) (*x509.CertPool, error) {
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
	ztsRoots, err := pool(*ztsCA)
	if err != nil {
		return err
	}
	roots, err := pool(*caPath)
	if err != nil {
		return err
	}
	cert := athenz.FileCertificate(*certPath, *keyPath)
	tp, err := athenz.NewTokenProvider(athenz.TokenProviderConfig{ZTSURL: *ztsURL, Certificate: cert, RootCAs: ztsRoots})
	if err != nil {
		return err
	}
	scope, err := athenz.RoleScope(*tenant, *role)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	at, err := tp.Token(ctx, adapter.TokenRequest{Scope: scope})
	if err != nil {
		return fmt.Errorf("access token: %w", err)
	}
	body, _ := json.Marshal(revealRequest{Token: *token, CaseID: *caseID})
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimSuffix(*endpoint, "/")+"/v1/reveal", bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+at.Value)
	req.Header.Set("Content-Type", "application/json")
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return cert() }}}}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(resp.Body)
	fmt.Printf("%d %s", resp.StatusCode, out)
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("reveal: %s", resp.Status)
	}
	return nil
}
