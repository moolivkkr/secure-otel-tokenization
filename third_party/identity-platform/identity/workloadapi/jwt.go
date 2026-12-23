package workloadapi

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/vertix/identity-platform/identity/principal"
)

// JWTMinter obtains a JWT-SVID for spiffeID with the given audiences (the STS JWT-SVID endpoint).
type JWTMinter interface {
	MintJWTSVID(ctx context.Context, spiffeID string, audience []string) (string, error)
}

// HTTPMinter calls the STS JWT-SVID endpoint over mTLS with the agent's current certificate:
//
//	POST <URL>  Content-Type: application/json  {"audience": ["..."], "spiffe_id": "spiffe://..."}
//	200         {"svid": "<compact JWS>"}   (an RFC 8693-style {"access_token": "..."} is accepted too)
//
// The STS authenticates the caller by its certificate and must refuse a spiffe_id it does not hold.
type HTTPMinter struct {
	URL string
	// GetClientCertificate returns the agent's current certificate (agentid.Identity.GetClientCertificate).
	GetClientCertificate func(*tls.CertificateRequestInfo) (*tls.Certificate, error)
	// RootCAs returns the CA pool for the STS server certificate (re-read on every call).
	RootCAs func() *x509.CertPool
	Timeout time.Duration // default 15s
}

// MintJWTSVID implements JWTMinter.
func (m *HTTPMinter) MintJWTSVID(ctx context.Context, spiffeID string, audience []string) (string, error) {
	if !strings.HasPrefix(m.URL, "https://") {
		return "", errors.New("workloadapi: JWT-SVID endpoint must be https://")
	}
	body, _ := json.Marshal(map[string]any{"audience": audience, "spiffe_id": spiffeID})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.URL, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	tc := &tls.Config{MinVersion: tls.VersionTLS12, GetClientCertificate: m.GetClientCertificate}
	if m.RootCAs != nil {
		tc.RootCAs = m.RootCAs()
	}
	timeout := m.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	c := &http.Client{Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tc}}
	resp, err := c.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("workloadapi: JWT-SVID endpoint: HTTP %d", resp.StatusCode)
	}
	var out struct {
		SVID        string `json:"svid"`
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(b, &out); err != nil {
		return "", fmt.Errorf("workloadapi: JWT-SVID endpoint: %w", err)
	}
	if out.SVID == "" {
		out.SVID = out.AccessToken
	}
	if out.SVID == "" {
		return "", errors.New("workloadapi: JWT-SVID endpoint returned no token")
	}
	return out.SVID, nil
}

// jwtSVIDAlgs are the JWS algorithms the JWT-SVID specification allows (no HMAC, no "none").
var jwtSVIDAlgs = []jose.SignatureAlgorithm{jose.RS256, jose.RS384, jose.RS512, jose.ES256, jose.ES384, jose.ES512,
	jose.PS256, jose.PS384, jose.PS512}

// clockSkew is the leeway for exp/nbf/iat.
const clockSkew = 30 * time.Second

// ValidateJWTSVID verifies a JWT-SVID against the JWT authorities of the subject's trust domain: alg in
// the JWT-SVID allow-list, kid present and known, signature, exp present and not passed, nbf/iat not in
// the future, sub a valid SPIFFE ID, audience among aud. It returns the SPIFFE ID and all claims.
func ValidateJWTSVID(token, audience string, bundles map[string]*jose.JSONWebKeySet, now time.Time) (string, map[string]any, error) {
	if audience == "" {
		return "", nil, errors.New("audience must be specified")
	}
	tok, err := jwt.ParseSigned(token, jwtSVIDAlgs)
	if err != nil {
		return "", nil, fmt.Errorf("parse JWT-SVID: %w", err)
	}
	if len(tok.Headers) != 1 || tok.Headers[0].KeyID == "" {
		return "", nil, errors.New("JWT-SVID header has no kid")
	}
	var unverified jwt.Claims
	if err := tok.UnsafeClaimsWithoutVerification(&unverified); err != nil {
		return "", nil, fmt.Errorf("JWT-SVID claims: %w", err)
	}
	id, err := principal.ParseSPIFFEID(unverified.Subject)
	if err != nil {
		return "", nil, fmt.Errorf("JWT-SVID sub: %w", err)
	}
	set := bundles[id.TrustDomain]
	if set == nil {
		return "", nil, fmt.Errorf("no JWT authorities for trust domain %q", id.TrustDomain)
	}
	keys := set.Key(tok.Headers[0].KeyID)
	if len(keys) != 1 {
		return "", nil, fmt.Errorf("JWT authority %q not found", tok.Headers[0].KeyID)
	}
	var std jwt.Claims
	all := map[string]any{}
	if err := tok.Claims(keys[0].Key, &std, &all); err != nil {
		return "", nil, fmt.Errorf("JWT-SVID signature: %w", err)
	}
	if std.Expiry == nil {
		return "", nil, errors.New("JWT-SVID has no exp")
	}
	if len(std.Audience) == 0 {
		return "", nil, errors.New("JWT-SVID has no aud")
	}
	if err := std.ValidateWithLeeway(jwt.Expected{Time: now}, clockSkew); err != nil {
		return "", nil, fmt.Errorf("JWT-SVID: %w", err)
	}
	if !slices.Contains(std.Audience, audience) {
		return "", nil, fmt.Errorf("JWT-SVID audience %v does not contain %q", []string(std.Audience), audience)
	}
	return id.String(), all, nil
}
