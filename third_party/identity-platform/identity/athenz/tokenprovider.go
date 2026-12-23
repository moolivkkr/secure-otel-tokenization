package athenz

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
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"
)

// TokenProviderConfig configures the ZTS access-token client.
type TokenProviderConfig struct {
	// ZTSURL is the ZTS API base, e.g. https://zts.example:4443/zts/v1.
	ZTSURL string
	// Certificate returns the current client certificate. Its PrivateKey must
	// be a crypto.Signer held in memory or in hardware (TPM/KMS); nothing is
	// read from or written to disk by this package. Called once per token
	// fetch so certificate rotation is picked up.
	Certificate func() (*tls.Certificate, error)
	// RootCAs verifies the ZTS server certificate. Required.
	RootCAs *x509.CertPool
	// Intermediates optionally completes the presented client chain (see CompleteChain): CA certificates of
	// the platform tier (e.g. the Platform Root ICA from athenz-trust platform-intermediates.pem) that a CLM
	// chain may omit. ZTS trusts only the platform root, so a chain that stops below the Platform Root ICA
	// fails verification there. Each is appended only when it signed the chain's last certificate.
	Intermediates []*x509.Certificate
	// RefreshMargin: refresh this long before expiry (default 5m, capped at
	// half of the token lifetime).
	RefreshMargin time.Duration
	// ExpiresIn optionally asks ZTS for a token lifetime (seconds).
	ExpiresIn int
	// Timeout per HTTP request (default 15s).
	Timeout time.Duration
	// Now is for tests.
	Now func() time.Time
	// Transport is for tests; its TLS client config is replaced.
	Transport *http.Transport
}

// TokenProvider implements adapter.TokenProvider against ZTS. Tokens live
// only in process memory, keyed by (scope, client-certificate thumbprint),
// because a ZTS token is bound to the certificate used to obtain it.
type TokenProvider struct {
	cfg      TokenProviderConfig
	tokenURL string

	mu    sync.Mutex
	cache map[string]*cacheEntry
}

type cacheEntry struct {
	mu      sync.Mutex
	tok     adapter.Token
	refresh time.Time
}

var _ adapter.TokenProvider = (*TokenProvider)(nil)

const maxTokenResponseBytes = 256 << 10

// NewTokenProvider validates cfg.
func NewTokenProvider(cfg TokenProviderConfig) (*TokenProvider, error) {
	u, err := url.Parse(cfg.ZTSURL)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("athenz: ZTSURL must be an absolute https URL")
	}
	if cfg.Certificate == nil {
		return nil, errors.New("athenz: Certificate source required")
	}
	if cfg.RootCAs == nil {
		return nil, errors.New("athenz: RootCAs required")
	}
	if cfg.RefreshMargin <= 0 {
		cfg.RefreshMargin = 5 * time.Minute
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 15 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.ExpiresIn < 0 {
		return nil, errors.New("athenz: ExpiresIn must be >= 0")
	}
	return &TokenProvider{
		cfg:      cfg,
		tokenURL: strings.TrimSuffix(cfg.ZTSURL, "/") + "/oauth2/token",
		cache:    map[string]*cacheEntry{},
	}, nil
}

// Capabilities implements adapter.TokenProvider.
func (p *TokenProvider) Capabilities() adapter.Capabilities { return Capabilities }

// Token returns a cached token or fetches a new one.
func (p *TokenProvider) Token(ctx context.Context, req adapter.TokenRequest) (adapter.Token, error) {
	if err := ValidateScope(req.Scope); err != nil {
		return adapter.Token{}, err
	}
	cert, err := p.cfg.Certificate()
	if err != nil {
		return adapter.Token{}, fmt.Errorf("athenz: client certificate: %w", err)
	}
	return p.TokenFor(ctx, req, cert)
}

// TokenFor returns a token bound to (and fetched over mTLS with) the given certificate, from the same
// cache as Token. Used during certificate rotation, when a client needs tokens for both its previous and
// its new certificate because it cannot know which one a live connection presented.
func (p *TokenProvider) TokenFor(ctx context.Context, req adapter.TokenRequest, cert *tls.Certificate) (adapter.Token, error) {
	if err := ValidateScope(req.Scope); err != nil {
		return adapter.Token{}, err
	}
	var err error
	if cert == nil || len(cert.Certificate) == 0 || cert.PrivateKey == nil {
		return adapter.Token{}, errors.New("athenz: client certificate incomplete")
	}
	leaf := cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return adapter.Token{}, fmt.Errorf("athenz: parse client certificate: %w", err)
		}
	}
	key := req.Scope + "\x00" + principal.CertThumbprint(leaf)

	p.mu.Lock()
	e, ok := p.cache[key]
	if !ok {
		e = &cacheEntry{}
		p.cache[key] = e
	}
	p.mu.Unlock()

	e.mu.Lock()
	defer e.mu.Unlock()
	now := p.cfg.Now()
	if e.tok.Value != "" && now.Before(e.refresh) {
		return e.tok, nil
	}
	tok, err := p.fetch(ctx, cert, req.Scope)
	if err != nil {
		// Never fall back to a token past its refresh point.
		return adapter.Token{}, err
	}
	lifetime := tok.Expiry.Sub(now)
	margin := p.cfg.RefreshMargin
	if margin > lifetime/2 {
		margin = lifetime / 2
	}
	e.tok, e.refresh = tok, tok.Expiry.Add(-margin)
	p.evictExpired(now)
	return tok, nil
}

func (p *TokenProvider) evictExpired(now time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for k, e := range p.cache {
		if e.mu.TryLock() {
			if e.tok.Value != "" && !now.Before(e.tok.Expiry) {
				delete(p.cache, k)
			}
			e.mu.Unlock()
		}
	}
}

// CompleteChain returns a copy of cert whose chain is extended upwards with the certificates of pool: while
// the chain's last certificate is not self-issued, the pool certificate whose subject is its issuer and whose
// key verifies its signature is appended (each at most once). Self-signed roots are never appended (the
// server holds its own anchors). The leaf, key and existing chain are kept as they are; an unparsable chain
// is returned unchanged. A CLM chain from a per-tenant Vault mount stops at the Tenant Root ICA; with the
// Platform Root ICA in pool it reaches a certificate the platform root signed.
func CompleteChain(cert tls.Certificate, pool []*x509.Certificate) tls.Certificate {
	out := cert
	out.Certificate = append([][]byte(nil), cert.Certificate...)
	if len(pool) == 0 || len(out.Certificate) == 0 {
		return out
	}
	last, err := x509.ParseCertificate(out.Certificate[len(out.Certificate)-1])
	if err != nil {
		return out
	}
	used := map[string]bool{}
	for _, der := range out.Certificate {
		used[string(der)] = true
	}
	for len(out.Certificate) <= 16 && !bytes.Equal(last.RawIssuer, last.RawSubject) {
		var next *x509.Certificate
		for _, c := range pool {
			if c == nil || used[string(c.Raw)] || !bytes.Equal(c.RawSubject, last.RawIssuer) ||
				bytes.Equal(c.RawSubject, c.RawIssuer) || last.CheckSignatureFrom(c) != nil {
				continue
			}
			next = c
			break
		}
		if next == nil {
			break
		}
		used[string(next.Raw)] = true
		out.Certificate = append(out.Certificate, next.Raw)
		last = next
	}
	return out
}

// tokenResponse mirrors com.yahoo.athenz.zts.AccessTokenResponse.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
}

func (p *TokenProvider) fetch(ctx context.Context, cert *tls.Certificate, scope string) (adapter.Token, error) {
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("scope", scope)
	if p.cfg.ExpiresIn > 0 {
		form.Set("expires_in", strconv.Itoa(p.cfg.ExpiresIn))
	}

	var tr *http.Transport
	if p.cfg.Transport != nil {
		tr = p.cfg.Transport.Clone()
	} else {
		tr = http.DefaultTransport.(*http.Transport).Clone()
	}
	// One fixed certificate per fetch and no connection reuse, so the token
	// is bound to exactly the certificate it is cached under. GetClientCertificate, not Certificates: with
	// Certificates Go sends the certificate only when some certificate of the chain was issued by a CA name the
	// server advertises (ZTS advertises the platform root only), so a CLM tenant chain that stops below the
	// Platform Root ICA went out as an empty Certificate message and ZTS answered 401 "No credentials provided".
	c := CompleteChain(*cert, p.cfg.Intermediates)
	tr.TLSClientConfig = &tls.Config{
		MinVersion:           tls.VersionTLS12,
		RootCAs:              p.cfg.RootCAs,
		GetClientCertificate: func(*tls.CertificateRequestInfo) (*tls.Certificate, error) { return &c, nil },
	}
	tr.DisableKeepAlives = true
	defer tr.CloseIdleConnections()
	client := &http.Client{Transport: tr, Timeout: p.cfg.Timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}

	start := p.cfg.Now()
	hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return adapter.Token{}, err
	}
	hreq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	hreq.Header.Set("Accept", "application/json")
	resp, err := client.Do(hreq)
	if err != nil {
		return adapter.Token{}, fmt.Errorf("athenz: token request: %w", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxTokenResponseBytes+1))
	if err != nil {
		return adapter.Token{}, fmt.Errorf("athenz: read token response: %w", err)
	}
	if len(body) > maxTokenResponseBytes {
		return adapter.Token{}, errors.New("athenz: token response too large")
	}
	if resp.StatusCode != http.StatusOK {
		return adapter.Token{}, fmt.Errorf("athenz: token request failed: HTTP %d: %s", resp.StatusCode, errorMessage(body))
	}
	var tr2 tokenResponse
	if err := json.Unmarshal(body, &tr2); err != nil {
		return adapter.Token{}, errors.New("athenz: malformed token response")
	}
	if tr2.AccessToken == "" {
		return adapter.Token{}, errors.New("athenz: token response without access_token")
	}
	if !strings.EqualFold(tr2.TokenType, "Bearer") {
		return adapter.Token{}, fmt.Errorf("athenz: unexpected token_type %q", tr2.TokenType)
	}
	if tr2.ExpiresIn <= 0 {
		return adapter.Token{}, errors.New("athenz: token response without positive expires_in")
	}
	got := tr2.Scope
	if got == "" {
		got = scope
	}
	return adapter.Token{
		Value:     tr2.AccessToken,
		TokenType: "Bearer",
		Expiry:    start.Add(time.Duration(tr2.ExpiresIn) * time.Second),
		Scope:     got,
	}, nil
}

// errorMessage extracts the Athenz ResourceError message ({"code":..,
// "message":..}) and truncates it; it never echoes arbitrary large bodies.
func errorMessage(body []byte) string {
	var re struct {
		Message string `json:"message"`
	}
	msg := ""
	if json.Unmarshal(body, &re) == nil {
		msg = re.Message
	}
	if len(msg) > 200 {
		msg = msg[:200]
	}
	if msg == "" {
		msg = "no message"
	}
	return msg
}
