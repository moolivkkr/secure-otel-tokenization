// Package revocation checks X.509 certificate revocation status over HTTP: OCSP (RFC 6960) from the
// certificate's AIA responders first, the CRL distribution points (RFC 5280) as fallback.
//
// Both the device attestor (device certificates) and the workload verifier (client certificates
// presented to the gateway) use it. Results are cached briefly so a revocation propagates within a
// bounded time instead of only when the responder's nextUpdate passes:
//
//   - an OCSP answer (good or revoked) is reused until min(nextUpdate, now+OCSPCacheMax), default 5m;
//   - a CRL is re-fetched once it is older than CRLRefreshInterval (default 5m) or past its nextUpdate.
//     If the re-fetch fails, a still-valid (not past nextUpdate) CRL keeps answering and the fetch is
//     retried at most every RetryBackoff (30s).
//
// Check returns nil only for a positive "good" answer, ErrRevoked for a revoked certificate, and an
// error wrapping ErrUnavailable whenever the status cannot be decided (no OCSP/CRL location, responder
// down, bad signature, stale data). Callers decide whether "unavailable" fails open or closed;
// "revoked" is always a rejection.
package revocation

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"sync"
	"time"

	"golang.org/x/crypto/ocsp"
)

var (
	// ErrRevoked means the certificate is revoked.
	ErrRevoked = errors.New("certificate revoked")
	// ErrUnavailable means the revocation status could not be determined.
	ErrUnavailable = errors.New("revocation status unavailable")
)

// Checker checks one certificate against its issuer. It returns nil only for a positive "good" answer.
type Checker interface {
	Check(ctx context.Context, cert, issuer *x509.Certificate) error
}

// Options configures an HTTPChecker. Zero values take the defaults.
type Options struct {
	// Client performs OCSP/CRL requests (default: 5s timeout, system roots).
	Client *http.Client
	// Timeout bounds one OCSP or CRL request (default 5s).
	Timeout time.Duration
	// OCSPCacheMax caps how long an OCSP answer is reused (default 5m; it is never reused past the
	// response's nextUpdate). Negative disables the cache.
	OCSPCacheMax time.Duration
	// CRLRefreshInterval: re-fetch a cached CRL older than this (default 5m).
	CRLRefreshInterval time.Duration
	// RetryBackoff: after a failed CRL re-fetch, keep using the still-valid cached CRL and retry no more
	// often than this (default 30s).
	RetryBackoff time.Duration
	// MaxCRLBytes caps a CRL download (default 10 MiB).
	MaxCRLBytes int64
	// OCSPMaxAge bounds how old an OCSP response's thisUpdate may be when it carries no nextUpdate
	// (RFC 6960 §4.2.2.1 allows omitting it: "newer information is always available"). Without the bound,
	// an arbitrarily old signed "good" answer (e.g. replayed by a network attacker) would be accepted.
	// Default 1h.
	OCSPMaxAge time.Duration
	// MaxOCSPEntries bounds the OCSP cache (default 10000).
	MaxOCSPEntries int
	Now            func() time.Time
}

// HTTPChecker implements Checker with OCSP and CRL over HTTP(S). Safe for concurrent use.
type HTTPChecker struct {
	o    Options
	mu   sync.Mutex
	crls map[string]*crlEntry
	ocsp map[string]ocspEntry
}

type crlEntry struct {
	rl          *x509.RevocationList
	issuerKey   string
	fetchedAt   time.Time
	lastAttempt time.Time
}

type ocspEntry struct {
	revoked bool
	until   time.Time
}

// NewHTTPChecker builds a checker.
func NewHTTPChecker(o Options) *HTTPChecker {
	if o.Timeout <= 0 {
		o.Timeout = 5 * time.Second
	}
	if o.Client == nil {
		o.Client = &http.Client{Timeout: o.Timeout}
	}
	if o.OCSPCacheMax == 0 {
		o.OCSPCacheMax = 5 * time.Minute
	}
	if o.CRLRefreshInterval <= 0 {
		o.CRLRefreshInterval = 5 * time.Minute
	}
	if o.RetryBackoff <= 0 {
		o.RetryBackoff = 30 * time.Second
	}
	if o.MaxCRLBytes <= 0 {
		o.MaxCRLBytes = 10 << 20
	}
	if o.OCSPMaxAge <= 0 {
		o.OCSPMaxAge = time.Hour
	}
	if o.MaxOCSPEntries <= 0 {
		o.MaxOCSPEntries = 10000
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &HTTPChecker{o: o, crls: map[string]*crlEntry{}, ocsp: map[string]ocspEntry{}}
}

// Check implements Checker.
func (h *HTTPChecker) Check(ctx context.Context, cert, issuer *x509.Certificate) error {
	if cert == nil || issuer == nil {
		return fmt.Errorf("%w: missing certificate or issuer", ErrUnavailable)
	}
	if len(cert.OCSPServer) == 0 && len(cert.CRLDistributionPoints) == 0 {
		return fmt.Errorf("%w: certificate has no OCSP or CRL location", ErrUnavailable)
	}
	var errs []error
	for _, u := range cert.OCSPServer {
		err := h.checkOCSP(ctx, u, cert, issuer)
		if err == nil || errors.Is(err, ErrRevoked) {
			return err
		}
		errs = append(errs, err)
	}
	for _, u := range cert.CRLDistributionPoints {
		err := h.checkCRL(ctx, u, cert, issuer)
		if err == nil || errors.Is(err, ErrRevoked) {
			return err
		}
		errs = append(errs, err)
	}
	return fmt.Errorf("%w: %w", ErrUnavailable, errors.Join(errs...))
}

// CheckChain checks every certificate of a verified chain (leaf first, root last) against its issuer;
// the root itself (a trust anchor) is not checked.
func CheckChain(ctx context.Context, c Checker, chain []*x509.Certificate) error {
	for i := 0; i+1 < len(chain); i++ {
		if err := c.Check(ctx, chain[i], chain[i+1]); err != nil {
			if errors.Is(err, ErrRevoked) {
				return fmt.Errorf("certificate %d in chain (serial %x): %w", i, chain[i].SerialNumber, err)
			}
			return fmt.Errorf("certificate %d in chain: %w", i, err)
		}
	}
	return nil
}

func checkURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("unsupported revocation URL %q", raw)
	}
	return nil
}

func keyID(c *x509.Certificate) string {
	s := sha256.Sum256(c.RawSubjectPublicKeyInfo)
	return string(s[:])
}

func (h *HTTPChecker) checkOCSP(ctx context.Context, server string, cert, issuer *x509.Certificate) error {
	if err := checkURL(server); err != nil {
		return err
	}
	key := server + "|" + keyID(issuer) + "|" + cert.SerialNumber.String()
	now := h.o.Now()
	if h.o.OCSPCacheMax > 0 {
		h.mu.Lock()
		e, hit := h.ocsp[key]
		h.mu.Unlock()
		if hit && now.Before(e.until) {
			if e.revoked {
				return ErrRevoked
			}
			return nil
		}
	}
	der, err := ocsp.CreateRequest(cert, issuer, &ocsp.RequestOptions{})
	if err != nil {
		return fmt.Errorf("ocsp request: %w", err)
	}
	ctx, cancel := context.WithTimeout(ctx, h.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, server, bytes.NewReader(der))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/ocsp-request")
	resp, err := h.o.Client.Do(req)
	if err != nil {
		return fmt.Errorf("ocsp: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("ocsp: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	r, err := ocsp.ParseResponseForCert(body, cert, issuer)
	if err != nil {
		return fmt.Errorf("ocsp response: %w", err)
	}
	now = h.o.Now()
	if !r.NextUpdate.IsZero() && now.After(r.NextUpdate) {
		return errors.New("ocsp response expired")
	}
	if r.ThisUpdate.After(now.Add(5 * time.Minute)) {
		return errors.New("ocsp response from the future")
	}
	if r.NextUpdate.IsZero() && now.Sub(r.ThisUpdate) > h.o.OCSPMaxAge {
		return fmt.Errorf("ocsp response without nextUpdate is older than %s", h.o.OCSPMaxAge)
	}
	var revoked bool
	switch r.Status {
	case ocsp.Good:
	case ocsp.Revoked:
		revoked = true
	default:
		return errors.New("ocsp status unknown")
	}
	if h.o.OCSPCacheMax > 0 {
		until := now.Add(h.o.OCSPCacheMax)
		if !r.NextUpdate.IsZero() && r.NextUpdate.Before(until) {
			until = r.NextUpdate
		}
		if r.NextUpdate.IsZero() && r.ThisUpdate.Add(h.o.OCSPMaxAge).Before(until) {
			until = r.ThisUpdate.Add(h.o.OCSPMaxAge)
		}
		h.mu.Lock()
		if len(h.ocsp) >= h.o.MaxOCSPEntries {
			for k, e := range h.ocsp {
				if !now.Before(e.until) {
					delete(h.ocsp, k)
				}
			}
			if len(h.ocsp) >= h.o.MaxOCSPEntries {
				clear(h.ocsp)
			}
		}
		h.ocsp[key] = ocspEntry{revoked: revoked, until: until}
		h.mu.Unlock()
	}
	if revoked {
		return ErrRevoked
	}
	return nil
}

func (h *HTTPChecker) checkCRL(ctx context.Context, dp string, cert, issuer *x509.Certificate) error {
	if err := checkURL(dp); err != nil {
		return err
	}
	now := h.o.Now()
	ik := keyID(issuer)
	h.mu.Lock()
	e := h.crls[dp]
	h.mu.Unlock()
	valid := func(e *crlEntry) bool {
		return e != nil && e.issuerKey == ik && !e.rl.NextUpdate.IsZero() && !now.After(e.rl.NextUpdate)
	}
	needFetch := !valid(e) || now.Sub(e.fetchedAt) >= h.o.CRLRefreshInterval
	if needFetch && (!valid(e) || now.Sub(e.lastAttempt) >= h.o.RetryBackoff) {
		rl, err := h.fetchCRL(ctx, dp, issuer)
		switch {
		case err == nil:
			e = &crlEntry{rl: rl, issuerKey: ik, fetchedAt: now, lastAttempt: now}
			h.mu.Lock()
			h.crls[dp] = e
			h.mu.Unlock()
		case valid(e):
			// keep answering from the still-valid CRL; retry after RetryBackoff
			h.mu.Lock()
			e.lastAttempt = now
			h.mu.Unlock()
		default:
			return err
		}
	}
	if !valid(e) {
		return errors.New("crl is stale")
	}
	for _, re := range e.rl.RevokedCertificateEntries {
		if re.SerialNumber.Cmp(cert.SerialNumber) == 0 {
			return ErrRevoked
		}
	}
	return nil
}

func (h *HTTPChecker) fetchCRL(ctx context.Context, dp string, issuer *x509.Certificate) (*x509.RevocationList, error) {
	ctx, cancel := context.WithTimeout(ctx, h.o.Timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dp, nil)
	if err != nil {
		return nil, err
	}
	resp, err := h.o.Client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("crl: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("crl: HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, h.o.MaxCRLBytes+1))
	if err != nil {
		return nil, err
	}
	if int64(len(body)) > h.o.MaxCRLBytes {
		return nil, errors.New("crl too large")
	}
	rl, err := x509.ParseRevocationList(body)
	if err != nil {
		return nil, fmt.Errorf("crl parse: %w", err)
	}
	if err := rl.CheckSignatureFrom(issuer); err != nil {
		return nil, fmt.Errorf("crl signature: %w", err)
	}
	if rl.NextUpdate.IsZero() {
		return nil, errors.New("crl has no nextUpdate")
	}
	return rl, nil
}
