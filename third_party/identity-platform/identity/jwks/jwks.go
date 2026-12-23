// Package jwks fetches and caches JSON Web Key Sets per URI for token verifiers (Athenz ZTS, generic
// OIDC issuers, SPIFFE JWT bundles). A set is refreshed when older than TTL, at most once per
// MinInterval on an unknown kid (rotation), and refused once no fetch has succeeded for MaxStale.
package jwks

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/registry"
)

const maxJWKSBytes = 1 << 20

// ErrUnknownKID means no trusted key matches the token's kid, even after a (rate-limited) refresh.
var ErrUnknownKID = errors.New("unknown kid")

// ErrUnavailable means the key set cannot be used at all: never fetched, stale beyond MaxStale, or a refresh
// for an unknown kid failed. It is an outage of the key source, not a bad token: callers answer "unavailable"
// (503) rather than "unauthenticated" (401).
var ErrUnavailable = errors.New("key set unavailable")

// Config of a Cache. Zero durations take the defaults.
type Config struct {
	Client      *http.Client  // default: 10s timeout, system roots
	TTL         time.Duration // refresh a set older than this on next use (default 1h)
	MaxStale    time.Duration // never use a set older than this (default 24h)
	MinInterval time.Duration // minimum time between fetches of one URI (default 30s)
	Now         func() time.Time
}

// Cache fetches and caches JWKS documents per URI. Safe for concurrent use.
type Cache struct {
	cfg     Config
	mu      sync.Mutex
	entries map[string]*entry
}

type entry struct {
	mu          sync.Mutex
	keys        map[string]jose.JSONWebKey
	fetchedAt   time.Time // last successful fetch
	attemptedAt time.Time // last attempt (success or failure)
}

// New returns a Cache.
func New(cfg Config) *Cache {
	if cfg.Client == nil {
		cfg.Client = &http.Client{Timeout: 10 * time.Second}
	}
	if cfg.TTL <= 0 {
		cfg.TTL = time.Hour
	}
	if cfg.MaxStale <= 0 {
		cfg.MaxStale = 24 * time.Hour
	}
	if cfg.MinInterval <= 0 {
		cfg.MinInterval = 30 * time.Second
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	return &Cache{cfg: cfg, entries: map[string]*entry{}}
}

// Settings returns the cache's effective configuration (defaults applied; the HTTP client and clock omitted).
func (c *Cache) Settings() Config {
	return Config{TTL: c.cfg.TTL, MaxStale: c.cfg.MaxStale, MinInterval: c.cfg.MinInterval}
}

func (c *Cache) entry(uri string) *entry {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[uri]
	if !ok {
		e = &entry{}
		c.entries[uri] = e
	}
	return e
}

// Key returns the key with kid from the JWKS at uri.
func (c *Cache) Key(ctx context.Context, uri, kid string) (jose.JSONWebKey, error) {
	e := c.entry(uri)
	e.mu.Lock()
	defer e.mu.Unlock()
	now := c.cfg.Now()

	if e.keys == nil || now.Sub(e.fetchedAt) > c.cfg.TTL {
		if e.keys == nil || now.Sub(e.attemptedAt) >= c.cfg.MinInterval {
			_ = c.refresh(ctx, uri, e) // a failure keeps the previous set, bounded by MaxStale below
		}
	}
	if e.keys == nil {
		return jose.JSONWebKey{}, fmt.Errorf("no keys available from %s: %w", uri, ErrUnavailable)
	}
	if now.Sub(e.fetchedAt) > c.cfg.MaxStale {
		return jose.JSONWebKey{}, fmt.Errorf("keys from %s are stale (last fetched %s): %w", uri, e.fetchedAt.UTC().Format(time.RFC3339), ErrUnavailable)
	}
	if k, ok := e.keys[kid]; ok {
		return k, nil
	}
	// Unknown kid: maybe a rotation. Refresh, but never more often than MinInterval.
	if now.Sub(e.attemptedAt) >= c.cfg.MinInterval {
		if err := c.refresh(ctx, uri, e); err != nil {
			return jose.JSONWebKey{}, fmt.Errorf("%w %q (refresh failed: %w: %v)", ErrUnknownKID, kid, ErrUnavailable, err)
		}
		if k, ok := e.keys[kid]; ok {
			return k, nil
		}
	}
	return jose.JSONWebKey{}, fmt.Errorf("%w %q", ErrUnknownKID, kid)
}

func (c *Cache) refresh(ctx context.Context, uri string, e *entry) error {
	e.attemptedAt = c.cfg.Now()
	keys, err := FetchSet(ctx, c.cfg.Client, uri)
	if err != nil {
		return err // malformed or unreachable: the previous set stays, bounded by MaxStale
	}
	m := make(map[string]jose.JSONWebKey, len(keys))
	for _, k := range keys {
		m[k.KeyID] = k
	}
	e.keys = m
	e.fetchedAt = c.cfg.Now()
	return nil
}

// Fetch GETs a JWKS document (1 MiB limit) and returns its public signing keys (registry.ParsePublicJWKS
// rules). An empty usable set is an error.
func Fetch(ctx context.Context, client *http.Client, uri string) ([]jose.JSONWebKey, error) {
	keys, err := FetchSet(ctx, client, uri)
	if err != nil {
		return nil, err
	}
	if len(keys) == 0 {
		return nil, errors.New("jwks fetch: no usable keys")
	}
	return keys, nil
}

// FetchSet is Fetch for the cache (SR-22-4): a well-formed JWKS document (a JSON object whose "keys" member is an
// array) is AUTHORITATIVE even when it holds no usable signing key: the result is an empty set, and every key the
// issuer withdrew is gone. A document that is not JSON, has no "keys" array, or breaks the ParsePublicJWKS rules
// (private material, a key without kid) is an error: the cache keeps its previous set, bounded by MaxStale.
func FetchSet(ctx context.Context, client *http.Client, uri string) ([]jose.JSONWebKey, error) {
	body, err := Get(ctx, client, uri)
	if err != nil {
		return nil, err
	}
	var doc struct {
		Keys json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return nil, fmt.Errorf("jwks fetch: %w", err)
	}
	if k := bytes.TrimSpace(doc.Keys); len(k) == 0 || k[0] != '[' {
		return nil, errors.New("jwks fetch: document has no keys array")
	}
	keys, err := registry.ParsePublicJWKS(body)
	if err != nil {
		return nil, err
	}
	if keys == nil {
		keys = []jose.JSONWebKey{}
	}
	return keys, nil
}

// Get fetches a JSON document (HTTP 200 only, 1 MiB limit, 10s timeout).
func Get(ctx context.Context, client *http.Client, uri string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, uri, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("GET %s: HTTP %d", uri, resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSBytes+1))
	if err != nil {
		return nil, err
	}
	if len(body) > maxJWKSBytes {
		return nil, fmt.Errorf("GET %s: document too large", uri)
	}
	return body, nil
}
