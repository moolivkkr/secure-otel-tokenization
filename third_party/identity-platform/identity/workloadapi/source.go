// Package workloadapi serves the SPIFFE Workload API (gRPC over a Unix domain socket) from the identity
// the identity-agent holds, next to its file output (<out>/cert.pem, key.pem, ca.pem):
//
//   - FetchX509SVID / FetchX509Bundles: server streams; the current SVID/bundle is sent at once and again
//     on every rotation (Source.SetX509SVID / SetX509Bundle).
//   - FetchJWTSVID: delegated to a JWTMinter (the STS JWT-SVID endpoint); codes.Unimplemented without one.
//   - ValidateJWTSVID: verified locally against the trust domain's JWT authorities (Source.SetJWTBundle).
//   - FetchJWTBundles: server stream of the JWT authorities.
//
// Callers are authorized by their kernel-reported peer credentials (SO_PEERCRED on Linux, LOCAL_PEERCRED
// on Darwin) against a uid/gid allowlist, and must send the "workload.spiffe.io: true" security header.
//
// The SVID is what the identity-agent publishes: with --x509-svid-url, the spec-conformant X509-SVID the STS
// issues next to the Athenz certificate (exactly one URI SAN, its own key; dual-cert design,
// docs/adr-003-amendment-dual-svid.md), which strict SPIFFE libraries (go-spiffe's x509svid, java-spiffe,
// py-spiffe) accept. Without it, the agent's ADR-003 Athenz certificate itself, whose three URI SANs
// (SPIFFE, athenz://instanceid, athenz://hostname) those libraries reject; sdk/go/identity parses it with
// the ADR-003 rules instead. See sdk/README.md.
package workloadapi

import (
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"sync"

	"github.com/go-jose/go-jose/v4"

	"github.com/vertix/identity-platform/identity/principal"
)

// State is an immutable snapshot of what the server publishes.
type State struct {
	SPIFFEID    string              // the SVID's SPIFFE ID
	TrustDomain string              // its trust domain
	Chain       []*x509.Certificate // leaf first
	KeyPKCS8    []byte              // DER PKCS#8 private key of Chain[0]
	Bundle      []*x509.Certificate // X.509 authorities of TrustDomain
	JWTKeys     *jose.JSONWebKeySet // JWT authorities of TrustDomain (nil: none known)

	svidVer, bundleVer, jwtVer uint64
}

// Source holds the current State and wakes streams when it changes.
type Source struct {
	mu      sync.Mutex
	st      State
	changed chan struct{}
}

// NewSource returns an empty Source; streams block until the first SVID is set.
func NewSource() *Source { return &Source{changed: make(chan struct{})} }

// Snapshot returns the current state and a channel that is closed on the next change.
func (s *Source) Snapshot() (State, <-chan struct{}) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.st, s.changed
}

func (s *Source) update(f func(*State)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	f(&s.st)
	close(s.changed)
	s.changed = make(chan struct{})
}

// SetX509SVID publishes a new SVID (chain leaf first, key = the leaf's private key). The SPIFFE ID is
// the leaf's single spiffe:// URI SAN (other URI SANs, e.g. ADR-003 athenz:// ones, are allowed).
func (s *Source) SetX509SVID(chain []*x509.Certificate, key crypto.Signer) error {
	if len(chain) == 0 || key == nil {
		return errors.New("workloadapi: empty SVID")
	}
	id, err := principal.SingleSPIFFEID(chain[0])
	if err != nil {
		return fmt.Errorf("workloadapi: SVID: %w", err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return fmt.Errorf("workloadapi: SVID key: %w", err)
	}
	s.update(func(st *State) {
		if st.TrustDomain != "" && st.TrustDomain != id.TrustDomain { // a different tenant: old bundles do not apply
			st.Bundle, st.JWTKeys = nil, nil
			st.bundleVer++
			st.jwtVer++
		}
		st.SPIFFEID, st.TrustDomain = id.String(), id.TrustDomain
		st.Chain, st.KeyPKCS8 = append([]*x509.Certificate(nil), chain...), der
		st.svidVer++
	})
	return nil
}

// ClearX509SVID withdraws the X.509-SVID (kill switch, an SVID that expired without a replacement): open
// FetchX509SVID streams end with PermissionDenied and new ones wait for the next SetX509SVID. The SPIFFE ID
// (for FetchJWTSVID) and the bundles stay.
func (s *Source) ClearX509SVID() {
	s.update(func(st *State) {
		if st.Chain == nil && st.KeyPKCS8 == nil {
			return
		}
		st.Chain, st.KeyPKCS8 = nil, nil
		st.svidVer++
	})
}

// SetX509Bundle publishes the X.509 authorities of the SVID's trust domain.
func (s *Source) SetX509Bundle(authorities []*x509.Certificate) error {
	if len(authorities) == 0 {
		return errors.New("workloadapi: empty X.509 bundle")
	}
	s.update(func(st *State) {
		st.Bundle = append([]*x509.Certificate(nil), authorities...)
		st.bundleVer++
	})
	return nil
}

// SetJWTBundle publishes the JWT authorities (JWKS) of the SVID's trust domain. Keys need a kid.
func (s *Source) SetJWTBundle(keys jose.JSONWebKeySet) error {
	if len(keys.Keys) == 0 {
		return errors.New("workloadapi: empty JWT bundle")
	}
	for _, k := range keys.Keys {
		if k.KeyID == "" || !k.IsPublic() {
			return errors.New("workloadapi: JWT authorities must be public keys with a kid")
		}
	}
	cp := jose.JSONWebKeySet{Keys: append([]jose.JSONWebKey(nil), keys.Keys...)}
	s.update(func(st *State) {
		st.JWTKeys = &cp
		st.jwtVer++
	})
	return nil
}
