package main

import (
	"crypto/tls"
	"fmt"
)

// Values of serve -tls-kex.
const (
	kexPQRequired  = "pq-required"
	kexPQPreferred = "pq-preferred"
)

// pqTLS applies the transport policy for every connection to and from this service: TLS 1.3 only,
// with the hybrid post-quantum key exchange SecP384r1MLKEM1024 (P-384 + ML-KEM-1024). A peer that
// cannot negotiate it is refused rather than downgraded.
func pqTLS(c *tls.Config) *tls.Config {
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
	return c
}

// serverTLS is pqTLS, or with pq-preferred the same plus classical P-384 for clients that cannot do
// post-quantum yet (Python in Spark). crypto/tls ignores the order of CurvePreferences but always
// picks a post-quantum group that both sides support, even if the client sent a key share only for
// the classical one; TestTLSPolicy holds it to that. The list a client offers is covered by the
// handshake signature, so nobody in between can remove the post-quantum group unnoticed.
func serverTLS(c *tls.Config, kex string) (*tls.Config, error) {
	pqTLS(c)
	switch kex {
	case kexPQRequired:
	case kexPQPreferred:
		c.CurvePreferences = append(c.CurvePreferences, tls.CurveP384)
	default:
		return nil, fmt.Errorf("-tls-kex must be %s or %s, not %q", kexPQRequired, kexPQPreferred, kex)
	}
	return c, nil
}
