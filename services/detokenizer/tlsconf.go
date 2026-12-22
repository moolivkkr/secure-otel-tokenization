package main

import "crypto/tls"

// pqTLS applies the transport policy for every connection to and from this service: TLS 1.3 only,
// with the hybrid post-quantum key exchange SecP384r1MLKEM1024 (P-384 + ML-KEM-1024). A peer that
// cannot negotiate it is refused rather than downgraded.
func pqTLS(c *tls.Config) *tls.Config {
	c.MinVersion = tls.VersionTLS13
	c.CurvePreferences = []tls.CurveID{tls.SecP384r1MLKEM1024}
	return c
}
