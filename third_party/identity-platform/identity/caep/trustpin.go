package caep

import (
	"crypto/x509"
	"strings"
)

// TrustEntryKey is the identity of a CLM trust revocation as the Denylist enforces it (C27): ca-distrusted by
// tenant + CA serial (NormalizeSerial) + ca_subject (x509-dn-normalization-v1 key), trust-domain-removed by
// tenant + lower-cased trust domain. Two events with the same key deny exactly the same credentials. It is ""
// for any other event type and for an event the Denylist would ignore (no serial, an empty DN, an invalid domain).
func TrustEntryKey(eventType, tenant string, claims map[string]any) string {
	str := func(k string) string { s, _ := claims[k].(string); return s }
	if tenant == "" {
		return ""
	}
	switch eventType {
	case EventCADistrusted:
		raw, dn := str("x509_serial"), NormalizeIssuerDN(str("ca_subject"))
		if raw == "" || dn == "" { // as Denylist.entryFor: checked before NormalizeSerial ("" would become "0")
			return ""
		}
		return "ca\x00" + tenant + "\x00" + NormalizeSerial(raw) + "\x00" + dn
	case EventTrustDomainRemoved:
		td := strings.ToLower(str("trust_domain"))
		if td == "" || strings.ContainsAny(td, "/:") {
			return ""
		}
		return "td\x00" + tenant + "\x00" + td
	}
	return ""
}

// CAInBundle reports whether certs (a tenant's trust bundle) carry the CA a ca-distrusted entry names: a
// certificate with the entry's serial whose subject DN matches ca_subject, compared as the Denylist compares
// them. decided is false when a certificate with that serial has an unparsable or oversize subject DN: the
// bundle then neither proves the CA present nor absent (the caller keeps the entry: fail closed).
func CAInBundle(certs []*x509.Certificate, serial, caSubject string) (present, decided bool) {
	if serial == "" {
		return false, false
	}
	sn, want := NormalizeSerial(serial), newDNWant(caSubject)
	if want.key == "" {
		return false, false
	}
	for _, c := range certs {
		if c == nil || c.SerialNumber == nil || SerialHex(c.SerialNumber) != sn {
			continue
		}
		dn := newCertDN(c.Subject, c.RawSubject)
		if dn.bad {
			return false, false
		}
		if dn.matches(want) {
			return true, true
		}
	}
	return false, true
}
