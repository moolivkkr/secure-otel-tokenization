package caep

import (
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// X.509 DN normalization: entitlement-platform docs/contracts/x509-dn-normalization-v1.md (source of truth
// core/model/x509ref.go, golden vectors x509-dn-normalization-v1.vectors.json, copied to
// testdata/x509-dn-normalization-v1.vectors.json and pinned here by TC-SEC-REG-Z33-DN-1). The Denylist compares
// a deny entry's x509_issuer (credential-change) and ca_subject (ca-distrusted) with the presented chain's
// issuer/subject DNs through NormalizeIssuerDN on BOTH sides, so case, spacing, AVA order and RDN order never
// let a revoked certificate through. NormalizeSerial (set.go) is the contract's serial rule unchanged.
//
// Over-deny, accepted: the key sorts RDNs, so two CAs whose names differ only in RDN order share a key. That can
// only refuse more (within one tenant), never admit a revoked certificate: the accepted direction for revocation.
// Since entitlement 7fa6b93 an escaped trailing space is kept (trimUnescaped), so the key is a fixed point
// (NormalizeIssuerDN(key) == key) and the former SR-Z25D-6 collision is gone.

// NormalizeIssuerDN canonicalizes an RFC 4514 DN string (as Go's pkix.Name.String() prints it) into a
// comparison key per x509-dn-normalization-v1: RDNs split on unescaped ",", AVAs on unescaped "+"; each AVA
// lower-cased (type and value, Unicode lower-casing, hex escapes lower-cased), trimmed, and trimmed around its
// first unescaped "="; empty AVAs and RDNs dropped; AVAs of an RDN sorted and joined with "+", RDNs sorted and
// joined with ",". Escapes are kept verbatim (never unescaped); short names and OIDs are not mapped onto each
// other. The result is a key, not a DN to display or re-parse.
func NormalizeIssuerDN(dn string) string {
	rdns := splitUnescaped(dn, ',')
	out := make([]string, 0, len(rdns))
	for _, rdn := range rdns {
		avas := splitUnescaped(rdn, '+')
		norm := make([]string, 0, len(avas))
		for _, ava := range avas {
			ava = strings.ToLower(trimUnescaped(ava))
			if ava == "" {
				continue
			}
			if eq := indexUnescaped(ava, '='); eq >= 0 {
				ava = trimUnescaped(ava[:eq]) + "=" + trimUnescaped(ava[eq+1:])
			}
			norm = append(norm, ava)
		}
		if len(norm) == 0 {
			continue
		}
		sort.Strings(norm)
		out = append(out, strings.Join(norm, "+"))
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// X509CredentialRef is the contract's credential ref "<normalized issuer DN>#<normalized serial>".
func X509CredentialRef(issuerDN, serial string) string {
	return NormalizeIssuerDN(issuerDN) + "#" + NormalizeSerial(serial)
}

// trimUnescaped is strings.TrimSpace except that it keeps an escaped trailing whitespace character ("a\ "): dropping
// it would leave a dangling "\" that escapes the next separator once AVAs and RDNs are joined, so a second pass would
// split and sort the key differently (not idempotent; AuthN finding on Z33, replaces the SR-Z25D-6 collision).
func trimUnescaped(s string) string {
	left := strings.TrimLeftFunc(s, unicode.IsSpace)
	t := strings.TrimRightFunc(left, unicode.IsSpace)
	n := 0
	for n < len(t) && t[len(t)-1-n] == '\\' {
		n++
	}
	if n%2 == 1 && len(t) < len(left) {
		_, w := utf8.DecodeRuneInString(left[len(t):])
		t = left[:len(t)+w]
	}
	return t
}

// splitUnescaped splits s on sep where sep is not preceded by an unescaped backslash.
func splitUnescaped(s string, sep byte) []string {
	var parts []string
	start := 0
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++ // skip the escaped byte (or the first hex digit of \XX; the second is never a separator)
		case sep:
			parts = append(parts, s[start:i])
			start = i + 1
		}
	}
	return append(parts, s[start:])
}

// indexUnescaped is the index of the first unescaped c in s, or -1.
func indexUnescaped(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			i++
		case c:
			return i
		}
	}
	return -1
}

// certDNKeys are the normalized keys of a certificate DN (its Issuer or Subject with the matching raw DER):
// NormalizeIssuerDN of name.String(), the form CLM sends (x509_issuer is the leaf's Issuer.String()), and, when
// the raw DER is present, NormalizeIssuerDN of the raw pkix.RDNSequence's String(), which keeps multi-valued
// RDNs that pkix.Name flattens (a producer printing the RDN sequence verbatim). A deny entry matching either key
// matches: more keys can only refuse more. ok is false when raw is present but is not exactly one DER
// RDNSequence (unparsable): the caller then treats the DN as matching (over-deny, fail closed).
//
// A certificate from x509.ParseCertificate always has a parsable RawIssuer/RawSubject, so !ok is reachable only
// for a certificate assembled in memory with corrupt raw bytes; a certificate without raw bytes (built in
// memory, not parsed) is keyed by name alone.
func certDNKeys(name pkix.Name, raw []byte) (keys []string, ok bool) {
	keys, _, ok = certDNForms(name, raw)
	return keys, ok
}

// certDNForms is certDNKeys plus the verbatim spellings the keys were computed from (name.String(), and the
// raw RDNSequence's String() when raw is present and parsable).
func certDNForms(name pkix.Name, raw []byte) (keys, verbatim []string, ok bool) {
	ns := name.String()
	keys, verbatim = []string{NormalizeIssuerDN(ns)}, []string{ns}
	if len(raw) == 0 {
		return keys, verbatim, true
	}
	var seq pkix.RDNSequence
	rest, err := asn1.Unmarshal(raw, &seq)
	if err != nil || len(rest) != 0 {
		return keys, verbatim, false
	}
	ss := seq.String()
	if k := NormalizeIssuerDN(ss); k != keys[0] {
		keys = append(keys, k)
	}
	if ss != ns {
		verbatim = append(verbatim, ss)
	}
	return keys, verbatim, true
}

// dnWant is a deny entry's DN (x509_issuer, ca_subject): the string the writer sent and its
// x509-dn-normalization-v1 key. Before entitlement 7fa6b93 NormalizeIssuerDN was not idempotent (SR-Z33DN-1: the
// old trim turned "a\ " into "a\", whose dangling backslash escaped the next separator on a second pass); the key
// is now a fixed point, and the sent string is kept as defence in depth so a writer's key (NormalizeIssuerDN of
// the certificate DN, exactly) also matches a certificate key directly. Both are compared; neither replaces the other, so the extra form can only refuse more.
type dnWant struct{ key, sent string }

func newDNWant(sent string) dnWant { return dnWant{key: NormalizeIssuerDN(sent), sent: sent} }

// maxCertDNBytes caps the raw DER DN the Denylist keys (SR-Z33DN-2). A larger presented DN is not keyed at all
// and counts as matching every DN-scoped entry, like an unparsable one (fail closed: only the presenter of such
// a certificate is refused). Real CA names are a few hundred bytes.
const maxCertDNBytes = 4096

// certDN is a presented certificate DN (issuer or subject) as the Denylist compares it, computed once per
// Denied call: its normalized keys (certDNKeys) plus its verbatim pkix.Name.String() and RDNSequence.String()
// spellings (the exact-string match). bad: unparsable or oversize, which matches every entry (fail closed).
type certDN struct {
	forms []string
	bad   bool
}

func newCertDN(name pkix.Name, raw []byte) certDN {
	if len(raw) > maxCertDNBytes {
		return certDN{bad: true}
	}
	keys, verbatim, ok := certDNForms(name, raw)
	if !ok {
		return certDN{bad: true}
	}
	return certDN{forms: append(keys, verbatim...)}
}

// matches: a bad DN always matches; otherwise any form equal to the entry's key or to its sent string. w.key is
// never "" here (an empty key means the entry names no DN), so neither can match an empty form by accident.
func (c certDN) matches(w dnWant) bool {
	if c.bad {
		return true
	}
	for _, f := range c.forms {
		if f == w.key || f == w.sent {
			return true
		}
	}
	return false
}

// chainDNs computes each presented certificate's issuer and subject certDN lazily, at most once per Denied call
// (SR-Z33DN-2: not once per entry x certificate). computed counts the certDN computations (tests).
type chainDNs struct {
	chain    []*x509.Certificate
	iss, sub []*certDN
	computed int
}

func newChainDNs(chain []*x509.Certificate) *chainDNs { return &chainDNs{chain: chain} }

// at returns certificate i's issuer (subject=false) or subject certDN; logBad is called the first time a DN
// is found unparsable or oversize.
func (d *chainDNs) at(i int, subject bool, logBad func()) *certDN {
	cache := &d.iss
	if subject {
		cache = &d.sub
	}
	if *cache == nil {
		*cache = make([]*certDN, len(d.chain))
	}
	if c := (*cache)[i]; c != nil {
		return c
	}
	cert := d.chain[i]
	var c certDN
	if subject {
		c = newCertDN(cert.Subject, cert.RawSubject)
	} else {
		c = newCertDN(cert.Issuer, cert.RawIssuer)
	}
	d.computed++
	if c.bad && logBad != nil {
		logBad()
	}
	(*cache)[i] = &c
	return &c
}
