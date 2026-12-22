// Package useridentity holds the names of end users' identities (lakehouse/CONTRACTS.md 6.3), shared
// by the detokenizer, its user-login command and the development ZTS so that they cannot disagree.
package useridentity

import (
	"crypto/x509"
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/vertix/identity-platform/identity/principal"
)

// Provider is the Athenz instance provider that confirms users.
const Provider = "sys.auth.vertix-user"

var (
	nameRe   = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,62}$`)
	suffixRe = regexp.MustCompile(`^[0-9a-f]{16}$`)
)

// ValidName reports whether name is a user name.
func ValidName(name string) bool { return nameRe.MatchString(name) }

// Domain is the Athenz domain that holds tenant's users as services.
func Domain(tenant string) string { return tenant + ".user" }

// Principal is the Athenz principal of a user.
func Principal(tenant, name string) string { return Domain(tenant) + "." + name }

// InstanceBelongsTo reports whether id is "<name>-<16 hex digits>". The suffix has no hyphen, so that
// user "a" cannot own an instance id of user "a-b".
func InstanceBelongsTo(id, name string) bool {
	suffix, ok := strings.CutPrefix(id, name+"-")
	return ok && suffixRe.MatchString(suffix)
}

// FromLongTerm returns the trust domain and user name of a long-term user certificate. It must have
// exactly one URI SAN, spiffe://<trust domain>/user/<name>; the caller verifies the chain.
func FromLongTerm(leaf *x509.Certificate) (trustDomain, name string, err error) {
	if leaf.IsCA {
		return "", "", errors.New("the user certificate is a CA")
	}
	if len(leaf.URIs) != 1 {
		return "", "", fmt.Errorf("a user certificate has exactly one URI SAN, this one has %d", len(leaf.URIs))
	}
	id, err := principal.ParseSPIFFEID(leaf.URIs[0].String())
	if err != nil {
		return "", "", err
	}
	name, ok := strings.CutPrefix(id.Path, "/user/")
	if !ok || !ValidName(name) {
		return "", "", fmt.Errorf("%s is not a user identity, spiffe://<tenant>.<base domain>/user/<name>", id)
	}
	return id.TrustDomain, name, nil
}
