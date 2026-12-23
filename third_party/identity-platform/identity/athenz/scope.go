// Package athenz is the Athenz adapter (ADR-002 §1): a TokenProvider that
// gets certificate-bound access tokens from ZTS over mTLS, and a Verifier
// that turns ZTS access tokens into a provider-neutral Principal.
//
// Contracts verified against github.com/AthenZ/athenz v1.12.49 (2026-10-06):
//   - core/zts/src/main/rdl/OAuth.rdli: POST /oauth2/token consumes
//     application/x-www-form-urlencoded; GET /oauth2/keys?rfc={rfc}.
//   - servers/zts/.../token/AccessTokenRequest.java: form keys grant_type,
//     scope, expires_in, ...; grant "client_credentials".
//   - core/zts/.../AccessTokenResponse.java: access_token, token_type,
//     expires_in, scope (+ optional refresh_token, id_token).
//   - libs/java/auth_core/.../token/AccessToken.java: header typ "at+jwt";
//     claims iss, aud (the domain), sub, exp, iat, scp (list), scope
//     (string), uid, client_id, cnf {"x5t#S256": base64url(SHA-256(DER))}.
package athenz

import (
	"errors"
	"fmt"
	"regexp"
	"strings"

	"github.com/vertix/identity-platform/identity/adapter"
)

// Capabilities of the Athenz adapter as implemented here. Token exchange is
// supported by ZTS but not implemented by this adapter, so it is false.
// Attestation is provided by the instance provider (cmd/instance-provider).
var Capabilities = adapter.Capabilities{MTLSClientAuth: true, CertBoundTokens: true, TokenExchange: false, Attestation: true}

var (
	domainRe = regexp.MustCompile(`^[a-z0-9_][a-z0-9_-]*(\.[a-z0-9_][a-z0-9_-]*)*$`)
	roleRe   = regexp.MustCompile(`^[a-z0-9_][a-z0-9_.-]*$`)
)

// ValidDomain reports whether d is a syntactically valid (lower-case) Athenz domain.
func ValidDomain(d string) bool { return len(d) <= 256 && domainRe.MatchString(d) }

// DomainScope returns "<domain>:domain" (all roles the caller has in domain).
func DomainScope(domain string) (string, error) {
	if !ValidDomain(domain) {
		return "", fmt.Errorf("athenz: invalid domain %q", domain)
	}
	return domain + ":domain", nil
}

// RoleScope returns "<domain>:role.<role>".
func RoleScope(domain, role string) (string, error) {
	if !ValidDomain(domain) {
		return "", fmt.Errorf("athenz: invalid domain %q", domain)
	}
	if !roleRe.MatchString(role) {
		return "", fmt.Errorf("athenz: invalid role %q", role)
	}
	return domain + ":role." + role, nil
}

// ValidateScope checks a space-separated Athenz scope: every element is
// "<domain>:domain", "<domain>:role.<role>" or "openid" and at least one
// names a domain.
func ValidateScope(scope string) error {
	parts := strings.Fields(scope)
	if len(parts) == 0 {
		return errors.New("athenz: empty scope")
	}
	domains := 0
	for _, p := range parts {
		if p == "openid" {
			continue
		}
		d, rest, ok := strings.Cut(p, ":")
		if !ok || !ValidDomain(d) {
			return fmt.Errorf("athenz: invalid scope element %q", p)
		}
		switch {
		case rest == "domain":
		case strings.HasPrefix(rest, "role.") && roleRe.MatchString(strings.TrimPrefix(rest, "role.")):
		case strings.HasPrefix(rest, "service."):
			// openid audience form; allowed syntactically
		default:
			return fmt.Errorf("athenz: invalid scope element %q", p)
		}
		domains++
	}
	if domains == 0 {
		return errors.New("athenz: scope names no domain")
	}
	return nil
}
