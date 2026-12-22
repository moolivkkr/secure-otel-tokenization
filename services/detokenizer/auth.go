package main

import (
	"context"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/principal"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

// Caller is the authenticated identity behind a request.
type Caller struct {
	Tenant    string
	Principal string // dev: header value; athenz: "acme.cyber-otel", or "acme.user.alice" for a user
	Instance  string // athenz instance id from the client certificate
	User      bool   // athenz: a person, confirmed by the user provider; false: a service
	Roles     []string
	Method    string // dev-header | bound-token
}

// Producer is how data keys registered by this caller must be labelled: the principal plus,
// for agents, the instance, so a key is attributable to one machine.
func (c *Caller) Producer() string {
	if c.Instance == "" {
		return c.Principal
	}
	return c.Principal + "/" + c.Instance
}

var errUnauthenticated = errors.New("unauthenticated")

// Authenticator turns a request into a Caller.
type Authenticator interface {
	Authenticate(r *http.Request) (*Caller, error)
}

// devAuth trusts PrincipalHeader. Safe only because dev mode listens on loopback.
type devAuth struct{}

const devTenant = "dev"

func (devAuth) Authenticate(r *http.Request) (*Caller, error) {
	p := r.Header.Get(PrincipalHeader)
	if p == "" {
		return nil, errUnauthenticated
	}
	return &Caller{Tenant: devTenant, Principal: p, Method: "dev-header"}, nil
}

// athenzAuth requires an mTLS client certificate AND a ZTS access token bound to it (RFC 8705);
// athenz.Verifier checks the chain against the tenant's bundle, the token signature, issuer,
// audience, expiry and the cnf x5t#S256 binding.
type athenzAuth struct {
	v interface {
		Verify(ctx context.Context, p adapter.Presentation) (*principal.Principal, error)
	}
}

func (a athenzAuth) Authenticate(r *http.Request) (*Caller, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return nil, errUnauthenticated
	}
	tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if !ok || tok == "" {
		return nil, errUnauthenticated
	}
	p, err := a.v.Verify(r.Context(), adapter.Presentation{Token: tok, PeerCertificates: r.TLS.PeerCertificates})
	if err != nil {
		return nil, err
	}
	if p.AuthMethod != principal.AuthBoundToken {
		return nil, errors.New("certificate-bound token required")
	}
	// Roles count only in the tenant's own domain: a subdomain may have other administrators.
	if p.Attr("athenz.domain") != p.Tenant {
		return nil, errors.New("token is not for the tenant's domain")
	}
	user, err := isUser(r.TLS.PeerCertificates[0], p)
	if err != nil {
		return nil, err
	}
	return &Caller{Tenant: p.Tenant, Principal: p.Name, Instance: p.InstanceID, User: user, Roles: p.Roles, Method: "bound-token"}, nil
}

// isUser tells a person from a service by two facts that must agree: the instance provider that
// confirmed the certificate and the principal's domain. The device provider of the identity platform
// signs for any service name in the tenant (docs/proposals/user-workload-identity.md), so a user's
// name alone proves nothing, and neither does a certificate from the user provider for another name.
func isUser(leaf *x509.Certificate, p *principal.Principal) (bool, error) {
	if leaf.Subject.CommonName != p.Name {
		return false, errors.New("certificate and token name different principals")
	}
	name, inUserDomain := strings.CutPrefix(p.Name, useridentity.Domain(p.Tenant)+".")
	byUserProvider := principal.InstanceProvider(leaf) == useridentity.Provider
	switch {
	case inUserDomain != byUserProvider:
		return false, fmt.Errorf("principal %q was confirmed by the wrong instance provider", p.Name)
	case inUserDomain && !useridentity.ValidName(name):
		return false, fmt.Errorf("invalid user principal %q", p.Name)
	}
	return inUserDomain, nil
}

// Authorizer decides whether a caller may perform action on a data class.
type Authorizer interface {
	Allowed(c *Caller, action, class string) bool
}

// Actions.
const (
	ActionReveal   = "reveal"
	ActionKeys     = "keys"     // fetch a class's reveal public key + index key
	ActionRegister = "register" // register a wrapped data key
	ActionSearch   = "search"   // compute the index of a known value
	ActionDelegate = "delegate" // act for the end user named in on_behalf_of; grants nothing else
)

// RoleAuthorizer maps actions to Athenz roles in the caller's own tenant domain:
// <tenant>:role.cyber-analyst may reveal; <tenant>:role.otel-producers may fetch keys and
// register data keys; <tenant>:role.reveal-delegate may act for end users. It ignores the class:
// per-class grants come from the tenant's policy.yaml (Server.callerAllowed).
type RoleAuthorizer struct {
	Roles map[string]string // action -> role
}

var DefaultRoles = map[string]string{
	ActionReveal:   "cyber-analyst",
	ActionKeys:     "otel-producers",
	ActionRegister: "otel-producers",
	ActionDelegate: "reveal-delegate",
}

func (a RoleAuthorizer) Allowed(c *Caller, action, _ string) bool {
	role, ok := a.Roles[action]
	if !ok {
		return false
	}
	for _, r := range c.Roles {
		if r == role {
			return true
		}
	}
	return false
}
