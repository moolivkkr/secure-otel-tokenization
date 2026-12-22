package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/vertix/identity-platform/identity/principal"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

const userPolicy = `
groups: {}
grants:
  - {group: cyber-analyst, action: reveal, classes: [card, email]}
  - {group: cyber-analyst, action: search, classes: [email]}
  - {group: soc-tier1, action: reveal, classes: [email]}
`

// What each kind of principal may do, whatever roles its token carries. ZTS and the CA here sign
// anything, so every refusal is the detokenizer's own.
func TestUsersAndAgentsStayApart(t *testing.T) {
	e := newAthenzEnvWith(t, false, map[string]string{"acme": userPolicy, "beta": userPolicy})
	const device, user = principal.DeviceAttestationProvider, useridentity.Provider
	as := func(provider, tenant, service string, roles ...string) caller {
		cert := e.ca[tenant].confirmedBy(t, provider, tenant, service, "i-1", time.Hour)
		return caller{&cert, e.zts.token(t, tenant, tenant+"."+service, roles, cert.Leaf, time.Hour)}
	}
	agent := as(device, "acme", "cyber-otel", "otel-producers")
	s := tokencrypto.NewSealer(&athenzKeys{e: e, t: t, c: agent}, "acme.cyber-otel/i-1", time.Hour)
	if err := s.Prepare(context.Background(), []string{"card", "email"}); err != nil {
		t.Fatal(err)
	}
	card, _ := s.Tokenize("r", "card", "4111111111111111")
	email, _ := s.Tokenize("r", "email", "bob@example.com")
	alice := as(user, "acme", "user.alice", "cyber-analyst")

	single := revealRequest{Token: card, CaseID: "CASE-1"}
	index := map[string]any{"class": "email", "values": []string{"bob@example.com"}}
	all := []string{"cyber-analyst", "otel-producers", "reveal-delegate", "soc-tier1"}
	dek := tokencrypto.WrappedDEK{ID: "AAAAAAAAAAAAAAAA", Class: "card", Version: 1, Producer: "acme.user.alice/i-1"}

	otherCert := e.ca["acme"].confirmedBy(t, user, "acme", "user.alice", "i-2", time.Hour)
	expiredCert := e.ca["acme"].confirmedBy(t, user, "acme", "user.alice", "i-1", -time.Minute)
	tinaCert := e.ca["acme"].confirmedBy(t, user, "acme", "user.tina", "i-1", time.Hour)
	betaCert := e.ca["beta"].confirmedBy(t, user, "beta", "user.alice", "i-1", time.Hour)
	token := func(domain, sub string, cert tls.Certificate, exp time.Duration) string {
		return e.zts.token(t, domain, sub, []string{"cyber-analyst"}, cert.Leaf, exp)
	}

	for _, c := range []struct {
		name         string
		c            caller
		method, path string
		body         any
		code         int
		want         string
	}{
		{"user, single", alice, "POST", "/v1/reveal", single, 200, "4111"},
		{"user, batch", alice, "POST", "/v1/reveal", batch("", card, email), 200, "4111111111111111/card bob@example.com/email"},
		{"user, per class", as(user, "acme", "user.tina", "soc-tier1"), "POST", "/v1/reveal", batch("", card, email), 200, "!forbidden/card bob@example.com/email"},
		{"user without a granted role", as(user, "acme", "user.nora", "other"), "POST", "/v1/reveal", batch("", card), 200, "!forbidden/card"},
		{"user, search", alice, "POST", "/v1/index", index, 200, ""},

		{"user may not fetch keys", as(user, "acme", "user.alice", all...), "GET", "/v1/keys/card", nil, 403, ""},
		{"user may not register data keys", as(user, "acme", "user.alice", all...), "POST", "/v1/deks", dek, 403, ""},
		{"user may not act for another", as(user, "acme", "user.alice", all...), "POST", "/v1/reveal", batch("tina", card), 403, ""},
		{"agent may not reveal", as(device, "acme", "cyber-otel", "cyber-analyst", "otel-producers"), "POST", "/v1/reveal", single, 403, ""},
		{"agent may not reveal, batch", as(device, "acme", "cyber-otel", "cyber-analyst", "otel-producers"), "POST", "/v1/reveal", batch("", card), 200, "!forbidden/card"},
		{"agent may not search", as(device, "acme", "cyber-otel", all...), "POST", "/v1/index", index, 403, ""},
		{"analyst service may not fetch keys", as(device, "acme", "analyst", all...), "GET", "/v1/keys/card", nil, 403, ""},

		{"device certificate for a user's service", as(device, "acme", "user.alice", "cyber-analyst"), "POST", "/v1/reveal", single, 401, ""},
		{"container certificate for a user's service", as(principal.DockerAttestationProvider, "acme", "user.alice", "cyber-analyst"), "POST", "/v1/reveal", single, 401, ""},
		{"user certificate for the agent", as(user, "acme", "cyber-otel", "otel-producers"), "GET", "/v1/keys/card", nil, 401, ""},
		{"user certificate for the analyst service", as(user, "acme", "analyst", "cyber-analyst"), "POST", "/v1/reveal", single, 401, ""},
		{"user certificate for a deeper name", as(user, "acme", "user.alice.x", "cyber-analyst"), "POST", "/v1/reveal", single, 401, ""},
		{"unknown provider", as("sys.auth.other", "acme", "user.alice", "cyber-analyst"), "POST", "/v1/reveal", single, 401, ""},

		{"stolen token, thief's own certificate", caller{&tinaCert, alice.token}, "POST", "/v1/reveal", single, 401, ""},
		{"stolen token, other certificate of the same user", caller{&otherCert, alice.token}, "POST", "/v1/reveal", single, 401, ""},
		{"stolen token, no certificate", caller{nil, alice.token}, "POST", "/v1/reveal", single, 0, ""},
		{"certificate without a token", caller{alice.cert, ""}, "POST", "/v1/reveal", single, 401, ""},
		{"token names another user", caller{&tinaCert, token("acme", "acme.user.alice", tinaCert, time.Hour)}, "POST", "/v1/reveal", single, 401, ""},
		{"expired token", caller{alice.cert, token("acme", "acme.user.alice", *alice.cert, -5*time.Minute)}, "POST", "/v1/reveal", single, 401, ""},
		{"expired certificate", caller{&expiredCert, token("acme", "acme.user.alice", expiredCert, time.Hour)}, "POST", "/v1/reveal", single, 401, ""},
		{"other tenant's user, own token", caller{&betaCert, token("beta", "beta.user.alice", betaCert, time.Hour)}, "POST", "/v1/reveal", single, 404, ""},
		{"other tenant's user, token for this one", caller{&betaCert, token("acme", "beta.user.alice", betaCert, time.Hour)}, "POST", "/v1/reveal", single, 401, ""},
		{"other tenant's certificate, this one's name", caller{&betaCert, token("acme", "acme.user.alice", betaCert, time.Hour)}, "POST", "/v1/reveal", single, 401, ""},
		{"roles of the user domain", caller{alice.cert, token("acme.user", "acme.user.alice", *alice.cert, time.Hour)}, "POST", "/v1/reveal", single, 401, ""},
	} {
		code, body := e.do(t, c.c, c.method, c.path, c.body)
		if code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, code, body, c.code)
			continue
		}
		var r batchResponse
		if strings.Contains(c.want, "/") {
			_ = json.Unmarshal(body, &r)
			body = []byte(show(r))
		}
		if !strings.Contains(string(body), c.want) {
			t.Errorf("%s: %s, want %s", c.name, body, c.want)
		}
	}
	if !strings.Contains(e.audit.String(), `"tenant":"acme","principal":"acme.user.alice","auth_method":"bound-token","tls_kex":"SecP384r1MLKEM1024"`) {
		t.Errorf("audit lacks the user: %s", e.audit.String())
	}
	if strings.Contains(e.audit.String(), "4111") || strings.Contains(e.audit.String(), "bob@") {
		t.Error("audit log contains a value")
	}
}

// By default a delegate role gives nothing and no service reveals.
func TestDelegationAndAnalystServicesAreOffByDefault(t *testing.T) {
	e := newAthenzEnvWith(t, false, map[string]string{"acme": `
groups:
  cyber-analyst: [alice]
grants:
  - {group: spark, action: delegate, classes: ["*"]}
  - {group: cyber-analyst, action: reveal, classes: [card]}
`}, func(s *Server) { s.delegation, s.analysts = false, nil })
	as := func(service, role string) caller {
		cert := e.ca["acme"].workload(t, "acme", service, "m1")
		return caller{&cert, e.zts.token(t, "acme", "acme."+service, []string{role}, cert.Leaf, time.Hour)}
	}
	agent := as("cyber-otel", "otel-producers")
	s := tokencrypto.NewSealer(&athenzKeys{e: e, t: t, c: agent}, "acme.cyber-otel/m1", time.Hour)
	if err := s.Prepare(context.Background(), []string{"card"}); err != nil {
		t.Fatal(err)
	}
	card, _ := s.Tokenize("r", "card", "4111111111111111")
	spark := as("spark", "reveal-delegate")
	for name, c := range map[string]struct {
		c    caller
		path string
		body any
		code int
	}{
		"on_behalf_of":       {spark, "/v1/reveal", batch("alice", card), http.StatusForbidden},
		"index for a user":   {spark, "/v1/index", map[string]any{"class": "card", "values": []string{"x"}, "on_behalf_of": "alice"}, http.StatusForbidden},
		"delegate as itself": {spark, "/v1/reveal", revealRequest{Token: card, CaseID: "CASE-1"}, http.StatusForbidden},
		"analyst service":    {as("analyst", "cyber-analyst"), "/v1/reveal", revealRequest{Token: card, CaseID: "CASE-1"}, http.StatusForbidden},
	} {
		if code, body := e.do(t, c.c, http.MethodPost, c.path, c.body); code != c.code || strings.Contains(string(body), "4111") {
			t.Errorf("%s: %d %s", name, code, body)
		}
	}
}

// A user revealing directly and through a delegate has one hourly allowance.
func TestOneAllowancePerUser(t *testing.T) {
	if volumeKey("acme", "acme.user.alice") != volumeKey("acme", "alice") {
		t.Error("two allowances for one user")
	}
	if volumeKey("acme", "beta.user.alice") == volumeKey("acme", "alice") || volumeKey("acme", "acme.analyst") == volumeKey("acme", "analyst") {
		t.Error("different principals share an allowance")
	}
}
