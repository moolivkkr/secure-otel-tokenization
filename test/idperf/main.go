// Command idperf measures the time cost of identity and key management against the live dev
// Athenz and a detokenizer in athenz mode: certificate bootstrap and refresh, ZTS token issuance
// (cold and cached), token verification, class key fetch, data key wrap + registration, and
// analyst reveal. Output: one JSON object per measurement (n, p50, p95, max, mean in ms).
package main

import (
	"bytes"
	"context"
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/vertix/identity-platform/identity/adapter"
	"github.com/vertix/identity-platform/identity/agentid"
	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/registry"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

type stat struct {
	Name                        string
	N                           int
	P50ms, P95ms, Maxms, Meanms float64
	Note                        string `json:",omitempty"`
}

func summarize(name, note string, ds []time.Duration) {
	slices.Sort(ds)
	ms := func(d time.Duration) float64 { return float64(d.Microseconds()) / 1000 }
	var sum time.Duration
	for _, d := range ds {
		sum += d
	}
	s := stat{Name: name, N: len(ds), P50ms: ms(ds[len(ds)/2]), P95ms: ms(ds[min(len(ds)-1, len(ds)*95/100)]),
		Maxms: ms(ds[len(ds)-1]), Meanms: ms(sum / time.Duration(len(ds))), Note: note}
	_ = json.NewEncoder(os.Stdout).Encode(s)
}

func timeN(n int, f func() error) []time.Duration {
	var out []time.Duration
	for range n {
		t := time.Now()
		if err := f(); err != nil {
			log.Fatal(err)
		}
		out = append(out, time.Since(t))
	}
	return out
}

func pool(path string) *x509.CertPool {
	b, err := os.ReadFile(path)
	if err != nil {
		log.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AppendCertsFromPEM(b)
	return p
}

func device(certPath, keyPath string) ([]*x509.Certificate, crypto.Signer) {
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		log.Fatal(err)
	}
	var chain []*x509.Certificate
	for _, der := range pair.Certificate {
		c, _ := x509.ParseCertificate(der)
		chain = append(chain, c)
	}
	return chain, pair.PrivateKey.(crypto.Signer)
}

func main() {
	env := map[string]string{}
	envFile := flag.String("env", "", "dev-agent env file")
	n := flag.Int("n", 10, "samples for ZTS round trips")
	detok := flag.String("detok", "https://127.0.0.1:8443", "detokenizer (athenz mode)")
	detokCA := flag.String("detok-ca", "", "detokenizer server CA")
	idReg := flag.String("identity-registry", "", "identity registry JSON (for the verifier)")
	flag.Parse()
	b, err := os.ReadFile(*envFile)
	if err != nil {
		log.Fatal(err)
	}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			env[k] = strings.Trim(v, `"`)
		}
	}
	ctx := context.Background()
	roots := pool(env["ZTS_CA"])
	chain, key := device(env["DEVICE_CERT"], env["DEVICE_KEY"])
	cfg := func(service string) agentid.Config {
		return agentid.Config{ZTSURL: env["ZTS_URL"], RootCAs: roots, DeviceChain: chain, DeviceKey: key,
			Tenant: env["TENANT"], Service: service, Machine: env["MACHINE"], Namespace: env["NAMESPACE"], BaseDomain: env["BASE_DOMAIN"]}
	}

	// 1. Bootstrap: device-cert attestation -> ZTS instance register -> workload cert (new key each time).
	var agent *agentid.Identity
	summarize("identity bootstrap (register: attest + CSR + ZTS + CLM sign)", "new instance each sample", timeN(*n, func() error {
		id, err := agentid.Bootstrap(ctx, cfg("cyber-otel"))
		agent = id
		return err
	}))
	// 2. Refresh: re-attest over mTLS with the current cert, new key + cert.
	summarize("identity refresh (mTLS re-attest, new key + cert)", "", timeN(*n, func() error { return agent.Refresh(ctx) }))
	// 3. Tokens: cold = first fetch for a new certificate thumbprint; cached = same cert, same scope.
	scope := env["TENANT"] + ":role.otel-producers"
	var coldOnly []time.Duration
	for range *n {
		if err := agent.Refresh(ctx); err != nil {
			log.Fatal(err)
		}
		t := time.Now()
		if _, err := agent.Token(ctx, scope); err != nil {
			log.Fatal(err)
		}
		coldOnly = append(coldOnly, time.Since(t))
	}
	summarize("ZTS access token fetch only, cold", "token request alone, fresh cert", coldOnly)
	summarize("access token, cached", "in-memory cache hit", timeN(1000, func() error { _, err := agent.Token(ctx, scope); return err }))

	// 4. Verification (gateway/detokenizer side): first call fetches JWKS; then warm.
	reg, err := registry.LoadFile(*idReg, registry.ProviderCapabilities{athenz.ProviderName: athenz.Capabilities})
	if err != nil {
		log.Fatal(err)
	}
	v, err := athenz.NewVerifier(athenz.VerifierConfig{Registry: reg, HTTPClient: &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots}}}, Namespace: env["NAMESPACE"]})
	if err != nil {
		log.Fatal(err)
	}
	tok, _ := agent.Token(ctx, scope)
	cert, _ := agent.Certificate()
	var peer []*x509.Certificate
	for _, der := range cert.Certificate {
		c, _ := x509.ParseCertificate(der)
		peer = append(peer, c)
	}
	pres := adapter.Presentation{Token: tok.Value, PeerCertificates: peer}
	summarize("token + mTLS chain verification, first (JWKS fetch)", "", timeN(1, func() error { _, err := v.Verify(ctx, pres); return err }))
	summarize("token + mTLS chain verification, warm", "per request at gateway/detokenizer", timeN(1000, func() error { _, err := v.Verify(ctx, pres); return err }))

	// 5. Key management against the detokenizer (athenz mode), as athenzkeys does it.
	detokRoots := pool(*detokCA)
	client := func(id *agentid.Identity) *http.Client {
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: detokRoots, GetClientCertificate: id.GetClientCertificate}}}
	}
	ac := client(agent)
	call := func(c *http.Client, id *agentid.Identity, scope, method, path string, body []byte) ([]byte, error) {
		t, err := id.Token(ctx, scope)
		if err != nil {
			return nil, err
		}
		req, _ := http.NewRequest(method, *detok+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+t.Value)
		resp, err := c.Do(req)
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		out, _ := io.ReadAll(resp.Body)
		if resp.StatusCode >= 300 {
			return nil, fmt.Errorf("%s %s: %d %s", method, path, resp.StatusCode, out)
		}
		return out, nil
	}
	var keysBody []byte
	summarize("class keys fetch GET /v1/keys/card (mTLS + bound token, warm conn)", "", timeN(100, func() error {
		var err error
		keysBody, err = call(ac, agent, scope, http.MethodGet, "/v1/keys/card", nil)
		return err
	}))
	var raw map[string]any
	_ = json.Unmarshal(keysBody, &raw)
	ck, err := tokencrypto.ParseClassKeys(raw["class"].(string), int(raw["version"].(float64)), uint16(raw["kem"].(float64)), raw["reveal_public"].(string), raw["index_key"].(string))
	if err != nil {
		log.Fatal(err)
	}
	producer := agent.Principal() + "/" + agent.InstanceID()
	var wrapped []tokencrypto.WrappedDEK
	prov := &recorder{keys: ck, out: &wrapped}
	var sealers []*tokencrypto.Sealer
	summarize("data key create (AES-256 key + HPKE wrap to class reveal key)", "local CPU", timeN(200, func() error {
		s := tokencrypto.NewSealer(prov, producer, time.Hour) // a new sealer = a new DEK on first use
		sealers = append(sealers, s)
		_, err := s.Tokenize("r", "card", "4111111111111111")
		return err
	}))
	for _, s := range sealers { // hand the wrapped DEKs to the recorder (outside the timing)
		s.Start()
		_ = s.Close(ctx)
	}
	i := 0
	summarize("data key registration POST /v1/deks (detokenizer unwrap-checks it)", "", timeN(min(100, len(wrapped)), func() error {
		body, _ := json.Marshal(wrapped[i])
		i++
		_, err := call(ac, agent, scope, http.MethodPost, "/v1/deks", body)
		return err
	}))
	// A token whose DEK is registered, for reveal.
	s := tokencrypto.NewSealer(prov, producer, time.Hour)
	tokStr, _ := s.Tokenize("r", "card", "4111111111111111")
	s.Start()
	_ = s.Close(ctx)
	body, _ := json.Marshal(wrapped[len(wrapped)-1])
	if _, err := call(ac, agent, scope, http.MethodPost, "/v1/deks", body); err != nil {
		log.Fatal(err)
	}
	analyst, err := agentid.Bootstrap(ctx, cfg("analyst"))
	if err != nil {
		log.Fatal(err)
	}
	anc := client(analyst)
	ascope := env["TENANT"] + ":role.cyber-analyst"
	rbody, _ := json.Marshal(map[string]string{"token": tokStr, "case_id": "PERF-1"})
	summarize("analyst reveal POST /v1/reveal, first (token fetch + unwrap DEK + decrypt)", "", timeN(1, func() error {
		_, err := call(anc, analyst, ascope, http.MethodPost, "/v1/reveal", rbody)
		return err
	}))
	summarize("analyst reveal POST /v1/reveal, warm (token cached, DEK cached)", "rate limit raised for the test", timeN(100, func() error {
		_, err := call(anc, analyst, ascope, http.MethodPost, "/v1/reveal", rbody)
		return err
	}))
}

// recorder is a KeyProvider that serves fixed class keys and records wrapped DEKs.
type recorder struct {
	keys *tokencrypto.ClassKeys
	out  *[]tokencrypto.WrappedDEK
}

func (r *recorder) ClassKeys(context.Context, string) (*tokencrypto.ClassKeys, error) {
	return r.keys, nil
}
func (r *recorder) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error {
	*r.out = append(*r.out, w)
	return nil
}
