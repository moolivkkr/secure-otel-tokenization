package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// Real handshakes with every kind of client, under both policies; and the audit record says which
// key exchange each request came over.
func TestTLSPolicy(t *testing.T) {
	const pq, p384 = tls.SecP384r1MLKEM1024, tls.CurveP384
	clients := []struct {
		name                string
		cfg                 *tls.Config
		required, preferred tls.CurveID // 0: refused
	}{
		{"post-quantum", &tls.Config{CurvePreferences: []tls.CurveID{pq}}, pq, pq},
		{"post-quantum and P-384", &tls.Config{CurvePreferences: []tls.CurveID{pq, p384}}, pq, pq},
		{"P-384 listed first", &tls.Config{CurvePreferences: []tls.CurveID{p384, tls.CurveP256, pq}}, pq, pq},
		{"classical P-384", &tls.Config{CurvePreferences: []tls.CurveID{p384}}, 0, p384},
		{"classical defaults with P-384", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256, p384}}, 0, p384},
		{"X25519 only", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519}}, 0, 0},
		{"X25519MLKEM768 only", &tls.Config{CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}}, 0, 0},
		{"P-256 only", &tls.Config{CurvePreferences: []tls.CurveID{tls.CurveP256}}, 0, 0},
		{"TLS 1.2", &tls.Config{MaxVersion: tls.VersionTLS12, CurvePreferences: []tls.CurveID{p384}}, 0, 0},
	}
	for _, kex := range []string{kexPQRequired, kexPQPreferred} {
		e := newAthenzEnv(t)
		srv := httptest.NewUnstartedServer(e.srv.Config.Handler)
		var err error
		if srv.TLS, err = serverTLS(&tls.Config{ClientAuth: tls.RequireAnyClientCert}, kex); err != nil {
			t.Fatal(err)
		}
		srv.StartTLS()
		t.Cleanup(srv.Close)
		roots := srv.Client().Transport.(*http.Transport).TLSClientConfig.RootCAs
		cert := e.ca["acme"].workload(t, "acme", "analyst", "m1")
		for _, c := range clients {
			want := c.required
			if kex == kexPQPreferred {
				want = c.preferred
			}
			cfg := c.cfg.Clone()
			cfg.RootCAs, cfg.Certificates = roots, []tls.Certificate{cert}
			e.audit.Reset()
			tr := &http.Transport{TLSClientConfig: cfg}
			resp, err := (&http.Client{Transport: tr}).Post(srv.URL+"/v1/reveal", "application/json", strings.NewReader("{}"))
			tr.CloseIdleConnections()
			if want == 0 {
				if err == nil {
					t.Errorf("%s, %s: accepted with %s", kex, c.name, resp.TLS.CurveID)
				}
				continue
			}
			if err != nil {
				t.Errorf("%s, %s: %v", kex, c.name, err)
				continue
			}
			resp.Body.Close()
			if resp.TLS.Version != tls.VersionTLS13 || resp.TLS.CurveID != want {
				t.Errorf("%s, %s: %s with %s, want %s", kex, c.name, tls.VersionName(resp.TLS.Version), resp.TLS.CurveID, want)
			}
			if !strings.Contains(e.audit.String(), `"tls_kex":"`+want.String()+`"`) {
				t.Errorf("%s, %s: audit lacks tls_kex %s: %s", kex, c.name, want, e.audit.String())
			}
		}
	}
	if _, err := serverTLS(&tls.Config{}, "classical"); err == nil {
		t.Error("an unknown policy is accepted")
	}
}

// A client that can do both but guesses classical, sending a key share for P-384 only, is asked again
// for the post-quantum one. Go's client always guesses post-quantum, so this needs OpenSSL.
func TestPostQuantumWinsOverAClassicalKeyShare(t *testing.T) {
	groups, _ := exec.Command("openssl", "list", "-tls-groups").Output()
	if !bytes.Contains(groups, []byte("SecP384r1MLKEM1024")) {
		t.Skip("needs an openssl with SecP384r1MLKEM1024")
	}
	cfg, _ := serverTLS(&tls.Config{Certificates: []tls.Certificate{newTestCA(t, "server").workload(t, "acme", "server", "")}}, kexPQPreferred)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	for groups, want := range map[string]tls.CurveID{"*P-384:SecP384r1MLKEM1024": tls.SecP384r1MLKEM1024, "P-384": tls.CurveP384} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		cmd := exec.CommandContext(ctx, "openssl", "s_client", "-connect", ln.Addr().String(), "-tls1_3", "-groups", groups)
		if err := cmd.Start(); err != nil {
			t.Fatal(err)
		}
		conn, err := ln.Accept()
		if err != nil {
			t.Fatal(err)
		}
		if err := conn.(*tls.Conn).HandshakeContext(ctx); err != nil {
			t.Errorf("-groups %s: %v", groups, err)
		}
		st := conn.(*tls.Conn).ConnectionState()
		if st.CurveID != want || st.HelloRetryRequest != (want == tls.SecP384r1MLKEM1024) {
			t.Errorf("-groups %s: %s (asked again: %v), want %s", groups, st.CurveID, st.HelloRetryRequest, want)
		}
		conn.Close()
		cancel()
		_ = cmd.Wait()
	}
}
