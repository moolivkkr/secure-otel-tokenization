// Command ztslocal is a stand-in for Athenz ZTS and its instance providers on a developer's machine,
// for services/detokenizer in athenz mode. NEVER FOR PRODUCTION (see package ztslocal).
//
//	ztslocal -listen 127.0.0.1:18700 -dir DIR [-config FILE]
//
// FILE (default DIR/ztslocal.yaml, format in example.yaml) lists tenants, users, services and devices.
// At start it creates whatever is missing in DIR and keeps the rest:
//
//	platform-ca.pem                        verifies this server and the detokenizer
//	tenants/<t>/users/<u>/{cert,key}.pem   long-term user certificate, for detokenizer user-login
//	tenants/<t>/devices/<d>/{cert,key}.pem device certificate, for identity-agent
//	tenants/<t>/ca.pem                     verifies the tenant's users, devices and workloads
//	detokenizer/server.{pem,key}           TLS certificate for localhost, 127.0.0.1, host.docker.internal
//	detokenizer/identity-registry.json     serve -identity-registry
//
// DIR is the whole state, without absolute paths: keep the configuration in it and it can be archived,
// restored elsewhere and started again. Use the same port, which is part of the token issuer. The
// certificates above are valid for two years and renewed at start in their last week.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"path/filepath"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/ztslocal"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18700", "listen address (loopback only)")
	dir := flag.String("dir", "", "state directory: CAs, certificates and keys")
	config := flag.String("config", "", "configuration file (default: ztslocal.yaml in -dir)")
	flag.Parse()
	if *dir == "" {
		log.Fatal("-dir is required")
	}
	if *config == "" {
		*config = filepath.Join(*dir, "ztslocal.yaml")
	}
	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatal(err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatalf("ztslocal listens on loopback only, not %q", host)
	}
	cfg, err := ztslocal.LoadConfig(*config)
	if err != nil {
		log.Fatal(err)
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		log.Fatal(err)
	}
	s, err := ztslocal.New(*dir, cfg, "https://"+ln.Addr().String())
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("ztslocal (DEVELOPMENT ONLY, never for production): https://%s/zts/v1, state in %s", ln.Addr(), *dir)
	hs := &http.Server{Handler: s, TLSConfig: s.TLSConfig(), ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second}
	log.Fatal(hs.ServeTLS(ln, "", ""))
}
