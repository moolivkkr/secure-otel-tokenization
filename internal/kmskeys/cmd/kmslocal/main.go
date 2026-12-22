// Command kmslocal runs a local AWS KMS (see package kmslocal) for development and end-to-end
// tests. Point the AWS SDK at it with an endpoint override, e.g. AWS_ENDPOINT_URL_KMS.
package main

import (
	"flag"
	"log"
	"net"
	"net/http"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys/kmslocal"
)

func main() {
	listen := flag.String("listen", "127.0.0.1:18566", "listen address (loopback only)")
	state := flag.String("state", "", "state file holding the keys (0600); empty = memory only")
	region := flag.String("region", "us-east-1", "region used in key ARNs")
	account := flag.String("account", "000000000000", "account ID used in key ARNs")
	policy := flag.String("policy", "", `optional JSON {"<access key id>": ["kms:Decapsulate", ...]}; empty = allow all`)
	flag.Parse()

	host, _, err := net.SplitHostPort(*listen)
	if err != nil {
		log.Fatal(err)
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		log.Fatalf("kmslocal listens on loopback only, not %s", host)
	}
	if err := kmslocal.StateDir(*state); err != nil {
		log.Fatal(err)
	}
	p, err := kmslocal.LoadPolicy(*policy)
	if err != nil {
		log.Fatal(err)
	}
	s, err := kmslocal.New(*state, *region, *account, p)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("kmslocal (LOCAL KMS, not for production) listening on %s, region %s, policy %v", *listen, *region, p != nil)
	hs := &http.Server{Addr: *listen, Handler: s, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(hs.ListenAndServe())
}
