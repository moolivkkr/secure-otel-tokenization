// Command detokenizer is the DEV detokenization service: it registers agents' wrapped data keys
// and reveals tokens to authorized analysts, auditing every attempt (FR-TOKEN-06, D-002/D-003
// drafts). Identity is a header and keys are static files until the Athenz/Vault platform exists,
// so it refuses to listen anywhere but loopback.
//
//	detokenizer keygen -agent agent-keys.json -service service-keys.json [-classes card,ssn,...]
//	detokenizer serve  -keys service-keys.json -policy policy.yaml [-listen 127.0.0.1:8480]
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: detokenizer keygen|serve [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "keygen":
		err = keygen(os.Args[2:])
	case "serve":
		err = serve(os.Args[2:])
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil {
		log.Fatal(err)
	}
}

func keygen(args []string) error {
	fs := flag.NewFlagSet("keygen", flag.ExitOnError)
	agent := fs.String("agent", "", "agent keyset output (public + index keys)")
	service := fs.String("service", "", "service keyset output (reveal private keys)")
	classes := fs.String("classes", "card,ssn,email,iban,phone", "comma-separated data classes")
	version := fs.Int("version", 1, "key version")
	_ = fs.Parse(args)
	if *agent == "" || *service == "" {
		return errors.New("keygen: -agent and -service are required")
	}
	a, s, err := tokencrypto.GenerateKeysets(strings.Split(*classes, ","), *version)
	if err != nil {
		return err
	}
	if err := tokencrypto.WriteJSON(*agent, a); err != nil {
		return err
	}
	return tokencrypto.WriteJSON(*service, s)
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	listen := fs.String("listen", "127.0.0.1:8480", "listen address (loopback only)")
	keys := fs.String("keys", "", "service keyset (reveal private keys)")
	policyPath := fs.String("policy", "", "dev authorization policy (groups + grants)")
	registryPath := fs.String("registry", "", "append-only wrapped data key registry (JSONL); empty = memory only")
	auditPath := fs.String("audit", "", "audit log (JSONL); empty = stdout")
	rate := fs.Int("rate", 30, "reveals per minute per principal")
	_ = fs.Parse(args)

	if err := requireLoopback(*listen); err != nil {
		return err
	}
	opener, err := tokencrypto.LoadServiceKeys(*keys)
	if err != nil {
		return err
	}
	policy, err := LoadPolicy(*policyPath)
	if err != nil {
		return err
	}
	reg, err := OpenRegistry(*registryPath)
	if err != nil {
		return err
	}
	defer reg.Close()
	var auditOut io.Writer = os.Stdout
	if *auditPath != "" {
		f, err := os.OpenFile(*auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		auditOut = f
	}
	srv := &Server{opener: opener, registry: reg, authz: policy, audit: NewAuditor(auditOut), limiter: NewRateLimiter(*rate)}
	hs := &http.Server{Addr: *listen, Handler: srv.Handler(), ReadHeaderTimeout: 5 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = hs.Shutdown(sctx)
	}()
	log.Printf("DEV detokenizer listening on %s (static keys, header identity: not for production)", *listen)
	if err := hs.ListenAndServe(); !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

func requireLoopback(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("dev detokenizer must listen on loopback, got %q", addr)
	}
	return nil
}
