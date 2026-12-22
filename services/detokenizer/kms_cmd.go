package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"path/filepath"
	"sort"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// newKMS returns a KMS client configured the standard AWS way, so moving between the local KMS
// and AWS KMS is configuration only:
//
//   - region: region, else AWS_REGION / AWS_DEFAULT_REGION / the profile; none -> nil client (no
//     tenant may then use kms.json);
//   - endpoint: endpoint, else AWS_ENDPOINT_URL_KMS / AWS_ENDPOINT_URL (local KMS), else AWS;
//   - credentials: the default chain. On EC2 that is the instance role, which must be the only
//     principal allowed kms:Decapsulate and kms:DeriveSharedSecret on the reveal keys.
func newKMS(region, endpoint string) (*kms.Client, error) {
	var opts []func(*config.LoadOptions) error
	if region != "" {
		opts = append(opts, config.WithRegion(region))
	}
	cfg, err := config.LoadDefaultConfig(context.Background(), opts...)
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	if cfg.Region == "" {
		return nil, nil
	}
	c := kms.NewFromConfig(cfg, func(o *kms.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	})
	where := "AWS KMS"
	if ep := c.Options().BaseEndpoint; ep != nil {
		where = "KMS endpoint " + *ep + " (local KMS: development only)"
	}
	log.Printf("KMS: %s, region %s", where, cfg.Region)
	return c, nil
}

// kmsSetup creates a tenant's KMS keys and writes its kms.json. Run by a key administrator, not by
// the service: creating keys needs kms:CreateKey, which the service role must not have.
func kmsSetup(args []string) error {
	fs := flag.NewFlagSet("kms-setup", flag.ExitOnError)
	tenant := fs.String("tenant", "", "tenant name (used in key descriptions)")
	out := fs.String("out", "", "kms.json to write (the tenant's directory under -tenants-dir)")
	classes := fs.String("classes", "card,ssn,email,iban,phone", "comma-separated data classes")
	version := fs.Int("version", 1, "key version")
	region := fs.String("region", "", "AWS region (default: AWS_REGION / profile)")
	endpoint := fs.String("endpoint", "", "KMS endpoint override, local KMS only (default: AWS_ENDPOINT_URL_KMS, else AWS)")
	_ = fs.Parse(args)
	if *tenant == "" || *out == "" {
		return errors.New("kms-setup: -tenant and -out are required")
	}
	c, err := newKMS(*region, *endpoint)
	if err != nil {
		return err
	}
	if c == nil {
		return errors.New("kms-setup: no AWS region (set AWS_REGION or -region)")
	}
	cfg, err := kmskeys.Provision(context.Background(), c, *tenant, strings.Split(*classes, ","), *version)
	if err != nil {
		return err
	}
	return tokencrypto.WriteJSON(*out, cfg)
}

// loadTenantDir loads one tenant directory, with a KMS client from the standard AWS settings.
func loadTenantDir(dir, region, endpoint string) (*Tenant, error) {
	var api kmskeys.API
	c, err := newKMS(region, endpoint)
	if err != nil {
		return nil, err
	}
	if c != nil {
		api = c
	}
	return LoadTenant(filepath.Base(filepath.Clean(dir)), dir, api)
}

// agentKeyset writes, for the dev collector (devtokenkeys), what agents are otherwise served by
// GET /v1/keys over mTLS: per class the public key to seal data keys to and the index key. DEV
// ONLY: the file holds index keys (secret), so it is written 0600.
func agentKeyset(args []string) error {
	fs := flag.NewFlagSet("agent-keyset", flag.ExitOnError)
	dir := fs.String("tenant-dir", "", "tenant directory (kms.json)")
	out := fs.String("out", "", "agent keyset to write")
	region := fs.String("region", "", "AWS region (default: AWS_REGION / profile)")
	endpoint := fs.String("endpoint", "", "KMS endpoint override, local KMS only (default: AWS_ENDPOINT_URL_KMS, else AWS)")
	_ = fs.Parse(args)
	if *dir == "" || *out == "" {
		return errors.New("agent-keyset: -tenant-dir and -out are required")
	}
	t, err := loadTenantDir(*dir, *region, *endpoint)
	if err != nil {
		return err
	}
	defer t.Close()
	var ks tokencrypto.AgentKeyset
	for _, k := range t.Agent {
		ks.Classes = append(ks.Classes, k)
	}
	sort.Slice(ks.Classes, func(i, j int) bool { return ks.Classes[i].Class < ks.Classes[j].Class })
	return tokencrypto.WriteJSON(*out, ks)
}
