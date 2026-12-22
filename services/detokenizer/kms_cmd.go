package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// newKMS returns a KMS client using the default AWS credential chain (on EC2: the instance role,
// which must be the only principal allowed kms:Decapsulate and kms:DeriveSharedSecret on the
// reveal keys). endpoint overrides the service endpoint for an emulator.
func newKMS(region, endpoint string) (*kms.Client, error) {
	cfg, err := config.LoadDefaultConfig(context.Background(), config.WithRegion(region))
	if err != nil {
		return nil, fmt.Errorf("aws config: %w", err)
	}
	return kms.NewFromConfig(cfg, func(o *kms.Options) {
		if endpoint != "" {
			o.BaseEndpoint = aws.String(endpoint)
		}
	}), nil
}

// kmsSetup creates a tenant's KMS keys and writes its kms.json. Run by a key administrator, not by
// the service: creating keys needs kms:CreateKey, which the service role must not have.
func kmsSetup(args []string) error {
	fs := flag.NewFlagSet("kms-setup", flag.ExitOnError)
	tenant := fs.String("tenant", "", "tenant name (used in key descriptions)")
	out := fs.String("out", "", "kms.json to write (the tenant's directory under -tenants-dir)")
	classes := fs.String("classes", "card,ssn,email,iban,phone", "comma-separated data classes")
	version := fs.Int("version", 1, "key version")
	region := fs.String("region", "", "AWS region")
	endpoint := fs.String("endpoint", "", "KMS endpoint override (emulator only)")
	standIn := fs.String("mlkem-standin-dir", "", "DEV ONLY: write software ML-KEM keys here instead of creating KMS ML_KEM_1024 keys (for an emulator without ML-KEM)")
	_ = fs.Parse(args)
	if *tenant == "" || *out == "" || *region == "" {
		return errors.New("kms-setup: -tenant, -out and -region are required")
	}
	c, err := newKMS(*region, *endpoint)
	if err != nil {
		return err
	}
	cfg, err := kmskeys.Provision(context.Background(), c, *tenant, strings.Split(*classes, ","), *version, *standIn)
	if err != nil {
		return err
	}
	return tokencrypto.WriteJSON(*out, cfg)
}
