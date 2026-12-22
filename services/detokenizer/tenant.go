package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/moolivkkr/opentelemetry-custom/internal/kmskeys"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// Tenant is one tenant's key material and data key registry. Everything a request touches is
// looked up under the caller's verified tenant, never under a tenant named in the request.
type Tenant struct {
	Name     string
	Opener   *tokencrypto.Opener                  // reveal private keys
	Registry *Registry                            // wrapped data keys registered by this tenant's agents
	Agent    map[string]tokencrypto.AgentClassKey // per class (latest version): served by GET /v1/keys
	Policy   *Policy                              // <dir>/policy.yaml; nil if the tenant has none

	flights unwrapFlights
}

// LoadTenant opens <dir>/registry.jsonl and loads the tenant's keys from one of:
//   - <dir>/kms.json: reveal private keys held in AWS KMS (production); public and index keys are
//     served from KMS too, so no key material is on disk;
//   - <dir>/service.json (+ optional agent.json): static key files, dev only.
//
// <dir>/policy.yaml, when present, holds the tenant's grants.
func LoadTenant(name, dir string, api kmskeys.API) (*Tenant, error) {
	policy, err := LoadTenantPolicy(filepath.Join(dir, "policy.yaml"))
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("tenant %s policy: %w", name, err)
	}
	t, err := loadTenantKeys(name, dir, api)
	if err != nil {
		return nil, err
	}
	t.Policy = policy
	return t, nil
}

func loadTenantKeys(name, dir string, api kmskeys.API) (*Tenant, error) {
	if _, err := os.Stat(filepath.Join(dir, "kms.json")); err == nil {
		return loadKMSTenant(name, dir, api)
	}
	op, err := tokencrypto.LoadServiceKeys(filepath.Join(dir, "service.json"))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: %w", name, err)
	}
	reg, err := OpenRegistry(filepath.Join(dir, "registry.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: %w", name, err)
	}
	t := &Tenant{Name: name, Opener: op, Registry: reg, Agent: map[string]tokencrypto.AgentClassKey{}}
	agentPath := filepath.Join(dir, "agent.json")
	if _, err := os.Stat(agentPath); err == nil {
		if err := loadAgentInto(t, agentPath); err != nil {
			return nil, fmt.Errorf("tenant %s agent keyset: %w", name, err)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return nil, err
	}
	return t, nil
}

// LoadTenants loads every subdirectory of dir as a tenant named after it.
func LoadTenants(dir string, api kmskeys.API) (map[string]*Tenant, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]*Tenant{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		t, err := LoadTenant(e.Name(), filepath.Join(dir, e.Name()), api)
		if err != nil {
			return nil, err
		}
		out[e.Name()] = t
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no tenant directories in %s", dir)
	}
	return out, nil
}

func (t *Tenant) Close() error { return t.Registry.Close() }

func loadKMSTenant(name, dir string, api kmskeys.API) (*Tenant, error) {
	if api == nil {
		return nil, fmt.Errorf("tenant %s uses kms.json but no KMS client is configured (set AWS_REGION or -kms-region)", name)
	}
	data, err := os.ReadFile(filepath.Join(dir, "kms.json"))
	if err != nil {
		return nil, err
	}
	var cfg kmskeys.Config
	if err := json.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("tenant %s kms.json: %w", name, err)
	}
	loaded, err := kmskeys.Load(context.Background(), kmsAPI{api}, &cfg)
	if err != nil {
		return nil, fmt.Errorf("tenant %s: %w", name, err)
	}
	reg, err := OpenRegistry(filepath.Join(dir, "registry.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("tenant %s: %w", name, err)
	}
	t := &Tenant{Name: name, Opener: tokencrypto.NewOpener(), Registry: reg, Agent: map[string]tokencrypto.AgentClassKey{}}
	for _, l := range loaded {
		t.Opener.AddKey(l.Class, l.Version, l.Private)
		if cur, ok := t.Agent[l.Class]; !ok || l.Version > cur.Version {
			t.Agent[l.Class] = tokencrypto.AgentClassKey{Class: l.Class, Version: l.Version, KEM: l.KEM, Public: l.Public, Index: l.Index}
		}
	}
	return t, nil
}
