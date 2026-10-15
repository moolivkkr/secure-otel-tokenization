package main

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// Tenant is one tenant's key material and data key registry. Everything a request touches is
// looked up under the caller's verified tenant, never under a tenant named in the request.
type Tenant struct {
	Name     string
	Opener   *tokencrypto.Opener                  // reveal private keys
	Registry *Registry                            // wrapped data keys registered by this tenant's agents
	Agent    map[string]tokencrypto.AgentClassKey // per class (latest version): served by GET /v1/keys
}

// LoadTenant reads <dir>/service.json (required), <dir>/agent.json (optional; needed for
// GET /v1/keys) and opens <dir>/registry.jsonl.
func LoadTenant(name, dir string) (*Tenant, error) {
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
func LoadTenants(dir string) (map[string]*Tenant, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, err
	}
	out := map[string]*Tenant{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		t, err := LoadTenant(e.Name(), filepath.Join(dir, e.Name()))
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
