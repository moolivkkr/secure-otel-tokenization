package tokenizeprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"

import (
	"errors"
	"fmt"
	"os"
	"time"

	"go.opentelemetry.io/collector/component"

	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
)

// Config holds no keys (NFR-SEC-01): keys come from the KeyProvider extension at runtime.
type Config struct {
	// KeyProvider names the extension that supplies class keys and registers data keys
	// (devtokenkeys for now; the Vault + Athenz source later).
	KeyProvider component.ID `mapstructure:"key_provider"`
	// RulePacks are YAML rule pack files; every rule must use action: tokenize.
	RulePacks []string `mapstructure:"rule_packs"`
	// IncludePIIPack adds the embedded PII pack (card, ssn, email, iban, phone). Default true.
	IncludePIIPack bool `mapstructure:"include_pii_pack"`
	// ResourceAttributes also scans resource attribute values. Default true.
	ResourceAttributes bool `mapstructure:"resource_attributes"`
	// RotationInterval is the data key lifetime; a new key is also created on every restart.
	RotationInterval time.Duration `mapstructure:"rotation_interval"`
	// Producer identifies this machine on registered data keys. Default: hostname. Will become
	// the Athenz principal once workload identity exists.
	Producer         string `mapstructure:"producer"`
	MaxRules         int    `mapstructure:"max_rules"`
	MaxPatternLength int    `mapstructure:"max_pattern_length"`
}

const minRotation = time.Minute

func (c *Config) Validate() error {
	if c.KeyProvider.Type().String() == "" {
		return errors.New("key_provider is required")
	}
	if !c.IncludePIIPack && len(c.RulePacks) == 0 {
		return errors.New("no rules: set rule_packs or include_pii_pack")
	}
	if c.RotationInterval < minRotation {
		return fmt.Errorf("rotation_interval must be at least %v", minRotation)
	}
	_, _, err := c.loadPacks()
	return err
}

// loadPacks returns the packs and the data classes they tokenize.
func (c *Config) loadPacks() ([]*engine.RulePack, []string, error) {
	var packs []*engine.RulePack
	if c.IncludePIIPack {
		p, err := engine.ParseRulePack(rulepacks.PII)
		if err != nil {
			return nil, nil, fmt.Errorf("pii rule pack: %w", err)
		}
		packs = append(packs, p)
	}
	for _, path := range c.RulePacks {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, nil, fmt.Errorf("rule pack: %w", err)
		}
		p, err := engine.ParseRulePack(data)
		if err != nil {
			return nil, nil, fmt.Errorf("rule pack %s: %w", path, err)
		}
		packs = append(packs, p)
	}
	seen := map[string]bool{}
	var classes []string
	for _, p := range packs {
		for _, r := range p.Rules {
			if r.Action != "tokenize" {
				return nil, nil, fmt.Errorf("rule pack %s, rule %q: tokenize accepts only action: tokenize (use patternredact for %q)", p.Name, r.ID, r.Action)
			}
			class := r.Class
			if class == "" {
				class = r.ID
			}
			if !seen[class] {
				seen[class] = true
				classes = append(classes, class)
			}
		}
	}
	return packs, classes, nil
}
