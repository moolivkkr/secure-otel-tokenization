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
	// RulePacks are YAML rule pack files. Each rule's action decides what happens to a match:
	// tokenize (two-way, revealable by authorized analysts) or mask (one-way, never revealable).
	RulePacks []string `mapstructure:"rule_packs"`
	// IncludePIIPack adds the embedded PII pack (card, ssn, email, iban, phone; tokenize).
	// Default true.
	IncludePIIPack bool `mapstructure:"include_pii_pack"`
	// IncludeCredentialsPack adds the embedded credentials pack (cloud/SaaS keys, tokens,
	// passwords, private keys, credentials in URLs; mask). Default true, so secrets in logs are
	// masked in the same pass even when only PII tokenization was intended.
	IncludeCredentialsPack bool `mapstructure:"include_credentials_pack"`
	// FieldRules tokenize or mask values found by field name or by a pattern's capture group, for
	// data a rule pack cannot recognize by shape (user names, SIDs, person names).
	FieldRules []FieldRule `mapstructure:"field_rules"`
	// NoIndexClasses are data classes whose tokens carry no index. For partial or low-variety values
	// (last four digits, expiry, city) equal indexes would link records and give the value away by
	// frequency.
	NoIndexClasses []string `mapstructure:"no_index_classes"`
	// ResourceAttributes also scans resource attribute values. Default true.
	ResourceAttributes bool `mapstructure:"resource_attributes"`
	// RotationInterval is the data key lifetime; a new key is also created on every restart.
	RotationInterval time.Duration `mapstructure:"rotation_interval"`
	// MaxKeyAge bounds how long a data key stays in use when its successor cannot be registered
	// (key service unreachable at rotation). Beyond it, values of that class are masked.
	// Default 24h; must be at least rotation_interval.
	MaxKeyAge time.Duration `mapstructure:"max_key_age"`
	// Producer identifies this machine on registered data keys. Default: hostname. Will become
	// the Athenz principal once workload identity exists.
	Producer         string `mapstructure:"producer"`
	MaxRules         int    `mapstructure:"max_rules"`
	MaxPatternLength int    `mapstructure:"max_pattern_length"`
}

// FieldRule applies to each log record. Exactly one of Keys and Pattern is set.
type FieldRule struct {
	// ID names the rule in [REDACTED:<id>] and in metrics.
	ID string `mapstructure:"id"`
	// Keys match a leaf by key name or dotted path suffix (roots: body, attributes, resource),
	// case-insensitive, at any depth; the whole value is replaced. The first matching rule wins.
	Keys []string `mapstructure:"keys"`
	// Pattern is a regular expression with exactly one capture group, which is replaced.
	Pattern string `mapstructure:"pattern"`
	// Class selects the keys. Default: ID. Not used by action mask.
	Class string `mapstructure:"class"`
	// Action is tokenize (default) or mask (one-way).
	Action string `mapstructure:"action"`
	// ReplaceElsewhere also replaces every other whole-word occurrence of the value in the record.
	ReplaceElsewhere bool `mapstructure:"replace_elsewhere"`
	// Only limits the rule to values this expression matches. It is a search: anchor it as needed.
	Only string `mapstructure:"only"`
	// Except lists values left alone (whole value, case-insensitive).
	Except []string `mapstructure:"except"`
	// ExceptPattern leaves alone values this expression matches (a search, like Only).
	ExceptPattern string `mapstructure:"except_pattern"`
}

const minRotation = time.Minute

func (c *Config) Validate() error {
	if c.KeyProvider.Type().String() == "" {
		return errors.New("key_provider is required")
	}
	if !c.IncludePIIPack && !c.IncludeCredentialsPack && len(c.RulePacks) == 0 {
		return errors.New("no rules: set rule_packs, include_pii_pack or include_credentials_pack")
	}
	if c.RotationInterval < minRotation {
		return fmt.Errorf("rotation_interval must be at least %v", minRotation)
	}
	if c.MaxKeyAge < c.RotationInterval {
		return fmt.Errorf("max_key_age (%v) must be at least rotation_interval (%v)", c.MaxKeyAge, c.RotationInterval)
	}
	if _, err := compileFieldRules(c); err != nil {
		return err
	}
	_, _, err := c.loadPacks()
	return err
}

// loadPacks returns the packs and the data classes their tokenize rules use (mask rules need no
// keys).
func (c *Config) loadPacks() ([]*engine.RulePack, []string, error) {
	var packs []*engine.RulePack
	for _, b := range []struct {
		on   bool
		name string
		data []byte
	}{{c.IncludePIIPack, "pii", rulepacks.PII}, {c.IncludeCredentialsPack, "credentials", rulepacks.Credentials}} {
		if !b.on {
			continue
		}
		p, err := engine.ParseRulePack(b.data)
		if err != nil {
			return nil, nil, fmt.Errorf("%s rule pack: %w", b.name, err)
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
			switch r.Action {
			case "tokenize":
			case "", "mask":
				continue // masked: no keys needed
			default:
				// hash would need a shared key from KMS; until then it is per-process and
				// misleading, so it stays a patternredact-only action.
				return nil, nil, fmt.Errorf("rule pack %s, rule %q: action %q not supported here (use tokenize or mask)", p.Name, r.ID, r.Action)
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
