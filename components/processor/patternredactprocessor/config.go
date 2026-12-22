package patternredactprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor"

import (
	"errors"
	"fmt"
	"os"

	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
	"github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"
)

// Config holds no secrets (NFR-SEC-01): rule packs are patterns, and the hash key and tokenizer
// are supplied at runtime, never from configuration.
type Config struct {
	// RulePacks are paths to YAML rule pack files, loaded in order.
	RulePacks []string `mapstructure:"rule_packs"`
	// IncludeDefaultPack adds the embedded default credentials + PII pack. Default true.
	IncludeDefaultPack bool `mapstructure:"include_default_pack"`
	// ResourceAttributes also scans resource attribute values. Default true.
	ResourceAttributes bool `mapstructure:"resource_attributes"`
	// MaxRules and MaxPatternLength bound what a rule pack can make the collector compile.
	MaxRules         int `mapstructure:"max_rules"`
	MaxPatternLength int `mapstructure:"max_pattern_length"`
}

func (c *Config) Validate() error {
	if !c.IncludeDefaultPack && len(c.RulePacks) == 0 {
		return errors.New("no rules: set rule_packs or include_default_pack")
	}
	if c.MaxRules < 0 || c.MaxPatternLength < 0 {
		return errors.New("max_rules and max_pattern_length must not be negative")
	}
	_, _, err := c.compile(engine.Options{})
	return err
}

// compile returns the engine and the shortest number any rule could match (Walker.MinNumberLen).
func (c *Config) compile(opts engine.Options) (*engine.Engine, int, error) {
	var packs []*engine.RulePack
	if c.IncludeDefaultPack {
		p, err := engine.ParseRulePack(rulepacks.Default)
		if err != nil {
			return nil, 0, fmt.Errorf("default rule pack: %w", err)
		}
		packs = append(packs, p)
	}
	for _, path := range c.RulePacks {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, 0, fmt.Errorf("rule pack: %w", err)
		}
		p, err := engine.ParseRulePack(data)
		if err != nil {
			return nil, 0, fmt.Errorf("rule pack %s: %w", path, err)
		}
		packs = append(packs, p)
	}
	opts.MaxRules, opts.MaxPatternLen = c.MaxRules, c.MaxPatternLength
	eng, err := engine.Compile(packs, opts)
	if err != nil {
		return nil, 0, err
	}
	var patterns []string
	for _, p := range packs {
		for _, r := range p.Rules {
			patterns = append(patterns, r.Regex)
		}
	}
	return eng, pdatawalk.MinNumberLen(patterns...), nil
}
