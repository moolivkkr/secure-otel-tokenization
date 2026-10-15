package patternengine

import (
	"bytes"
	"fmt"

	"go.yaml.in/yaml/v3"
)

// RulePack is a versioned set of rules (FR-REDACT-02) and allow-list entries (FR-REDACT-03).
type RulePack struct {
	Name    string      `yaml:"name"`
	Version string      `yaml:"version"`
	Rules   []RuleSpec  `yaml:"rules"`
	Allow   []AllowSpec `yaml:"allow"`
}

// RuleSpec is one detection rule. If Regex has a capture group named "secret", only that group is
// redacted (e.g. the value in "password=..."); otherwise the whole match is.
type RuleSpec struct {
	ID          string   `yaml:"id"`
	Description string   `yaml:"description"`
	Regex       string   `yaml:"regex"`
	Validator   string   `yaml:"validator"`   // luhn | card | iban | us_ssn | entropy
	MinEntropy  float64  `yaml:"min_entropy"` // bits per byte, with validator: entropy
	Action      string   `yaml:"action"`      // mask (default) | hash | tokenize
	Replacement string   `yaml:"replacement"` // mask text; default "[REDACTED:<id>]"
	Scope       []string `yaml:"scope"`       // default: all scopes
	Class       string   `yaml:"class"`       // data class for tokenize keys; default: the id
}

// AllowSpec exempts matched text from redaction: an exact Literal, or a Regex that must match the
// whole matched text.
type AllowSpec struct {
	Literal string `yaml:"literal"`
	Regex   string `yaml:"regex"`
}

// ParseRulePack decodes one YAML rule pack, rejecting unknown fields so a typo cannot silently
// disable a rule.
func ParseRulePack(data []byte) (*RulePack, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p RulePack
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("parse rule pack: %w", err)
	}
	if p.Name == "" || p.Version == "" {
		return nil, fmt.Errorf("rule pack needs name and version")
	}
	return &p, nil
}
