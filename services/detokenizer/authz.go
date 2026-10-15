package main

import (
	"fmt"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"
)

// Authorizer decides whether principal may perform action on a data class. Dev: a static
// policy file. Later: Athenz policy (role cyber-analyst, action reveal, resource pii.<class>).
type Authorizer interface {
	Allowed(principal, action, class string) bool
}

// Policy is the dev authorizer: groups of principals and grants to groups.
type Policy struct {
	Groups map[string][]string `yaml:"groups"`
	Grants []Grant             `yaml:"grants"`
}

type Grant struct {
	Group   string   `yaml:"group"`
	Action  string   `yaml:"action"`
	Classes []string `yaml:"classes"` // "*" = every class
}

// DefaultGrants: the cyber analyst group may reveal every class (D-002 draft).
var DefaultGrants = []Grant{{Group: "cyber-analyst", Action: "reveal", Classes: []string{"*"}}}

func LoadPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	if err := yaml.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("policy: %w", err)
	}
	if p.Grants == nil {
		p.Grants = DefaultGrants
	}
	return &p, nil
}

func (p *Policy) Allowed(principal, action, class string) bool {
	if principal == "" {
		return false
	}
	for _, g := range p.Grants {
		if g.Action != action || !slices.Contains(p.Groups[g.Group], principal) {
			continue
		}
		if slices.Contains(g.Classes, "*") || slices.Contains(g.Classes, class) {
			return true
		}
	}
	return false
}
