package main

import (
	"bytes"
	"fmt"
	"os"
	"slices"

	"go.yaml.in/yaml/v3"
)

// Policy holds groups of principals and grants to groups. In dev mode it authorizes everyone. In
// athenz mode it is the tenant's policy.yaml: the grants of end users named by a delegate, and the
// per-class grants of direct callers, whose Athenz roles are then the group names.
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

// LoadTenantPolicy reads a tenant's policy.yaml. It is stricter than LoadPolicy: unknown fields,
// unknown actions and missing grants are errors, because a typo must not fall back to
// DefaultGrants (every class).
func LoadTenantPolicy(path string) (*Policy, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var p Policy
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&p); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if p.Grants == nil {
		return nil, fmt.Errorf("%s: no grants section", path)
	}
	for i, g := range p.Grants {
		if g.Group == "" || len(g.Classes) == 0 || !slices.Contains([]string{ActionReveal, ActionSearch, ActionDelegate}, g.Action) {
			return nil, fmt.Errorf("%s: grant %d needs a group, classes and an action of reveal, search or delegate", path, i+1)
		}
	}
	return &p, nil
}

// Knows reports whether user is in any group.
func (p *Policy) Knows(user string) bool {
	for _, members := range p.Groups {
		if user != "" && slices.Contains(members, user) {
			return true
		}
	}
	return false
}

// RolesAllowed is Allowed for a caller identified by group names instead of group membership.
func (p *Policy) RolesAllowed(roles []string, action, class string) bool {
	return p.granted(func(group string) bool { return slices.Contains(roles, group) }, action, class)
}

// Allowed implements Authorizer for dev mode: the dev principal must be in a group granted the
// action on the class.
func (p *Policy) Allowed(c *Caller, action, class string) bool {
	principal := c.Principal
	if principal == "" {
		return false
	}
	return p.granted(func(group string) bool { return slices.Contains(p.Groups[group], principal) }, action, class)
}

// anyClass asks granted whether the action is granted on at least one class.
const anyClass = ""

func (p *Policy) granted(member func(group string) bool, action, class string) bool {
	for _, g := range p.Grants {
		if g.Action != action || !member(g.Group) {
			continue
		}
		if class == anyClass || slices.Contains(g.Classes, "*") || slices.Contains(g.Classes, class) {
			return true
		}
	}
	return false
}
