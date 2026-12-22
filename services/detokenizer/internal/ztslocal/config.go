package ztslocal

import (
	"bytes"
	"fmt"
	"os"
	"regexp"

	"github.com/vertix/identity-platform/identity/athenz"
	"github.com/vertix/identity-platform/identity/attestor/instance"
	"github.com/vertix/identity-platform/identity/principal"
	"go.yaml.in/yaml/v3"

	"github.com/moolivkkr/opentelemetry-custom/services/detokenizer/internal/useridentity"
)

// Config says who exists and which Athenz roles they hold (cmd/ztslocal/example.yaml).
type Config struct {
	BaseDomain string                  `yaml:"base_domain"` // default vertix.internal
	Namespace  string                  `yaml:"namespace"`   // SPIFFE namespace, default dev
	Tenants    map[string]TenantConfig `yaml:"tenants"`
}

// TenantConfig lists a tenant's identities. Every user and device gets a long-term certificate; any
// device may run any of the services.
type TenantConfig struct {
	Users    map[string][]string `yaml:"users"`    // name -> roles
	Services map[string][]string `yaml:"services"` // name -> roles
	Devices  []string            `yaml:"devices"`  // machine names
}

var namespaceRe = regexp.MustCompile(`^[a-z0-9-]{1,63}$`)

// LoadConfig reads and checks a configuration file.
func LoadConfig(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	d := yaml.NewDecoder(bytes.NewReader(data))
	d.KnownFields(true)
	if err := d.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if err := c.check(); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return &c, nil
}

func (c *Config) check() error {
	if c.BaseDomain == "" {
		c.BaseDomain = "vertix.internal"
	}
	if c.Namespace == "" {
		c.Namespace = "dev"
	}
	if !namespaceRe.MatchString(c.Namespace) {
		return fmt.Errorf("invalid namespace %q", c.Namespace)
	}
	if len(c.Tenants) == 0 {
		return fmt.Errorf("no tenants")
	}
	for tenant, t := range c.Tenants {
		if !principal.ValidTenant(tenant) {
			return fmt.Errorf("invalid tenant %q", tenant)
		}
		if _, err := principal.ParseSPIFFEID("spiffe://" + principal.TrustDomainFor(tenant, c.BaseDomain) + "/x"); err != nil {
			return fmt.Errorf("base_domain: %w", err)
		}
		for user, roles := range t.Users {
			if !useridentity.ValidName(user) {
				return fmt.Errorf("tenant %s: invalid user %q", tenant, user)
			}
			if err := checkRoles(tenant, roles); err != nil {
				return err
			}
		}
		for service, roles := range t.Services {
			if !instance.ValidLabel(service) {
				return fmt.Errorf("tenant %s: invalid service %q", tenant, service)
			}
			if err := checkRoles(tenant, roles); err != nil {
				return err
			}
		}
		for _, d := range t.Devices {
			if !instance.ValidLabel(d) {
				return fmt.Errorf("tenant %s: invalid device %q", tenant, d)
			}
		}
	}
	return nil
}

func checkRoles(tenant string, roles []string) error {
	for _, r := range roles {
		if _, err := athenz.RoleScope(tenant, r); err != nil {
			return err
		}
	}
	return nil
}
