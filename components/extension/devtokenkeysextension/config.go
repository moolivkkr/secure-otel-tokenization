package devtokenkeysextension // import "github.com/moolivkkr/opentelemetry-custom/components/extension/devtokenkeysextension"

import (
	"errors"
	"fmt"
	"net"
	"net/url"
)

type Config struct {
	// AgentKeyset is the static agent keyset (reveal public keys + index keys) written by
	// `detokenizer keygen`. It holds no reveal private key.
	AgentKeyset string `mapstructure:"agent_keyset"`
	// RegistryEndpoint is the detokenizer's data key registration URL. Loopback only.
	RegistryEndpoint string `mapstructure:"registry_endpoint"`
}

func (c *Config) Validate() error {
	if c.AgentKeyset == "" {
		return errors.New("agent_keyset is required")
	}
	return checkLoopback(c.RegistryEndpoint)
}

// checkLoopback keeps this dev-only, unauthenticated channel on the local machine.
func checkLoopback(endpoint string) error {
	u, err := url.Parse(endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("registry_endpoint %q must be an http(s) URL", endpoint)
	}
	host := u.Hostname()
	if host == "localhost" {
		return nil
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return nil
	}
	return fmt.Errorf("registry_endpoint must be on loopback (dev only), got host %q", host)
}
