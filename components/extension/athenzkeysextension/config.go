package athenzkeysextension // import "github.com/moolivkkr/opentelemetry-custom/components/extension/athenzkeysextension"

import (
	"errors"
	"fmt"
	"net/url"
	"time"

	"github.com/vertix/identity-platform/identity/athenz"
)

// Config holds file paths and URLs only; no secrets (NFR-SEC-01). The workload key file lives on a
// memory-backed volume written by the identity agent (TPM-backed on real hosts).
type Config struct {
	// CertFile and KeyFile: the Athenz workload certificate (full chain) and key written by the
	// identity agent, e.g. /run/identity/cert.pem and /run/identity/key.pem. Reloaded on change.
	CertFile string `mapstructure:"cert_file"`
	KeyFile  string `mapstructure:"key_file"`
	// ZTSURL is the ZTS API base, e.g. https://zts.dev.vertix.internal/zts/v1.
	ZTSURL string `mapstructure:"zts_url"`
	// ZTSCAFile verifies the ZTS server certificate.
	ZTSCAFile string `mapstructure:"zts_ca_file"`
	// Tenant is the Athenz domain (tenant slug); Role is the role the token is requested for.
	Tenant string `mapstructure:"tenant"`
	Role   string `mapstructure:"role"`
	// Endpoint is the detokenizer base URL (https); CAFile verifies its server certificate.
	Endpoint string `mapstructure:"endpoint"`
	CAFile   string `mapstructure:"ca_file"`
	// Timeout per HTTP request.
	Timeout time.Duration `mapstructure:"timeout"`
}

func (c *Config) Validate() error {
	var errs []error
	for name, v := range map[string]string{"cert_file": c.CertFile, "key_file": c.KeyFile, "zts_url": c.ZTSURL,
		"zts_ca_file": c.ZTSCAFile, "tenant": c.Tenant, "endpoint": c.Endpoint, "ca_file": c.CAFile} {
		if v == "" {
			errs = append(errs, fmt.Errorf("%s is required", name))
		}
	}
	for name, v := range map[string]string{"zts_url": c.ZTSURL, "endpoint": c.Endpoint} {
		if u, err := url.Parse(v); v != "" && (err != nil || u.Scheme != "https" || u.Host == "") {
			errs = append(errs, fmt.Errorf("%s must be an https URL", name))
		}
	}
	if c.Tenant != "" {
		if _, err := athenz.RoleScope(c.Tenant, c.Role); err != nil {
			errs = append(errs, fmt.Errorf("tenant/role: %w", err))
		}
	}
	if c.Timeout <= 0 {
		errs = append(errs, errors.New("timeout must be positive"))
	}
	return errors.Join(errs...)
}
