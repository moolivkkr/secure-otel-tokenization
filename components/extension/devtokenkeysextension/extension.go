//go:generate go tool mdatagen metadata.yaml

package devtokenkeysextension // import "github.com/moolivkkr/opentelemetry-custom/components/extension/devtokenkeysextension"

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
	"go.uber.org/zap"

	"github.com/moolivkkr/opentelemetry-custom/components/extension/devtokenkeysextension/internal/metadata"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

// NewFactory returns the devtokenkeys extension factory.
func NewFactory() extension.Factory {
	return extension.NewFactory(metadata.Type, func() component.Config { return &Config{} },
		create, metadata.ExtensionStability)
}

func create(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	return &devKeys{cfg: cfg.(*Config), logger: set.Logger, client: &http.Client{Timeout: 5 * time.Second}}, nil
}

type devKeys struct {
	cfg    *Config
	logger *zap.Logger
	client *http.Client
	keys   map[string]*tokencrypto.ClassKeys
}

var _ tokencrypto.KeyProvider = (*devKeys)(nil)

func (d *devKeys) Start(context.Context, component.Host) error {
	keys, err := tokencrypto.LoadAgentKeys(d.cfg.AgentKeyset)
	if err != nil {
		return err
	}
	d.keys = keys
	d.logger.Warn("DEV ONLY: tokenize keys loaded from a static keyset file; not for production (NFR-SEC-01)",
		zap.Int("classes", len(keys)))
	return nil
}

func (*devKeys) Shutdown(context.Context) error { return nil }

func (d *devKeys) ClassKeys(_ context.Context, class string) (*tokencrypto.ClassKeys, error) {
	k, ok := d.keys[class]
	if !ok {
		return nil, fmt.Errorf("no keys for class %q", class)
	}
	return k, nil
}

func (d *devKeys) RegisterDEK(ctx context.Context, w tokencrypto.WrappedDEK) error {
	body, err := json.Marshal(w)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, d.cfg.RegistryEndpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := d.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusCreated && resp.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return errors.New("registry: " + resp.Status + ": " + string(msg))
	}
	return nil
}
