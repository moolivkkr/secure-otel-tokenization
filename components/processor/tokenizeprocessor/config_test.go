package tokenizeprocessor

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor/internal/metadata"
)

func TestLoadConfig(t *testing.T) {
	cm, err := confmaptest.LoadConf(filepath.Join("testdata", "config.yaml"))
	require.NoError(t, err)
	def := createDefaultConfig().(*Config)
	cases := []struct {
		name    string
		check   func(t *testing.T, c *Config)
		wantErr string
	}{
		{name: "", check: func(t *testing.T, c *Config) {
			assert.Equal(t, component.MustNewID("devtokenkeys"), c.KeyProvider)
			assert.Equal(t, 4*time.Hour, c.RotationInterval)
			assert.Equal(t, 24*time.Hour, c.MaxKeyAge)
			assert.True(t, c.IncludePIIPack)
			assert.True(t, c.IncludeCredentialsPack)
			assert.Equal(t, def.Producer, c.Producer)
		}},
		{name: "custom", check: func(t *testing.T, c *Config) {
			assert.Equal(t, component.MustNewIDWithName("devtokenkeys", "a"), c.KeyProvider)
			assert.Equal(t, 30*time.Minute, c.RotationInterval)
			assert.Equal(t, 2*time.Hour, c.MaxKeyAge)
			assert.False(t, c.IncludePIIPack)
			assert.Equal(t, "host-1", c.Producer)
			_, classes, err := c.loadPacks()
			require.NoError(t, err)
			assert.Equal(t, []string{"employee"}, classes)
		}},
		{name: "nokey", wantErr: "key_provider is required"},
		{name: "fastrotate", wantErr: "rotation_interval"},
		{name: "shortmaxage", wantErr: "max_key_age"},
		{name: "maskrule", check: func(t *testing.T, c *Config) {
			packs, classes, err := c.loadPacks()
			require.NoError(t, err)
			assert.Len(t, packs, 3, "pii + credentials + custom")
			assert.Equal(t, []string{"card", "ssn", "email", "iban", "phone"}, classes, "mask rules need no keys")
		}},
		{name: "hashrule", wantErr: `action "hash" not supported`},
		{name: "nocreds", check: func(t *testing.T, c *Config) {
			assert.False(t, c.IncludeCredentialsPack)
			packs, _, err := c.loadPacks()
			require.NoError(t, err)
			assert.Len(t, packs, 1)
		}},
		{name: "norules", wantErr: "no rules"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			cfg := createDefaultConfig()
			sub, err := cm.Sub(component.NewIDWithName(metadata.Type, c.name).String())
			require.NoError(t, err)
			require.NoError(t, sub.Unmarshal(cfg))
			err = confmap.Validate(cfg)
			if c.wantErr != "" {
				assert.ErrorContains(t, err, c.wantErr)
				return
			}
			require.NoError(t, err)
			c.check(t, cfg.(*Config))
		})
	}
}
