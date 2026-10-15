package devtokenkeysextension

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/extension/extensiontest"

	"github.com/moolivkkr/opentelemetry-custom/components/extension/devtokenkeysextension/internal/metadata"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

func TestLifecycleAndRegistration(t *testing.T) {
	agent, _, err := tokencrypto.GenerateKeysets([]string{"card"}, 1)
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), "agent.json")
	require.NoError(t, tokencrypto.WriteJSON(path, agent))

	var got tokencrypto.WrappedDEK
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		require.NoError(t, json.NewDecoder(r.Body).Decode(&got))
		w.WriteHeader(http.StatusCreated)
	}))
	defer srv.Close()

	cfg := &Config{AgentKeyset: path, RegistryEndpoint: srv.URL + "/v1/deks"}
	require.NoError(t, cfg.Validate())
	ext, err := NewFactory().Create(context.Background(), extensiontest.NewNopSettings(metadata.Type), cfg)
	require.NoError(t, err)
	require.NoError(t, ext.Start(context.Background(), componenttest.NewNopHost()))
	defer func() { require.NoError(t, ext.Shutdown(context.Background())) }()

	kp := ext.(tokencrypto.KeyProvider)
	k, err := kp.ClassKeys(context.Background(), "card")
	require.NoError(t, err)
	assert.Equal(t, 1, k.Version)
	_, err = kp.ClassKeys(context.Background(), "ssn")
	assert.Error(t, err)

	require.NoError(t, kp.RegisterDEK(context.Background(), tokencrypto.WrappedDEK{ID: "abc", Class: "card", Version: 1}))
	assert.Equal(t, "abc", got.ID)
}

func TestRegistryErrors(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "nope", http.StatusForbidden)
	}))
	defer srv.Close()
	d := &devKeys{cfg: &Config{RegistryEndpoint: srv.URL}, client: srv.Client()}
	assert.ErrorContains(t, d.RegisterDEK(context.Background(), tokencrypto.WrappedDEK{}), "403")
}

func TestStartFailsWithoutKeyset(t *testing.T) {
	ext, err := NewFactory().Create(context.Background(), extensiontest.NewNopSettings(metadata.Type),
		&Config{AgentKeyset: "/nonexistent.json", RegistryEndpoint: "http://127.0.0.1:1/x"})
	require.NoError(t, err)
	assert.Error(t, ext.Start(context.Background(), componenttest.NewNopHost()))
}

func TestValidateLoopbackOnly(t *testing.T) {
	for ep, ok := range map[string]bool{
		"http://127.0.0.1:8480/v1/deks": true,
		"http://localhost:8480/v1/deks": true,
		"http://[::1]:8480/v1/deks":     true,
		"http://10.0.0.5:8480/v1/deks":  false,
		"http://detok.example.com/x":    false,
		"ftp://127.0.0.1/x":             false,
		"":                              false,
	} {
		err := (&Config{AgentKeyset: "k", RegistryEndpoint: ep}).Validate()
		assert.Equal(t, ok, err == nil, "%s: %v", ep, err)
	}
	assert.Error(t, (&Config{RegistryEndpoint: "http://127.0.0.1/x"}).Validate(), "keyset required")
}
