package workloadauthextension

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/extension"
)

var typeStr = component.MustNewType("workloadauth")

// NewFactory returns the workloadauth extension factory.
func NewFactory() extension.Factory {
	return extension.NewFactory(typeStr, func() component.Config {
		return &Config{PreviousCertWindow: 15 * time.Minute}
	}, create, component.StabilityLevelDevelopment)
}

func create(_ context.Context, set extension.Settings, cfg component.Config) (extension.Extension, error) {
	return newAuth(cfg.(*Config), set.Logger)
}
