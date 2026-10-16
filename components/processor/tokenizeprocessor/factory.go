//go:generate go tool mdatagen metadata.yaml

package tokenizeprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"

import (
	"context"
	"os"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/collector/processor/processorhelper"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor/internal/metadata"
)

var processorCapabilities = consumer.Capabilities{MutatesData: true}

// NewFactory returns the tokenize processor factory.
func NewFactory() processor.Factory {
	return processor.NewFactory(
		metadata.Type,
		createDefaultConfig,
		// Logs only, by requirement: placing tokenize in a traces or metrics pipeline is a
		// configuration error the collector reports at startup.
		processor.WithLogs(createLogs, metadata.LogsStability),
	)
}

func createDefaultConfig() component.Config {
	host, _ := os.Hostname()
	return &Config{IncludePIIPack: true, IncludeCredentialsPack: true, ResourceAttributes: true, RotationInterval: 4 * time.Hour, MaxKeyAge: 24 * time.Hour, Producer: host}
}

func createLogs(ctx context.Context, set processor.Settings, cfg component.Config, next consumer.Logs) (processor.Logs, error) {
	t, err := newTokenizer(set, cfg.(*Config))
	if err != nil {
		return nil, err
	}
	return processorhelper.NewLogs(ctx, set, cfg, next, t.processLogs,
		processorhelper.WithCapabilities(processorCapabilities), processorhelper.WithStart(t.start), processorhelper.WithShutdown(t.shutdown))
}
