package patternredactprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor"

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor/internal/metadata"
	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

type redactor struct {
	eng       *engine.Engine
	resource  bool
	minNumber int // shortest number a rule could match; numbers can be card numbers too
	telemetry *metadata.TelemetryBuilder
	ruleAttrs []metric.MeasurementOption // per rule index: rule_id attribute set
}

func newRedactor(set processor.Settings, cfg *Config) (*redactor, error) {
	// Existing tokens (from the tokenize processor) are protected so they are never masked.
	eng, minNumber, err := cfg.compile(engine.Options{Protect: tokencrypto.TokenRegexp})
	if err != nil {
		return nil, err
	}
	tb, err := metadata.NewTelemetryBuilder(set.TelemetrySettings)
	if err != nil {
		return nil, err
	}
	r := &redactor{eng: eng, resource: cfg.ResourceAttributes, minNumber: minNumber, telemetry: tb}
	for _, id := range eng.RuleIDs() {
		r.ruleAttrs = append(r.ruleAttrs, metric.WithAttributeSet(attribute.NewSet(attribute.String("rule_id", id))))
	}
	return r, nil
}

func (r *redactor) shutdown(context.Context) error {
	r.telemetry.Shutdown()
	return nil
}

// run walks one batch with its own Stats (lock-free) and records metrics. Only counts and rule
// ids are recorded, never matched values (FR-REDACT-04).
func (r *redactor) run(ctx context.Context, walk func(pdatawalk.Walker)) {
	start := time.Now()
	st := r.eng.NewStats()
	walk(pdatawalk.Walker{
		ResourceAttributes: r.resource,
		MinNumberLen:       r.minNumber,
		Fn:                 func(s string, scope engine.Scope) (string, bool) { return r.eng.Redact(s, scope, st) },
	})
	tb := r.telemetry
	tb.ProcessorPatternredactDuration.Record(ctx, float64(time.Since(start))/float64(time.Millisecond))
	tb.ProcessorPatternredactBytesScanned.Add(ctx, int64(st.BytesScanned))
	for i, n := range st.Matches {
		if n > 0 {
			tb.ProcessorPatternredactMatches.Add(ctx, int64(n), r.ruleAttrs[i])
		}
	}
}

func (r *redactor) processLogs(ctx context.Context, ld plog.Logs) (plog.Logs, error) {
	r.run(ctx, func(w pdatawalk.Walker) { w.Logs(ld) })
	return ld, nil
}

func (r *redactor) processTraces(ctx context.Context, td ptrace.Traces) (ptrace.Traces, error) {
	r.run(ctx, func(w pdatawalk.Walker) { w.Traces(td) })
	return td, nil
}

func (r *redactor) processMetrics(ctx context.Context, md pmetric.Metrics) (pmetric.Metrics, error) {
	r.run(ctx, func(w pdatawalk.Walker) { w.Metrics(md) })
	return md, nil
}
