package patternredactprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor"

import (
	"context"
	"time"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor/internal/engine"
	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor/internal/metadata"
)

type redactor struct {
	eng       *engine.Engine
	resource  bool
	telemetry *metadata.TelemetryBuilder
	ruleAttrs []metric.MeasurementOption // per rule index: rule_id attribute set
}

func newRedactor(set processor.Settings, cfg *Config) (*redactor, error) {
	eng, err := cfg.compile(engine.Options{})
	if err != nil {
		return nil, err
	}
	tb, err := metadata.NewTelemetryBuilder(set.TelemetrySettings)
	if err != nil {
		return nil, err
	}
	r := &redactor{eng: eng, resource: cfg.ResourceAttributes, telemetry: tb}
	for _, id := range eng.RuleIDs() {
		r.ruleAttrs = append(r.ruleAttrs, metric.WithAttributeSet(attribute.NewSet(attribute.String("rule_id", id))))
	}
	return r, nil
}

func (r *redactor) shutdown(context.Context) error {
	r.telemetry.Shutdown()
	return nil
}

// batch carries one batch's stats; one per call keeps processing lock-free.
type batch struct {
	r     *redactor
	stats *engine.Stats
	start time.Time
}

func (r *redactor) begin() *batch {
	return &batch{r: r, stats: r.eng.NewStats(), start: time.Now()}
}

// end records metrics. Only counts and rule ids are recorded, never matched values (FR-REDACT-04).
func (b *batch) end(ctx context.Context) {
	tb := b.r.telemetry
	tb.ProcessorPatternredactDuration.Record(ctx, float64(time.Since(b.start))/float64(time.Millisecond))
	tb.ProcessorPatternredactBytesScanned.Add(ctx, int64(b.stats.BytesScanned))
	for i, n := range b.stats.Matches {
		if n > 0 {
			tb.ProcessorPatternredactMatches.Add(ctx, int64(n), b.r.ruleAttrs[i])
		}
	}
}

func (b *batch) str(s string, scope engine.Scope) (string, bool) {
	return b.r.eng.Redact(s, scope, b.stats)
}

// value redacts string leaves of v, recursing into maps and slices. Non-string scalars are left
// as is: rules describe text.
func (b *batch) value(v pcommon.Value, scope engine.Scope) {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		if out, changed := b.str(v.Str(), scope); changed {
			v.SetStr(out)
		}
	case pcommon.ValueTypeMap:
		b.attrs(v.Map(), scope)
	case pcommon.ValueTypeSlice:
		sl := v.Slice()
		for i := 0; i < sl.Len(); i++ {
			b.value(sl.At(i), scope)
		}
	}
}

func (b *batch) attrs(m pcommon.Map, scope engine.Scope) {
	for _, v := range m.All() {
		b.value(v, scope)
	}
}

func (b *batch) resource(res pcommon.Resource) {
	if b.r.resource {
		b.attrs(res.Attributes(), engine.ScopeAttributes)
	}
}

func (r *redactor) processLogs(ctx context.Context, ld plog.Logs) (plog.Logs, error) {
	b := r.begin()
	for _, rl := range ld.ResourceLogs().All() {
		b.resource(rl.Resource())
		for _, sl := range rl.ScopeLogs().All() {
			b.attrs(sl.Scope().Attributes(), engine.ScopeAttributes)
			for _, lr := range sl.LogRecords().All() {
				b.attrs(lr.Attributes(), engine.ScopeAttributes)
				b.value(lr.Body(), engine.ScopeLogBody)
			}
		}
	}
	b.end(ctx)
	return ld, nil
}

func (r *redactor) processTraces(ctx context.Context, td ptrace.Traces) (ptrace.Traces, error) {
	b := r.begin()
	for _, rs := range td.ResourceSpans().All() {
		b.resource(rs.Resource())
		for _, ss := range rs.ScopeSpans().All() {
			b.attrs(ss.Scope().Attributes(), engine.ScopeAttributes)
			for _, sp := range ss.Spans().All() {
				if out, changed := b.str(sp.Name(), engine.ScopeSpanName); changed {
					sp.SetName(out)
				}
				b.attrs(sp.Attributes(), engine.ScopeAttributes)
				// Status messages often carry error text with credentials in it.
				if out, changed := b.str(sp.Status().Message(), engine.ScopeAttributes); changed {
					sp.Status().SetMessage(out)
				}
				for _, ev := range sp.Events().All() {
					if out, changed := b.str(ev.Name(), engine.ScopeSpanEvents); changed {
						ev.SetName(out)
					}
					b.attrs(ev.Attributes(), engine.ScopeSpanEvents)
				}
				for _, ln := range sp.Links().All() {
					b.attrs(ln.Attributes(), engine.ScopeAttributes)
				}
			}
		}
	}
	b.end(ctx)
	return td, nil
}

func (r *redactor) processMetrics(ctx context.Context, md pmetric.Metrics) (pmetric.Metrics, error) {
	b := r.begin()
	for _, rm := range md.ResourceMetrics().All() {
		b.resource(rm.Resource())
		for _, sm := range rm.ScopeMetrics().All() {
			b.attrs(sm.Scope().Attributes(), engine.ScopeAttributes)
			for _, m := range sm.Metrics().All() {
				b.metric(m)
			}
		}
	}
	b.end(ctx)
	return md, nil
}

func (b *batch) metric(m pmetric.Metric) {
	switch m.Type() {
	case pmetric.MetricTypeGauge:
		for _, dp := range m.Gauge().DataPoints().All() {
			b.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeSum:
		for _, dp := range m.Sum().DataPoints().All() {
			b.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeHistogram:
		for _, dp := range m.Histogram().DataPoints().All() {
			b.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeExponentialHistogram:
		for _, dp := range m.ExponentialHistogram().DataPoints().All() {
			b.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeSummary:
		for _, dp := range m.Summary().DataPoints().All() {
			b.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	}
}
