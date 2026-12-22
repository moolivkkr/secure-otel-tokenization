package tokenizeprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"

import (
	"context"
	"fmt"
	"time"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"
	"go.uber.org/zap"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor/internal/metadata"
	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

type tokenizer struct {
	cfg       *Config
	logger    *zap.Logger
	telemetry *metadata.TelemetryBuilder

	// Set in start: the key provider is an extension, only reachable through the host.
	eng        *engine.Engine
	sealer     *tokencrypto.Sealer
	ruleClass  []int                      // rule index -> index into classAttrs; -1 for mask rules
	classAttrs []metric.MeasurementOption // class attribute sets
	ruleAttrs  []metric.MeasurementOption // rule index -> rule_id attribute set (mask rules)
}

func newTokenizer(set processor.Settings, cfg *Config) (*tokenizer, error) {
	tb, err := metadata.NewTelemetryBuilder(set.TelemetrySettings)
	if err != nil {
		return nil, err
	}
	return &tokenizer{cfg: cfg, logger: set.Logger, telemetry: tb}, nil
}

func (t *tokenizer) start(ctx context.Context, host component.Host) error {
	ext, ok := host.GetExtensions()[t.cfg.KeyProvider]
	if !ok {
		return fmt.Errorf("key_provider %s: extension not found (is it listed under service.extensions?)", t.cfg.KeyProvider)
	}
	kp, ok := ext.(tokencrypto.KeyProvider)
	if !ok {
		return fmt.Errorf("key_provider %s is not a token key provider", t.cfg.KeyProvider)
	}
	packs, classes, err := t.cfg.loadPacks()
	if err != nil {
		return err
	}
	producer := t.cfg.Producer
	if ps, ok := kp.(tokencrypto.ProducerSource); ok {
		producer = ps.Producer() // the verified identity wins over the configured label
	}
	t.sealer = tokencrypto.NewSealer(kp, producer, t.cfg.RotationInterval)
	t.sealer.MaxAge = t.cfg.MaxKeyAge
	t.sealer.Warn = func(msg, class string, err error) {
		t.logger.Warn(msg, zap.String("class", class), zap.Error(err))
	}
	// Fail at startup, not by masking at runtime, when a class has no keys; and register every
	// class's first data key now, so no token is ever made with an unregistered key.
	if err := t.sealer.Prepare(ctx, classes); err != nil {
		return err
	}
	t.eng, err = engine.Compile(packs, engine.Options{
		Tokenizer:     t.sealer,
		Protect:       tokencrypto.TokenRegexp, // never re-tokenize an existing token
		MaxRules:      t.cfg.MaxRules,
		MaxPatternLen: t.cfg.MaxPatternLength,
	})
	if err != nil {
		return err
	}
	idx := map[string]int{}
	actions, ids := t.eng.RuleActions(), t.eng.RuleIDs()
	for r, c := range t.eng.RuleClasses() {
		t.ruleAttrs = append(t.ruleAttrs, metric.WithAttributeSet(attribute.NewSet(attribute.String("rule_id", ids[r]))))
		if actions[r] != engine.ActionTokenize {
			t.ruleClass = append(t.ruleClass, -1)
			continue
		}
		i, ok := idx[c]
		if !ok {
			i = len(t.classAttrs)
			idx[c] = i
			t.classAttrs = append(t.classAttrs, metric.WithAttributeSet(attribute.NewSet(attribute.String("class", c))))
		}
		t.ruleClass = append(t.ruleClass, i)
	}
	t.sealer.Start()
	return nil
}

func (t *tokenizer) shutdown(ctx context.Context) error {
	if t.sealer != nil {
		if err := t.sealer.Close(ctx); err != nil {
			t.logger.Error("data keys not registered at shutdown", zap.Error(err))
		}
	}
	t.telemetry.Shutdown()
	return nil
}

// run walks one batch with its own Stats and records metrics: counts and classes only.
func (t *tokenizer) run(ctx context.Context, walk func(pdatawalk.Walker)) {
	start := time.Now()
	st := t.eng.NewStats()
	walk(pdatawalk.Walker{
		ResourceAttributes: t.cfg.ResourceAttributes,
		Fn:                 func(s string, scope engine.Scope) (string, bool) { return t.eng.Redact(s, scope, st) },
	})
	tb := t.telemetry
	tb.ProcessorTokenizeDuration.Record(ctx, float64(time.Since(start))/float64(time.Millisecond))
	tb.ProcessorTokenizeBytesScanned.Add(ctx, int64(st.BytesScanned))
	if st.TokenizeErrors > 0 {
		tb.ProcessorTokenizeFailures.Add(ctx, int64(st.TokenizeErrors))
	}
	perClass := make([]int64, len(t.classAttrs))
	for i, n := range st.Matches {
		switch {
		case n == 0:
		case t.ruleClass[i] >= 0:
			perClass[t.ruleClass[i]] += int64(n)
		default:
			tb.ProcessorTokenizeMasked.Add(ctx, int64(n), t.ruleAttrs[i])
		}
	}
	for c, n := range perClass {
		if n > 0 {
			tb.ProcessorTokenizeTokens.Add(ctx, n, t.classAttrs[c])
		}
	}
	for i, n := range st.Suppressed {
		if n > 0 {
			tb.ProcessorTokenizeSuppressed.Add(ctx, int64(n), t.ruleAttrs[i])
		}
	}
}

func (t *tokenizer) processLogs(ctx context.Context, ld plog.Logs) (plog.Logs, error) {
	t.run(ctx, func(w pdatawalk.Walker) { w.Logs(ld) })
	return ld, nil
}
