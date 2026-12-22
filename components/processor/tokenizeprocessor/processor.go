package tokenizeprocessor // import "github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"

import (
	"context"
	"fmt"
	"slices"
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
	minNumber  int                        // shortest number a pack rule could match; 0 = none

	fields     *fieldRules // nil without field_rules
	fieldClass []int       // field rule index -> index into classAttrs; -1 for mask rules
	fieldAttrs []metric.MeasurementOption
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
	if t.fields, err = compileFieldRules(t.cfg); err != nil {
		return err
	}
	if t.fields != nil {
		for _, r := range t.fields.rules {
			if !r.mask && !slices.Contains(classes, r.class) {
				classes = append(classes, r.class)
			}
		}
	}
	producer := t.cfg.Producer
	if ps, ok := kp.(tokencrypto.ProducerSource); ok {
		producer = ps.Producer() // the verified identity wins over the configured label
	}
	t.sealer = tokencrypto.NewSealer(withoutIndex(kp, t.cfg.NoIndexClasses), producer, t.cfg.RotationInterval)
	t.sealer.MaxAge = t.cfg.MaxKeyAge
	t.sealer.Warn = func(msg, class string, err error) {
		t.logger.Warn(msg, zap.String("class", class), zap.Error(err))
	}
	// A name that no rule uses is a typo, and would leave its class with an index.
	for _, c := range t.cfg.NoIndexClasses {
		if !slices.Contains(classes, c) {
			return fmt.Errorf("no_index_classes: no rule tokenizes class %q", c)
		}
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
	var patterns []string
	for _, p := range packs {
		for _, r := range p.Rules {
			patterns = append(patterns, r.Regex)
		}
	}
	t.minNumber = pdatawalk.MinNumberLen(patterns...)

	idx := map[string]int{}
	classIndex := func(c string) int {
		i, ok := idx[c]
		if !ok {
			i = len(t.classAttrs)
			idx[c] = i
			t.classAttrs = append(t.classAttrs, metric.WithAttributeSet(attribute.NewSet(attribute.String("class", c))))
		}
		return i
	}
	ruleAttr := func(id string) metric.MeasurementOption {
		return metric.WithAttributeSet(attribute.NewSet(attribute.String("rule_id", id)))
	}
	actions, ids := t.eng.RuleActions(), t.eng.RuleIDs()
	for r, c := range t.eng.RuleClasses() {
		t.ruleAttrs = append(t.ruleAttrs, ruleAttr(ids[r]))
		if actions[r] != engine.ActionTokenize {
			t.ruleClass = append(t.ruleClass, -1)
			continue
		}
		t.ruleClass = append(t.ruleClass, classIndex(c))
	}
	if t.fields != nil {
		t.fields.link(t.sealer, ids)
		for _, r := range t.fields.rules {
			t.fieldAttrs = append(t.fieldAttrs, ruleAttr(r.id))
			c := -1
			if !r.mask {
				c = classIndex(r.class)
			}
			t.fieldClass = append(t.fieldClass, c)
		}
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

// processLogs handles one batch with its own Stats and records metrics: counts and classes only.
func (t *tokenizer) processLogs(ctx context.Context, ld plog.Logs) (plog.Logs, error) {
	start := time.Now()
	st := t.eng.NewStats()
	packs := pdatawalk.Walker{
		ResourceAttributes: t.cfg.ResourceAttributes,
		MinNumberLen:       t.minNumber,
		Fn:                 func(s string, scope engine.Scope) (string, bool) { return t.eng.Redact(s, scope, st) },
	}
	var fst fieldStats
	if t.fields == nil {
		packs.Logs(ld)
	} else {
		fst = t.fields.logs(ld, packs)
	}
	tb := t.telemetry
	tb.ProcessorTokenizeDuration.Record(ctx, float64(time.Since(start))/float64(time.Millisecond))
	tb.ProcessorTokenizeBytesScanned.Add(ctx, int64(st.BytesScanned))
	if n := int64(st.TokenizeErrors) + fst.failures; n > 0 {
		tb.ProcessorTokenizeFailures.Add(ctx, n)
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
	for i, n := range fst.tokens {
		if n > 0 {
			perClass[t.fieldClass[i]] += n
		}
	}
	for i, n := range fst.masked {
		if n > 0 {
			tb.ProcessorTokenizeMasked.Add(ctx, n, t.fieldAttrs[i])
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
	return ld, nil
}

// noIndexKeys withholds the index key of some classes from the sealer, so their tokens have none.
type noIndexKeys struct {
	tokencrypto.KeyProvider
	classes []string
}

func withoutIndex(kp tokencrypto.KeyProvider, classes []string) tokencrypto.KeyProvider {
	if len(classes) == 0 {
		return kp
	}
	return noIndexKeys{kp, classes}
}

func (n noIndexKeys) ClassKeys(ctx context.Context, class string) (*tokencrypto.ClassKeys, error) {
	k, err := n.KeyProvider.ClassKeys(ctx, class)
	if err != nil || !slices.Contains(n.classes, class) {
		return k, err
	}
	c := *k // the provider may share its copy
	c.IndexKey = nil
	return &c, nil
}
