// Package pdatawalk visits every string a pattern rule may apply to in logs, traces and metrics,
// and writes back the replacements. It is shared by the patternredact and tokenize processors.
//
// Visited: string leaves (recursing into maps and slices) of resource (optional), scope, log
// record, span, span event, link and datapoint attributes; log bodies; span names; span status
// messages; span event names. Integers and integral doubles are visited as decimal strings when
// Walker.MinNumberLen is set. Attribute keys, booleans, bytes and other doubles are left as is.
package pdatawalk // import "github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"

import (
	"math"
	"strconv"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"

	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
)

// Func rewrites one string found in scope; changed reports whether out differs from s.
type Func func(s string, scope engine.Scope) (out string, changed bool)

// Walker applies a Func across telemetry.
type Walker struct {
	Fn                 Func
	ResourceAttributes bool
	// MinNumberLen turns on numbers: integers, and doubles that are integral and within the range
	// where every integer is exact (2^53), whose decimal form has at least this many characters
	// (sign included) go through Fn. They become strings only if Fn changes them. Shorter numbers
	// cost one comparison. 0 leaves all numbers alone. See the MinNumberLen function.
	MinNumberLen int
}

func (w Walker) str(s string, scope engine.Scope, set func(string)) {
	if out, changed := w.Fn(s, scope); changed {
		set(out)
	}
}

func (w Walker) value(v pcommon.Value, scope engine.Scope) {
	switch v.Type() {
	case pcommon.ValueTypeStr:
		w.str(v.Str(), scope, v.SetStr)
	case pcommon.ValueTypeInt:
		if w.MinNumberLen > 0 {
			w.number(v.Int(), v, scope)
		}
	case pcommon.ValueTypeDouble:
		if w.MinNumberLen > 0 {
			if f := v.Double(); math.Abs(f) <= 1<<53 && f == math.Trunc(f) {
				w.number(int64(f), v, scope)
			}
		}
	case pcommon.ValueTypeMap:
		w.attrs(v.Map(), scope)
	case pcommon.ValueTypeSlice:
		sl := v.Slice()
		for i := 0; i < sl.Len(); i++ {
			w.value(sl.At(i), scope)
		}
	}
}

func (w Walker) number(n int64, v pcommon.Value, scope engine.Scope) {
	abs, digits := uint64(n), w.MinNumberLen
	if n < 0 {
		abs, digits = -abs, digits-1
	}
	if digits > len(pow10) || digits > 1 && abs < pow10[digits-1] {
		return
	}
	w.str(strconv.FormatInt(n, 10), scope, v.SetStr)
}

// pow10[i] is 10^i, the smallest number with i+1 digits.
var pow10 = func() (p [20]uint64) {
	p[0] = 1
	for i := 1; i < len(p); i++ {
		p[i] = 10 * p[i-1]
	}
	return p
}()

// Attributes applies Fn to one attribute map, with the attributes scope.
func (w Walker) Attributes(m pcommon.Map) { w.attrs(m, engine.ScopeAttributes) }

// LogRecord applies Fn to one record's attributes and body.
func (w Walker) LogRecord(lr plog.LogRecord) {
	w.attrs(lr.Attributes(), engine.ScopeAttributes)
	w.value(lr.Body(), engine.ScopeLogBody)
}

func (w Walker) attrs(m pcommon.Map, scope engine.Scope) {
	for _, v := range m.All() {
		w.value(v, scope)
	}
}

func (w Walker) resource(res pcommon.Resource) {
	if w.ResourceAttributes {
		w.attrs(res.Attributes(), engine.ScopeAttributes)
	}
}

func (w Walker) Logs(ld plog.Logs) {
	for _, rl := range ld.ResourceLogs().All() {
		w.resource(rl.Resource())
		for _, sl := range rl.ScopeLogs().All() {
			w.attrs(sl.Scope().Attributes(), engine.ScopeAttributes)
			for _, lr := range sl.LogRecords().All() {
				w.LogRecord(lr)
			}
		}
	}
}

func (w Walker) Traces(td ptrace.Traces) {
	for _, rs := range td.ResourceSpans().All() {
		w.resource(rs.Resource())
		for _, ss := range rs.ScopeSpans().All() {
			w.attrs(ss.Scope().Attributes(), engine.ScopeAttributes)
			for _, sp := range ss.Spans().All() {
				w.str(sp.Name(), engine.ScopeSpanName, sp.SetName)
				w.attrs(sp.Attributes(), engine.ScopeAttributes)
				// Status messages often carry error text with credentials in it.
				w.str(sp.Status().Message(), engine.ScopeAttributes, sp.Status().SetMessage)
				for _, ev := range sp.Events().All() {
					w.str(ev.Name(), engine.ScopeSpanEvents, ev.SetName)
					w.attrs(ev.Attributes(), engine.ScopeSpanEvents)
				}
				for _, ln := range sp.Links().All() {
					w.attrs(ln.Attributes(), engine.ScopeAttributes)
				}
			}
		}
	}
}

func (w Walker) Metrics(md pmetric.Metrics) {
	for _, rm := range md.ResourceMetrics().All() {
		w.resource(rm.Resource())
		for _, sm := range rm.ScopeMetrics().All() {
			w.attrs(sm.Scope().Attributes(), engine.ScopeAttributes)
			for _, m := range sm.Metrics().All() {
				w.metric(m)
			}
		}
	}
}

func (w Walker) metric(m pmetric.Metric) {
	switch m.Type() {
	case pmetric.MetricTypeGauge:
		for _, dp := range m.Gauge().DataPoints().All() {
			w.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeSum:
		for _, dp := range m.Sum().DataPoints().All() {
			w.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeHistogram:
		for _, dp := range m.Histogram().DataPoints().All() {
			w.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeExponentialHistogram:
		for _, dp := range m.ExponentialHistogram().DataPoints().All() {
			w.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	case pmetric.MetricTypeSummary:
		for _, dp := range m.Summary().DataPoints().All() {
			w.attrs(dp.Attributes(), engine.ScopeAttributes)
		}
	}
}
