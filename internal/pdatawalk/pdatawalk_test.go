package pdatawalk

import (
	"math"
	"testing"

	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"

	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
)

func TestMinNumberLen(t *testing.T) {
	for _, c := range []struct {
		patterns []string
		want     int
	}{
		{nil, 0},
		{[]string{`AKIA[0-9A-Z]{16}`, `\+[1-9][0-9]{7,14}\b`}, 0},
		{[]string{`\b(?:[0-9]{4}[ -]?){3}[0-9]{1,7}\b`}, 13},
		{[]string{`\b[0-8][0-9]{2}-[0-9]{2}-[0-9]{4}\b`}, 11}, // a bound, not a promise
		{[]string{`abc|\d{5,}`, `[A-Z]{2}\d+`}, 5},
		{[]string{`(?P<secret>\w+)`}, 1},
		{[]string{`x?.*4{3}`}, 3},
		{[]string{`user=(.+)`}, 0},
		{[]string{`(`}, 1},
	} {
		if got := MinNumberLen(c.patterns...); got != c.want {
			t.Errorf("%q: got %d, want %d", c.patterns, got, c.want)
		}
	}
}

func TestNumbers(t *testing.T) {
	var seen []string
	w := Walker{MinNumberLen: 4, Fn: func(s string, _ engine.Scope) (string, bool) {
		seen = append(seen, s)
		return "X", s == "4111111111111111" || s == "4222222222222222"
	}}
	lr := plog.NewLogRecord()
	m := lr.Body().SetEmptyMap()
	m.PutInt("card", 4111111111111111)
	m.PutDouble("dcard", 4222222222222222)
	m.PutInt("small", 999)
	m.PutInt("edge", 1000)
	m.PutInt("neg3", -99)
	m.PutInt("neg4", -100)
	m.PutInt("min", math.MinInt64)
	m.PutInt("max", math.MaxInt64)
	m.PutDouble("frac", 12345.5)
	m.PutDouble("big", 1e18)
	m.PutDouble("nan", math.NaN())
	m.PutDouble("inf", math.Inf(1))
	m.PutBool("bool", true)
	m.PutEmptySlice("list").AppendEmpty().SetInt(56789)
	w.LogRecord(lr)

	want := []string{"4111111111111111", "4222222222222222", "1000", "-100", "-9223372036854775808", "9223372036854775807", "56789"}
	if len(seen) != len(want) {
		t.Fatalf("visited %q, want %q", seen, want)
	}
	for i := range want {
		if seen[i] != want[i] {
			t.Errorf("visited %q, want %q", seen, want)
		}
	}
	for k, typ := range map[string]pcommon.ValueType{"card": pcommon.ValueTypeStr, "dcard": pcommon.ValueTypeStr,
		"edge": pcommon.ValueTypeInt, "big": pcommon.ValueTypeDouble} {
		if v, _ := m.Get(k); v.Type() != typ {
			t.Errorf("%s: type %v, want %v", k, v.Type(), typ)
		}
	}

	seen = nil
	w.MinNumberLen = 0
	w.LogRecord(lr)
	if len(seen) != 2 { // the two replaced strings
		t.Errorf("numbers visited although off: %q", seen)
	}
}
