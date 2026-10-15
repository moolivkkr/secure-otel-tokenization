package tokenizeprocessor

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/metric/metricdata/metricdatatest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor/internal/metadatatest"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

var keysID = component.MustNewID("testkeys")

// keyExt is an in-memory KeyProvider extension with a registry, plus the matching Opener.
type keyExt struct {
	component.StartFunc
	component.ShutdownFunc
	keys   map[string]*tokencrypto.ClassKeys
	opener *tokencrypto.Opener
	mu     sync.Mutex
	reg    map[string]tokencrypto.WrappedDEK
}

func newKeyExt(t *testing.T, classes ...string) *keyExt {
	a, s, err := tokencrypto.GenerateKeysets(classes, 1)
	require.NoError(t, err)
	dir := t.TempDir()
	require.NoError(t, tokencrypto.WriteJSON(filepath.Join(dir, "a.json"), a))
	require.NoError(t, tokencrypto.WriteJSON(filepath.Join(dir, "s.json"), s))
	keys, err := tokencrypto.LoadAgentKeys(filepath.Join(dir, "a.json"))
	require.NoError(t, err)
	op, err := tokencrypto.LoadServiceKeys(filepath.Join(dir, "s.json"))
	require.NoError(t, err)
	return &keyExt{keys: keys, opener: op, reg: map[string]tokencrypto.WrappedDEK{}}
}

func (k *keyExt) ClassKeys(_ context.Context, class string) (*tokencrypto.ClassKeys, error) {
	if c, ok := k.keys[class]; ok {
		return c, nil
	}
	return nil, errors.New("no keys")
}

func (k *keyExt) RegisterDEK(_ context.Context, w tokencrypto.WrappedDEK) error {
	k.mu.Lock()
	defer k.mu.Unlock()
	k.reg[w.ID] = w
	return nil
}

func (k *keyExt) reveal(t *testing.T, tok string) string {
	v, _, err := k.opener.Reveal(tok, func(id string) (tokencrypto.WrappedDEK, bool) {
		k.mu.Lock()
		defer k.mu.Unlock()
		w, ok := k.reg[id]
		return w, ok
	})
	require.NoError(t, err, tok)
	return v
}

type host struct {
	component.Host
	ext map[component.ID]component.Component
}

func (h host) GetExtensions() map[component.ID]component.Component { return h.ext }

func cfgWith(id component.ID) *Config {
	c := createDefaultConfig().(*Config)
	c.KeyProvider = id
	return c
}

var allClasses = []string{"card", "ssn", "email", "iban", "phone"}

func TestLogsRoundTrip(t *testing.T) {
	ke := newKeyExt(t, allClasses...)
	tt := componenttest.NewTelemetry()
	t.Cleanup(func() { require.NoError(t, tt.Shutdown(context.Background())) })
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(tt), cfgWith(keysID), sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}}))

	existing := "tok:card:v1:AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBB.Ab-4111111111111111-CdEfGhIjKlMnOpQrStUvWx"
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("owner", "ops@example.com")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("refund to 4111 1111 1111 1111 for bob@example.com, prior " + existing)
	lr.Attributes().PutStr("customer.ssn", "123-45-6789")
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	require.NoError(t, p.Shutdown(context.Background())) // flushes DEK registration

	out := sink.AllLogs()[0].ResourceLogs().At(0)
	body := out.ScopeLogs().At(0).LogRecords().At(0).Body().Str()
	for _, raw := range []string{"4111 1111 1111 1111", "bob@example.com"} {
		assert.NotContains(t, body, raw)
	}
	assert.Contains(t, body, existing, "existing token must pass through untouched")
	toks := tokencrypto.TokenRegexp.FindAllString(body, -1)
	require.Len(t, toks, 3)
	assert.Equal(t, "4111 1111 1111 1111", ke.reveal(t, toks[0]))
	assert.Equal(t, "bob@example.com", ke.reveal(t, toks[1]))
	ssn, _ := out.ScopeLogs().At(0).LogRecords().At(0).Attributes().Get("customer.ssn")
	assert.Equal(t, "123-45-6789", ke.reveal(t, ssn.Str()))
	owner, _ := out.Resource().Attributes().Get("owner")
	assert.Equal(t, "ops@example.com", ke.reveal(t, owner.Str()))

	classDP := func(c string, n int64) metricdata.DataPoint[int64] {
		return metricdata.DataPoint[int64]{Value: n, Attributes: attribute.NewSet(attribute.String("class", c))}
	}
	metadatatest.AssertEqualProcessorTokenizeTokens(t, tt, []metricdata.DataPoint[int64]{
		classDP("card", 1), classDP("ssn", 1), classDP("email", 2),
	}, metricdatatest.IgnoreTimestamp())
}

func TestTracesAndMetrics(t *testing.T) {
	ke := newKeyExt(t, allClasses...)
	h := host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}}
	set := metadatatest.NewSettings(componenttest.NewTelemetry())

	ts := new(consumertest.TracesSink)
	tp, err := NewFactory().CreateTraces(context.Background(), set, cfgWith(keysID), ts)
	require.NoError(t, err)
	require.NoError(t, tp.Start(context.Background(), h))
	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("lookup bob@example.com")
	sp.Events().AppendEmpty().Attributes().PutStr("iban", "GB82 WEST 1234 5698 7654 32")
	require.NoError(t, tp.ConsumeTraces(context.Background(), td))
	require.NoError(t, tp.Shutdown(context.Background()))
	got := ts.AllTraces()[0].ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	assert.True(t, strings.HasPrefix(got.Name(), "lookup tok:email:v1:"), got.Name())
	iban, _ := got.Events().At(0).Attributes().Get("iban")
	assert.Equal(t, "GB82 WEST 1234 5698 7654 32", ke.reveal(t, iban.Str()))

	ms := new(consumertest.MetricsSink)
	mp, err := NewFactory().CreateMetrics(context.Background(), set, cfgWith(keysID), ms)
	require.NoError(t, err)
	require.NoError(t, mp.Start(context.Background(), h))
	md := pmetric.NewMetrics()
	md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics().AppendEmpty().
		SetEmptySum().DataPoints().AppendEmpty().Attributes().PutStr("caller", "+14155550123")
	require.NoError(t, mp.ConsumeMetrics(context.Background(), md))
	require.NoError(t, mp.Shutdown(context.Background()))
	v, _ := ms.AllMetrics()[0].ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics().At(0).Sum().DataPoints().At(0).Attributes().Get("caller")
	assert.Equal(t, "+14155550123", ke.reveal(t, v.Str()))
}

func TestStartFailures(t *testing.T) {
	set := metadatatest.NewSettings(componenttest.NewTelemetry())
	cases := map[string]component.Host{
		"extension not found":          componenttest.NewNopHost(),
		"is not a token key provider":  host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: componenttest.NewNopHost().GetExtensions()[keysID]}},
		"class ssn":                    host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: newKeyExt(t, "card", "email", "iban", "phone")}},
	}
	for want, h := range cases {
		p, err := NewFactory().CreateLogs(context.Background(), set, cfgWith(keysID), new(consumertest.LogsSink))
		require.NoError(t, err)
		assert.ErrorContains(t, p.Start(context.Background(), h), want)
	}
}
