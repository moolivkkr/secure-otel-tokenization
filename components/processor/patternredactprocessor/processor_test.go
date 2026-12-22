package patternredactprocessor

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/pdata/pmetric"
	"go.opentelemetry.io/collector/pdata/ptrace"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/metric/metricdata/metricdatatest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor/internal/metadatatest"
)

const (
	awsKey  = "AKIAABCDEFGHIJKLMNOP"
	ghToken = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	card    = "4111 1111 1111 1111"
)

func TestLogs(t *testing.T) {
	tt := componenttest.NewTelemetry()
	t.Cleanup(func() { require.NoError(t, tt.Shutdown(context.Background())) })
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(tt), createDefaultConfig(), sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background(), componenttest.NewNopHost()))

	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("deploy.token", ghToken)
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("payment with card " + card + " ok")
	lr.Attributes().PutStr("aws", "key="+awsKey)
	lr.Attributes().PutInt("card", 4111111111111111)  // a card number is masked whatever its type
	lr.Attributes().PutInt("count", 4111111111111112) // fails Luhn: stays a number
	nested := lr.Attributes().PutEmptyMap("http")
	nested.PutEmptySlice("headers").AppendEmpty().SetStr("Authorization: Bearer abcdefghijklmnopqrstuv")
	structured := plog.NewLogRecord()
	structured.Body().SetEmptyMap().PutStr("password", "x") // body maps recurse with log_body scope
	structured.CopyTo(rl.ScopeLogs().At(0).LogRecords().AppendEmpty())
	rl.ScopeLogs().At(0).LogRecords().At(1).Body().Map().PutStr("msg", `password="hunter22"`)

	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	require.NoError(t, p.Shutdown(context.Background()))

	out := sink.AllLogs()[0].ResourceLogs().At(0)
	tok, _ := out.Resource().Attributes().Get("deploy.token")
	assert.Equal(t, "[REDACTED:github-token]", tok.Str())
	got := out.ScopeLogs().At(0).LogRecords().At(0)
	assert.Equal(t, "payment with card [REDACTED:payment-card] ok", got.Body().Str())
	aws, _ := got.Attributes().Get("aws")
	assert.Equal(t, "key=[REDACTED:aws-access-key-id]", aws.Str())
	cnt, _ := got.Attributes().Get("count")
	assert.Equal(t, int64(4111111111111112), cnt.Int())
	num, _ := got.Attributes().Get("card")
	assert.Equal(t, "[REDACTED:payment-card]", num.Str())
	httpAttr, _ := got.Attributes().Get("http")
	hdrs, _ := httpAttr.Map().Get("headers")
	assert.Equal(t, "Authorization: Bearer [REDACTED:authorization-bearer]", hdrs.Slice().At(0).Str())
	msg, _ := out.ScopeLogs().At(0).LogRecords().At(1).Body().Map().Get("msg")
	assert.Equal(t, `password="[REDACTED:password-assignment]"`, msg.Str())

	ruleDP := func(id string) metricdata.DataPoint[int64] {
		return metricdata.DataPoint[int64]{Value: 1, Attributes: attribute.NewSet(attribute.String("rule_id", id))}
	}
	cardDP := ruleDP("payment-card")
	cardDP.Value = 2 // once in the body, once as an integer attribute
	metadatatest.AssertEqualProcessorPatternredactMatches(t, tt, []metricdata.DataPoint[int64]{
		ruleDP("aws-access-key-id"), ruleDP("github-token"), ruleDP("authorization-bearer"),
		ruleDP("password-assignment"), cardDP,
	}, metricdatatest.IgnoreTimestamp())
	metadatatest.AssertEqualProcessorPatternredactDuration(t, tt,
		[]metricdata.HistogramDataPoint[float64]{{}}, metricdatatest.IgnoreValue(), metricdatatest.IgnoreTimestamp())
}

func TestTraces(t *testing.T) {
	sink := new(consumertest.TracesSink)
	p, err := NewFactory().CreateTraces(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), createDefaultConfig(), sink)
	require.NoError(t, err)

	td := ptrace.NewTraces()
	sp := td.ResourceSpans().AppendEmpty().ScopeSpans().AppendEmpty().Spans().AppendEmpty()
	sp.SetName("GET /download?token=" + ghToken)
	sp.Attributes().PutStr("db.connection_string", "postgres://app:s3cr3t@db:5432/x")
	sp.Status().SetMessage("auth failed for key " + awsKey)
	ev := sp.Events().AppendEmpty()
	ev.SetName("exception")
	ev.Attributes().PutStr("exception.message", "card "+card+" declined")
	sp.Links().AppendEmpty().Attributes().PutStr("note", awsKey)

	require.NoError(t, p.ConsumeTraces(context.Background(), td))
	got := sink.AllTraces()[0].ResourceSpans().At(0).ScopeSpans().At(0).Spans().At(0)
	assert.Equal(t, "GET /download?token=[REDACTED:github-token]", got.Name())
	cs, _ := got.Attributes().Get("db.connection_string")
	assert.Equal(t, "postgres://app:[REDACTED:url-credentials]@db:5432/x", cs.Str())
	assert.Equal(t, "auth failed for key [REDACTED:aws-access-key-id]", got.Status().Message())
	em, _ := got.Events().At(0).Attributes().Get("exception.message")
	assert.Equal(t, "card [REDACTED:payment-card] declined", em.Str())
	ln, _ := got.Links().At(0).Attributes().Get("note")
	assert.Equal(t, "[REDACTED:aws-access-key-id]", ln.Str())
}

func TestMetrics(t *testing.T) {
	sink := new(consumertest.MetricsSink)
	p, err := NewFactory().CreateMetrics(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), createDefaultConfig(), sink)
	require.NoError(t, err)

	md := pmetric.NewMetrics()
	ms := md.ResourceMetrics().AppendEmpty().ScopeMetrics().AppendEmpty().Metrics()
	ms.AppendEmpty().SetEmptyGauge().DataPoints().AppendEmpty().Attributes().PutStr("user", "bob@example.com")
	ms.AppendEmpty().SetEmptySum().DataPoints().AppendEmpty().Attributes().PutStr("k", awsKey)
	ms.AppendEmpty().SetEmptyHistogram().DataPoints().AppendEmpty().Attributes().PutStr("k", awsKey)
	ms.AppendEmpty().SetEmptyExponentialHistogram().DataPoints().AppendEmpty().Attributes().PutStr("k", awsKey)
	ms.AppendEmpty().SetEmptySummary().DataPoints().AppendEmpty().Attributes().PutStr("k", awsKey)

	require.NoError(t, p.ConsumeMetrics(context.Background(), md))
	got := sink.AllMetrics()[0].ResourceMetrics().At(0).ScopeMetrics().At(0).Metrics()
	user, _ := got.At(0).Gauge().DataPoints().At(0).Attributes().Get("user")
	assert.True(t, strings.HasPrefix(user.Str(), "[HMAC:email:"), user.Str())
	for i, m := range []pmetric.Metric{got.At(1), got.At(2), got.At(3), got.At(4)} {
		var attrs = map[int]func() string{
			0: func() string { v, _ := m.Sum().DataPoints().At(0).Attributes().Get("k"); return v.Str() },
			1: func() string { v, _ := m.Histogram().DataPoints().At(0).Attributes().Get("k"); return v.Str() },
			2: func() string {
				v, _ := m.ExponentialHistogram().DataPoints().At(0).Attributes().Get("k")
				return v.Str()
			},
			3: func() string { v, _ := m.Summary().DataPoints().At(0).Attributes().Get("k"); return v.Str() },
		}
		assert.Equal(t, "[REDACTED:aws-access-key-id]", attrs[i](), m.Type().String())
	}
}

func TestResourceAttributesOptOut(t *testing.T) {
	sink := new(consumertest.LogsSink)
	cfg := createDefaultConfig().(*Config)
	cfg.ResourceAttributes = false
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), cfg, sink)
	require.NoError(t, err)
	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().Resource().Attributes().PutStr("k", awsKey)
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	v, _ := sink.AllLogs()[0].ResourceLogs().At(0).Resource().Attributes().Get("k")
	assert.Equal(t, awsKey, v.Str())
}

func TestExistingTokensAreNotMasked(t *testing.T) {
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), createDefaultConfig(), sink)
	require.NoError(t, err)
	// A token whose base64url ciphertext contains "-"-delimited card and AWS-key shapes (\\b matches at "-").
	tok := "tok:card:v1:AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBB.Ab-4111111111111111-AKIAABCDEFGHIJKLMNOP-Cd~"
	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("paid with " + tok + " key " + awsKey)
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	got := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str()
	assert.Equal(t, "paid with "+tok+" key [REDACTED:aws-access-key-id]", got)
}
