package tokenizeprocessor

import (
	"context"
	"errors"
	"os"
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
	refuse bool // registry refuses every data key
}

func newKeyExt(t testing.TB, classes ...string) *keyExt {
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
	if k.refuse {
		return errors.New("registry refused")
	}
	k.reg[w.ID] = w
	return nil
}

func (k *keyExt) reveal(t testing.TB, tok string) string {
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

	existing := "tok:card:v1:AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBB.Ab-4111111111111111-CdEfGhIjKlMnOpQrStUvWx~"
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("owner", "ops@example.com")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("refund to 4111 1111 1111 1111 for bob@example.com, prior " + existing)
	lr.Attributes().PutStr("customer.ssn", "123-45-6789")
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	// No shutdown flush first: data keys are registered at start, so tokens reveal at once.
	t.Cleanup(func() { require.NoError(t, p.Shutdown(context.Background())) })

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

func TestLogsOnly(t *testing.T) {
	f := NewFactory()
	_, err := f.CreateTraces(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), cfgWith(keysID), new(consumertest.TracesSink))
	assert.Error(t, err, "tokenize must not accept traces")
	_, err = f.CreateMetrics(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), cfgWith(keysID), new(consumertest.MetricsSink))
	assert.Error(t, err, "tokenize must not accept metrics")
}

func TestStructuredBodyAndIBAN(t *testing.T) {
	ke := newKeyExt(t, allClasses...)
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), cfgWith(keysID), sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}}))
	ld := plog.NewLogs()
	body := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetEmptyMap()
	body.PutStr("iban", "GB82 WEST 1234 5698 7654 32")
	body.PutEmptySlice("callers").AppendEmpty().SetStr("+14155550123")
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	require.NoError(t, p.Shutdown(context.Background()))
	out := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Map()
	iban, _ := out.Get("iban")
	assert.True(t, strings.HasPrefix(iban.Str(), "tok:iban:v1:"))
	assert.Equal(t, "GB82 WEST 1234 5698 7654 32", ke.reveal(t, iban.Str()))
	callers, _ := out.Get("callers")
	assert.Equal(t, "+14155550123", ke.reveal(t, callers.Slice().At(0).Str()))
}

func refusing(t *testing.T) *keyExt {
	ke := newKeyExt(t, allClasses...)
	ke.refuse = true
	return ke
}

func TestStartFailures(t *testing.T) {
	set := metadatatest.NewSettings(componenttest.NewTelemetry())
	cases := map[string]component.Host{
		"extension not found":         componenttest.NewNopHost(),
		"is not a token key provider": host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: componenttest.NewNopHost().GetExtensions()[keysID]}},
		"class ssn":                   host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: newKeyExt(t, "card", "email", "iban", "phone")}},
		"register data key":           host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: refusing(t)}},
	}
	for want, h := range cases {
		p, err := NewFactory().CreateLogs(context.Background(), set, cfgWith(keysID), new(consumertest.LogsSink))
		require.NoError(t, err)
		assert.ErrorContains(t, p.Start(context.Background(), h), want)
	}
}

// One pass, two actions: PII is tokenized (revealable), secrets are masked (never revealable).
func TestMaskAndTokenizeInOnePass(t *testing.T) {
	ke := newKeyExt(t, allClasses...)
	tt := componenttest.NewTelemetry()
	t.Cleanup(func() { require.NoError(t, tt.Shutdown(context.Background())) })
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(tt), cfgWith(keysID), sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}}))

	const (
		aws    = "AKIAABCDEFGHIJKLMNOP"
		gh     = "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
		bearer = "abcdefghijklmnopqrstuv0123"
	)
	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Body().SetStr("refund 4111 1111 1111 1111 to bob@example.com using key " + aws +
		" and Authorization: Bearer " + bearer + " db=postgres://app:s3cr3tpw@db/x")
	lr.Attributes().PutStr("deploy.token", gh)
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	require.NoError(t, p.Shutdown(context.Background()))

	out := sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0)
	body := out.Body().Str()
	for _, raw := range []string{"4111 1111 1111 1111", "bob@example.com", aws, bearer, "s3cr3tpw"} {
		assert.NotContains(t, body, raw)
	}
	assert.Contains(t, body, "[REDACTED:aws-access-key-id]")
	assert.Contains(t, body, "Bearer [REDACTED:authorization-bearer]")
	assert.Contains(t, body, "postgres://app:[REDACTED:url-credentials]@db/x")
	toks := tokencrypto.TokenRegexp.FindAllString(body, -1)
	require.Len(t, toks, 2, "only PII becomes tokens")
	assert.Equal(t, "4111 1111 1111 1111", ke.reveal(t, toks[0]))
	assert.Equal(t, "bob@example.com", ke.reveal(t, toks[1]))
	tok, _ := out.Attributes().Get("deploy.token")
	assert.Equal(t, "[REDACTED:github-token]", tok.Str())

	ruleDP := func(id string) metricdata.DataPoint[int64] {
		return metricdata.DataPoint[int64]{Value: 1, Attributes: attribute.NewSet(attribute.String("rule_id", id))}
	}
	metadatatest.AssertEqualProcessorTokenizeMasked(t, tt, []metricdata.DataPoint[int64]{
		ruleDP("aws-access-key-id"), ruleDP("github-token"), ruleDP("authorization-bearer"), ruleDP("url-credentials"),
	}, metricdatatest.IgnoreTimestamp())
}

func TestCredentialsPackOff(t *testing.T) {
	ke := newKeyExt(t, allClasses...)
	sink := new(consumertest.LogsSink)
	cfg := cfgWith(keysID)
	cfg.IncludeCredentialsPack = false
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), cfg, sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}}))
	ld := plog.NewLogs()
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr("key AKIAABCDEFGHIJKLMNOP")
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	require.NoError(t, p.Shutdown(context.Background()))
	assert.Equal(t, "key AKIAABCDEFGHIJKLMNOP", sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str())
}

// Matches dropped by the false-positive stage are counted per rule: here the PII pack's ARN
// account-ID suppression stops a loose SSN rule from tokenizing part of the account ID.
func TestSuppressedMetric(t *testing.T) {
	ke := newKeyExt(t, allClasses...)
	tt := componenttest.NewTelemetry()
	t.Cleanup(func() { require.NoError(t, tt.Shutdown(context.Background())) })
	pack := filepath.Join(t.TempDir(), "loose.yaml")
	require.NoError(t, os.WriteFile(pack, []byte(`name: loose
version: "1"
rules:
  - id: ssn-nodash
    class: ssn
    regex: '[0-8][0-9]{8}'
    validator: us_ssn
    action: tokenize
`), 0o600))
	cfg := cfgWith(keysID)
	cfg.RulePacks = []string{pack}
	sink := new(consumertest.LogsSink)
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(tt), cfg, sink)
	require.NoError(t, err)
	require.NoError(t, p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}}))
	ld := plog.NewLogs()
	in := "assumed arn:aws:iam::123456789012:role/deploy"
	ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty().Body().SetStr(in)
	require.NoError(t, p.ConsumeLogs(context.Background(), ld))
	require.NoError(t, p.Shutdown(context.Background()))

	assert.Equal(t, in, sink.AllLogs()[0].ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Str())
	metadatatest.AssertEqualProcessorTokenizeSuppressed(t, tt, []metricdata.DataPoint[int64]{
		{Value: 1, Attributes: attribute.NewSet(attribute.String("rule_id", "ssn-nodash"))},
	}, metricdatatest.IgnoreTimestamp())
}
