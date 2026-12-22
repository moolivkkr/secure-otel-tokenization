package tokenizeprocessor

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/confmap"
	"go.opentelemetry.io/collector/confmap/confmaptest"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/pcommon"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/metric/metricdata/metricdatatest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor/internal/metadatatest"
	engine "github.com/moolivkkr/opentelemetry-custom/internal/patternengine"
	"github.com/moolivkkr/opentelemetry-custom/internal/pdatawalk"
	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

var fieldClasses = append([]string{"username", "sid", "person_name", "customer_id"}, allClasses...)

func endpointRules() []FieldRule {
	except := []string{"SYSTEM", "root", "LOCAL SERVICE"}
	return []FieldRule{
		{ID: "username-fields", Keys: []string{"TargetUserName", "SubjectUserName", "attributes.user.name", "body.actor.name", "uid"},
			Class: "username", ReplaceElsewhere: true, Except: except, ExceptPattern: `\$$`},
		{ID: "sid-fields", Keys: []string{"TargetUserSid", "SubjectUserSid"}, Class: "sid", ReplaceElsewhere: true, Only: `^S-1-5-21-`},
		{ID: "full-name", Keys: []string{"DisplayName"}, Class: "person_name", ReplaceElsewhere: true},
		{ID: "pin", Keys: []string{"pin"}, Action: "mask"},
		{ID: "username-in-path", Pattern: `(?i)[\\/](?:Users|home)[\\/]([^\\/:"*?<>|\s]+)`, Class: "username",
			ReplaceElsewhere: true, Except: []string{"Public", "Default"}},
	}
}

type rig struct {
	t    testing.TB
	ke   *keyExt
	p    processor.Logs
	sink *consumertest.LogsSink
	tt   *componenttest.Telemetry
}

func newRig(t testing.TB, rules []FieldRule) *rig {
	r := &rig{t: t, ke: newKeyExt(t, fieldClasses...), sink: new(consumertest.LogsSink), tt: componenttest.NewTelemetry()}
	cfg := cfgWith(keysID)
	cfg.FieldRules = rules
	require.NoError(t, cfg.Validate())
	var err error
	r.p, err = NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(r.tt), cfg, r.sink)
	require.NoError(t, err)
	require.NoError(t, r.p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: r.ke}}))
	t.Cleanup(func() {
		require.NoError(t, r.p.Shutdown(context.Background()))
		require.NoError(t, r.tt.Shutdown(context.Background()))
	})
	return r
}

func (r *rig) run(ld plog.Logs) plog.ResourceLogs {
	require.NoError(r.t, r.p.ConsumeLogs(context.Background(), ld))
	all := r.sink.AllLogs()
	return all[len(all)-1].ResourceLogs().At(0)
}

// record runs one record filled in by fill and returns it.
func (r *rig) record(fill func(plog.LogRecord)) plog.LogRecord {
	ld := plog.NewLogs()
	fill(ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty())
	return r.run(ld).ScopeLogs().At(0).LogRecords().At(0)
}

// message runs one record with user and a message.
func (r *rig) message(user, msg string) string {
	return str(r.t, r.record(func(lr plog.LogRecord) {
		lr.Body().SetEmptyMap().PutStr("TargetUserName", user)
		lr.Body().Map().PutStr("message", msg)
	}).Body().Map(), "message")
}

// clear reveals every token in s.
func (r *rig) clear(s string) string {
	return tokencrypto.TokenRegexp.ReplaceAllStringFunc(s, func(tok string) string { return r.ke.reveal(r.t, tok) })
}

func str(t testing.TB, m pcommon.Map, path ...string) string {
	for i, k := range path {
		v, ok := m.Get(k)
		require.True(t, ok, k)
		if i == len(path)-1 {
			require.Equal(t, pcommon.ValueTypeStr, v.Type(), k)
			return v.Str()
		}
		m = v.Map()
	}
	return ""
}

func parse(t testing.TB, tok string) *tokencrypto.Parsed {
	p, err := tokencrypto.Parse(tok)
	require.NoError(t, err, tok)
	return p
}

const (
	aliceSID = "S-1-5-21-3623811015-3361044348-30300820-1013"
	logonMsg = "An account was successfully logged on.\r\n\r\nSubject:\r\n\tSecurity ID:\t\tS-1-5-18\r\n\tAccount Name:\t\tWS042$\r\n" +
		"\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x3E7\r\n\r\nLogon Type:\t\t\t10\r\n\r\nNew Logon:\r\n\tSecurity ID:\t\t" + aliceSID +
		"\r\n\tAccount Name:\t\tAlice.Johnson\r\n\tAccount Domain:\t\tCORP\r\n\tLogon ID:\t\t0x8D2A1F\r\n\r\nProcess Information:\r\n" +
		"\tProcess ID:\t\t0x4c8\r\n\tProcess Name:\t\tC:\\Windows\\System32\\svchost.exe\r\n\r\nNetwork Information:\r\n" +
		"\tWorkstation Name:\tWS042\r\n\tSource Network Address:\t203.0.113.24\r\n\tSource Port:\t\t51544\r\n"
)

// logonNote is the explanation Windows appends to the rendered 4624 message.
const logonNote = "\r\nThis event is generated when a logon session is created. It is generated on the computer that was accessed.\r\n\r\n" +
	"The subject fields indicate the account on the local system which requested the logon. This is most commonly a service such as the " +
	"Server service, or a local process such as Winlogon.exe or Services.exe.\r\n\r\nThe logon type field indicates the kind of logon that occurred.\r\n"

func fill4624(lr plog.LogRecord) {
	b := lr.Body().SetEmptyMap()
	b.PutStr("channel", "Security")
	b.PutStr("computer", "WS042.corp.example.com")
	id := b.PutEmptyMap("event_id")
	id.PutInt("id", 4624)
	id.PutInt("qualifiers", 0)
	d := b.PutEmptyMap("event_data")
	d.PutStr("SubjectUserSid", "S-1-5-18")
	d.PutStr("SubjectUserName", "WS042$")
	d.PutStr("SubjectDomainName", "CORP")
	d.PutStr("SubjectLogonId", "0x3e7")
	d.PutStr("TargetUserSid", aliceSID)
	d.PutStr("TargetUserName", "alice.johnson")
	d.PutStr("TargetDomainName", "CORP")
	d.PutStr("TargetOutboundUserName", "-")
	d.PutStr("LogonType", "10")
	d.PutStr("IpAddress", "203.0.113.24")
	b.PutStr("message", logonMsg)
}

func TestWindows4624(t *testing.T) {
	r := newRig(t, endpointRules())
	b := r.record(fill4624).Body().Map()

	user, sid, msg := str(t, b, "event_data", "TargetUserName"), str(t, b, "event_data", "TargetUserSid"), str(t, b, "message")
	assert.Equal(t, "alice.johnson", r.clear(user))
	assert.Equal(t, aliceSID, r.clear(sid))
	assert.Equal(t, "username", parse(t, user).Class)
	assert.Equal(t, "S-1-5-18", str(t, b, "event_data", "SubjectUserSid"), "well-known SID: not covered by only")
	assert.Equal(t, "WS042$", str(t, b, "event_data", "SubjectUserName"), "machine account: except_pattern")
	assert.Equal(t, "CORP", str(t, b, "event_data", "TargetDomainName"))

	assert.NotContains(t, strings.ToLower(msg), "alice")
	assert.NotContains(t, msg, aliceSID)
	toks := tokencrypto.TokenRegexp.FindAllString(msg, -1)
	require.Len(t, toks, 2)
	assert.Equal(t, parse(t, sid).Index, parse(t, toks[0]).Index)
	assert.Equal(t, parse(t, user).Index, parse(t, toks[1]).Index)
	assert.Equal(t, logonMsg, r.clear(msg), "revealing restores the message exactly, case included")
	id, _ := b.Get("event_id")
	n, _ := id.Map().Get("id")
	assert.Equal(t, pcommon.ValueTypeInt, n.Type())

	metadatatest.AssertEqualProcessorTokenizeTokens(t, r.tt, []metricdata.DataPoint[int64]{
		{Value: 2, Attributes: attribute.NewSet(attribute.String("class", "username"))},
		{Value: 2, Attributes: attribute.NewSet(attribute.String("class", "sid"))},
	}, metricdatatest.IgnoreTimestamp())
}

func TestSyslogAttributes(t *testing.T) {
	r := newRig(t, endpointRules())
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("log.dir", "/home/bob/logs")
	lr := rl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	lr.Attributes().PutStr("appname", "sshd")
	lr.Attributes().PutStr("user.name", "bob")
	lr.Attributes().PutInt("uid", 1001)
	lr.Body().SetStr("Accepted publickey for bob from 198.51.100.7 port 50022; uid 1001 home=/home/bob/.ssh shared=/Users/Public/x")
	out := r.run(ld)
	got := out.ScopeLogs().At(0).LogRecords().At(0)
	msg := got.Body().Str()
	assert.NotContains(t, msg, "bob")
	assert.NotContains(t, msg, "1001")
	assert.Contains(t, msg, "/Users/Public/x")
	assert.Equal(t, "1001", r.clear(str(t, got.Attributes(), "uid")), "integers become strings, then tokens")
	assert.NotContains(t, str(t, out.Resource().Attributes(), "log.dir"), "bob")
	assert.Equal(t, "Accepted publickey for bob from 198.51.100.7 port 50022; uid 1001 home=/home/bob/.ssh shared=/Users/Public/x", r.clear(msg))
}

// Resource attributes belong to each of their records; two records do not share values.
func TestRecordAndResourceBoundaries(t *testing.T) {
	r := newRig(t, []FieldRule{{ID: "u", Keys: []string{"owner", "user"}, Class: "username", ReplaceElsewhere: true}})
	ld := plog.NewLogs()
	rl := ld.ResourceLogs().AppendEmpty()
	rl.Resource().Attributes().PutStr("owner", "carol")
	rl.Resource().Attributes().PutStr("note", "dave's laptop")
	recs := rl.ScopeLogs().AppendEmpty().LogRecords()
	a, b := recs.AppendEmpty(), recs.AppendEmpty()
	a.Attributes().PutStr("user", "dave")
	a.Body().SetStr("dave and carol")
	b.Body().SetStr("dave and carol")
	out := r.run(ld)
	recs = out.ScopeLogs().At(0).LogRecords()
	assert.Len(t, tokencrypto.TokenRegexp.FindAllString(recs.At(0).Body().Str(), -1), 2)
	assert.True(t, strings.HasPrefix(recs.At(1).Body().Str(), "dave and tok:username:"), recs.At(1).Body().Str())
	assert.NotContains(t, str(t, out.Resource().Attributes(), "note"), "dave")
}

func TestIntegerCard(t *testing.T) {
	for name, rules := range map[string][]FieldRule{"packs only": nil, "with field rules": endpointRules()} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, rules)
			b := r.record(func(lr plog.LogRecord) {
				m := lr.Body().SetEmptyMap()
				m.PutInt("card", 4111111111111111)
				m.PutDouble("card_double", 4111111111111111)
				m.PutInt("bytes", 4111111111111112) // fails the card check
				m.PutInt("port", 443)
			}).Body().Map()
			assert.Equal(t, "4111111111111111", r.clear(str(t, b, "card")))
			assert.Equal(t, "4111111111111111", r.clear(str(t, b, "card_double")))
			for _, k := range []string{"bytes", "port"} {
				v, _ := b.Get(k)
				assert.Equal(t, pcommon.ValueTypeInt, v.Type(), k)
			}
		})
	}
}

func TestIndexEqualityAcrossSpellings(t *testing.T) {
	r := newRig(t, endpointRules())
	var idx []string
	for _, u := range []string{"alice", `CORP\alice`, "alice@corp.example.com", "ALICE"} {
		tok := str(t, r.record(func(lr plog.LogRecord) { lr.Attributes().PutStr("user.name", u) }).Attributes(), "user.name")
		assert.Equal(t, u, r.clear(tok))
		idx = append(idx, parse(t, tok).Index)
	}
	for _, i := range idx {
		assert.NotEmpty(t, i)
		assert.Equal(t, idx[0], i)
	}
}

func TestExceptions(t *testing.T) {
	r := newRig(t, endpointRules())
	for _, u := range []string{"SYSTEM", "system", "root", "WS042$", "", "-"} {
		msg := "logon by " + u + " done"
		assert.Equal(t, msg, r.message(u, msg), u)
	}
	// The bare name obeys the exceptions too.
	assert.Equal(t, "the system runs", r.message(`NT AUTHORITY\SYSTEM`, "the system runs"))
}

func TestReplaceElsewhere(t *testing.T) {
	r := newRig(t, endpointRules())
	tok := "tok:email:v1:AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBB.Ab-ali-CdEfGhIjKlMnOpQrStUvWxYzAbCdEfGhIj~"
	for _, c := range []struct{ name, user, msg, want string }{ // want: {} marks each token
		{"inside a word", "ali", "alice met ali. aliali ali_b", "alice met {}. aliali ali_b"},
		{"inside a token", "ali", "see " + tok + " ali", "see " + tok + " {}"},
		{"inside a placeholder", "username", "[REDACTED:username-fields] username", "[REDACTED:username-fields] {}"},
		{"too short", "al", "al went", "al went"},
		{"case", "alice", "ALICE Alice aLiCe", "{} {} {}"},
		{"domain", `CORP\alice`, `corp\ALICE, alice, CORP, OTHER\alice`, `{}, {}, CORP, OTHER\{}`},
		{"doubled backslash", `CORP\alice`, `CORP\\alice`, `CORP\\{}`},
		{"upn", "alice@corp", "alice@CORP alice", "{} {}"},
		{"metacharacters", "a.b+c(d)", "a.b+c(d) aXb+c(d) [a.b+c(d)]", "{} aXb+c(d) [{}]"},
		{"leading symbol", "$svc.x", "run $svc.x, svc.x", "run {}, svc.x"},
		{"trailing symbol", "alice*", "alice*b alice", "{}b alice"},
		{"dollar in replacement", "a$1b", "x a$1b y", "x {} y"},
		{"accents", "josé", "JOSÉ, José; joséphine jose", "{}, {}; joséphine jose"},
		{"cyrillic", "Иван", "вход ИВАН и Иванов", "вход {} и Иванов"},
		{"no spaces", "张三丰", "用户张三丰登录", "用户{}登录"},
		{"latin in cjk", "alice", "用户alice登录", "用户{}登录"},
		{"folding changes size", "kelvin", "\u212Aelvin ok", "{} ok"},
		{"escaped text", "alice", `{"m":"Name:\t\talice\r\n"}`, `{"m":"Name:\t\t{}\r\n"}`},
		{"invalid utf-8", "alice", "\xffalice\xff", "\xff{}\xff"},
	} {
		t.Run(c.name, func(t *testing.T) {
			got := r.message(c.user, c.msg)
			marked := tokencrypto.TokenRegexp.ReplaceAllString(got, "{}")
			assert.Equal(t, strings.ReplaceAll(c.want, tok, "{}"), marked)
			if !strings.Contains(c.msg, "tok:") {
				assert.Equal(t, c.msg, r.clear(got))
			} else {
				assert.Contains(t, got, tok)
			}
		})
	}
}

func TestOverlappingValues(t *testing.T) {
	r := newRig(t, []FieldRule{
		{ID: "name", Keys: []string{"name"}, Class: "person_name", ReplaceElsewhere: true},
		{ID: "user", Keys: []string{"user"}, Class: "username", ReplaceElsewhere: true},
		{ID: "secret", Keys: []string{"secret"}, Action: "mask", ReplaceElsewhere: true},
	})
	run := func(name, user, secret, msg string) string {
		return str(t, r.record(func(lr plog.LogRecord) {
			a := lr.Attributes()
			a.PutStr("name", name)
			a.PutStr("user", user)
			a.PutStr("secret", secret)
			a.PutStr("msg", msg)
		}).Attributes(), "msg")
	}
	got := run("Alice Johnson", "alice", "-", "Alice Johnson as alice")
	toks := tokencrypto.TokenRegexp.FindAllString(got, -1)
	require.Len(t, toks, 2)
	assert.Equal(t, "Alice Johnson", r.clear(toks[0]), "longest first")
	assert.Equal(t, "person_name", parse(t, toks[0]).Class)
	assert.Equal(t, "username", parse(t, toks[1]).Class)

	assert.Equal(t, "hi [REDACTED:name]!", run("Mary Ann Smith", "smith jones", "-", "hi Mary Ann Smith Jones!"), "a partial overlap leaves nothing in clear")
	assert.Equal(t, "x [REDACTED:secret] y", run("Bob Hunter2", "-", "hunter2", "x Bob Hunter2 y"), "a masked value never ends up in a token")
}

func TestKeyMatching(t *testing.T) {
	r := newRig(t, []FieldRule{
		{ID: "a", Keys: []string{"BODY.user.NAME", "ids"}, Class: "username"},
		{ID: "b", Keys: []string{"num"}, Class: "customer_id"},
	})
	lr := r.record(func(lr plog.LogRecord) {
		b := lr.Body().SetEmptyMap()
		b.PutEmptyMap("User").PutStr("name", "alice")
		b.PutEmptyMap("superuser").PutStr("name", "kept")
		b.PutEmptyMap("x").PutEmptyMap("user").PutStr("name", "kept")
		ids := b.PutEmptySlice("ids")
		ids.AppendEmpty().SetStr("u1")
		ids.AppendEmpty().SetStr("tok:username:v1:AAAAAAAAAAAAAAAAAAAAAA.BBBBBBBBBBBBBBBB.CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC~")
		b.PutInt("num", 7)
		lr.Attributes().PutDouble("num", 2.5)
		lr.Attributes().PutStr("user.name", "kept")
	})
	b := lr.Body().Map()
	assert.Equal(t, "alice", r.clear(str(t, b, "User", "name")))
	assert.Equal(t, "kept", str(t, b, "superuser", "name"))
	assert.Equal(t, "kept", str(t, b, "x", "user", "name"))
	assert.Equal(t, "kept", str(t, lr.Attributes(), "user.name"))
	ids, _ := b.Get("ids")
	assert.Equal(t, "u1", r.clear(ids.Slice().At(0).Str()))
	assert.True(t, strings.HasSuffix(ids.Slice().At(1).Str(), ".CCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCCC~"), "a token is left alone")
	assert.Equal(t, "7", r.clear(str(t, b, "num")))
	assert.Equal(t, "2.5", r.clear(str(t, lr.Attributes(), "num")))
}

func TestMaskAction(t *testing.T) {
	r := newRig(t, endpointRules())
	b := r.record(func(lr plog.LogRecord) { lr.Body().SetEmptyMap().PutInt("pin", 1234) }).Body().Map()
	assert.Equal(t, "[REDACTED:pin]", str(t, b, "pin"))
	metadatatest.AssertEqualProcessorTokenizeMasked(t, r.tt, []metricdata.DataPoint[int64]{
		{Value: 1, Attributes: attribute.NewSet(attribute.String("rule_id", "pin"))},
	}, metricdatatest.IgnoreTimestamp())
}

type failingTokenizer struct{}

func (failingTokenizer) Tokenize(_, _, _ string) (string, error) { return "", errors.New("no key") }

func TestFailureMasks(t *testing.T) {
	r := newRig(t, nil)
	cfg := cfgWith(keysID)
	cfg.FieldRules = endpointRules()
	tk, err := newTokenizer(metadatatest.NewSettings(r.tt), cfg)
	require.NoError(t, err)
	require.NoError(t, tk.start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: r.ke}}))
	t.Cleanup(func() { require.NoError(t, tk.shutdown(context.Background())) })
	tk.fields.tokenizer = failingTokenizer{}

	ld := plog.NewLogs()
	lr := ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
	fill4624(lr)
	lr.Body().Map().PutStr("path", `C:\Users\bob\x`)
	_, err = tk.processLogs(context.Background(), ld)
	require.NoError(t, err)
	b := lr.Body().Map()
	assert.Equal(t, "[REDACTED:username-fields]", str(t, b, "event_data", "TargetUserName"))
	assert.Equal(t, `C:\Users\[REDACTED:username-in-path]\x`, str(t, b, "path"))
	msg := str(t, b, "message")
	assert.NotContains(t, strings.ToLower(msg), "alice")
	assert.NotContains(t, msg, aliceSID)
	metadatatest.AssertEqualProcessorTokenizeFailures(t, r.tt, []metricdata.DataPoint[int64]{{Value: 5}}, metricdatatest.IgnoreTimestamp())
}

// Values of random shape, planted between separators, never survive, and revealing restores the
// message.
func TestReplaceElsewhereProperty(t *testing.T) {
	r := newRig(t, []FieldRule{{ID: "u", Keys: []string{"u"}, Class: "customer_id", ReplaceElsewhere: true}})
	rng := rand.New(rand.NewPCG(7, 7))
	alphabet := []rune(`abcXYZ019._-+*?()[]{}|^$\ éßЖ李İſ`)
	word := func() string {
		out := []rune{'q'} // values start and end in a word character, so separators bound them
		for range 1 + rng.IntN(10) {
			out = append(out, alphabet[rng.IntN(len(alphabet))])
		}
		return string(append(out, 'z'))
	}
	for range 2000 {
		vals := []string{word(), word(), word()}
		var msg strings.Builder
		for range 8 {
			v := vals[rng.IntN(len(vals))]
			if rng.IntN(2) == 0 {
				v = strings.ToUpper(v[:1]) + v[1:]
			}
			fmt.Fprintf(&msg, "%s%s", v, []string{" ", ", ", "\n", `"`, "/"}[rng.IntN(5)])
		}
		got := str(t, r.record(func(lr plog.LogRecord) {
			m := lr.Body().SetEmptyMap()
			u := m.PutEmptySlice("u")
			for _, v := range vals {
				u.AppendEmpty().SetStr(v)
			}
			m.PutStr("msg", msg.String())
		}).Body().Map(), "msg")
		rest := strings.ToLower(tokencrypto.TokenRegexp.ReplaceAllString(got, ""))
		for _, v := range vals {
			require.NotContains(t, rest, strings.ToLower(v), "%q", msg.String())
		}
		if !strings.Contains(got, "[REDACTED:u]") {
			require.Equal(t, msg.String(), r.clear(got))
		}
	}
}

func TestConcurrentBatches(t *testing.T) {
	r := newRig(t, endpointRules())
	done := make(chan error)
	for range 8 {
		go func() {
			var err error
			for range 50 {
				ld := plog.NewLogs()
				fill4624(ld.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty())
				err = errors.Join(err, r.p.ConsumeLogs(context.Background(), ld))
			}
			done <- err
		}()
	}
	for range 8 {
		require.NoError(t, <-done)
	}
	for _, ld := range r.sink.AllLogs() {
		msg := str(t, ld.ResourceLogs().At(0).ScopeLogs().At(0).LogRecords().At(0).Body().Map(), "message")
		require.NotContains(t, strings.ToLower(msg), "alice")
	}
}

func TestFieldRuleConfig(t *testing.T) {
	cm, err := confmaptest.LoadConf("testdata/field-rules.yaml")
	require.NoError(t, err)
	cfg := cfgWith(keysID)
	require.NoError(t, cm.Unmarshal(cfg))
	require.NoError(t, confmap.Validate(cfg))
	assert.Equal(t, []FieldRule{
		{ID: "username-fields", Keys: []string{"TargetUserName", "body.user.name"}, Class: "username", Action: "tokenize",
			ReplaceElsewhere: true, Only: "^[a-z]", Except: []string{"SYSTEM", "root"}, ExceptPattern: `\$$`},
		{ID: "username-in-path", Pattern: `(?i)[\\/](?:Users|home)[\\/]([^\\/:"*?<>|\s]+)`, Class: "username", Except: []string{"Public", "Default"}},
	}, cfg.FieldRules)

	ok := FieldRule{ID: "x", Keys: []string{"k"}, Class: "username"}
	for want, rules := range map[string][]FieldRule{
		"missing id":            {{Keys: []string{"k"}}},
		"duplicate id":          {ok, ok},
		"exactly one of keys":   {{ID: "x", Class: "c"}},
		"one of keys and patt":  {{ID: "x", Class: "c", Keys: []string{"k"}, Pattern: "(a)"}},
		"0 capture groups":      {{ID: "x", Class: "c", Pattern: "a"}},
		"2 capture groups":      {{ID: "x", Class: "c", Pattern: "(a)(b)"}},
		"pattern: error":        {{ID: "x", Class: "c", Pattern: "(a"}},
		"only: error":           {{ID: "x", Class: "c", Keys: []string{"k"}, Only: "("}},
		"except_pattern: error": {{ID: "x", Class: "c", Keys: []string{"k"}, ExceptPattern: "("}},
		`class "Bad Class"`:     {{ID: "x", Class: "Bad Class", Keys: []string{"k"}}},
		`class "Bad"`:           {{ID: "Bad", Keys: []string{"k"}}},
		`action "hash"`:         {{ID: "x", Action: "hash", Keys: []string{"k"}}},
		"invalid key":           {{ID: "x", Class: "c", Keys: []string{""}}},
	} {
		cfg := cfgWith(keysID)
		cfg.FieldRules = rules
		assert.ErrorContains(t, cfg.Validate(), want)
	}
}

func TestFieldRuleClassNeedsKeys(t *testing.T) {
	cfg := cfgWith(keysID)
	cfg.FieldRules = []FieldRule{{ID: "x", Keys: []string{"k"}, Class: "nokeys"}}
	p, err := NewFactory().CreateLogs(context.Background(), metadatatest.NewSettings(componenttest.NewTelemetry()), cfg, new(consumertest.LogsSink))
	require.NoError(t, err)
	assert.ErrorContains(t, p.Start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: newKeyExt(t, allClasses...)}}), "class nokeys")
}

func TestNoIndexClasses(t *testing.T) {
	ke := newKeyExt(t, append([]string{"username", "sid"}, allClasses...)...)
	start := func(noIndex ...string) (*tokenizer, error) {
		cfg := cfgWith(keysID)
		cfg.FieldRules = []FieldRule{{ID: "u", Keys: []string{"user"}, Class: "username"}, {ID: "s", Keys: []string{"sid"}, Class: "sid"}}
		cfg.NoIndexClasses = noIndex
		tk, err := newTokenizer(metadatatest.NewSettings(componenttest.NewTelemetry()), cfg)
		require.NoError(t, err)
		err = tk.start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: ke}})
		t.Cleanup(func() { _ = tk.shutdown(context.Background()) })
		return tk, err
	}
	seal := func(tk *tokenizer, class string) *tokencrypto.Parsed {
		tok, err := tk.sealer.Tokenize("", class, "alice")
		require.NoError(t, err)
		return parse(t, tok)
	}
	tk, err := start("username")
	require.NoError(t, err)
	assert.Empty(t, seal(tk, "username").Index)
	assert.NotEmpty(t, seal(tk, "sid").Index)
	tk, err = start() // the provider's own key is untouched
	require.NoError(t, err)
	assert.NotEmpty(t, seal(tk, "username").Index)
	_, err = start("usernme")
	assert.ErrorContains(t, err, `no rule tokenizes class "usernme"`)
}

// BenchmarkFieldRules processes one Windows 4624 record of about 1 KiB. "no match" has field rules
// but no field they apply to: the cost of looking.
func BenchmarkFieldRules(b *testing.B) {
	other := []FieldRule{{ID: "k", Keys: []string{"nosuchfield"}, Class: "username", ReplaceElsewhere: true}, endpointRules()[4]}
	for _, c := range []struct {
		name  string
		rules []FieldRule
	}{{"off", nil}, {"no match", other}, {"on", endpointRules()}} {
		b.Run(c.name, func(b *testing.B) {
			r := newRig(b, c.rules)
			cfg := cfgWith(keysID)
			cfg.FieldRules = c.rules
			tk, err := newTokenizer(metadatatest.NewSettings(r.tt), cfg)
			require.NoError(b, err)
			require.NoError(b, tk.start(context.Background(), host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: r.ke}}))
			defer func() { require.NoError(b, tk.shutdown(context.Background())) }()
			src := plog.NewLogs()
			lr := src.ResourceLogs().AppendEmpty().ScopeLogs().AppendEmpty().LogRecords().AppendEmpty()
			fill4624(lr)
			lr.Body().Map().PutStr("message", logonMsg+logonNote) // brings the values to 1 KiB
			b.ReportAllocs()
			n := 0
			packs := pdatawalk.Walker{MinNumberLen: 1, Fn: func(s string, _ engine.Scope) (string, bool) { n += len(s); return s, false }}
			packs.Logs(src)
			b.SetBytes(int64(n)) // bytes of values
			for b.Loop() {
				ld := plog.NewLogs()
				src.CopyTo(ld) // included in every variant
				if _, err := tk.processLogs(context.Background(), ld); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// The end of a SID can look like a card and pass its checksum: the SID must stay whole for the sid
// rule, and a card that only stands behind such a prefix must still be found.
func TestSIDIsNoCard(t *testing.T) {
	const sid = "S-1-5-21-2718903415-3950112467-3612345679-1001"
	rules := []FieldRule{{ID: "s", Pattern: `\b(S-1-5-21-[0-9]+-[0-9]+-[0-9]+(?:-[0-9]+)?)\b`, Class: "sid"}}
	for name, c := range map[string]struct {
		rules []FieldRule
		class string
	}{"with a sid rule": {rules, "tok:sid:"}, "packs only": {nil, "S-1-5-21-2718903415"}} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, c.rules)
			got := r.message("x", "logon of "+sid+" ok")
			assert.True(t, strings.HasPrefix(got, "logon of "+c.class), got)
			assert.NotContains(t, got, "tok:card:")
			got = r.message("x", "S-1-5-21-4111-1111-1111-1111 and S-1-5-21-1-2-3 4111111111111111")
			assert.NotContains(t, got, "1111-1111")
			assert.NotContains(t, got, "4111111111111111")
		})
	}
}
