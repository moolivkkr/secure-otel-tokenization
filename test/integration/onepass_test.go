package integration

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"go.opentelemetry.io/collector/component"
	"go.opentelemetry.io/collector/component/componenttest"
	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
	"go.opentelemetry.io/collector/processor/processortest"

	"github.com/moolivkkr/opentelemetry-custom/components/processor/patternredactprocessor"
	"github.com/moolivkkr/opentelemetry-custom/components/processor/tokenizeprocessor"
	"github.com/moolivkkr/opentelemetry-custom/internal/patternengine/rulepacks"
)

// secrets planted next to the PII; each must come out masked by both approaches.
var secrets = []string{
	"AKIAABCDEFGHIJKLMNOP",
	"ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	"xoxb-1234567890-abcdefghijkl",
	"Authorization: Bearer abcdefghijklmnopqrstuv0123",
	"password=Tr0ub4dor&3x",
	"postgres://app:s3cr3tpw@db:5432/orders",
	"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0.c2lnbmF0dXJlMTIzNDU2",
	"-----BEGIN RSA PRIVATE KEY-----\nMIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu\n-----END RSA PRIVATE KEY-----",
}

// secretCore is the part of each planted secret that must not survive (keyword-anchored rules
// keep their keyword and mask only the value).
var secretCore = []string{
	"AKIAABCDEFGHIJKLMNOP", "ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "xoxb-1234567890-abcdefghijkl",
	"abcdefghijklmnopqrstuv0123", "Tr0ub4dor&3x", "s3cr3tpw",
	"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyLTQyIn0", "MIIBOgIBAAJBAKj34GkxFhD90vcNLYLInFEX6Ppy1tPf9Cnzj4p4WGeKLs1Pt8Qu",
}

// spreadWithSecrets: the spread batch with a secret appended to every other string body and a
// secret attribute on every fourth record.
func spreadWithSecrets(g *golden) plog.Logs {
	ld := spreadBatch(g)
	i := 0
	for _, rl := range ld.ResourceLogs().All() {
		for _, sl := range rl.ScopeLogs().All() {
			for _, lr := range sl.LogRecords().All() {
				if lr.Body().Type().String() == "Str" && i%2 == 0 {
					lr.Body().SetStr(lr.Body().Str() + "\n" + secrets[i%len(secrets)] + "\n")
				}
				if i%4 == 1 {
					lr.Attributes().PutStr("debug.ctx", "auth "+secrets[(i+3)%len(secrets)]+" end")
				}
				i++
			}
		}
	}
	return ld
}

func countSecrets(ss []string) int {
	n := 0
	for _, s := range ss {
		for _, c := range secretCore {
			n += strings.Count(s, c)
		}
	}
	return n
}

func credentialsPackFile(t testing.TB) string {
	path := filepath.Join(t.TempDir(), "credentials.yaml")
	if err := os.WriteFile(path, rulepacks.Credentials, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// buildOnePass: tokenize with the PII pack (tokenize) and the credentials pack (mask).
// buildChain: tokenize (PII only) -> patternredact (credentials pack only). Same rules.
func buildOnePass(t testing.TB, next consumer.Logs) (consumer.Logs, func(), *keys) {
	k := newKeys(t)
	f := tokenizeprocessor.NewFactory()
	cfg := f.CreateDefaultConfig().(*tokenizeprocessor.Config)
	cfg.KeyProvider = keysID // include_pii_pack and include_credentials_pack default true
	p, err := f.CreateLogs(context.Background(), processortest.NewNopSettings(f.Type()), cfg, next)
	if err != nil {
		t.Fatal(err)
	}
	h := host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: keyComponent{keys: k}}}
	if err := p.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	return p, func() { _ = p.Shutdown(context.Background()) }, k
}

func buildChain(t testing.TB, next consumer.Logs) (consumer.Logs, func(), *keys) {
	rf := patternredactprocessor.NewFactory()
	rcfg := rf.CreateDefaultConfig().(*patternredactprocessor.Config)
	rcfg.IncludeDefaultPack = false
	rcfg.RulePacks = []string{credentialsPackFile(t)}
	red, err := rf.CreateLogs(context.Background(), processortest.NewNopSettings(rf.Type()), rcfg, next)
	if err != nil {
		t.Fatal(err)
	}
	if err := red.Start(context.Background(), componenttest.NewNopHost()); err != nil {
		t.Fatal(err)
	}
	k := newKeys(t)
	f := tokenizeprocessor.NewFactory()
	cfg := f.CreateDefaultConfig().(*tokenizeprocessor.Config)
	cfg.KeyProvider = keysID
	cfg.IncludeCredentialsPack = false
	tok, err := f.CreateLogs(context.Background(), processortest.NewNopSettings(f.Type()), cfg, red)
	if err != nil {
		t.Fatal(err)
	}
	h := host{componenttest.NewNopHost(), map[component.ID]component.Component{keysID: keyComponent{keys: k}}}
	if err := tok.Start(context.Background(), h); err != nil {
		t.Fatal(err)
	}
	return tok, func() { _ = tok.Shutdown(context.Background()); _ = red.Shutdown(context.Background()) }, k
}

// TestOnePassVsChain: same messages, same rules; both leak nothing, and once tokens are revealed
// the two outputs are identical (the only difference is fresh token ciphertexts).
func TestOnePassVsChain(t *testing.T) {
	g := loadGolden(t)
	in := spreadWithSecrets(g)
	inStrings := allStrings(in)
	plantedPII, plantedSecrets := countPII(g, inStrings), countSecrets(inStrings)

	run := func(build func(testing.TB, consumer.Logs) (consumer.Logs, func(), *keys)) ([]string, []string) {
		sink := new(consumertest.LogsSink)
		head, stop, k := build(t, sink)
		cp := plog.NewLogs()
		in.CopyTo(cp)
		if err := head.ConsumeLogs(context.Background(), cp); err != nil {
			t.Fatal(err)
		}
		stop()
		out := allStrings(sink.AllLogs()[0])
		z := &tokenizer{keys: k}
		var revealed []string
		for _, s := range out {
			r, _ := z.reconstruct(t, s)
			revealed = append(revealed, r)
		}
		return out, revealed
	}
	onePass, onePassRevealed := run(buildOnePass)
	chain, chainRevealed := run(buildChain)

	report := fmt.Sprintf("\nplanted: %d PII, %d secrets\n", plantedPII, plantedSecrets)
	for _, c := range []struct {
		name string
		out  []string
	}{{"chain: tokenize(PII) -> patternredact(credentials)", chain}, {"one pass: tokenize(PII + credentials)", onePass}} {
		report += fmt.Sprintf("  %-52s PII leaked %d, secrets leaked %d\n", c.name, countPII(g, c.out), countSecrets(c.out))
		if countPII(g, c.out) != 0 || countSecrets(c.out) != 0 {
			t.Errorf("%s leaked", c.name)
		}
	}
	t.Log(report)
	if len(onePassRevealed) != len(chainRevealed) {
		t.Fatalf("different shapes: %d vs %d strings", len(onePassRevealed), len(chainRevealed))
	}
	diff := 0
	for i := range onePassRevealed {
		if onePassRevealed[i] != chainRevealed[i] {
			if diff < 3 {
				t.Errorf("string %d differs after reveal:\n one pass %q\n chain    %q", i, onePassRevealed[i], chainRevealed[i])
			}
			diff++
		}
	}
	if diff > 0 {
		t.Errorf("%d strings differ after reveal", diff)
	}
}

// BenchmarkOnePassVsChain: cost per record of the two approaches on the same messages.
func BenchmarkOnePassVsChain(b *testing.B) {
	g := loadGolden(b)
	src := spreadWithSecrets(g)
	for _, c := range []struct {
		name  string
		build func(testing.TB, consumer.Logs) (consumer.Logs, func(), *keys)
	}{{"chain-tokenize-then-patternredact", buildChain}, {"one-pass-tokenize-with-mask-rules", buildOnePass}} {
		b.Run(c.name, func(b *testing.B) {
			head, stop, _ := c.build(b, consumertest.NewNop())
			defer stop()
			for b.Loop() {
				b.StopTimer()
				w := plog.NewLogs()
				src.CopyTo(w)
				b.StartTimer()
				if err := head.ConsumeLogs(context.Background(), w); err != nil {
					b.Fatal(err)
				}
			}
			b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*src.LogRecordCount())/1000, "us/record")
		})
	}
}
