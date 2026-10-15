package integration

import (
	"context"
	"fmt"
	"testing"

	"go.opentelemetry.io/collector/consumer"
	"go.opentelemetry.io/collector/consumer/consumertest"
	"go.opentelemetry.io/collector/pdata/plog"
)

// flatRecords returns the spread batch's records (with their resource attributes folded into each
// record's resource) so batches of any size can be cut from the same messages.
func batchOf(src plog.Logs, n int) plog.Logs {
	out := plog.NewLogs()
	added := 0
	for added < n {
		for _, rl := range src.ResourceLogs().All() {
			for _, sl := range rl.ScopeLogs().All() {
				for _, lr := range sl.LogRecords().All() {
					if added == n {
						return out
					}
					orl := out.ResourceLogs().AppendEmpty()
					rl.Resource().CopyTo(orl.Resource())
					lr.CopyTo(orl.ScopeLogs().AppendEmpty().LogRecords().AppendEmpty())
					added++
				}
			}
		}
	}
	return out
}

// BenchmarkBatchSize: cost per record when a processor receives 1, 10, 100 or 1000 records per
// call - i.e. placed before the batch processor (receiver-sized requests) vs after it (large
// batches). Same messages and same five PII rules for both processors.
func BenchmarkBatchSize(b *testing.B) {
	g := loadGolden(b)
	src := spreadBatch(g)
	for _, cfg := range []string{cfgPattern, cfgTokenize} {
		for _, n := range []int{1, 10, 100, 1000} {
			b.Run(fmt.Sprintf("%s/records-per-call=%d", cfg, n), func(b *testing.B) {
				p, _ := pipeline(b, cfg, consumertest.NewNop())
				defer p.Shutdown(context.Background())
				var next consumer.Logs = p
				batch := batchOf(src, n)
				for b.Loop() {
					b.StopTimer()
					w := plog.NewLogs()
					batch.CopyTo(w)
					b.StartTimer()
					if err := next.ConsumeLogs(context.Background(), w); err != nil {
						b.Fatal(err)
					}
				}
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N*n)/1000, "us/record")
				b.ReportMetric(float64(b.Elapsed().Nanoseconds())/float64(b.N)/1000, "us/call")
			})
		}
	}
}
