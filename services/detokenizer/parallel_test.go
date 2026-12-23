package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/moolivkkr/opentelemetry-custom/internal/tokencrypto"
)

func TestParallelCoversEveryItemOnce(t *testing.T) {
	for _, n := range []int{0, 1, parallelMin - 1, parallelMin, 2*parallelMin - 1, 2 * parallelMin, 1000, 5000} {
		hits := make([]atomic.Int32, n)
		parallel(n, parallelMin, func(lo, hi int) {
			for i := lo; i < hi; i++ {
				hits[i].Add(1)
			}
		})
		for i := range hits {
			if h := hits[i].Load(); h != 1 {
				t.Fatalf("n=%d: item %d handled %d times", n, i, h)
			}
		}
	}
}

func TestAuditLinesInOrder(t *testing.T) {
	for _, n := range []int{1, parallelMin, parallelMin + 1, 5001} {
		recs := make([]AuditRecord, n)
		var want bytes.Buffer
		enc := json.NewEncoder(&want)
		for i := range recs {
			recs[i] = AuditRecord{Principal: "a<b>", Count: i + 1, Outcome: "revealed"}
			_ = enc.Encode(recs[i])
		}
		var got bytes.Buffer
		if err := NewAuditor(&got).Log(recs...); err != nil || !bytes.Equal(got.Bytes(), want.Bytes()) {
			t.Fatalf("n=%d: err %v, or lines differ from encoding one by one", n, err)
		}
	}
}

// Every kind of token in one large batch: each result and each audit record belongs to its token.
func TestLargeMixedBatch(t *testing.T) {
	e := newLakeEnv(t)
	e.server.SetBatchLimits(1000, 1<<30)
	s := e.newSealer(t)
	const n = 3000
	tokens, want, outcome := make([]string, n), make([]string, n), map[string]string{}
	malformed := 0
	for i := range tokens {
		v := fmt.Sprintf("user-%d", i)
		tok := seal(t, s, []string{"username", "sid"}[i%2], v)
		want[i] = v
		switch {
		case i < 2 || i%50 == 7: // also the first token of each key
			at := len(tok) - 10
			tok = tok[:at] + map[bool]string{true: "B", false: "A"}[tok[at] == 'A'] + tok[at+1:]
			want[i], outcome[tokenHash(tok)] = "!"+errTampered, "error"
		case i%50 == 9:
			tok, want[i] = "tok:nonsense", "!"+errMalformed
			malformed++
		default:
			outcome[tokenHash(tok)] = "revealed"
		}
		tokens[i] = tok
	}
	r := e.batch(t, "alice", batch("", tokens...))
	for i, res := range r.Results {
		got := "!" + res.Error
		if res.Value != nil {
			got = *res.Value
		}
		if got != want[i] {
			t.Fatalf("token %d: got %q, want %q", i, got, want[i])
		}
	}
	seen := map[string]bool{}
	for _, rec := range e.audit.records(t) {
		if rec.TokenSHA256 == "" {
			malformed--
			continue
		}
		if rec.Outcome != outcome[rec.TokenSHA256] || rec.Class == "" || rec.DEKID == "" || rec.Producer == "" {
			t.Fatalf("record %+v, want outcome %q", rec, outcome[rec.TokenSHA256])
		}
		seen[rec.TokenSHA256] = true
	}
	if malformed != 0 || len(seen) != len(outcome) {
		t.Errorf("%d tokens audited of %d, malformed left over %d", len(seen), len(outcome), malformed)
	}
	if strings.Contains(e.audit.String(), "user-") {
		t.Error("a value is in the audit log")
	}
}

func TestCancelledBatchIsAnError(t *testing.T) {
	e := newLakeEnv(t)
	s := e.newSealer(t)
	items := make([]*openItem, 1000)
	for i := range items {
		tok := seal(t, s, "username", "u")
		p, _ := tokencrypto.Parse(tok)
		items[i] = &openItem{tok: tok, parsed: p}
	}
	if err := e.tenant.openAll(t.Context(), items); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := e.tenant.openAll(ctx, items); err == nil {
		t.Fatal("no error after the request ended: missing values would look like empty ones")
	}
}
