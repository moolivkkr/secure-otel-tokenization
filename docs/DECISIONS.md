# Decisions

## D-REDACT-ENGINE — Pattern redaction: custom one-pass engine, not upstream `redactionprocessor`

Status: accepted for exploration (2026-10-15). Satisfies FR-REDACT-05; resolves Q-VECTOR's default.

### Context

FR-REDACT needs many patterns matched in one pass, rule packs with validators, allow-lists, and
per-rule metrics. NFR-PERF-03 sets a budget of ≤ 10 µs p99 per 1 KiB value with 200 active rules.

Q-VECTOR asked what "vector-based regex" means. We read it as **one-pass multi-pattern matching**,
the job Hyperscan does with SIMD, implemented in pure Go. Hyperscan itself (cgo) stays rejected
for v1 because it breaks Windows and cross-compiled builds.

### Why not upstream (contrib v0.163.0)

- `redactionprocessor` runs each `blocked_values` regex over each value in a loop
  (`processor.go:483-508`), so a value costs N regex passes. It has no validators
  (Luhn, mod-97, entropy), no rule packs or rule ids, and no per-rule match metrics.
- `transformprocessor` / OTTL `replace_pattern` is also one regex per statement per value.
- A single alternation of all rules is not a fix in Go. `regexp` has no lazy DFA, so a large
  alternation runs on the NFA. Measured, it is *slower* than looping over the rules (table below).

### Decision

Build `components/processor/patternredactprocessor` around `internal/engine`, which derives a
cheap **necessary condition** for each rule from its parsed regex (`regexp/syntax`). Each condition
is sound: if it fails, the regex cannot match. There are three kinds:

1. **Literals.** Every match contains one of a set of literals (`AKIA`, `ghp_`, `password`).
   One Aho-Corasick DFA pass over the ASCII-lowercased value checks every rule's literals at once.
2. **Runs.** If a rule's regex uses only classes and literals, every match is a contiguous run
   of at least `minLen` bytes from one byte alphabet. For example, a card number is 13 or more
   bytes of `[0-9 -]`. Runs for up to 64 alphabets are found in one pass with a per-byte 64-bit
   group mask.
3. **Minimum length** (and a byte class as a fallback).

Only rules whose condition holds run their regex. Rules with a run condition run the regex only
on each qualifying run, plus one byte of context so `\b` is unchanged, not on the whole value.

Unicode case folding is handled explicitly. Go's `(?i)` matches `ſ` (U+017F) for `s` and `K`
(U+212A) for `k`, so a value can match without containing the ASCII literal. Rules affected by
this bypass the literal filter whenever the value contains non-ASCII bytes.

Correctness guard: a differential test and a fuzz target compare every output against the same
engine with all filtering disabled. They cover the default pack and the 200-rule set. The
generated inputs include case variants, Unicode folds, and secrets embedded in noise.

### Measurements

Apple M5 Ultra, Go 1.27.1, 200 rules (28 real + 172 synthetic, shaped like gitleaks rules),
1 KiB JSON log values, single goroutine:

| Approach | clean value | value with 2 secrets |
|---|---|---|
| Loop over all rules (upstream style) | 2.12 ms | 2.10 ms |
| One combined alternation regex | 2.60 ms | 2.58 ms |
| **Engine (this decision)** | **4.6 µs** | **7.1 µs** |

NFR-PERF-03 gate (`PERF_GATE=1 go test -run TestNFRPerf03`): p99 7.1 µs clean,
8.2 µs with 5% dirty values, 10.1 µs when every value is dirty (that case is not gated).

### Consequences and open points

- These numbers come from a fast desktop CPU. Agent hosts are slower. Before accepting
  NFR-PERF-03 the gate must run on a reference agent host class (Q-SCALE).
- The 172 synthetic rules model the shape of a large rule set, not real vendor formats. Re-measure
  once the production rule pack exists.
- Rules that defeat every filter (e.g. `password\s*=\s*\S+`-style rules with a wide value class)
  still run their regex on the whole value, but only when their literal occurs. A rule with no
  literal and no run condition runs on every value; `TestPrefilterKinds` fails if the default pack
  gains one.
- `action: hash` uses HMAC-SHA256 with an in-memory key (NFR-SEC-01). With no key supplied, a
  random per-process key is used, so hashes do not join across agents or restarts. A shared key
  needs the KMS path from FR-TOKEN-05.
- `action: tokenize` takes a `Tokenizer` interface; phase 5 provides it. If tokenization fails,
  the value is masked instead (fail closed).
