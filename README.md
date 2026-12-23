# Secure telemetry tokenization for OpenTelemetry

OpenTelemetry Collector components that keep PII and secrets out of telemetry by handling them on the endpoint, before anything leaves the machine:

- **PII is tokenized.** Card numbers, SSNs, email addresses, IBANs and phone numbers become encrypted tokens. Authorized analysts can reveal them one at a time, tied to a case.
- **Secrets are masked.** Cloud keys, API tokens, passwords and private keys become `[REDACTED:<rule-id>]` and can never be revealed.
- **Analysts can still pivot.** The same value always produces the same index, so you can correlate records without revealing anything.

Both steps happen in one pass of a vector-based, multi-pattern regex engine. On the same rules and the same messages it uses 1.8–9.3× less CPU than OpenTelemetry's default `redactionprocessor`.

```
 endpoint (EC2)                                  central
┌──────────────────────────────┐        ┌───────────────────┐       ┌──────────────┐
│ app logs ─► cyber-otel agent │ mTLS   │ gateway collector │ ────► │ destinations │
│   tokenize (logs)            │ ─────► │ patternredact     │       └──────────────┘
│   patternredact (traces,     │        └───────────────────┘
│                  metrics)    │                                   ┌──────────────┐
└──────────────────────────────┘   wrapped data keys ────────────► │ detokenizer  │ ◄── analyst
                                                                   │ (reveal)     │     reveal
                                                                   └──────────────┘
```

## Results at a glance

These were measured in the development environment on 16 October 2026 (45-run load matrix). The same matrix on target AWS EC2 instance types is part of the wider test plan.

| | Result |
| --- | --- |
| PII leaked | 0 of 4,230 planted values; 0 in 36 redacting load runs |
| Agent CPU, 1 KiB records at 1,000 logs/s | October: 1.7% of a 2-vCPU instance (halved from a 2,000/s run). Measured directly in December: 5.5% of total CPU, of which forwarding alone is 3.4%; tokenization adds about 2 points. 8 KiB records come to about 8–10% (estimate) |
| Agent memory | 53–118 MiB peak RSS; tokenizing adds at most 6 MiB over no processing |
| Engine latency, 1 KiB value, 200 rules | 4.6 µs (2.12 ms with per-rule regex) |
| Records lost | 0 across certificate rotation and a 130 s key-service outage |
| Reveal | 0.81 ms warm, 22 ms on the first call |

## Repository layout

| Path | Contents |
| --- | --- |
| [components/processor/tokenizeprocessor](components/processor/tokenizeprocessor) | `tokenize` processor for logs: tokenizes PII and masks secrets in one pass |
| [components/processor/patternredactprocessor](components/processor/patternredactprocessor) | `patternredact` processor for logs, traces and metrics: masks only |
| [components/extension](components/extension) | Key providers: `devtokenkeys` (static dev keys) and `athenzkeys` (workload identity) |
| [internal/patternengine](internal/patternengine) | The one-pass engine and the built-in rule packs (`rulepacks/`) |
| [services/detokenizer](services/detokenizer) | Key registry and reveal service, plus a CLI (`keygen`, `kms-setup`, `agent-keyset`, `serve`, `reveal`) |
| [internal/tokencrypto](internal/tokencrypto) | Token format and HPKE data-key wrapping (ML-KEM-1024 + P-384) |
| [internal/kmskeys](internal/kmskeys) | Reveal keys held in AWS KMS, and `kmslocal`, a local KMS speaking the AWS KMS protocol (development only) |
| [distributions](distributions) | Collector builds: `redact-dev` (localhost), `cyber-otel-dev` (agent), `gateway-dev`, `lakehouse-dev` (files to S3) |
| [lakehouse](lakehouse) | Telemetry in Iceberg on S3, with tokens revealed inside a Spark `SELECT` according to the signed-in user |
| [test](test) | Integration, comparison, performance and load tests |
| [docs](docs) | User guide, design documents, presentation and raw results |

## Quick start

You need Go 1.26 or later. The local build takes the OpenTelemetry Collector Builder (OCB) `v0.163.0` from the Go module proxy.

```sh
make smoke-tokenize-dev
```

This builds the localhost collector, the detokenizer and `telemetrygen`. It then sends logs containing a card number, an email address, an SSN and an AWS key, and checks that:

- only tokens and masks leave the collector
- an analyst can reveal each token
- anyone else gets a 403
- the audit log records every attempt and never holds cleartext

It runs entirely on loopback with static dev keys, so you don't need any identity services.

To run the same flow with the reveal keys in KMS (ML-KEM-1024 + P-384, unwrapped only inside KMS):

```sh
make kms-e2e
```

This uses `kmslocal`, a local KMS that speaks the AWS KMS protocol, and checks the key-admin/service split. Switching to AWS KMS is configuration only (standard AWS region, endpoint and credential settings); see [KMS: local and AWS](docs/user-guide.md#kms-local-and-aws).

To store telemetry in Iceberg tables and reveal tokens from Spark SQL (endpoint security and payment logs, needs Docker):

```sh
make lakehouse-e2e
```

See [lakehouse/README.md](lakehouse/README.md). This runs on open-source Spark; the Databricks deployment is designed but has not been run.

To demonstrate it with a larger saved data set, prepared investigation queries and a load test, see [lakehouse/demo/README.md](lakehouse/demo/README.md).

For the manual steps, configuration, rule packs, revealing tokens, metrics and production deployment, see the **[user guide](docs/user-guide.md)**.

## Further reading

- [User guide](docs/user-guide.md): how to run, configure and operate the components
- [Design documents](docs/design): technical specification (with the full configuration reference in Appendices C–E), proposal and white paper
- [Presentation](docs/Secure%20Telemetry%20Tokenization.pdf): iterations, architecture and endpoint resource use ([PPTX](docs/Secure%20Telemetry%20Tokenization.pptx)) (October 2026)
- [Presentation, December 2026 update](docs/presentation/v2/source): adds the tokenization flow, false-positive handling and the performance matrix, and corrects the CPU budget figures; with an appendix on the lakehouse demo: its data, a live run-through with links to each query, and its performance ([PDF](docs/presentation/v2/Secure%20Telemetry%20Tokenization%20-%20December%202026.pdf), [PPTX](docs/presentation/v2/Secure%20Telemetry%20Tokenization%20-%20December%202026.pptx)); built by `scripts/build-deck-v2.py`, then `scripts/build-deck-demo.py`, then `scripts/export-deck.js` and `scripts/export-deck.py`
- [Raw results](docs/results/2026-10-16): load matrix, identity timings and live test summaries
- [Performance matrix after the post-quantum switch, 2026-12-22](docs/results/2026-12-22/report.html): same 99 runs rerun after moving data-key wrapping to ML-KEM-1024 + P-384 with reveal keys in AWS KMS; cost per record within run-to-run noise, startup +8–11 ms ([DOCX](docs/results/2026-12-22/report.docx), [Markdown](docs/results/2026-12-22/report.md), [raw data](docs/results/2026-12-22/raw)); compare runs with `scripts/perf-compare.py`
- [Performance matrix results, 2026-12-21](docs/results/2026-12-21/report.html): none vs basic vs advanced tokenization across cores, rates, record sizes, PII values and decoys ([DOCX](docs/results/2026-12-21/report.docx), [Markdown](docs/results/2026-12-21/report.md), [deck source](docs/results/2026-12-21/deck), [raw data](docs/results/2026-12-21/raw)); regenerate with `make perf-matrix`, `scripts/perf-report.py` and `scripts/perf-deck.py`
