# Test Strategy

All layers run on every PR, including monthly upstream refresh PRs. A refresh PR cannot merge unless all pass.

| Layer | Scope | Tooling |
|---|---|---|
| Unit | Every custom component: `go test -race -cover ./...`; coverage ≥ 80% per component | Go, testify, goleak |
| Generated | `mdatagen` lifecycle and config tests | generated_component_test.go |
| Component integration | Processors on real pdata via `processortest`/`consumertest`; `athenzauth` against fake CA + mock ZTS (token endpoint + JWKS) | Go |
| Golden PII corpus | Labeled samples per data class; precision/recall and false-positive counts per rule pack; expected masks/tokens | Go test + `testdata/golden/` |
| Distribution smoke | Build both binaries; `validate` every shipped config; start; `health_check` returns 200 | Make, shell |
| System e2e (compose) | agent → gateway → mock destination + mock IdP + mock ZTS + swtpm | Docker Compose |
| Performance | `telemetrygen` load; NFR-PERF gates; fail on >10% regression vs last release | telemetrygen, Go bench |
| Supply chain | govulncheck, license check, SBOM generated | CI |

## Required e2e security cases

- Valid agent: data arrives at destination with identity-bound resource attributes.
- Client cert from an unknown CA: TLS handshake rejected.
- Expired Athenz cert: rejected.
- Token not bound to the presented cert (replay from another identity): rejected.
- Principal without policy permission: rejected.
- Agent sets `service.name` of another workload: overwritten by `identitybinding`.
- Token refresh outage: data queued, delivered after recovery, none dropped within queue bounds.
- No secrets at rest: after a full run, scan container filesystems, logs and configs for JWT patterns
  (`eyJ...`) and known test secrets → zero hits.
- Redaction: secrets in log bodies and attributes masked before leaving the agent (asserted at the gateway).
- Tokenization: PII tokenized at the agent; detokenization service round-trips for an authorized caller
  and rejects an unauthorized one.

## Runtime contract for the pipeline

- Health: gateway `health_check` extension on `:13133` (`/` = healthy). Agent also exposes it.
- Build identity: binaries report version via `--version`; the gateway exposes `service.version` in its
  own telemetry. `/startup` deployed-sha checks use this.
- There is no database, no migrations, no UI. Seed = `telemetrygen` traffic plus mock ZTS/IdP fixtures.
