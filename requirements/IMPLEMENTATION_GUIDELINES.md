# Implementation Guidelines (seed)

Project type: **Go library + collector distribution (pipeline/CLI)**. No web frontend, no mobile app,
no database, no migrations.

## 1. Tech Stack

| Layer | Technology | Version | Notes |
|---|---|---|---|
| Language | Go | 1.26+ (local 1.27.1) | Match upstream `go` directive |
| Collector core | go.opentelemetry.io/collector/* | v1.69.0 (stable) / v0.163.0 | Lockstep with contrib |
| Collector contrib | github.com/open-telemetry/opentelemetry-collector-contrib/* | v0.163.0 | Reference clone at `../contrib` |
| Builder | go.opentelemetry.io/collector/cmd/builder (OCB) | v0.163.0 | Pinned via `go tool` |
| Scaffolding | go.opentelemetry.io/collector/cmd/mdatagen | v0.163.0 | |
| JWT/JWKS | github.com/go-jose/go-jose/v4 | latest stable | Verify + parse JWK |
| Athenz policy | github.com/AthenZ/athenz-authorizer/v5 | v5.8.5 | Behind `Authorizer` interface |
| Athenz clients | github.com/AthenZ/athenz (clients/go/zts) | v1.12.49 | ZTS token + instance APIs |
| TPM | github.com/google/go-tpm, go-tpm-keyfiles | latest | Same family upstream configtls uses |
| FPE | FF1 implementation (vetted library or in-house per NIST SP 800-38G) | — | Decision recorded as ADR |
| Tests | testify, goleak, processortest, consumertest | per upstream | |
| Local env | Docker Compose; swtpm; mock ZTS; mock IdP; Vault dev | — | |
| Release | GoReleaser, cosign, syft, SLSA generator | latest | |
| CI | GitHub Actions | — | |

## 2. Architecture Overview

- Pattern: collector distribution (two binaries) + two small services (Athenz instance provider,
  detokenization service).

```mermaid
flowchart LR
  subgraph Host[Endpoint / cloud server]
    A[agent collector\npatternredact, tokenize\nathenzauth client]
    T[(TPM)]
    A --- T
  end
  ZTS[Athenz ZTS]
  IP[instance-provider]
  G[gateway collector\nathenzauth server\nidentitybinding\ncustom exporters]
  IDP[destination IdP]
  D[destinations]
  DT[detokenization service]
  A -- enroll --> ZTS -- confirm --> IP
  A -- OTLP/gRPC mTLS + cert-bound JWT --> G
  G -- token exchange --> IDP
  G -- JWT --> D
  DT -. Athenz-authorized callers .- D
```

## 3. Component Inventory

| Component | Path | Responsibility | Depends On |
|---|---|---|---|
| agent distribution | `distributions/agent/manifest.yaml` | Minimal agent binary | components below |
| gateway distribution | `distributions/gateway/manifest.yaml` | Gateway binary | components below |
| athenzauth extension | `components/extension/athenzauthextension` | Server/client/exchange auth | ZTS, JWKS, TPM |
| identitybinding processor | `components/processor/identitybindingprocessor` | Overwrite resource attrs from principal | athenzauth context |
| patternredact processor | `components/processor/patternredactprocessor` | One-pass multi-pattern masking with rule packs | — |
| tokenize processor | `components/processor/tokenizeprocessor` | FF1/vault tokenization | KMS/Vault via Athenz identity |
| reference exporter | `components/exporter/httpjsonexporter` | Template destination exporter | exporterhelper, athenzauth |
| instance provider | `services/instanceprovider` | Validate device-cert enrollment for ZTS | device CA, CRL/OCSP |
| detokenization service | `services/detokenizer` | Authorized detokenization with audit | Athenz policy, KMS |
| mock ZTS / mock IdP | `test/mocks/*` | Test doubles for e2e | — |
| refresh tooling | `scripts/refresh-upstream.sh` | Monthly bump | gh, go |

## 4. Design Constraints

- Follow upstream component conventions: `metadata.yaml` + `mdatagen`, `factory.go`, `config.go` with
  `Validate()`, `configopaque.String` for any sensitive field, `zap` logging, goleak in tests.
- Never log token values or the Authorization header. Never write tokens/keys to disk (NFR-SEC-01).
- Each component is its own Go module; manifests reference them with `replaces:` to local paths.
- Coverage ≥ 80% per custom component; race detector on.
- No changes to `../contrib`. If an upstream change is needed, write it as an upstream proposal doc.
- Record significant choices (FF1 library, Authorizer library, D-GW-KEY) in `docs/DECISIONS.md`.

## 5. Local Dev Environment

| Service | Port | Start Command |
|---|---|---|
| gateway (OTLP gRPC) | 4317 | `docker compose -f deploy/compose/compose.yaml up` |
| gateway health_check | 13133 | same |
| agent health_check | 13134 | same |
| mock ZTS (token, JWKS, cert) | 4443 | same |
| mock IdP (token exchange) | 8443 | same |
| mock destination | 9443 | same |
| Vault dev | 8200 | same |
| swtpm | socket | same |

APP_BASE_URL for pipeline health/acceptance: `http://localhost:13133`.
