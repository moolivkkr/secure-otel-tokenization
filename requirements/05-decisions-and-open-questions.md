# Decisions and Open Questions

## Decided (by the project owner)

| ID | Decision |
|---|---|
| D-LAYOUT | `opentelemetry/contrib` (untouched clone) + `opentelemetry/custom` (this repo) |
| D-CONTRIB-REF | `contrib/` is reference only; builds pull versioned modules from the Go proxy |
| D-CADENCE | Refresh from upstream monthly, on release tags only |
| D-AUTHN | Athenz workload identity; device certificate on every endpoint/server is the enrollment root |
| D-ONE-EXT | One `athenzauth` extension with server, client and exchange roles |
| D-NO-SECRETS-AT-REST | No tokens/JWTs/secrets on any filesystem (NFR-SEC-01) |
| D-TESTS | Full unit tests plus our own system tests covering custom components |

## Defaults to apply in `--auto` mode unless the owner overrides

| ID | Question | Default | Why it matters |
|---|---|---|---|
| D-GW-KEY | Gateway private key on Kubernetes (no TPM in pods) | (a) memory-backed volume (`emptyDir: {medium: Memory}`); propose an upstream `configtls` certificate-provider hook later | (b) in-memory-only needs a wrapped receiver or upstream change |
| D-TRANSPORT | Agent→gateway protocol | OTLP/gRPC only | HTTP auth path can't see the client cert |
| D-ATHENZ-ENV | Athenz for dev/test | Mock ZTS + mock instance provider in compose; optional real Athenz integration test later | Real Athenz is heavy to run locally |
| D-TOKENIZE-ALG | Tokenization algorithm | FF1 (AES-256) with key version prefix | FF3/FF3-1 withdrawn by NIST draft |
| D-KMS | Key source for tokenization | HashiCorp Vault (transit) in dev via compose; interface allows cloud KMS | |
| D-CI | CI system | GitHub Actions | |
| D-SIGNALS | Signals in scope | logs, traces, metrics | |
| D-OS | Agent targets | linux amd64/arm64, windows amd64 | TPM support differs per OS |

## Open questions (record default + flag if unanswered)

- **Q-DEVICE**: Who issues the device certificate (internal PKI, MDM/Intune SCEP, cloud)? Where is its key
  stored (TPM, Windows cert store/CNG, macOS keychain/Secure Enclave, file)? This decides how the agent
  signs the enrollment proof. Default: key accessible as a TPM-backed `crypto.Signer` on Linux/Windows.
- **Q-MACOS**: Are macOS endpoints in scope? `configtls` TPM support does not cover Secure Enclave.
  Default: out of scope for v1.
- **Q-DEST**: Which destinations need custom exporters, and which IdP does each trust?
  Default: one reference HTTPS/JSON exporter + mock IdP.
- **Q-VECTOR**: What does "vector-based regex" mean: one-pass multi-pattern matching (Hyperscan-like) or
  ML/embedding detection? Default: one-pass multi-pattern in pure Go (combined RE2 alternation with named
  groups + validators); Hyperscan (cgo) rejected for v1 because it breaks Windows/cross builds.
- **Q-SCALE**: Real agent event rates and gateway throughput. Default: NFR-PERF values in 01.
- **Q-ATHENZ**: Is there an existing Athenz deployment (ZMS/ZTS) and domain naming convention?
  Default: domain `otel`, services `otel.agent`, `otel.gateway`.
- **Q-REGISTRY**: Where are artifacts published (container registry, package repo)?
  Default: GHCR + GitHub Releases.
