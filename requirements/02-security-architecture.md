# Security Architecture

## 1. Credential inventory (the rule: no bearer secret at rest)

| Credential | Where it lives | On disk? |
|---|---|---|
| Device certificate + key | Existing per-host device identity (issuer/storage: see Q-DEVICE) | Pre-existing; used only to sign enrollment proof |
| Athenz identity private key | TPM / vTPM (TSS2 wrapped blob on disk is useless off-device) | No usable secret |
| Athenz X.509 certificate | File or memory | Public; allowed |
| Athenz access token (JWT, cert-bound) | Process memory only | Never |
| Destination tokens (JWT) | Process memory only, per destination | Never |
| Tokenization keys | Fetched from KMS/Vault using Athenz identity; memory only | Never |
| Collector config | URLs, CA bundles, public certs, TPM path | No secrets |

Disallowed upstream patterns: `bearertokenauth.filename`, `bearertokenauth.token`, Athenz SIA
`access_tokens` token files, `oauth2client.client_secret`, any `${env:...}` holding a secret.

## 2. Flows

### 2.1 Enrollment (Phase 3)
```
agent ──(CSR from TPM key + proof signed by device-cert key)──▶ ZTS
ZTS ──(confirm instance)──▶ instance-provider (this project)
instance-provider: verify device cert chain/expiry/revocation, proof signature, instance binding
ZTS ──(Athenz service cert, short-lived)──▶ agent
```
Research item: confirm the current Athenz instance-provider registration and confirm API against the
Athenz docs and `github.com/AthenZ/athenz` (latest seen: v1.12.49, 2026-10-06).

### 2.2 Agent → Gateway (Phase 2)
```
agent exporter (otlp grpc, configtls: cert + TPM key, reload_interval)
  └─ athenzauth client: POST ZTS /oauth2/token over mTLS → cert-bound access token (memory)
       → gRPC metadata "authorization: Bearer <jwt>"
gateway otlp receiver (configtls: client_ca_file = Athenz CA; include_metadata: true)
  └─ athenzauth server: verify mTLS peer cert, JWT sig (JWKS), iss/aud/exp, cnf.x5t#S256 == peer cert,
     Athenz policy (action=write, resource=otel:telemetry.<tenant>) → principal in auth context
  └─ identitybinding processor: overwrite resource attrs from principal
```
Library candidate for policy evaluation: `github.com/AthenZ/athenz-authorizer` (v5.8.5, 2026-09-30).
Keep an `Authorizer` interface so it can be swapped.

### 2.3 Gateway → Destination (Phase 6)
```
exporter/<dest> ── auth: athenzauth/<dest> (exchange mode)
  athenzauth: Athenz token (memory) → RFC 8693 exchange at destination IdP → destination JWT (memory)
```
Fallback when a destination IdP supports mTLS client auth (RFC 8705 `tls_client_auth`):
upstream `oauth2client` with `tls` using the TPM key — verify it accepts an empty `client_secret` first.

## 3. Upstream facts relied on (verified 2026-10-15)

- `configtls` supports TPM-resident TLS keys (`tls.tpm.enabled`, `path`, TSS2 format) and
  `reload_interval`. `path` is not supported on Windows; Windows support needs a spike.
- `extensionauth` (v1.69.0): `Server.Authenticate(ctx, headers)`, `HTTPClient.RoundTripper`,
  `GRPCClient.PerRPCCredentials`. One extension may implement all three.
- gRPC server auth receives a context with the peer (TLS info available); HTTP server auth receives
  `r.Context()` only — hence FR-AUTH-08.
- `oidcauth` is server-side only (validates JWTs); it does not mint tokens.

## 4. Threats to model (input for threat_model_agent)

- Agent spoofs another workload's `service.name`/tenant → FR-AUTH-07.
- Stolen access token replayed from another host → cert binding (FR-AUTH-04).
- Device cert copied to another host → TPM-held Athenz key + instance binding at enrollment.
- Token leaked via logs/core dump/swap → NFR-SEC-01/03/04.
- Malicious regex in rule pack (ReDoS) → Go RE2 is linear-time; still cap pattern count/size.
- Detokenization abuse → separate service, Athenz policy, audit log (FR-TOKEN-06).
- Supply chain: compromised upstream module on refresh → pinned versions, go.sum, govulncheck,
  internal Go proxy, signed artifacts.
- Gateway key exposure on Kubernetes (no TPM in pods) → decision D-GW-KEY.
