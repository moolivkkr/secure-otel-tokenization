# Secure OpenTelemetry Distribution — Product Requirements

Status: seed for `/startup:init`. Date: 2026-10-15.

## 1. Purpose

Build and operate a custom OpenTelemetry Collector distribution for a customer environment where:

- **Agents** (collector binaries on endpoints and cloud servers) collect telemetry and send it to a
  **Gateway** (collector fleet) that routes it to multiple destinations.
- Every agent and gateway authenticates with **Athenz workload identity**, bootstrapped from the
  **device certificate** that every endpoint and cloud server already has.
- Sensitive data (secrets, tokens, PII, NPI) is **masked or tokenized at the agent** before it
  leaves the host.
- The distribution tracks upstream `opentelemetry-collector-contrib` **monthly**, without modifying it,
  and is rebuilt, tested and republished automatically.

## 2. Repository layout (fixed)

```
opentelemetry/
├── contrib/   # upstream clone, read-only, checked out at a release tag (reference only)
└── custom/    # THIS repository: custom components, OCB manifests, tests, release tooling
```

- `contrib/` is never edited. Builds pull upstream modules by version from the Go module proxy;
  `contrib/` exists for reading source, changelogs and diffs between tags.
- Upstream baseline at project start: contrib **v0.163.0**, core **v1.69.0 / v0.163.0**, Go 1.26+.

## 3. Personas

| ID | Persona | Goal |
|---|---|---|
| P-PLAT | Platform / observability engineer | Builds, configures and releases the agent and gateway |
| P-SEC | Security engineer | Proves identity, authorization and data-protection controls hold |
| P-OPS | Fleet operator | Deploys agents to endpoints/servers and gateways to Kubernetes, rotates credentials |
| P-DATA | Data steward / privacy officer | Defines what is masked vs tokenized; controls who may detokenize |
| P-DEST | Destination owner | Receives telemetry and needs it authenticated with a JWT it trusts |

## 4. Functional requirements

### FR-DIST — Distributions
- FR-DIST-01: The system SHALL produce two collector binaries from OCB manifests: **agent** (minimal
  component subset + custom components) and **gateway** (broad component set + custom components).
- FR-DIST-02: Both manifests SHALL pin every upstream module to a single matching upstream release.
- FR-DIST-03: Custom components SHALL live in `custom/components/<kind>/<name>` as separate Go modules,
  scaffolded with `mdatagen` (`metadata.yaml`) to upstream conventions.
- FR-DIST-04: Production manifests SHALL exclude debug-only components (`debug` exporter, `pprof`,
  `zpages`). A separate `-debug` build MAY include them for non-production use.
- FR-DIST-05: Each binary SHALL embed its own version and the upstream version it was built on.

### FR-ID — Workload identity (Athenz)
- FR-ID-01: An agent SHALL obtain an Athenz service identity X.509 certificate by proving possession of
  the host's **device certificate** to an Athenz **instance provider** operated by this project.
- FR-ID-02: The Athenz identity private key SHALL be generated in and never leave a TPM/vTPM where one
  exists; the device-certificate key SHALL be used only to sign the enrollment proof.
- FR-ID-03: The agent SHALL refresh its Athenz certificate before expiry without restarting.
- FR-ID-04: The instance provider SHALL reject enrollment when the device certificate is expired,
  revoked, not chained to the configured device CA, or does not match the requested instance.

### FR-AUTH — Agent ↔ Gateway authentication and authorization
- FR-AUTH-01: Agent→gateway traffic SHALL use mutual TLS with Athenz-issued certificates.
- FR-AUTH-02: A single custom extension `athenzauth` SHALL implement both the server role (gateway
  receivers) and the client role (agent exporters).
- FR-AUTH-03: In client role, `athenzauth` SHALL obtain an Athenz **certificate-bound** (RFC 8705) access
  token from ZTS over mTLS, hold it **only in memory**, refresh it before expiry, and attach it to each request.
- FR-AUTH-04: In server role, `athenzauth` SHALL verify the token signature (ZTS JWKS), issuer, audience,
  expiry, and that the token's `cnf.x5t#S256` matches the presented client certificate.
- FR-AUTH-05: In server role, `athenzauth` SHALL evaluate Athenz policy (action + resource) and reject
  unauthorized principals with an authentication error and no telemetry accepted.
- FR-AUTH-06: The authenticated principal SHALL be placed in the request auth context.
- FR-AUTH-07: A custom `identitybinding` processor SHALL overwrite configured resource attributes
  (e.g. `service.name`, `host.id`, `tenant`) from the authenticated principal so an agent cannot spoof
  another workload's identity.
- FR-AUTH-08: Agent→gateway SHALL use OTLP/gRPC (the gRPC path exposes the peer certificate to the
  authenticator; the HTTP path does not — verified in core `confighttp/server.go`).

### FR-DEST — Destination authentication and custom exporters
- FR-DEST-01: Exporters to external destinations SHALL authenticate with a JWT minted **in memory** per
  destination (no token, JWT or client secret in config files or on disk).
- FR-DEST-02: `athenzauth` SHALL support an **exchange** mode: exchange the in-memory Athenz token for a
  destination token (RFC 8693 token exchange, or a destination IdP federated with the Athenz issuer).
- FR-DEST-03: Each destination SHALL use its own named auth extension instance (audience, scopes, endpoint).
- FR-DEST-04: Custom exporters SHALL be built on `exporterhelper` (queue, retry, timeout, persistent queue optional).
- FR-DEST-05: The first release SHALL include one reference custom exporter (generic HTTPS/JSON) as the
  template for customer-specific exporters. Specific destinations: see open question Q-DEST.

### FR-REDACT — Pattern redaction processor
- FR-REDACT-01: A custom `patternredact` processor SHALL match many patterns in one pass over attribute
  values, log bodies and span names/events.
- FR-REDACT-02: Patterns SHALL come from versioned **rule packs** (YAML) with per-rule: id, regex,
  optional validator (Luhn, checksum, entropy threshold), action (mask | hash | tokenize), and scope.
- FR-REDACT-03: The processor SHALL support allow-lists that override matches.
- FR-REDACT-04: The processor SHALL emit metrics: matches per rule, bytes scanned, processing latency;
  it SHALL NOT log matched values.
- FR-REDACT-05: Before building, the implementation SHALL record (in an ADR/decision) why upstream
  `redactionprocessor`/`transformprocessor` are insufficient or extend them instead.

### FR-TOKEN — Two-way tokenization (PII/NPI)
- FR-TOKEN-01: A custom `tokenize` processor SHALL replace configured PII/NPI fields with tokens at the agent.
- FR-TOKEN-02: Tokenization SHALL use FF1 format-preserving encryption (NIST SP 800-38G) or a vault
  token mapping. FF3/FF3-1 SHALL NOT be used (removed in SP 800-38G Rev.1 2nd public draft, Feb 2025).
- FR-TOKEN-03: Each data class SHALL be configurable as deterministic (joinable) or randomized.
- FR-TOKEN-04: Tokens SHALL carry a key version so keys can rotate without breaking old tokens.
- FR-TOKEN-05: Tokenization keys SHALL be fetched from KMS/Vault at startup using the Athenz identity and
  held only in memory.
- FR-TOKEN-06: Detokenization SHALL NOT run in any collector pipeline. A separate **detokenization
  service** SHALL perform it, authorized per caller by Athenz policy, with every call audit-logged.

### FR-SYNC — Upstream refresh
- FR-SYNC-01: A monthly scheduled job SHALL detect the latest upstream contrib **release tag** (never `main`),
  update `contrib/`, bump all manifest and custom `go.mod` versions in lockstep, regenerate `mdatagen` code,
  build, run the full test suite, and open a PR containing the upstream changelog excerpt.
- FR-SYNC-02: A refresh PR SHALL NOT merge unless all test layers in `04-test-strategy.md` pass.

### FR-REL — Build and release
- FR-REL-01: Releases SHALL produce: agent binaries (linux amd64/arm64, windows amd64; darwin arm64 if
  in scope) and deb/rpm/msi packages; gateway multi-arch container image.
- FR-REL-02: Every artifact SHALL be signed (cosign), have an SBOM (syft) and SLSA provenance.
- FR-REL-03: Version scheme: own semver; release notes record the upstream contrib version.
- FR-REL-04: CI SHALL run `govulncheck` and fail on reachable known vulnerabilities.

## 5. Non-functional requirements

- NFR-SEC-01: **No bearer token, JWT, client secret or tokenization key is ever written to a filesystem**
  (including config files, token files, logs and core dumps). Config files contain only URLs, public
  certificates, CA bundles and TPM paths.
- NFR-SEC-02: Private keys live in TPM/vTPM where available; otherwise see decision D-GW-KEY.
- NFR-SEC-03: Core dumps disabled for collector processes; processes run as non-root.
- NFR-SEC-04: The Authorization header and token values never appear in logs at any level.
- NFR-PERF-01: Agent: ≤ 2% CPU of one core and ≤ 150 MiB RSS at 1,000 log records/s with redaction and
  tokenization enabled (default; refine via Q-SCALE).
- NFR-PERF-02: Gateway: ≥ 50,000 spans/s per replica with auth + identity binding, p99 added latency ≤ 20 ms.
- NFR-PERF-03: Redaction: ≤ 10 µs p99 per 1 KiB value with 200 active rules.
- NFR-REL-01: Token refresh failure SHALL NOT drop data: exporters queue and retry until a token is
  available (bounded by queue size).
- NFR-REL-02: A monthly refresh SHALL complete (PR opened) without human action when upstream has no
  breaking change affecting custom components.

## 6. Delivery phases (proposed order)

| Phase | Scope | Exit criteria |
|---|---|---|
| 1 | Foundation: repo, agent + gateway manifests, build, compose stack (agent → gateway → mock destination), plain mTLS with a test CA, health checks, refresh script, CI, release snapshot | Both binaries build; e2e passes in compose; refresh script bumps versions in a dry run |
| 2 | Identity & auth: `athenzauth` (server + client), mock ZTS (token endpoint, JWKS), TPM key via swtpm, `identitybinding` processor | Forged identity, wrong CA, expired cert, unbound token all rejected in e2e; no token on disk (checked) |
| 3 | Device-cert enrollment: Athenz instance provider service, agent enrollment client | Enrollment works with a valid device cert; revoked/expired/foreign certs rejected |
| 4 | Pattern redaction processor + golden PII corpus + benchmarks | Corpus precision/recall targets met; NFR-PERF-03 met |
| 5 | Tokenization processor + detokenization service | Round-trip correct; key rotation; unauthorized detokenize rejected |
| 6 | Destination auth (exchange mode) + reference custom exporter | Exporter sends in-memory JWT accepted by mock IdP-protected destination |
| 7 | Release hardening: signing, SBOM, packages, monthly automation live, perf regression gates | Signed artifacts published; scheduled refresh opens a green PR |
