# User guide

This guide shows how to build, run, configure and operate the tokenization components for the OpenTelemetry Collector. For the design rationale and the full configuration reference, see the [technical specification](design/technical-specification.md) (Appendix C covers the agent, D the gateway, E the detokenizer).

## Contents

1. [How it works](#1-how-it-works)
2. [Components and builds](#2-components-and-builds)
3. [Prerequisites](#3-prerequisites)
4. [Try it on localhost](#4-try-it-on-localhost)
5. [Configure the tokenize processor](#5-configure-the-tokenize-processor)
6. [Configure patternredact for traces and metrics](#6-configure-patternredact-for-traces-and-metrics)
7. [Write your own rule pack](#7-write-your-own-rule-pack)
8. [Reveal a token](#8-reveal-a-token)
9. [Monitor it](#9-monitor-it)
10. [Test and benchmark](#10-test-and-benchmark)
11. [Moving to production](#11-moving-to-production)
12. [Troubleshooting](#12-troubleshooting)

## 1. How it works

The agent processes logs on the endpoint before they are sent anywhere. In one pass over each string value, it does three things:

- It **tokenizes** PII that matches a `tokenize` rule. Each value is encrypted with AES-256-GCM under a per-agent, per-class data key, and replaced with a token.
- It **masks** secrets that match a `mask` rule. The value is replaced with `[REDACTED:<rule-id>]` and can never be recovered.
- It leaves everything else untouched.

A token looks like this:

```
tok:card:v1:<index>.<dek-id>.<ciphertext>~
```

| Part | Meaning |
| --- | --- |
| `card` | Data class. Reveal permission is granted per class. |
| `v1` | Class key version. |
| `<index>` | HMAC of the value. The same value always gives the same index, so analysts can search and correlate without revealing. |
| `<dek-id>` | Which data key encrypted it. |
| `<ciphertext>` | The encrypted value. The token header is bound as associated data. |

Data keys rotate every 4 hours by default, and the agent also creates a new one on every restart. Each data key is wrapped with HPKE to the class's public key, then registered with the detokenizer. The wrap is post-quantum: a hybrid of ML-KEM-1024 and P-384, so a registry copied today stays closed even to a future quantum computer. Values themselves are encrypted with AES-256-GCM. The agent only ever holds public keys, so it can't reveal anything it has tokenized.

The processor **fails closed**. If a value can't be tokenized (for example, no valid data key), it is masked rather than passed through.

Traces and metrics go through `patternredact`, which masks only. Tokenization applies to logs.

## 2. Components and builds

| Component | Type | Where it runs | Purpose |
| --- | --- | --- | --- |
| `tokenize` | processor | agent | Logs: tokenizes PII and masks secrets in one pass |
| `patternredact` | processor | agent, gateway | Logs, traces, metrics: masks only |
| `devtokenkeys` | extension | dev only | Key provider using static keys from a local file |
| `athenzkeys` | extension | agent | Key provider using workload identity |
| `detokenizer` | service and CLI | central | Holds the wrapped data-key registry, serves class public keys, reveals tokens |

The collector distributions are built with OCB `v0.163.0`. All builds go to `_build/`.

| Distribution | Make target | Use |
| --- | --- | --- |
| `redact-dev` | `make build-redact-dev` | Localhost: plain OTLP on loopback, no authentication. Also includes OpenTelemetry's `redactionprocessor`, for side-by-side comparisons. |
| `cyber-otel-dev` | `make build-cyber-otel-dev` | Endpoint agent: `filelog` and OTLP receivers, `tokenize`, `patternredact`, both key providers. |
| `gateway-dev` | `make build-gateway-dev` | Gateway: authenticates agents, applies `patternredact`, exports over OTLP. |

All three are **dev builds**. They include the `debug` exporter, and the agent build also includes `devtokenkeys`. See [Moving to production](#11-moving-to-production).

## 3. Prerequisites

- Go 1.26 or later.
- Network access to the Go module proxy for the first build.
- `curl` and `python3` for the smoke scripts.
- The source of **identity-platform**, checked out as a sibling repository: the detokenizer needs it to compile, so the localhost path in section 4 needs it too. The [README](../README.md#get-the-code) has the layout.
- For the `live-*` targets: also certificates from **pki-platform**, checked out the same way.

## 4. Try it on localhost

### One command

```sh
make smoke-tokenize-dev
```

This builds everything, runs the flow below and prints a `PASS`/`FAIL` line for each check.

### Step by step

Build:

```sh
make build-redact-dev detokenizer telemetrygen
mkdir -p _build/dev-keys
```

**1. Generate dev keys.** This creates `agent.json`, which holds the public and index keys the agent uses, and `service.json`, which holds the private reveal keys that only the detokenizer may hold.

```sh
_build/detokenizer keygen -agent _build/dev-keys/agent.json -service _build/dev-keys/service.json
# optional: -classes card,ssn,email,iban,phone   -version 1
```

**2. Write a reveal policy.** Groups list principals. With no `grants:` section, the `cyber-analyst` group may reveal every class.

```sh
cat > _build/dev-keys/policy.yaml <<'EOF'
groups:
  cyber-analyst: [analyst.alice, analyst.bob]
# grants:
#   - group: cyber-analyst
#     action: reveal
#     classes: [card, email]     # or ["*"]
EOF
```

**3. Start the detokenizer.** By default it listens on `127.0.0.1:8480`.

```sh
_build/detokenizer serve -keys _build/dev-keys/service.json -policy _build/dev-keys/policy.yaml \
  -registry _build/dev-keys/registry.jsonl -audit _build/dev-keys/audit.jsonl
```

**4. Start the collector** in a second terminal:

```sh
DEV_AGENT_KEYSET=_build/dev-keys/agent.json \
  _build/redact-dev/otelcol-redact-dev --config distributions/redact-dev/config-tokenize.yaml
```

**5. Send a log** containing PII and a secret, from a third terminal:

```sh
_build/telemetrygen logs --otlp-endpoint 127.0.0.1:4317 --otlp-insecure --logs 1 \
  --body "refund card 4111 1111 1111 1111 for alice.smith@example.com ssn 123-45-6789 via key AKIAABCDEFGHIJKLMNOP"
```

The collector's `debug` output shows a body like this:

```
refund card tok:card:v1:…~ for tok:email:v1:…~ ssn tok:ssn:v1:…~ via key [REDACTED:aws-access-key-id]
```

**6. Reveal a token.** See [section 8](#8-reveal-a-token).

## 5. Configure the tokenize processor

Here is a minimal agent configuration:

```yaml
extensions:
  devtokenkeys:                          # dev only; production uses athenzkeys
    agent_keyset: ${env:DEV_AGENT_KEYSET}
    registry_endpoint: http://127.0.0.1:8480/v1/deks

processors:
  tokenize:
    key_provider: devtokenkeys
  batch:

service:
  extensions: [devtokenkeys]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [tokenize, batch]      # put tokenize first, before anything that copies or exports values
      exporters: [otlp]
```

| Setting | Default | Meaning |
| --- | --- | --- |
| `key_provider` | required | The extension that supplies class keys and registers data keys |
| `include_pii_pack` | `true` | Built-in PII pack: card, ssn, email, iban, phone are tokenized |
| `include_credentials_pack` | `true` | Built-in credentials pack: cloud and SaaS keys, tokens, passwords, private keys are masked |
| `rule_packs` | none | Extra rule pack files (see [section 7](#7-write-your-own-rule-pack)) |
| `resource_attributes` | `true` | Also scan resource attribute values |
| `rotation_interval` | `4h` | Data key lifetime. Minimum `1m`. |
| `max_key_age` | `24h` | How long a data key stays in use if its successor can't be registered. After that, values of that class are masked. Must be at least `rotation_interval`. |
| `field_rules` | none | Rules for named fields: tokenize or mask the whole value of a key, or what a pattern finds in it. Each rule has `id`, `class` or `action: mask`, and either `keys` or `pattern`. With `replace_elsewhere: true` the value is also replaced in the record's other text. |
| `no_index_classes` | none | Classes whose tokens carry no index, for values that must not be linkable, such as the last four digits of a card |
| `producer` | hostname | Identifies this machine on registered data keys |
| `max_rules` | `1000` | Upper bound on the rules a pack can make the collector compile |
| `max_pattern_length` | `4096` | Upper bound on any single regex |

**Keep the credentials pack on.** It costs nothing extra, because both packs run in the same pass, and it catches secrets that end up in logs by accident.

## 6. Configure patternredact for traces and metrics

```yaml
processors:
  patternredact:                 # built-in default pack: credentials and PII, all masked
  # patternredact:
  #   include_default_pack: false
  #   rule_packs: [/etc/otel/rules/custom.yaml]
  #   resource_attributes: true

service:
  pipelines:
    traces:  { receivers: [otlp], processors: [patternredact, batch], exporters: [otlp] }
    metrics: { receivers: [otlp], processors: [patternredact, batch], exporters: [otlp] }
```

`patternredact` needs either `include_default_pack: true`, which is the default, or at least one entry in `rule_packs`.

## 7. Write your own rule pack

A rule pack is a YAML file. Unknown fields are rejected, so a typo can't silently disable a rule.

```yaml
name: acme
version: "1.0.0"
rules:
  - id: employee-id
    class: employee_id            # tokenize: the class selects keys and reveal permission
    regex: '\bEMP-[0-9]{6}\b'
    action: tokenize
  - id: session-cookie
    regex: '(?i)session=(?P<secret>[A-Za-z0-9]{32})'   # only the "secret" group is replaced
    action: mask                  # default action
    replacement: '[REDACTED:session]'
    scope: [attributes, log_body]
  - id: high-entropy-blob
    regex: '\b[A-Za-z0-9+/]{40,}\b'
    validator: entropy
    min_entropy: 4.5
allow:
  - literal: "4111 1111 1111 1111"    # a known test card, left as is
  - regex: '^AKIAIOSFODNN7EXAMPLE$'   # must match the whole matched text
```

| Field | Values |
| --- | --- |
| `action` | `mask` (default), `tokenize`, `hash` |
| `class` | The data class for `tokenize`. Defaults to the rule `id`. The detokenizer must have keys for it: `keygen -classes …`. |
| `validator` | `luhn`, `card`, `iban`, `us_ssn`, `entropy` (with `min_entropy` in bits per byte). Validators cut false positives. |
| `scope` | `attributes`, `log_body`, `span_name`, `span_events`. Defaults to all. |
| `replacement` | Mask text. Defaults to `[REDACTED:<id>]`. |

Then load the pack:

```yaml
processors:
  tokenize:
    key_provider: devtokenkeys
    rule_packs: [/etc/otel/rules/acme.yaml]
```

Never put a secret under a `tokenize` rule. A revealable token would hand live credentials to anyone with reveal rights. Credentials belong under `mask`.

The built-in packs are in [internal/patternengine/rulepacks](../internal/patternengine/rulepacks) and make good examples.

### Cutting false positives

After a rule's regex and validator match, each candidate goes through a false-positive stage. A check that fails drops the candidate, and the engine then retries inside it, so a real value can't hide behind a longer rejected one. Field names follow the DLP composer schema, so composer content maps across field for field. The checks only run on candidate matches, so values without one pay nothing.

On a rule:

| Field | Drops the match when… |
| --- | --- |
| `ignore_expressions`, `exclude_expressions` | Any of these regexes finds a match in the matched text |
| `match_starts_with`, `match_ends_with`, `match_contains` | The text matches none of the list (case-sensitive; lists are ANDed) |
| `match_not_contains` | The text contains any of the list |
| `whole_word_only` | A neighbouring byte is a word byte, so `123456789` inside `123456789012` is not a match |
| `proximity` | `context_required` is set and none of `context_keywords` is within `distance_chars` bytes (default 300) in `search_direction` (`both`, `before` or `after`); or one of `negative_keywords` is within `negative_distance` bytes (default 100) |
| `suppression_refs` | A named suppression below applies |

Suppressions are listed at pack level and apply to the rules that name them in `suppression_refs`, plus every rule whose id or class is in `applies_to_entity_types`:

```yaml
suppressions:
  - id: phone-business-ids
    applies_to_entity_types: [phone]        # rule ids or classes
    prefix_patterns: ['(?i)(order|invoice|fax)[\s#:]*$']   # searched in the bytes before the match
    prefix_distance: 30
    suffix_patterns: ['^(?i)\s*\(fax\)']    # searched in the bytes after the match
    suffix_distance: 20
    suppress_keywords: [tracking, routing number]
    keyword_distance: 60
    keyword_match: whole_word               # or substring
    known_fp_values: ['5550100000']
    suppress_in_url: true                   # after a scheme://
    suppress_in_file_path: true
    suppress_inside_patterns:               # inside a match, or its "zone" group
      - 'arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(?P<zone>[0-9]{12}):'
```

The rules for suppressions:

- **Secrets are protected.** A suppression with no `applies_to_entity_types` covers every tokenize and hash rule, but never a mask rule. Suppressing a secret pattern by its context would let a credential through, so a mask rule is only suppressed when it is named explicitly.
- **Prefer narrow zones.** `suppress_in_url` stops a value being tokenized anywhere in a URL after the scheme, including an email address in a query string. Use `suppress_inside_patterns` with a `zone` group to exempt just one field. The built-in PII pack does this for the 12-digit account field of an ARN, so a session email in the same ARN is still tokenized.
- **Start inside patterns with a literal.** An inside pattern is searched across the whole value, once per value that has a candidate match. Values without the pattern's required literal (`arn:aws` above) skip it entirely. When the literal is present, a pattern that *starts* with it lets Go's regex engine jump straight to each occurrence. A leading `\b` or character class makes it step through every byte instead: on an 8 KiB value, the ARN pattern took 0.8 µs without `\b` and 83 µs with it.
- **Composer fields with no meaning here are rejected, not ignored.** That covers scoring (`score_penalty`, `confidence_delta`, `penalize`) and email, HTML or code-block structure. A rule pack that sets them fails to load.

## 8. Reveal a token

Each request reveals one token. A case ID is required, every attempt is audited without the value, and each principal is rate-limited (30 reveals a minute by default; set it with `serve -rate`).

**In dev mode**, identity comes from a header and the service only accepts loopback connections:

```sh
curl -s -H "X-Dev-Principal: analyst.alice" -H "Content-Type: application/json" \
  -d '{"token":"tok:card:v1:…~","case_id":"CASE-42"}' http://127.0.0.1:8480/v1/reveal
# {"value":"4111 1111 1111 1111","class":"card","producer":"<host>"}
```

| Response | Meaning |
| --- | --- |
| `200` | Revealed |
| `400` | Missing case ID, or a malformed token |
| `403` | The principal isn't granted `reveal` on this class |
| `429` | Rate limit reached |

**With workload identity**, the analyst authenticates with a workload certificate and a role token, and the CLI handles both:

```sh
_build/detokenizer reveal -cert analyst.pem -key analyst.key -tenant <tenant> -role cyber-analyst \
  -zts-url <identity-service-url> -zts-ca <ca.pem> -endpoint https://<detokenizer> -ca <ca.pem> \
  -case CASE-42 -token 'tok:card:v1:…~'
```

To pivot without revealing, search your log store for the `<index>` part of a token. Every record carrying the same value shares it.

### Many tokens at once, from Spark

`/v1/reveal` also takes a batch: `{"case_id","query_id","tokens":[...]}`, up to 5,000 tokens. Each user calls it with their own short-lived credential, which `detokenizer user-login` obtains from their long-term certificate:

```sh
_build/detokenizer user-login -user-cert alice.pem -user-key alice.key -tenant <tenant> -role cyber-analyst \
  -zts-url <identity-service-url> -zts-ca <ca.pem> -out <dir>
```

The Spark functions `detok` and `detok_text` read that directory and send the batches; see [lakehouse/README.md](../lakehouse/README.md) and the exact contract in [lakehouse/CONTRACTS.md](../lakehouse/CONTRACTS.md). A service that asks on behalf of a user (`on_behalf_of`) is refused unless the detokenizer runs with `-allow-delegation`.

## 9. Monitor it

Each processor publishes collector internal metrics. The localhost config serves them at `127.0.0.1:8888/metrics`, with health on `:13133`. Values themselves are never recorded.

| Metric | Watch for |
| --- | --- |
| `processor_tokenize_tokens` (by `class`) | Tokens issued. A sudden drop to zero can mean logs changed format. |
| `processor_tokenize_masked` (by `rule_id`) | Secrets masked. A spike usually means a leaking application. |
| `processor_tokenize_failures` | Values masked because tokenization failed. **Alert on any sustained increase**: usually the key service is unreachable and keys are ageing out. |
| `processor_tokenize_duration` | Batch processing time (histogram, ms). |
| `processor_tokenize_bytes_scanned` | Input volume. |

The detokenizer exposes `/healthz` and writes one JSONL audit record per reveal attempt.

## 10. Test and benchmark

| Command | What it does |
| --- | --- |
| `make test` | Unit tests for the engine and `patternredact`, with the race detector |
| `make test-integration` | Golden corpus, long and dense messages, round-trip property tests |
| `make bench` / `make perf-gate` | Engine benchmarks. `perf-gate` enforces p99 ≤ 10 µs per 1 KiB value with 200 rules. |
| `make compare` | **Baseline comparison**: no processing vs OpenTelemetry's `redactionprocessor` vs `patternredact` vs `tokenize`, with the same rules on identical logs. Reports leaks, false positives, reversibility and throughput. |
| `make compare-binary` | The same comparison through the real collector binary over OTLP |
| `make compare-onepass` | One `tokenize` pass vs a `tokenize` → `patternredact` chain |
| `make bench-processors` | Processor benchmarks on 100-record batches |
| `make smoke-redact-dev` / `make smoke-tokenize-dev` | Localhost end-to-end checks |
| `make kms-e2e` | End to end with the reveal keys in KMS (local KMS by default; see [KMS: local and AWS](#kms-local-and-aws)) |
| `make load-e2e`, `make live-rotation`, `make live-keyoutage`, `make idperf` | Load matrix and live resilience runs. These need the identity services. |

Results from 16 October 2026 are in [results/2026-10-16](results/2026-10-16). They were measured in the development environment. Repeating the load matrix on target AWS EC2 instance types is part of the wider test plan.

## 11. Moving to production

- **Use production builds.** Write a production manifest that drops `devtokenkeys` and the `debug` exporter. The dev builds must never ship.
- **Identity and certificates come from the platforms.** Agents, the gateway and the detokenizer authenticate with **workload identity** (identity-platform). Their certificates are issued and rotated by **certificate lifecycle management** (pki-platform). The agent uses `athenzkeys` as its `key_provider`, and the detokenizer runs with `serve -mode athenz`. In the tests, certificate rotation lost no records.
- **Put the reveal keys in AWS KMS.** A key administrator runs `detokenizer kms-setup -tenant <t> -out <tenants-dir>/<t>/kms.json` once per tenant. It creates, per class, an ML-KEM-1024 key and a P-384 key-agreement key, plus a key that encrypts the index keys, and records them by ARN. A tenant directory holding `kms.json` is served from KMS, with no key material on disk. Region, endpoint and credentials are the standard AWS settings: see [KMS: local and AWS](#kms-local-and-aws).
- **Lock the KMS key policy.** Only the detokenizer's role may call `kms:Decapsulate`, `kms:DeriveSharedSecret` and `kms:Decrypt` on these keys, and nobody else may. Alert on changes to that policy. The administrator role needs `kms:CreateKey` and `kms:GenerateDataKeyWithoutPlaintext`; the service role must not have them.
- **Agents never talk to KMS.** They need no AWS credentials, so laptops and workstations work exactly like EC2 instances. They get public and index keys from the detokenizer.
- **Transport.** The detokenizer and the agent's key client accept only TLS 1.3 with the `SecP384r1MLKEM1024` key exchange. For OTLP from agents to the gateway, set `min_version: "1.3"` and `curve_preferences: [X25519MLKEM768]`: the upstream collector's TLS settings do not yet offer the P-384 hybrid, and that link carries only tokens and masks.
- **Size for the 5% CPU budget.** Measured at 1,000 logs/s on a 2-vCPU limit with 1 KiB records and 2 PII values (December 2026 matrix, after the post-quantum switch): 5.5% of total CPU with advanced tokenization, of which 3.4% is forwarding alone (receive, batch, export). Larger records or more PII values per record cost more: 8 KiB records come to about 8–10% (estimate from per-record cost). Peak memory was 38–236 MiB, driven by rate (batch size) rather than configuration. See [the results](results/2026-12-22/report.html).
- **Plan for outages.** If the detokenizer is unreachable at rotation time, agents keep their current data key for up to `max_key_age` (24 h by default), then mask. Nothing is lost or leaked; a 130 s outage lost 0 of 12,002 records.
- **Expect log growth.** Each tokenized value grows by about 93–100 bytes, roughly +19% on a 1 KiB record with two PII values.

### KMS: local and AWS

The code has one KMS path. Whether it reaches AWS KMS or the local KMS (`kmslocal`, which speaks the AWS KMS protocol and performs real ML-KEM-1024, P-384 and AES-256-GCM operations) is decided only by the standard AWS settings the SDK reads:

| Setting | Local (development, `make kms-e2e`) | AWS |
| --- | --- | --- |
| Endpoint | `AWS_ENDPOINT_URL_KMS=http://127.0.0.1:18566` | not set |
| Region | `AWS_REGION=us-east-1` (used in the local key ARNs) | `AWS_REGION=<region of the keys>` |
| Key administrator (`kms-setup`) | `AWS_ACCESS_KEY_ID=AKIDKEYADMIN` (any secret) | admin role or profile: `kms:CreateKey`, `kms:GenerateDataKeyWithoutPlaintext` |
| Detokenizer (`serve`) | `AWS_ACCESS_KEY_ID=AKIDDETOK` | instance role: `kms:GetPublicKey`, `kms:Decapsulate`, `kms:DeriveSharedSecret`, `kms:Decrypt` on the tenant's keys |
| Permissions | `kmslocal -policy policy.json` (access key ID → allowed `kms:*` actions) | IAM and key policies |
| `kms.json` | written by `kms-setup`, key ARNs in `arn:aws:kms:<region>:000000000000:…` | the same file, real ARNs |

`-kms-region`/`-kms-endpoint` (serve) and `-region`/`-endpoint` (kms-setup) override the environment. The detokenizer logs which KMS it uses at startup. `make kms-e2e` runs the whole flow (key setup, tokenize, register, reveal, restart, refused identities) against the local KMS; `KMS_MODE=aws KMS_ADMIN_PROFILE=… KMS_SERVICE_PROFILE=… scripts/kms-e2e-local.sh` runs the same checks against AWS KMS in a test account (it creates keys).

`kmslocal` is for development only. It reads the access key ID from the request signature but does not verify the signature, and it keeps key material in its state file (0600, loopback only).

## 12. Troubleshooting

| Symptom | Likely cause |
| --- | --- |
| The collector fails to start with `no rules` | `patternredact` has `include_default_pack: false` and no `rule_packs` |
| The collector rejects a rule pack | An unknown field (typo), missing `name`/`version`, a bad regex, or a `max_rules`/`max_pattern_length` limit exceeded |
| Values appear as `[REDACTED:…]` where you expected tokens | Tokenization failed closed: check `processor_tokenize_failures` and whether the detokenizer's `/v1/deks` is reachable |
| Reveal returns 403 | The principal isn't in a group granted `reveal` on that class |
| Reveal returns 400 | `case_id` is missing, or the token was truncated (it must end with `~`) |
| A class has no tokens | The detokenizer has no keys for that class: rerun `keygen -classes …` |
