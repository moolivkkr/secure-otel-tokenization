# Two-Way Tokenization with Workload Identity: Technical Specification

Kishore Mooli · 23 December 2026 (first issued 15 October 2026)

## 1. Overview and scope

This specification describes how logs are tokenized on each machine, how tokens are revealed centrally, and how every party proves its identity with Athenz workload certificates. It is the build, operate and audit reference; the proposal and the white paper give the rationale and history. Sections 1 to 14 assume a single tenant unless they say otherwise.

**Changed since October.** Data keys are wrapped with hybrid post-quantum HPKE, and the reveal private keys live in AWS KMS (sections 4 and 5). People reveal under their own identity, with grants per data class and a batch interface (sections 6 and 7). A Spark path reads tokenized records from S3 (section 8.6). None of this has run against AWS, Databricks or a production Athenz; section 13.3 lists what is not verified.

**Goals.**

- No PII leaves a machine in cleartext; secrets are masked and never revealable.
- An authorized analyst can recover an original value for a named case, through one audited service.
- Every connection carries a certificate-bound identity; no data key, index key or reveal key is written to disk in cleartext outside dev builds.

**Non-goals.** Tokenizing traces and metrics (they are masked only); isolation of several tenants inside one detokenizer process in dev mode (the lakehouse runs one process per tenant); detection that needs dictionaries or machine learning (names, street addresses); format-preserving tokens.

**Glossary.**

| Term | Meaning |
| --- | --- |
| Data class | Kind of PII with its own keys and reveal grant. Built in: `card`, `ssn`, `email`, `iban`, `phone`; more can be configured |
| Token | `tok:<class>:v<version>:<index>.<data key id>.<ciphertext>~`, the replacement for one PII value |
| Data key (DEK) | AES-256 key created by one agent for one class, rotated every 4 h |
| Reveal key pair | Per-class hybrid post-quantum HPKE key pair (ML-KEM-1024 + P-384); agents hold the public key; both private halves are AWS KMS keys that only the detokenization service may use |
| Index key | Per-class HMAC key; equal values give equal indexes so analysts can pivot |
| Wrapped DEK | A data key sealed to the reveal public key, registered with the detokenization service |
| Producer | `<principal>/<instance id>` of the agent that created a data key |
| Workload certificate | Athenz X.509 certificate for a service instance, derived from the machine's device certificate |
| Bound token | ZTS access token whose `cnf x5t#S256` claim names the certificate it must be presented with (RFC 8705) |

**Requirements traceability.**

| Requirement | How it is met | Section |
| --- | --- | --- |
| FR-REDACT-01 to 04: one-pass multi-pattern matching, rule packs, allow-lists, metrics | Pattern engine; PII and credentials packs; per-rule metrics with no values | 3, 10 |
| FR-REDACT-05: record why upstream is insufficient | Decision record D-REDACT-ENGINE | 14 |
| FR-TOKEN-01, 06: tokenize at the agent; reveal only in a separate audited service | `tokenize` processor; detokenization service | 3, 7 |
| FR-TOKEN-02: FF1 or vault mapping | **Deviation:** HPKE-wrapped AES-256-GCM data keys (draft decision D-003) | 4 |
| FR-TOKEN-03: deterministic or randomized per class | Ciphertext always randomized; deterministic index per class, optional | 3, 4 |
| FR-TOKEN-04: key version in tokens | `v<version>` field | 3 |
| FR-TOKEN-05: keys fetched with the Athenz identity, held in memory | `athenzkeys` extension fetches public and index keys from the detokenization service; reveal private keys in AWS KMS (`internal/kmskeys`) | 5 |
| FR-AUTH-01, 03, 04, 08: mTLS and cert-bound tokens over OTLP/gRPC | `workloadauth` client and server | 6 |
| FR-AUTH-02: one `athenzauth` extension | **Deviation:** `workloadauth` (identity platform) plus `athenzkeys` | 6 |
| FR-AUTH-07: identity binding of resource attributes | **Not built;** superseded by a signed-JWT approach, open | 14 |
| FR-ID-01 to 03: device-certificate enrollment, refresh | `identity-agent` | 6 |
| NFR-SEC-01: no secrets at rest | Agents: memory only. Service: reveal private keys in AWS KMS, index keys stored only as KMS ciphertext (`kms.json`). Dev builds still use static key files | 5, 9 |
| NFR-PERF-01 to 03 | Measured; 01 not yet met, 02 not load-tested, 03 met | 12 |
| NFR-REL-01: no data dropped when credentials refresh | Dual-token rotation; zero loss measured | 6, 13 |

## 2. Architecture

### 2.1 Context

![Context: 8 components, 2 services per machine](diagrams/context.svg)

The agent turns PII into tokens before data leaves the machine. Everything after the agent sees only tokens and masks. Only the detokenization service, the one principal allowed to use the reveal private keys in AWS KMS, can turn a token back into a value, and only for a person with a grant on that data class and a case ID.

### 2.2 Deployment

![Deployment: machine internals and central services](diagrams/deployment.svg)

The two services on each machine run as separate users. identity-agent owns the workload key and writes it to a memory-backed directory the `otel` group can read; cyber-otel never sees the device key. Tokenization sits after `memory_limiter` and before `batch`, so no batch ever holds cleartext PII.

### 2.3 Components

| Component | Runs | Holds | Built |
| --- | --- | --- | --- |
| identity-agent | Each machine, user `identity` | Device certificate, workload key and certificate | Exists (identity-platform) |
| cyber-otel | Each machine, user `otel` | Reveal public key, index key, data keys in memory | This work |
|  `tokenize` processor | In cyber-otel | Compiled rule packs | This work |
|  `athenzkeys` extension | In cyber-otel | Access token, class key sets | This work |
|  `workloadauth` client | In cyber-otel | Bound access tokens, current and previous | identity-platform |
| Gateway | One per tenant | Tenant CA bundle, identity registry | `workloadauth` server from identity-platform |
| Detokenization service | Central, 2+ replicas intended | Access to the reveal keys, index keys and opened data keys in memory, data-key registry, audit | This work (prototype, one process: section 14.1) |
| Key store | AWS KMS | Reveal private keys (ML_KEM_1024 and ECC_NIST_P384 keys per class), index-key KEK | Built; ML-KEM path to be confirmed in AWS (section 13.3) |
| Athenz ZTS, CLM | Central | Issuing CAs, roles, certificate policy | Exist |

### 2.4 Trust boundaries

| Boundary | Crossing | Protection |
| --- | --- | --- |
| Machine to gateway | Tokenized telemetry | mTLS with the workload certificate plus a certificate-bound token |
| Machine to detokenization service | Key fetch (O5), data-key registration (O7) | Server TLS, bound token with role `otel-producers` |
| Analyst to detokenization service | Reveal (I1–I9) | mTLS, bound token of a person whose role is granted the class, case ID, rate limit and hourly volume cap |
| Detokenization service to key store | Decapsulate, DeriveSharedSecret, Decrypt | Service IAM role is the only principal allowed these on the reveal keys; private keys never leave KMS |
| Gateway to destinations | Tokenized telemetry | Unchanged from today; destinations never see cleartext PII |

### 2.5 Data classes

| Class | Examples | Treatment | Reversible |
| --- | --- | --- | --- |
| PII | `card`, `ssn`, `email`, `iban`, `phone`; with field rules also user names, SIDs, host names, IP addresses and others | Tokenized | Yes, per class, by an analyst |
| Credentials | AWS keys, tokens, passwords, private keys (23 rules) | Masked `[REDACTED:<rule-id>]` | No |
| Everything else | Messages, attributes, resource data | Unchanged | Not applicable |

## 3. Data protection specification

The agent replaces each detected value in one pass over every string field, applying the rule's own action; all behaviour below is defined by rule packs and field rules, not code.

### 3.1 Detection engine

- **What is scanned.** String values of resource, scope and log-record attributes, recursing into maps and lists, and log bodies (string or structured). Whole numbers are scanned as their digits, so a card number held as an integer is found too. Attribute keys, booleans and fractional numbers are not changed. Traces and metrics go through `patternredact`, which masks only.
- **Prefilters.** Each rule's regex is reduced to a necessary condition: required literals (one Aho-Corasick pass over the lower-cased value), a run of a character alphabet with a minimum length, a byte class, and a minimum length. A rule runs its regex only where its condition holds, and run-filtered rules run it only inside the qualifying run. Prefilters may skip work but never change output; a differential test and fuzzing enforce this.
- **Validators.** `luhn`; `card` (Luhn, 13–19 digits, known issuer prefix); `iban` (ISO 13616 mod-97); `us_ssn` (rejects area 000, 666, 900–999, group 00, serial 0000); `entropy` (minimum bits per byte). When a validator rejects a match, the engine retries at each word-boundary start inside it.
- **False-positive checks.** A rule may require or exclude context words nearby, whole words, prefixes or expressions, and a pack may name zones where a rule does not apply. The PII pack exempts the account field of an AWS ARN and the numbers of a Windows SID. Every dropped candidate is counted per rule. Fields: user guide, section 7.
- **Overlaps.** Earliest start wins, then the longest match, then the rule listed first.
- **Existing tokens** (anything matching the token pattern) are protected: no rule may change them.
- **Limits.** At most 1,000 rules and 4,096 bytes per regex by default; regexes are RE2 (linear time, no back-references) and must not match the empty string.

### 3.2 Rule format

| Field | Meaning | Default |
| --- | --- | --- |
| `id` | Unique rule name; used in metrics and masks | required |
| `regex` | RE2 pattern; a capture group named `secret` limits the action to that group | required |
| `class` | Data class for tokenization keys and reveal grants | the `id` |
| `action` | `tokenize`, `mask` or `hash` (hash only in `patternredact`) | `mask` |
| `replacement` | Mask text | `[REDACTED:<id>]` |
| `validator`, `min_entropy` | See 3.1 | none |
| `scope` | `attributes`, `log_body`, `span_name`, `span_events` | all |

A pack also has `name`, `version` and an `allow` list of exact literals or full-match regexes. Unknown fields are rejected, so a typo cannot silently disable a rule.

**Field rules** (`field_rules` on the processor) cover values that no pattern can recognize, such as a user name or a host name. A rule names `keys` (the whole value is replaced) or a `pattern` with one capture group, and a `class` or `action: mask`. With `replace_elsewhere` the same value is also replaced in the rest of the record. Classes listed in `no_index_classes` get tokens without an index, for values that must not be linkable, such as the last four digits of a card.

### 3.3 Rule packs

| Pack | Action | Rules |
| --- | --- | --- |
| PII (`include_pii_pack`) | tokenize | `card`, `ssn`, `email`, `iban`, `phone` (Appendix A) |
| Credentials (`include_credentials_pack`) | mask | 23 rules: cloud and SaaS keys (AWS, GitHub, GitLab, Slack, Stripe, Google, npm, PyPI, SendGrid, Shopify, DigitalOcean, Vault, Anthropic, Azure storage), private-key blocks, JWTs, `Authorization: Bearer` and `Basic` values, password-style assignments, credentials in URLs |

Allow-list: the AWS documentation example key and values made only of `x`, `*` or `<redacted>`.

### 3.4 Token format

```
tok:<class>:v<version>:<index>.<dek-id>.<ciphertext>~
```

| Field | Encoding | Size |
| --- | --- | --- |
| `class` | `[a-z0-9_-]{1,32}` | — |
| `version` | Decimal reveal-key version | — |
| `index` | Base64url of the first 16 bytes of HMAC-SHA256; empty when the class has no index key | 22 characters |
| `dek-id` | Base64url of a 12-byte random ID | 16 characters |
| `ciphertext` | Base64url of a 12-byte nonce + AES-GCM ciphertext + 16-byte tag | 4/3 × (28 + value length) |
| `~` | Terminator; outside the base64url alphabet | 1 |

Normalization before indexing: `card`, `ssn`, `phone` keep digits only; `iban` is upper-cased with spaces removed; `email` is lower-cased; `username` loses its domain part and is lower-cased; `sid` and `device_id` are upper-cased; `person_name` is lower-cased with single spaces; `hostname` is lower-cased without a trailing dot; `ip` takes its one canonical form; other classes are used as is. The ciphertext always holds the original spelling.

| Class | Example raw length | Token length |
| --- | --- | --- |
| card | 19 | 116 |
| ssn | 11 | 104 |
| email | 23 | 122 |
| iban | 27 | 127 |
| phone | 12 | 108 |

## 4. Cryptography specification

All primitives come from the Go standard library; nothing is custom except how they are composed, which is fully defined here and checked by the vectors in 4.4.

### 4.1 Primitives

| Purpose | Primitive | Parameters |
| --- | --- | --- |
| Value encryption | AES-256-GCM | 12-byte random nonce per value; 16-byte tag; associated data = token header |
| Data-key wrapping | HPKE base mode, RFC 9180 (`crypto/hpke`) | KEM 0x0051 MLKEM1024-P384 (draft-ietf-hpke-pq); KDF 0x0002 HKDF-SHA384; AEAD 0x0002 AES-256-GCM. Entries under the original KEM 0x0020 DHKEM(X25519) with HKDF-SHA256 still open: the KDF follows the recorded KEM |
| Transport | TLS 1.3 only | Agent and analyst to detokenization service: key exchange SecP384r1MLKEM1024 only (`-tls-kex pq-required`, the default). `pq-preferred` also accepts classical P-384 from clients that offer no post-quantum group, which Python in Spark needs today. Agent to gateway (OTLP): X25519MLKEM768, the strongest hybrid the upstream collector `configtls` accepts (v1.73.0); that link carries tokens and masks only |
| Index | HMAC-SHA256 | Truncated to 16 bytes |
| Random values | `crypto/rand` | Data keys (32 bytes), data-key IDs (12 bytes), nonces (12 bytes) |

### 4.2 Construction

1. **Index.** `index = base64url(HMAC-SHA256(index_key, class || 0x00 || normalize(class, value))[0:16])`, or empty when the class has no index key.
2. **Header.** `header = "tok:" || class || ":v" || version || ":" || index || "." || dek_id`.
3. **Ciphertext.** `ct = nonce || AES-256-GCM-Seal(dek, nonce, value, aad = header)`.
4. **Token.** `header || "." || base64url(ct) || "~"`; base64url without padding throughout.
5. **Data-key wrap.** `wrapped = HPKE-Seal(reveal_public_key, info, dek)` with `info = "otel-tok-dek|" || class || "|v" || version || "|" || dek_id`; `wrapped` is the 1,665-byte encapsulated key (ML-KEM-1024 ciphertext, 1,568 bytes, then the P-384 ephemeral point, 97 bytes) followed by the 48-byte sealed key: 1,713 bytes. Binding the data-key ID, class and version into `info` means a wrapped key cannot be re-labelled.

The raw data key is cleared from memory once the cipher is initialized. Reveal reverses steps 5 and 3; any change to the header, including the class, version, index or data-key ID, makes step 3 fail.

### 4.3 Nonce safety

Random 96-bit nonces under one key stay safe up to about 2^32 encryptions. A data key lives at most 4 hours; at 1,000 values per second that is 14.4 million encryptions, well below the limit.

### 4.4 Test vectors

Inputs: `index_key` = bytes 0x00 to 0x1f; `dek` = bytes 0x40 to 0x5f; `dek_id` bytes = 0xa0 to 0xab (`oKGio6Slpqeoqaqr`); `nonce` = bytes 0x10 to 0x1b; version 1.

| Class | Value | Normalized | Index |
| --- | --- | --- | --- |
| card | `4111 1111 1111 1111` | `4111111111111111` | `TMumuucL0Jel3YXLXg2SYg` |
| card | `4111-1111-1111-1111` | `4111111111111111` | `TMumuucL0Jel3YXLXg2SYg` |
| email | `Alice.Smith@Example.com` | `alice.smith@example.com` | `_VDm3lMlwC0wYmztmWUYoQ` |

Resulting tokens:

```
tok:card:v1:TMumuucL0Jel3YXLXg2SYg.oKGio6Slpqeoqaqr.EBESExQVFhcYGRobTQsM4HagJRKfhudh2skvhzQmtRkeJ-rKap_THfw4wvNV7XA~
tok:card:v1:TMumuucL0Jel3YXLXg2SYg.oKGio6Slpqeoqaqr.EBESExQVFhcYGRobTQsM4HugJRKfi-dh2skihzQmtb1sPhMT-ATHFNCaJEXdMIY~
tok:email:v1:_VDm3lMlwC0wYmztmWUYoQ.oKGio6Slpqeoqaqr.EBESExQVFhcYGRobOFZUsjO_R07H0r4QroBu23V74edlfid50EXJRGr7RueMAdKqgw-i~
```

The two card spellings share an index but not a ciphertext, which is what lets analysts pivot without revealing. Data-key wrapping has no fixed vector because HPKE encapsulation is randomized; its `info` for this data key and class `card` is `otel-tok-dek|card|v1|oKGio6Slpqeoqaqr`.

## 5. Key management

Only the reveal private keys can turn tokens back into values, so its custody decides the system's security; every other key is short-lived, scoped to one machine or class, or useless without it.

| Key | Created by | Distributed by | Rotation | Retained | On compromise |
| --- | --- | --- | --- | --- | --- |
| Data key | Agent, per class: at start, then ahead of each rotation; registered before first use | Never leaves the agent unwrapped; wrapped copy registered (O7) | Every 4 h (`rotation_interval`) and on restart | Wrapped copy kept as long as tokens it encrypted | Affects one machine, class and window; restart the agent |
| Reveal key pair | Key administrator (dev: `detokenizer keygen`) | Public key served by `GET /v1/keys/{class}` to `otel-producers` | New version on schedule or suspicion; agents pick it up at their next data-key rotation | Private keys of every version kept as long as tokens of that version | New version immediately; review the audit log for reveals of affected tokens |
| Index key | Key administrator, with the reveal key | Same response as the public key | Versioned with the reveal key; a new version breaks pivoting across the change | As long as pivoting across versions is needed | New version; treat low-entropy indexes as disclosed |
| Workload certificate | ZTS, on each registration and refresh | Written by `identity-agent` to `/run/identity` | CLM policy lifetime; refresh at two thirds | Not retained | Short lifetime; revoke the instance |
| Device certificate | CLM | Provisioned to the host | CLM policy | — | Revoke in CLM; FR-ID-04 requires registration to check revocation (not verified here) |

**Today (dev).** `detokenizer keygen` writes an agent keyset (public and index keys) and a service keyset (private keys) as owner-only files, and the static-key extension `devtokenkeys` exists only in dev builds. Both break the no-keys-on-disk rule and are for testing only.

**Production: AWS KMS.** Each class has two KMS keys, an `ML_KEM_1024` key (`ENCAPSULATE_DECAPSULATE`) and an `ECC_NIST_P384` key (`KEY_AGREEMENT`), plus one symmetric KEK per tenant for the index keys. `detokenizer kms-setup` creates them and writes the tenant's `kms.json`; it is run by a key administrator, because the service role must not hold `kms:CreateKey`.

- Agents never call KMS and need no AWS credentials, so laptops and workstations work the same as EC2. They receive the hybrid public key and the index key from the detokenization service over TLS 1.3.
- Unwrapping a data key calls KMS `Decapsulate` (ML-KEM half) and `DeriveSharedSecret` (P-384 half); HPKE combines the two shared secrets. The private keys never leave KMS. The opened data key is cached in the service's memory, so KMS is called once per data key, on its first reveal and when a registration is checked.
- Index keys are generated by KMS (`GenerateDataKeyWithoutPlaintext`), stored only as ciphertext in `kms.json`, bound to their class by encryption context, and decrypted at service start.
- Key policy: only the detokenization service role may call `Decapsulate`, `DeriveSharedSecret` and `Decrypt` on these keys. Changes to that policy should alert.
- Why asymmetric and not a symmetric KMS key with `GenerateDataKey`: with a symmetric key the plain data key must travel from KMS to the agent through the service, and agent-cannot-reveal would rest on IAM policy alone. With the public key on the agent, the plain data key never leaves the agent and the agent cannot reveal by construction.
- Master-key rotation: KMS does not rotate asymmetric keys automatically. A new version is a new pair of KMS keys; tokens carry the version, so old and new coexist, and a version's keys are deleted only when its tokens' retention ends (crypto-shredding).

**Versioning rule.** Agents always fetch the latest version; the detokenization service keeps every version it has issued, because tokens name the version they were made with. Removing a version makes its tokens permanently unrevealable, which is also the mechanism for crypto-shredding a retention period.

## 6. Identity and authentication

Every agent and analyst connection uses mutual TLS with an Athenz workload certificate and a ZTS access token bound to that certificate; the server accepts the request only if both verify and the caller holds the required role. People and services are told apart by who confirmed their certificate, not by name.

### 6.1 Workload certificate lifecycle

1. **Register.** `identity-agent` signs an attestation with the device key and sends it with a CSR to ZTS through the instance provider `sys.auth.vertix-device`. The provider confirms the device certificate attests the machine name.
2. **Write.** The certificate chain (leaf and intermediates), the key (PKCS#8) and the CA bundle are written to `/run/identity` as 0640 files, key first and then certificate, each by atomic rename; `ready` is created after the first write.
3. **Refresh.** At two thirds of the lifetime by default (`--refresh-before`), the agent re-attests over mTLS with its current certificate and receives a new key and certificate. The CA bundle is refreshed every 10 minutes.
4. **Lifetime.** Requested with `--cert-expiry-minutes` and capped by CLM policy; the dev lab issued 30-day certificates by default and 6-minute ones for rotation tests.
5. **Start-up.** Registration is retried for up to 5 minutes (`--bootstrap-timeout`); `cyber-otel` starts only after `ready` exists.

**People.** `detokenizer user-login` exchanges a person's long-term certificate for a workload certificate and a token bound to it, through the instance provider `sys.auth.vertix-user`. Both expire together, after 60 minutes by default (1 minute to 24 hours). The result is written to an owner-only directory that the client, for example Spark, reads. This runs against `ztslocal`, a development stand-in for ZTS; the user provider does not exist in the real Athenz yet (`docs/proposals/user-workload-identity.md`).

### 6.2 Names (ADR-003)

| Name | Value |
| --- | --- |
| Subject CN and principal | `<domain>.cyber-otel`; a person: `<domain>.user.<name>`; an analyst service: `<domain>.analyst` |
| SPIFFE ID | `spiffe://<domain>.vertix.internal/ns/<namespace>/sa/<domain>.cyber-otel` |
| Instance | `athenz://instanceid/sys.auth.vertix-device/<instance id>` |
| Host | `athenz://hostname/<machine>.<domain>.vertix.internal` |
| Producer label on data keys | `<principal>/<instance id>` |

### 6.3 Roles

| Role | Held by | Allows |
| --- | --- | --- |
| `<domain>:role.otel-producers` | `cyber-otel` | Fetch class keys, register data keys, send to the gateway |
| `<domain>:role.cyber-analyst` | Analysts | Reveal. Without a `policy.yaml`, every class; with one, the classes granted to the role |
| Other roles named in `policy.yaml` | People, for example `soc-tier1` or `fraud-analyst` | `reveal` and `search`, granted separately per class |
| `<domain>:role.reveal-delegate` | A service acting for a named user | Off unless the service runs with `-allow-delegation`; the user's own grants still apply |

Only people may reveal or search, and only services may fetch or register keys. A service that must reveal has to be named in `-analyst-services`.

### 6.4 Verification order (gateway and detokenization service)

1. TLS handshake requires a client certificate.
2. Token type is `at+jwt`; issuer and audience select the trusted issuer entry.
3. Signature checked against ZTS keys (fetched once, then cached).
4. Expiry and issue time, with 60 s clock skew.
5. Presented chain verifies against the trusted CA bundle.
6. `cnf x5t#S256` equals the SHA-256 of the presented leaf certificate (constant-time compare).
7. The certificate's SPIFFE ID names the token's subject; roles are read from the token scope, instance and host from the certificate.
8. Role and class check for the action; the detokenization service also checks that a data key's producer label equals the caller.

### 6.5 Certificate rotation contract

After a rotation, existing connections still carry the old certificate while new ones carry the new one. During `previous_cert_window` the agent therefore sends two tokens, one bound to each certificate, and the gateway accepts whichever matches the presented certificate.

| Setting | Where | Value tested |
| --- | --- | --- |
| `tls.reload_interval` | Agent exporter | 30 s |
| `keepalive.server_parameters.max_connection_age` + grace | Gateway receiver | 60 s + 10 s |
| `previous_cert_window` | `workloadauth` client | 2 min 30 s; must be at least reload interval + connection age + grace + margin |

The old certificate stays valid for the last third of its lifetime, so the window is always covered.

## 7. Interfaces

The detokenization service exposes four JSON endpoints and a health check over HTTPS; every request except the health check needs mTLS and `Authorization: Bearer <bound token>`, and responses carry `Cache-Control: no-store`. Bodies are limited to 64 KiB, a batch to 8 MiB and an index request to 1 MiB.

### 7.1 Detokenization service API

| Endpoint | Role | Request | Success | Errors |
| --- | --- | --- | --- | --- |
| `GET /v1/keys/{class}` | `otel-producers` | — | 200 `{class, version, kem, reveal_public, index_key}` (keys base64) | 401 authentication, 403 role, 404 unknown class |
| `POST /v1/deks` | `otel-producers` | Wrapped data key (7.2) | 201 created, 200 already registered, `{id}` | 400 invalid, 403 producer differs from caller, 409 same ID with different content, 422 does not unwrap |
| `POST /v1/reveal` | Reveal grant on the class | `{token, case_id}` | 200 `{value, class, producer}` | 400 body, missing case ID or malformed token; 401; 403 not granted; 404 data key not registered; 422 does not decrypt; 429 rate limit or volume cap; 503 KMS or audit log unavailable |
| `POST /v1/reveal`, batch form | Reveal grant, checked per class | `{case_id, query_id, tokens}`, up to 5,000 tokens | 200 `{results, revealed, denied}`; each token has a value or its own error: `forbidden`, `malformed`, `unknown_key`, `tampered` | As above for the whole request; 413 too many tokens |
| `POST /v1/index` | Search grant on the class | `{class, values}`, up to 100 values | 200 `{indexes}`, to find records without a reveal | 400, 401, 403, 429, 503 |
| `GET /healthz` | none | — | 200 | — |

Authorization happens before any decryption, and every reveal attempt writes an audit record, whatever the outcome. The record is written before the value is returned: if the audit log fails, the caller gets 503 and no value. One person can reveal 10,000 values in a rolling hour by default, across both forms. The batch form requires a case ID that looks like `SEC-1001`; nothing checks that the case exists.

### 7.2 Wrapped data key

| Field | Type | Meaning |
| --- | --- | --- |
| `id` | string | Data-key ID, as in tokens |
| `class` | string | Data class |
| `version` | integer | Reveal-key version it is wrapped to |
| `kem` | integer | HPKE KEM ID (81 = MLKEM1024-P384; 32 = X25519, original suite) |
| `wrapped` | base64 | 1,713 bytes (MLKEM1024-P384): encapsulated key + sealed data key; 80 bytes under X25519 |
| `producer` | string | `<principal>/<instance id>` |
| `created` | RFC 3339 time | When the agent created it |

A serialized entry is about 2,428 bytes with MLKEM1024-P384 (276 bytes under X25519). The registry is append-only; re-registering an identical entry is accepted.

### 7.3 Audit record

| Field | Meaning |
| --- | --- |
| `time` | UTC time of the attempt |
| `tenant`, `principal`, `auth_method` | Verified caller and `bound-token` |
| `tls_kex` | Key exchange of the connection, so classical clients can be found |
| `action`, `query_id`, `count`, `delegate` | `reveal` or `search`; the query it belongs to; number of values when the record stands for several; the service that acted for the user |
| `case_id` | Case given by the analyst |
| `class`, `key_version`, `dek_id` | Parsed from the token |
| `producer` | Agent instance that registered the data key |
| `token_sha256` | SHA-256 of the token; never the token or value |
| `outcome`, `reason` | `revealed`, `indexed`, `denied` or `error`, and why |

### 7.4 Configuration reference

| Component | Setting | Default | Meaning |
| --- | --- | --- | --- |
| `tokenize` | `key_provider` | required | Extension that supplies keys (`athenzkeys`) |
|  | `include_pii_pack` | true | Tokenize card, SSN, email, IBAN, phone |
|  | `include_credentials_pack` | true | Mask 23 credential patterns |
|  | `rule_packs` | none | Extra YAML packs; actions `tokenize` or `mask` |
|  | `field_rules` | none | Tokenize or mask named fields (section 3.2) |
|  | `no_index_classes` | none | Classes whose tokens carry no index |
|  | `rotation_interval` | 4h (minimum 1m) | Data-key lifetime |
|  | `max_key_age` | 24h (at least rotation\_interval) | How long a data key stays in use when its successor cannot be registered; after that, values of the class are masked |
|  | `resource_attributes` | true | Also scan resource attributes |
|  | `max_rules`, `max_pattern_length` | 1,000; 4,096 | Limits on rule packs |
| `athenzkeys` | `cert_file`, `key_file` | `/run/identity/cert.pem`, `key.pem` | Workload certificate from `identity-agent` |
|  | `zts_url`, `zts_ca_file` | required | ZTS and its CA |
|  | `tenant`, `role` | required; `otel-producers` | Athenz domain and the role to request |
|  | `endpoint`, `ca_file` | required | Detokenization service and its CA |
|  | `timeout` | 15s | Per request |
| `workloadauth` (client) | `zts_url`, `zts_ca`, `cert_file`, `key_file`, `scope` | required | Token source and certificate files |
|  | `previous_cert_window` | 15m | Dual-token window after a rotation |
| `workloadauth` (server) | `registry_file`, `jwks_ca`, `required_role` | required | Trusted issuer, CA bundle, required role |
| `patternredact` | `include_default_pack`, `rule_packs`, `resource_attributes` | true, none, true | Masking for traces and metrics |
| Detokenization service | `-mode athenz`, `-listen`, `-tenants-dir`, `-tls-cert`, `-tls-key`, `-identity-registry`, `-zts-ca`, `-audit` | none | Server settings |
|  | `-tls-kex` | `pq-required` | Or `pq-preferred`, which also accepts classical P-384 |
|  | `-rate`, `-batch-rate`, `-values-per-hour` | 30 and 600 per minute; 10,000 | Single reveals and batch requests per person; values per person in a rolling hour |
|  | `-allow-delegation`, `-analyst-services` | off, none | Let services act for people, or reveal themselves |
|  | `-kms-region`, `-kms-endpoint` | AWS settings | Where the tenant's KMS keys are |
| Tenant directory | `kms.json`, `policy.yaml`, `registry.jsonl` | `policy.yaml` optional | KMS key names and sealed index keys; grants per role and class; registered data keys |

## 8. Sequence flows

Six flows cover the system: tokenizing on the way out, revealing on the way in, certificate rotation, data-key rotation, startup with its failure paths, and revealing from Spark. Step numbers are the ones used in sections 5, 6 and 11. Timings are p50 from `make idperf` against the live dev Athenz on 15 October; the 16 October rerun after the data-key change is in section 12.1 and agrees within run noise. Both predate the move of the reveal keys to KMS; only step O6 was measured again.

### 8.1 Outbound (O1–O10)

![Outbound sequence, steps O1–O10](diagrams/outbound.svg)

| Step | From → To | What happens | Measured (p50) |
| --- | --- | --- | --- |
| O1 | identity-agent → ZTS | Register: attestation signed with the device key, plus a CSR, through the device instance provider | 16.4 ms |
| O2 | ZTS → identity-agent | Workload certificate, lifetime set by CLM policy | (in O1) |
| O3 | identity-agent | Write certificate and key to `/run/identity`; a later refresh costs 29.8 ms | ready in 105 ms |
| O4 | cyber-otel → ZTS | Token for role `otel-producers`, bound to the certificate | 16.1 ms; then 1 µs cached |
| O5 | cyber-otel → detokenization service | Fetch the class's reveal public key and index key | 0.90 ms |
| O6 | cyber-otel | Create an AES-256 data key; wrap it with HPKE (ML-KEM-1024 + P-384) to the reveal public key | 0.33 ms (X25519: 0.05 ms) |
| O7 | cyber-otel → detokenization service | Register the wrapped key, labelled with principal and instance; rejected if it does not unwrap or the label differs from the caller. Done before the key's first use: at start for the first key, ahead of expiry for each next one (section 8.4) | 0.84 ms |
| O8 | cyber-otel | Detect PII and secrets in one pass; index = HMAC of the normalized value; ciphertext = AES-GCM under the data key; secrets masked | 0.7 µs per value; 10.5 µs per record |
| O9 | cyber-otel → gateway | OTLP over mTLS with the bound token; gateway verifies chain, token, binding and role | 0.7 ms per verification |
| O10 | gateway → destinations | Only tokens and masks are forwarded | 0 leaks in 36 redacting load runs |

### 8.2 Inbound (I1–I9)

![Inbound sequence, steps I1–I9](diagrams/inbound.svg)

| Step | From → To | What happens | Measured (p50) |
| --- | --- | --- | --- |
| I1 | Analyst client → ZTS | Analyst workload certificate, obtained as in O1–O3 | 16.4 ms |
| I2 | Analyst client → ZTS | Token for role `cyber-analyst`, bound to the analyst certificate | 16.1 ms; then cached |
| I3 | Analyst client → detokenization service | Reveal request: one token and a case ID, over mTLS with the bound token | — |
| I4 | Detokenization service | Verify chain, token signature and binding; the role must be granted the token's class | 0.7 ms |
| I5 | Detokenization service | Per-analyst rate limit (30 a minute by default) and hourly volume cap; read class, key version and data-key ID from the token | — |
| I6 | Detokenization service → AWS KMS | Unwrap the registered data key: KMS Decapsulate + DeriveSharedSecret; cached in memory after first use | Not yet measured against AWS |
| I7 | Detokenization service | Decrypt with AES-GCM; a tampered token fails here | — |
| I8 | Detokenization service → audit sink | Record time, principal, case ID, class, key version, data-key ID, producer and SHA-256 of the token; never the value. If this fails, no value is returned | — |
| I9 | Detokenization service → analyst | Original value, class and producing instance | 19.8 ms first; 0.83 ms warm, end to end (before KMS) |

### 8.3 Certificate rotation (R1–R7)

![Certificate rotation, steps R1–R7: the dual-token window of workloadauth](diagrams/cert-rotation.svg)

TLS presents the client certificate only at the handshake, and gRPC connections live long, so after R1 some connections still carry the old certificate. For `previous_cert_window` the client sends `Authorization: Bearer <token for the new cert>` and `x-workload-token-prev: <token for the previous cert>` (R3). The gateway checks the primary against the certificate the connection presented and, only if that fails, the secondary against the same certificate (R4). Each token stays bound to the presented certificate and the gateway keeps no state. Once the gateway's `max_connection_age` closes old connections, new ones carry the new certificate (R5–R6); after the window one token remains (R7). With a single token and a fixed switch delay, two rotation runs lost 40% and 58% of records (9,000 of 15,002 and 6,300 of 15,001 delivered); the dual-token window delivered 15,001 of 15,001.

`athenzkeys` handles the same problem on its HTTPS calls differently: it drops pooled connections when the certificate file changes, and retries once on a 401.

### 8.4 Data-key rotation (K1–K7)

![Data-key rotation, steps K1–K7, from internal/tokencrypto/sealer.go](diagrams/key-rotation.svg)

A data key is per class and per agent, and every key is registered before its first use. At start the processor creates and registers one key per class (K1); start fails if it cannot. A background loop prepares the next key ahead of expiry, by the smaller of `rotation_interval` / 10 and 5 minutes: it fetches the class keys (K2), wraps a new key (K3) and registers it (K4) with a 5 s timeout. At expiry the record path swaps in the registered successor (K5) without any network call.

If the detokenization service is down when a key is due:

- The current key, already registered, stays in use, so every token remains revealable. The loop retries, backing off from 1 s to 1 min, and logs a warning per class (K6).
- Past `max_key_age` (default 24 h), values of that class are masked and counted by `processor_tokenize_failures`; the loop keeps retrying (K7).
- `make live-keyoutage` checks this live: with 1-minute keys and the service stopped for 130 s across a rotation, 12,002 of 12,002 records passed, 0 were masked, and every token's key was in the registry.

### 8.5 Startup and failures

![Startup checks and the run-time failure path](diagrams/startup.svg)

| Failure | When | Behavior |
| --- | --- | --- |
| Certificate missing or without an instance ID | Start | Collector does not start |
| ZTS unreachable, or role `otel-producers` not granted | Start | Collector does not start |
| Detokenization service unreachable, a class has no keys, or a data key is refused | Start | Collector does not start |
| Detokenization service unreachable | Data-key rotation | Current registered key stays in use with a warning; values masked only after `max_key_age` |
| Gateway rejects the connection | Any time | Exporter retry and queue, as for any OTLP failure |
| Certificate rotates | About every 2/3 of the lifetime | Dual-token window; no loss in testing |

No path sends a detected value in cleartext: a tokenization error masks the value (fail closed).

### 8.6 Reveal from Spark (L1–L6)

![Spark path, steps L1–L6: records in S3, reveal inside the query](diagrams/spark.svg)

The same collector can write to S3 instead of a gateway. An ingest job turns the files into typed Iceberg tables, in which every tokenized field has a token column and, where its class has one, an index column.

- **L1–L2.** The collector writes tokenized records to S3; ingest loads them into Iceberg. Neither holds a key.
- **L3.** The analyst signs in with `detokenizer user-login` (section 6.1).
- **L4.** The query filters and joins on index columns, which needs no reveal.
- **L5.** `detok(<column>_tok, '<case ID>')` sends the tokens of the result in batches to `POST /v1/reveal`, with the analyst's own certificate and token.
- **L6.** The service decides per class, writes the audit records and returns values. A class the analyst may not see comes back as NULL.

Spark never holds a key and names no user, so a query cannot reveal under somebody else's rights. Schemas, limits and results are in `lakehouse/README.md` and `lakehouse/demo/README.md`. The path is tested on open-source Spark with local stand-ins for S3, KMS and ZTS, not on Databricks or AWS.

## 9. Deployment

The same two binaries run on every machine, as services today and as sidecars later on AWS Fargate; only the central pieces need high availability.

### 9.1 Each machine

| Item | Specification |
| --- | --- |
| Services | `identity-agent` then `cyber-otel`, under a lightweight supervisor (systemd once packages exist); `cyber-otel` starts only after `/run/identity/ready` exists |
| Users | `identity` owns the device key and writes `/run/identity`; `otel` runs `cyber-otel` and reads the files through group `otel` |
| `/run/identity` | Memory-backed; `cert.pem`, `key.pem` (0640), `ca.pem`, `ready` |
| Keys | Device and workload keys in a TPM on real hosts; memory-backed files in containers |
| Agent pipeline | Receivers (file log, OTLP) → `memory_limiter` → `tokenize` → `batch` → OTLP/gRPC exporter with `workloadauth`; extensions `athenzkeys`, `workloadauth`, `health_check` |
| Process hardening | Run as non-root; core dumps and swap disabled for `cyber-otel` (NFR-SEC-03, not yet verified) |

### 9.2 Central services

| Service | Instances | State | Notes |
| --- | --- | --- | --- |
| Gateway | 2 or more | None | Trusts one CA bundle; `max_connection_age` 60 s in tests |
| Detokenization service | 2 or more | Shared registry, audit sink | Server certificate from the platform CA. Today one process with file-based registry and audit log |
| Data-key registry | Durable store | About 2.4 KB per data key (276 bytes under X25519) | Append-only; kept as long as tokens |
| Key store | AWS KMS | Reveal private keys, index-key KEK | Section 5 |
| Audit sink | Durable, append-only | One record per reveal attempt | Retention set by compliance |
| Athenz ZTS, CLM | Existing | — | Device instance provider registered |

### 9.3 Network paths

| From → To | Protocol | When |
| --- | --- | --- |
| `identity-agent` → ZTS | HTTPS (attestation, then mTLS) | Start and each refresh |
| `identity-agent` → PKI bundle endpoint | HTTPS | Every 10 minutes |
| `cyber-otel` → ZTS | HTTPS, mTLS | After each certificate refresh |
| `cyber-otel` → detokenization service | HTTPS, mTLS + token | Start and every 4 h per class |
| `cyber-otel` → gateway | OTLP/gRPC, mTLS + token | Continuous |
| Gateway, detokenization service → ZTS | HTTPS | Signing keys, first request then cached |
| Detokenization service → AWS KMS | HTTPS, AWS credentials of the service role | Start; first use and registration of each data key |
| Analyst client → ZTS, detokenization service | HTTPS, mTLS + token | Per case |

### 9.4 Builds

| Build | Contents | Use |
| --- | --- | --- |
| `cyber-otel-dev` | Agent components plus `devtokenkeys`, upstream `redaction` and `debug` | Tests only |
| `otel-gateway` (dev) | Gateway components plus `debug` | Tests only |
| `lakehouse-dev` | File receiver, `tokenize`, S3 exporter, `athenzkeys`, plus `devtokenkeys` and `debug` | Tests and demo only |
| Production agent and gateway | Same without `devtokenkeys`, upstream `redaction` and `debug` | **Not created yet**; a build check should reject the dev-only components |

## 10. Operations

The signals that matter are tokenization failures, export rejections, certificate age and reveal activity; two of them have no metric yet.

### 10.1 Metrics

| Metric (Prometheus name) | Labels | Meaning |
| --- | --- | --- |
| `otelcol_processor_tokenize_tokens` | `class` | Tokens issued |
| `otelcol_processor_tokenize_masked` | `rule_id` | Secrets masked |
| `otelcol_processor_tokenize_suppressed` | `rule_id` | Candidates dropped by false-positive checks |
| `otelcol_processor_tokenize_failures` | — | Values masked because tokenization failed (fail closed) |
| `otelcol_processor_tokenize_bytes_scanned`, `_duration` | — | Work and batch processing time (ms) |
| `otelcol_processor_patternredact_matches` | `rule_id` | Masks in traces and metrics |
| `otelcol_exporter_send_failed_log_records` | — | Agent records the gateway did not accept |
| `otelcol_receiver_refused_log_records` | — | Gateway rejections |

No metric reports a matched value. Not yet exported: data-key registrations waiting to be sent, and any metric from the detokenization service (only its audit log).

### 10.2 Alerts

| Alert | Condition | Likely cause |
| --- | --- | --- |
| Tokenization failing | `tokenize_failures` increasing | Class keys unavailable at data-key rotation; PII is being masked and cannot be revealed |
| Export rejected | `send_failed` or gateway `refused` increasing | Certificate, token or rotation-window problem; CA bundle mismatch |
| Certificate not refreshing | Certificate past 80% of its lifetime | Identity agent cannot reach ZTS |
| Reveal anomaly | Reveals per analyst well above normal, many denied attempts, or refusals by the volume cap (audit log) | Misuse or a stolen analyst identity |

### 10.3 Runbooks

1. **Certificate not refreshing.** Check the identity agent log and its reach to ZTS. The current certificate stays valid for the last third of its lifetime; if it expires, the agent can no longer fetch tokens or export.
2. **Detokenization service unavailable.** At start-up, `athenzkeys` fails and the agent does not become healthy. While running, nothing changes for the data: when a key is due, the agent keeps using its current, registered key, logs "next data key not registered" with the class, and retries with backoff. Values are masked (fail closed; the failure metric rises) only once the key is older than max\_key\_age (24 h). Every token stays revealable.
3. **Suspected key exposure.** Rotate in this order: the exposed key's version; the index keys of affected classes; agent certificates through CLM. Search the audit log for reveals of affected tokens. Old tokens stay revealable through retained versions.
4. **KMS or audit log unavailable.** Reveals answer 503 and return nothing. Data keys already opened stay usable in memory while KMS is down, but agents cannot register new ones; they keep their current keys, as in runbook 2.
5. **Registry restore.** Restore from backup. Tokens whose data keys are missing cannot be revealed; the agents' producer labels show which machines and windows are affected.
6. **Gateway rejects after rotation.** Check `previous_cert_window` against reload interval plus connection age plus grace, and clock skew between agents and the gateway (60 s tolerance).

## 11. Security

Each threat is closed by a control at a named point with a test that would fail if the control broke; the last column of 11.2 lists what is proposed but not built.

### 11.1 Threats and controls

| Threat | Control | Enforced at | Test |
| --- | --- | --- | --- |
| PII leaves the machine in cleartext | Tokenized or masked before the first hop | Agent, O8 | 0 of 4,230 planted values leaked (make compare); 0 leaks in 36 redacting load runs |
| Secrets become revealable | Credential rules always mask; `hash` refused in `tokenize` | Agent, O8 | 0 of 290 planted secrets leaked (one-pass test) |
| Agent reveals what it tokenized | Agent holds only the HPKE public key; private halves are KMS keys | Key design | Wrong-key, agent-reveal and other-tenant tests |
| Stolen token replayed | Token bound to the certificate | Gateway O9; service I4 | Replay with a same-identity certificate rejected |
| Unknown or foreign client | Chain must verify against the trusted CA bundle | Gateway, service | Foreign-CA rejection |
| Agent registers keys as another machine | Producer label must equal the caller | Service, O7 | Producer spoofing rejected |
| Tampered token | Header is the GCM associated data | I7 | Tamper tests on every field |
| Reveal abuse | Grant per class, case ID, rate limit, hourly volume cap, audit with no values | Service, I3–I8 | Audit contains no value or token |
| Data loss on certificate rotation | Dual-token window | Agent and gateway | 15,001 of 15,001 delivered |

### 11.2 Key exposure

| Key exposed | Attacker can | Step | Built | Proposed |
| --- | --- | --- | --- | --- |
| Reveal private key | With the registry and stored tokens, reveal every token of that class and version | I6 | KMS keys meant to be usable only by the service role; never leave KMS. Hybrid ML-KEM-1024 + P-384, so a future quantum computer cannot open a stolen registry | Scheduled versions; alert on key-policy changes |
| Index key | Guess values behind indexes: all SSNs in about 20 s, all 10-digit phones in about 3.5 min at 49 million guesses/s measured on one 30-core machine | O8 | Fetched into memory only; can be switched off per class (`no_index_classes`) | No index for SSN and phone by default; search by value only through the service |
| Data key | Decrypt one machine's tokens of one class for one 4-hour window; forge tokens for that machine | O6–O8 | Memory only; 4 h rotation | Disable core dumps and swap; lock key memory |
| Agent workload key | Act as that agent until expiry: fetch the index key, register keys, send data | O1–O5, O9 | Short lifetime; bound tokens; group-only file access | TPM-held keys; alert on one instance from two places |
| Detokenization TLS key | Serve agents a fake reveal public key so future tokens are encrypted to the attacker | O5 | Agents verify the server certificate | Signed class key sets |
| Analyst identity | Reveal the classes granted to that person, up to 10,000 values an hour | I1–I3 | Grant per class, case ID, rate limit, volume cap, audit; 60-minute credential | Sign-in with MFA; revocation of long-term certificates; reveal-volume alerts |
| Access token | Nothing without the certificate key | O4, I2 | Certificate binding | — |

### 11.3 Residual risks

- Index keys on every agent make low-entropy values guessable if a key leaks; disabling the index for those classes is the only full fix.
- Until signed key sets exist, an attacker who can impersonate the detokenization service to agents can capture future tokens.
- A person who may reveal a value can also save it, for example with `CREATE TABLE AS SELECT` in Spark. Case IDs are recorded, not checked against a ticket system.
- Dev builds hold static keys on disk; they must never reach production, and no build check enforces that yet.
- Gateway rejection paths are tested in unit tests only; the live runs covered the accepted path.

## 12. Performance and capacity

Across 45 one-minute runs at 2,000 records/s on 16 October, after the data-key change, no record was lost and no redacting run leaked a value. Tokenization with full authentication used 1.8 to 9.3 times less agent CPU than upstream masking in every case but one, and identity costs fall almost entirely outside the record path. A second matrix in December, after the post-quantum change, found no measurable change per record.

### 12.1 Agent CPU and identity timings

![Agent CPU per record, make load-e2e, 16 October 2026](diagrams/chart-cpu.svg)

The exception is short messages dense with PII (256 B with 10 values), where the per-value cryptography outweighs the scanning saved and upstream masking costs only 0.85 times as much as tokenization. Latency was the same in every configuration (p50 208 to 306 ms, p99 335 to 414 ms), set by batching at two hops.

**Before and after the data-key change.** The same 45 cases ran on 15 October, before data keys were registered at start (chart below).

![Agent CPU before and after the data-key change, 15 and 16 October 2026](diagrams/chart-before-after.svg)

Tokenization with full authentication changed by −1% to −23% per case, and forwarding alone, whose code the change does not touch, by −2% to −20%. The difference is run-to-run noise on this host: the change neither costs nor saves measurable CPU, as expected, since the record path now only reads the current key.

**After the post-quantum change.** On 22 December, 99 runs in containers with fixed CPU limits compared no tokenization, the basic rules and the rules with false-positive checks. No record was lost and no value leaked. CPU per record moved by a median of 2.1% for both rule sets and 4.7% for forwarding, whose code did not change, so the difference is noise. Preparing five data keys at start takes 3.2 ms instead of 0.45 ms. Container figures are higher than the process figures above and should not be mixed with them. Report: `docs/results/2026-12-22`.

**Identity and key timings** (chart below). Round trips to ZTS, the CLM and the detokenization service happen only at start, at rotation or on a first reveal; per-record and per-request steps cost microseconds. Registering one data key per class at start costs about 4 ms (5 × 0.83 ms), less than run-to-run variation: agent startup measured 64.8 ms p50, against 68.5 ms on 15 October. These figures predate the reveal keys in KMS, except the data-key wrap, which was measured again.

![Identity and key timings, make idperf, 16 October 2026](diagrams/chart-identity.svg)

### 12.2 Requirements status

| Requirement | Target | Measured | Status |
| --- | --- | --- | --- |
| No PII off the machine | 0 leaks | 0 of 4,230 planted; 0 in 36 redacting load runs | Met |
| Exact reveal | Original returned | 3,000 of 3,000; 20.7 million fuzz inputs | Met |
| Redaction latency (NFR-PERF-03) | p99 at or under 10 µs per 1 KiB, 200 rules | 7.4 µs clean, 8.5 µs with 5% PII | Met |
| No loss across certificate rotation | 0 lost | 15,001 of 15,001; 15,002 of 15,002 after the change | Met |
| Agent CPU (NFR-PERF-01) | At most 2% of a core at 1,000 logs/s | 3.4% at 1 KiB with 2 PII values (34.2 µs per record, October, process). In a 2-CPU container in December: 5.5% of the limit, of which forwarding alone 3.4% | Not yet; re-measure on reference hardware |
| Gateway throughput (NFR-PERF-02) | 50,000 records/s per replica | About 88,000/s per core, extrapolated | Not yet load-tested |
| No key material on disk (NFR-SEC-01) | None | Service: private keys in KMS, index keys as KMS ciphertext. Agents: memory only. Dev builds still use static key files | Met in KMS mode; ML-KEM path to confirm in AWS |

### 12.3 Sizing

| Quantity | Value | Basis |
| --- | --- | --- |
| Data-key registrations per agent | 30 a day, plus one per class per restart | 5 classes × one key per 4 h |
| Registry growth | About 73 KB per agent per day (8.3 KB under X25519) | 30 entries × 2,428 bytes, measured in the December matrix registry |
| Token size | 104 bytes (SSN) to 128 bytes (email) in the load samples; typical PII grows by 93 to 100 bytes | Header, index, data-key ID, then base64 of nonce, ciphertext and GCM tag, so longer values grow by a third more |
| Gateway CPU | 11.3 µs per record, about 88,000 records/s per core | 1 KiB, 2 PII, full auth |
| ZTS load per agent | Per certificate rotation: one refresh, plus one token per role (otel-producers) | O1–O4 |
| Reveal capacity | 0.81 ms warm per reveal (before KMS); 30 a minute and 10,000 values an hour per analyst by default. From Spark, 100,000 values in 0.80 s in one task, with the cap raised | I1–I9, rate limit; `lakehouse/demo/README.md` |

Load and identity figures, unless dated otherwise, were measured on 16 October 2026, after the data-key change; the 15 October baselines and every raw result are in `docs/results/2026-10-16` in the repository. One Apple M5 Ultra host ran every component as a local process, against the dev Athenz ZTS and CLM in the lab cluster. Each load case ran once, so expect about ±10% noise. Absolute CPU figures will be higher on typical agent hardware; the ratios between options are the reliable result.

## 13. Verification

Every claim in this document traces to a test that runs from the repository; the live tests run real binaries on one machine, against the dev Athenz or a local stand-in, not in a cluster.

### 13.1 Test suites

| Suite | What it proves | Command |
| --- | --- | --- |
| Unit (race detector on) | Engine, validators, token format, crypto, key providers, verifier order, processors | `make test` |
| Benchmarks and performance gate | Throughput and per-record cost against fixed thresholds, median of 3 runs | `make bench`, `make perf-gate` |
| Golden corpus | Every planted value tokenized or masked, nothing else changed | `make test-integration` |
| In-process comparison | Same messages and patterns through each processor; equal coverage proven in the test | `make compare` |
| Binary comparison | The same comparison through built collector binaries, incl. upstream `redactionprocessor` | `make compare-binary` |
| One-pass check | Mask and tokenize in one scan give the same output as two passes | `make compare-onepass` |
| Reveal keys in KMS | Set-up, tokenize and reveal through the AWS SDK against a local KMS | `make kms-e2e` |
| Load in containers | CPU, memory, loss and leaks under CPU limits; 99 runs on 22 December | `make perf-matrix` |
| Lakehouse | Collector, S3, Iceberg and Spark for two datasets; who may reveal what. 133 checks passed on 23 December | `make lakehouse-e2e` |

### 13.2 Live tests

| Test | Setup | Result |
| --- | --- | --- |
| End to end (`make live-athenz`) | identity-agent certificates for cyber-otel and an analyst; detokenization service in Athenz mode; analyst reveal with a cert-bound token | 11 of 11 checks pass: no cleartext out, AWS key masked, data key registered under this instance, analyst reveals, agent cannot reveal or obtain the analyst role, audit records the reveal without the value |
| Rotation under load (`make live-rotation`) | Certificate rotated about every 2 minutes for 5 minutes at 50 records/s; mTLS plus bound token to the gateway | 13 of 13 checks pass; 15,001 of 15,001 records delivered; 2 rotations; no refusals; data keys registered across rotations |
| Load matrix (`make load-e2e`) | 5 configurations × 3 sizes × 3 PII levels, 1 minute each at 2,000 records/s | 45 runs, zero loss; zero cleartext leaks in the 36 runs that redact (the none baseline forwards cleartext by design) |
| Identity timings (`make idperf`) | Startup, token fetch and data key registration latency | See section 12 |
| Key-service outage (make live-keyoutage) | 1-minute data keys at 50 records/s for 4 minutes; detokenization service stopped for 130 s across a rotation | 8 of 8 checks pass: 12,002 of 12,002 records, 0 masked, every token's data key registered, rotation resumed after recovery. Rotation under load rerun after this change: 13 of 13, 15,002 of 15,002, with fail-closed revocation checking at the gateway |

The rotation test failed twice before the dual-token window existed: 9,000 of 15,002 and then 6,300 of 15,001 records arrived. That run is the regression the window fixes.

### 13.3 Not yet verified

- Gateway rejection paths (foreign CA, wrong role, replayed token) run in unit tests only, not live.
- No run in the target test namespace (identity-agent plus cyber-otel in one EC2-like container) or as a Fargate sidecar under LocalStack.
- The unwrap against real AWS KMS. It is tested end to end through the unmodified AWS SDK client against `kmslocal` (`make kms-e2e`), a local KMS that speaks the AWS KMS protocol and performs the real ML-KEM-1024, raw P-384 ECDH and AES-256-GCM operations, with a per-identity policy for the admin/service split. That confirms our side of the wire and the cryptography, not AWS's implementation, IAM evaluation or latency. LocalStack cannot stand in: current images need an account token, and the free 2025 image has no ML-KEM and runs HKDF over the `DeriveSharedSecret` result, where AWS returns it raw.
- The identity and rotation tests of section 13.2 ran in October, before the reveal keys moved to KMS, and have not been repeated since.
- Sign-in of people against the real Athenz. The user provider exists only in `ztslocal`.
- The Spark path on Databricks or AWS. TLS from Spark is classical P-384 for now, because its image has OpenSSL 3.0; the keys that protect the data are post-quantum in any case.
- No soak test longer than 5 minutes, and none across a data-key rotation at the default 4 hours.

## 14. Limitations and open decisions

### 14.1 Known limitations

| Limitation | Effect | Path forward |
| --- | --- | --- |
| Agent CPU over target | With full auth at 1 KiB and 2 PII values: 34.2 µs per record (16 Oct; 35.9 µs on 15 Oct), about 3.4% of a core at 1,000 logs/s against a 2% target; about 17.5 µs of that is forwarding alone | Measure on a reference agent host reading files, not OTLP; then profile or revise the target |
| `tokenize` handles logs only | Traces and metrics get masking (`patternredact`), not reversible tokens | Extend through the shared walker if a use case needs it |
| Detokenization service runs as one process | Registry and audit log are local files, and rate limits and volume caps are in memory: a restart clears the caps, and a second process would count separately and not see new data keys | Shared registry and shared counters before running two replicas |
| Detokenization service exposes no metrics | Reveal rates and failures visible only in the audit log | Add Prometheus counters per outcome and class |
| No production manifests | Deployment exists only as test scripts | Write manifests for the test namespace, then the Fargate sidecar |
| Dev key provider has no build guard | A dev build could ship static keys | Fail the production build if `devtokenkeys` is linked |
| Single tenant assumed | The lakehouse demo runs two tenants, each with its own process, keys, policy and audit log; gateways with several tenants are not exercised | Revisit when a second tenant onboards |
| Key-service outage longer than max\_key\_age | After 24 h without a registered successor, values of that class are masked until the service returns | Alert on the rotation warning long before the limit; raise max\_key\_age if longer outages must be ridden out |

### 14.2 Open decisions

| Decision | Options | Blocking question |
| --- | --- | --- |
| How the gateway learns which agent sent a record | (a) Bound token checked at the receiver only; (b) carry identity past the batch processor | The batch processor drops the caller's auth info, and the exporter queue partitions only by metadata keys; resource attributes are ruled out because the sender controls them |
| Who unwraps data keys | Resolved: AWS KMS performs both halves of the hybrid decapsulation (section 5) | Confirm against AWS KMS |
| Jobs without a person behind them | (a) Refuse, as today; (b) named services with narrow grants | Which scheduled jobs need cleartext? |
| Index for low-entropy classes | (a) Keep with index key on agents; (b) off for SSN and phone | Do analysts need search by SSN or phone? |
| Signed class key sets | (a) Rely on TLS to the service; (b) sign key sets offline | Who holds the signing key? |
| Certificate lifetime | Set by CLM policy | Confirm the production lifetime so the dual-token window can be sized |

## 15. Appendices

### A. PII rule pack (tokenize)

All five rules tokenize. `class` selects the keys and is the unit of reveal permission. Copied from `internal/patternengine/rulepacks/pii.yaml`, version 0.1.0, without its two suppressions (section 3.1).

```yaml
- id: payment-card
  class: card
  regex: '\b(?:[0-9]{4}[ -]?){3}[0-9]{1,7}\b|\b[0-9]{4}[ -]?[0-9]{6}[ -]?[0-9]{4,5}\b'
  validator: card
- id: us-ssn
  class: ssn
  regex: '\b[0-8][0-9]{2}-[0-9]{2}-[0-9]{4}\b'
  validator: us_ssn
- id: email
  class: email
  regex: '\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b'
- id: iban
  class: iban
  regex: '\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,3})?\b'
  validator: iban
- id: phone-e164
  class: phone
  regex: '\+[1-9][0-9]{7,14}\b'
  scope: [attributes, log_body]
```

### B. Credentials rule pack (mask)

23 rules, all masked as `[REDACTED:<rule-id>]`, never tokenized: `aws-access-key-id`, `aws-secret-access-key`, `github-token`, `github-fine-grained-pat`, `gitlab-pat`, `slack-token`, `slack-webhook`, `stripe-key`, `google-api-key`, `npm-token`, `pypi-token`, `sendgrid-key`, `shopify-token`, `digitalocean-token`, `vault-token`, `anthropic-key`, `azure-storage-account-key`, `private-key-block`, `jwt`, `authorization-bearer`, `authorization-basic`, `password-assignment`, `url-credentials`.

The 28-rule default pack used by `patternredact` is a superset; a test checks every credentials rule matches the default pack.

### C. Agent configuration (cyber-otel)

```yaml
processors:
  memory_limiter:
    check_interval: 1s
    limit_percentage: 80
  tokenize:
    key_provider: athenzkeys
    # include_credentials_pack: true (default), rotation_interval: 4h, max_key_age: 24h (defaults)
  batch:
exporters:
  otlp_grpc:
    endpoint: <gateway>:4317
    tls:
      ca_file: /etc/cyber-otel/gateway-ca.pem
      cert_file: /run/identity/cert.pem
      key_file: /run/identity/key.pem
      reload_interval: 30s
    auth:
      authenticator: workloadauth/client
extensions:
  athenzkeys:
    cert_file: /run/identity/cert.pem
    key_file: /run/identity/key.pem
    zts_url: <zts-url>
    zts_ca_file: /etc/cyber-otel/zts-ca.pem
    tenant: <domain>
    endpoint: https://<detokenization-service>:8443
    ca_file: /etc/cyber-otel/detok-ca.pem
  workloadauth/client:
    zts_url: <zts-url>
    zts_ca: /etc/cyber-otel/zts-ca.pem
    cert_file: /run/identity/cert.pem
    key_file: /run/identity/key.pem
    scope: <domain>:role.otel-producers
    previous_cert_window: 15m
service:
  extensions: [athenzkeys, workloadauth/client]
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, tokenize, batch]
      exporters: [otlp_grpc]
```

### D. Gateway configuration

```yaml
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 0.0.0.0:4317
        tls:
          cert_file: /etc/gateway/gateway.pem
          key_file: /etc/gateway/gateway.key
          client_ca_file: /etc/gateway/tenant-bundle.pem
        keepalive:
          server_parameters:
            max_connection_age: 5m
            max_connection_age_grace: 30s
        auth:
          authenticator: workloadauth/server
extensions:
  workloadauth/server:
    registry_file: /etc/gateway/identity-registry.json
    jwks_ca: /etc/gateway/zts-ca.pem
    required_role: otel-producers
```

Sizing rule from the workloadauth README: `previous_cert_window` ≥ exporter `reload_interval` + gateway `max_connection_age` + grace + margin. Here 30 s + 5 m + 30 s = 6 m, inside the 15 m default. The rotation test used 30 s + 60 s + 10 s against 2 m 30 s.

### E. Detokenization service

```text
detokenizer serve -mode athenz -listen :8443 \
  -tls-cert /etc/detok/server.pem -tls-key /etc/detok/server.key \
  -tenants-dir /var/lib/detok/tenants -identity-registry /etc/detok/identity-registry.json \
  -zts-ca /etc/detok/zts-ca.pem -audit /var/log/detok/audit.jsonl \
  -rate 30 -values-per-hour 10000 -tls-kex pq-required -kms-region <region>

# a person signs in; Spark and other clients read the directory
detokenizer user-login -user-cert alice.pem -user-key alice.key -tenant <domain> -role cyber-analyst \
  -zts-url <zts-url> -zts-ca <ca> -out <directory>

detokenizer reveal -cert <analyst cert> -key <analyst key> -zts-url <zts-url> -zts-ca <ca> \
  -tenant <domain> -role cyber-analyst -endpoint https://<service>:8443 -ca <ca> \
  -case <case-id> -token 'tok:card:v1:...~'
```
