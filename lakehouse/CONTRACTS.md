# Lakehouse contracts

The interfaces between the parts of the S3/Iceberg/Spark flow. A change here affects every part.

    raw source files -> collector (parse -> tokenize -> awss3) -> S3 landing (OTLP JSON, gzip)
      -> ingest.py (normalize by dataset YAML) -> Iceberg tables -> SELECT detok(col, case)
      -> detokenizer POST /v1/reveal -> KMS

Two datasets, two tenants: `endpoint` (security events) and `payments`. Each has its own bucket,
Iceberg catalog, KMS keys, data-key registry, policy, audit log and detokenizer process. A
principal granted in one has no grant in the other.

## 1. Tokenize processor: `field_rules`

Added to the existing processor config. Rules run per log record, in order.

    tokenize:
      field_rules:
        - id: username-fields
          keys: [TargetUserName, SubjectUserName, body.user.name]
          class: username
          action: tokenize            # default; or "mask" -> [REDACTED:<id>], never revealable
          replace_elsewhere: true     # default false
          only: '^S-1-5-21-'          # optional: apply only if the whole value matches
          except: [SYSTEM, root]      # optional: exact, case-insensitive
          except_pattern: '\$$'       # optional
        - id: username-in-path
          pattern: '(?i)[\\/](?:Users|home)[\\/]([^\\/:"*?<>|\s]+)'   # capture group 1 is the value
          class: username
          except: [Public, Default]

- `keys` match a leaf by key name or by dotted path suffix, case-insensitive, at any depth in body,
  log attributes and resource attributes. The whole value is replaced. Numbers are converted to
  strings first. Empty strings and "-" are never touched.
- `replace_elsewhere`: after field and pattern rules run, every other occurrence of the value in the
  same record (whole word, case-insensitive, outside existing tokens, at least 3 characters) is
  tokenized under the same class. For `DOMAIN\user` the bare `user` is also replaced. This covers
  Windows rendered messages, which repeat the field values.
- Pattern rule packs still run over every string, and now over integer (and integral double) values.
- Order: field `keys` rules -> pattern packs -> field `pattern` rules -> replace_elsewhere.
- Classes used by field_rules get data keys prepared at start like pack classes.

Index normalization (`tokencrypto.Normalize`), so one person has one index across sources:
- `username`: drop everything up to the last `\`, drop from the first `@`, lower-case.
- `sid`: upper-case. `person_name`: lower-case, runs of whitespace become one space, trimmed.
- `customer_id`, `address`, `card_expiry`, and other classes: unchanged.

## 2. Detokenizer: same endpoint, batch form

> Users now authenticate themselves (section 6.3). `on_behalf_of`, the delegate and the `groups` with
> user names below apply only with `-allow-delegation` and in dev mode; the lakehouse uses neither.

`POST /v1/reveal`. The single form (`{"token","case_id"}`) is unchanged. Batch form:

    {"case_id":"CASE-123","on_behalf_of":"alice","query_id":"<opaque, audit only>","tokens":["tok:...~", ...]}
    200 {"results":[{"value":"..","class":"username"} | {"error":"forbidden|malformed|unknown_key|tampered","class":".."}, ...],
         "revealed":3,"denied":1}

`results` has the order and length of `tokens`. Other statuses reveal nothing: 400 (body, case ID),
401, 403 (caller is not a delegate but sent `on_behalf_of`; or tenant not served), 413 (over 5000
tokens or 8 MiB), 429 (volume cap), 503 (audit log cannot be written).

`POST /v1/index`: `{"class","values":[..],"on_behalf_of"}` -> `{"indexes":[..]}`. Needs action
`search`. At most 100 values. Rate limited and audited without the value.

Rules:
- The caller is authenticated exactly as today (dev: X-Dev-Principal on loopback; athenz: mTLS plus
  certificate-bound token). Spark is a caller with role `reveal-delegate`. Being a delegate grants
  no reveal right of its own: the end user in `on_behalf_of` must hold the grant, and a delegate that
  omits `on_behalf_of` is refused.
- The user's grants come from the tenant's own `policy.yaml`, never from the request.
- Authorization is per class, before any decryption.
- Volume cap: revealed values per user in a rolling hour (default 10,000), checked before
  decryption, all-or-nothing per request.
- Audit is fail-closed: records are written before values are returned. One record per revealed or
  failed token (sha256 only), one per denied class with a count. Fields added: `delegate`,
  `query_id`, `action`, `count`.
- `case_id` must match `^[A-Z][A-Z0-9]{1,15}-[0-9]{1,12}$` in the batch form.

policy.yaml (existing format plus actions `search` and `delegate`):

    groups:
      spark-service: [svc.spark-lakehouse]
      soc-tier1: [tina]
      cyber-analyst: [alice]
    grants:
      - {group: spark-service, action: delegate, classes: ["*"]}
      - {group: soc-tier1, action: reveal, classes: [username]}
      - {group: soc-tier1, action: search, classes: [username]}
      - {group: cyber-analyst, action: reveal, classes: [username, sid, person_name, email]}
      - {group: cyber-analyst, action: search, classes: [username, sid, email]}

Test principals. endpoint: `alice` (cyber-analyst), `tina` (soc-tier1), `nora` (no grants).
payments: `frank` (fraud-analyst: email, phone, person_name, customer_id, address), `pam`
(payments-investigator: card, iban, card_expiry plus frank's classes), `nora` (none). `alice` has no
grant in payments; `frank` and `pam` have none in endpoint.

## 3. Dataset YAML (`lakehouse/datasets/<dataset>.yaml`)

One file per dataset. It drives both the collector config and the Iceberg tables.

    dataset: endpoint_security
    tenant: endpoint            # detokenizer tenant, Iceberg catalog name
    namespace: security         # Iceberg namespace: endpoint.security.<table>
    bucket: endpoint-lake
    classes: [username, sid, person_name, email]
    sources:
      windows_security:
        file: windows_security.jsonl          # in the sample directory
        operators: [ ... ]                    # filelog receiver operators, verbatim
    field_rules: [ ... ]                      # section 1, verbatim
    tables:
      authentication:
        doc: ...
        partition: [days(event_time)]
        sort: [event_time]
        columns:
          - {name: event_time, type: timestamp, doc: ...}
          - {name: user_name, type: string, class: username, doc: ...}   # -> user_name_tok, user_name_idx
          - {name: command_line, type: string, doc: ...}                 # free text, may hold tokens
        routes:
          - source: windows_security
            when: {body.event_id.id: [4624, 4625]}    # all must match; a list means "any of"
            map:
              user_name: body.event_data.TargetUserName
              src_ip: [body.a, body.b]                # first non-null
              process_id: {path: body.event_data.ProcessId, fn: hex_int}
            const: {class_uid: 3002}
            lookup:
              activity_id: {path: body.event_id.id, values: {"4624": 1}, default: 99}

Types: string, int, bigint, double, boolean, timestamp, date, decimal(p,s), array<string>,
map<string,string>.

Paths start with `body`, `attributes`, `resource`, `time` or `observed_time`. At each level the
longest key made of the remaining dotted parts is tried first, so `attributes.log.file.name` finds
the key `log.file.name`. "" and "-" become null.

`fn`: hex_int, lower, upper, basename, epoch_s, epoch_ms, epoch_ns, hash_md5 / hash_sha1 /
hash_sha256 (from `SHA1=..,SHA256=..`), bool_yes (Windows "%%1842" and "Yes" -> true), json (object or
array to JSON text), windows_msg (first line of a rendered message), split_lines.
Timestamps without fn are ISO 8601; a missing zone is UTC.

A column with `class` takes the token. `<name>_tok` is the token and `<name>_idx` its index part. If
the value is not a token (an `except` value such as SYSTEM), `<name>_tok` holds the clear value and
`<name>_idx` is null.

Added to every table by the engine, not listed in YAML: `event_uid` (sha256, merge key), `ingest_time`,
`source`, `unmapped` map<string,string> (every body/attribute leaf the route did not use, by path).
Records no route accepts go to `unmapped_events` (engine-defined: event_uid, event_time, ingest_time,
source, reason, record).

## 4. Samples (`lakehouse/samples/<tenant>/generate.py`)

`generate.py --out DIR --rows N --seed S` (standard library only, deterministic) writes the source files
and `planted.json`:

    {"sensitive": {"username": ["alice.johnson", ...], "card": [...]},   # must never appear in S3
     "never_revealable": ["<cvv/pan track/password values>"],            # masked, no token either
     "personas": {...}}                                                  # facts the e2e test asserts

All people, cards and accounts are synthetic: test card ranges, example.com domains, documentation IP
ranges for public addresses. Every column of every table must be non-null in at least one row.

## 5. Spark UDFs (`lakehouse/spark/detok.py`)

- `detok(token STRING, case_id STRING)`: column holding one token. `detok_text(text, case_id)`: every
  token inside free text. Same behaviour: null -> null, non-token -> unchanged, forbidden -> token left as
  is, any other failure -> the query fails.
- `token_index(class, value)`: runs once on the driver. Analysts put the result in a session variable
  or literal so Iceberg can prune; as a per-row UDF it would defeat pushdown.
- The user comes from the platform (`TaskContext.getLocalProperty("user")`), never from an argument.
- The caller credential is a separate pluggable piece: dev header locally, Databricks service credential
  or workload identity in production.
- UDFs are non-deterministic (never cached or reordered across users), and only distinct tokens in a
  batch are sent, at most 5000 a request.
- A Python worker keeps one TLS connection for up to 30 idle seconds. The credential is read again and its owner checked
  before every request; another certificate, server or CA means a new connection. The server verifies every request in full.
- `reveal_columns(df, names, case_id)`: reveals each distinct indexed value once and joins it to its rows. One reveal, one
  audit record and one count against the cap stand for all rows with that value.
- No value, token or credential is logged or put in an exception message.

## 6. Version 2: no partial values in clear, users with their own identity

Where this section differs from sections 1-5, this section wins.

### 6.1 Tokenized in addition

Principle: nothing is masked or shortened to stay readable; whatever identifies a person, a card or a machine, whole or
in part, is a token. A partial or low-variety value gets a token **without an index**, because its index would link
records by the partial value and reveal it by frequency. (Unchanged: secrets, security codes, PIN blocks, track and chip
data are masked and never stored in any form. PCI DSS 3.3.1 forbids keeping them after authorization, also encrypted.)

| Class | Index | Values |
|---|---|---|
| `hostname` | yes | host names of any machine, short or full, also inside text, SPNs and URLs |
| `ip` | yes | IPv4 and IPv6 addresses, also inside text. Clear: loopback, unspecified (`127.0.0.1`, `::1`, `0.0.0.0`, `::`) |
| `device_id` | yes | hardware UUID and serial number, device fingerprint |
| `card_part` | **no** | first six, last four, issuer name, a card number already truncated by the source, card vault reference |
| `iban_part` | **no** | bank BIC, bank name, last digits of an IBAN |
| `contact_part` | **no** | shortened phone or email, given name or surname alone |
| `device_part` | **no** | user agent |
| `card_expiry` | **no** | expiry |
| `address_part` | **no** | office location, address line 2, city, region, postcode, postcode region (of a person, not of a merchant) |

`Normalize`: `hostname` lower-case, no trailing dot; `ip` canonical form (RFC 5952; IPv4-mapped IPv6 becomes IPv4);
`device_id` upper-case. A short and a full host name have different indexes, so a source that logs short names must
complete them in its operators (marked `SITE`).

Tokenize processor: `no_index_classes: [card_part, ...]`. A token of such a class has an empty index part:
`tok:card_part:v1:.<dek-id>.<ciphertext>~`.

Dataset YAML: `no_index_classes: [...]` beside `classes` (a subset of it). A column of such a class has only
`<name>_tok`, no `<name>_idx`. It cannot be a partition or sort column.

### 6.2 Policy

| Tenant | Role | Reveal | Search |
|---|---|---|---|
| endpoint | `soc-tier1` | username, hostname, ip | the same |
| endpoint | `cyber-analyst` | username, sid, person_name, email, hostname, ip, device_id, address_part, contact_part | username, sid, email, hostname, ip, device_id |
| payments | `fraud-analyst` | email, phone, person_name, customer_id, address, address_part, contact_part, ip, device_id, device_part | email, customer_id, ip, device_id |
| payments | `payments-investigator` | fraud-analyst's, plus card, card_part, card_expiry, iban, iban_part, hostname | fraud-analyst's |

### 6.3 User identity

The end user authenticates to the detokenizer directly, with a workload identity obtained like an agent's. Spark names
nobody: it only carries the user's short-lived credential.

    long-term user certificate -> attestation signed with its key + CSR -> ZTS
      -> short-lived workload certificate (default 60 min) -> access token bound to it (RFC 8705)
      -> Spark tasks: mTLS + bound token -> detokenizer: verifies both, reads the roles from the token

- Long-term certificate: issued by the tenant's CA, clientAuth, exactly one URI SAN
  `spiffe://<tenant>.<base-domain>/user/<name>`; `<name>` matches `^[a-z0-9][a-z0-9_-]{0,62}$`.
- Instance provider `sys.auth.vertix-user`: accepts only such a certificate, and only for the Athenz service of that
  very user. Principal: `<tenant>.user.<name>` (domain `<tenant>.user`, service `<name>`). It never confirms a device
  certificate, and the device provider never confirms a user certificate.
- Roles are Athenz roles in the tenant domain. The detokenizer maps them to classes with policy.yaml (section 6.2: role
  name = group name).
- A user credential is a directory: `cert.pem`, `key.pem`, `token` (0600, or readable by a group if root owns it, as in a
  Kubernetes secret volume). The long-term key never goes to Spark. Each file is replaced atomically, not the three
  together: a reader that finds a mixture reads again.
- Service principals and scheduled jobs have no user identity and are refused. Open decision, see the Databricks README.
- Services attested by a device, such as `<tenant>.analyst`, cannot reveal unless `-analyst-services` names them.
- Delegation (`on_behalf_of`) is off unless the detokenizer runs with `-allow-delegation`. The lakehouse does not use it.
- The audit principal is the certificate's principal, `auth_method` is `bound-token`.

### 6.4 TLS

`serve -tls-kex pq-required` (default, unchanged for agents) accepts only SecP384r1MLKEM1024. `pq-preferred` uses it when
the client offers it, otherwise classical P-384. TLS 1.3 only in both. The audit record holds the negotiated group
(`tls_kex`), for reveals and index searches; key requests of agents (always post-quantum) and refused handshakes are not audited.
Python offers the post-quantum group by itself from 3.15 with OpenSSL 3.5. The Spark image (Python 3.10, OpenSSL 3.0)
uses P-384.

### 6.5 Command-line interfaces

    detokenizer user-login -user-cert F -user-key F -zts-url U -zts-ca F -tenant T -role R[,R] -out DIR [-expiry 60m]
    ztslocal -listen 127.0.0.1:PORT -dir DIR [-config FILE]     development only: a stand-in for ZTS and both providers

`-zts-url` ends in `/zts/v1`. `detok.py` reads DETOK_URL (https), DETOK_CA_FILE and the credential from DETOK_CERT_FILE,
DETOK_KEY_FILE and DETOK_TOKEN_FILE. Optional: DETOK_TLS_GROUPS, and DETOK_SESSION_USERS, which maps the platform's user
names to principals and is required on Databricks.
