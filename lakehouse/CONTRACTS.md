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
- No value, token or credential is logged or put in an exception message.
