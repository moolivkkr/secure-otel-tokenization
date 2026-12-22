# Telemetry in Iceberg, revealed on SELECT

Logs are tokenized before they leave the collector, stored on S3 as typed Iceberg tables, and revealed inside a Spark
query. What a query reveals depends on who runs it. The encryption keys never reach Spark.

    source files -> collector (parse, tokenize) -> S3 landing (OTLP JSON, gzip)
      -> ingest.py -> Iceberg tables (Parquet, zstd)
      -> SELECT detok(user_name_tok, 'CASE-123') -> detokenizer POST /v1/reveal -> KMS

**Status.** Tested end to end on open-source Spark 4.0.1 with a local S3 and a local KMS. **Not run on Databricks or
AWS.** Databricks needs two decisions first, on TLS and on caller identity: see [databricks/README.md](databricks/README.md).

## Run it

Needs Docker, Go and, on macOS, `/usr/bin/python3` (it has PyYAML).

    make lakehouse-e2e                       # both datasets, about 2 minutes
    KEEP=1 make lakehouse-e2e                # leave S3 and the tables up afterwards
    ROWS=3000 SEED=42 make lakehouse-e2e

The test uses its own compose project, volume and ports (18650-18659). `scripts/stack.sh up` starts a separate
development stack.

## Datasets

Two datasets, two tenants. Each has its own bucket, S3 keys, reveal keys, policy, audit log and detokenizer process.

| Dataset | Tables | Sources | Tokenized |
|---|---|---|---|
| `endpoint_security` | `authentication`, `process_activity`, `network_activity`, `account_change`, `user_directory` | Windows Security, Sysmon, osquery, syslog, Active Directory export | logon name, user SID, person name, email |
| `payments` | `payment_events`, `chargebacks`, `payouts` | card gateway, legacy switch (ISO 8583), dispute service, payout journal | card, IBAN, expiry, email, phone, name, customer ID, address |

- Endpoint columns use OCSF names. `datasets/*.yaml` lists every column with its meaning and how each source fills it.
- A tokenized field `user_name` becomes two columns: `user_name_tok` (the token) and `user_name_idx` (its index).
  Equal values have equal indexes, so joins and filters need no reveal.
- Fields without a column go to the `unmapped` map. Records without a table go to `unmapped_events`, with the reason.
- Security codes, PIN blocks, track and chip data are masked and cannot be recovered.
- Host names and IP addresses are stored in clear, and so are the card BIN and last four digits.

## Query

Resolve the index once, filter on it, and reveal last:

    -- query.py --user alice; {{index:...}} becomes the quoted index, computed once, so Iceberg can skip files
    SELECT event_time, source, detok(user_name_tok, 'SEC-1001') AS user_name
    FROM endpoint.security.authentication
    WHERE user_name_idx = {{index:username:alice.johnson}};

An event that has only a SID gets its account from the directory version valid at that time:

    SELECT e.event_time, detok(d.user_name_tok, 'SEC-1001') AS user_name
    FROM endpoint.security.account_change e
    JOIN endpoint.security.user_directory d ON d.user_sid_idx = e.user_sid_idx
    WHERE d.valid_from = (SELECT max(v.valid_from) FROM endpoint.security.user_directory v
                          WHERE v.user_sid_idx = e.user_sid_idx AND v.valid_from <= e.event_time);

`detok_text(text, case)` reveals every token inside free text. A token the user may not see stays a token. A missing
case ID, a changed token or a request over the volume cap fails the query.

## Who sees what

Set per tenant in `policy.yaml`; the test uses [test/policy-endpoint.yaml](test/policy-endpoint.yaml) and
[test/policy-payments.yaml](test/policy-payments.yaml).

| Role | Reveals |
|---|---|
| `soc-tier1` | logon name |
| `cyber-analyst` | logon name, SID, person name, email |
| `fraud-analyst` | email, phone, name, customer ID, address |
| `payments-investigator` | the same, plus card, IBAN and expiry |
| `spark-service` | nothing itself; may only ask on behalf of a user |

- A user can reveal 10,000 values an hour. The cap is all-or-nothing per request.
- Every reveal is audited with user, case, query and a hash of the token, before the value is returned.

## Limits

- **The detokenizer trusts Spark to name the user.** On Databricks the platform sets it. In open-source Spark anyone with
  the session can set it, so the local setup demonstrates the roles but does not enforce them.
- A user who may reveal a value can also save it (`CREATE TABLE AS SELECT detok(...)`). Case IDs are checked for form,
  not for existence.
- The volume cap is held in memory: a restart clears it, and two detokenizer processes would count separately. Repeated
  tokens in different batches, and retried tasks, count again.
- New index keys change every index and `event_uid`. Old and new rows then no longer join, and collecting old files
  again stores them twice. No re-indexing job exists.
- `CORP`, the `GRP-` prefix and the directory OUs that hold people are marked `SITE` in `endpoint_security.yaml` and must
  be set per customer. A person in an unlisted OU could stay in clear inside a directory path.
- Text that matches no parser is withheld, and the original is lost.
- The Iceberg catalog is file-based and safe for one writer only. Production needs a real catalog.

## Files

| Path | Contents |
|---|---|
| [CONTRACTS.md](CONTRACTS.md) | Interfaces between the parts, dataset file format |
| [datasets](datasets), [samples](samples) | Schemas and rules; synthetic data generators with their checks |
| [spark](spark) | `ingest.py`, `normalize.py`, `detok.py`, `query.py` |
| [databricks](databricks) | Unity Catalog functions and grants (not run) |
| [scripts](scripts), [test](test) | Local stack, collector run; end-to-end test |
