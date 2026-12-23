# Telemetry in Iceberg, revealed on SELECT

Logs are tokenized before they leave the collector, stored on S3 as typed Iceberg tables, and revealed inside a Spark
query. What a query reveals depends on who runs it. The encryption keys never reach Spark.

    source files -> collector (parse, tokenize) -> S3 landing (OTLP JSON, gzip)
      -> ingest.py -> Iceberg tables (Parquet, zstd)
      -> SELECT detok(user_name_tok, 'CASE-123') -> detokenizer POST /v1/reveal -> KMS

**Status.** Tested end to end on open-source Spark 4.0.1 with a local S3, a local KMS and a local stand-in for the
identity service (ZTS). **Not run on Databricks, AWS or a real Athenz.** For Databricks see
[databricks/README.md](databricks/README.md).

## Run it

Needs Docker, Go and `/usr/bin/python3` with PyYAML; see [what you need](../README.md#what-you-need).

    make lakehouse-e2e                       # both datasets, about 2 minutes
    KEEP=1 make lakehouse-e2e                # leave S3 and the tables up afterwards
    ROWS=3000 SEED=42 make lakehouse-e2e

The test uses its own compose project, volume and ports (18650-18659). `scripts/stack.sh up` starts a separate
development stack.

**To demonstrate it or to measure it**, use [demo](demo/README.md): a saved environment with 1,000,000 records per
dataset, prepared queries that follow an incident, and a load test.

## Datasets

Two datasets, two tenants. Each has its own bucket, S3 keys, reveal keys, policy, audit log and detokenizer process.

| Dataset | Tables | Sources | Tokenized |
|---|---|---|---|
| `endpoint_security` | `authentication`, `process_activity`, `network_activity`, `account_change`, `user_directory` | Windows Security, Sysmon, osquery, syslog, Active Directory export | logon name, user SID, person name, email, host name, IP address, device ID, parts of addresses and contacts |
| `payments` | `payment_events`, `chargebacks`, `payouts` | card gateway, legacy switch (ISO 8583), dispute service, payout journal | card, IBAN, email, phone, name, customer ID, address, IP address, host name, device ID, and the parts below |

- Endpoint columns use OCSF names. `datasets/*.yaml` lists every column with its meaning and how each source fills it.
- A tokenized field `user_name` becomes two columns: `user_name_tok` (the token) and `user_name_idx` (its index).
  Equal values have equal indexes, so joins and filters need no reveal.
- **Nothing is shortened or left partly readable.** A partial value (card BIN, last four digits, expiry, city, postcode,
  bank code, user agent) is tokenized too, in a class *without* an index: it has only a `_tok` column, two equal values
  look different, and nobody can group or join on it. The list is `no_index_classes` in the dataset file.
- Fields without a column go to the `unmapped` map. Records without a table go to `unmapped_events`, with the reason.
- Security codes, PIN blocks, track and chip data, and passwords are the exception: they are masked and cannot be
  recovered. PCI DSS 3.3.1 forbids keeping the card data among them after authorization, encrypted or not.
- In clear: times, amounts, currencies, countries, result codes, process names, merchants, department and job title of a
  user, and the IDs of transactions, disputes and payouts.

## Query

Resolve the index once, filter on it, and reveal last:

    -- query.py --credential DIR; {{index:...}} becomes the quoted index, computed once, so Iceberg can skip files
    SELECT event_time, source, detok(user_name_tok, 'SEC-1001') AS user_name
    FROM endpoint.security.authentication
    WHERE user_name_idx = {{index:username:alice.johnson}};

An event that has only a SID gets its account from the directory version valid at that time:

    SELECT e.event_time, detok(d.user_name_tok, 'SEC-1001') AS user_name
    FROM endpoint.security.account_change e
    JOIN endpoint.security.user_directory d ON d.user_sid_idx = e.user_sid_idx
    WHERE d.valid_from = (SELECT max(v.valid_from) FROM endpoint.security.user_directory v
                          WHERE v.user_sid_idx = e.user_sid_idx AND v.valid_from <= e.event_time);

Several `detok` columns in one SELECT share one Python process per task. Where the same few values fill many rows,
reveal each value once instead of once per row. In Python (`detok.py`):

    df = detok.reveal_columns(spark.table("payments.payments.payment_events"), ["customer_email"], "FRD-2002")

It joins on the index, so each row shows one spelling of the value. The [demo README](demo/README.md) has the same in SQL,
and measurements.

`detok_text(text, case)` reveals every token inside free text. A token the user may not see stays a token. A missing
case ID, a changed token or a request over the volume cap fails the query.

## Who sees what

The user signs in once with a long-term certificate and gets a short-lived one (60 minutes) with an access token bound
to it, the same way an agent does. Spark presents both to the detokenizer over mutual TLS. It names nobody, so a user
cannot pretend to be another.

    detokenizer user-login -user-cert alice.pem -user-key alice.key -tenant endpoint -role cyber-analyst -out DIR ...

The role in the token decides, through the tenant's `policy.yaml`: [test/policy-endpoint.yaml](test/policy-endpoint.yaml),
[test/policy-payments.yaml](test/policy-payments.yaml).

| Role | Reveals |
|---|---|
| `soc-tier1` | logon name, host name, IP address |
| `cyber-analyst` | the same, plus SID, person name, email, device ID, parts of addresses and contacts |
| `fraud-analyst` | email, phone, name, customer ID, address, IP address, device |
| `payments-investigator` | the same, plus card, IBAN, their parts and expiry, host name |

Searching by value (`token_index`) is a separate right. No role has it for card or IBAN: it would allow testing guessed
numbers.

- A user can reveal 10,000 values an hour. The cap is all-or-nothing per request.
- Every reveal is audited with user, case, query and a hash of the token, before the value is returned.

## Limits

- **A stolen credential works until it expires**, as that user, from anywhere that reaches the detokenizer. The local
  identity stand-in cannot revoke a long-term certificate.
- **Free text is found by rules, not understood.** Not found: a city standing alone, a person named in no other field of
  the record, short or unknown host names, and values inside base64-encoded commands. In a shortened email such as
  `d***a@example.com`, `a@example.com` is tokenized and `d***` stays.
- Jobs without a person behind them (service principals) are refused. That is an open decision.
- TLS from Spark is classical P-384: the image has OpenSSL 3.0. The detokenizer uses the post-quantum group with every
  client that offers it. The keys that protect the data are post-quantum in any case.
- A user who may reveal a value can also save it (`CREATE TABLE AS SELECT detok(...)`). Case IDs are checked for form,
  not for existence.
- The volume cap is held in memory: a restart clears it, and two detokenizer processes would count separately. Repeated
  tokens in different batches or columns, and retried tasks, count again.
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
| [spark](spark) | `ingest.py`, `maintain.py` (merges small files), `normalize.py`, `detok.py`, `query.py` |
| [databricks](databricks) | Unity Catalog functions and grants (not run) |
| [demo](demo) | Saved environment, prepared queries, load test and its results |
| [scripts](scripts), [test](test) | Local stack, identity and key services, collector run; end-to-end test |
