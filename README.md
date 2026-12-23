# Secure telemetry tokenization for OpenTelemetry

This project keeps personal data and secrets out of logs, traces and metrics, and lets authorized analysts get the original values back when they need them.

- **Personal data in logs is tokenized.** Card numbers, email addresses, names, IP addresses and similar values become encrypted tokens on the machine that produced the log, before anything is sent. An authorized person can reveal them, tied to a case number.
- **Secrets are masked.** Cloud keys, API tokens, passwords and private keys become `[REDACTED:<rule-id>]` and can never be revealed. Traces and metrics are masked only.
- **Analysts can still search and join.** The same value always gives the same index, so records can be linked without revealing anything.
- **Analysts can query it with Spark.** Logs are stored as typed Iceberg tables on S3, and `detok(...)` reveals values inside a `SELECT`, according to the rights of the person who asks.

```
 log files ──► OpenTelemetry collector ──► S3 ──► Iceberg tables ──► Spark SQL ◄── analyst
               tokenize + mask                    (tokens only)      SELECT detok(...)
                    │                                                     │ the analyst's own
                    │ encrypted data keys                                 │ certificate and token
                    └────────────────────────► detokenizer ◄──────────────┘
                                               checks rights, writes the audit log
                                                    │
                                                   KMS (private keys never leave it)
```

The collector can also send to a gateway and other destinations instead of S3: see the [user guide](docs/user-guide.md).

**Contents:** [Results](#results-at-a-glance) · [What you need](#what-you-need) · [Install on a Mac](#install-on-a-mac) · [Compile](#compile) · [Test](#test) · [Run the demo](#run-the-demo) · [Reveal values in Spark](#reveal-values-in-spark) · [Your own logs](#use-it-for-your-own-logs) · [Databricks](#databricks) · [Troubleshooting](#troubleshooting) · [Not tested](#not-tested) · [Repository layout](#repository-layout) · [Further reading](#further-reading)

## Results at a glance

Everything here was measured on a development Mac, not on the target AWS or Databricks environment.

| | Result | Measured |
| --- | --- | --- |
| Personal data leaked | 0 of 4,230 planted values; 0 in 36 load runs with tokenizing or masking | October 2026 |
| Agent CPU, 1 KiB records at 1,000 logs/s | 5.5% of a 2-CPU limit, of which 3.4% is forwarding alone. 8 KiB records come to about 8–10% (estimate) | December 2026 |
| Agent CPU against OpenTelemetry's `redactionprocessor`, same rules and messages | 1.8–9.3× less, except for 256-byte messages with 10 values each, where it uses about 1.2× more | October 2026 |
| Agent memory | 38–236 MiB peak over 99 runs; the record rate drives it, not tokenizing | December 2026 |
| Engine, 1 KiB value, 200 rules | 4.6 µs (2.12 ms when every rule runs its own regex) | October 2026 |
| Records lost | 0, also across certificate rotation and a 130 s key-service outage | October 2026 |
| One reveal, before the keys moved to KMS | 0.81 ms; 22 ms for the first call | October 2026 |
| Reveal 100,000 values in one Spark task | 0.80 s | December 2026 |
| Join four whole tables (155,935 rows in the result) and reveal 467,805 values | 1.13 s; 0.78 s without reveal | December 2026 |

Sources: [October](docs/results/2026-10-16), [December load matrix](docs/results/2026-12-22/report.html), [Spark](lakehouse/demo/README.md#load-test).

## What you need

| | For what |
| --- | --- |
| macOS | The only system this was run on. On Linux the demo probably needs changes: the scripts use `host.docker.internal`, `/usr/bin/python3` and `open` |
| Go 1.26 or later (used: 1.27.1) | Compiling. The first build downloads modules |
| Docker Desktop with Compose, running | S3 and Spark. **Give it 16 GB of memory** for the demo: one load job may use 12 GB. The tests ran with 31 GB; less than 16 GB was not tried |
| Xcode Command Line Tools | `make`, `git` and `/usr/bin/python3` |
| PyYAML for `/usr/bin/python3` | The scripts call exactly this Python, and macOS does not include PyYAML. `install.sh` adds it; by hand: `/usr/bin/python3 -m pip install --user pyyaml==6.0.3` |
| Disk | About 4 GB for the images, plus the data: about 11 GB for the full demo (5.5 GB tables, 5.3 GB generated source files), far less with 50,000 rows |

You do not need AWS, Databricks or LocalStack. In the demo, S3 is a small server in Docker (VersityGW), and the KMS and the identity service are local programs built from this repository.

## Install on a Mac

```sh
git clone https://github.com/moolivkkr/secure-otel-tokenization.git
cd secure-otel-tokenization
./install.sh --check      # what is missing on this Mac; changes nothing
./install.sh              # compile, load 50,000 rows per data set, check them, open the notebooks
```

The repository is private, so `git clone` needs your GitHub sign-in. Start Docker Desktop first.

| Option | |
| --- | --- |
| `--rows 1000000` | The full-size demo |
| `--no-open` | Everything except opening the notebooks |

If there is a demo already, the script starts it and does not replace its data. The only thing it adds outside this folder, apart from the download caches of Go and Docker, is PyYAML in your own Python folder.

The rest of this page explains the single steps.

## Compile

```sh
make lakehouse-programs
```

This puts five programs in `_build/`: the collector, the detokenizer, the local KMS, the local identity service and the identity agent. It took 28 seconds with empty caches. Compile again after every change to the Go code. The demo does not do it for you.

The code for workload identity comes from another repository, `identity-platform`. The part that is needed here is copied into [`third_party/identity-platform`](third_party/identity-platform/README.md), so you do not need that repository. `scripts/sync-identity-platform.sh` takes over a newer version.

## Test

| Command | What it checks | Needs |
| --- | --- | --- |
| `make lakehouse-e2e` | **The whole flow:** generated logs, collector, S3, Iceberg, Spark, who may reveal what. Prints a `PASS` or `FAIL` line per check | Docker |
| `make lakehouse-test` | The table definitions against the sample logs | – |
| `make smoke-tokenize-dev` | One log with a card, an email address, an SSN and an AWS key: only tokens and masks come out, and only an analyst can reveal | Free ports 4317 and 8480 |
| `make kms-e2e` | The same with the private keys in a local KMS | |
| `make test`, `make test-integration` | The engine, masking, and difficult messages | – |

On 23 December 2026 `make lakehouse-e2e` was run from a clean copy: 133 passed, 0 failed, in about 2 minutes, plus 46 seconds to build the images the first time. It uses its own ports and data, so it does not touch the demo. The other tests and benchmarks are in the [user guide](docs/user-guide.md#10-test-and-benchmark).

## Run the demo

The demo has two data sets, endpoint security and payments. Each hides one incident, and prepared queries follow it. All data is synthetic.

`./install.sh` does all of this. Step by step: start Docker Desktop, [compile](#compile), then:

```sh
cd lakehouse/demo
ROWS=50000 ./demo.sh build      # generate logs, send them through the collector, load the tables
./demo.sh verify                # compare the tables with what was generated
./demo.sh present               # open both notebooks in your browser, signed in
```

| Step | What you should see | Time |
| --- | --- | --- |
| `build` with 50,000 rows per data set | `built; the source files (…) are no longer needed` | 2¼ min, plus the Spark image the first time |
| `build` with 1,000,000 rows (leave out `ROWS`) | the same | about 14 min, not counting the time to generate the logs |
| `verify` | 33 lines with `PASS`, none with `FAIL` | ½ min |
| `present` | two browser tabs with notebooks | under a minute |

50,000 rows are enough to show everything: the prepared queries return the same number of rows as with 1,000,000. Use 1,000,000 to show speed.

> **`build` starts with empty tables.** Running it again deletes the demo data you have and generates it anew. To start an existing demo, use `up` or `present`.

### In the notebooks

1. Run the first cell with Shift+Enter. It starts Spark, about 10 seconds.
2. Run the cells in order. `%%sql alice` at the top of a cell says who asks.
3. Compare queries 03 and 04 of the endpoint notebook. It is the same SQL: tina (tier 1) sees tokens, alice (analyst) sees names. In the payments notebook it is 02 and 03, with frank and pam.

**With the slides:** the appendix of the [presentation](docs/Secure%20Telemetry%20Tokenization.pdf) links to every query. Run `./demo.sh present` first, and open the slides in the browser it used. The links contain no password, so without that sign-in they stop at a login page. The Spark UI links (ports 18811 and 18813) work after the first cell has run.

Without a browser: `./demo.sh shell endpoint` is a SQL shell, and `./demo.sh run endpoint` runs the whole story.

### Start, stop, keep

| Command | |
| --- | --- |
| `./demo.sh status` | Running or stopped, and the size of what was loaded |
| `./demo.sh login` | Renew the users' credentials; they are valid for 60 minutes |
| `./demo.sh down` | Stop everything. Data and keys stay |
| `./demo.sh up` | Start again, for example after a restart of the Mac; then `present` for the notebooks |
| `./demo.sh save FILE.tar`, `restore FILE.tar` | Everything in one archive, to keep or to move |

The keys, users and audit logs are in `lakehouse/.demo` (not in git), the tables in the Docker volume `otel-lakehouse-demo_s3`. **One is useless without the other.** The archive and `lakehouse/.demo` hold private keys: treat them like a password file.

The [demo page](lakehouse/demo/README.md) has every query with what it shows, all commands and all measurements.

## Reveal values in Spark

A tokenized field has two columns: `user_name_tok` (the token) and `user_name_idx` (its index). Search and join on the index, and reveal last:

```sql
SELECT event_time, source, detok(user_name_tok, 'SEC-1001') AS user_name
FROM endpoint.security.authentication
WHERE user_name_idx = {{index:username:alice.johnson}};
```

- **`'SEC-1001'` is the case number**, the reason for looking. It is required and goes into the audit log with the user and the query. Only its form is checked, not whether the case exists.
- **`{{index:<class>:<value>}}`** is replaced with the index of a value you already know. It works in the notebooks, the demo shell and `query.py`.
- **`detok_text(text, 'SEC-1001')`** reveals every token inside free text.
- **Where the same values repeat in many rows**, reveal each one once, in Python:

  ```python
  detok.reveal_columns(spark.table("payments.payments.payment_events"), ["customer_email"], "FRD-2002")
  ```

What happens without the right to see something:

| Situation | Result |
| --- | --- |
| Your role may not reveal this kind of value | The query works and the token stays a token |
| No case number, or a changed token | The query fails |
| Over 10,000 values in an hour | The query fails; the user has to wait |
| Your credential has expired | The query fails until you sign in again |

Each person signs in with their own long-term certificate and gets a credential for 60 minutes (`detokenizer user-login`); `demo.sh` does this for the demo users. Rights are per role, in a policy file per tenant such as [policy-endpoint.yaml](lakehouse/test/policy-endpoint.yaml). See [who sees what](lakehouse/README.md#who-sees-what).

## Use it for your own logs

**In a collector you already have:** build in the `tokenize` processor and put it first in the logs pipeline. The built-in rules cover cards, SSNs, email addresses, IBANs and phone numbers, and mask secrets:

```yaml
processors:
  tokenize:
    key_provider: devtokenkeys        # development only; athenzkeys in production
    field_rules:
      - id: user-fields
        keys: [TargetUserName, user.name]   # the whole value of these fields
        class: username
        replace_elsewhere: true             # also where the name is repeated in the message
    rule_packs: [/etc/otel/rules/custom.yaml]   # optional: your own patterns

service:
  pipelines:
    logs: { receivers: [otlp], processors: [tokenize, batch], exporters: [otlp] }
```

The detokenizer needs keys for every class you use, here `username`. All settings, custom rules and running it by hand are in the user guide: [tokenize](docs/user-guide.md#5-configure-the-tokenize-processor), [traces and metrics](docs/user-guide.md#6-configure-patternredact-for-traces-and-metrics), [rules](docs/user-guide.md#7-write-your-own-rule-pack), [production](docs/user-guide.md#11-moving-to-production).

**To store a new source as Iceberg tables:** describe its parsing, fields and columns in a dataset file. Start from [payments.yaml](lakehouse/datasets/payments.yaml); the format is in [CONTRACTS.md](lakehouse/CONTRACTS.md). [gen-collector-config.py](lakehouse/scripts/gen-collector-config.py) makes the collector configuration from it.

Rules find values, they do not understand text. A city or person named only in free text can stay readable: see the [known limits](lakehouse/README.md#limits), and check with your own samples before you rely on it.

## Databricks

**Designed, but not run in a Databricks workspace.** The same `detok.py` is tested on open-source Spark 4.0.1. The [Databricks guide](lakehouse/databricks/README.md) has the setup with one Unity Catalog secret per user, the grants, the functions for SQL warehouses, and the list of what to check first in a workspace.

## Troubleshooting

| What you see | What to do |
| --- | --- |
| `No module named 'yaml'` | `/usr/bin/python3 -m pip install --user pyyaml==6.0.3`, or `./install.sh` |
| `make` works but Docker commands fail | Start Docker Desktop and wait until it is ready |
| `port … is in use` | Another program has that port. The demo uses 18800–18813. Stop that program; if it is an older demo, use its own `./demo.sh down` |
| `not running: demo.sh up` | `./demo.sh up` |
| A slide link or notebook asks for a password | `./demo.sh present`, then use the browser it opened. Every start makes a new password, so old tabs and saved addresses stop working |
| A slide link opens the notebook but not at the query | The notebook was started by an older version: `./demo.sh present` |
| Queries fail after an hour | `./demo.sh login`; the notebooks can stay open |
| `volume cap or rate limit reached` | The user revealed 10,000 values within an hour. Add a filter, or use `reveal_columns` |
| Your changes in a notebook are gone | A start begins with the prepared queries. What you saved with Cmd+S is in `lakehouse/.demo/<tenant>/notebooks`; there is no automatic saving |
| Tests or demo fail with S3 `403` (`AccessDeniedException`) | Another clone on this Mac made the Docker volume, with other keys. For the test: `docker volume rm otel-lakehouse-e2e_s3` (it holds test data only). For the demo, use the clone that made it |
| `build` was interrupted during the load into the tables | `./demo.sh ingest` loads again from S3 |
| A step stops without a clear message | Look in `lakehouse/.demo/log` |

More, for the collector and the detokenizer: [user guide](docs/user-guide.md#12-troubleshooting).

## Not tested

- Databricks, AWS (S3, KMS, EC2) and a real Athenz with the Spark part
- Any other machine than the development Mac, and Linux. The clean copy was tested on that same Mac
- Case numbers against a ticketing system: only their form is checked
- The network distance between Spark and the detokenizer: in all measurements both were on one machine

This is a proof of concept. The builds here contain development keys and debug output and must not be used in production: see [Moving to production](docs/user-guide.md#11-moving-to-production).

## Repository layout

| Path | Contents |
| --- | --- |
| [components/processor/tokenizeprocessor](components/processor/tokenizeprocessor) | `tokenize` processor for logs: tokenizes PII and masks secrets in one pass |
| [components/processor/patternredactprocessor](components/processor/patternredactprocessor) | `patternredact` processor for logs, traces and metrics: masks only |
| [components/extension](components/extension) | Key providers: `devtokenkeys` (static dev keys) and `athenzkeys` (workload identity) |
| [internal/patternengine](internal/patternengine) | The one-pass engine and the built-in rule packs (`rulepacks/`) |
| [services/detokenizer](services/detokenizer) | Key registry and reveal service, plus a CLI (`keygen`, `kms-setup`, `agent-keyset`, `serve`, `reveal`, `user-login`), and `ztslocal`, a local identity service (development only) |
| [internal/tokencrypto](internal/tokencrypto) | Token format and HPKE data-key wrapping (ML-KEM-1024 + P-384) |
| [internal/kmskeys](internal/kmskeys) | Reveal keys held in AWS KMS, and `kmslocal`, a local KMS speaking the AWS KMS protocol (development only) |
| [distributions](distributions) | Collector builds: `redact-dev` (localhost), `cyber-otel-dev` (agent), `gateway-dev`, `lakehouse-dev` (log files to S3) |
| [lakehouse](lakehouse) | Telemetry in Iceberg on S3, with tokens revealed inside a Spark `SELECT` according to the signed-in user |
| [lakehouse/demo](lakehouse/demo) | The demo: data, prepared queries, notebooks and measurements |
| [scripts](scripts) | Smoke tests, load tests, report and presentation builders |
| [install.sh](install.sh) | Sets up the demo on a Mac |
| [third_party](third_party) | The part of `identity-platform` that is compiled here (a copy) |
| [test](test) | Integration, comparison, performance and load tests |
| [docs](docs) | User guide, design documents, presentation, proposals and results |

## Further reading

- [User guide](docs/user-guide.md): run, configure and operate the components
- [Spark and Iceberg](lakehouse/README.md): tables, rights and limits; [demo](lakehouse/demo/README.md); [Databricks](lakehouse/databricks/README.md)
- [Presentation](docs/Secure%20Telemetry%20Tokenization.pdf) ([PPTX](docs/Secure%20Telemetry%20Tokenization.pptx), [source](docs/presentation/source)): the problem, how it works, performance, and an appendix with the demo
- [Design documents](docs/design): technical specification ([PDF](docs/design/technical-specification.pdf), Word, HTML, Markdown) with the full configuration reference (Appendices C–E), proposal and white paper
- [Proposals](docs/proposals): signing in with a user's own identity; post-quantum keys in KMS
- Results: [22 December 2026](docs/results/2026-12-22/report.html) after the change to post-quantum keys ([DOCX](docs/results/2026-12-22/report.docx), [Markdown](docs/results/2026-12-22/report.md), [raw data](docs/results/2026-12-22/raw)); [21 December 2026](docs/results/2026-12-21/report.html) before it ([DOCX](docs/results/2026-12-21/report.docx), [Markdown](docs/results/2026-12-21/report.md), [raw data](docs/results/2026-12-21/raw)); [16 October 2026](docs/results/2026-10-16)
- Repeat the load matrix with `make perf-matrix`, make the report with `scripts/perf-report.py` and compare two runs with `scripts/perf-compare.py`
