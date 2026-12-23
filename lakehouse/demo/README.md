# Lakehouse demo

A saved environment: two tenants with 1,000,000 source records each, 30 days, stored tokenized in Iceberg on a local S3.
One incident is hidden in each. The prepared queries follow it, as different people with different rights.
First time on this machine? The [main README](../../README.md#run-the-demo) has what you need and how to build it.

All data is synthetic. The people, companies, cards and accounts do not exist.

## Show it

    demo.sh up                   # seconds; the data is already there
    demo.sh shell endpoint       # then: \l lists the queries, \r 01 runs one, \u alice changes the user
    demo.sh shell payments
    demo.sh down                 # keeps everything

Or in the browser, as Spark notebooks with the same queries:

    demo.sh notebook             # prints one address per tenant; JupyterLab, on this machine only

Run cells with Shift+Enter; `%%sql alice` at the top of a cell says who asks. The first cell starts Spark. Its own UI, with
the plan of each query, is on the next port (18811, 18813). The address contains the password: anyone who has it can act
as the demo users. `demo.sh down` stops the notebooks. A new start begins with the prepared queries again; what you had
changed and saved (Cmd+S; there is no automatic saving) is kept as a copy in `lakehouse/.demo/<tenant>/notebooks`.

To present with the slides (the appendix of the [presentation](../../docs/Secure%20Telemetry%20Tokenization.pdf) links to every query):

    demo.sh present              # starts everything, and signs your browser in to both notebooks

Show the slides in the browser that this opens. The links in the slides hold no password: without that sign-in they stop at
a login page. `demo.sh login` renews the 60-minute credentials and leaves the notebooks alone; `present` restarts them.

Or run a whole story without typing: `demo.sh run endpoint`, `demo.sh run payments 02,03`.

- Credentials last 60 minutes, as they would in production. `demo.sh up` renews them, and so does `demo.sh login` in a
  second terminal, without leaving the shell.
- A user can reveal 10,000 values an hour, also in the demo.
- You can type any SQL, ending with `;`. `{{index:ip:192.0.2.66}}` stands for the index of a value.

### Endpoint security: a password spray that succeeded

| Query | User | What it shows |
|---|---|---|
| `01-spray` | tina, tier 1 | One address fails to log on to 41 accounts. Grouped on tokens, only the addresses in the result revealed |
| `02-success` | tina | It got in as one of them |
| `03-who-tier1` | tina | Who is that? Name, email and SID stay tokens: tier 1 has no right to them |
| `04-who-analyst` | alice, analyst | **The same SQL, another person: now readable** |
| `05-timeline` | alice | That night across Windows, Sysmon, osquery and syslog, joined by one index |
| `06-beacon` | alice | Which machines talked to the attacker's server |
| `07-sid-lookup` | alice | An event holds only a SID; the directory of that moment gives the account |
| `08-stored` | tina | What somebody with a copy of the bucket sees |

### Payments: card testing, fraud, and where the money went

| Query | User | What it shows |
|---|---|---|
| `01-card-testing` | frank, fraud | One device tries 40 cards. No card number is needed to count them |
| `02-attempts-fraud` | frank | What it bought. Card and last four digits stay tokens |
| `03-attempts-investigator` | pam, investigator | **The same SQL: now with card numbers** |
| `04-victims` | pam | The real cardholders and their disputes, joined on the card index |
| `05-mule` | pam | One bank account paid under three names |
| `06-money` | pam | How much was bought, and how much has already left |
| `07-stored` | frank | The stored row. The last four digits have no index, so they link nothing |

## Load test

Measured on 2026-12-22 on one machine: Spark 4.0.1 with 8 tasks, and local programs for S3, KMS and identity. Raw data:
[results](results). **These are not Databricks or AWS figures.** There, network distance adds to every request.

**Loading**

| | Endpoint | Payments |
|---|---|---|
| Source records | 1,006,275 (3.6 GB) | 1,000,000 (1.8 GB) |
| Collect, tokenize, upload to S3 (one collector) | 420 s, 2,400/s, 2 cores | 143 s, 7,000/s, 2.6 cores |
| S3 to Iceberg | 188 s, 5,400/s | 165 s, 6,100/s |
| Merge small files | 40 s | 34 s |
| Size in Iceberg | 1.1 GB | 1.4 GB |

Both collectors ran at the same time, the Spark jobs one after the other. No record was lost: `demo.sh verify` compares
the tables with what was generated. Tokens are random data and do not compress, so they make up most of the size.

**Queries** (median, seconds)

| | Endpoint, 531,351 rows | Payments, 964,810 rows |
|---|---|---|
| Find one value by its index | 0.42 | 0.54 |
| The same with a full scan | 0.80 | 1.83 |
| Count by value over all rows, reveal the top 10 | 0.36 | 0.52 |
| Reveal 1,000 values (without reveal) | 0.18 (0.11) | 0.21 (0.15) |
| Reveal 10,000 values, one task | 0.28 (0.15) | 0.32 (0.15) |
| Reveal 100,000 values, one task | 1.04 (0.27) | 1.21 (0.34) |
| Reveal 100,000 values, 8 tasks | 0.51 (0.27) | 0.63 (0.39) |
| 16 analysts at once, find and reveal: median / 95% | 1.13 / 1.75 | 2.27 / 2.76 |

The analysts shared one Spark process with 8 tasks, which is what limits them.

**What revealing costs** (payments; median of three runs each, old and new version in turn, on 2026-12-23)

| | Before | Now |
|---|---|---|
| One request with 1 token | 12.8 ms | 3.6 ms |
| One request with 1,000 tokens | 17.8 ms | 6.8 ms |
| One request with 5,000 tokens | 37.7 ms | 17.7 ms |
| Reveal 100,000 values, one task | 1.18 s | 0.80 s |
| All 964,810 rows, 1 column | 2.16 s, 0.7 GB | 1.65 s, 0.7 GB |
| All rows, 2 columns | 3.35 s, 1.4 GB | 3.05 s, 0.8 GB |
| All rows, 3 columns | 4.88 s, 2.0 GB | 4.33 s, 0.9 GB |
| All rows, 1 column, each value once (`reveal_columns`) | | 1.09 s, 0.8 GB |
| All rows, 3 columns, each value once | | 2.32 s, 1.4 GB |

GB is all Python workers together, for 8 tasks. The same rows without reveal take 0.3 s. What changed:

- **The TLS connection stays open** between requests, tasks and queries of one user. The server still checks certificate,
  token and rights on every request.
- **All `detok` columns of a SELECT share one Python worker per task.** Each had its own before. No query has to change.
- **The detokenizer uses several CPUs per request.** Decryption was the small part: parsing, hashing and writing the audit
  records took longer, so these run in parallel too. It also collects garbage less often (up to 1 GB of memory).
- **`detok.reveal_columns` reveals each distinct value once**, see below.

**Queries of an analyst did not get noticeably faster.** Finding a value, small reveals (up to 10,000 values) and 16
analysts at once are within the noise of before: Spark's planning and reading take most of that time. The gain is in large
reveals, in memory, and where the detokenizer is further away than on this machine (not measured).

**Joins over whole tables** (endpoint, joined on the indexes, `demo.sh jointest`; median of three runs on 2026-12-23)

| Query | Tables | Rows | Values shown | No reveal | With reveal |
|---|---|---|---|---|---|
| Every logon | 1 | 531,343 | 890,133 | 0.32 s | 1.43 s |
| Every logon with the person | 2 | 531,266 | 1,421,245 | 0.38 s | 1.69 s |
| Every connection, with the person and their logons on that machine in that hour | 3 | 155,935 | 467,805 | 0.61 s | 1.04 s |
| The same, with the processes of that hour | 4 | 155,935 | 467,805 | 0.78 s | 1.13 s |
| One line per person: logons, processes, connections | 4 | 2,017 | 4,034 | 0.35 s | 0.43 s |

The cost of revealing follows the number of values in the result, not the number of tables: joins run on the indexes, and
only the result is revealed. A person's name comes from one directory row, so it is the same token in every row it is
joined to, and a batch reveals it once. In production the hourly cap (10,000 values) stops the four large ones.

The generated logs cannot be joined on the Sysmon process ID: each background event has a random one.

**Memory of Spark itself** (measured on 2026-12-22, before these changes)

- **Rows hardly matter; columns and tasks do.** Rows pass through in blocks of 10,000.
- **More Spark memory does not make it faster.** 1, 2, 4 and 8 GB gave the same times. 1 GB was enough to reveal three
  columns of all 964,810 rows when the rows were passed on.
- **Bringing all rows to the driver** (`collect()`, `toPandas()`) is different: 964,810 rows failed with 1 GB, also without
  any reveal, and worked with 2 GB.
- For 8 tasks, plan 2 GB of Spark memory in a container of 6 GB.

**How reveals are batched.** A task gets 10,000 rows at a time, drops duplicate tokens, and sends requests of up to 5,000
tokens, one after the other.

**Reveal each value once.** The same value gets a different token in every row, so the batch cannot recognize it, but the
index can. For the customer email that is 19,265 reveals instead of one per row, which also counts for the hourly cap and
the audit log. In Python:

    detok.reveal_columns(spark.table("payments.payments.payment_events"), ["customer_email"], "FRD-2002")

In SQL (`coalesce` keeps the token of a partial value, which has no index):

    SELECT t.event_time, t.amount, coalesce(r.email, t.customer_email_tok) AS email
    FROM payments.payments.payment_events t LEFT JOIN (
      SELECT customer_email_idx, detok(tok, 'FRD-2002') AS email
      FROM (SELECT customer_email_idx, first(customer_email_tok) AS tok FROM payments.payments.payment_events
            WHERE customer_email_idx IS NOT NULL GROUP BY customer_email_idx)) r
      ON r.customer_email_idx = t.customer_email_idx

Every row then shows one spelling of the value, for example without the capitals another row had, or a logon name without
its domain. Use it where values repeat. For nearly unique ones
`detok` should be faster (not measured). In the demo add a filter: all 19,265 values are over the hourly cap.

## Build, save, move

    demo.sh build                             # new data; REPLACES the tables. ROWS= PEOPLE= CUSTOMERS= DAYS= change the size
    demo.sh ingest                            # loads the tables again from S3, after an interrupted build
    demo.sh verify                            # compares the tables with what was generated
    demo.sh loadtest                          # writes results/<date>.jsonl
    demo.sh memtest 1g 2g                     # memory and time by number of rows
    demo.sh jointest                          # joins of 1 to 4 whole tables; writes results/<date>-join.jsonl
    demo.sh revealtest                        # cost of reveals; writes results/<date>-reveal.jsonl
    demo.sh save lakehouse/.demo-saved/FILE.tar         # stops the demo and writes one archive
    demo.sh restore lakehouse/.demo-saved/FILE.tar      # on a machine that has no demo state yet

- State is in `lakehouse/.demo` (keys, users, audit logs; not in git) and the Docker volume `otel-lakehouse-demo_s3` (the
  data). **One is useless without the other**, so back them up together with `save`.
- The archive holds the private keys that open this data. It is written readable by you only. Keep it as private as a
  password file.
- A new checkout needs the programs first: `make build-lakehouse-dev detokenizer kmslocal ztslocal identity-agent`. The
  first `build` or `up` makes the Spark image.
- `ROWS=50000 demo.sh build` takes about two minutes and gives the prepared queries the same number of rows (tested
  2026-12-23 from a clean copy).

## What differs from production

- S3, KMS and the identity service are local programs, on the same machine as Spark.
- The shell holds the credentials of all demo users, so that one screen can show two people. A real session has one.
- The load test uses its own detokenizer without the hourly cap. The one you demonstrate keeps it.
