# Lakehouse demo

A saved environment: two tenants with 1,000,000 source records each, 30 days, stored tokenized in Iceberg on a local S3.
One incident is hidden in each. The prepared queries follow it, as different people with different rights.

All data is synthetic. The people, companies, cards and accounts do not exist.

## Show it

    demo.sh up                   # seconds; the data is already there
    demo.sh shell endpoint       # then: \l lists the queries, \r 01 runs one, \u alice changes the user
    demo.sh shell payments
    demo.sh down                 # keeps everything

Or run a whole story without typing: `demo.sh run endpoint`, `demo.sh run payments 02,03`.

- Credentials last 60 minutes, as they would in production. `demo.sh up` renews them, and so does `demo.sh login` in a
  second terminal, without leaving the shell.
- A user can reveal 10,000 values an hour, also in the demo.
- You can type any SQL, ending with `;`. `{{index:ip:192.0.2.66}}` stands for the index of a value.

### Endpoint security: a password spray that succeeded

| Query | User | What it shows |
|---|---|---|
| `01-spray` | tina, tier 1 | One address fails to log on to 41 accounts. Grouped on tokens, ten addresses revealed |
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

**Memory and rows** (payments, 8 tasks, 2 GB Spark memory)

| Rows | Time: no reveal | 1 column | 3 columns | Python workers: 1 column | 3 columns |
|---|---|---|---|---|---|
| 1,000 | 0.7 s | 0.5 s | 0.6 s | 0.6 GB | 1.7 GB |
| 10,000 | 0.3 s | 0.4 s | 0.7 s | 1.7 GB* | 1.7 GB |
| 100,000 | 0.3 s | 0.6 s | 1.0 s | 1.8 GB* | 1.8 GB |
| 964,810 | 0.3 s | 2.1 s | 4.8 s | 1.9 GB* | 2.0 GB |

\* Spark keeps workers for reuse, so this includes the idle ones of the 3-column query before it.

- **Rows hardly matter for memory; columns and tasks do.** Rows pass through in blocks of 10,000. Each revealed column
  needs its own Python process per task, about 70 MB each.
- **More Spark memory does not make it faster.** 1, 2, 4 and 8 GB gave the same times. 1 GB was enough to reveal three
  columns of all 964,810 rows when the rows were passed on.
- **Bringing all rows to the driver** (`collect()`, `toPandas()`) is different: 964,810 rows failed with 1 GB, also without
  any reveal, and worked with 2 GB.
- For 8 tasks, plan 2 GB of Spark memory in a container of 6 GB.

**How reveals are batched.** A task gets 10,000 rows at a time, drops duplicate tokens, and sends requests of up to 5,000
tokens, one after the other. A request with 1 token takes 14 ms, one with 5,000 takes 36 ms. Of that, about 10 ms is the new
TLS connection.

**Reveal each value once.** The same value gets a different token in every row, so the batch cannot recognize it, but the
index can. All 964,810 rows with the customer email took 2.3 s row by row, and 1.2 s like this. It reveals 19,265 values
instead of one per row, which also counts for the hourly cap and the audit log:

    SELECT t.event_time, t.amount, r.email
    FROM payment_events t LEFT JOIN (
      SELECT customer_email_idx, detok(tok, 'FRD-2002') AS email
      FROM (SELECT customer_email_idx, first(customer_email_tok) AS tok FROM payment_events
            WHERE customer_email_idx IS NOT NULL GROUP BY customer_email_idx)) r
      ON r.customer_email_idx = t.customer_email_idx

Every row then shows one spelling of the value, for example without the capitals another row had.

## Build, save, move

    demo.sh build                             # new data and tables; ROWS= PEOPLE= CUSTOMERS= DAYS= change the size
    demo.sh verify                            # compares the tables with what was generated
    demo.sh loadtest                          # writes results/<date>.jsonl
    demo.sh memtest 1g 2g                     # memory and time by number of rows
    demo.sh save lakehouse/.demo-saved/FILE.tar         # stops the demo and writes one archive
    demo.sh restore lakehouse/.demo-saved/FILE.tar      # on a machine that has no demo state yet

- State is in `lakehouse/.demo` (keys, users, audit logs; not in git) and the Docker volume `otel-lakehouse-demo_s3` (the
  data). **One is useless without the other**, so back them up together with `save`.
- The archive holds the private keys that open this data. It is written readable by you only. Keep it as private as a
  password file.
- A new checkout needs `make lakehouse-e2e` once first: it builds the programs and the Spark image.

## What differs from production

- S3, KMS and the identity service are local programs, on the same machine as Spark.
- The shell holds the credentials of all demo users, so that one screen can show two people. A real session has one.
- The load test uses its own detokenizer without the hourly cap. The one you demonstrate keeps it.
