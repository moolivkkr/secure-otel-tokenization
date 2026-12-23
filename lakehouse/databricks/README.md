# Detokenize-on-select in Databricks

**Status: not run in a Databricks workspace.** The Python code is tested in open-source Spark 4.0.1, also over Spark
Connect, which Databricks standard and serverless compute are based on. The Databricks parts follow the documentation
(sources at the end). Everything marked *not run* needs a workspace.

Each request is authenticated by the end user's own short-lived certificate and the token bound to it
([CONTRACTS.md](../CONTRACTS.md) section 6.3). Databricks only has to carry that credential to the Python worker
without showing it to anyone else.

| File | Purpose |
|---|---|
| `../spark/detok.py` | The functions. `register()` for notebooks and jobs |
| `grants.sql` | One private schema per user, and the check of who can read it |
| `build_functions.py`, `create_functions.sql` | Only for SQL warehouses: functions for one user, generated from `detok.py`. `--check` fails if out of date |

## Recommendation

**One Unity Catalog secret per user, read inside a session-scoped UDF, on standard or serverless compute.**

- Databricks reads the secret *with the caller's permissions* [1][2], so one shared piece of code gives each user their
  own identity. The value appears in no SQL text, argument or plan.
- Reading needs ownership or READ SECRET [1]. With secret scopes, every workspace admin can read the value [5]. The
  documentation names no such right here (to verify). Every read is audited [1].
- A renewed secret is used within a minute, without a restart.

Needs Databricks Runtime 19 or serverless environment version 6 [2]. SQL warehouses have no session-scoped Python UDFs:
see "SQL warehouses".

## Use (not run)

1. The administrator runs `grants.sql` for the user and tenant.
2. The user logs in on their own machine and stores the result. The long-term key stays there.

       detokenizer user-login -user-cert alice.pem -user-key alice.key -zts-url https://<zts>/zts/v1 -zts-ca ca.pem \
           -tenant endpoint -role cyber-analyst -out "$DIR"
       (umask 077; jq -n --rawfile cert "$DIR/cert.pem" --rawfile key "$DIR/key.pem" --rawfile token "$DIR/token" \
           '{catalog_name: "endpoint", schema_name: "detok_alice", name: "credential",
             value: ({$cert, $key, $token} | tojson)}' >"$DIR/secret.json")
       databricks api post /api/2.1/unity-catalog/secrets --json @"$DIR/secret.json"
       rm "$DIR/secret.json"

   To renew, log in again and send the same file with
   `databricks api patch '/api/2.1/unity-catalog/secrets/endpoint.detok_alice.credential?update_mask=value'`.
   Never put the value on a command line or in a notebook cell. The limit is 60 KiB [3]; a credential is about 2 KiB.
3. In the notebook, with `detok.py` from a location only the platform team can write:

       import detok
       detok.register(spark, detok.Config(
           "https://detok.endpoint.example.internal",
           detok.DatabricksSecret("endpoint.detok_alice.credential"),
           ca_pem=CA_PEM,                            # the tenant's CA certificate, not a secret
           session_users="{name}@example.com"))      # see "Whose credential"

       SET VAR idx = (SELECT token_index('username', 'alice.johnson'));
       SELECT event_time, detok(user_name_tok, 'CASE-123') AS user_name
       FROM endpoint.security.authentication WHERE user_name_idx = idx;

- Filter first, reveal last: a user has 10,000 revealed values an hour, and a retried task counts again.
- Use one literal case ID per query. Each batch sends one request per distinct case ID.
- The functions are non-deterministic, so they cannot be used inside an aggregate: call them in a subquery.
- A searched value (`'alice.johnson'`) is part of the query text, and so visible in the query history.
- Columns of a class without index, such as `card_part`, exist only as `<name>_tok`. They cannot be searched.

## Whose credential

The detokenizer decides from the credential alone. `detok.py` adds a check against misuse, for example a shared notebook
that points to a colleague's secret: if the user Databricks reports for the task does not own the credential, nothing is
sent.

The two names differ: the principal is `endpoint.user.alice`, while Databricks probably reports an email address. Its
documentation shows only `"alice"` as an example [4]. The relation is therefore configured, never guessed:

- `"{name}@example.com"`: the user name must be exactly this with the principal's last part filled in, or
- `{"a.smith@example.com": "endpoint.user.alice"}`: a list, when names do not follow a rule.

Comparison is exact, including case. **Without this setting `register` refuses to run on Databricks.** If Databricks
reports no user, the query fails.

On dedicated compute a user can probably change that property. That gains nothing: they would still need the other
user's credential.

## Ways to carry the credential

| Way | Other users | Admins | Query text and history | Verdict |
|---|---|---|---|---|
| **Unity Catalog secret, session-scoped UDF** | No, without a grant | Whoever owns or has MANAGE on the secret, schema or catalog can grant themselves READ SECRET. A metastore admin can change the owner first [3]. Reads are audited [1] | Secret name at most | **Recommended** |
| Unity Catalog secret, Unity Catalog function (`SECRETS` clause) | Everyone with EXECUTE uses it: it is read with the *owner's* rights [1] | As above | Secret name, in the definition | One function set per user. Fallback for SQL warehouses |
| Secret scope per user, `secret()` as an argument | No, with a scope ACL | **All workspace admins can read it** [5] | The call, not the value, but the value becomes a UDF argument. Redaction is best effort and covers literal values only [5]. Plan and profile: not documented | No |
| Session variable | No, it is private to the session | Can see the statement that sets it, if they may see query history | `SET VAR c = '...'` contains the value. Full text is visible to people with CAN VIEW on the warehouse [6]; the system table masks it for most [7] | No |
| Service credential | n/a | n/a | n/a | Gives a cloud role, not the user's certificate. It would bring the delegate back |
| Files or environment variables on dedicated compute | The assigned user or group only | Whoever manages the compute | No | Works like open-source Spark, but it is one cluster per user, and storage for the files must be found. Not on group-assigned compute |
| External access (a gateway that adds the credential) | n/a | n/a | n/a | The gateway would hold every user's credential and see every value |

**Access mode.** Standard compute and serverless isolate each user's code and UDFs from other users and from the
engine [8]. Dedicated compute has no such isolation, so give it to one person, never a group. Unity Catalog functions
with secrets cannot be called there [9]; session-scoped UDFs with secrets can [2]. Never use "no isolation shared".

**What remains visible.** The key is in the memory of the user's Python worker while a query runs, and in an in-memory
file while TLS is set up. The user's own code can read their own credential, and so can code they run from others. A
stolen credential works until it expires (default 60 minutes), from anywhere that can reach the detokenizer, as that
user only. Databricks as the operator can technically read any secret.

## SQL warehouses

A warehouse runs only functions defined in SQL. A function that names a secret reads it with its owner's rights [1], so
a shared function would make everyone the same person. `build_functions.py` therefore generates functions for one user,
who creates and owns them in their private schema:

    python3 build_functions.py --tenant endpoint --user alice --databricks-user alice@example.com \
        --url https://<host> --ca-file ca.pem --out alice.sql

- Never grant EXECUTE on them. If it happens, the check above still refuses the other user.
- Every change of `detok.py` must be rolled out to every user's functions.
- `CREATE TEMPORARY FUNCTION` with a `SECRETS` clause might avoid the permanent functions. The grammar allows both [10],
  but no page describes the combination.

## Network and TLS

- The detokenizer must be reachable on **443**: Python UDFs reach only ports 80, 443 and 53 [9]. Use a private endpoint.
- Serverless needs an egress rule for the host. Serverless SQL warehouses need the Public Preview "Enable networking for
  isolated workloads in Serverless SQL Warehouses", otherwise a call hangs [2].
- `ca_pem` holds the private CA, since a function cannot read a file. Nothing else is trusted then.
- Environment version 6 is Ubuntu 24.04 with Python 3.12 [11], which packages OpenSSL 3.0. Run the detokenizer with
  `-tls-kex pq-preferred`: such a client connects with classical P-384. Traffic recorded there could be decrypted by a
  future quantum computer.
- The post-quantum group is used without a change here as soon as the runtime has **Python 3.15 and OpenSSL 3.5**. With
  an older Python, OpenSSL 3.5 alone is not enough: the group is not in its defaults and must be set through
  `OPENSSL_CONF`. The audit field `tls_kex` shows when `pq-required` can be switched on.

## What a malicious analyst can do

| Attempt | Stopped? | By what |
|---|---|---|
| Name another user | Yes | A request names nobody; the server refuses unknown fields and `on_behalf_of` |
| Change what Spark reports as `user` | Yes | It only adds a refusal, it never grants |
| Read a colleague's secret | Yes | No READ SECRET. Check `grants.sql` section 3 regularly |
| Use a stolen token without its key | Yes | The token is bound to the certificate |
| Get a colleague to run a notebook that calls `detok` | **No** | It runs as the colleague and could store values or their credential. Reveal only in reviewed notebooks |
| Reveal everything they are granted | Limited | 10,000 values an hour, every token audited |
| Invent a case ID, or save revealed values | **No** | Only the format is checked; a revealed value is ordinary data |

## To verify in a workspace

- [ ] `databricks.secrets.get` works in *pandas* UDFs, iterator (SQL functions) and series (notebooks) (documented for scalar UDFs), and how fast an updated
      secret is visible
- [ ] `TaskContext` `user`: format, and its value in jobs, views and dashboards that run as their owner
- [ ] `register()` over Databricks' Spark Connect: `addArtifacts`, and the module import in the sandbox
- [ ] `create_functions.sql`: `SECRETS`, `STRICT ISOLATION` and `PARAMETER STYLE PANDAS` together; size of the body
- [ ] `memfd_create` in the sandbox. Otherwise the key is briefly in a 0600 temporary file
- [ ] Whether metastore admins and `ALL PRIVILEGES` on a catalog include READ SECRET
- [ ] No credential text in the query profile, Spark UI, driver log and error messages of a failing query
- [ ] `ssl.OPENSSL_VERSION`, and reachability on 443, on each compute type
- [ ] The `databricks api` calls above

## Sources

Read 2026-12-22.
[1] [Secrets in Unity Catalog](https://learn.microsoft.com/en-us/azure/databricks/security/secrets/unity-catalog-secrets) ·
[2] [Python UDFs](https://learn.microsoft.com/en-us/azure/databricks/udf/python) ·
[3] [Create a secret (API)](https://docs.databricks.com/api/uc-secrets/v1/create-secret) ·
[4] [Task context](https://docs.databricks.com/aws/en/udf/udf-task-context) ·
[5] [Workspace secret scopes](https://docs.databricks.com/aws/en/security/secrets/workspace-secret-scopes) ·
[6] [Query history](https://docs.databricks.com/aws/en/sql/user/queries/query-history) ·
[7] [Query history system table](https://docs.databricks.com/aws/en/admin/system-tables/query-history) ·
[8] [User isolation](https://docs.databricks.com/aws/en/compute/lakeguard) ·
[9] [Unity Catalog UDFs](https://learn.microsoft.com/en-us/azure/databricks/udf/unity-catalog) ·
[10] [CREATE FUNCTION](https://learn.microsoft.com/en-us/azure/databricks/sql/language-manual/sql-ref-syntax-ddl-create-sql-function) ·
[11] [Environment version 6](https://learn.microsoft.com/en-us/azure/databricks/release-notes/serverless/environment-version/six)
