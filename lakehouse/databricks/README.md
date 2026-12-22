# Detokenize-on-select in Databricks

**Status: not run in a Databricks workspace, and it cannot work against today's detokenizer.** Two things are
missing there: a way to accept a Databricks caller, and a TLS endpoint the runtime can speak to. Both are design
decisions, described below. What is tested is the Python code itself (`lakehouse/spark/test_detok.py`): against a
stub, inside open-source Spark 4.0.1, and once by hand against the real detokenizer in dev mode.

| File | Purpose |
|---|---|
| `build_functions.py` | Generates the SQL from `../spark/detok.py`; `--check` fails if it is out of date |
| `create_functions.sql` | Generated. `detok`, `detok_text`, `token_index` as batch Unity Catalog Python UDFs |
| `grants.sql` | Who may create, own and call them |

    python3 build_functions.py            # endpoint tenant, placeholder host
    python3 build_functions.py --schema payments.functions --url https://<host> --audience https://<host> \
        --region <region> --credential payments-detok-caller --out <file>

## Use

    DECLARE VARIABLE idx STRING;
    SET VAR idx = (SELECT endpoint.functions.token_index('username', 'alice.johnson'));

    SELECT event_time, endpoint.functions.detok(user_name_tok, 'CASE-123') AS user_name
    FROM endpoint.security.authentication
    WHERE user_name_idx = idx AND event_time >= current_date() - INTERVAL 1 DAY;

- Filter first, reveal last. A user has 10,000 revealed values an hour. A request over the cap fails the query,
  and what earlier batches revealed stays counted.
- Use one literal case ID per query. Each Arrow batch sends one request per distinct case ID, and the detokenizer
  allows 600 requests a minute per user by default.
- The functions are non-deterministic, so they cannot be used inside an aggregate: call them in a subquery.
- A failed Spark task is run again, up to `spark.task.maxFailures` times, and reveals (and counts) again.

## Roles

| Principal | Can | Cannot |
|---|---|---|
| Analyst groups | SELECT tables, EXECUTE the functions | Use the service credential; create or change the functions |
| Deployment service principal | ACCESS the credential, own the functions | Be used by a person or a notebook |
| Service credential (AWS role) | Prove "this is the endpoint Spark caller" | Reveal anything itself: it holds only `delegate` |
| Detokenizer `policy.yaml` | Decide which user may reveal which class | |

The `on_behalf_of` name is exactly what `TaskContext` reports as `user`. In a workspace this is probably an email
address, so `policy.yaml` must list that exact string. The code does not map or shorten names: stripping a domain
could make two people the same user.

## Network

- UDFs on serverless and standard access mode reach only ports 80, 443 and 53. The detokenizer must be reachable
  on **443**, not its default 8480.
- Put it behind a private endpoint in the tenant's VPC. Do not expose it to the internet.
- Serverless notebooks and jobs need an egress policy that allows the host. Serverless SQL warehouses need the
  Public Preview "Enable networking for isolated workloads in Serverless SQL Warehouses".
- The UDF also needs the regional STS endpoint, and PyPI (or a volume copy) for `boto3`.
- The UDF validates certificates against the runtime's public CAs. For a private CA, the certificate must be added
  to the generated code (`ca_file` needs a file, which a UC function does not have). Not built.

## TLS: open decision

The detokenizer accepts only TLS 1.3 with the `SecP384r1MLKEM1024` key exchange (`services/detokenizer/tlsconf.go`).

- That group needs **OpenSSL 3.5 or later**. Environment version 6 is Ubuntu 24.04, which packages OpenSSL 3.0.
- 3.5 alone is not enough. Tested with Python 3.12 and OpenSSL 3.5.9: the default handshake is refused,
  `set_ecdh_curve` does not know the name, and it works only when `OPENSSL_CONF` sets `Groups` before Python starts.
  A UDF does not control that. `SSLContext.set_groups` arrives in Python 3.15.

So a UDF cannot connect today. Options:

1. **Recommended: a second listener on 443 in the detokenizer**, for delegates only, reachable only through the
   private endpoint, accepting TLS 1.3 with classical P-384. Values never pass through another process. Cost: traffic
   recorded on that path could be decrypted by a future quantum computer. This is an exception to the transport
   policy and needs the owner's approval. Remove it when the runtime offers OpenSSL 3.5.
2. A proxy that accepts classical TLS and uses the post-quantum group to the detokenizer. The first hop has the same
   weakness, and the proxy sees every value in clear.
3. Wait for a runtime with OpenSSL 3.5 and a way to select the group.

## Caller identity: open decision

The detokenizer authenticates callers by a dev header (loopback only) or by mTLS plus a certificate-bound Athenz
token. **It has no authenticator for an AWS identity.** `DatabricksServiceCredential` in `detok.py` is the client
half of this proposal:

1. The Unity Catalog service credential gives the UDF temporary credentials for one AWS role per tenant.
2. The UDF calls `sts:GetWebIdentityToken` for one audience (the tenant's detokenizer) and gets a JWT signed by AWS,
   valid 5 minutes. The role has only that permission, restricted with `sts:IdentityTokenAudience` and
   `sts:DurationSeconds`. Outbound identity federation must be enabled in the AWS account.
3. To build in the detokenizer: an `Authenticator` that checks the signature (ES384 only) against the pinned issuer's
   keys, `iss`, `aud`, `exp`, and `sub` equal to one configured role ARN, and returns a fixed caller that can hold
   only `delegate`. It should be active only on the delegate listener.

This is the smallest option because AWS does the signing and no long-lived secret exists. Its weakness: the JWT is a
bearer token, not bound to a certificate as the Athenz path requires. Anyone who steals one and can reach the private
endpoint can act for any user until it expires.

Alternative with no new authenticator: keep the client key in a Unity Catalog secret (`SECRETS` clause, environment
version 6) and use the Athenz path. That keeps certificate binding but adds a long-lived key to protect and rotate,
needs the key written to a file for Python's `ssl`, and a route to the token service.

`boto3` is pinned because environment version 6 ships 1.40.46, which has no `get_web_identity_token` (1.40.76 has not
either; 1.41.0 has).

## What a malicious analyst can do

Assumes notebook access, EXECUTE on the functions and SELECT on the tables.

| Attempt | Stopped? | By what |
|---|---|---|
| Set the `user` property to someone else | Databricks: expected, **unverified**. Open-source Spark: **no** | Standard access mode and SQL warehouses should not expose the SparkContext. In open-source Spark any code can call `setLocalProperty`, so `user` proves nothing there |
| Pass another user as an argument | Yes | There is no such argument |
| Call the API directly from a notebook | Yes, if the network rule and authenticator exist | No caller credential, so 401. The dev header has no such protection: dev mode must stay on loopback |
| Use the service credential directly | Yes on standard, serverless and warehouses | No ACCESS grant. **Dedicated access mode requires callers to hold ACCESS**, so do not offer detok there |
| Create their own function with the credential | Yes | The creator needs ACCESS |
| Read the function's source | No, by design | EXECUTE shows the definition. It holds a host name and role alias, no secret |
| Replace the function, or read its memory | Yes | Needs ownership or MANAGE; `STRICT ISOLATION` gives it its own environment |
| Reveal a class they are not granted | Yes | Detokenizer policy, before decryption; the token comes back unchanged |
| Reveal everything they are granted | Limited | 10,000 values per user per hour; every token is audited |
| Invent a case ID | **No** | Only the format is checked. Needs a lookup in the case system |
| Save revealed values (CTAS, download, copy) | **No** | Once revealed, the value is ordinary data. Audit shows who revealed it, not where it went. Reduce with read-only roles, no CREATE TABLE, and download limits |
| Give a colleague with more rights a view or notebook that calls `detok` | **No** | It runs as the colleague. If it also writes, the author can read the values. Reveal only in reviewed notebooks; do not run others' code with reveal rights |
| Guess values with `token_index` | Limited | Separate `search` grant, at most 100 values a request, rate limited, audited |

A compromised deployer or detokenizer caller role can act for **every** user of that tenant, within each user's grants
and cap. It is the most sensitive identity in this flow.

## To verify in a real workspace

Nothing here has been checked.

- [ ] `create_functions.sql` is accepted: `STRICT ISOLATION` (documented for UDFs, absent from the `CREATE FUNCTION`
      grammar page) together with `CREDENTIALS` and `ENVIRONMENT`; the size of the function body
- [ ] Runtime: environment version 6 needs Runtime 19 on classic compute. For 16.3 to 18.1 use `--environment None`
- [ ] The `boto3` override works with `databricks.service_credentials` and its session
- [ ] `TaskContext` `user`: exact format; value for jobs run as a service principal, for views, for dashboards run
      with the owner's credentials, and for group-assigned compute
- [ ] An analyst cannot change `user` from Python, Scala, SQL `SET` or Spark Connect, on every compute type offered
- [ ] An analyst cannot use the credential, or read another function's environment
- [ ] `spark.jobGroup.id` is present for matching our audit log to the query history; otherwise a random ID is sent
- [ ] The UDF reaches the private endpoint on 443 and STS from each compute type; `ssl.OPENSSL_VERSION` there
- [ ] Results are not cached between users, and error text in query history holds no token or value
- [ ] `SET VAR idx = (...)` calls the detokenizer once and Iceberg prunes on the variable
- [ ] Whether a function whose creator loses ACCESS stops working

## Sources

Read 2026-12-22:
[batch UDFs](https://docs.databricks.com/aws/en/udf/python-batch-udf),
[UC UDFs](https://docs.databricks.com/aws/en/udf/unity-catalog),
[CREATE FUNCTION](https://docs.databricks.com/aws/en/sql/language-manual/sql-ref-syntax-ddl-create-sql-function),
[task context](https://learn.microsoft.com/azure/databricks/udf/udf-task-context),
[service credentials](https://docs.databricks.com/aws/en/connect/unity-catalog/cloud-services/use-service-credentials),
[environment version 6](https://docs.databricks.com/aws/en/release-notes/serverless/environment-version/six),
[GetWebIdentityToken](https://docs.aws.amazon.com/STS/latest/APIReference/API_GetWebIdentityToken.html),
[OpenSSL ML-KEM hybrids](https://docs.openssl.org/master/man7/EVP_PKEY-MLX-KEM).
