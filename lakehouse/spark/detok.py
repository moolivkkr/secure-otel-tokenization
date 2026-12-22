"""Detokenize-on-select for Spark: detok(token, case_id), detok_text(text, case_id), token_index(class, value).

Contract: lakehouse/CONTRACTS.md sections 2 and 5. Everything above the line "OPEN-SOURCE SPARK ONLY" is
copied verbatim into Databricks Unity Catalog functions by lakehouse/databricks/build_functions.py, so it
uses only the standard library and pandas, reads no files or environment, and must not contain two
consecutive dollar signs.

No value, token, user or credential is ever logged or put in an exception message. Errors are raised
outside `except` blocks so the original exception, which may quote such data, is not attached either.
"""
import http.client
import ipaddress
import json
import random
import re
import ssl
import time
import uuid
from typing import Iterator, Tuple
from urllib.parse import urlsplit

import pandas as pd

# Identical to TokenRegexp in internal/tokencrypto/token.go (a test compares the two).
TOKEN_RE = re.compile(r"tok:[a-z0-9_-]{1,32}:v[0-9]{1,6}:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]{38,}~")
CASE_RE = re.compile(r"[A-Z][A-Z0-9]{1,15}-[0-9]{1,12}")
CLASS_RE = re.compile(r"[a-z0-9_-]{1,32}")
INDEX_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")

MAX_TOKENS = 5000
MAX_BODY = (8 << 20) - (64 << 10)  # the server's limit is 8 MiB; leave room for the envelope
MAX_RESPONSE = 64 << 20  # 8 MiB of values, JSON-escaped at worst 6x, plus classes
MAX_INDEX_VALUES = 100
RETRY_STATUS = (502, 503)
FATAL_KINDS = ("malformed", "unknown_key", "tampered")

STATUS_HINT = {
    400: "request or case ID rejected",
    401: "caller not authenticated",
    403: "caller is not a delegate, the user lacks this right, or the tenant is not served",
    404: "no such endpoint, or no index key for this class",
    413: "request too large",
    429: "volume cap or rate limit reached",
    503: "audit log or key service unavailable",
}


class DetokError(RuntimeError):
    """The query must fail. The message never holds a value, token, user or credential."""


class Config:
    """Where the detokenizer is and how this caller proves who it is."""

    def __init__(self, url, credential, allow_insecure_dev=False, ca_file=None, tls_groups=None,
                 connect_timeout=5.0, read_timeout=30.0, attempts=3, backoff=0.2):
        try:
            u = urlsplit(url)
            host, port = u.hostname, u.port
        except ValueError:
            u = host = port = None
        if not host or u.scheme not in ("http", "https") or u.username or u.password or u.query or u.fragment:
            raise DetokError("detokenizer URL must be https://host[:port][/prefix]")
        insecure = u.scheme == "http" or credential.dev_only
        if insecure and not (allow_insecure_dev and _is_dev_host(host)):
            raise DetokError("plain HTTP and dev credentials need allow_insecure_dev=True and a loopback or "
                             "host.docker.internal host")
        self.https = u.scheme == "https"
        self.host, self.port, self.prefix = host, port or (443 if self.https else 80), u.path.rstrip("/")
        self.credential, self.ca_file, self.tls_groups = credential, ca_file, tls_groups
        self.connect_timeout, self.read_timeout = connect_timeout, read_timeout
        self.attempts, self.backoff = max(1, attempts), backoff

    def tls_context(self):
        ctx = ssl.create_default_context(cafile=self.ca_file)
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if self.tls_groups:
            if not hasattr(ctx, "set_groups"):  # Python 3.15+
                raise DetokError("this Python cannot select TLS groups; see lakehouse/databricks/README.md")
            ctx.set_groups(self.tls_groups)
        self.credential.configure_tls(ctx)
        return ctx


def _is_dev_host(host):
    if host in ("localhost", "host.docker.internal"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


class CallerCredential:
    """How this service, not the end user, authenticates to the detokenizer."""

    dev_only = False

    def headers(self):
        return {}

    def configure_tls(self, ctx):
        pass


class DatabricksServiceCredential(CallerCredential):
    """PROPOSED: the detokenizer does not accept this yet (lakehouse/databricks/README.md, "Caller identity").

    Turns a Unity Catalog service credential (an AWS role) into a short-lived JWT signed by AWS STS for one
    audience. `alias` is the name in the function's CREDENTIALS clause.
    """

    def __init__(self, alias, audience, region, duration=300, sts_client=None):
        self.alias, self.audience, self.region, self.duration = alias, audience, region, duration
        self._sts, self._token, self._until = sts_client, None, 0.0

    def _client(self):
        if self._sts is None:
            import boto3
            from databricks.service_credentials import getServiceCredentialsProvider
            session = boto3.Session(botocore_session=getServiceCredentialsProvider(self.alias))
            self._sts = session.client("sts", region_name=self.region,
                                       endpoint_url="https://sts.%s.amazonaws.com" % self.region)
        return self._sts

    def headers(self):
        if time.monotonic() >= self._until:
            out = self._client().get_web_identity_token(
                Audience=[self.audience], SigningAlgorithm="ES384", DurationSeconds=self.duration)
            self._token, self._until = out["WebIdentityToken"], time.monotonic() + self.duration / 2
        return {"Authorization": "Bearer " + self._token}


class Client:
    """Reveals for one end user. One instance per Spark task; holds no revealed values."""

    def __init__(self, config, user, query_id):
        self.config, self.user, self.query_id = config, user, query_id

    def reveal(self, case_id, tokens):
        """{token: value} for distinct tokens; a token the user may not reveal maps to itself."""
        out = {}
        for chunk in _chunks(tokens):
            body = {"case_id": case_id, "on_behalf_of": self.user, "query_id": self.query_id, "tokens": chunk}
            results = self._post("/v1/reveal", body).get("results")
            if not isinstance(results, list) or len(results) != len(chunk):
                raise DetokError("detokenizer returned the wrong number of results")
            failed = {}
            for token, item in zip(chunk, results):
                kind = _failure(token, item)
                if kind is None:
                    out[token] = item["value"] if "value" in item else token
                else:
                    failed[kind] = failed.get(kind, 0) + 1
            if failed:
                raise DetokError("detokenization failed: " + ", ".join(
                    "%s x%d" % kv for kv in sorted(failed.items())) + " of %d distinct tokens" % len(chunk))
        return out

    def index(self, data_class, values):
        """{value: index} for distinct values."""
        out = {}
        for i in range(0, len(values), MAX_INDEX_VALUES):
            chunk = values[i:i + MAX_INDEX_VALUES]
            got = self._post("/v1/index", {"class": data_class, "values": chunk, "on_behalf_of": self.user}).get("indexes")
            if not isinstance(got, list) or len(got) != len(chunk):
                raise DetokError("detokenizer returned the wrong number of indexes")
            # Strict: callers put the index in SQL literals, and "" would match rows without an index.
            if not all(isinstance(x, str) and INDEX_RE.fullmatch(x) for x in got):
                raise DetokError("detokenizer returned an invalid index (no index key for this class?)")
            out.update(zip(chunk, got))
        return out

    def _post(self, path, body):
        data = json.dumps(body).encode()
        attempt = 0
        while True:
            attempt += 1
            status, payload, problem, retry = self._once(path, data)
            if status == 200:
                break
            if status is not None:
                problem = "detokenizer refused the request: HTTP %d (%s)" % (
                    status, STATUS_HINT.get(status, "unexpected status"))
                retry = status in RETRY_STATUS
            if not retry or attempt >= self.config.attempts:
                raise DetokError(problem + (" after %d attempts" % attempt if attempt > 1 else ""))
            time.sleep(random.uniform(0, min(2.0, self.config.backoff * 2 ** (attempt - 1))))
        try:
            parsed = json.loads(payload)
        except Exception:  # its text can quote the response
            parsed = None
        if not isinstance(parsed, dict):
            raise DetokError("detokenizer returned an invalid response")
        return parsed

    def _once(self, path, data):
        """(status, payload, problem, retry). http.client uses no proxy settings and follows no redirect."""
        cfg, conn, step = self.config, None, "caller credential"
        try:
            headers = dict(cfg.credential.headers(), **{"Content-Type": "application/json", "Connection": "close"})
            step = "TLS setup"
            if cfg.https:
                conn = http.client.HTTPSConnection(cfg.host, cfg.port, timeout=cfg.connect_timeout,
                                                   context=cfg.tls_context())
            else:
                conn = http.client.HTTPConnection(cfg.host, cfg.port, timeout=cfg.connect_timeout)
            step = "connect"
            conn.connect()
            step = "request"
            conn.sock.settimeout(cfg.read_timeout)
            deadline = time.monotonic() + cfg.read_timeout
            conn.request("POST", cfg.prefix + path, body=data, headers=headers)
            resp = conn.getresponse()
            if resp.status != 200:
                return resp.status, b"", None, False
            parts, size = [], 0
            while True:
                part = resp.read1(1 << 16)
                if not part:
                    break
                size += len(part)
                if size > MAX_RESPONSE:
                    return None, b"", "detokenizer response is too large", False
                if time.monotonic() > deadline:
                    return None, b"", "detokenizer response timed out", False
                parts.append(part)
            if resp.length:  # closed before Content-Length bytes arrived
                return None, b"", "detokenizer connection lost", True
            return 200, b"".join(parts), None, False
        except DetokError as e:
            return None, b"", str(e), False
        except ssl.SSLCertVerificationError:
            return None, b"", "detokenizer TLS certificate is not trusted", False
        except ssl.SSLEOFError:
            return None, b"", "detokenizer connection lost", True
        except ssl.SSLError:
            return None, b"", ("detokenizer TLS handshake failed (it may require SecP384r1MLKEM1024 or a client "
                               "certificate; this Python has %s)" % ssl.OPENSSL_VERSION), False
        except TimeoutError:
            # After the request was sent the server may already have revealed, audited and counted it against
            # the volume cap, so only a connect timeout is retried.
            return None, b"", "detokenizer %s timed out" % step, step == "connect"
        except (OSError, http.client.IncompleteRead) as e:
            # Reading a credential or CA file also raises OSError: only network steps are worth retrying.
            return None, b"", "detokenizer %s failed (%s)" % (step, type(e).__name__), step in ("connect", "request")
        except Exception as e:  # e.g. http.client quotes a bad header value, which is a credential
            return None, b"", "detokenizer %s failed (%s)" % (step, type(e).__name__), False
        finally:
            if conn is not None:
                conn.close()


def _failure(token, item):
    """None if the item is usable, else the kind of failure. Unknown server text is not repeated."""
    if not isinstance(item, dict) or ("value" in item) == ("error" in item):
        return "invalid_result"
    if "error" in item:
        if item["error"] == "forbidden":
            return None
        return item["error"] if item["error"] in FATAL_KINDS else "unknown_error"
    # The class is authenticated token data, so a mismatch means a value for another token.
    if not isinstance(item["value"], str) or item.get("class") != token.split(":", 2)[1]:
        return "invalid_result"
    return None


def _chunks(tokens):
    chunk, size = [], 0
    for t in tokens:
        n = len(t) + 4  # tokens are ASCII without JSON escapes; quotes, comma, space
        if n > MAX_BODY:
            raise DetokError("a token is larger than the request limit")
        if chunk and (len(chunk) == MAX_TOKENS or size + n > MAX_BODY):
            yield chunk
            chunk, size = [], 0
        chunk.append(t)
        size += n
    if chunk:
        yield chunk


def _check_user(user):
    if not isinstance(user, str) or not user.strip() or len(user) > 256 or not user.isprintable():
        raise DetokError("the platform did not provide a usable end user identity")
    return user


def task_client(config):
    """A client for the user running this task, as reported by the platform. There is no default user."""
    from pyspark.taskcontext import TaskContext
    tc = TaskContext.get()
    if tc is None:
        raise DetokError("not running inside a Spark task: no end user identity")
    query_id = tc.getLocalProperty("spark.jobGroup.id") or ""
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", query_id):
        query_id = str(uuid.uuid4())
    return Client(config, _check_user(tc.getLocalProperty("user")), query_id)


def _cells(series):
    """Python strings, with every pandas spelling of NULL as None."""
    out = []
    for v, missing in zip(series.tolist(), series.isna().tolist()):
        if missing:
            v = None
        elif not isinstance(v, str):
            raise DetokError("arguments must be strings")
        out.append(v)
    return out


def _reveal_batch(client, texts, cases, find):
    """Reveal every token find(text) yields. Results are looked up by (case, token), never by position."""
    wanted = {}  # case -> {token: None}, insertion-ordered and distinct
    for text, case in zip(texts, cases):
        found = find(text) if text is not None else ()
        if not found:
            continue
        if case is None or not CASE_RE.fullmatch(case):
            raise DetokError("a case ID such as CASE-123 is required to detokenize")
        wanted.setdefault(case, {}).update(dict.fromkeys(found))
    return {case: client.reveal(case, list(tokens)) for case, tokens in wanted.items()}


def detok_batches(batches, config):
    client = task_client(config)
    for tokens, cases in batches:
        tokens, cases = _cells(tokens), _cells(cases)
        values = _reveal_batch(client, tokens, cases, lambda t: (t,) if TOKEN_RE.fullmatch(t) else ())
        yield pd.Series([values.get(c, {}).get(t, t) for t, c in zip(tokens, cases)], dtype=object)


def detok_text_batches(batches, config):
    client = task_client(config)
    for texts, cases in batches:
        texts, cases = _cells(texts), _cells(cases)
        values = _reveal_batch(client, texts, cases, TOKEN_RE.findall)
        # One pass: token-like text inside a revealed value is not revealed again.
        yield pd.Series([
            t if t is None else TOKEN_RE.sub(lambda m, known=values.get(c, {}): known[m.group()], t)
            for t, c in zip(texts, cases)], dtype=object)


def _index_batch(client, classes, values):
    wanted = {}
    for k, v in zip(classes, values):
        if v is None:
            continue
        if k is None or not CLASS_RE.fullmatch(k):
            raise DetokError("invalid data class")
        wanted.setdefault(k, {})[v] = None
    found = {k: client.index(k, list(vs)) for k, vs in wanted.items()}
    return [None if v is None else found[k][v] for k, v in zip(classes, values)]


def token_index_batches(batches, config):
    client = task_client(config)
    for classes, values in batches:
        yield pd.Series(_index_batch(client, _cells(classes), _cells(values)), dtype=object)


# ---- OPEN-SOURCE SPARK ONLY: nothing below this line is copied into Databricks functions ----

import contextlib  # noqa: E402
import os  # noqa: E402


class DevHeader(CallerCredential):
    """LOCAL TESTS ONLY: an unauthenticated name in X-Dev-Principal. Config refuses it for a non-local host."""

    dev_only = True

    def __init__(self, principal="svc.spark-lakehouse"):
        self.principal = principal

    def headers(self):
        return {"X-Dev-Principal": self.principal}


class MtlsBoundToken(CallerCredential):
    """Client certificate plus the access token bound to it (the detokenizer's athenz mode).

    Holds paths, not secrets, so it is safe to ship to executors, where the files must exist. They are read
    for every request, so rotation needs no restart.
    """

    def __init__(self, cert_file, key_file, token_file):
        self.cert_file, self.key_file, self.token_file = cert_file, key_file, token_file

    def configure_tls(self, ctx):
        ctx.load_cert_chain(self.cert_file, self.key_file)

    def headers(self):
        with open(self.token_file, encoding="ascii") as f:
            return {"Authorization": "Bearer " + f.read().strip()}


def config_from_env(env=os.environ):
    """DETOK_URL, DETOK_CA_FILE and either DETOK_CERT_FILE + DETOK_KEY_FILE + DETOK_TOKEN_FILE, or for local
    tests DETOK_ALLOW_INSECURE_DEV=1 (optional DETOK_DEV_PRINCIPAL)."""
    if not env.get("DETOK_URL"):
        raise DetokError("DETOK_URL is not set")
    dev = env.get("DETOK_ALLOW_INSECURE_DEV") == "1"
    files = [env.get(k) for k in ("DETOK_CERT_FILE", "DETOK_KEY_FILE", "DETOK_TOKEN_FILE")]
    if all(files):
        credential = MtlsBoundToken(*files)
    elif dev and not any(files):
        credential = DevHeader(env.get("DETOK_DEV_PRINCIPAL") or "svc.spark-lakehouse")
    else:
        raise DetokError("set DETOK_CERT_FILE, DETOK_KEY_FILE and DETOK_TOKEN_FILE")
    return Config(env["DETOK_URL"], credential, allow_insecure_dev=dev, ca_file=env.get("DETOK_CA_FILE"))


def register(spark, config=None):
    """Register detok and detok_text as SQL functions. Configuration is read here, on the driver."""
    from pyspark.sql.functions import pandas_udf

    config = config or config_from_env()
    spark.sparkContext.addPyFile(os.path.abspath(__file__))  # executors import this module by name

    def detok(batches: Iterator[Tuple[pd.Series, pd.Series]]) -> Iterator[pd.Series]:
        yield from detok_batches(batches, config)

    def detok_text(batches: Iterator[Tuple[pd.Series, pd.Series]]) -> Iterator[pd.Series]:
        yield from detok_text_batches(batches, config)

    for f in (detok, detok_text):
        spark.udf.register(f.__name__, pandas_udf(f, "string").asNondeterministic())


def token_index(data_class, value, config=None, spark=None):
    """The index of a known value, for `WHERE <column>_idx = '<index>'`. One call, on the driver."""
    if spark is None:
        from pyspark.sql import SparkSession
        spark = SparkSession.getActiveSession()
    if spark is None:
        raise DetokError("no active Spark session: no end user identity")
    user = _check_user(spark.sparkContext.getLocalProperty("user"))
    client = Client(config or config_from_env(), user, str(uuid.uuid4()))
    return _index_batch(client, [data_class], [value])[0]


@contextlib.contextmanager
def as_user(spark, name):
    """SIMULATION FOR LOCAL TESTS, NOT AUTHENTICATION: run the enclosed Spark actions as `name`.

    On Databricks the platform sets "user". In open-source Spark any code holding the SparkContext can set
    it, as this helper does, so there it proves nothing. Spark is lazy: the action (collect, write), not
    just the query definition, must be inside the `with` block.
    """
    if os.environ.get("DATABRICKS_RUNTIME_VERSION"):
        raise DetokError("as_user is for local tests only")
    sc = spark.sparkContext
    before = sc.getLocalProperty("user")
    sc.setLocalProperty("user", name)
    try:
        yield
    finally:
        sc.setLocalProperty("user", before)
