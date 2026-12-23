"""Detokenize-on-select for Spark: detok(token, case_id), detok_text(text, case_id), token_index(class, value).

Contract: lakehouse/CONTRACTS.md sections 2, 5 and 6 (6 wins). Every request is authenticated by the end user's own
short-lived workload identity: a client certificate and the access token bound to it. Nothing here names a user to
the detokenizer; it decides who is asking from what it verified.

Everything above the line "OPEN-SOURCE SPARK ONLY" is copied verbatim into Databricks Unity Catalog functions by
lakehouse/databricks/build_functions.py, so it uses only the standard library and pandas, takes no settings from
files or the environment, and must not contain two consecutive dollar signs.

No value, token, user or credential is ever logged or put in an exception message. Errors are raised
outside `except` blocks so the original exception, which may quote such data, is not attached either.
"""
import base64
import calendar
import copy
import hashlib
import hmac
import http.client
import json
import os
import random
import re
import select
import ssl
import tempfile
import threading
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
PRINCIPAL_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,62}\.user\.([a-z0-9][a-z0-9_-]{0,62})")  # <tenant>.user.<name>
JWT_RE = re.compile(r"[A-Za-z0-9_-]+\.([A-Za-z0-9_-]+)\.[A-Za-z0-9_-]+")
PEM_CERT_RE = re.compile(r"-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----")

# Post-quantum first, classical P-384 while the server still accepts it (CONTRACTS.md 6.4).
TLS_GROUPS = "SecP384r1MLKEM1024:secp384r1"

MAX_TOKENS = 5000
MAX_BODY = (8 << 20) - (64 << 10)  # the server's limit is 8 MiB; leave room for the envelope
MAX_RESPONSE = 64 << 20  # 8 MiB of values, JSON-escaped at worst 6x, plus classes
MAX_INDEX_VALUES = 100
KEEP_IDLE = 30.0  # seconds; the server closes after 120, load balancers and NAT usually not before 60
RETRY_STATUS = (502, 503)
FATAL_KINDS = ("malformed", "unknown_key", "tampered")

STATUS_HINT = {
    400: "request or case ID rejected",
    401: "the user credential was not accepted",
    403: "the user lacks this right, or the tenant is not served",
    404: "no such endpoint, or no index key for this class",
    413: "request too large",
    429: "volume cap or rate limit reached",
    503: "audit log or key service unavailable",
}


class DetokError(RuntimeError):
    """The query must fail. The message never holds a value, token, user or credential."""


class Config:
    """Where the detokenizer is, and the credential of the one user this session belongs to.

    ca_file or ca_pem   the only CA trusted for the detokenizer; without either, the system's public CAs
    principal           if set, the only principal the credential may have
    session_users       how the platform's user name relates to a principal. Either a template with one "{name}",
                        e.g. "{name}@example.com", or a dict {platform user: principal}. If set, a request is refused
                        unless the platform reports a user and that user owns the credential. Never guessed.
    tls_groups          key exchange groups. None: post-quantum if this Python can offer it, else OpenSSL's defaults,
                        which include P-384. A value set here is enforced or the query fails.
    """

    def __init__(self, url, credential, ca_file=None, ca_pem=None, principal=None, session_users=None,
                 tls_groups=None, connect_timeout=5.0, read_timeout=30.0, attempts=3, backoff=0.2):
        try:
            u = urlsplit(url)
            host, port = u.hostname, u.port
        except ValueError:
            u = host = port = None
        if not host or u.scheme != "https" or u.username or u.password or u.query or u.fragment:
            raise DetokError("detokenizer URL must be https://host[:port][/prefix]")
        if principal is not None and not PRINCIPAL_RE.fullmatch(principal):
            raise DetokError("principal must be <tenant>.user.<name>")
        if isinstance(session_users, dict):
            valid = session_users and all(isinstance(k, str) and k and isinstance(v, str) and PRINCIPAL_RE.fullmatch(v)
                                          for k, v in session_users.items())
        else:
            valid = session_users is None or (isinstance(session_users, str) and session_users.count("{name}") == 1)
        if not valid:
            raise DetokError("session_users must be a template with one {name}, or a map of platform user to principal")
        self.host, self.port, self.prefix = host, port or 443, u.path.rstrip("/")
        self.credential, self.ca_file, self.ca_pem = credential, ca_file, ca_pem
        self.principal, self.session_users, self.tls_groups = principal, session_users, tls_groups
        self.connect_timeout, self.read_timeout = connect_timeout, read_timeout
        self.attempts, self.backoff = max(1, attempts), backoff

    def pinned(self, principal):
        other = copy.copy(self)
        other.principal = principal
        return other

    def tls_context(self):
        """TLS 1.3 with server verification, no client certificate yet."""
        # Not ssl.create_default_context: that writes session keys to a file if SSLKEYLOGFILE is set.
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)  # verifies the chain and the host name
        ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        if self.ca_file or self.ca_pem:
            ctx.load_verify_locations(cafile=self.ca_file, cadata=self.ca_pem)
        else:
            ctx.load_default_certs()
        # set_groups is new in Python 3.15; the post-quantum group is new in OpenSSL 3.5. Older versions keep the
        # defaults. set_ecdh_curve would work there but would shut the post-quantum group out for good.
        if hasattr(ctx, "set_groups") and (self.tls_groups or ssl.OPENSSL_VERSION_INFO >= (3, 5)):
            ctx.set_groups(self.tls_groups or TLS_GROUPS)
        elif self.tls_groups:
            raise DetokError("this Python cannot select TLS groups: use Python 3.15 or OPENSSL_CONF")
        return ctx

    def check_owner(self, principal, session_user):
        """Refuse a credential that is not the session user's. Called before anything is sent."""
        if self.principal is not None and principal != self.principal:
            raise DetokError("the credential belongs to a different user than when the functions were registered")
        if self.session_users is None:
            return
        if not isinstance(session_user, str) or not session_user:
            raise DetokError("the platform did not report the session user")
        if isinstance(self.session_users, dict):
            ok = self.session_users.get(session_user) == principal
        else:
            ok = session_user == self.session_users.replace("{name}", PRINCIPAL_RE.fullmatch(principal)[1])
        if not ok:
            raise DetokError("the credential does not belong to the session user")


class UserCredential:
    """The end user's certificate, key and bound token. Subclasses say where they are kept.

    Instances are shipped to executors, so they hold a location, never the secret itself.
    """

    pauses = (0.1, 0.4, 1.0)  # seconds before reading an unusable credential again

    def read(self):
        """(certificate chain PEM, key PEM, token). May raise anything; the text is never shown."""
        raise NotImplementedError

    def forget(self):
        """Drop anything cached: what read() returned was expired or inconsistent."""

    def principal(self):
        return self._load(ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT))[0]

    def present(self, ctx=None):
        """Load the certificate into ctx; return (principal, headers, digest of certificate and key).

        Without ctx it is only read, to compare the digest with that of an open connection."""
        principal, token, digest = self._load(ctx)
        return principal, {"Authorization": "Bearer " + token}, digest

    def _load(self, ctx):
        # A renewal replaces three items one after the other, so a mix of old and new is read again.
        for pause in (*self.pauses, None):
            try:
                cert, key, token = self.read()
                token = token.strip()
                problem = _credential_problem(cert, token)
                if problem is None:
                    if ctx is not None:
                        _use_certificate(ctx, cert, key)
                    digest = hashlib.sha256((cert + "\0" + key).encode()).digest()
                    return json.loads(_unb64(JWT_RE.fullmatch(token)[1]))["sub"], token, digest
            except DetokError as e:  # not a renewal in progress
                problem, pause = str(e), None
            except ssl.SSLError:
                problem = "the certificate and key do not match or cannot be read"
            except Exception as e:
                problem = "it cannot be read (%s)" % type(e).__name__
            self.forget()
            if pause is None:
                break
            time.sleep(pause)
        raise DetokError("user credential: " + problem)


def _unb64(s):
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _der(data, i):
    """(tag, start, end) of the DER element at i."""
    tag, n, i = data[i], data[i + 1], i + 2
    if n & 0x80:
        k = n & 0x7F
        n, i = int.from_bytes(data[i:i + k], "big"), i + k
    return tag, i, i + n


def _not_after(der):
    """A certificate's expiry in Unix seconds. The standard library has no public way to read it."""
    i = _der(der, _der(der, 0)[1])[1]  # Certificate, TBSCertificate
    if der[i] == 0xA0:  # version
        i = _der(der, i)[2]
    for _ in range(3):  # serial number, signature algorithm, issuer
        i = _der(der, i)[2]
    i = _der(der, _der(der, i)[1])[2]  # validity: skip notBefore
    tag, start, end = _der(der, i)
    text = der[start:end].decode("ascii")
    if tag == 0x17:  # UTCTime has a two-digit year
        text = ("19" if text[:2] >= "50" else "20") + text
    return calendar.timegm(time.strptime(text, "%Y%m%d%H%M%SZ"))


def _credential_problem(cert, token):
    """None if usable. Only spares the server useless requests and names the cause: it verifies all of this itself."""
    pem, jwt = PEM_CERT_RE.search(cert), JWT_RE.fullmatch(token)
    if not pem or not jwt:
        return "the certificate or token is malformed"
    der, claims = ssl.PEM_cert_to_DER_cert(pem[0]), json.loads(_unb64(jwt[1]))
    if not isinstance(claims.get("sub"), str) or not PRINCIPAL_RE.fullmatch(claims["sub"]):
        return "it is not a user's (<tenant>.user.<name>)"
    if min(_not_after(der), float(claims["exp"])) <= time.time():
        return "it has expired; run `detokenizer user-login` again"
    bound = (claims.get("cnf") or {}).get("x5t#S256")
    if not isinstance(bound, str) or not hmac.compare_digest(
            bound.encode(), base64.urlsafe_b64encode(hashlib.sha256(der).digest()).rstrip(b"=")):
        return "the token is not bound to the certificate"
    return None


def _use_certificate(ctx, cert, key):
    """ssl loads a key only from a file: use one in memory, or where that is missing one only this user can read."""
    data = (key.strip() + "\n" + cert).encode()
    try:
        fd = os.memfd_create("credential", os.MFD_CLOEXEC)
    except (AttributeError, OSError):  # not Linux, or a sandbox without it
        fd, path = tempfile.mkstemp()
    else:
        path = "/proc/self/fd/%d" % fd
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            ctx.load_cert_chain(path, password=lambda: "")  # never prompt for an encrypted key
    finally:
        if not path.startswith("/proc/"):
            os.unlink(path)


class DatabricksSecret(UserCredential):
    """The credential in one Unity Catalog secret, `catalog.schema.name`, that only its user may read.

    The secret is JSON: {"cert": "<PEM>", "key": "<PEM>", "token": "<JWT>"}. In a session-scoped UDF Databricks
    reads it with the caller's rights. Re-read every minute, so a renewed one is used without a restart.
    """

    max_age = 60.0

    def __init__(self, name):
        if not re.fullmatch(r"\w+\.\w+\.\w+", name, re.ASCII):
            raise DetokError("the secret name must be catalog.schema.name")
        self.name, self._cached, self._until = name, None, 0.0

    def __getstate__(self):
        return {"name": self.name, "_cached": None, "_until": 0.0}

    def read(self):
        if self._cached is None or time.monotonic() >= self._until:
            from databricks.secrets import get
            catalog, schema, key = self.name.split(".")
            item = json.loads(get(catalog=catalog, schema=schema, key=key))
            self._cached, self._until = (item["cert"], item["key"], item["token"]), time.monotonic() + self.max_age
        return self._cached

    def forget(self):
        self._cached = None


class _Kept(threading.local):
    """The one connection a thread keeps open between requests, tasks and queries.

    It saves the TLS handshake, not a check: the server verifies certificate, token and rights on every request, and
    a connection made with another certificate, for another server or by another process is never used.
    """

    item = None  # (connection, server, certificate digest, time of last use)

    def take(self, server):
        """(connection, digest) or (None, None). The caller owns it and must keep() or close it."""
        item, self.item = self.item, None
        if item is None:
            return None, None
        conn, made_for, digest, used = item
        if made_for == server and time.monotonic() - used < KEEP_IDLE:
            poll = select.poll()
            poll.register(conn.sock, select.POLLIN)
            if not poll.poll(0):  # readable while idle means closed by the server
                return conn, digest
        conn.close()
        return None, None

    def keep(self, conn, server, digest):
        self.item = (conn, server, digest, time.monotonic())


_kept = _Kept()


class Client:
    """Reveals for the owner of the credential. Holds no revealed values.

    session_user is what the platform reports. It is only compared with the credential, never sent.
    """

    def __init__(self, config, session_user, query_id):
        self.config, self.session_user, self.query_id = config, session_user, query_id
        self._reused = False  # whether the last request went over a kept connection

    def reveal(self, case_id, tokens):
        """{token: value} for distinct tokens; a token the user may not reveal maps to itself."""
        out = {}
        for chunk in _chunks(tokens):
            body = {"case_id": case_id, "query_id": self.query_id, "tokens": chunk}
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
            got = self._post("/v1/index", {"class": data_class, "values": chunk}).get("indexes")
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
            if retry and self._reused:  # it was closed just as we used it: not a failed attempt
                attempt -= 1
                continue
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
        cfg, conn, done = self.config, None, False
        server = (os.getpid(), cfg.host, cfg.port, cfg.ca_file, cfg.ca_pem, cfg.tls_groups)
        self._reused = False
        try:
            # The credential is read for every request: it may have been renewed or replaced.
            step = "user credential"
            conn, made_with = _kept.take(server)
            if conn is not None:
                principal, headers, digest = cfg.credential.present()
                if digest != made_with:
                    conn.close()
                    conn = None
            if conn is None:
                step = "TLS setup"
                ctx = cfg.tls_context()
                step = "user credential"
                principal, headers, digest = cfg.credential.present(ctx)
            cfg.check_owner(principal, self.session_user)
            headers["Content-Type"] = "application/json"
            if conn is not None:
                self._reused = True
            else:
                conn = http.client.HTTPSConnection(cfg.host, cfg.port, timeout=cfg.connect_timeout, context=ctx)
                step = "connect"
                conn.connect()
                conn.sock.settimeout(cfg.read_timeout)
            step = "request"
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
            resp.close()  # read to its end; http.client wants to be told before the next request
            done = conn.sock is not None  # else the server asked to close it
            return 200, b"".join(parts), None, False
        except DetokError as e:
            return None, b"", str(e), False
        except ssl.SSLCertVerificationError:
            return None, b"", "detokenizer TLS certificate is not trusted", False
        except ssl.SSLEOFError:
            return None, b"", "detokenizer connection lost", True
        except ssl.SSLError as e:
            # With TLS 1.3 the server judges the client certificate after the handshake, so this can follow a request.
            if re.search("ALERT_(BAD_CERT|CERTIFICATE|UNKNOWN_CA|UNSUPPORTED_CERT)", e.reason or ""):
                return None, b"", "detokenizer refused the client certificate", False
            return None, b"", ("detokenizer TLS handshake failed (it accepts TLS 1.3 with SecP384r1MLKEM1024 and possibly "
                               "P-384; this Python has %s)" % ssl.OPENSSL_VERSION), False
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
            if done:
                _kept.keep(conn, server, digest)
            elif conn is not None:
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


_task_query = (None, None)  # (task attempt, query ID), so that every batch of a task reports the same one


def task_client(config):
    global _task_query
    from pyspark.taskcontext import TaskContext
    tc = TaskContext.get()
    if tc is None:
        raise DetokError("not running inside a Spark task")
    query_id = tc.getLocalProperty("spark.jobGroup.id") or ""
    if not re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", query_id):
        if _task_query[0] != tc.taskAttemptId():
            _task_query = (tc.taskAttemptId(), str(uuid.uuid4()))
        query_id = _task_query[1]
    return Client(config, tc.getLocalProperty("user"), query_id)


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

import stat  # noqa: E402


class CredentialFiles(UserCredential):
    """cert.pem, key.pem and token as written by `detokenizer user-login`.

    Holds paths, so nothing secret is in the UDF closure, the plan, the event log or Spark's own file transfer. The
    files must exist at the same paths wherever a Python worker runs. With local[*] that is the case. On a cluster run
    one application per user and let the cluster manager deliver the directory to driver and executors, for example a
    Kubernetes secret volume in the pod templates with defaultMode 0440 and an fsGroup, which also follows renewals.
    Do not use SparkContext.addFile: it copies the key to every node's disk, once.

    Everyone who can run code in the application can use the credential until it expires, as can root on its nodes.
    """

    def __init__(self, cert_file, key_file, token_file):
        self.cert_file, self.key_file, self.token_file = cert_file, key_file, token_file

    def read(self):
        return (_read_file(self.cert_file, "certificate", private=False), _read_file(self.key_file, "key"),
                _read_file(self.token_file, "token"))


def _read_file(path, what, private=True):
    """Check the opened file, not the path, so it cannot be swapped in between."""
    with open(os.open(path, os.O_RDONLY | os.O_CLOEXEC | os.O_NONBLOCK), encoding="ascii") as f:
        st = os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode):
            raise DetokError("the %s file is not a regular file" % what)
        # PostgreSQL's rule: 0600, or group-readable if root owns it, as a Kubernetes secret volume with fsGroup is.
        if private and st.st_mode & (0o037 if st.st_uid == 0 else 0o077):
            raise DetokError("the %s file must be readable by its owner only (chmod 600)" % what)
        return f.read(1 << 18)


def config_from_env(env=os.environ, credential_dir=None):
    """DETOK_URL, DETOK_CA_FILE and DETOK_CERT_FILE, DETOK_KEY_FILE, DETOK_TOKEN_FILE; credential_dir replaces the
    last three. Optional: DETOK_SESSION_USERS (template, or JSON object) and DETOK_TLS_GROUPS, see Config."""
    if not env.get("DETOK_URL"):
        raise DetokError("DETOK_URL is not set")
    if credential_dir:
        files = [os.path.join(credential_dir, f) for f in ("cert.pem", "key.pem", "token")]
    else:
        files = [env.get(k) for k in ("DETOK_CERT_FILE", "DETOK_KEY_FILE", "DETOK_TOKEN_FILE")]
        if not all(files):
            raise DetokError("set DETOK_CERT_FILE, DETOK_KEY_FILE and DETOK_TOKEN_FILE")
    users = env.get("DETOK_SESSION_USERS") or None
    if users and users.lstrip().startswith("{") and not users.startswith("{name}"):
        try:
            users = json.loads(users)
        except ValueError:
            users = ""
    return Config(env["DETOK_URL"], CredentialFiles(*(os.path.abspath(f) for f in files)),
                  ca_file=env.get("DETOK_CA_FILE") or None, session_users=users,
                  tls_groups=env.get("DETOK_TLS_GROUPS") or None)


def register(spark, config=None):
    """Register detok, detok_text and token_index as SQL functions of this session, for one user.

    The configuration is read here, on the driver. With files, the credential's owner is fixed here too: a renewed
    credential is picked up, another person's is refused.
    """
    from pyspark.sql.functions import pandas_udf

    config = config or config_from_env()
    if os.environ.get("DATABRICKS_RUNTIME_VERSION"):
        # Several people share a Databricks workspace and it reports who runs a query: use that.
        if config.session_users is None:
            raise DetokError("set session_users (DETOK_SESSION_USERS): how a Databricks user name relates to a "
                             "principal. See lakehouse/databricks/README.md")
    if isinstance(config.credential, CredentialFiles):
        principal = config.credential.principal()
        if config.principal not in (None, principal):
            raise DetokError("the credential does not belong to the configured principal")
        config = config.pinned(principal)

    here = os.path.abspath(__file__)  # executors import this module by name
    try:
        sc = spark.sparkContext
    except Exception:  # Spark Connect: Databricks standard and serverless compute
        spark.addArtifacts(here, pyfile=True)
    else:
        sc.addPyFile(here)

    # Series to Series, not Iterator to Iterator: Spark runs all such functions of one SELECT in one Python worker per
    # task, but gives every iterator function workers of its own.
    def detok(tokens: pd.Series, cases: pd.Series) -> pd.Series:
        return next(detok_batches([(tokens, cases)], config))

    def detok_text(texts: pd.Series, cases: pd.Series) -> pd.Series:
        return next(detok_text_batches([(texts, cases)], config))

    def token_index(classes: pd.Series, values: pd.Series) -> pd.Series:
        return next(token_index_batches([(classes, values)], config))

    for f in (detok, detok_text, token_index):
        spark.udf.register(f.__name__, pandas_udf(f, "string").asNondeterministic())


def reveal_columns(df, names, case_id):
    """df plus a column <name> with the revealed <name>_tok, for each of names. Needs register() first.

        detok.reveal_columns(df, ["customer_email", "card_last4"], "FRD-2002")

    Where df has <name>_idx, each distinct value is revealed once and joined to its rows: fewer reveals to audit and to
    count against the hourly cap. Every row then shows the same spelling of the value (an index ignores case, or the
    domain of a logon name), and only the token that was opened is checked for tampering. Names, and single rows, without
    index are revealed row by row: a partial value has none.
    Worth it where values repeat; for nearly unique ones detok() is faster. df is read again per indexed name, so it
    must give the same rows each time: no LIMIT without ORDER BY. A row missed that way shows its token.
    """
    from pyspark.sql import functions as F

    if not CASE_RE.fullmatch(case_id or ""):
        raise DetokError("a case ID such as CASE-123 is required to detokenize")
    for name in names:
        if name in df.columns:
            raise DetokError("the data already has a column named like a revealed one")
    indexed = [n for n in names if n + "_idx" in df.columns]
    out = df.withColumns({n: F.call_udf("detok", F.col(n + "_tok"), F.lit(case_id)) for n in names if n not in indexed})
    for n in indexed:
        idx, tok, value = n + "_idx", n + "_tok", n + "__value"
        once = df.where(F.col(idx).isNotNull() & F.col(tok).isNotNull()).groupBy(idx).agg(F.first(tok).alias("tok"))
        once = once.select(F.col(idx).alias(n + "__idx"), "tok", F.call_udf("detok", "tok", F.lit(case_id)).alias(value))
        # A token the user may not reveal comes back as it is: then every row keeps its own.
        once = once.select(n + "__idx", F.when(F.col(value) != F.col("tok"), F.col(value)).alias(value))
        out = (out.join(once, F.col(idx) == F.col(n + "__idx"), "left")
               .withColumn(n, F.coalesce(value, F.call_udf("detok", F.when(F.col(idx).isNull(), F.col(tok)), F.lit(case_id)), tok))
               .drop(n + "__idx", value))
    return out


def token_index(data_class, value, config=None, spark=None):
    """The index of a known value, for `WHERE <column>_idx = '<index>'`. One call, on the driver.

    On Databricks use the SQL function instead: SET VAR idx = (SELECT token_index('username', 'alice.johnson')).
    """
    config, user = config or config_from_env(), None
    if config.session_users is not None:
        if spark is None:
            from pyspark.sql import SparkSession
            spark = SparkSession.getActiveSession()
        try:
            user = spark.sparkContext.getLocalProperty("user")
        except Exception:
            user = None  # check_owner refuses
    return _index_batch(Client(config, user, str(uuid.uuid4())), [data_class], [value])[0]
