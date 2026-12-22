"""Tests for detok.py against a stub detokenizer that follows CONTRACTS.md section 2. No Spark needed.

    docker run --rm -v "$PWD:/repo:ro" -w /repo -e PYTHONDONTWRITEBYTECODE=1 python:3.12-slim-trixie \
      sh -c 'pip install -q pandas==2.3.3 && python lakehouse/spark/test_detok.py -v'

SparkTest also runs where pyspark is installed (the Spark image).
"""
import base64
import contextlib
import hashlib
import http.server
import json
import os
import pathlib
import pickle
import re
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

import pandas as pd

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import detok as d  # noqa: E402

DELEGATE = "svc.spark-lakehouse"
GRANTS = {"alice": {"username", "email"}, "tina": {"username"}, "nora": set()}


def tok(value, cls="username", kind="ok"):
    """A well-formed token. The stub reads value and kind back out of the 'ciphertext'."""
    raw = json.dumps([kind, value]).encode().ljust(40)
    index = base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()[:16]).decode().rstrip("=")
    return "tok:%s:v1:%s.%s.%s~" % (cls, index, "D" * 16, base64.urlsafe_b64encode(raw).decode().rstrip("="))


def untok(t):
    ct = t[:-1].rsplit(".", 1)[1]
    return json.loads(base64.urlsafe_b64decode(ct + "=" * (-len(ct) % 4)))


class Stub(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def reply(self, status, obj, headers=()):
        raw = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(raw)))
        for k, v in headers:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        self.server.requests.append(("GET", self.path, None, {}))
        self.reply(200, {})

    def do_POST(self):
        size = int(self.headers["Content-Length"])
        body = json.loads(self.rfile.read(size))
        self.server.requests.append(("POST", self.path, body, dict(self.headers)))
        script = self.server.script
        if script:
            step = script.pop(0)
            if callable(step):
                return step(self, body)
            return self.reply(step, {"error": "stub SECRET-BODY"})
        if self.headers.get("X-Dev-Principal") != DELEGATE:
            return self.reply(401, {})
        user = body.get("on_behalf_of")
        if not user:
            return self.reply(403, {})
        allowed = {"class", "values"} if self.path == "/v1/index" else {"case_id", "query_id", "tokens"}
        if set(body) - allowed - {"on_behalf_of"}:  # the server refuses unknown fields
            return self.reply(400, {})
        if self.path == "/v1/index":
            if len(body["values"]) > 100:
                return self.reply(413, {})
            if body["class"] not in GRANTS.get(user, ()):
                return self.reply(403, {})
            return self.reply(200, {"indexes": [tok(v).split(":")[3].split(".")[0] for v in body["values"]]})
        if size > 8 << 20 or len(body["tokens"]) > 5000:
            return self.reply(413, {})
        if not re.fullmatch(r"[A-Z][A-Z0-9]{1,15}-[0-9]{1,12}", body["case_id"]):
            return self.reply(400, {})
        results = []
        for t in body["tokens"]:
            cls, (kind, value) = t.split(":")[1], untok(t)
            if cls not in GRANTS.get(user, ()):
                results.append({"error": "forbidden", "class": cls})
            elif kind == "malformed":
                results.append({"error": kind})
            elif kind != "ok":
                results.append({"error": kind, "class": cls})
            else:
                results.append({"value": value, "class": cls})
        self.reply(200, {"results": results, "revealed": 0, "denied": 0})


@contextlib.contextmanager
def serve(tls=None):
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    srv.daemon_threads = True
    srv.requests, srv.script = [], []
    if tls:
        srv.socket = tls.wrap_socket(srv.socket, server_side=True)
        srv.handle_error = lambda *a: None
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        yield srv
    finally:
        srv.shutdown()
        srv.server_close()


def series(*xs):
    return pd.Series(list(xs), dtype=object)


class TestCase(unittest.TestCase):
    """Python 3.10 (the Spark image) has no enterContext."""

    def enterContext(self, cm):
        out = cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return out

    @classmethod
    def enterClassContext(cls, cm):
        out = cm.__enter__()
        cls.addClassCleanup(cm.__exit__, None, None, None)
        return out


class Base(TestCase):
    def setUp(self):
        self.srv = self.enterContext(serve())
        self.props = {"user": "alice"}
        self.cfg = self.config()
        self.with_context(self.props)

    def config(self, **kw):
        kw = {"credential": d.DevHeader(), "allow_insecure_dev": True, "backoff": 0.001, **kw}
        return d.Config("http://127.0.0.1:%d" % self.srv.server_port, **kw)

    def with_context(self, props):
        tc = None if props is None else types.SimpleNamespace(getLocalProperty=props.get)
        mod = types.ModuleType("pyspark.taskcontext")
        mod.TaskContext = types.SimpleNamespace(get=lambda: tc)
        self.enterContext(mock.patch.dict(sys.modules, {
            "pyspark": types.ModuleType("pyspark"), "pyspark.taskcontext": mod}))

    def run_batches(self, f, *batches, cfg=None):
        return [s.tolist() for s in f(iter(batches), cfg or self.cfg)]

    def detok(self, tokens, cases, cfg=None):
        return self.run_batches(d.detok_batches, (series(*tokens), series(*cases)), cfg=cfg)[0]

    def text(self, texts, cases):
        return self.run_batches(d.detok_text_batches, (series(*texts), series(*cases)))[0]

    def fails(self, pattern, f, *a, secrets=(), **kw):
        with self.assertRaisesRegex(d.DetokError, pattern) as cm:
            f(*a, **kw)
        e = cm.exception
        self.assertIsNone(e.__cause__)
        self.assertIsNone(e.__context__)
        for s in ("tok:", "SECRET", "alice", DELEGATE, *secrets):
            self.assertNotIn(s, str(e))
        return e


class RegexTest(unittest.TestCase):
    def test_same_as_go(self):
        go = (HERE.parents[1] / "internal/tokencrypto/token.go").read_text()
        self.assertEqual(re.search(r"TokenRegexp = regexp\.MustCompile\(`([^`]+)`\)", go).group(1), d.TOKEN_RE.pattern)


class SemanticsTest(Base):
    def test_right_value_in_every_row(self):
        a, b, e = tok("ann"), tok("bob"), tok("ann@x", "email")
        self.assertEqual(self.detok([a, b, a, None, e, b, "SYSTEM", "", a], ["CASE-1"] * 9),
                         ["ann", "bob", "ann", None, "ann@x", "bob", "SYSTEM", "", "ann"])
        self.assertEqual(self.srv.requests[0][2]["tokens"], [a, b, e])
        self.assertEqual(len(self.srv.requests), 1)

    def test_mixed_cases_and_null_spellings(self):
        a, b = tok("ann"), tok("bob")
        got = self.detok([a, b, a, None, float("nan"), pd.NA, b], ["CASE-1", "CASE-2", "CASE-2", None, "x", "x", "CASE-1"])
        self.assertEqual(got, ["ann", "bob", "ann", None, None, None, "bob"])
        self.assertEqual([(r[2]["case_id"], r[2]["tokens"]) for r in self.srv.requests],
                         [("CASE-1", [a, b]), ("CASE-2", [b, a])])

    def test_many_random_rows(self):
        import random
        rng = random.Random(1)
        rows = [(rng.choice([None, "plain", tok("u%d" % rng.randrange(900))]), "CASE-%d" % rng.randrange(1, 4))
                for _ in range(5000)]
        want = [untok(t)[1] if t and t.startswith("tok:") else t for t, _ in rows]
        self.assertEqual(self.detok(*zip(*rows)), want)

    def test_text(self):
        a, b = tok("ann"), tok("bob")
        got = self.text(["%s ran %s as %s_x" % (a, b, a), None, "nothing", a + b, "/home/%s/f" % b],
                        ["CASE-1", None, None, "CASE-2", "CASE-1"])
        self.assertEqual(got, ["ann ran bob as ann_x", None, "nothing", "annbob", "/home/bob/f"])

    def test_text_mixes_forbidden_and_allowed(self):
        self.props["user"] = "tina"
        u, e = tok("ann"), tok("ann@x", "email")
        self.assertEqual(self.text(["%s=%s" % (u, e)], ["CASE-1"]), ["ann=" + e])

    def test_revealed_value_is_not_interpreted(self):
        inner = tok("inner")
        self.assertEqual(self.text(["a %s b" % tok(inner), "a %s b" % tok(r"DOM\1ann\g<0>")], ["CASE-1"] * 2),
                         ["a %s b" % inner, r"a DOM\1ann\g<0> b"])

    def test_detok_is_whole_value_only(self):
        text = "user " + tok("ann")
        self.assertEqual(self.detok([text, tok("x") + "\n"], ["CASE-1"] * 2), [text, tok("x") + "\n"])
        self.assertEqual(self.srv.requests, [])

    def test_forbidden_is_unchanged(self):
        self.props["user"] = "nora"
        a = tok("ann")
        self.assertEqual(self.detok([a, a], ["CASE-1"] * 2), [a, a])

    def test_item_failures(self):
        for kind in d.FATAL_KINDS:
            with self.subTest(kind):
                self.fails(r"%s x2 of 3 distinct" % kind, self.detok,
                           [tok("ann"), tok("SECRET1", kind=kind), tok("SECRET2", kind=kind)], ["CASE-1"] * 3)
        self.fails("unknown_error x1", self.detok, [tok("v", kind="SECRET new")], ["CASE-1"])

    def test_bad_results(self):
        v = {"value": "SECRET", "class": "username"}
        for results in ([v], [v] * 3, None, {"0": v}, [v, "SECRET"], [v, {}], [v, dict(v, error="forbidden")],
                        [v, {"value": 7, "class": "username"}], [v, {"value": "SECRET", "class": "email"}],
                        [v, {"value": "SECRET"}]):
            with self.subTest(results=results):
                self.srv.script[:] = [lambda h, b, r=results: h.reply(200, {"results": r})]
                self.fails("wrong number|invalid_result", self.detok, [tok("a"), tok("b")], ["CASE-1"] * 2)

    def test_case_id_required_for_tokens_only(self):
        for case in (None, "", "case-1", "CASE-1\n", "SECRET"):
            self.fails("case ID", self.detok, [tok("a")], [case])
        self.assertEqual(self.srv.requests, [])

    def test_batches_and_empty_batch(self):
        got = self.run_batches(d.detok_batches, (series(tok("a")), series("CASE-1")), (series(), series()),
                               (series(tok("b"), tok("a")), series("CASE-1", "CASE-1")))
        self.assertEqual(got, [["a"], [], ["b", "a"]])

    def test_chunks(self):
        tokens = [tok("u%d" % i) for i in range(5001)]
        self.assertEqual(self.detok(tokens, ["CASE-1"] * 5001), ["u%d" % i for i in range(5001)])
        self.assertEqual([len(r[2]["tokens"]) for r in self.srv.requests], [5000, 1])

    def test_chunks_by_size(self):
        values = [c * (2 << 20) for c in "abcd"]  # 2.7 MiB per token
        self.assertEqual(self.detok([tok(v) for v in values], ["CASE-1"] * 4), values)
        self.assertEqual([len(r[2]["tokens"]) for r in self.srv.requests], [2, 2])
        self.assertTrue(all(int(r[3]["Content-Length"]) < 8 << 20 for r in self.srv.requests))
        self.fails("larger than the request limit", self.detok, [tok("x" * (7 << 20))], ["CASE-1"])

    def test_index(self):
        got = self.run_batches(d.token_index_batches,
                               (series("username", "email", "username", "username"), series("ann", "bob", None, "ann")))[0]
        want = [tok(v).split(":")[3].split(".")[0] for v in ("ann", "bob")]
        self.assertEqual(got, [want[0], want[1], None, want[0]])
        self.assertEqual(self.srv.requests[0][2], {"class": "username", "values": ["ann"], "on_behalf_of": "alice"})
        self.srv.requests.clear()
        names = ["n%d" % i for i in range(101)]
        got = self.run_batches(d.token_index_batches, (series(*["username"] * 101), series(*names)))[0]
        self.assertEqual(got, [tok(v).split(":")[3].split(".")[0] for v in names])
        self.assertEqual([len(q[2]["values"]) for q in self.srv.requests], [100, 1])
        for bad in ("", "x' OR '1'='1", None):
            self.srv.script[:] = [lambda h, b, i=bad: h.reply(200, {"indexes": [i]})]
            self.fails("invalid index", self.run_batches, d.token_index_batches, (series("username"), series("SECRET")))
        self.fails("HTTP 403", self.run_batches, d.token_index_batches, (series("card"), series("SECRET")))


class IdentityTest(Base):
    def test_request_identity(self):
        self.props["spark.jobGroup.id"] = "job-7"
        self.detok([tok("a")], ["CASE-1"])
        _, path, body, headers = self.srv.requests[0]
        self.assertEqual((path, body["on_behalf_of"], body["query_id"]), ("/v1/reveal", "alice", "job-7"))
        self.assertEqual(headers["X-Dev-Principal"], DELEGATE)

    def test_missing_user_is_an_error(self):
        for user in (None, "", "  ", "alice\nx", 7):
            self.props["user"] = user
            self.fails("identity", self.detok, [tok("a")], ["CASE-1"])
        self.with_context(None)
        self.fails("identity", self.detok, ["no token"], ["CASE-1"])
        self.assertEqual(self.srv.requests, [])

    def test_driver_token_index(self):
        spark = types.SimpleNamespace(sparkContext=types.SimpleNamespace(getLocalProperty=self.props.get))
        self.assertEqual(d.token_index("username", "ann", self.cfg, spark), tok("ann").split(":")[3].split(".")[0])
        self.props["user"] = None
        self.fails("identity", d.token_index, "username", "ann", self.cfg, spark)


class TransportTest(Base):
    def one(self, cfg=None):
        return self.detok([tok("ann")], ["CASE-1"], cfg)

    def test_retry_on_502_503_then_success(self):
        self.srv.script[:] = [503, 502]
        self.assertEqual(self.one(), ["ann"])
        self.assertEqual(len(self.srv.requests), 3)
        self.assertEqual(self.srv.requests[0][2], self.srv.requests[2][2])

    def test_retry_is_bounded(self):
        self.srv.script[:] = [503] * 9
        self.fails("HTTP 503 .* after 3 attempts", self.one)
        self.assertEqual(len(self.srv.requests), 3)

    def test_no_retry_on_other_statuses(self):
        for status in (400, 401, 403, 404, 413, 429, 500, 504, 204):
            with self.subTest(status):
                self.srv.requests.clear()
                self.srv.script[:] = [status]
                self.fails("HTTP %d" % status, self.one)
                self.assertEqual(len(self.srv.requests), 1)

    def test_retry_when_connection_drops(self):
        def drop(h, body):
            h.connection.shutdown(socket.SHUT_RDWR)

        def cut(h, body):
            h.send_response(200)
            h.send_header("Content-Length", "1000")
            h.end_headers()
            h.wfile.write(b'{"results"')

        self.srv.script[:] = [drop, cut]
        self.assertEqual(self.one(), ["ann"])
        self.assertEqual(len(self.srv.requests), 3)

    def test_connection_refused(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cfg = d.Config("http://127.0.0.1:%d" % s.getsockname()[1], d.DevHeader(), True, backoff=0.001)
            self.fails(r"connect failed \(ConnectionRefusedError\) after 3", self.one, cfg)

    def test_read_timeout_is_not_retried(self):
        self.srv.script[:] = [lambda h, b: time.sleep(1)]
        self.fails("request timed out", self.one, self.config(read_timeout=0.2))
        self.assertEqual(len(self.srv.requests), 1)

    def test_slow_drip_hits_the_deadline(self):
        def drip(h, body):
            h.send_response(200)
            h.end_headers()
            with contextlib.suppress(OSError):
                for _ in range(40):
                    h.wfile.write(b" ")
                    time.sleep(0.05)

        self.srv.script[:] = [drip]
        self.fails("response timed out", self.one, self.config(read_timeout=0.3))

    def test_redirect_refused(self):
        where = [("Location", "http://127.0.0.1:%d/elsewhere" % self.srv.server_port)]
        for status in (301, 302, 303, 307, 308):
            self.srv.requests.clear()
            self.srv.script[:] = [lambda h, b, s=status: h.reply(s, {}, where)]
            self.fails("HTTP %d" % status, self.one)
            self.assertEqual(len(self.srv.requests), 1)

    def test_proxy_environment_ignored(self):
        bad = {k: "http://127.0.0.1:1" for k in ("http_proxy", "HTTP_PROXY", "https_proxy", "ALL_PROXY")}
        with mock.patch.dict(os.environ, bad):
            self.assertEqual(self.one(), ["ann"])

    def test_response_size_bounded(self):
        self.srv.script[:] = [lambda h, b: h.reply(200, b" " * 5000)]
        with mock.patch.object(d, "MAX_RESPONSE", 4096), contextlib.suppress(OSError):
            self.fails("too large", self.one)

    def test_not_json(self):
        for raw in (b"<html>SECRET", b"[]", b"\xff", b"[" * 100000):
            self.srv.script[:] = [lambda h, b, r=raw: h.reply(200, r)]
            self.fails("invalid response", self.one)

    def test_credential_never_in_errors(self):
        cred = d.DevHeader("SECRET-token\r\nX: y")  # http.client's own message would quote this
        self.fails(r"request failed \(ValueError\)", self.one, self.config(credential=cred))

    def test_url_policy(self):
        dev, real = d.DevHeader(), d.CallerCredential()
        for url, cred, flag in [
                ("http://detok.example.com", real, True), ("http://127.0.0.1", real, False),
                ("http://127.0.0.1.example.com", real, True), ("http://10.0.0.1", real, True),
                ("https://detok.example.com", dev, True), ("https://127.0.0.1", dev, False),
                ("ftp://127.0.0.1", real, True), ("https://SECRET:pw@h", real, True), ("https://h:SECRET", real, True),
                ("https://h/?a=SECRET", real, True), ("127.0.0.1:80", real, True), ("https://", real, True)]:
            with self.subTest(url):
                self.fails("URL must|need allow_insecure_dev", d.Config, url, cred, flag)
        for url in ("http://localhost:1", "http://[::1]:1", "http://host.docker.internal:1"):
            d.Config(url, dev, True)
        self.assertEqual(d.Config("https://detok.example.com", real).port, 443)

    def test_config_from_env(self):
        self.assertTrue(d.config_from_env({"DETOK_URL": "http://localhost:1", "DETOK_ALLOW_INSECURE_DEV": "1"}).credential.dev_only)
        for env in ({}, {"DETOK_URL": "https://h"}, {"DETOK_URL": "http://localhost:1"},
                    {"DETOK_URL": "http://localhost:1", "DETOK_ALLOW_INSECURE_DEV": "1", "DETOK_CERT_FILE": "x"}):
            self.fails("DETOK_", d.config_from_env, env)


@unittest.skipUnless(shutil.which("openssl"), "needs the openssl command")
class TlsTest(Base):
    @classmethod
    def setUpClass(cls):
        cls.dir = cls.enterClassContext(tempfile.TemporaryDirectory())
        for name in ("server", "client", "other"):
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes",
                            "-days", "2", "-keyout", name + ".key", "-out", name + ".pem", "-subj", "/CN=" + name,
                            "-addext", "subjectAltName=IP:127.0.0.1"], cwd=cls.dir, check=True, capture_output=True)
        pathlib.Path(cls.dir, "token").write_text("SECRET.jwt\n")

    def path(self, name):
        return os.path.join(self.dir, name)

    def server(self, mtls=False):
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(self.path("server.pem"), self.path("server.key"))
        if mtls:
            ctx.verify_mode = ssl.CERT_REQUIRED
            ctx.load_verify_locations(self.path("client.pem"))
        return self.enterContext(serve(ctx))

    def reveal(self, srv, cred=None, ca="server.pem", host="127.0.0.1"):
        cfg = d.Config("https://%s:%d" % (host, srv.server_port), cred or d.CallerCredential(), ca_file=self.path(ca),
                       backoff=0.001)
        return self.detok([tok("ann")], ["CASE-1"], cfg)

    def test_mtls_and_bound_token(self):
        srv = self.server(mtls=True)
        srv.script[:] = [lambda h, b: h.reply(200, {"results": [{"value": "ann", "class": "username"}]})]
        cred = d.MtlsBoundToken(self.path("client.pem"), self.path("client.key"), self.path("token"))
        self.assertEqual(self.reveal(srv, cred), ["ann"])
        self.assertEqual(srv.requests[0][3]["Authorization"], "Bearer SECRET.jwt")
        self.assertNotIn(b"SECRET", pickle.dumps(cred))
        self.fails("handshake failed|connection lost", self.reveal, srv)
        missing = d.MtlsBoundToken(self.path("client.pem"), self.path("client.key"), self.path("SECRET-no"))
        self.fails(r"caller credential failed \(FileNotFoundError\)$", self.reveal, srv, missing)

    def test_untrusted_or_wrong_name(self):
        srv = self.server()
        self.fails("certificate is not trusted$", self.reveal, srv, ca="other.pem")
        self.fails("certificate is not trusted$", self.reveal, srv, host="localhost")
        self.assertEqual(srv.requests, [])

    @unittest.skipIf(ssl.OPENSSL_VERSION_INFO < (3, 5), "needs OpenSSL 3.5")
    def test_post_quantum_only_server(self):
        """A server like the detokenizer: default Python is refused; OPENSSL_CONF makes it work."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        p = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-key", "server.key", "-cert",
                              "server.pem", "-groups", "SecP384r1MLKEM1024", "-tls1_3", "-www"], cwd=self.dir,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait)
        self.addCleanup(p.terminate)
        for _ in range(100):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 1):
                break
            time.sleep(0.05)
        self.fails("SecP384r1MLKEM1024", self.reveal, types.SimpleNamespace(server_port=port))
        pathlib.Path(self.dir, "pq.cnf").write_text(
            "openssl_conf=a\n[a]\nssl_conf=b\n[b]\nsystem_default=c\n[c]\nGroups=SecP384r1MLKEM1024\n")
        code = ("import sys,socket;sys.path.insert(0,%r);import detok as d\n"
                "c=d.Config('https://127.0.0.1:%d',d.CallerCredential(),ca_file='server.pem').tls_context()\n"
                "print(c.wrap_socket(socket.create_connection(('127.0.0.1',%d)),server_hostname='127.0.0.1').version())"
                % (str(HERE), port, port))
        out = subprocess.run([sys.executable, "-c", code], cwd=self.dir, capture_output=True, text=True,
                             env=dict(os.environ, OPENSSL_CONF=self.path("pq.cnf")))
        self.assertEqual(out.stdout.strip(), "TLSv1.3", out.stderr)


class DatabricksTest(Base):
    def test_sql_is_current(self):
        subprocess.run([sys.executable, str(HERE.parent / "databricks/build_functions.py"), "--check"], check=True)

    def test_generated_bodies_run(self):
        """Executes the exact code between the dollar signs, with Databricks and AWS replaced by fakes."""
        sql = (HERE.parent / "databricks/create_functions.sql").read_text()
        bodies = re.findall(r"FUNCTION endpoint\.functions\.(\w+)\(.*?AS \$\$\n(.*?)\$\$;", sql, re.S)
        self.assertEqual([n for n, _ in bodies], ["detok", "detok_text", "token_index"])
        calls = []

        def mint(**kw):
            calls.append(kw)
            return {"WebIdentityToken": "SECRET.jwt"}

        creds = types.ModuleType("databricks.service_credentials")
        creds.getServiceCredentialsProvider = lambda alias: "session:" + alias
        boto3 = types.ModuleType("boto3")
        boto3.Session = lambda botocore_session: types.SimpleNamespace(
            client=lambda *a, **kw: types.SimpleNamespace(get_web_identity_token=mint))
        self.enterContext(mock.patch.dict(sys.modules, {
            "boto3": boto3, "databricks": types.ModuleType("databricks"), "databricks.service_credentials": creds}))
        index = tok("ann").split(":")[3].split(".")[0]
        args = {"detok": ((tok("ann"), "CASE-1"), "ann"), "detok_text": (("<%s>" % tok("ann"), "CASE-1"), "<ann>"),
                "token_index": (("username", "ann"), index)}
        for name, body in bodies:
            with self.subTest(name):
                for absent in ("X-Dev-Principal", "as_user", "import os"):
                    self.assertNotIn(absent, body)
                ns = {}
                exec(compile(body, name, "exec"), ns)
                cfg = ns["CONFIG"]
                self.assertEqual((cfg.https, cfg.port), (True, 443))
                cfg.https, cfg.host, cfg.port = False, "127.0.0.1", self.srv.server_port  # reach the stub
                reply = ({"indexes": [index]} if name == "token_index"
                         else {"results": [{"value": "ann", "class": "username"}]})
                self.srv.script[:] = [lambda h, b, r=reply: h.reply(200, r)] * 2
                row, want = args[name]
                batch = tuple(series(x) for x in row)
                self.assertEqual([s.tolist() for s in ns["handler"](iter([batch, batch]))], [[want]] * 2)
                self.assertEqual(self.srv.requests[-1][3]["Authorization"], "Bearer SECRET.jwt")
        self.assertEqual(len(calls), 3)  # one per function: cached across requests
        self.assertEqual(calls[0], {"Audience": ["https://detok.endpoint.example.internal"],
                                    "SigningAlgorithm": "ES384", "DurationSeconds": 300})


try:
    import pyspark
except ImportError:
    pyspark = None


@unittest.skipUnless(pyspark, "needs pyspark")
class SparkTest(TestCase):
    @classmethod
    def setUpClass(cls):
        from pyspark.sql import SparkSession
        cls.srv = cls.enterClassContext(serve())
        cls.spark = (SparkSession.builder.master("local[4]").config("spark.ui.enabled", "false")
                     .config("spark.sql.shuffle.partitions", "4").getOrCreate())
        cls.addClassCleanup(cls.spark.stop)
        cls.cfg = d.Config("http://127.0.0.1:%d" % cls.srv.server_port, d.DevHeader(), True, backoff=0.01)
        d.register(cls.spark, cls.cfg)
        cls.rows = [(i, tok("u%d" % (i % 700)) if i % 5 else None, "cmd %s /x" % tok("u%d" % i), "CASE-%d" % (i % 3 + 1))
                    for i in range(3000)]
        cls.spark.createDataFrame(cls.rows, "id int, t string, txt string, c string").repartition(8) \
            .createOrReplaceTempView("ev")

    def setUp(self):
        self.srv.requests.clear()

    def test_values_by_row(self):
        with d.as_user(self.spark, "alice"):
            got = self.spark.sql("SELECT id, detok(t, c) t, detok_text(txt, c) x FROM ev").collect()
        self.assertEqual(len(got), 3000)
        for r in got:
            self.assertEqual(r.t, "u%d" % (r.id % 700) if r.id % 5 else None)
            self.assertEqual(r.x, "cmd u%d /x" % r.id)
        self.assertEqual({r[2]["on_behalf_of"] for r in self.srv.requests}, {"alice"})

    def test_users_do_not_share_results(self):
        q = self.spark.sql("SELECT id, t, detok(t, c) v FROM ev WHERE t IS NOT NULL")
        with d.as_user(self.spark, "nora"):
            self.assertTrue(all(r.v == r.t for r in q.collect()))
        with d.as_user(self.spark, "alice"):
            self.assertTrue(all(r.v == "u%d" % (r.id % 700) for r in q.collect()))

    def test_no_user_fails(self):
        self.assertIsNone(self.spark.sparkContext.getLocalProperty("user"))
        with self.assertRaisesRegex(Exception, "end user identity"):
            self.spark.sql("SELECT detok(t, c) FROM ev").collect()
        self.assertEqual(self.srv.requests, [])

    def test_tampered_fails_without_leaking(self):
        bad = tok("SECRETVALUE", kind="tampered")
        with d.as_user(self.spark, "alice"), self.assertRaisesRegex(Exception, "tampered x1") as cm:
            self.spark.createDataFrame([(bad,)], "t string").selectExpr("detok(t, 'CASE-1')").collect()
        self.assertNotIn(bad, str(cm.exception))
        self.assertNotIn("SECRETVALUE", str(cm.exception))

    def test_index_on_driver(self):
        with d.as_user(self.spark, "alice"):
            idx = d.token_index("username", "u1", self.cfg)
            n = self.spark.sql("SELECT * FROM ev WHERE split_part(split_part(t, ':', 4), '.', 1) = '%s'" % idx).count()
        self.assertEqual(n, sum(1 for r in self.rows if r[1] == tok("u1")))
        self.assertEqual(len(self.srv.requests), 1)


if __name__ == "__main__":
    unittest.main()
