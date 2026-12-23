"""Tests for detok.py against a stub detokenizer (mTLS plus bound token, CONTRACTS.md section 6).

From the repository root:

    docker run --rm -v "$PWD:/repo:ro" -w /repo/lakehouse/spark -e PYTHONDONTWRITEBYTECODE=1 \
      --entrypoint python3 otel-lakehouse/spark:dev -m unittest test_detok

SparkTest needs pyspark; the rest runs with pandas and the openssl command.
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
import stat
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

GRANTS = {"alice": {"username", "email"}, "tina": {"username"}, "nora": set()}
PKI = None  # directory with the test CA, the server certificate and one credential directory per user


def principal(name):
    return "endpoint.user." + name


def openssl(*args):
    subprocess.run(["openssl", *args], cwd=PKI, check=True, capture_output=True)


def self_signed(name, *extra):
    openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-384", "-nodes", "-days", "2",
            "-keyout", name + ".key", "-out", name + ".pem", "-subj", "/CN=" + name, *extra)


def b64(raw):
    return base64.urlsafe_b64encode(raw).decode().rstrip("=")


def bound_token(cert_pem, sub, exp=None, **claims):
    """Unsigned: only the detokenizer checks signatures. "SECRET" makes a leak visible."""
    der = ssl.PEM_cert_to_DER_cert(cert_pem)
    claims = {"sub": sub, "exp": int(time.time()) + 3600 if exp is None else exp,
              "cnf": {"x5t#S256": b64(hashlib.sha256(der).digest())}, **claims}
    return "%s.%s.SECRET-signature" % (b64(b'{"alg":"none"}'), b64(json.dumps(claims).encode()))


def write_private(path, text):
    path.write_text(text)
    path.chmod(0o600)


def issue(where, sub, ca="ca", exp=None, cert_end=None):
    """A credential directory as `detokenizer user-login` writes it."""
    out = pathlib.Path(PKI, where)
    out.mkdir(exist_ok=True)
    csr, crt = str(out / "csr"), str(out / "cert.pem")
    openssl("req", "-new", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-keyout", str(out / "key.pem"), "-out", csr, "-subj", "/CN=" + sub)
    if cert_end is None:
        openssl("x509", "-req", "-in", csr, "-CA", ca + ".pem", "-CAkey", ca + ".key", "-CAcreateserial",
                "-days", "1", "-out", crt)
    else:
        pathlib.Path(PKI, "index.txt").write_text("")
        pathlib.Path(PKI, "ca.cnf").write_text(
            "[ca]\ndefault_ca=c\n[c]\ndatabase=index.txt\nnew_certs_dir=.\ndefault_md=sha256\npolicy=p\n"
            "rand_serial=yes\n[p]\ncommonName=supplied\n")
        openssl("ca", "-batch", "-config", "ca.cnf", "-in", csr, "-cert", ca + ".pem", "-keyfile", ca + ".key",
                "-startdate", "20200101000000Z", "-enddate", cert_end, "-notext", "-out", crt)
    (out / "key.pem").chmod(0o600)
    write_private(out / "token", bound_token((out / "cert.pem").read_text(), sub, exp) + "\n")
    return str(out)


def copy_dir(src, dst):
    shutil.copytree(src, dst, dirs_exist_ok=True)  # keeps modes
    return str(dst)


def setUpModule():
    global PKI
    tmp = tempfile.TemporaryDirectory()
    unittest.addModuleCleanup(tmp.cleanup)
    PKI = tmp.name
    for name in ("ca", "otherca"):
        self_signed(name)
    self_signed("server", "-addext", "subjectAltName=IP:127.0.0.1")
    for name in GRANTS:
        issue(name, principal(name))


def path(*names):
    return os.path.join(PKI, *names)


def files(name):
    return d.CredentialFiles(*(path(name, f) for f in ("cert.pem", "key.pem", "token")))


def config(port, credential, **kw):
    kw = {"ca_file": path("server.pem"), "backoff": 0.001, **kw}
    return d.Config("https://127.0.0.1:%d" % port, credential, **kw)


def tok(value, cls="username", kind="ok"):
    """A well-formed token. The stub reads value and kind back out of the 'ciphertext'."""
    raw = json.dumps([kind, value]).encode().ljust(40)
    index = base64.urlsafe_b64encode(hashlib.sha256(value.encode()).digest()[:16]).decode().rstrip("=")
    return "tok:%s:v1:%s.%s.%s~" % (cls, index, "D" * 16, base64.urlsafe_b64encode(raw).decode().rstrip("="))


def untok(t):
    ct = t[:-1].rsplit(".", 1)[1]
    return json.loads(base64.urlsafe_b64decode(ct + "=" * (-len(ct) % 4)))


class Stub(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"  # connections stay open, as with the detokenizer
    disable_nagle_algorithm = True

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

    def user(self):
        """The name in the token, if the token is bound to the certificate of this connection."""
        try:
            claims = json.loads(d._unb64(self.headers["Authorization"][7:].split(".")[1]))
            der = self.connection.getpeercert(binary_form=True)
            bound = claims["cnf"]["x5t#S256"] == b64(hashlib.sha256(der).digest())
            return claims["sub"].rsplit(".", 1)[1] if bound else None
        except Exception:
            return None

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
        user = self.user()
        if user is None:
            return self.reply(401, {})
        # The server refuses unknown fields; on_behalf_of must be gone.
        if set(body) - ({"class", "values"} if self.path == "/v1/index" else {"case_id", "query_id", "tokens"}):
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


class TlsServer(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def finish_request(self, request, client_address):
        with self.tls.wrap_socket(request, server_side=True) as s:  # in the connection's own thread
            self.connections.append(s)
            super().finish_request(s, client_address)

    def handle_error(self, *a):
        pass


@contextlib.contextmanager
def serve():
    srv = TlsServer(("127.0.0.1", 0), Stub)
    srv.requests, srv.script, srv.connections = [], [], []
    srv.tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    srv.tls.load_cert_chain(path("server.pem"), path("server.key"))
    srv.tls.verify_mode = ssl.CERT_REQUIRED
    srv.tls.load_verify_locations(path("ca.pem"))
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
        self.task = 1
        self.srv = self.enterContext(serve())
        self.enterContext(mock.patch.object(d.UserCredential, "pauses", ()))
        self.props = {}
        self.cfg = self.config()
        self.with_context(self.props)

    def config(self, who="alice", **kw):
        return config(self.srv.server_port, files(who) if isinstance(who, str) else who, **kw)

    def with_context(self, props):
        tc = None if props is None else types.SimpleNamespace(getLocalProperty=props.get, taskAttemptId=lambda: self.task)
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
        for s in ("tok:", "SECRET", "alice", "BEGIN", *secrets):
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
        self.cfg = self.config("tina")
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
        self.cfg = self.config("nora")
        a = tok("ann")
        self.assertEqual(self.detok([a, a], ["CASE-1"] * 2), [a, a])

    def test_token_without_index(self):
        """Classes such as card_part have tokens with an empty index part."""
        t = "tok:card_part:v1:." + tok("424242", "card_part").split(".", 1)[1]
        self.assertTrue(d.TOKEN_RE.fullmatch(t))
        with mock.patch.dict(GRANTS, alice={"card_part"}):
            self.assertEqual(self.detok([t], ["CASE-1"]), ["424242"])
            self.assertEqual(self.text(["bin %s." % t], ["CASE-1"]), ["bin 424242."])
        self.assertEqual(self.detok([t], ["CASE-1"]), [t])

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
        self.assertEqual(self.srv.requests[0][2], {"class": "username", "values": ["ann"]})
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
    def one(self, cfg=None):
        return self.detok([tok("ann")], ["CASE-1"], cfg)

    def refused(self, pattern, cfg):
        self.fails(pattern, self.one, cfg)
        self.assertEqual(self.srv.requests, [])

    def test_request_names_nobody(self):
        self.props.update({"spark.jobGroup.id": "job-7", "user": "mallory"})
        self.assertEqual(self.one(), ["ann"])
        _, where, body, headers = self.srv.requests[0]
        self.assertEqual((where, set(body), body["query_id"]), ("/v1/reveal", {"case_id", "query_id", "tokens"}, "job-7"))
        self.assertEqual(headers["Authorization"], "Bearer " + pathlib.Path(path("alice", "token")).read_text().strip())
        self.assertNotIn("mallory", json.dumps([body, headers]))

    def test_the_credential_decides(self):
        e = tok("ann@x", "email")
        self.assertEqual(self.detok([e], ["CASE-1"], self.config("alice")), ["ann@x"])
        self.assertEqual(self.detok([e], ["CASE-1"], self.config("tina")), [e])

    def test_session_user_must_own_the_credential(self):
        template = {"session_users": "{name}@example.com"}
        table = {"session_users": {"a.smith@example.com": principal("alice"), "tina@example.com": principal("tina")}}
        for user, how, ok in [("alice@example.com", template, True), ("tina@example.com", template, False),
                              ("alice@other.example.com", template, False), ("alice", template, False),
                              ("Alice@example.com", template, False), (None, template, False), ("", template, False),
                              ("a.smith@example.com", table, True), ("tina@example.com", table, False),
                              ("alice@example.com", table, False), (None, table, False)]:
            with self.subTest(user=user, how=how):
                self.srv.requests.clear()
                self.props["user"] = user
                if ok:
                    self.assertEqual(self.one(self.config(**how)), ["ann"])
                else:
                    self.refused("session user", self.config(**how))
        for bad in ("alice@example.com", "{name}{name}", {}, {"a": "alice"}, {"a": 1}, 7, ""):
            self.fails("session_users must be", self.config, session_users=bad)

    def test_pinned_principal(self):
        self.assertEqual(self.one(self.config(principal=principal("alice"))), ["ann"])
        self.srv.requests.clear()
        self.refused("different user", self.config("tina", principal=principal("alice")))
        self.fails("principal must be", self.config, principal="alice")

    def test_only_a_user_credential(self):
        for sub in ("endpoint.cyber-otel", "endpoint.user", "endpoint.user.", "alice", "endpoint.user.a.b"):
            with self.subTest(sub):
                self.refused("not a user's", self.config(files_of(self, token={"sub": sub})))

    def test_expired(self):
        self.assertEqual(d._not_after(ssl.PEM_cert_to_DER_cert(pathlib.Path(path("server.pem")).read_text())),
                         ssl.cert_time_to_seconds(openssl_enddate(path("server.pem"))))
        for where, kw in (("oldtoken", {"exp": 1}), ("oldcert", {"cert_end": "20210101000000Z"})):
            issue(where, principal("alice"), **kw)
            self.refused("has expired", self.config(where))
        issue("latecert", principal("alice"), cert_end="20700101000000Z")  # GeneralizedTime
        self.assertEqual(self.one(self.config("latecert")), ["ann"])

    def test_token_bound_to_another_certificate(self):
        mixed = d.CredentialFiles(path("alice", "cert.pem"), path("alice", "key.pem"), path("tina", "token"))
        self.refused("not bound", self.config(mixed))
        mixed = d.CredentialFiles(path("alice", "cert.pem"), path("tina", "key.pem"), path("alice", "token"))
        self.refused("do not match", self.config(mixed))

    def test_malformed(self):
        for name, text in (("token", "SECRET"), ("token", "a.b.c"), ("token", "a.W10.c"), ("token", "x\r\nSECRET: y"),
                           ("cert.pem", "SECRET"), ("key.pem", "SECRET"), ("token", "\u00e9SECRET")):
            with self.subTest(name=name, text=text):
                self.refused("user credential: ", self.config(files_of(self, **{name.split(".")[0]: text})))

    def test_file_permissions(self):
        where = copy_dir(path("alice"), pathlib.Path(self.tmp(), "c"))
        cfg = self.config(d.CredentialFiles(*(os.path.join(where, f) for f in ("cert.pem", "key.pem", "token"))))
        for name in ("key.pem", "token"):
            f = pathlib.Path(where, name)
            for mode in (0o644, 0o604, 0o620, 0o640):
                if os.getuid() == 0 and mode == 0o640:
                    continue
                f.chmod(mode)
                self.refused("readable by its owner only", cfg)
            f.chmod(0o400)
            self.assertEqual(self.one(cfg), ["ann"])
            self.srv.requests.clear()
            f.unlink()
            self.refused(r"cannot be read \(FileNotFoundError\)$", cfg)
            os.mkfifo(f)
            self.refused("not a regular file|cannot be read", cfg)
            f.unlink()
            shutil.copy(path("alice", name), f)
        if os.getuid() != 0:  # as mounted from a Kubernetes secret with fsGroup
            real = os.fstat
            with mock.patch.object(os, "fstat", lambda fd: types.SimpleNamespace(st_mode=stat.S_IFREG | mode, st_uid=0, st_size=real(fd).st_size)):
                for mode, ok in ((0o440, True), (0o640, True), (0o444, False), (0o660, False)):
                    if ok:
                        self.assertTrue(d._read_file(path("alice", "token"), "token"))
                    else:
                        self.fails("owner only", d._read_file, path("alice", "token"), "token")

    def tmp(self):
        return self.enterContext(tempfile.TemporaryDirectory())

    def test_renewal_is_picked_up(self):
        where = copy_dir(path("alice"), pathlib.Path(self.tmp(), "c"))
        cfg = self.config(d.CredentialFiles(*(os.path.join(where, f) for f in ("cert.pem", "key.pem", "token"))),
                          principal=principal("alice"))
        renewed = issue("renewed", principal("alice"))

        def batches():
            yield series(tok("a")), series("CASE-1")
            copy_dir(renewed, where)
            yield series(tok("b")), series("CASE-1")
            copy_dir(path("tina"), where)
            yield series(tok("c")), series("CASE-1")

        out = d.detok_batches(batches(), cfg)
        self.assertEqual([next(out).tolist(), next(out).tolist()], [["a"], ["b"]])
        used = [r[3]["Authorization"] for r in self.srv.requests]
        self.assertEqual(used, ["Bearer " + pathlib.Path(p, "token").read_text().strip() for p in (path("alice"), renewed)])
        self.fails("different user", next, out)
        self.assertEqual(len(self.srv.requests), 2)

    def test_half_renewed_is_read_again(self):
        where = copy_dir(path("alice"), pathlib.Path(self.tmp(), "c"))
        renewed = issue("renewed2", principal("alice"))
        shutil.copy(os.path.join(renewed, "cert.pem"), where)
        os.unlink(os.path.join(where, "token"))
        self.enterContext(mock.patch.object(d.UserCredential, "pauses", (0.1, 0.4, 1.0)))
        timer = threading.Timer(0.3, copy_dir, (renewed, where))
        timer.start()
        self.addCleanup(timer.join)
        self.assertEqual(self.one(self.config(
            d.CredentialFiles(*(os.path.join(where, f) for f in ("cert.pem", "key.pem", "token"))))), ["ann"])

    def test_nothing_secret_is_pickled_or_printed(self):
        cred = files("alice")
        cfg = self.config(cred)
        self.one(cfg)
        seen = pickle.dumps(cfg) + repr((cfg, vars(cfg), cred)).encode()
        for name in ("key.pem", "token"):
            text = pathlib.Path(path("alice", name)).read_bytes().split(b"\n")
            self.assertNotIn(max(text, key=len), seen)

    def test_without_memfd(self):
        with mock.patch.object(os, "memfd_create", side_effect=OSError), \
                mock.patch.object(tempfile, "tempdir", self.tmp()):
            self.assertEqual(self.one(), ["ann"])
            self.assertEqual(os.listdir(tempfile.tempdir), [])

    def test_not_in_a_task(self):
        self.with_context(None)
        self.fails("not running inside a Spark task", self.detok, ["no token"], ["CASE-1"])

    def test_driver_token_index(self):
        spark = types.SimpleNamespace(sparkContext=types.SimpleNamespace(getLocalProperty=self.props.get))
        want = tok("ann").split(":")[3].split(".")[0]
        self.assertEqual(d.token_index("username", "ann", self.cfg), want)
        cfg = self.config(session_users="{name}@example.com")
        self.fails("did not report", d.token_index, "username", "ann", cfg, spark)
        self.fails("did not report", d.token_index, "username", "ann", cfg, object())
        self.props["user"] = "alice@example.com"
        self.assertEqual(d.token_index("username", "ann", cfg, spark), want)


def files_of(test, **changed):
    """Alice's credential with parts replaced; token may be a dict of claims."""
    where = pathlib.Path(copy_dir(path("alice"), pathlib.Path(test.enterContext(tempfile.TemporaryDirectory()), "c")))
    for part, text in changed.items():
        if isinstance(text, dict):
            text = bound_token((where / "cert.pem").read_text(), **text)
        write_private(where / {"token": "token", "cert": "cert.pem", "key": "key.pem"}[part], text)
    return d.CredentialFiles(*(str(where / f) for f in ("cert.pem", "key.pem", "token")))


def openssl_enddate(pem):
    out = subprocess.run(["openssl", "x509", "-noout", "-enddate", "-in", pem], capture_output=True, text=True, check=True)
    return out.stdout.strip().split("=")[1]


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
            socket.socket.shutdown(h.connection, socket.SHUT_RDWR)

        def cut(h, body):
            h.send_response(200)
            h.send_header("Content-Length", "1000")
            h.end_headers()
            h.wfile.write(b'{"results"')
            h.close_connection = True

        self.srv.script[:] = [drop, cut]
        self.assertEqual(self.one(), ["ann"])
        self.assertEqual(len(self.srv.requests), 3)

    def test_connection_refused(self):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            cfg = config(s.getsockname()[1], files("alice"))
            self.fails(r"connect failed \(ConnectionRefusedError\) after 3", self.one, cfg)

    def test_read_timeout_is_not_retried(self):
        self.srv.script[:] = [lambda h, b: time.sleep(1)]
        self.fails("request timed out", self.one, self.config(read_timeout=0.2))
        self.assertEqual(len(self.srv.requests), 1)

    def test_slow_drip_hits_the_deadline(self):
        def drip(h, body):
            h.send_response(200)
            h.send_header("Connection", "close")
            h.end_headers()
            with contextlib.suppress(OSError):
                for _ in range(40):
                    h.wfile.write(b" ")
                    time.sleep(0.05)

        self.srv.script[:] = [drip]
        self.fails("response timed out", self.one, self.config(read_timeout=0.3))

    def test_connection_is_reused(self):
        for i in range(3):
            self.assertEqual(self.detok([tok("a%d" % i)], ["CASE-1"]), ["a%d" % i])
            self.task += 1
        self.assertEqual((len(self.srv.requests), len(self.srv.connections)), (3, 1))

    def test_another_user_never_gets_the_connection(self):
        e = tok("ann@x", "email")
        for who, want in (("alice", "ann@x"), ("tina", e), ("alice", "ann@x"), ("nora", e)):
            self.assertEqual(self.detok([e], ["CASE-1"], self.config(who)), [want])
        self.assertEqual(len(self.srv.connections), 4)

    def test_owner_is_checked_on_a_kept_connection(self):
        cfg = self.config(session_users="{name}@example.com")
        self.props["user"] = "alice@example.com"
        self.one(cfg)
        self.props["user"] = "tina@example.com"
        self.fails("does not belong", self.one, cfg)
        self.assertEqual(len(self.srv.requests), 1)

    def test_other_server_or_trust_is_not_reused(self):
        self.one()
        self.fails("not trusted", self.one, self.config(ca_file=path("otherca.pem")))
        with serve() as other:
            self.assertEqual(self.one(config(other.server_port, files("alice"))), ["ann"])
            self.assertEqual(len(other.requests), 1)

    def test_kept_connection_that_went_away(self):
        """Closed while idle, closed on the next request, too old, or made before a fork: a new one, no failed attempt."""
        cfg = self.config(attempts=1)

        def close(h, body):
            h.close_connection = True

        self.one(cfg)
        self.srv.connections[-1].shutdown(socket.SHUT_RDWR)
        time.sleep(0.05)
        self.assertEqual(self.one(cfg), ["ann"])
        self.srv.script[:] = [close]
        self.assertEqual(self.one(cfg), ["ann"])
        n = len(self.srv.connections)
        with mock.patch.object(d, "KEEP_IDLE", 0):
            self.assertEqual(self.one(cfg), ["ann"])
        with mock.patch.object(os, "getpid", lambda: -1):
            self.assertEqual(self.one(cfg), ["ann"])
        self.assertEqual(len(self.srv.connections), n + 2)

    def test_server_may_ask_to_close(self):
        self.srv.script[:] = [lambda h, b: h.reply(200, {"results": [{"value": "ann", "class": "username"}]}, [("Connection", "close")])]
        self.assertEqual([self.one(), self.one()], [["ann"]] * 2)
        self.assertEqual(len(self.srv.connections), 2)

    def test_not_kept_after_a_failure(self):
        self.srv.script[:] = [403]
        self.fails("HTTP 403", self.one)
        self.assertEqual(self.one(), ["ann"])
        self.assertEqual(len(self.srv.connections), 2)

    def test_one_query_id_per_task(self):
        for self.task in (1, 1, 2):
            self.one()
        ids = [r[2]["query_id"] for r in self.srv.requests]
        self.assertEqual((ids[0] == ids[1], ids[1] == ids[2]), (True, False))

    def test_redirect_refused(self):
        where = [("Location", "https://127.0.0.1:%d/elsewhere" % self.srv.server_port)]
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

    def test_unexpected_errors_are_not_quoted(self):
        class Broken(d.UserCredential):
            def read(self):
                raise ValueError("SECRET")

        self.fails(r"user credential: it cannot be read \(ValueError\)$", self.one, self.config(Broken()))

    def test_url_policy(self):
        cred = files("alice")
        for url in ("http://detok.example.com", "http://127.0.0.1", "ftp://127.0.0.1", "https://SECRET:pw@h", "https://h:SECRET",
                    "https://h/?a=SECRET", "127.0.0.1:80", "https://"):
            with self.subTest(url):
                self.fails("URL must", d.Config, url, cred)
        self.assertEqual(d.Config("https://detok.example.com", cred).port, 443)

    def test_config_from_env(self):
        env = {"DETOK_URL": "https://h", "DETOK_CERT_FILE": "/c", "DETOK_KEY_FILE": "/k", "DETOK_TOKEN_FILE": "/t"}
        cfg = d.config_from_env(env)
        self.assertEqual(vars(cfg.credential), {"cert_file": "/c", "key_file": "/k", "token_file": "/t"})
        self.assertIsNone(cfg.session_users)
        self.assertEqual(d.config_from_env(env, "/run/alice").credential.key_file, "/run/alice/key.pem")
        for text, want in (("{name}@example.com", "{name}@example.com"),
                           ('{"a@example.com": "endpoint.user.alice"}', {"a@example.com": "endpoint.user.alice"})):
            self.assertEqual(d.config_from_env(dict(env, DETOK_SESSION_USERS=text)).session_users, want)
        for missing in env:
            self.fails("DETOK_", d.config_from_env, {k: v for k, v in env.items() if k != missing})
        for bad in ("{", "alice@example.com", "[]", "{}"):
            self.fails("session_users must be", d.config_from_env, dict(env, DETOK_SESSION_USERS=bad))


class TlsTest(Base):
    def reveal(self, cfg):
        return self.detok([tok("ann")], ["CASE-1"], cfg)

    def test_untrusted_or_wrong_name(self):
        for kw in ({"ca_file": path("otherca.pem")}, {"ca_file": None}):
            self.fails("certificate is not trusted$", self.reveal, self.config(**kw))
        cfg = d.Config("https://localhost:%d" % self.srv.server_port, files("alice"), ca_file=path("server.pem"))
        self.fails("certificate is not trusted$", self.reveal, cfg)
        self.assertEqual(self.srv.requests, [])
        pem = pathlib.Path(path("server.pem")).read_text()
        self.assertEqual(self.reveal(self.config(ca_file=None, ca_pem=pem)), ["ann"])

    def test_client_certificate_of_another_ca(self):
        issue("foreign", principal("alice"), ca="otherca")
        self.fails("refused the client certificate|connection lost|failed .ConnectionResetError", self.reveal,
                   self.config("foreign"))
        self.assertEqual(self.srv.requests, [])

    def test_no_older_tls(self):
        self.srv.tls.maximum_version = ssl.TLSVersion.TLSv1_2
        self.fails("handshake failed", self.reveal, self.cfg)

    def test_session_keys_are_not_logged(self):
        log = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "keys")
        with mock.patch.dict(os.environ, SSLKEYLOGFILE=log):
            self.assertEqual(self.reveal(self.cfg), ["ann"])
        self.assertFalse(os.path.exists(log))

    def s_server(self, groups):
        """A server that accepts one key exchange group. Returns (port, group used by a handshake)."""
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        p = subprocess.Popen(["openssl", "s_server", "-accept", "127.0.0.1:%d" % port, "-key", path("server.key"), "-cert",
                              path("server.pem"), "-groups", groups, "-tls1_3", "-Verify", "1", "-CAfile", path("ca.pem"),
                              "-verify_return_error", "-quiet"], stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        self.addCleanup(p.wait)
        self.addCleanup(p.terminate)
        for _ in range(100):
            with contextlib.suppress(OSError), socket.create_connection(("127.0.0.1", port), 1):
                break
            time.sleep(0.05)
        return port

    def handshake(self, port, **kw):
        cfg = config(port, files("alice"), **kw)
        ctx = cfg.tls_context()
        cfg.credential.present(ctx)
        with ctx.wrap_socket(socket.create_connection(("127.0.0.1", port)), server_hostname="127.0.0.1") as s:
            return s.version()

    def test_server_with_p384_only(self):
        """The default first key share is X25519, so this also covers the retry the server asks for."""
        self.assertEqual(self.handshake(self.s_server("P-384")), "TLSv1.3")

    @unittest.skipIf(ssl.OPENSSL_VERSION_INFO < (3, 5), "needs OpenSSL 3.5")
    def test_post_quantum_only_server(self):
        port = self.s_server("SecP384r1MLKEM1024")
        if hasattr(ssl.SSLContext, "set_groups"):  # Python 3.15: used without any configuration
            self.assertEqual(self.handshake(port), "TLSv1.3")
            self.assertEqual(self.handshake(port, tls_groups="SecP384r1MLKEM1024"), "TLSv1.3")
            with self.assertRaises(ssl.SSLError):
                self.handshake(port, tls_groups="secp384r1")
            return
        with self.assertRaises(ssl.SSLError):
            self.handshake(port)
        pathlib.Path(path("pq.cnf")).write_text(
            "openssl_conf=a\n[a]\nssl_conf=b\n[b]\nsystem_default=c\n[c]\nGroups=SecP384r1MLKEM1024:secp384r1\n")
        code = ("import sys,socket;sys.path.insert(0,%r);import detok as d\n"
                "c=d.Config('https://127.0.0.1:%d',d.CredentialFiles(*sys.argv[1:]),ca_file=%r)\n"
                "x=c.tls_context();c.credential.present(x)\n"
                "print(x.wrap_socket(socket.create_connection(('127.0.0.1',%d)),server_hostname='127.0.0.1').version())"
                % (str(HERE), port, path("server.pem"), port))
        out = subprocess.run([sys.executable, "-c", code, *vars(files("alice")).values()], capture_output=True, text=True,
                             env=dict(os.environ, OPENSSL_CONF=path("pq.cnf")))
        self.assertEqual(out.stdout.strip(), "TLSv1.3", out.stderr)

    @unittest.skipIf(hasattr(ssl.SSLContext, "set_groups"), "this Python can select groups")
    def test_explicit_groups_are_never_ignored(self):
        self.fails("cannot select TLS groups", self.reveal, self.config(tls_groups="SecP384r1MLKEM1024"))


class DatabricksTest(Base):
    def test_sql_is_current(self):
        subprocess.run([sys.executable, str(HERE.parent / "databricks/build_functions.py"), "--check"], check=True)

    def secrets(self, store):
        """databricks.secrets as documented: get(catalog=, schema=, key=)."""
        mod, reads = types.ModuleType("databricks.secrets"), []

        def get(catalog, schema, key):
            reads.append("%s.%s.%s" % (catalog, schema, key))
            return store[reads[-1]]

        mod.get = get
        self.enterContext(mock.patch.dict(sys.modules, {"databricks": types.ModuleType("databricks"), "databricks.secrets": mod}))
        return reads

    def bundle(self, where):
        return json.dumps({k: pathlib.Path(path(where, f)).read_text()
                           for k, f in (("cert", "cert.pem"), ("key", "key.pem"), ("token", "token"))})

    def test_secret(self):
        name = "endpoint.detok_alice.credential"
        store = {name: self.bundle("alice")}
        reads = self.secrets(store)
        cred = d.DatabricksSecret(name)
        cfg = self.config(cred, session_users="{name}@example.com")
        self.props["user"] = "alice@example.com"
        for _ in range(3):
            self.assertEqual(self.detok([tok("ann")], ["CASE-1"], cfg), ["ann"])
        self.assertEqual(reads, [name])
        self.assertNotIn(b"PRIVATE", pickle.dumps(cfg))
        issue("renewed3", principal("alice"))
        store[name] = self.bundle("renewed3")
        cred._until = 0  # a minute later
        self.detok([tok("ann")], ["CASE-1"], cfg)
        self.assertEqual(self.srv.requests[-1][3]["Authorization"], "Bearer " + json.loads(store[name])["token"].strip())
        self.srv.requests.clear()
        self.props["user"] = "tina@example.com"
        self.fails("session user", self.detok, [tok("ann")], ["CASE-1"], cfg)
        for value in ("SECRET", "{}", '{"cert": 1, "key": 2, "token": 3}'):
            store[name] = value
            cred.forget()
            self.fails("user credential", self.detok, [tok("ann")], ["CASE-1"], cfg)
        store.clear()
        cred.forget()
        self.fails(r"cannot be read \(KeyError\)", self.detok, [tok("ann")], ["CASE-1"], cfg)
        self.assertEqual(self.srv.requests, [])
        self.fails("catalog.schema.name", d.DatabricksSecret, "a.b")

    def test_expired_cache_is_read_again(self):
        issue("expired3", principal("alice"), exp=1)
        store = {"a.b.c": self.bundle("alice")}
        self.secrets(store)
        cred = d.DatabricksSecret("a.b.c")
        cred.pauses = (0,)
        old = json.loads(self.bundle("expired3"))
        cred._cached, cred._until = (old["cert"], old["key"], old["token"]), time.monotonic() + 60
        self.assertEqual(self.detok([tok("ann")], ["CASE-1"], self.config(cred)), ["ann"])

    def test_register_needs_the_name_rule_on_databricks(self):
        with mock.patch.dict(os.environ, DATABRICKS_RUNTIME_VERSION="19.0"), \
                mock.patch.dict(sys.modules, {"pyspark.sql": types.ModuleType("pyspark.sql"),
                                              "pyspark.sql.functions": types.SimpleNamespace(pandas_udf=None)}):
            self.fails("set session_users", d.register, None, self.cfg)

    def test_generated_bodies_run(self):
        """Executes the exact code between the dollar signs with a fake databricks.secrets."""
        sql = (HERE.parent / "databricks/create_functions.sql").read_text()
        bodies = re.findall(r"FUNCTION endpoint\.detok_alice\.(\w+)\(.*?AS \$\$\n(.*?)\$\$;", sql, re.S)
        self.assertEqual([n for n, _ in bodies], ["detok", "detok_text", "token_index"])
        self.assertEqual(sql.count("SECRETS (endpoint.detok_alice.credential)"), 3)
        reads = self.secrets({"endpoint.detok_alice.credential": self.bundle("alice")})
        index = tok("ann").split(":")[3].split(".")[0]
        args = {"detok": ((tok("ann"), "CASE-1"), "ann"), "detok_text": (("<%s>" % tok("ann"), "CASE-1"), "<ann>"),
                "token_index": (("username", "ann"), index)}
        for name, body in bodies:
            with self.subTest(name):
                for absent in ("CredentialFiles", "config_from_env", "on_behalf_of", "os.environ"):
                    self.assertNotIn(absent, body)
                ns = {}
                exec(compile(body, name, "exec"), ns)
                cfg = ns["CONFIG"]
                self.assertEqual((cfg.port, cfg.principal), (443, principal("alice")))
                cfg.host, cfg.port, cfg.ca_file = "127.0.0.1", self.srv.server_port, path("server.pem")  # the stub
                row, want = args[name]
                batch = tuple(series(x) for x in row)
                self.props["user"] = "alice@example.com"
                self.assertEqual([s.tolist() for s in ns["handler"](iter([batch, batch]))], [[want]] * 2)
                self.props["user"] = "tina@example.com"
                with self.assertRaisesRegex(Exception, "session user"):
                    list(ns["handler"](iter([batch])))
        self.assertEqual(len(reads), 3)  # one per function: cached across requests

    def test_generator_settings(self):
        out = os.path.join(self.enterContext(tempfile.TemporaryDirectory()), "f.sql")
        run = [sys.executable, str(HERE.parent / "databricks/build_functions.py"), "--out", out]
        subprocess.run(run + ["--ca-file", path("server.pem"), "--user", "bob", "--databricks-user", "o'b@example.com"], check=True)
        sql = pathlib.Path(out).read_text()
        self.assertIn('"o\'b@example.com": "endpoint.user.bob"', sql)
        self.assertIn("BEGIN CERTIFICATE", sql)
        for bad in (["--ca-file", path("server.key")], ["--user", "Bob"], ["--url", "http://h"], ["--databricks-user", "a$$b"]):
            self.assertNotEqual(subprocess.run(run + bad, capture_output=True).returncode, 0, bad)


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
        cls.events = cls.enterClassContext(tempfile.TemporaryDirectory())
        cls.spark = (SparkSession.builder.master("local[4]").config("spark.ui.enabled", "false")
                     .config("spark.eventLog.enabled", "true").config("spark.eventLog.dir", "file://" + cls.events)
                     .config("spark.eventLog.compress", "false")
                     .config("spark.sql.shuffle.partitions", "4").getOrCreate())
        cls.addClassCleanup(cls.spark.stop)
        cls.rows = [(i, tok("u%d" % (i % 700)) if i % 5 else None, "cmd %s /x" % tok("u%d" % i), "CASE-%d" % (i % 3 + 1))
                    for i in range(3000)]
        cls.spark.createDataFrame(cls.rows, "id int, t string, txt string, c string").repartition(8) \
            .createOrReplaceTempView("ev")

    def setUp(self):
        self.srv.requests.clear()
        self.login("alice")

    def login(self, who):
        cred = files(who) if who in GRANTS else d.CredentialFiles(*(os.path.join(who, f) for f in ("cert.pem", "key.pem", "token")))
        d.register(self.spark, config(self.srv.server_port, cred))

    def test_values_by_row(self):
        got = self.spark.sql("SELECT id, detok(t, c) t, detok_text(txt, c) x FROM ev").collect()
        self.assertEqual(len(got), 3000)
        for r in got:
            self.assertEqual(r.t, "u%d" % (r.id % 700) if r.id % 5 else None)
            self.assertEqual(r.x, "cmd u%d /x" % r.id)
        self.assertFalse(any("on_behalf_of" in r[2] for r in self.srv.requests))

    def test_columns_share_one_python_worker(self):
        q = self.spark.sql("SELECT detok(t, c) a, detok(concat(t, ''), c) b, detok_text(txt, c) x FROM ev")
        plan = self.spark._jvm.PythonSQLUtils.explainString(q._jdf.queryExecution(), "simple")
        self.assertEqual(plan.count("ArrowEvalPython"), 1, plan)

    def test_reveal_columns(self):
        rows = [(i, tok("u%d" % (i % 7)) if i % 5 else None, tok("p%d" % i), tok("e%d@x" % (i % 3), "email")) for i in range(400)]
        part = "tok:email:v1:." + tok("part", "email").split(".", 1)[1]  # no index, in a column that has one
        rows = [(i, u, u and u.split(":")[3].split(".")[0], p, e, e.split(":")[3].split(".")[0]) for i, u, p, e in rows]
        df = self.spark.createDataFrame(rows, "id int, u_tok string, u_idx string, p_tok string, e_tok string, e_idx string").repartition(4)
        mixed = d.reveal_columns(df.selectExpr("id", "if(id = 3, '%s', e_tok) e_tok" % part, "if(id = 3, null, e_idx) e_idx"), ["e"], "CASE-1")
        self.assertEqual({r.id: r.e for r in mixed.collect()}, {i: "part" if i == 3 else "e%d@x" % (i % 3) for i in range(400)})
        self.srv.requests.clear()
        got = d.reveal_columns(df, ["u", "p", "e"], "CASE-1")
        self.assertEqual(got.columns, df.columns + ["p", "u", "e"])
        got = got.collect()
        self.assertEqual(len(got), 400)
        for r in got:
            self.assertEqual((r.u, r.p, r.e), ("u%d" % (r.id % 7) if r.id % 5 else None, "p%d" % r.id, "e%d@x" % (r.id % 3)))
        sent = [t for q in self.srv.requests for t in q[2]["tokens"]]
        self.assertEqual(len(sent), 7 + 400 + 3)
        self.login("tina")  # may not reveal emails: every row keeps its own token
        self.assertTrue(all(r.e == r.e_tok and r.p == "p%d" % r.id for r in d.reveal_columns(df, ["e", "p"], "CASE-1").collect()))
        for names, case in ((["u"], "x"), (["u"], None), (["id"], "CASE-1")):
            with self.assertRaises(d.DetokError):
                d.reveal_columns(df, names, case)

    def test_a_query_keeps_the_user_it_was_built_with(self):
        text = "SELECT id, t, detok(t, c) v FROM ev WHERE t IS NOT NULL"
        alice = self.spark.sql(text)
        self.login("nora")
        self.assertTrue(all(r.v == r.t for r in self.spark.sql(text).collect()))
        self.assertTrue(all(r.v == "u%d" % (r.id % 700) for r in alice.collect()))

    def test_renewed_and_replaced_during_a_session(self):
        where = copy_dir(path("alice"), pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()), "c"))
        self.login(where)
        q = self.spark.sql("SELECT detok(t, c) v FROM ev WHERE id = 1")
        self.assertEqual(q.collect()[0].v, "u1")
        copy_dir(issue("renewed4", principal("alice")), where)
        self.assertEqual(q.collect()[0].v, "u1")
        self.assertEqual(len({r[3]["Authorization"] for r in self.srv.requests}), 2)
        copy_dir(path("tina"), where)
        with self.assertRaisesRegex(Exception, "different user"):
            q.collect()
        os.chmod(os.path.join(where, "key.pem"), 0o644)
        with self.assertRaisesRegex(Exception, "readable by its owner only"):  # a new query: Spark keeps q's failure
            self.spark.sql("SELECT detok(t, c) v FROM ev WHERE id = 2").collect()

    def test_session_user(self):
        sc = self.spark.sparkContext
        self.addCleanup(sc.setLocalProperty, "user", None)
        d.register(self.spark, config(self.srv.server_port, files("alice"), session_users="{name}@example.com"))
        for user, error in (("tina@example.com", "does not belong"), (None, "did not report")):
            sc.setLocalProperty("user", user)
            with self.assertRaisesRegex(Exception, error):
                self.spark.sql("SELECT detok(t, c) FROM ev").collect()
        self.assertEqual(self.srv.requests, [])
        sc.setLocalProperty("user", "alice@example.com")
        self.assertEqual(self.spark.sql("SELECT detok(t, c) v FROM ev WHERE id = 1").collect()[0].v, "u1")

    def test_register_fails_early(self):
        with self.assertRaisesRegex(d.DetokError, "FileNotFoundError"):
            self.login("/nowhere")

    def test_tampered_fails_without_leaking(self):
        bad = tok("SECRETVALUE", kind="tampered")
        with self.assertRaisesRegex(Exception, "tampered x1") as cm:
            self.spark.createDataFrame([(bad,)], "t string").selectExpr("detok(t, 'CASE-1')").collect()
        self.assertNotIn(bad, str(cm.exception))
        self.assertNotIn("SECRETVALUE", str(cm.exception))

    def test_index(self):
        idx = d.token_index("username", "u1", config(self.srv.server_port, files("alice")))
        self.assertEqual(self.spark.sql("SELECT token_index('username', 'u1') i").collect()[0].i, idx)
        n = self.spark.sql("SELECT * FROM ev WHERE split_part(split_part(t, ':', 4), '.', 1) = '%s'" % idx).count()
        self.assertEqual(n, sum(1 for r in self.rows if r[1] == tok("u1")))

    def test_credential_in_no_plan_or_event_log(self):
        q = self.spark.sql("SELECT detok(t, c) v FROM ev")
        q.collect()
        plan = self.spark._jvm.PythonSQLUtils.explainString(q._jdf.queryExecution(), "extended")
        conf = json.dumps(self.spark.sparkContext.getConf().getAll())
        with self.assertRaises(Exception) as cm:
            self.srv.script[:] = [401] * 8
            q.collect()
        self.srv.script.clear()
        time.sleep(1)  # the event log is written in the background
        logs = "".join(p.read_text(errors="replace") for p in pathlib.Path(self.events).rglob("*") if p.is_file())
        self.assertIn("detok(t", plan)
        self.assertIn("SparkListenerSQLExecutionStart", logs)
        self.assertIn("HTTP 401", str(cm.exception))
        parts = [pathlib.Path(path("alice", "token")).read_text().strip()]
        parts += parts[0].split(".")[1:]
        parts += [x for x in pathlib.Path(path("alice", "key.pem")).read_text().split("\n") if x and "-----" not in x]
        for where, text in (("plan", plan), ("conf", conf), ("log", logs), ("error", str(cm.exception))):
            for part in parts:
                self.assertFalse(part in text, "credential text in " + where)


if __name__ == "__main__":
    unittest.main()
