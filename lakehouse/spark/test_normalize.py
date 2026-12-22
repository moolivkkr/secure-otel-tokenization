"""Run: python3 -m unittest discover -s lakehouse/spark -p 'test_normalize.py'"""
import copy
import datetime as dt
import decimal
import gzip
import json
import os
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import normalize as n  # noqa: E402

FIXTURE = os.path.join(HERE, "testdata", "fixture.yaml")
IDX = "abcdefghijklmnopqrstuv"


def token(cls="username", idx=IDX, dek="D" * 16, ct="C" * 40):
    return f"tok:{cls}:v1:{idx}.{dek}.{ct}~"


def av(v):
    if isinstance(v, bool):
        return {"boolValue": v}
    if isinstance(v, int):
        return {"intValue": str(v)}
    if isinstance(v, float):
        return {"doubleValue": v}
    if isinstance(v, dict):
        return {"kvlistValue": {"values": [{"key": k, "value": av(x)} for k, x in v.items()]}}
    if isinstance(v, list):
        return {"arrayValue": {"values": [av(x) for x in v]}}
    return {} if v is None else {"stringValue": v}


def otlp(*records, source="app_json"):
    return {"resourceLogs": [{
        "resource": {"attributes": [{"key": "source", "value": av(source)}]},
        "scopeLogs": [{"scope": {}, "logRecords": list(records)}]}]}


def rec(body, attrs=None, time="1796119200000000000", observed="1796119999000000000"):
    return {"timeUnixNano": time, "observedTimeUnixNano": observed, "body": av(body),
            "attributes": [{"key": k, "value": av(v)} for k, v in (attrs or {}).items()]}


def raw_spec():
    with open(FIXTURE) as f:
        return n.yaml.safe_load(f)


class Load(unittest.TestCase):
    def test_fixture(self):
        t = n.load_dataset(FIXTURE).tables["logons"]
        names = [c for c, _, _ in t.schema]
        self.assertEqual(names[:4], ["event_uid", "event_time", "event_id", "activity_id"])
        self.assertIn("user_name_tok", names)
        self.assertNotIn("user_name", names)
        self.assertEqual(t.index_columns, ["user_name_idx", "user_sid_idx", "email_idx"])
        self.assertEqual(t.sort, ["event_time ASC", "user_name_idx ASC"])

    def test_wrong_files_fail_at_load(self):
        logons = lambda s: s["tables"]["logons"]                      # noqa: E731
        route = lambda s: logons(s)["routes"][0]                      # noqa: E731
        cases = {
            "unknown fn": lambda s: route(s)["map"].update(process_id={"path": "body.x", "fn": "hexint"}),
            "unknown type": lambda s: logons(s)["columns"][0].update(type="datetime"),
            "is not in `sources`": lambda s: route(s).update(source="nope"),
            "unknown column": lambda s: route(s)["map"].update(nope="body.x"),
            "is set twice": lambda s: route(s)["const"].update(event_id=1),
            "must start with": lambda s: route(s)["map"].update(event_id="event_id"),
            "malformed path": lambda s: route(s)["map"].update(event_id="body..x"),
            "unknown keys": lambda s: route(s).update(filter={}),
            "missing": lambda s: route(s).pop("map"),
            "not in `classes`": lambda s: logons(s)["columns"][4].update({"class": "card"}),
            "bad partition": lambda s: logons(s).update(partition=["days(event_time"]),
            "not a time column": lambda s: logons(s).update(partition=["days(event_id)"]),
            "duplicate or reserved": lambda s: logons(s)["columns"].append({"name": "source", "type": "string"}),
            "a value or a list": lambda s: route(s).update(when={"body.x": {"gt": 1}}),
            "is not a whole number": lambda s: route(s)["const"].update(class_uid="3002.5"),
            "routes must be a list": lambda s: logons(s).update(routes={}),
        }
        for message, change in cases.items():
            with self.subTest(message):
                s = copy.deepcopy(raw_spec())
                change(s)
                with self.assertRaises(n.DatasetError) as e:
                    n.Dataset(s)
                self.assertIn(message, str(e.exception))

    def test_duplicate_yaml_key(self):
        with self.assertRaises(n.DatasetError):
            n.yaml.load("a: 1\na: 2\n", Loader=n._Loader)


class Types(unittest.TestCase):
    def test_types(self):
        utc = dt.timezone.utc
        ok = [
            ("string", 4624.0, "4624"), ("string", True, "true"), ("string", {"a": 1}, '{"a":1}'),
            ("int", "12", 12), ("int", 12.0, 12), ("bigint", 2**62, 2**62), ("double", "1.5", 1.5),
            ("boolean", "True", True), ("boolean", 0, False), ("date", "2020-02-29", dt.date(2020, 2, 29)),
            ("decimal(12,2)", "1234.50", decimal.Decimal("1234.50")), ("decimal(12,2)", 12.34, decimal.Decimal("12.34")),
            ("decimal(3,2)", "0", decimal.Decimal("0.00")),
            ("array<string>", ["a", 1.0], ["a", "1"]), ("array<string>", "a", ["a"]),
            ("map<string,string>", {"a": 1, "b": {"c": 2}}, {"a": "1", "b": '{"c":2}'}),
            ("timestamp", "2026-12-01T10:00:00.1234567Z", dt.datetime(2026, 12, 1, 10, 0, 0, 123456, utc)),
            ("timestamp", "2026-12-01 10:00:00", dt.datetime(2026, 12, 1, 10, tzinfo=utc)),
            ("timestamp", "2026-12-01T10:00:00+0530", dt.datetime(2026, 12, 1, 4, 30, tzinfo=utc)),
            ("timestamp", "2016-12-31T23:59:60Z", dt.datetime(2017, 1, 1, tzinfo=utc)),
        ]
        for typ, v, want in ok:
            with self.subTest(typ=typ, v=v):
                self.assertEqual(n.coerce(v, typ), want)
        bad = [("int", 2**31), ("int", "1.5"), ("int", "0x1f"), ("int", True), ("bigint", 2**63), ("double", "x"),
               ("boolean", "maybe"), ("timestamp", "yesterday"), ("timestamp", "2026-13-01T00:00:00Z"),
               ("timestamp", 1796119200), ("decimal(12,2)", "1.005"), ("decimal(4,2)", "100.00"),
               ("map<string,string>", "x"), ("double", float("nan"))]
        for typ, v in bad:
            with self.subTest(typ=typ, bad=v), self.assertRaises(n.BadValue):
                n.coerce(v, typ)

    def test_functions(self):
        f, sha = n.FUNCTIONS, "A" * 64
        at = dt.datetime(2026, 12, 1, 10, tzinfo=dt.timezone.utc)
        secs = int(at.timestamp())
        self.assertEqual(secs, 1796119200)
        for name, v, want in [
            ("hex_int", "0x1f4", 500), ("hex_int", "500", 500), ("lower", "ABC", "abc"), ("upper", "abc", "ABC"),
            ("basename", "C:\\Windows\\cmd.exe", "cmd.exe"), ("basename", "/usr/bin/ssh", "ssh"),
            ("epoch_s", str(secs), at), ("epoch_ms", secs * 1000, at), ("epoch_ns", str(secs * 10**9), at), ("epoch_s", float(secs), at),
            ("hash_sha256", f"SHA1={'b' * 40},SHA256={sha}", "a" * 64), ("hash_sha1", f"SHA1={'b' * 40},SHA256={sha}", "b" * 40),
            ("hash_md5", f"SHA256={sha}", None), ("bool_yes", "%%1842", True), ("bool_yes", "Yes", True), ("bool_yes", "%%1843", False),
            ("json", {"a": [1]}, '{"a":[1]}'), ("windows_msg", "\r\nFirst.\r\n\r\nSubject:", "First."),
            ("split_lines", "A\r\n\t\t\tB\r\n", ["A", "B"]),
        ]:
            with self.subTest(name=name, v=v):
                self.assertEqual(f[name](v), want)
        self.assertEqual(f["upper"]("user " + token() + " x"), "USER " + token() + " X")
        for name, v in [("hex_int", "1f4"), ("bool_yes", "perhaps"), ("epoch_s", "x"), ("lower", {"a": 1})]:
            with self.subTest(bad=name), self.assertRaises(n.BadValue):
                f[name](v)


class Otlp(unittest.TestCase):
    def test_all_value_kinds(self):
        v = {"kvlistValue": {"values": [
            {"key": "s", "value": {"stringValue": ""}}, {"key": "i", "value": {"intValue": "9223372036854775807"}},
            {"key": "n", "value": {"intValue": 7}}, {"key": "d", "value": {"doubleValue": 1.5}},
            {"key": "inf", "value": {"doubleValue": "Infinity"}}, {"key": "b", "value": {"boolValue": False}},
            {"key": "y", "value": {"bytesValue": "aGk="}}, {"key": "a", "value": {"arrayValue": {"values": [{"intValue": "1"}, {}]}}},
            {"key": "e", "value": {"arrayValue": {}}}, {"key": "k", "value": {"kvlistValue": {}}}, {"key": "z"}]}}
        self.assertEqual(n.any_value(v), {"s": "", "i": 2**63 - 1, "n": 7, "d": 1.5, "inf": float("inf"), "b": False,
                                          "y": "aGk=", "a": [1, None], "e": [], "k": {}, "z": None})
        for bad in [{"intValue": "x"}, {"stringValue": 1}, {"nope": 1}, {"stringValue": "a", "intValue": "1"}, "x", {"bytesValue": "%"}]:
            with self.subTest(bad), self.assertRaises(n.BadValue):
                n.any_value(bad)

    def test_longest_key_first(self):
        r = {"attributes": {"log.file.name": "a", "log": {"file": {"name": "b"}, "only": "c"}, "log.x": {"q": None}}, "body": "raw"}
        find = lambda p: n.Path(p, "t").find(r)[0]                    # noqa: E731
        self.assertEqual(find("attributes.log.file.name"), "a")
        self.assertEqual(find("attributes.log.only"), "c")
        self.assertIsNone(find("attributes.log.x.q"))
        self.assertIsNone(find("attributes.none"))
        self.assertEqual(find("body"), "raw")
        self.assertIsNone(find("body.x"))


class Rows(unittest.TestCase):
    def setUp(self):
        self.n = n.Normalizer(n.load_dataset(FIXTURE))

    def rows(self, *records, source="app_json"):
        return list(self.n.payload(otlp(*records, source=source)))

    def test_mapping_split_and_unmapped(self):
        t = token()
        (table, row), = self.rows(rec({
            "ts": "2026-12-01T10:00:00Z", "event_id": 4624.0, "message": "Hi.\nrest", "mail": "-",
            "data": {"TargetUserName": t, "TargetUserSid": "S-1-5-18", "ProcessId": "0x1f4", "Hashes": "MD5=zz"},
            "extra": {"a": {"b": 1}, "list": [1, 2]}, "empty": "", "score": 1}, {"log.file.name": "app.jsonl"}))
        self.assertEqual(table, "logons")
        self.assertEqual((row["user_name_tok"], row["user_name_idx"]), (t, IDX))
        self.assertEqual((row["user_sid_tok"], row["user_sid_idx"]), ("S-1-5-18", None))
        self.assertEqual((row["email_tok"], row["email_idx"]), (None, None))
        self.assertEqual((row["event_id"], row["class_uid"], row["activity_id"], row["process_id"]), (4624, 3002, 1, 500))
        self.assertEqual(row["unmapped"], {"body.extra.a.b": "1", "body.extra.list": "[1,2]", "body.data.Hashes": "MD5=zz",
                                           "attributes.log.file.name": "app.jsonl"})
        self.assertEqual(row["source"], "app_json")
        self.assertEqual({k for k in row} | {"ingest_time"}, {c for c, _, _ in self.n.ds.tables["logons"].schema})

    def test_lookup_default_keeps_raw_value(self):
        (_, row), = self.rows(rec({"event_id": 4625}))
        self.assertEqual(row["activity_id"], 99)
        self.assertNotIn("body.event_id", row["unmapped"])            # mapped to event_id
        self.assertEqual(row["event_time"], dt.datetime(2026, 12, 1, 10, tzinfo=dt.timezone.utc))  # 2nd path

    def test_bad_records_are_kept_with_a_reason(self):
        for body, source, reason in [
            ({"event_id": 1}, "app_json", "no_route"), ("raw text", "app_json", "no_route"),
            ({"event_id": 4624}, "ghost", "unknown_source"), ({"event_id": 4624}, None, "unknown_source"),
            ({"event_id": 4624, "data": {"ProcessId": "hello"}}, "app_json",
             "bad_value: logons.process_id from body.data.ProcessId: not a hexadecimal number"),
        ]:
            with self.subTest(reason):
                (table, row), = self.rows(rec(body), source=source)
                self.assertEqual((table, row["reason"]), ("unmapped_events", reason))
                self.assertEqual(json.loads(row["record"])["body"], body)
                self.assertEqual(set(row) | {"ingest_time"}, {c for c, _, _ in n.UNMAPPED_COLUMNS})

    def test_record_that_fills_no_column(self):
        (table, row), = self.rows(rec("does not parse"), source="auth_syslog")
        self.assertEqual((table, row["reason"]), ("unmapped_events", "no_fields: ssh"))

    def test_one_broken_record_does_not_take_its_neighbours(self):
        broken = {"body": {"intValue": "abc"}}
        got = self.rows(rec({"event_id": 4624}), broken, rec({"event_id": 4625}))
        self.assertEqual([t for t, _ in got], ["logons", "unmapped_events", "logons"])
        self.assertEqual(got[1][1]["reason"], "decode_error: malformed OTLP intValue")

    def test_objects(self):
        good = json.dumps(otlp(rec({"event_id": 4624}))).encode()
        obj = lambda b: list(self.n.object("s3a://b/k", b))           # noqa: E731
        self.assertEqual(obj(good), obj(gzip.compress(good)))
        self.assertEqual(len(obj(good + b"\n" + good)), 2)
        self.assertEqual(len(obj(gzip.compress(good + b"\n") + gzip.compress(good))), 2)
        for bad, why in [(gzip.compress(good)[:-12], "truncated gzip"), (b"{", "JSONDecodeError"), (b"", "empty object"),
                         (b'{"resourceSpans":[]}', "not an OTLP logs payload"), (b"\x1f\x8bjunk", "error")]:
            with self.subTest(why):
                (table, row), = obj(bad)
                self.assertEqual((table, row["reason"]), ("unmapped_events", "bad_object: " + why))
                self.assertEqual(json.loads(row["record"])["object"], "s3a://b/k")

    def test_uid(self):
        def uid(user, observed="1", offset=0, source="app_json"):
            return self.rows(rec({"event_id": 4624, "data": {"TargetUserName": user}}, {"log.file.record_offset": offset},
                                 observed=observed), source=source)[0][1]["event_uid"]
        base = uid(token())
        self.assertEqual(base, uid(token(dek="E" * 16, ct="F" * 44), observed="999"))  # same line collected again
        self.assertNotEqual(base, uid(token(idx="z" * 22)))
        self.assertNotEqual(base, uid(token(), offset=10))                             # same text, another line
        self.assertNotEqual(base, uid(token(), source="ghost"))
        # No index: the position in the file decides; without one the value is unknown, keep both.
        a, b = token(idx=""), token(idx="", dek="E" * 16, ct="F" * 44)
        self.assertEqual(uid(a), uid(b))
        self.assertNotEqual(uid(a), uid(b, offset=10))
        self.assertNotEqual(uid(a, offset=None), uid(b, offset=None))
        self.assertEqual(uid(token(), offset=None), uid(token(ct="F" * 44), offset=None))

    def test_no_index_class(self):
        spec = raw_spec()
        spec["no_index_classes"] = ["username"]
        with self.assertRaisesRegex(n.DatasetError, "cannot be a partition or sort column"):   # the fixture sorts by it
            n.Dataset(spec)
        for t in spec["tables"].values():
            t["sort"] = [c for c in t.get("sort", []) if "user_name" not in c]
            t["partition"] = [c for c in t.get("partition", []) if "user_name" not in c]
        ds = n.Dataset(spec)
        t = ds.tables["logons"]
        self.assertEqual(t.index_columns, ["user_sid_idx", "email_idx"])
        self.assertIn("user_name_tok", [c for c, _, _ in t.schema])
        self.assertNotIn("user_name_idx", [c for c, _, _ in t.schema])
        for tok in (token(idx=""), token()):                          # an index that arrives anyway is not stored
            rows = list(n.Normalizer(ds).payload(otlp(rec({"event_id": 4624, "data": {"TargetUserName": tok}}))))
            self.assertEqual(rows[0][1]["user_name_tok"], tok)
            self.assertNotIn("user_name_idx", rows[0][1])
        spec["no_index_classes"] = ["nope"]
        with self.assertRaisesRegex(n.DatasetError, "not in `classes`"):
            n.Dataset(spec)

    def test_row_json(self):
        got = json.loads(n.row_json({"t": dt.datetime(2026, 1, 2, tzinfo=dt.timezone.utc), "d": dt.date(2026, 1, 2),
                                     "m": decimal.Decimal("1E+3"), "s": "é\ud800"}))
        self.assertEqual((got["t"], got["d"], got["m"]), ("2026-01-02T00:00:00.000000Z", "2026-01-02", "1000"))


if __name__ == "__main__":
    unittest.main()
