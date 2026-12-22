#!/usr/bin/env python3
"""Check payments.yaml against the generated samples. Run: /usr/bin/python3 check.py [--rows N]

Needs PyYAML (the macOS /usr/bin/python3 has it). It re-implements, in Python, the parts of the
contract the dataset relies on: the stanza operators used here, field_rules plus the embedded rule
packs, and the route mapping. It proves the data and rules agree with the contract, not that the Go
processor or ingest.py implement it.
"""
import argparse
import copy
import csv
import datetime as dt
import decimal
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(HERE, "..", ".."))
PACKS = os.path.normpath(os.path.join(ROOT, "..", "internal", "patternengine", "rulepacks"))
TOKEN = re.compile(r"tok:[a-z_]+:[0-9a-f]{16}\.[0-9a-f]+~")
FAILS = []


def check(ok, what):
    if not ok:
        FAILS.append(what)


# --- validators (internal/patternengine/validators.go) ---

def luhn(s):
    d = [int(c) for c in s if c.isdigit()]
    return sum(sum(divmod(x * 2, 10)) if i % 2 else x for i, x in enumerate(reversed(d))) % 10 == 0


def is_card(s):
    d = "".join(c for c in s if c.isdigit())
    if not 13 <= len(d) <= 19 or not luhn(d):
        return False
    p2, p4 = int(d[:2]), int(d[:4])
    if d[0] == "4":
        return True
    if 51 <= p2 <= 55 or 2221 <= p4 <= 2720:
        return len(d) == 16
    if p2 in (34, 37):
        return len(d) == 15
    return p4 == 6011 or p2 == 65 or 6440 <= p4 <= 6499 or 3528 <= p4 <= 3589 or p2 in (36, 38, 39, 62) or 3000 <= p4 <= 3059


def is_iban(s):
    s = s.replace(" ", "")
    return 15 <= len(s) <= 34 and s.isalnum() and s == s.upper() and int("".join(str(int(c, 36)) for c in s[4:] + s[:4])) % 97 == 1


# --- records ---

def split_path(p):
    """body.a["x.y"] -> [body, a, x.y]"""
    return [a or b for a, b in re.findall(r'\["([^"]+)"\]|([^.\[\]]+)', p)]


class Missing(Exception):
    pass


class Entry:
    def __init__(self, line):
        self.d = {"body": line, "attributes": {"log.file.name": "sample"}, "resource": {}}
        self.time = None

    def get(self, p):
        cur = self.d
        for k in split_path(p):
            if not isinstance(cur, dict) or k not in cur:
                raise Missing(p)
            cur = cur[k]
        return cur

    def set(self, p, v):
        ks = split_path(p)
        if isinstance(v, dict):  # maps merge, as in stanza
            cur = self.d
            for k in ks:
                if not isinstance(cur.get(k), dict):
                    cur[k] = {}
                cur = cur[k]
            cur.update(v)
            return
        cur = self.d
        for k in ks[:-1]:
            cur = cur.setdefault(k, {})
        cur[ks[-1]] = v

    def pop(self, p):
        v = self.get(p)
        ks = split_path(p)
        cur = self.d
        for k in ks[:-1]:
            cur = cur[k]
        del cur[ks[-1]]
        return v


def cond(expr, e):
    b = e.d["body"]
    for term in expr.split(" and "):
        m = re.fullmatch(r'type\(body\) == "(string|map)"', term)
        if m:
            ok = isinstance(b, str if m.group(1) == "string" else dict)
        elif re.fullmatch(r'"\w+" in body', term):
            ok = term.split('"')[1] in b
        else:
            m = re.fullmatch(r'(body(?:\.\w+)?) startsWith "([^"]+)"', term)
            if not m:
                raise SystemExit("check.py cannot evaluate: " + expr)
            ok = e.get(m.group(1)).startswith(m.group(2))
        if not ok:
            return False
    return True


def key_values(s):
    """parseutils.SplitString + ParseKeyValuePairs."""
    pairs, cur, quote = [], "", None
    for c in s:
        if quote is None and c == " ":
            if cur:
                pairs.append(cur)
            cur = ""
        elif quote is None and c in "\"'":
            quote = c
        elif c == quote:
            quote = None
        else:
            cur += c
    if quote:
        raise ValueError("unclosed quote")
    if cur:
        pairs.append(cur)
    return dict((k.strip(), v.strip()) for k, v in (p.split("=", 1) for p in pairs))


def run_operators(ops, line):
    e = Entry(line)
    for op in ops:
        t = op["type"]
        try:
            if "if" in op and not cond(op["if"], e):
                continue
            src = op.get("parse_from")
            if t == "json_parser":
                v = json.loads(e.get(src))
                assert isinstance(v, dict)
                e.set(op["parse_to"], v)
            elif t == "regex_parser":
                m = re.match(op["regex"], e.get(src), re.A)
                if not m:
                    raise ValueError("no match")
                e.set(op["parse_to"], m.groupdict())
            elif t == "key_value_parser":
                e.set(op["parse_to"], key_values(e.get(src)))
            elif t == "csv_parser":
                row = next(csv.reader([e.get(src)], delimiter=op["delimiter"]))
                head = op["header"].split(op["delimiter"])
                if len(row) != len(head):
                    raise ValueError("wrong number of fields")
                e.set(op["parse_to"], dict(zip(head, row)))
            elif t == "add":
                e.set(op["field"], op["value"])
            elif t == "move":
                e.set(op["to"], e.pop(op["from"]))
            elif t == "remove":
                e.pop(op["field"])
            elif t == "time_parser":
                e.time = dt.datetime.strptime(e.get(src), "%Y-%m-%dT%H:%M:%S.%fZ").isoformat() + "Z"
            elif t in ("severity_parser", "trace_parser"):
                pass  # sets record fields no route reads
            else:
                raise SystemExit("check.py does not know operator " + t)
        except (Missing, ValueError, StopIteration):
            check(op.get("on_error") == "send_quiet", "operator %s can fail and is not send_quiet" % t)
    return e


# --- tokenize ---

def normalize(cls, v):
    if cls in ("card", "phone", "ssn"):
        return re.sub(r"[^0-9]", "", v)
    if cls == "iban":
        return re.sub(r"\s", "", v).upper()
    if cls == "email":
        return v.lower()
    if cls == "person_name":
        return " ".join(v.lower().split())
    return v


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def token(cls, v):
    return "tok:%s:%s.%s~" % (cls, h(cls + normalize(cls, v))[:16], h(v)[:12])


def token_idx(v):
    return v.split(":")[2].split(".")[0]


class Rules:
    def __init__(self, field_rules, classes):
        self.keys = [r for r in field_rules if "keys" in r]
        self.patterns = [r for r in field_rules if "pattern" in r]
        self.hits = {}
        ids = set()
        for r in field_rules:
            check(r["id"] not in ids, "duplicate field rule " + r["id"])
            ids.add(r["id"])
            check(("keys" in r) != ("pattern" in r), r["id"] + ": exactly one of keys, pattern")
            check(r.get("action") == "mask" or r.get("class") in classes, r["id"] + ": class not declared")
            for f in ("pattern", "only", "except_pattern"):
                if f in r:
                    check(not re.search(r"\(\?[=!<]|\\[1-9]", r[f]), r["id"] + ": not RE2")
                    r["_" + f] = re.compile(r[f], re.A)
            if "pattern" in r:
                check(r["_pattern"].groups == 1, r["id"] + ": needs one capture group")
        self.packs = []
        for f in ("pii.yaml", "credentials.yaml"):
            with open(os.path.join(PACKS, f)) as fh:
                for r in yaml.safe_load(fh)["rules"]:
                    val = {"card": is_card, "iban": is_iban}.get(r.get("validator"), lambda s: True)
                    self.packs.append((re.compile(r["regex"], re.A), val, r))

    def value(self, r, v):
        self.hits[r["id"]] = self.hits.get(r["id"], 0) + 1
        return "[REDACTED:%s]" % r["id"] if r.get("action") == "mask" else token(r["class"], v)

    def outside(self, s, rx, fn, group=0):
        """Rewrite matches of rx that do not overlap a token."""
        prot = [m.span() for m in TOKEN.finditer(s)]
        out, pos = "", 0
        for m in rx.finditer(s):
            a, b = m.span(group)
            if a < pos or any(a < q and p < b for p, q in prot):
                continue
            new = fn(m.group(group))
            if new is not None:
                out, pos = out + s[pos:a] + new, b
        return out + s[pos:]

    def leaves(self, node, path=""):
        for k in (node if isinstance(node, dict) else range(len(node))):
            v = node[k]
            p = path + "." + str(k) if isinstance(node, dict) else path
            if isinstance(v, (dict, list)):
                yield from self.leaves(v, p)
            else:
                yield node, k, p, v

    def apply(self, rec):
        found = []
        for node, k, p, v in list(self.leaves(rec)):
            if v is None or isinstance(v, bool) or v in ("", "-"):
                continue
            for r in self.keys:
                if any(p.lower().endswith("." + key.lower()) for key in r["keys"]):
                    s = str(v)
                    if TOKEN.fullmatch(s) or ("_only" in r and not r["_only"].search(s)) or ("_except_pattern" in r and r["_except_pattern"].search(s)):
                        continue
                    node[k] = self.value(r, s)
                    if r.get("replace_elsewhere"):
                        found.append((r, s))
                    break
        for node, k, p, v in list(self.leaves(rec)):
            if v is None or isinstance(v, (bool, float)):
                continue
            s = str(v)
            for rx, val, r in self.packs:
                g = "secret" if "secret" in rx.groupindex else 0
                s = self.outside(s, rx, lambda m, r=r, val=val: (token(r["class"], m) if r.get("action") == "tokenize" else "[REDACTED:%s]" % r["id"]) if val(m) else None, g)
            for r in self.patterns:
                s = self.outside(s, r["_pattern"], lambda m, r=r: self.value(r, m), 1)
            for r, val in found:
                if len(val) >= 3:
                    s = self.outside(s, re.compile(r"(?<!\w)" + re.escape(val) + r"(?!\w)", re.I), lambda m, r=r: token(r["class"], m))
            if s != str(v):
                node[k] = s
        return rec


# --- routes ---

def resolve(rec, path):
    def walk(node, parts):
        if not parts:
            return True, node
        if isinstance(node, dict):
            for n in range(len(parts), 0, -1):
                k = ".".join(parts[:n])
                if k in node:
                    ok, v = walk(node[k], parts[n:])
                    if ok:
                        return ok, v
        return False, None
    ok, v = walk(rec, path.split("."))
    return ok, None if v in ("", "-") else v


def convert(typ, fn, v):
    if v is None:
        return None
    if fn == "epoch_ns":
        return dt.datetime.utcfromtimestamp(int(v) / 1e9)
    if fn == "bool_yes":
        return v == "Yes"
    if fn == "lower":
        return v.lower()
    if fn:
        raise SystemExit("check.py does not know fn " + fn)
    if typ == "timestamp":
        return dt.datetime.fromisoformat(v.replace("Z", "+00:00"))
    if typ == "date":
        return dt.date.fromisoformat(v)
    if typ in ("int", "bigint"):
        n = int(v)
        assert abs(n) < 2 ** (31 if typ == "int" else 63)
        return n
    if typ == "boolean":
        assert isinstance(v, bool)
        return v
    if typ.startswith("decimal"):
        p, s = map(int, re.findall(r"\d+", typ))
        n = decimal.Decimal(v)
        assert -n.as_tuple().exponent <= s and abs(n) < 10 ** (p - s)
        return n.quantize(decimal.Decimal(1).scaleb(-s))
    if typ == "array<string>":
        assert isinstance(v, list)
        return v or None
    return str(v)


def run(ds, rows, seed):
    with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as d2:
        for out in (d, d2):
            subprocess.check_call([sys.executable, os.path.join(HERE, "generate.py"), "--out", out, "--rows", str(rows), "--seed", str(seed)])
        raw = {}
        for f in os.listdir(d):
            with open(os.path.join(d, f), encoding="utf-8") as a, open(os.path.join(d2, f), encoding="utf-8") as b:
                raw[f] = a.read()
                check(raw[f] == b.read(), "not deterministic: " + f)
    planted = json.loads(raw["planted.json"])
    per, sens = planted["personas"], planted["sensitive"]
    check(set(sens) == set(ds["classes"]), "planted classes differ from the dataset's: %s" % sorted(sens))
    for v in sens["card"]:
        check(is_card(v), "bad test PAN " + v)
    for v in sens["iban"]:
        check(is_iban(v), "bad IBAN " + v)
    for v in sens["email"]:
        check(v.lower().endswith("@example.com"), "email outside example.com: " + v)

    rules = Rules(copy.deepcopy(ds["field_rules"]), ds["classes"])
    everything = "\n".join(v for k, v in raw.items() if k != "planted.json")
    for cls, vals in sens.items():
        for v in vals:
            check(v in everything, "planted %s not in the sources: %s" % (cls, v))
    tables = {t: [] for t in ds["tables"]}
    unmapped, counts, seen_path, stored = {}, {}, set(), []
    for src, sc in ds["sources"].items():
        lines = raw[sc["file"]].splitlines()
        counts[src] = len(lines)
        unmapped[src] = 0
        for line in lines:
            e = run_operators(sc["operators"], line)
            rec = rules.apply(e.d)
            stored.append(json.dumps(rec, ensure_ascii=False))
            rec["time"] = e.time
            for kind, want in (("sensitive_paths", None), ("masked_paths", "mask")):
                for p, x in per[kind].get(src, {}).items():
                    _, v = resolve(rec, p)
                    if v is not None and not (want is None and re.fullmatch(r"\d{6}\*+\d{4}", v)):
                        check(v == "[REDACTED:%s]" % x if want else TOKEN.fullmatch(v) and v.startswith("tok:%s:" % x), "%s %s not rewritten: %r" % (src, p, v))
            hits = 0
            for t, tab in ds["tables"].items():
                for ri, route in enumerate(tab["routes"]):
                    if route["source"] != src or not all(resolve(rec, p)[1] in (w if isinstance(w, list) else [w]) for p, w in route["when"].items()):
                        continue
                    hits += 1
                    row = dict(route.get("const", {}), _source=src)
                    types = {c["name"]: c for c in tab["columns"]}
                    for col, m in route["map"].items():
                        spec = m if isinstance(m, dict) else {"path": m}
                        for p in spec["path"] if isinstance(spec["path"], list) else [spec["path"]]:
                            ok, v = resolve(rec, p)
                            if ok:
                                seen_path.add((t, ri, p))
                            if v is not None:
                                try:
                                    row[col] = convert(types[col]["type"], spec.get("fn"), v)
                                except Exception as x:
                                    check(False, "%s.%s: cannot convert %r (%s)" % (t, col, v, x))
                                break
                    for col, m in route.get("lookup", {}).items():
                        ok, v = resolve(rec, m["path"])
                        if ok:
                            seen_path.add((t, ri, m["path"]))
                        row[col] = m["values"].get(str(v), m["default"])
                        check(row[col] != m["default"], "%s.%s: %r falls to the default" % (t, col, v))
                    tables[t].append(row)
            check(hits <= 1, "a record matched %d routes" % hits)
            unmapped[src] += not hits

    # Nothing planted may be left.
    blob = "\n".join(stored)
    low = blob.lower()
    for cls, vals in sens.items():
        for v in vals:
            check(v.lower() not in low, "%s in clear after tokenize: %s" % (cls, v))
    for v in planted["never_revealable"]:
        check(v in everything or "\\" in v or '"' in v, "never_revealable not planted: " + v)
        check(v not in blob, "sensitive authentication data left: " + v)
        check(token("card", v) not in blob, "sensitive authentication data tokenized: " + v)

    # Dataset shape.
    for t, tab in ds["tables"].items():
        names = [c["name"] for c in tab["columns"]]
        check(len(names) == len(set(names)), t + ": duplicate column")
        for c in tab["columns"]:
            check(set(c) <= {"name", "type", "class", "doc"} and c.get("doc"), "%s.%s: bad column keys" % (t, c["name"]))
            check(re.fullmatch(r"string|int|bigint|double|boolean|timestamp|date|decimal\(\d+,\d+\)|array<string>|map<string,string>", c["type"]), "%s.%s: type" % (t, c["name"]))
            check("class" not in c or c["class"] in ds["classes"], "%s.%s: class" % (t, c["name"]))
            check(any(r.get(c["name"]) is not None for r in tables[t]), "%s.%s: always null" % (t, c["name"]))
        for ri, route in enumerate(tab["routes"]):
            cols = [*route["map"], *route.get("const", {}), *route.get("lookup", {})]
            check(len(cols) == len(set(cols)) and set(cols) <= set(names), "%s route %d: unknown or repeated column" % (t, ri))
            paths = [p for m in route["map"].values() for p in ([m] if isinstance(m, str) else m if isinstance(m, list) else [m["path"]])]
            for p in paths + [m["path"] for m in route.get("lookup", {}).values()]:
                check((t, ri, p) in seen_path, "%s route %d: path never seen: %s" % (t, ri, p))
    for r in ds["field_rules"]:
        # The PII pack handles IBANs first, except those it misses; every rule must be exercised.
        check(rules.hits.get(r["id"]), "field rule never fires: " + r["id"])

    # Personas.
    def rows_by(table, col, cls, value):
        want = token_idx(token(cls, value))
        return [r for r in tables[table] if TOKEN.fullmatch(r.get(col) or "") and token_idx(r[col]) == want]
    tot = per["totals"]
    check(tot["source_records"] == counts, "source record counts")
    check(tot["unmapped_events"] == unmapped, "unmapped counts %s" % unmapped)
    check(tot["table_rows"] == {t: len(r) for t, r in tables.items()}, "table row counts")
    one = per["one_card"]
    got = {t: rows_by(t, "card", "card", one["card"]) for t in ("payment_events", "chargebacks")}
    check({t: len(r) for t, r in got.items()} == one["expected_rows"], "one_card rows")
    by = {}
    for r in got["payment_events"] + got["chargebacks"]:
        by[r["_source"]] = by.get(r["_source"], 0) + 1
    check(by == one["expected_rows_by_source"], "one_card rows by source %s" % by)
    check(len({normalize("card", str(v)) for v in one["spellings_as_logged"]}) == 1, "one_card spellings")
    rc = per["refund_and_chargeback"]
    for t, kinds in rc["expected_event_types"].items():
        found = sorted((r for r in tables[t] if r["transaction_id"] == rc["transaction_id"]), key=lambda r: r["event_time"])
        check([r["event_type"] for r in found] == kinds and len(found) == rc["expected_rows"][t], "refund_and_chargeback " + t)
    cu = per["cross_source_customer"]
    by = {}
    for t, col in (("payment_events", "customer_email"), ("payouts", "beneficiary_email")):
        found = rows_by(t, col, "email", cu["email"])
        check(len(found) == cu["expected_rows"][t], "cross_source_customer " + t)
        for r in found:
            by[r["_source"]] = by.get(r["_source"], 0) + 1
    check(by == cu["expected_rows_by_source"], "cross_source_customer by source %s" % by)
    nm = per["near_misses"]
    row = next(r for r in tables["payment_events"] if r["event_id"] == nm["event_id"])
    check(all(v is None or str(row[c]) == v for c, v in nm["clear_columns"].items()) and row["message"] == nm["clear_message"], "near misses changed")
    check(luhn(nm["clear_columns"]["order_id"]) and not is_card(nm["clear_columns"]["order_id"]), "near-miss order id")
    tp = per["truncated_pan"]
    check(next(r for r in tables["payment_events"] if r["event_id"] == tp["event_id"])["card"] == tp["card_tok"], "truncated PAN")
    print("rows=%d seed=%d: %s source records, tables %s, unmapped %s, %d sensitive values, %d mask-only values" % (
        rows, seed, sum(counts.values()), {t: len(r) for t, r in tables.items()}, sum(unmapped.values()), sum(map(len, sens.values())), len(planted["never_revealable"])))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rows", type=int, default=3000)
    a = ap.parse_args()
    with open(os.path.join(ROOT, "datasets", "payments.yaml"), encoding="utf-8") as f:
        ds = yaml.safe_load(f)
    for t, tab in ds["tables"].items():
        cls = [c for c in tab["columns"] if "class" in c]
        print("%-15s %3d columns, %2d tokenized, %d routes" % (t, len(tab["columns"]), len(cls), len(tab["routes"])))
    for rows, seed in ((1, 1), (500, 7), (a.rows, 42)):
        run(ds, rows, seed)
    for f in list(dict.fromkeys(FAILS))[:60]:
        print("FAIL " + f)
    print("FAILED: %d" % len(FAILS) if FAILS else "OK")
    return bool(FAILS)


if __name__ == "__main__":
    sys.exit(main())
