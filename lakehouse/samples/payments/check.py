#!/usr/bin/env python3
"""Check payments.yaml against the generated samples. Run: /usr/bin/python3 check.py [--rows N]

Needs PyYAML (the macOS /usr/bin/python3 has it). It re-implements, in Python, the stanza operators
used here and field_rules plus the embedded rule packs; the tables come from spark/normalize.py. So it
proves that data and rules agree with the contract, not that the Go processor implements it. For that,
check what a real collector wrote:

    check.py --sample DIR --landing DIR     DIR of generate.py; DIR of the landing objects (any depth)
"""
import argparse
import copy
import csv
import datetime as dt
import hashlib
import ipaddress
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
sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(ROOT, "spark"))
import normalize as lake  # noqa: E402

TOKEN = lake.TOKEN
FAILS = []
NO_INDEX = set()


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
        elif re.fullmatch(r'not \(body\.\w+ contains "\."\)', term):
            ok = "." not in e.get(re.search(r"body\.\w+", term).group())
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
                m = re.fullmatch(r'EXPR\((body\.\w+) \+ "([^"]*)"\)', op["value"])
                e.set(op["field"], e.get(m.group(1)) + m.group(2) if m else op["value"])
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
    if cls == "hostname":
        return v.rstrip(".").lower()
    if cls == "device_id":
        return v.upper()
    if cls == "ip":
        try:
            a = ipaddress.ip_address(v)
        except ValueError:
            return v.lower()
        return str(getattr(a, "ipv4_mapped", None) or a)
    return v


def h(s):
    return hashlib.sha256(s.encode()).hexdigest()


def token(cls, v):
    return "tok:%s:v1:%s.%s.%s~" % (cls, "" if cls in NO_INDEX else h(cls + normalize(cls, v))[:22], "k" * 16, h(v)[:40])


class Rules:
    def __init__(self, field_rules, classes):
        self.keys = [r for r in field_rules if "keys" in r]
        self.patterns = [r for r in field_rules if "pattern" in r]
        self.hits = {}
        self.memo, self.by_path = {}, {}
        ids = set()
        for r in field_rules:
            check(r["id"] not in ids, "duplicate field rule " + r["id"])
            ids.add(r["id"])
            check(("keys" in r) != ("pattern" in r), r["id"] + ": exactly one of keys, pattern")
            check(r.get("action") == "mask" or r.get("class") in classes, r["id"] + ": class not declared")
            r["except"] = {x.lower() for x in r.get("except", [])}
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
            if p not in self.by_path:
                self.by_path[p] = [r for r in self.keys if any(p.lower().endswith("." + key.lower()) for key in r["keys"])]
            for r in self.by_path[p]:
                s = str(v)
                if TOKEN.search(s) or not self.applies(r, s):
                    continue
                node[k] = self.value(r, s)
                if r.get("replace_elsewhere"):
                    found.append((r, s))
                break
        for node, k, p, v in list(self.leaves(rec)):
            if v is None or isinstance(v, (bool, float)):
                continue
            s = self.patterns_in(str(v))
            for r, val in found:
                if len(val) >= 3 and val.lower() in s.lower():
                    s = self.outside(s, re.compile(r"(?<!\w)" + re.escape(val) + r"(?!\w)", re.I), lambda m, r=r: token(r["class"], m))
            if s != str(v):
                node[k] = s
        return rec

    @staticmethod
    def applies(r, s):
        return s.lower() not in r["except"] and ("_only" not in r or r["_only"].search(s)) and not ("_except_pattern" in r and r["_except_pattern"].search(s))

    def patterns_in(self, text):
        """Rule packs, then pattern rules. A text gives the same result every time, so keep it."""
        if text not in self.memo:
            s = text
            for rx, val, r in self.packs:
                g = "secret" if "secret" in rx.groupindex else 0
                s = self.outside(s, rx, lambda m, r=r, val=val: (token(r["class"], m) if r.get("action") == "tokenize" else "[REDACTED:%s]" % r["id"]) if val(m) else None, g)
            for r in self.patterns:
                s = self.outside(s, r["_pattern"], lambda m, r=r: self.value(r, m) if self.applies(r, m) else None, 1)
            self.memo[text] = s
        return self.memo[text]


# --- records and tables ---

def simulated(ds, rules, sample):
    """What the collector would write, as decoded records in the form normalize.py uses."""
    for src, sc in ds["sources"].items():
        for i, line in enumerate(sample[sc["file"]].splitlines()):
            e = run_operators(sc["operators"], line)
            rec = rules.apply(e.d)
            rec["attributes"]["log.file.record_offset"] = i
            rec["resource"]["source"] = src
            yield dict(rec, time=lake.parse_timestamp(e.time) if e.time else None, observed_time=None, extra={})


def landed(folder):
    for d, _, files in os.walk(folder):
        for f in sorted(files):
            with open(os.path.join(d, f), "rb") as fh:
                data = fh.read()
            for rl in json.loads(lake._gunzip(data) if data[:2] == b"\x1f\x8b" else data)["resourceLogs"]:
                res = lake.key_values(rl["resource"]["attributes"])
                for sl in rl["scopeLogs"]:
                    for lr in sl["logRecords"]:
                        yield lake.decode_record(lr, res)


def find(rec, path):
    return lake.Path(path, "check").find(rec)[0]


class Finder:
    """Which values occur in a text, any case. Its set of 5-character pieces rules out most at once."""

    def __init__(self, text):
        self.low = text.lower()
        self.pieces = set(map("".join, zip(*(self.low[i:] for i in range(5)))))

    def __call__(self, values):
        return [v for v in values if (len(v) < 5 or v[:5].lower() in self.pieces) and v.lower() in self.low]


def read_sample(folder):
    out = {}
    for f in os.listdir(folder):
        with open(os.path.join(folder, f), encoding="utf-8") as fh:
            out[f] = fh.read()
    return out


def generate(rows, seed, *more):
    """The sample, made twice: same arguments, same bytes."""
    got = []
    for _ in range(2):
        with tempfile.TemporaryDirectory() as d:
            subprocess.check_call([sys.executable, "-B", os.path.join(HERE, "generate.py"), "--out", d, "--rows", str(rows), "--seed", str(seed), *more])
            got.append(read_sample(d))
    check(got[0] == got[1], "not deterministic")
    return got[0]


def returning(per, tables, sample):
    """--customers: stable customers, and money that follows from real transactions."""
    demo, seen, usual = per["demo"], {}, {}
    pays = sorted(tables["payment_events"], key=lambda r: r["event_time"])
    for r in pays:
        seen.setdefault(r["customer_id_idx"], []).append(r)
    top = max(seen.values(), key=lambda rs: len({r["transaction_id"] for r in rs}))
    check(len({r["transaction_id"] for r in top}) == demo["top_customers"][0]["payments"], "demo: the busiest customer")
    for rs in seen.values():
        check(len({r["customer_email_idx"] for r in rs if r["customer_email_idx"]}) <= 2 and len({r["billing_address_line1_idx"] for r in rs}) == 1, "demo: a customer changes")
        if len(rs) > 20:
            check(len({r["card_idx"] for r in rs}) <= 3 and len({r["device_id_idx"] for r in rs if r["source"] == "payment_gateway"}) <= 2, "demo: a customer has too many cards or devices")
    events = {r["event_id"]: r for r in pays}
    parents = [r for r in pays if r["event_type"] in ("capture", "refund", "void", "reversal")]
    check(all(events.get(r["parent_event_id"], {}).get("transaction_id") == r["transaction_id"] for r in parents if r["parent_event_id"]), "demo: an operation without its payment")
    check(all(events.get(r["original_event_id"], {}).get("transaction_id") == r["transaction_id"] for r in tables["chargebacks"]), "demo: a chargeback without its payment")
    known = {x["payout_id"] for x in per["demo_fraud"]["payouts"]}
    net, paid = {}, {}
    for r in pays:
        sign = {"capture": 1, "refund": -1}.get(r["event_type"], 0)
        net[r["merchant_id"]] = net.get(r["merchant_id"], 0) + sign * r["amount"]
    for r in tables["payouts"]:
        if r["event_type"] == "settled" and r["payout_id"] not in known:
            usual.setdefault(r["merchant_id"], set()).add(r["beneficiary_iban_idx"])
            paid[r["merchant_id"]] = paid.get(r["merchant_id"], 0) + r["source_amount"]
    one_owner = [m for m, ix in usual.items() if len(ix) == 1]
    check(len(one_owner) > .7 * len(usual), "demo: merchants change their account")
    bad = [m for m in one_owner if paid[m] > net[m] + 2 * max(r["amount"] for r in pays)]
    check(not bad, "demo: more paid out than captured: %s" % bad[:3])
    for name, text in sample.items():
        if name.endswith(".jsonl"):
            times = re.findall(r'^\{"(?:ts|timestamp)": ?"([^"]+)"', text, re.M)
            check(times == sorted(times), "demo: %s is not in time order" % name)


def verify(ds, dataset, sample, records, label):
    planted = json.loads(sample["planted.json"])
    per, sens = planted["personas"], planted["sensitive"]
    short = {c for cols in per["short_value_columns"].values() for c in cols.values()}
    check(set(sens) | short == set(ds["classes"]), "planted classes differ from the dataset's: %s" % sorted(sens))
    for v in sens["card"]:
        check(is_card(v), "bad test PAN " + v)
    for v in sens["iban"]:
        check(is_iban(v), "bad IBAN " + v)
    for v in sens["email"]:
        check(v.lower().endswith("@example.com"), "email outside example.com: " + v)
    everything = "\n".join(v for k, v in sample.items() if k != "planted.json")
    present = Finder(everything)
    for cls, vals in sens.items():
        vals = vals[:200]  # each is found, so each costs a search of its own
        there = set(present(vals))
        for v in vals:
            check(v in there, "planted %s not in the sources: %s" % (cls, v))

    norm = lake.Normalizer(dataset)
    tables, counts, unmapped = {t: [] for t in ds["tables"]}, dict.fromkeys(ds["sources"], 0), dict.fromkeys(ds["sources"], 0)
    stored, seen, uids = [], set(), {}
    for rec in records:
        src = rec["resource"]["source"]
        counts[src] += 1
        stored.append(lake.record_json(rec))
        for p, x in per["sensitive_paths"][src].items():
            v = find(rec, p)
            m = TOKEN.fullmatch(v) if isinstance(v, str) else None
            check(v is None or m and m[1] in (x, per["partial_class"].get(x)), "%s %s not rewritten: %r" % (src, p, v))
        for p, x in per["masked_paths"].get(src, {}).items():
            v = find(rec, p)
            check(v in (None, "[REDACTED:%s]" % x), "%s %s not masked: %r" % (src, p, v))
        rows = list(norm.record(rec))
        check(len(rows) == 1, "a record matched %d routes" % len(rows))
        for t, row in rows:
            uids[row["event_uid"]] = uids.get(row["event_uid"], 0) + 1
            if t == lake.UNMAPPED_TABLE:
                unmapped[src] += 1
                check(row["reason"] == "no_route", "unmapped: " + row["reason"])
                continue
            tables[t].append(row)
            for ri, route in enumerate(ds["tables"][t]["routes"]):
                if route["source"] != src:
                    continue
                for m in [*route["map"].values(), *route.get("lookup", {}).values()]:
                    for p in m if isinstance(m, list) else [m if isinstance(m, str) else m["path"]]:
                        if (t, ri, p) not in seen and find(rec, p) is not None:
                            seen.add((t, ri, p))
                for col, m in route.get("lookup", {}).items():
                    check(str(find(rec, m["path"])) in m["values"], "%s.%s: %r falls to the default" % (t, col, find(rec, m["path"])))
    check(max(uids.values()) == 1, "event_uid is not unique")

    # Nothing planted may be left, in the landing objects or in the tables.
    blob = "\n".join(stored)
    for where, text in (("landing", blob), ("tables", "\n".join(lake.row_json(r) for rows in tables.values() for r in rows))):
        for m in TOKEN.finditer(text):
            if (m[1] in NO_INDEX) != (m[2] == ""):
                check(False, "%s: a token of class %s %s an index" % (where, m[1], "has" if m[2] else "lacks"))
        clear = TOKEN.sub("~", text)
        left = Finder(clear)
        for cls, vals in sens.items():
            for v in left(vals):
                check(False, "%s in clear in %s: %s" % (cls, where, v))
        for v in planted["never_revealable"]:
            check(v not in clear, "sensitive authentication data left in %s: %s" % (where, v))
    for v in planted["never_revealable"]:
        check(v in everything or "\\" in v or '"' in v, "never_revealable not planted: " + v)
        check(token("card", v) not in blob, "sensitive authentication data tokenized: " + v)
    for t, cols in per["short_value_columns"].items():
        for c, cls in cols.items():
            check(dataset.tables[t].columns[c].cls == cls, "%s.%s: class is not %s" % (t, c, cls))
            check(all(r[c + "_tok"] is None or TOKEN.fullmatch(r[c + "_tok"]) for r in tables[t]), "%s.%s: not a token" % (t, c))

    # Dataset shape.
    for t, tab in dataset.tables.items():
        for c in tab.columns.values():
            check(c.doc, "%s.%s: no doc" % (t, c.name))
        for name, _, _ in tab.schema:
            check(name == "ingest_time" or any(r.get(name) is not None for r in tables[t]), "%s.%s: always null" % (t, name))
        for ri, route in enumerate(ds["tables"][t]["routes"]):
            for m in [*route["map"].values(), *route.get("lookup", {}).values()]:
                for p in m if isinstance(m, list) else [m if isinstance(m, str) else m["path"]]:
                    check((t, ri, p) in seen, "%s route %d: path never seen: %s" % (t, ri, p))

    # Personas.
    def event(table, event_id):
        return next(r for r in tables[table] if r["event_id"] == event_id)

    def by_source(rows):
        out = {}
        for r in rows:
            out[r["source"]] = out.get(r["source"], 0) + 1
        return out
    tot = per["totals"]
    check(tot["source_records"] == counts, "source record counts %s" % counts)
    check(tot["unmapped_events"] == unmapped, "unmapped counts %s" % unmapped)
    check(tot["table_rows"] == {t: len(r) for t, r in tables.items()}, "table row counts")
    one = per["one_card"]
    mine = [event("chargebacks" if s == "dispute_service" else "payment_events", e) for s, es in one["event_ids"].items() for e in es]
    idx = {r["card_idx"] for r in mine}
    check(len(idx) == one["expected_distinct_card_idx"] and None not in idx, "one_card: %d indexes" % len(idx))
    found = {t: [r for r in tables[t] if r["card_idx"] in idx] for t in one["expected_rows"]}
    check({t: len(r) for t, r in found.items()} == one["expected_rows"], "one_card rows")
    check(by_source(found["payment_events"] + found["chargebacks"]) == one["expected_rows_by_source"], "one_card rows by source")
    rc = per["refund_and_chargeback"]
    for t, kinds in rc["expected_event_types"].items():
        got = sorted((r for r in tables[t] if r["transaction_id"] == rc["transaction_id"]), key=lambda r: r["event_time"])
        check([r["event_type"] for r in got] == kinds and len(got) == rc["expected_rows"][t], "refund_and_chargeback " + t)
    cu = per["cross_source_customer"]
    ix = event("payment_events", cu["event_id"])["customer_email_idx"]
    found = {t: [r for r in tables[t] if r[c + "_idx"] == ix] for t, c in (("payment_events", "customer_email"), ("payouts", "beneficiary_email"))}
    check(ix and {t: len(r) for t, r in found.items()} == cu["expected_rows"], "cross_source_customer rows")
    check(by_source(found["payment_events"] + found["payouts"]) == cu["expected_rows_by_source"], "cross_source_customer by source")
    nm = per["near_misses"]
    row = event("payment_events", nm["event_id"])
    check(all(v is None or str(row[c]) == v for c, v in nm["clear_columns"].items()), "near misses changed in a column")
    check(row["message"] == nm["clear_message"], "near misses changed: %s" % row["message"])
    check(luhn(nm["clear_columns"]["order_id"]) and not is_card(nm["clear_columns"]["order_id"]), "near-miss order id")
    tp = per["truncated_pan"]
    row = event("payment_events", tp["event_id"])
    check(row["card_tok"].startswith("tok:%s:" % tp["card_tok_class"]) and row["card_idx"] is None, "truncated PAN")
    pt = per["partial_in_text"]
    row = event(pt["table"], pt["event_id"])
    got = TOKEN.sub(lambda m: "<%s>" % m[1], row[pt["column"]])
    check(got == pt["message_with_each_token_as_its_class"], "partial values in text: %s" % got)
    for c, cls in pt["column_token_classes"].items():
        check(row[c].startswith("tok:%s:" % cls), "%s is not of class %s" % (c, cls))
    check(all(row[c] is None for c in pt["null_columns"]), "a shortened contact value has an index")
    # The fraud case: found by each of its shared values, and nothing else has them.
    fr = per["demo_fraud"]
    want = fr["expected_rows"]
    pay = {e for b in fr["purchases"] for e in b["event_ids"]} | {x["event_id"] for x in fr["card_testing"]["events"]}
    out = {x["payout_id"] for x in fr["payouts"]}
    one = event("payment_events", fr["card_testing"]["events"][0]["event_id"])
    for c in ("device_id_idx", "client_ip_idx"):
        got = {r["event_id"] for r in tables["payment_events"] if r[c] == one[c]}
        check(got == pay and len(got) == want["payment_events"], "demo_fraud: %d events by %s" % (len(got), c))
    cards = {r["card_idx"] for r in tables["payment_events"] if r["event_id"] in pay}
    check(len(cards) == len(fr["cards_tested"]), "demo_fraud: %d cards" % len(cards))
    check(sum(r["card_idx"] in cards for r in tables["payment_events"]) == want["payment_events"], "demo_fraud: its cards are used elsewhere")
    cb = [r for r in tables["chargebacks"] if r["card_idx"] in cards]
    check(len(cb) == want["chargebacks"] and {(r["transaction_id"], r["dispute_id"]) for r in cb} == {(b["transaction_id"], b["dispute_id"]) for b in fr["purchases"]}, "demo_fraud: chargebacks")
    mule = {r["beneficiary_iban_idx"] for r in tables["payouts"] if r["payout_id"] in out}
    po = [r for r in tables["payouts"] if r["beneficiary_iban_idx"] in mule]
    check(len(mule) == 1 and len(po) == want["payouts"] and {r["payout_id"] for r in po} == out, "demo_fraud: payouts")
    check(len({r["beneficiary_name_idx"] for r in po}) == len(fr["beneficiaries"]), "demo_fraud: beneficiaries")
    for t, rows in (("payment_events", [r for r in tables["payment_events"] if r["event_id"] in pay]), ("chargebacks", cb), ("payouts", po)):
        kinds = {}
        for r in rows:
            kinds[r["event_type"]] = kinds.get(r["event_type"], 0) + 1
        check(kinds == fr["expected_event_types"][t], "demo_fraud: %s %s" % (t, kinds))
    amounts = {(r["transaction_id"], str(r["amount"])[:-1]) for r in tables["payment_events"] if r["event_id"] in pay}
    check(amounts == {(x["transaction_id"], x["amount"]) for x in fr["purchases"] + fr["card_testing"]["events"]}, "demo_fraud: amounts")
    last = max(b["time"] for b in fr["purchases"])
    check(fr["card_testing"]["last"] < min(b["time"] for b in fr["purchases"]) and last < min(x["created"] for x in fr["payouts"]) and max(r["event_time"] for r in po) < max(r["event_time"] for r in cb), "demo_fraud: order of events")
    check(is_iban(fr["mule_iban"]) and all(is_card(c) for c in fr["cards_tested"]), "demo_fraud: checksums")

    if "demo" in per:
        returning(per, tables, sample)

    # A host has one index in every source record that names it, short or full.
    hosts = {r["host_name_idx"] for r in tables["payment_events"] if r["source"] == "legacy_processor"}
    check(1 <= len(hosts) <= 4, "legacy hosts: %d indexes" % len(hosts))
    print("%s: %s source records, tables %s, unmapped %s, %d sensitive values, %d mask-only values" % (
        label, sum(counts.values()), {t: len(r) for t, r in tables.items()}, sum(unmapped.values()), sum(map(len, sens.values())), len(planted["never_revealable"])))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--rows", type=int, default=2000)
    ap.add_argument("--seed", type=int, action="append", help="seeds for --rows records (default: 42)")
    ap.add_argument("--sample")
    ap.add_argument("--landing")
    a = ap.parse_args()
    if bool(a.sample) != bool(a.landing):
        ap.error("--sample and --landing go together")
    path = os.path.join(ROOT, "datasets", "payments.yaml")
    dataset = lake.load_dataset(path)
    with open(path, encoding="utf-8") as f:
        ds = yaml.safe_load(f)
    NO_INDEX.update(ds["no_index_classes"])
    for t, tab in dataset.tables.items():
        cls = [c for c in tab.columns.values() if c.cls]
        print("%-15s %3d columns, %2d tokenized (%d without index), %d routes" % (t, len(tab.columns), len(cls), sum(not c.indexed for c in cls), len(tab.routes)))
    if a.landing:
        verify(ds, dataset, read_sample(a.sample), landed(a.landing), "landing")
    else:
        demo = ("--customers", "150", "--merchants", "12", "--days", "30")
        for rows, seed, *more in ((1, 1), (500, 7), (1500, 3, *demo), *((a.rows, s) for s in a.seed or [42])):
            sample, rules = generate(rows, seed, *more), Rules(copy.deepcopy(ds["field_rules"]), ds["classes"])
            verify(ds, dataset, sample, simulated(ds, rules, sample), " ".join(["rows=%d seed=%d" % (rows, seed), *more]))
            for r in ds["field_rules"]:
                check(rules.hits.get(r["id"]), "field rule never fires: " + r["id"])
    for f in list(dict.fromkeys(FAILS))[:60]:
        print("FAIL " + f)
    print("FAILED: %d" % len(FAILS) if FAILS else "OK")
    return bool(FAILS)


if __name__ == "__main__":
    sys.exit(main())
