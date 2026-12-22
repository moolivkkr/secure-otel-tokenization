#!/usr/bin/python3
"""Checks endpoint_security.yaml against the generated samples. Needs PyYAML: run with /usr/bin/python3.

The parsing operators and the tokenize processor are emulated here (same rules, same order, fake
tokens); routing and typing use the real ../../spark/normalize.py. The end-to-end test covers the
real collector and processor.
"""
import base64
import datetime as dt
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile

import yaml

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "spark"))
import normalize  # noqa: E402

DATASET = os.path.join(HERE, "..", "..", "datasets", "endpoint_security.yaml")
PACKS = os.path.join(HERE, "..", "..", "..", "internal", "patternengine", "rulepacks")
COLLECTED = dt.datetime(2026, 12, 17, tzinfo=dt.timezone.utc)
failures = []


def check(ok, what, detail=""):
    print(("ok    " if ok else "FAIL  ") + what + (f": {detail}" if detail and not ok else ""))
    if not ok:
        failures.append(what)


# ---- operators

FACILITY = {0: "kern", 4: "auth", 9: "cron", 10: "authpriv"}


def syslog_header(line):
    m = re.match(r"^<(\d{1,3})>1 (\S+) (\S+) (\S+) (\S+) (\S+) (-|(?:\[.*?\])+) ?(.*)$", line)
    if m:
        pri, ts, host, app, pid, msgid, sd, msg = m.groups()
        when = dt.datetime.fromisoformat(ts)
        sd = {e[1:-1].split(" ")[0]: dict(re.findall(r'(\w+)="([^"]*)"', e)) for e in re.findall(r"\[.*?\]", sd)} or None
        extra = {"structured_data": sd, "msg_id": None if msgid == "-" else msgid, "version": 1}
        pid = None if pid == "-" else pid
    else:
        m = re.match(r"^<(\d{1,3})>(\w{3} [ \d]\d \d\d:\d\d:\d\d) (\S+) ([^\s:\[]+)(?:\[(\d+)\])?: (.*)$", line)
        if not m:
            return None
        pri, ts, host, app, pid, msg = m.groups()
        when, extra = dt.datetime.strptime("2026 " + ts, "%Y %b %d %H:%M:%S").replace(tzinfo=dt.timezone.utc), {}
    a = {"hostname": host, "appname": app, "proc_id": pid, "priority": int(pri), "facility": int(pri) >> 3, "facility_text": FACILITY[int(pri) >> 3], **extra}
    return when, a, msg


def condition(expr, attrs, message):
    """The two forms the syslog operators use: `attributes.X in [..]` and `body.message matches ".."`."""
    for part in expr.split(" and "):
        m = re.fullmatch(r"attributes\.(\w+) in (\[.*\])", part)
        n = re.fullmatch(r'body\.message matches (".*")', part)
        if not m and not n:
            raise SystemExit(f"check.py cannot read the condition {part!r}")
        if m and attrs.get(m[1]) not in json.loads(m[2]) or n and not re.search(json.loads(n[1]), message):
            return False
    return True


def syslog_record(line, operators):
    got = syslog_header(line)
    if got is None:
        return None
    when, attrs, msg = got
    for op in operators:
        if "event_kind" in str(op.get("field")) and condition(op["if"], attrs, msg):
            attrs["event_kind"] = op["value"]
        if op["type"] == "regex_parser" and condition(op["if"], attrs, msg):
            m = re.search(op["regex"], msg)
            check(bool(m), f"{op['id']} matches its lines") if not m else None
            attrs.update({k: v or "" for k, v in m.groupdict().items()} if m else {})
    return {"attributes": attrs, "body": {"message": msg}, "time": when}


def read(spec, folder):
    for source, s in spec["sources"].items():
        with open(os.path.join(folder, s["file"]), encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\n")
                if source == "syslog":
                    rec = syslog_record(line, s["operators"])
                    if rec is None:
                        check(False, "syslog line parses", line)
                        continue
                else:
                    rec = {"attributes": {}, "body": json.loads(line), "time": COLLECTED}
                yield source, {**rec, "resource": {"source": source}, "observed_time": COLLECTED, "extra": {}}


# ---- tokenize processor (CONTRACTS.md section 1)

TOKEN = normalize.TOKEN
MARK = re.compile(r"\[REDACTED:[^\]]*\]")


def norm(cls, v):
    if cls == "username":
        return v.rsplit("\\", 1)[-1].split("@")[0].lower()
    return {"sid": v.upper, "person_name": lambda: " ".join(v.lower().split())}.get(cls, lambda: v)()


def index(cls, v):
    return base64.urlsafe_b64encode(hashlib.sha256(f"{cls}:{norm(cls, v)}".encode()).digest())[:22].decode()


def token(cls, v):
    return f"tok:{cls}:v1:{index(cls, v)}.{'K' * 16}.{hashlib.sha256(v.encode()).hexdigest()}~"


class Tokenizer:
    def __init__(self, rules):
        self.fields = [dict(r, re=re.compile(r["pattern"]) if "pattern" in r else None) for r in rules]
        self.packs = []
        for name in ("credentials", "pii"):
            with open(os.path.join(PACKS, name + ".yaml"), encoding="utf-8") as f:
                self.packs += [dict(r, re=re.compile(r["regex"]), action="mask" if name == "credentials" else "tokenize") for r in yaml.safe_load(f)["rules"]]

    @staticmethod
    def applies(r, v):
        return bool(v not in ("", "-") and (not r.get("only") or re.search(r["only"], v)) and v.lower() not in {e.lower() for e in r.get("except", [])}
                    and not (r.get("except_pattern") and re.search(r["except_pattern"], v)))

    def put(self, r, v, found):
        if r.get("replace_elsewhere"):
            found += [(x, r) for x in {v, norm("username", v) if r["class"] == "username" else v} if len(x) >= 3 and (x == v or self.applies({**r, "only": None}, x))]
        return f"[REDACTED:{r['id']}]" if r.get("action") == "mask" else token(r["class"], v)

    def keys(self, node, path, found):
        if isinstance(node, dict):
            return {k: self.keys(v, f"{path}.{k.lower()}", found) for k, v in node.items()}
        if isinstance(node, list):
            return [self.keys(v, path, found) for v in node]
        if isinstance(node, (str, int, float)) and not isinstance(node, bool):
            for r in self.fields:
                if any(path == k.lower() or path.endswith("." + k.lower()) for k in r.get("keys", [])) and self.applies(r, str(node)) and not TOKEN.search(str(node)):
                    return self.put(r, str(node), found)
        return node

    @staticmethod
    def sub(rx, group, s, fn):
        out, at, prot = [], 0, [m.span() for p in (TOKEN, MARK) for m in p.finditer(s)]
        for m in rx.finditer(s):
            a, b = m.span(group)
            new = None if a < 0 or any(a < y and x < b for x, y in prot) else fn(s[a:b])
            if new is not None:
                out += [s[at:a], new]
                at = b
        return "".join(out) + s[at:]

    def text(self, s, found):
        for r in self.packs:
            s = self.sub(r["re"], "secret" if "secret" in r["re"].groupindex else 0, s,
                         lambda v, r=r: None if not valid(r.get("validator"), v) else f"[REDACTED:{r['id']}]" if r["action"] == "mask" else token(r["class"], v))
        for r in self.fields:
            if r["re"]:
                s = self.sub(r["re"], 1, s, lambda v, r=r: self.put(r, v, found) if self.applies(r, v) else None)
        return s

    def record(self, rec):
        found = []
        out = {k: self.keys(rec[k], k, found) for k in ("attributes", "body")}
        out = {k: strings(v, lambda s: self.text(s, found)) for k, v in out.items()}
        for v, r in sorted(found, key=lambda x: -len(x[0])):
            rx = re.compile(r"(?<!\w)" + re.escape(v) + r"(?!\w)", re.I)
            out = {k: strings(n, lambda s: self.sub(rx, 0, s, lambda x: self.put(dict(r, replace_elsewhere=False), x, []))) for k, n in out.items()}
        return {**rec, **out}


def valid(validator, v):
    d = re.sub(r"[ -]", "", v)
    if validator == "card":
        return 13 <= len(d) <= 19 and re.match(r"4|5[1-5]|2[2-7]|3[04-9]|6[0245]", d) is not None and sum(sum(divmod(int(c) * (1 + i % 2), 10)) for i, c in enumerate(reversed(d))) % 10 == 0
    if validator == "iban":
        return int("".join(str(int(c, 36)) for c in d[4:] + d[:4])) % 97 == 1
    return True


def strings(node, fn):
    if isinstance(node, dict):
        return {k: strings(v, fn) for k, v in node.items()}
    if isinstance(node, list):
        return [strings(v, fn) for v in node]
    return fn(node) if isinstance(node, str) else node


# ---- checks

def run(spec, ds, rows):
    print(f"-- --rows {rows}")
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run([sys.executable, os.path.join(HERE, "generate.py"), "--out", folder, "--rows", str(rows)], check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(folder, "planted.json"), encoding="utf-8") as f:
            planted = json.load(f)
        records = list(read(spec, folder))
    tk, engine = Tokenizer(spec["field_rules"]), normalize.Normalizer(ds)
    tables, reasons, leaks, classes, seen_raw = {}, set(), set(), set(), json.dumps([r for _, r in records], default=str, ensure_ascii=False).lower()
    secret = [(c, v.lower()) for c, vs in planted["sensitive"].items() for v in vs] + [("never_revealable", v.lower()) for v in planted["never_revealable"]]
    done = []
    for source, rec in records:
        out = tk.record(rec)
        done.append((source, out))
        text = json.dumps(out, default=str, ensure_ascii=False)
        classes |= {m[1] for m in TOKEN.finditer(text)}
        low = json.dumps(strings(json.loads(text), lambda s: TOKEN.sub("", s)), ensure_ascii=False).lower()
        leaks |= {(source, c, v) for c, v in secret if v in low}
        for table, row in engine.record(out):
            tables.setdefault(table, []).append(row)
            if table == normalize.UNMAPPED_TABLE:
                reasons.add(row["reason"])
    escaped = [v for _, v in secret if json.dumps(v)[1:-1] not in seen_raw]
    check(not escaped, "every planted value is in the source files", escaped)
    check(not leaks, "no planted value is left in clear", sorted(leaks)[:10])
    check(classes <= set(spec["classes"]), "no other class of token (false positive of the PII pack)", classes)
    check(reasons == {"no_route"}, "unmapped records are unmapped for having no route, not for bad values", reasons)
    got = {t: {} for t in tables}
    for t, rs in tables.items():
        for r in rs:
            got[t][r["source"]] = got[t].get(r["source"], 0) + 1
    want = {t: {k: n for k, n in c.items() if k != "total"} for t, c in planted["row_counts"].items()}
    check(got == want, "row counts per table and source", (got, want))

    def count(table, source, col, cls, v):
        return sum(1 for r in tables[table] if r["source"] == source and r[col] == index(cls, v))
    P = planted["personas"]
    for name, p in P.items():
        for key, by_table in p.items() if isinstance(p, dict) else []:
            m = re.match(r"rows_by_(old_|new_)?(\w+_idx)$", key)
            if m:
                cls = "sid" if "sid" in m[2] else "username"
                v = p[(m[1] or "") + cls]
                for t, by_source in by_table.items():
                    for s in spec["sources"]:
                        n = count(t, s, m[2], cls, v)
                        if n != by_source.get(s, 0):
                            check(False, f"{name} {key} {t}/{s}", f"{n} != {by_source.get(s, 0)}")
    check(True, "persona counts compared")
    burst = [r for r in tables["authentication"] if r["src_endpoint_ip"] == P["brute_force"]["src_endpoint_ip"]]
    check(sorted(r["status_id"] for r in burst) == [1] + [2] * 25 and max(burst, key=lambda r: r["event_time"])["status_id"] == 1, "brute force: 25 failures, then success")
    sid_row = [r for r in tables["account_change"] if r["user_sid_idx"] == index("sid", P["sid_only"]["sid"])]
    check(len(sid_row) == 1 and sid_row[0]["user_name_tok"] is None and sid_row[0]["actor_user_name_tok"] == "SRV-RDP01$", "SID-only event has no user name")
    look = [r for r in tables["user_directory"] if r["user_sid_idx"] == index("sid", P["sid_only"]["sid"])]
    check(len(look) == 1 and look[0]["user_name_idx"] == index("username", "priya.raman"), "user_directory resolves it")
    for col, vals in P["stays_clear"].items():
        have = {r.get(col) for t in tables.values() for r in t}
        check(set(vals) <= have, f"built-in values stay clear in {col}", set(vals) - have)
    used = "\n".join(json.dumps(r, default=str) for t in tables.values() for r in t)
    check(all(g in used for g in ("GRP-VPN-Users", "Remote Desktop Users", "SRV-FILE01$")), "group and computer names stay clear")
    check(len({r["event_uid"] for t in tables.values() for r in t}) == len(records), "event_uid is unique")
    for t, table in ds.tables.items():
        empty = [c for c, _, _ in table.schema if c != "ingest_time" and all(r[c] is None for r in tables[t])]
        check(not empty, f"{t}: {len(table.columns)} columns, all filled", empty)
    # every mapped path is there in a record its route accepts
    for t, table in ds.tables.items():
        dead = []
        for i, route in enumerate(table.routes):
            mine = [r for s, r in done if s == route.source and route.accepts(r)]
            for col, paths, *_ in route.steps:
                dead += [f"routes[{i}].{col.name}: {p.text}" for p in paths if all(p.find(r)[0] is None for r in mine)]
        check(not dead, f"{t}: every mapped path exists", dead)
    if "-v" in sys.argv:
        for t, rs in tables.items():
            print(t, sorted({k for r in rs for k, v in r.items() if isinstance(v, str) and TOKEN.search(v)}))
    return {k: v for k, v in P.items()}


def main():
    ds = normalize.load_dataset(DATASET)
    with open(DATASET, encoding="utf-8") as f:
        spec = yaml.safe_load(f)
    check(True, "YAML parses and loads in normalize.py")
    pats = [r[k] for r in spec["field_rules"] for k in ("pattern", "only", "except_pattern") if k in r]
    pats += [o["regex"] for s in spec["sources"].values() for o in s["operators"] if "regex" in o]
    for p in pats:
        re.compile(p)
    check(all(re.compile(r["pattern"]).groups == 1 for r in spec["field_rules"] if "pattern" in r), f"{len(pats)} regexes compile; field patterns have one group")
    check(run(spec, ds, 0) == run(spec, ds, 2000), "persona facts do not depend on --rows")
    print(f"{len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
