#!/usr/bin/python3
"""Checks endpoint_security.yaml against the generated samples. Needs PyYAML: run with /usr/bin/python3.

The parsing operators and the tokenize processor are emulated here (same rules, same order, fake
tokens); routing and typing use the real ../../spark/normalize.py. The end-to-end test covers the
real collector and processor.
"""
import base64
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
sys.path.insert(0, os.path.join(HERE, "..", "..", "spark"))
import normalize  # noqa: E402

DATASET = os.path.join(HERE, "..", "..", "datasets", "endpoint_security.yaml")
PACKS = os.path.join(HERE, "..", "..", "..", "internal", "patternengine", "rulepacks")
COLLECTED = dt.datetime(2026, 12, 17, tzinfo=dt.timezone.utc)
failures = []
NO_INDEX = set()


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


PATH = r"(?:attributes|body)(?:\.\w+)*"


def evaluate(expr, rec):
    """The part of expr-lang the operators use, as Python: paths, matches, ==, !=, in, and, or, not, +, type(), trimSuffix()."""
    def get(path):
        node = rec
        for k in path.split("."):
            if node is not None and not isinstance(node, dict):
                raise TypeError(f"{path}: {k} of a {type(node).__name__}")  # a run-time error in the collector too
            node = (node or {}).get(k)
        return node

    parts = re.split(r'("(?:[^"\\]|\\.)*")', expr)
    for i in range(0, len(parts), 2):
        parts[i] = re.sub(PATH, lambda m: f"get({m[0]!r})", parts[i]).replace(" matches ", " |matches| ").replace("nil", "None")
    code = re.sub(r"(get\('[^']*'\)) \|matches\| (\"(?:[^\"\\]|\\.)*\")", r"matches(\1, \2)", "".join(parts))
    kind = lambda v: "nil" if v is None else "map" if isinstance(v, dict) else "string" if isinstance(v, str) else "other"  # noqa: E731
    return eval(code, {"__builtins__": {}}, {"get": get, "matches": lambda v, p: re.search(p, v) is not None, "type": kind,  # noqa: S307 - our own dataset file
                                             "trimSuffix": lambda v, x: v[:-len(x)] if v.endswith(x) else v})


def operate(rec, operators):
    """add, remove, move and regex_parser; the parsers of the source format have run already."""
    def parent(path):
        *way, last = path.split(".")
        node = rec
        for k in way:
            node = node[k]
        return node, last

    for op in operators:
        if op["type"] not in ("add", "remove", "move", "regex_parser") or "if" in op and not evaluate(op["if"], rec):
            continue
        if op["type"] == "add":
            node, k = parent(op["field"])
            m = re.fullmatch(r"EXPR\((.*)\)", op["value"])
            node[k] = evaluate(m[1], rec) if m else op["value"]
        elif op["type"] == "remove":
            node, k = parent(op["field"])
            del node[k]
        elif op["type"] == "move":
            (a, x), (b, y) = parent(op["from"]), parent(op["to"])
            b[y] = a.pop(x)
        else:
            m = re.search(op["regex"], evaluate(op["parse_from"], rec))
            check(bool(m), f"{op['id']} matches its lines") if not m else None
            rec["attributes"].update({k: v or "" for k, v in m.groupdict().items()} if m else {})
    return rec


def syslog_record(line, operators):
    got = syslog_header(line)
    if got is None:
        return None
    when, attrs, msg = got
    return operate({"attributes": attrs, "body": {"message": msg}, "time": when}, [o for o in operators if o.get("to") != "body.message"])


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
                    rec = operate({"attributes": {}, "body": json.loads(line), "time": COLLECTED}, s["operators"])
                yield source, {**rec, "resource": {"source": source}, "observed_time": COLLECTED, "extra": {}}


# ---- tokenize processor (CONTRACTS.md section 1)

TOKEN = normalize.TOKEN
MARK = re.compile(r"\[REDACTED:[^\]]*\]")


def norm(cls, v):
    if cls == "username":
        return v.rsplit("\\", 1)[-1].split("@")[0].lower()
    if cls == "ip":
        try:
            a = ipaddress.ip_address(v)
            return str(getattr(a, "ipv4_mapped", None) or a)
        except ValueError:
            return v.lower()
    if cls == "hostname":
        return v.lower().rstrip(".") or v
    return {"sid": v.upper, "device_id": v.upper, "person_name": lambda: " ".join(v.lower().split())}.get(cls, lambda: v)()


def index(cls, v):
    return base64.urlsafe_b64encode(hashlib.sha256(f"{cls}:{norm(cls, v)}".encode()).digest())[:22].decode()


def token(cls, v):
    return f"tok:{cls}:v1:{'' if cls in NO_INDEX else index(cls, v)}.{'K' * 16}.{hashlib.sha256(v.encode()).hexdigest()}~"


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
            rx = re.compile((r"(?<!\w)" if re.match(r"\w", v) else "") + re.escape(v) + (r"(?!\w)" if re.search(r"\w$", v) else ""), re.I)
            out = {k: strings(n, lambda s: self.sub(rx, 0, s, lambda x: self.put(dict(r, replace_elsewhere=False), x, []))) for k, n in out.items()}
        return {**rec, **out}


def valid(validator, v):
    d = re.sub(r"[ -]", "", v)
    if validator == "card":
        return 13 <= len(d) <= 19 and (d[0] == "4" or len(d) == 16 and (51 <= int(d[:2]) <= 55 or 2221 <= int(d[:4]) <= 2720) or len(d) == 15 and d[:2] in ("34", "37")
            or re.match(r"6011|65|64[4-9]|35[3-8]|352[89]|3[689]|30[0-5]|62", d) is not None) and sum(sum(divmod(int(c) * (1 + i % 2), 10)) for i, c in enumerate(reversed(d))) % 10 == 0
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

def when(row):
    v = row["event_time"]
    return v if v.tzinfo else v.replace(tzinfo=dt.timezone.utc)


def population(tables, planted, args):
    """--people and --days: everyone is in the directory; load has peaks."""
    n, days = int(args[1]), int(args[3])
    users = tables["user_directory"]
    known = {r["user_sid_idx"] for r in users}
    check(len({r["user_name_idx"] for r in users}) >= n and len({r["user_full_name_idx"] for r in users}) >= n and len(known) >= n, f"directory holds {n} different people")
    auth = [r for r in tables["authentication"] if r["source"] == "windows_security"]
    miss = [r for r in auth if r["user_sid_idx"] and r["user_sid_idx"] not in known]
    check(len(miss) <= 5, "logons join to user_directory by SID (all but local and computer accounts)", len(miss))
    span = [when(r) for r in auth]
    check(max(span) - min(span) > dt.timedelta(days=days - 1), f"events cover {days} days", (min(span), max(span)))
    day, night = sum(8 <= t.hour < 17 for t in span) / 9, sum(t.hour < 7 for t in span) / 7
    check(day > 3 * night, "office hours are busier than nights", (day, night))
    by = {}
    for r in auth:
        by[r["user_name_idx"]] = by.get(r["user_name_idx"], 0) + 1
    top = sorted(by.values(), reverse=True)
    check(sum(top[:len(top) // 10]) > 0.3 * sum(top), "a tenth of the accounts makes over 30% of the logons", (sum(top[:len(top) // 10]), sum(top)))


def digest(*args):
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run([sys.executable, os.path.join(HERE, "generate.py"), "--out", folder, *args], check=True, stdout=subprocess.DEVNULL)
        return {n: hashlib.sha256(open(os.path.join(folder, n), "rb").read()).hexdigest() for n in sorted(os.listdir(folder))}


def run(spec, ds, rows, *more):
    print(f"-- --rows {rows} {' '.join(more)}")
    with tempfile.TemporaryDirectory() as folder:
        subprocess.run([sys.executable, os.path.join(HERE, "generate.py"), "--out", folder, "--rows", str(rows), *more], check=True, stdout=subprocess.DEVNULL)
        with open(os.path.join(folder, "planted.json"), encoding="utf-8") as f:
            planted = json.load(f)
        records = list(read(spec, folder))
    tk, engine = Tokenizer(spec["field_rules"]), normalize.Normalizer(ds)
    tables, reasons, leaks, classes, seen_raw = {}, set(), set(), set(), json.dumps([r for _, r in records], default=str, ensure_ascii=False).lower()
    secret = [(c, v.lower()) for c, vs in planted["sensitive"].items() for v in vs] + [("never_revealable", v.lower()) for v in planted["never_revealable"]]
    done, texts = [], []
    for source, rec in records:
        out = tk.record(rec)
        done.append((source, out))
        text = json.dumps(out, default=str, ensure_ascii=False)
        texts.append(text)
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
    B, one = P["brute_force"], P["sid_only"]
    burst = [r for r in tables["authentication"] if r["src_endpoint_ip_idx"] == index("ip", B["src_endpoint_ip"]) and r["device_hostname_idx"] == index("hostname", B["device_hostname"])]
    check(sorted(r["status_id"] for r in burst) == [1] + [2] * 25 and max(burst, key=lambda r: r["event_time"])["status_id"] == 1, "brute force, by address index: 25 failures, then success")
    sid_row = [r for r in tables["account_change"] if r["user_sid_idx"] == index("sid", one["sid"])]
    check(len(sid_row) == 1 and sid_row[0]["user_name_tok"] is None and sid_row[0]["actor_user_name_tok"] is None
          and sid_row[0]["device_hostname_idx"] == sid_row[0]["actor_computer_hostname_idx"] == index("hostname", one["device_hostname"]),
          "SID-only event has no user name; the machine added the member")
    for name in ("one_machine", "one_address", "one_address_two_spellings", "one_ipv6_two_spellings"):
        cls = "hostname" if name == "one_machine" else "ip"
        for w in P[name]["rows"]:
            n = {count(w["table"], w["source"], w["column"], cls, v) for v in P[name].get("spellings", [P[name][cls]])}
            check(n == {w["count"]}, f"{name}: {w['table']}/{w['source']} {w['column']}", n)
        total = sum(1 for t, rs in tables.items() for r in rs for c, v in r.items() if c.endswith("_idx") and v == index(cls, P[name][cls]))
        check(total == sum(w["count"] for w in P[name]["rows"]), f"{name}: no other row has this index", total)
    stamp = lambda x: dt.datetime.fromisoformat(x.replace("Z", "+00:00"))  # noqa: E731
    D = P["demo_incident"]
    for w in D["steps"]:
        hit = [r for r in tables[w["table"]] if r["source"] == w["source"] and all(r[c] == v for c, v in w["equals"].items()) and all(r[c] == index(v["class"], v["value"]) for c, v in w["idx"].items())]
        inside = [r for r in hit if stamp(w["from"]) <= when(r) < stamp(w["to"])]
        check(len(inside) == w["count"], f"incident: {w['step']}", (len(inside), w["count"]))
    spray = [r for r in tables["authentication"] if r["src_endpoint_ip_idx"] == index("ip", D["spray_ip"])]
    check(len({r["user_name_idx"] for r in spray}) == D["sprayed_accounts"] and len(spray) == 93, "incident: accounts sprayed", len(spray))
    for v in ("workstation", "server", "linux_server", "gateway"):  # nothing but the incident on its machines
        out_of = [r for t, rs in tables.items() if "device_hostname_idx" in rs[0] and t != "user_directory" for r in rs
                  if r["device_hostname_idx"] == index("hostname", D[v]) and not stamp(D["from"]) <= when(r) < stamp(D["to"])]
        check(not out_of, f"incident: no other event on its {v}", len(out_of))
    if more:
        population(tables, planted, more)
    clear = "\n".join(TOKEN.sub("", x) for x in texts)
    gone = [v for v in P["near_misses"] if json.dumps(v, ensure_ascii=False)[1:-1] not in clear]
    check(not gone, f"{len(P['near_misses'])} near misses stay clear", gone)
    low = clear.lower()
    short = [v for v in planted["short_hostnames"] if re.search(r"(?<![a-z0-9])" + v + r"(?![a-z0-9])", low)]
    check(not short, "short host names are gone, as whole words", short)
    wrong = {(t, c.name) for t, table in ds.tables.items() for c in table.columns.values() if c.cls for r in tables[t]
             for m in TOKEN.finditer(r[c.name + "_tok"] or "") if m[1] != c.cls or TOKEN.fullmatch(r[c.name + "_tok"]) is None}
    check(not wrong, "a column holds whole tokens of its own class only", sorted(wrong))
    # What is still readable in a classed column, and which clear value stands for one machine only
    rest = {}
    for t, table in ds.tables.items():
        for c in table.columns.values():
            if c.cls:
                rest.setdefault(c.cls, set()).update(v for r in tables[t] for v in [r[c.name + "_tok"]] if v and not TOKEN.search(v))
    if "-v" in sys.argv:
        print("clear in classed columns", {k: sorted(v)[:40] for k, v in rest.items()})
    check(rest["ip"] <= {"127.0.0.1", "::1", "0.0.0.0", "::"} and not rest["device_id"] and not rest["address_part"] and not rest["contact_part"], "addresses and device IDs: only loopback and unspecified stay clear", rest)
    check(rest["hostname"] <= {"CORP", "CORP.EXAMPLE.COM", "NT AUTHORITY", "BUILTIN", "Builtin", "Window Manager", "Font Driver Host", "-"}, "host name columns: only the AD domain and built-in authorities stay clear", rest["hostname"])
    check(all(not v.isdigit() or int(v) < 1000 for v in rest["sid"]), "Unix IDs of people are tokens", rest["sid"])
    # A clear value on 5 rows or more that all come from one machine, while the column has several values: it could stand for the machine.
    for t, table in ds.tables.items():
        tied = {}
        for c, _, _ in table.schema:
            by = {}
            if c == "ingest_time" or c.endswith(("_tok", "_idx")) or "device_hostname_idx" not in tables[t][0]:
                continue
            for r in tables[t]:
                if isinstance(r[c], str) and not TOKEN.search(r[c]):
                    by.setdefault(r[c], []).append((r["source"], r["device_hostname_idx"]))
            hit = [v for v, w in by.items() if len(w) >= 5 and len(set(w)) == 1]
            if hit and len(by) > 1:
                tied[c] = sorted(hit)[:4]
        # event_code, message, severity, group_name: kinds of event that only a domain controller logs.
        # OS: a system that one machine only runs does point to it; clear, and documented as a residual.
        tied = {c: v for c, v in tied.items() if c not in ("metadata_event_code", "message", "severity", "group_name", "device_os_name", "device_os_version")}
        if t != "user_directory":  # one domain controller exports all of it
            check(not tied, f"{t}: no clear value stands for one machine", tied)
    look = [r for r in tables["user_directory"] if r["user_sid_idx"] == index("sid", P["sid_only"]["sid"])]
    check(len(look) == 1 and look[0]["user_name_idx"] == index("username", "priya.raman"), "user_directory resolves it")
    for col, vals in P["stays_clear"].items():
        have = {r.get(col) for t in tables.values() for r in t}
        check(set(vals) <= have, f"built-in values stay clear in {col}", set(vals) - have)
    used = "\n".join(json.dumps(r, default=str) for t in tables.values() for r in t)
    check(all(g in used for g in ("GRP-VPN-Users", "Remote Desktop Users")), "group names stay clear")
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
    NO_INDEX.update(ds.no_index_classes)
    check(True, "YAML parses and loads in normalize.py")
    pats = [r[k] for r in spec["field_rules"] for k in ("pattern", "only", "except_pattern") if k in r]
    pats += [o["regex"] for s in spec["sources"].values() for o in s["operators"] if "regex" in o]
    for p in pats:
        re.compile(p)
    check(all(re.compile(r["pattern"]).groups == 1 for r in spec["field_rules"] if "pattern" in r), f"{len(pats)} regexes compile; field patterns have one group")
    demo = ("--people", "300", "--days", "10")
    facts = [run(spec, ds, 0), run(spec, ds, 2000), run(spec, ds, 3000, *demo)]
    check(facts[0] == facts[1] == facts[2], "persona facts do not depend on --rows, --people and --days")
    check(digest("--rows", "500", *demo) == digest("--rows", "500", *demo), "same arguments, same bytes")
    print(f"{len(failures)} failures")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
