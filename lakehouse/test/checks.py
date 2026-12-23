"""Checks that need Spark; runs in the Spark container of one tenant. See e2e.sh.

  checks.py check|cap <tenant>
"""
import ipaddress
import json
import os
import re
import sys

import normalize
import session

DATASET = {"endpoint": "endpoint_security", "payments": "payments"}
CASE = {"endpoint": "SEC-1001", "payments": "FRD-2002"}


def check(ok, what, detail=""):
    print(("PASS " if ok else "FAIL ") + f"{TENANT}: {what}" + ("" if ok else f" [{str(detail)[:600]}]"), flush=True)


def strings(v):
    if isinstance(v, str):
        yield v
    elif isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from strings(x)
    elif isinstance(v, (list, tuple)):
        for x in v:
            yield from strings(x)
    elif v is not None:
        yield str(v)


def leaks(texts, planted):
    """Planted values present in clear. Tokens are removed first: ciphertext is random text."""
    blob = "\n".join({normalize.TOKEN.sub("~", t).lower() for t in texts})
    grams = {blob[i:i + 6] for i in range(len(blob) - 5)}   # most values are ruled out without a scan
    values = [(c, v) for c, vs in planted["sensitive"].items() for v in vs] + [("never", v) for v in planted["never_revealable"]]
    return [(c, v) for c, v in values if (len(v) < 6 or v.lower()[:6] in grams) and v.lower() in blob]


class Lake:
    def __init__(self):
        self.ds = normalize.load_dataset(f"/datasets/{DATASET[TENANT]}.yaml")
        self.spark = session.build("e2e")
        self.user = None
        self.fq = f"{TENANT}.{self.ds.namespace}"

    def q(self, sql, user=None):
        sql = sql.replace("$", self.fq + ".")
        if user is None:
            return [r.asDict(recursive=True) for r in self.spark.sql(sql).collect()]
        self.sign_in(user)
        return [r.asDict(recursive=True) for r in self.spark.sql(sql).collect()]

    def sign_in(self, user):
        """The functions of the session belong to the owner of one credential; tests switch owners."""
        if user != self.user:
            detok.register(self.spark, self.config(user))
            self.user = user

    def config(self, user):
        return detok.config_from_env(credential_dir=f"/creds/{user}")

    def error(self, sql, user):
        try:
            self.q(sql, user)
        except Exception as e:  # noqa: BLE001
            return str(e)
        return None

    def idx(self, cls, value, user):
        return detok.token_index(cls, value, self.config(user), self.spark)

    def rows_by_index(self, facts, cls, value, user, label):
        """facts: [{table, column, source, count}]: the same index finds the value in every table."""
        ix, got = self.idx(cls, value, user), []
        for f in facts:
            n = self.q(f"SELECT count(*) n FROM ${f['table']} WHERE {f['column']} = '{ix}' AND source = '{f['source']}'")[0]["n"]
            got.append(n)
        check(got == [f["count"] for f in facts], f"{label}: one index finds it in {len(facts)} places", (got, facts))


def same(v):
    """One spelling for all that share an index: see Normalize in internal/tokencrypto."""
    try:
        ip = ipaddress.ip_address(v)
        return str(getattr(ip, "ipv4_mapped", None) or ip)
    except ValueError:
        v = re.sub(r"[\s-]", "", v).casefold()
        return re.sub(r"^.*\\|@.*$", "", v)  # a logon name with or without its domain; emails differ before the @


def each_value_once(lake, table, names, case, may, may_not):
    """detok.reveal_columns gives every row the value detok gives it, spelling aside, and with the user's rights only."""
    cols = ", ".join(f"{n}_tok, {n}_idx" for n in names)
    n = lake.q(f"SELECT count(*) n FROM ${table}")[0]["n"]
    some = f"pmod(xxhash64(event_uid), {max(1, n // 400)}) = 0"  # about 400 rows: the hourly cap applies here too
    for user in (may, may_not):
        lake.sign_in(user)
        df = lake.spark.sql(f"SELECT event_uid, {cols} FROM {lake.fq}.{table} WHERE {some}")
        got = {r["event_uid"]: tuple(r[n] for n in names) for r in detok.reveal_columns(df, names, case).collect()}
        want = lake.q(f"SELECT event_uid, {', '.join(f'detok({n}_tok, {case!r}) {n}' for n in names)} FROM ${table} WHERE {some}", user)
        want = {r["event_uid"]: tuple(r[n] for n in names) for r in want}
        def fold(d):
            return {k: tuple(v if v is None or v.startswith("tok:") else same(v) for v in t) for k, t in d.items()}
        check(len(got) > 100 and fold(got) == fold(want), f"reveal_columns as {user}: same as detok in all {len(got)} rows",
              [(got.get(k), v) for k, v in want.items() if fold({0: got.get(k) or ()}) != fold({0: v})][:3])
        kept = sum(1 for t in got.values() if (t[-1] or "").startswith("tok:"))
        check((kept > 0) == (user == may_not), f"reveal_columns as {user}: {names[-1]} {'revealed' if user == may else 'stays a token'}", kept)



def storage(lake, planted):
    """What is stored: nothing in clear, nothing missing."""
    objs = lake.spark.read.format("binaryFile").option("recursiveFileLookup", "true").load(f"s3a://{lake.ds.bucket}/{lake.ds.landing_prefix}")
    texts = []
    for r in objs.select("content").collect():
        texts += strings(json.loads(normalize._gunzip(bytes(r["content"]))))
    n = sum(1 for t in texts for _ in normalize.TOKEN.finditer(t))
    check(texts and n > 100, f"landing bucket holds tokens ({n})")
    check(not (bad := leaks(texts, planted)), "no planted value is in clear in the landing bucket", bad[:5])
    rows, texts = {}, []
    for t in [*lake.ds.tables, normalize.UNMAPPED_TABLE]:
        rows[t] = lake.q(f"SELECT * FROM ${t}")
        texts += strings(rows[t])
    check(not (bad := leaks(texts, planted)), "no planted value is in clear in the Iceberg tables", bad[:5])
    # The same detector on revealed text must fire, or the two checks above prove nothing.
    who, some = ("alice", "authentication") if TENANT == "endpoint" else ("pam", "payment_events")
    seen = lake.q(f"SELECT detok_text(message, '{CASE[TENANT]}') m FROM ${some}", who)
    check(leaks([r["m"] or "" for r in seen], planted), "the leak check does find values once they are revealed")
    partial = []
    for t, tab in lake.ds.tables.items():
        empty = [c for c, _, _ in tab.schema if all(r[c] is None for r in rows[t])]
        check(rows[t] and not empty, f"{t}: {len(rows[t])} rows, {len(tab.schema)} columns, each filled somewhere", empty)
        for c in tab.columns.values():
            if c.cls and not c.indexed:
                stored = [r[c.name + "_tok"] for r in rows[t] if r[c.name + "_tok"]]
                bad = [v for v in stored if not normalize.TOKEN.fullmatch(v) or normalize.TOKEN.fullmatch(v)[2]]
                if bad or c.name + "_idx" in rows[t][0]:
                    check(False, f"{t}.{c.name}: a partial value is in clear or can be linked", bad[:3])
                partial.append(c.name)
            elif c.cls:
                wrong = [r[c.name + "_tok"][:14] for r in rows[t] if r[c.name + "_idx"] and not r[c.name + "_tok"].startswith(f"tok:{c.cls}:")]
                if wrong:
                    check(False, f"{t}.{c.name}: token of another class", wrong[:3])
    check(partial, f"{len(partial)} columns with partial values: tokens only, none has an index")
    idx_less = [m[0] for x in texts for m in normalize.TOKEN.finditer(x) if m[1] in lake.ds.no_index_classes and m[2]]
    check(not idx_less, "no token of a partial value carries an index, in text neither", idx_less[:2])
    reasons = {r["reason"] for r in rows[normalize.UNMAPPED_TABLE]}
    check(reasons == {"no_route"}, "unmapped records only lack a route; no bad values", reasons)
    return rows


def pushed(lake, table, column, value):
    plan = lake.spark._jvm.PythonSQLUtils.explainString(
        lake.spark.sql(f"SELECT * FROM {lake.fq}.{table} WHERE {column} = '{value}'")._jdf.queryExecution(), "formatted")
    return "BatchScan" in plan and f"{column} = '" in plan.split("BatchScan", 1)[1] and value in plan


def by_source(rows):
    out = {}
    for r in rows:
        out[r["source"]] = out.get(r["source"], 0) + 1
    return out


def endpoint(lake, planted, rows):
    p, case = planted["personas"], CASE["endpoint"]
    for t, want in planted["row_counts"].items():
        want = {k: v for k, v in want.items() if k != "total"}
        check(by_source(rows[t]) == want, f"{t}: row count per source {want}", by_source(rows[t]))

    a = p["same_user_everywhere"]
    ids = {lake.idx("username", s, "alice") for s in a["spellings"]}
    check(len(ids) == 1, f"{len(a['spellings'])} spellings of one logon name have one index")
    ix = ids.pop()
    for t, want in a["rows_by_user_name_idx"].items():
        got = by_source(lake.q(f"SELECT source FROM ${t} WHERE user_name_idx = '{ix}'"))
        check(got == want, f"one user followed by index in {t}: {want}", got)
    check(pushed(lake, "authentication", "user_name_idx", ix), "the index filter is pushed down to Iceberg")

    r = lake.q(f"""SELECT detok(user_name_tok, '{case}') u, detok(user_sid_tok, '{case}') s, detok(user_full_name_tok, '{case}') n,
                   detok(user_email_addr_tok, '{case}') e FROM $user_directory WHERE user_name_idx = '{ix}'""", "alice")
    check(r and r[0] == {"u": a["username"], "s": a["sid"], "n": a["person_name"], "e": a["email"]},
          "cyber-analyst reveals user name, SID, name and email", r)

    s = p["sid_only"]
    # As-of join: the newest directory version not after the event.
    hx = lake.idx("hostname", s["device_hostname"], "alice")
    sql = f"""SELECT e.user_name_tok event_name, detok(d.user_name_tok, '{case}') u, detok(d.user_full_name_tok, '{case}') n, detok(e.user_sid_tok, '{case}') s
              FROM $account_change e JOIN $user_directory d ON d.user_sid_idx = e.user_sid_idx AND d.valid_from <= e.event_time
              WHERE e.user_name_tok IS NULL AND e.metadata_event_code = '{s['event_code']}' AND e.device_hostname_idx = '{hx}'
              AND d.valid_from = (SELECT max(v.valid_from) FROM $user_directory v WHERE v.user_sid_idx = e.user_sid_idx AND v.valid_from <= e.event_time)"""
    r = lake.q(sql, "alice")
    check([(x["event_name"], x["u"], x["n"], x["s"]) for x in r] == [(None, s["resolves_to_username"], s["resolves_to_person_name"], s["sid"])],
          "an event with only a SID resolves to the account through user_directory", r)

    m = p["renamed_user"]
    sx = lake.idx("sid", m["sid"], "alice")
    r = lake.q(f"SELECT DISTINCT detok(user_name_tok, '{case}') u FROM $authentication WHERE user_sid_idx = '{sx}'", "alice")
    check({x["u"].lower() for x in r} == {m["old_username"], m["new_username"]}, "a renamed user: one SID, both logon names", r)

    f = p["brute_force"]
    bx, ax = lake.idx("username", f["username"], "tina"), lake.idx("ip", f["src_endpoint_ip"], "tina")
    r = lake.q(f"""SELECT count_if(status_id = 2) f, count_if(status_id = 1) s, detok(first(user_name_tok), '{case}') u,
                   detok(first(src_endpoint_ip_tok), '{case}') ip, detok(first(device_hostname_tok), '{case}') h
                   FROM $authentication WHERE user_name_idx = '{bx}' AND src_endpoint_ip_idx = '{ax}'""", "tina")
    check(r == [{"f": f["failures"], "s": f["successes"], "u": f["username"], "ip": f["src_endpoint_ip"], "h": f["device_hostname"]}],
          "soc-tier1 finds the brute force by address; sees user, address and host", r)
    lake.rows_by_index(p["one_address"]["rows"], "ip", p["one_address"]["ip"], "tina", "one IP address")
    lake.rows_by_index(p["one_machine"]["rows"], "hostname", p["one_machine"]["hostname"], "tina", "one machine, short and full name")
    each_value_once(lake, "authentication", ["user_name", "src_endpoint_ip", "user_sid"], case, "alice", "tina")
    v6 = p["one_ipv6_two_spellings"]
    check(len({lake.idx("ip", x, "tina") for x in v6["spellings"]}) == 1, "two spellings of one IPv6 address have one index")
    e = lake.idx_error("sid", a["sid"], "tina")
    check(e is not None and "lacks this right" in e, "soc-tier1 may not search by SID", e)

    cols = f"detok(user_name_tok, '{case}') u, detok(user_sid_tok, '{case}') s, detok(user_full_name_tok, '{case}') n, detok(user_email_addr_tok, '{case}') e"
    r = lake.q(f"SELECT {cols} FROM $user_directory", "tina")
    check(all(not x["u"].startswith("tok:") for x in r) and all(x[c].startswith("tok:") for x in r for c in "sne" if x[c]),
          "soc-tier1 sees user names; SID, name and email stay tokens", r[:1])
    for col, vals in p["stays_clear"].items():
        got = {x[col] for t in rows for x in rows[t] if x.get(col) in vals and x[col[:-4] + "_idx"] is None}
        check(got == set(vals), f"exceptions stay readable in {col}: {len(vals)}", set(vals) - got)
    refusals(lake, "$user_directory", "user_name_tok")
    r = lake.q(f"SELECT detok_text(message, '{case}') m FROM $authentication WHERE user_name_idx = '{ix}' AND source = 'syslog'", "tina")
    check(r and any(a["username"] in (x["m"] or "") for x in r), "tokens inside free text are revealed by detok_text", r[:1])
    sample(rows["user_directory"][0]["user_name_tok"])


def payments(lake, planted, rows):
    p, case = planted["personas"], CASE["payments"]
    for t, want in p["totals"]["table_rows"].items():
        check(len(rows[t]) == want, f"{t}: {want} rows", len(rows[t]))

    c = p["one_card"]
    known = c["event_ids"]["payment_gateway"][0]   # start from one event: BIN and last four cannot be searched
    r = lake.q(f"SELECT card_idx, source, detok(card_tok, '{case}') v FROM $payment_events WHERE card_idx = (SELECT card_idx FROM $payment_events WHERE event_id = '{known}')", "pam")
    hit = [x for x in r if x["v"].replace(" ", "").replace("-", "") == c["card"]]
    ids = {x["card_idx"] for x in hit}
    want = {k: v for k, v in c["expected_rows_by_source"].items() if k != "dispute_service"}
    check(len(ids) == 1 and by_source(hit) == want, f"one card in every spelling, by index: {want}", (ids, by_source(hit)))
    n = lake.q(f"SELECT count(*) n FROM $chargebacks WHERE card_idx = '{next(iter(ids), '')}'")[0]["n"]
    check(n == c["expected_rows"]["chargebacks"], "the same card index finds its chargeback", n)

    f = p["refund_and_chargeback"]
    r = lake.q(f"""SELECT (SELECT count(*) FROM $payment_events WHERE transaction_id = '{f['transaction_id']}') pe,
                   (SELECT count(*) FROM $chargebacks WHERE transaction_id = '{f['transaction_id']}') cb""")
    check(r[0] == {"pe": f["expected_rows"]["payment_events"], "cb": f["expected_rows"]["chargebacks"]}, "refund and chargeback join on the transaction", r)
    r = lake.q(f"SELECT DISTINCT detok(customer_email_tok, '{case}') e FROM $payment_events WHERE transaction_id = '{f['transaction_id']}'", "frank")
    check([x["e"].lower() for x in r] == [f["customer_email"]], "fraud-analyst reveals the customer's email", r)

    u = p["cross_source_customer"]
    ix = {lake.idx("email", e, "frank") for e in (u["email"], u["email_in_legacy"])}
    check(len(ix) == 1, "two spellings of one email have one index")
    ix = ix.pop()
    got = by_source(lake.q(f"SELECT source FROM $payment_events WHERE customer_email_idx = '{ix}' UNION ALL SELECT source FROM $payouts WHERE beneficiary_email_idx = '{ix}'"))
    check(got == u["expected_rows_by_source"], f"one customer across three sources {got}", got)
    check(pushed(lake, "payment_events", "customer_email_idx", ix), "the index filter is pushed down to Iceberg")
    r = lake.q(f"SELECT DISTINCT detok(beneficiary_iban_tok, '{case}') i FROM $payouts WHERE beneficiary_email_idx = '{ix}'", "pam")
    check([x["i"].replace(" ", "") for x in r] == [u["iban"]], "payments-investigator reveals the IBAN", r)

    each_value_once(lake, "payment_events", ["customer_email", "card"], case, "pam", "frank")

    m = p["near_misses"]
    r = lake.q(f"SELECT {', '.join(m['clear_columns'])}, message FROM $payment_events WHERE event_id = '{m['event_id']}'")
    check(len(r) == 1 and all((None if r[0][k] is None else str(r[0][k])) == v for k, v in m["clear_columns"].items()) and r[0]["message"] == m["clear_message"],
          "order IDs, amounts and nanosecond times that look like cards stay clear", r)
    tp = p["truncated_pan"]
    r = lake.q(f"SELECT card_tok, card_idx, detok(card_tok, '{case}') v FROM $payment_events WHERE event_id = '{tp['event_id']}'", "pam")
    check(len(r) == 1 and r[0]["card_tok"].startswith("tok:card_part:") and r[0]["card_idx"] is None and r[0]["v"] == tp["card"],
          "an already truncated card number is a token without an index", r)
    pt = p["partial_in_text"]
    r = lake.q(f"SELECT message FROM ${pt['table']} WHERE event_id = '{pt['event_id']}'")
    got = normalize.TOKEN.sub(lambda m: f"<{m[1]}>", r[0]["message"]) if r else None
    check(got == pt["message_with_each_token_as_its_class"], "partial values inside text are tokens", got)
    raw = [r for r in rows["payment_events"] if r["event_id"] in p["masked_fields"]["event_ids"].values()]
    check(len(raw) == 2 and all("[REDACTED:" in str(r) for r in raw), "security codes, PIN blocks and track data are masked, not tokenized", len(raw))

    cols = f"detok(card_last4_tok, '{case}') l, detok(client_ip_tok, '{case}') i, detok(card_tok, '{case}') c, detok(card_expiry_tok, '{case}') x, detok(customer_email_tok, '{case}') e, detok(cardholder_name_tok, '{case}') n"
    sql = f"SELECT {cols} FROM $payment_events WHERE card_idx IS NOT NULL AND card_expiry_tok IS NOT NULL AND card_last4_tok IS NOT NULL AND client_ip_tok LIKE 'tok:%' AND customer_email_idx IS NOT NULL AND cardholder_name_idx IS NOT NULL LIMIT 50"
    r = lake.q(sql, "frank")
    check(r and all(x["c"].startswith("tok:card:") and x["x"].startswith("tok:card_expiry:") and x["l"].startswith("tok:card_part:")
                  and "@" in x["e"] and not x["n"].startswith("tok:") and not x["i"].startswith("tok:") for x in r),
          "fraud-analyst sees email, name and IP; card, last four and expiry stay tokens", r[:1])
    r = lake.q(sql, "pam")
    check(r and all(not v.startswith("tok:") for x in r for v in x.values()), "payments-investigator sees card, last four and expiry too", r[:1])
    e = lake.idx_error("card", c["card"], "pam")
    check(e is not None and "lacks this right" in e, "nobody may look up a guessed card number by index", e)
    e = lake.idx_error("card_part", "4242", "pam")
    check(e is not None, "nobody can get an index for the last four digits", e)
    refusals(lake, "$payment_events", "card_tok")
    sample(next(r["card_tok"] for r in rows["payment_events"] if r["card_idx"]))


def refusals(lake, table, column):
    case = CASE[TENANT]
    ok = "alice" if TENANT == "endpoint" else "pam"
    one = f"SELECT detok({column}, %s) v FROM {table} WHERE {column} LIKE 'tok:%%'"
    for label, arg in (("no case ID", "NULL"), ("a malformed case ID", "'just looking'")):
        e = lake.error(one % arg, ok)
        check(e is not None and "case ID" in e, f"{label}: the query fails", e)
    broken = f"SELECT detok(concat(substr({column}, 1, length({column}) - 9), 'AAAAAAAA~'), '{case}') v FROM {table} WHERE {column} LIKE 'tok:%' LIMIT 1"
    e = lake.error(broken, ok)
    check(e is not None and "tampered" in e, "a changed token fails the query", e)
    # Another person's token beside one's own certificate, as a thief of the token alone would have it.
    other = "tina" if TENANT == "endpoint" else "frank"
    mixed = detok.Config(os.environ["DETOK_URL"], detok.CredentialFiles(f"/creds/{other}/cert.pem", f"/creds/{other}/key.pem", f"/creds/{ok}/token"),
                         ca_file=os.environ["DETOK_CA_FILE"])
    try:
        detok.token_index("email", "x@example.com", mixed, lake.spark)
        e = None
    except detok.DetokError as x:
        e = str(x)
    check(e is not None and "not bound" in e, "a token with somebody else's certificate is refused", e)


def sample(token):
    """For host_checks.py: a token to try against the other tenant's detokenizer."""
    print("SAMPLE " + token)


def cap(lake):
    t, col, who = ("authentication", "user_name_tok", "alice") if TENANT == "endpoint" else ("payment_events", "customer_email_tok", "frank")
    e = lake.error(f"SELECT detok({col}, '{CASE[TENANT]}') v FROM ${t} WHERE {col} LIKE 'tok:%'", who)
    check(e is not None and "volume cap" in e, "over the hourly cap (20) the query fails", e)
    r = lake.q(f"SELECT detok({col}, '{CASE[TENANT]}') v FROM (SELECT {col} FROM ${t} WHERE {col} LIKE 'tok:%' LIMIT 5)", who)
    check(len(r) == 5 and not any(v["v"].startswith("tok:") for v in r), "a small query under the cap still works", r)


def main():
    global TENANT, detok
    what, TENANT = sys.argv[1:3]
    lake = Lake()
    import detok

    def idx_error(cls, value, user):
        try:
            lake.idx(cls, value, user)
        except detok.DetokError as e:
            return str(e)
    lake.idx_error = idx_error
    if what == "cap":
        return cap(lake)
    with open("/work/planted.json", encoding="utf-8") as f:
        planted = json.load(f)
    rows = storage(lake, planted)
    {"endpoint": endpoint, "payments": payments}[TENANT](lake, planted, rows)
    print("DONE")


if __name__ == "__main__":
    main()
