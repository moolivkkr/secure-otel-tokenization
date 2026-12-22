"""Checks that need Spark; runs in the Spark container of one tenant. See e2e.sh.

  checks.py check|cap <tenant>
"""
import json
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
    blob = normalize.TOKEN.sub("~", "\n".join(texts)).lower()
    values = [(c, v) for c, vs in planted["sensitive"].items() for v in vs] + [("never", v) for v in planted["never_revealable"]]
    return [(c, v) for c, v in values if v.lower() in blob]


class Lake:
    def __init__(self):
        self.ds = normalize.load_dataset(f"/datasets/{DATASET[TENANT]}.yaml")
        self.spark = session.build("e2e")
        self.fq = f"{TENANT}.{self.ds.namespace}"

    def q(self, sql, user=None):
        sql = sql.replace("$", self.fq + ".")
        if user is None:
            return [r.asDict(recursive=True) for r in self.spark.sql(sql).collect()]
        with detok.as_user(self.spark, user):
            return [r.asDict(recursive=True) for r in self.spark.sql(sql).collect()]

    def error(self, sql, user):
        try:
            self.q(sql, user)
        except Exception as e:  # noqa: BLE001
            return str(e)
        return None

    def idx(self, cls, value, user):
        with detok.as_user(self.spark, user):
            return detok.token_index(cls, value, spark=self.spark)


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
    for t, tab in lake.ds.tables.items():
        empty = [c for c, _, _ in tab.schema if all(r[c] is None for r in rows[t])]
        check(rows[t] and not empty, f"{t}: {len(rows[t])} rows, {len(tab.schema)} columns, each filled somewhere", empty)
        for c in tab.columns.values():
            if c.cls:
                wrong = [r[c.name + "_tok"][:14] for r in rows[t] if r[c.name + "_idx"] and not r[c.name + "_tok"].startswith(f"tok:{c.cls}:")]
                if wrong:
                    check(False, f"{t}.{c.name}: token of another class", wrong[:3])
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
    sql = f"""SELECT e.user_name_tok event_name, detok(d.user_name_tok, '{case}') u, detok(d.user_full_name_tok, '{case}') n, detok(e.user_sid_tok, '{case}') s
              FROM $account_change e JOIN $user_directory d ON d.user_sid_idx = e.user_sid_idx AND d.valid_from <= e.event_time
              WHERE e.user_name_tok IS NULL AND e.metadata_event_code = '{s['event_code']}' AND e.device_hostname = '{s['device_hostname']}'
              AND d.valid_from = (SELECT max(v.valid_from) FROM $user_directory v WHERE v.user_sid_idx = e.user_sid_idx AND v.valid_from <= e.event_time)"""
    r = lake.q(sql, "alice")
    check([(x["event_name"], x["u"], x["n"], x["s"]) for x in r] == [(None, s["resolves_to_username"], s["resolves_to_person_name"], s["sid"])],
          "an event with only a SID resolves to the account through user_directory", r)

    m = p["renamed_user"]
    sx = lake.idx("sid", m["sid"], "alice")
    r = lake.q(f"SELECT DISTINCT detok(user_name_tok, '{case}') u FROM $authentication WHERE user_sid_idx = '{sx}'", "alice")
    check({x["u"].lower() for x in r} == {m["old_username"], m["new_username"]}, "a renamed user: one SID, both logon names", r)

    f = p["brute_force"]
    bx = lake.idx("username", f["username"], "tina")
    r = lake.q(f"""SELECT count_if(status_id = 2) f, count_if(status_id = 1) s, detok(first(user_name_tok), '{case}') u
                   FROM $authentication WHERE user_name_idx = '{bx}' AND src_endpoint_ip = '{f['src_endpoint_ip']}'""", "tina")
    check(r == [{"f": f["failures"], "s": f["successes"], "u": f["username"]}], "soc-tier1 finds the brute force and the user name", r)

    cols = f"detok(user_name_tok, '{case}') u, detok(user_sid_tok, '{case}') s, detok(user_full_name_tok, '{case}') n, detok(user_email_addr_tok, '{case}') e"
    r = lake.q(f"SELECT {cols} FROM $user_directory", "tina")
    check(all(not x["u"].startswith("tok:") for x in r) and all(x[c].startswith("tok:") for x in r for c in "sne" if x[c]),
          "soc-tier1 sees user names; SID, name and email stay tokens", r[:1])
    want = set(p["stays_clear"]["user_name_tok"])
    got = {x["user_name_tok"] for t in ("authentication", "process_activity") for x in rows[t] if x["user_name_idx"] is None and x["user_name_tok"]}
    check(want <= got, "built-in accounts stay readable", want - got)
    nobody(lake, f"SELECT {cols} FROM $user_directory", "$user_directory", "user_name_tok")
    r = lake.q(f"SELECT detok_text(message, '{case}') m FROM $authentication WHERE user_name_idx = '{ix}' AND source = 'syslog'", "tina")
    check(r and any(a["username"] in (x["m"] or "") for x in r), "tokens inside free text are revealed by detok_text", r[:1])
    sample(rows["user_directory"][0]["user_name_tok"])


def payments(lake, planted, rows):
    p, case = planted["personas"], CASE["payments"]
    for t, want in p["totals"]["table_rows"].items():
        check(len(rows[t]) == want, f"{t}: {want} rows", len(rows[t]))

    c = p["one_card"]
    r = lake.q(f"SELECT card_idx, source, detok(card_tok, '{case}') v FROM $payment_events WHERE card_bin = '{c['bin']}' AND card_last4 = '{c['last4']}' AND card_idx IS NOT NULL", "pam")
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

    m = p["near_misses"]
    r = lake.q(f"SELECT {', '.join(m['clear_columns'])}, message FROM $payment_events WHERE event_id = '{m['event_id']}'")
    check(len(r) == 1 and all((None if r[0][k] is None else str(r[0][k])) == v for k, v in m["clear_columns"].items()) and r[0]["message"] == m["clear_message"],
          "order IDs, amounts and nanosecond times that look like cards stay clear", r)
    tp = p["truncated_pan"]
    r = lake.q(f"SELECT card_tok, card_idx FROM $payment_events WHERE event_id = '{tp['event_id']}'")
    check(r == [{"card_tok": tp["card_tok"], "card_idx": None}], "an already truncated card number is kept as it is", r)
    raw = [r for r in rows["payment_events"] if r["event_id"] in p["masked_fields"]["event_ids"].values()]
    check(len(raw) == 2 and all("[REDACTED:" in str(r) for r in raw), "security codes, PIN blocks and track data are masked, not tokenized", len(raw))

    cols = f"detok(card_tok, '{case}') c, detok(card_expiry_tok, '{case}') x, detok(customer_email_tok, '{case}') e, detok(cardholder_name_tok, '{case}') n"
    sql = f"SELECT {cols} FROM $payment_events WHERE card_idx IS NOT NULL AND card_expiry_idx IS NOT NULL AND customer_email_idx IS NOT NULL AND cardholder_name_idx IS NOT NULL LIMIT 50"
    r = lake.q(sql, "frank")
    check(r and all(x["c"].startswith("tok:card:") and x["x"].startswith("tok:card_expiry:") and "@" in x["e"] and not x["n"].startswith("tok:") for x in r),
          "fraud-analyst sees email and name; card and expiry stay tokens", r[:1])
    r = lake.q(sql, "pam")
    check(r and all(not v.startswith("tok:") for x in r for v in x.values()), "payments-investigator sees card and expiry too", r[:1])
    e = lake.idx_error("card", c["card"], "pam")
    check(e is not None and "lacks this right" in e, "nobody may look up a guessed card number by index", e)
    nobody(lake, sql, "$payment_events", "card_tok")
    sample(next(r["card_tok"] for r in rows["payment_events"] if r["card_idx"]))


def nobody(lake, sql, table, column):
    case = CASE[TENANT]
    for who, why in (("nora", "a user without grants"), ("mallory", "an unknown user"), ("svc.spark-lakehouse", "the Spark service itself")):
        r = lake.q(sql, who)
        check(r and all(v is None or v.startswith("tok:") for x in r for v in x.values()), f"{why} gets tokens only", r[:1])
    ok = "alice" if TENANT == "endpoint" else "pam"
    one = f"SELECT detok({column}, %s) v FROM {table} WHERE {column} LIKE 'tok:%%'"
    for label, arg in (("no case ID", "NULL"), ("a malformed case ID", "'just looking'")):
        e = lake.error(one % arg, ok)
        check(e is not None and "case ID" in e, f"{label}: the query fails", e)
    broken = f"SELECT detok(concat(substr({column}, 1, length({column}) - 9), 'AAAAAAAA~'), '{case}') v FROM {table} WHERE {column} LIKE 'tok:%' LIMIT 1"
    e = lake.error(broken, ok)
    check(e is not None and "tampered" in e, "a changed token fails the query", e)
    e = lake.error(f"SELECT detok({column}, '{case}') v FROM {table} WHERE {column} LIKE 'tok:%'", None)
    check(e is not None, "no signed-in user: the query fails", e)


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
    detok.register(lake.spark)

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
