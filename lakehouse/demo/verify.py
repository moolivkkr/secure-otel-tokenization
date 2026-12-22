"""Is the loaded demo data complete? Compares the storyline with planted.json. Prints PASS or FAIL per fact."""
import json
import os
import sys

import detok
import session

TENANT = os.environ["LAKE_TENANTS"]
failed = 0


def check(ok, what, detail=""):
    global failed
    failed += not ok
    print(("PASS " if ok else "FAIL ") + f"{TENANT}: {what}" + ("" if ok else f" [{str(detail)[:300]}]"), flush=True)


def main():
    spark = session.build("verify")
    with open("/state/planted.json", encoding="utf-8") as f:
        planted = json.load(f)
    cfg = detok.config_from_env(credential_dir="/creds/" + ("alice" if TENANT == "endpoint" else "pam"))
    detok.register(spark, cfg)
    ns = f"{TENANT}." + ("security" if TENANT == "endpoint" else "payments")
    seen = {}

    def idx(cls, v):
        if (cls, v) not in seen:
            seen[cls, v] = detok.token_index(cls, v, cfg, spark)
        return seen[cls, v]

    def count(table, where):
        return spark.sql(f"SELECT count(*) FROM {ns}.{table} WHERE {where}").first()[0]

    if TENANT == "endpoint":
        for t, want in planted["row_counts"].items():
            n = count(t, "true")
            check(n == want["total"], f"{t}: {n} rows", want["total"])
        for s in planted["personas"]["demo_incident"]["steps"]:
            w = [f"source = '{s['source']}'", f"event_time >= TIMESTAMP '{s['from']}'", f"event_time < TIMESTAMP '{s['to']}'"]
            w += [f"{c} = '{idx(v['class'], v['value'])}'" for c, v in s["idx"].items()]
            w += [f"{c} = '{v}'" for c, v in s["equals"].items()]
            n = count(s["table"], " AND ".join(w))
            check(n == s["count"], f"incident: {s['step']} ({s['count']})", n)
    else:
        p = planted["personas"]
        for t, want in p["totals"]["table_rows"].items():
            n = count(t, "true")
            check(n == want, f"{t}: {n} rows", want)
        f = p["demo_fraud"]
        for label, col, cls, v in (("device", "device_id_idx", "device_id", f["device_id"]), ("address", "client_ip_idx", "ip", f["ip"])):
            n = count("payment_events", f"{col} = '{idx(cls, v)}'")
            check(n == f["expected_rows"]["payment_events"], f"fraud: {n} payment events by {label}", f["expected_rows"])
        ids = ", ".join(f"'{x['transaction_id']}'" for x in f["purchases"])
        n = count("chargebacks", f"transaction_id IN ({ids})")
        check(n == f["expected_rows"]["chargebacks"], f"fraud: {n} chargeback events", f["expected_rows"])
        mail = idx("email", f["payouts"][0]["beneficiary_email"])
        iban = spark.sql(f"SELECT DISTINCT beneficiary_iban_idx i, detok(beneficiary_iban_tok, 'FRD-2002') v FROM {ns}.payouts WHERE beneficiary_email_idx = '{mail}'").collect()
        check({r["v"].replace(" ", "") for r in iban} == {f["mule_iban"]}, "fraud: the IBAN is revealed", iban)
        n = count("payouts", f"beneficiary_iban_idx = '{iban[0]['i']}'") if iban else 0
        check(n == f["expected_rows"]["payouts"], f"fraud: {n} payout events to one IBAN", f["expected_rows"])
    n = spark.sql(f"SELECT count(*) FROM {ns}.unmapped_events WHERE reason <> 'no_route'").first()[0]
    check(n == 0, "no record was unreadable or had a bad value", n)
    print("DONE")
    sys.exit(1 if failed else 0)


main()
