"""Query and reveal performance over the demo tables of one tenant. Prints one JSON line per result.

  loadtest.py [--repeat 5] [--max-values 100000]

Every number is the median over --repeat runs after one warm-up run (first run reported as "first").
Reveals write to Spark's no-op sink, so that neither collect() nor the terminal is measured, and every
run is compared with the same query without detok.
"""
import argparse
import concurrent.futures
import json
import os
import statistics
import time

import detok
import session

TENANT = os.environ["LAKE_TENANTS"]
E = TENANT == "endpoint"
NS = "endpoint.security" if E else "payments.payments"
TABLE, CASE = (f"{NS}.authentication", "SEC-1001") if E else (f"{NS}.payment_events", "FRD-2002")
USER, CLS, IDX, VALUE = ("alice", "username", "user_name_idx", "tara.nguyen") if E else ("pam", "ip", "client_ip_idx", "2001:db8:f4a:7d::66")
TOKEN = ("user_name_tok", "user_name_idx") if E else ("customer_email_tok", "customer_email_idx")


def out(**kw):
    print("LOAD " + json.dumps(dict(tenant=TENANT, **kw)), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repeat", type=int, default=5)
    p.add_argument("--max-values", type=int, default=100000)
    a = p.parse_args()
    spark = session.build("loadtest")
    cfg = detok.config_from_env(credential_dir=f"/creds/{USER}")
    detok.register(spark, cfg)

    def timed(sql, sink=True, repeat=a.repeat):
        ts = []
        for _ in range(repeat + 1):
            t = time.time()
            df = spark.sql(sql)
            df.write.format("noop").mode("overwrite").save() if sink else df.collect()
            ts.append(time.time() - t)
        return dict(first_s=round(ts[0], 2), median_s=round(statistics.median(ts[1:]), 2), min_s=round(min(ts[1:]), 2), max_s=round(max(ts[1:]), 2))

    for (t,) in spark.sql(f"SHOW TABLES IN {NS}").select("tableName").collect():
        r = spark.sql(f"SELECT sum(record_count) r, count(*) f, sum(file_size_in_bytes) b FROM {NS}.{t}.files").first()
        out(test="storage", table=t, rows=r["r"] or 0, files=r["f"], mb=round((r["b"] or 0) / 1e6, 1))

    # Find one value: by index, and the same answer with the index filter hidden from Iceberg.
    ix = detok.token_index(CLS, VALUE, cfg, spark)
    out(test="find", how="index filter", **timed(f"SELECT * FROM {TABLE} WHERE {IDX} = '{ix}'"))
    out(test="find", how="full scan of the same columns", **timed(f"SELECT * FROM {TABLE} WHERE concat({IDX}, '') = '{ix}'"))
    out(test="aggregate", how="count distinct by index over all rows, reveal top 10", **timed(
        f"SELECT detok(t, '{CASE}') v, n FROM (SELECT first({TOKEN[0]}) t, count(*) n FROM {TABLE} WHERE {TOKEN[1]} IS NOT NULL GROUP BY {TOKEN[1]} ORDER BY n DESC LIMIT 10)"))

    # Reveal N distinct tokens. Each row holds its own token, also where the value repeats.
    n = 100
    while n <= a.max_values:
        src = f"(SELECT {TOKEN[0]} t FROM {TABLE} WHERE {TOKEN[1]} IS NOT NULL LIMIT {n})"
        have = spark.sql(f"SELECT count(DISTINCT t) FROM {src}").first()[0]
        rep = max(2, a.repeat if n < 50000 else 3)
        base, got = timed(f"SELECT t FROM {src}", repeat=rep), timed(f"SELECT detok(t, '{CASE}') v FROM {src}", repeat=rep)
        out(test="reveal", tasks=1, tokens=have, read_only_s=base["median_s"], values_per_s=round(have / got["median_s"]), **got)
        if n >= 10000:  # LIMIT gives one task; the same work spread over 8, as a query without LIMIT does
            wide = f"(SELECT /*+ REPARTITION(8) */ t FROM {src})"
            base, got = timed(f"SELECT t FROM {wide}", repeat=rep), timed(f"SELECT detok(t, '{CASE}') v FROM {wide}", repeat=rep)
            out(test="reveal", tasks=8, tokens=have, read_only_s=base["median_s"], values_per_s=round(have / got["median_s"]), **got)
        if have < n:
            break
        n *= 10

    # Several analysts at once: find one value by index and reveal the rows found.
    values = [r[0] for r in spark.sql(f"SELECT DISTINCT {TOKEN[1]} FROM {TABLE} WHERE {TOKEN[1]} IS NOT NULL LIMIT 200").collect()]

    def one(i):
        t = time.time()
        spark.sql(f"SELECT event_time, detok({TOKEN[0]}, '{CASE}') v FROM {TABLE} WHERE {TOKEN[1]} = '{values[i % len(values)]}' LIMIT 100").collect()
        return time.time() - t

    one(0)
    for k in (1, 4, 8, 16):
        jobs, t = max(16, 3 * k), time.time()
        with concurrent.futures.ThreadPoolExecutor(k) as pool:
            ts = sorted(pool.map(one, range(k * 1000, k * 1000 + jobs)))
        out(test="concurrent", at_once=k, queries=jobs, p50_s=round(statistics.median(ts), 2), p95_s=round(ts[int(0.95 * (len(ts) - 1))], 2),
            queries_per_minute=round(60 * jobs / (time.time() - t)))
    print("DONE")


main()
