"""What revealing costs, from one request to every row of the table. Prints one JSON line per result.

  revealtest.py [--repeat 3]

demo.sh starts it. To compare two versions, run it with each in turn, more than once: other work on the machine changes
the times by more than some improvements do.
"""
import argparse
import json
import os
import statistics
import time

import detok
import session
from memtest import CASE, COLS, TABLE, TENANT, USER, Peak


def out(**kw):
    print("REVEAL " + json.dumps(dict(tenant=TENANT, **kw)), flush=True)


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repeat", type=int, default=3)
    a = p.parse_args()
    spark = session.build("revealtest")
    cfg = detok.config_from_env(credential_dir=f"/creds/{USER}")
    detok.register(spark, cfg)
    toks = [r[0] for r in spark.sql(f"SELECT {COLS[0]}_tok FROM {TABLE} WHERE {COLS[0]}_tok IS NOT NULL LIMIT 5000").collect()]
    client = detok.Client(cfg, None, "revealtest")
    for n, times in ((1, 40), (1000, 20), (5000, 20)):
        ts = []
        for i in range(times):
            t = time.perf_counter()
            client.reveal(CASE, toks[i:i + n] if n == 1 else toks[:n])
            ts.append(time.perf_counter() - t)
        out(test="request", tokens=n, median_ms=round(1000 * statistics.median(ts), 1))

    def run(name, make, rows, repeat):
        peak, ts = Peak(), []
        peak.start()
        for _ in range(repeat + 1):  # the first is the warm-up
            t = time.time()
            make().write.format("noop").mode("overwrite").save()
            ts.append(time.time() - t)
        peak.end.set()
        peak.join()
        out(test=name, rows=rows, median_s=round(statistics.median(ts[1:]), 2), min_s=round(min(ts[1:]), 2), python_peak_mb=round(peak.python))

    # Columns ascending: Spark keeps idle Python workers, which would count for a smaller query after a larger one.
    table, total = spark.table(TABLE), spark.table(TABLE).count()
    for rows in (1000, 100000, total):
        src = TABLE if rows == total else f"(SELECT * FROM {TABLE} WHERE pmod(xxhash64(event_uid), {total}) < {rows})"
        for n in (0, 1) if rows < total else (0, 1, 2, 3):
            sel = ", ".join(f"detok({c}_tok, '{CASE}') {c}" if i < n else f"{c}_tok" for i, c in enumerate(COLS))
            run(f"{n} columns", lambda: spark.sql(f"SELECT event_time, {sel} FROM {src}"), rows, a.repeat)
    if hasattr(detok, "reveal_columns"):
        for n in (1, 3):
            names = list(COLS[:n])
            run(f"{n} columns, each value once", lambda: detok.reveal_columns(table.select("event_time", *[x for c in names for x in (c + "_tok", c + "_idx")]), names, CASE), total, a.repeat)
    print("DONE")


main()
