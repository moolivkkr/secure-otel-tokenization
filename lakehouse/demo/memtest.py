"""Memory and time of a query by number of rows, with and without detok. One JSON line per query.

  memtest.py [--rows 1000,10000,100000,1000000] [--repeat 2]

demo.sh starts it once per Spark memory size. Two ways to use a result:
  stream   rows go to a sink that discards them, as when a job writes a table or a user pages through
  collect  all rows are brought to the driver, as toPandas() or collect() do
heap_peak_mb is the JVM heap at its highest, garbage included, so it follows the memory Spark is given;
python_peak_mb is all Python workers together. An out-of-memory error is a result too: ok = false.
"""
import argparse
import glob
import json
import os
import threading
import time

import detok
import session

TENANT = os.environ["LAKE_TENANTS"]
E = TENANT == "endpoint"
TABLE, CASE, USER = ("endpoint.security.authentication", "SEC-1001", "alice") if E else ("payments.payments.payment_events", "FRD-2002", "pam")
COLS = ("user_name", "device_hostname", "src_endpoint_ip") if E else ("customer_email", "cardholder_name", "card")


def rss():
    """(JVM, Python workers) memory in use, in MB."""
    j = p = 0
    for d in glob.glob("/proc/[0-9]*"):
        try:
            with open(d + "/cmdline", "rb") as f:
                cmd = f.read()
            with open(d + "/smaps_rollup") as f:  # Pss: a page shared by n workers counts 1/n for each
                n = next(int(x.split()[1]) * 1024 for x in f if x.startswith("Pss:"))
        except (OSError, StopIteration):
            continue  # it ended meanwhile
        if b"java" in cmd.split(b"\0")[0]:
            j += n
        elif b"pyspark.worker" in cmd or b"pyspark.daemon" in cmd:
            p += n
    return j / 1e6, p / 1e6


class Peak(threading.Thread):
    def __init__(self):
        super().__init__(daemon=True)
        self.jvm = self.python = 0
        self.end = threading.Event()

    def run(self):
        while not self.end.wait(0.1):
            j, p = rss()
            self.jvm, self.python = max(self.jvm, j), max(self.python, p)


def main():
    a = argparse.ArgumentParser()
    a.add_argument("--rows", default="1000,10000,100000,1000000")
    a.add_argument("--repeat", type=int, default=2)
    a = a.parse_args()
    spark = session.build("memtest")
    detok.register(spark, detok.config_from_env(credential_dir=f"/creds/{USER}"))
    mf = spark._jvm.java.lang.management.ManagementFactory
    pools = [p for p in mf.getMemoryPoolMXBeans() if str(p.getType()) == "Heap memory"]
    total = spark.table(TABLE).count()
    spark.sql(f"SELECT detok({COLS[0]}_tok, '{CASE}') v FROM (SELECT * FROM {TABLE} LIMIT 100)").collect()  # warm up
    for want in map(int, a.rows.split(",")):
        rows = min(want, total)
        # A sample over all files, without LIMIT: that would leave one task.
        src = TABLE if rows == total else f"(SELECT * FROM {TABLE} WHERE pmod(xxhash64(event_uid), {total}) < {rows})"
        for how in ("stream", "collect"):
            for n in (0, 1, 3):
                sel = ", ".join(f"detok({c}_tok, '{CASE}') {c}" if i < n else f"{c}_tok" for i, c in enumerate(COLS))
                sql, ok, ts, got = f"SELECT event_time, {sel} FROM {src}", True, [], None
                spark._jvm.System.gc()
                for p in pools:
                    p.resetPeakUsage()
                peak = Peak()
                peak.start()
                try:
                    for _ in range(a.repeat if rows < 500000 else 1):
                        t = time.time()
                        if how == "stream":
                            spark.sql(sql).write.format("noop").mode("overwrite").save()
                        else:
                            got = len(spark.sql(sql).collect())
                        ts.append(time.time() - t)
                except Exception as e:
                    ok = str(e).split("\n")[0][:160]
                peak.end.set()
                peak.join()
                try:
                    heap = sum(p.getPeakUsage().getUsed() for p in pools) / 1e6
                except Exception:
                    heap = 0  # the JVM is gone
                print("MEM " + json.dumps(dict(
                    tenant=TENANT, test="memory", spark_memory=os.environ["SPARK_DRIVER_MEMORY"], rows=got or rows, result=how, detok_columns=n, ok=ok,
                    seconds=round(min(ts), 2) if ts else None, heap_peak_mb=round(heap), jvm_rss_mb=round(peak.jvm), python_peak_mb=round(peak.python))), flush=True)
                if ok is not True:
                    return  # after an out-of-memory error nothing else in this JVM is a fair test
    print("DONE")


if __name__ == "__main__":
    main()
