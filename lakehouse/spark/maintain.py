"""Merge the small files ingest.py leaves behind and drop old snapshots. Run it regularly, for example daily.

  maintain.py --dataset /datasets/payments.yaml [--keep-days 7]

Rows are rewritten in the table's sort order. Files of dropped snapshots are deleted, so time travel
reaches back --keep-days. Not at the same time as ingest.py: the local file-based catalog allows one writer.
"""
import argparse
import json
import time

import normalize
import session


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", required=True)
    p.add_argument("--keep-days", type=float, default=7)
    a = p.parse_args()
    ds = normalize.load_dataset(a.dataset)
    spark = session.build("maintain", [ds.tenant])
    cat, t0, out = ds.tenant, time.time(), {}
    for name in [*ds.tables, normalize.UNMAPPED_TABLE]:
        # With the catalog: "payments.x" alone would mean catalog payments, not namespace payments.
        table = f"{cat}.{ds.namespace}.{name}"
        if not spark.catalog.tableExists(table):
            continue
        order = ds.tables[name].sort if name in ds.tables else ["event_time ASC"]
        strategy = ", strategy => 'sort'" if order else ""
        r = spark.sql(f"CALL {cat}.system.rewrite_data_files(table => '{table}'{strategy}, options => map('min-input-files', '2'))").first()
        spark.sql(f"CALL {cat}.system.expire_snapshots(table => '{table}', retain_last => 1, "
                  f"older_than => TIMESTAMP '{time.strftime('%Y-%m-%d %H:%M:%S', time.gmtime(time.time() - a.keep_days * 86400))}')").collect()
        out[name] = {"files_before": r["rewritten_data_files_count"], "files_after": r["added_data_files_count"]}
    print("MAINTAIN " + json.dumps({"dataset": ds.name, "tables": out, "seconds": round(time.time() - t0, 1)}))
    spark.stop()


main()
