"""LOCAL TESTS: drop a dataset's tables and delete what landed and its checkpoint.

  reset.py --dataset /datasets/payments.yaml

Needed after new keys are generated: index keys change, so the same line gets a new event_uid.
"""
import argparse
import os

import normalize
import session

p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
p.add_argument("--dataset", required=True)
ds = normalize.load_dataset(p.parse_args().dataset)
if os.environ.get("DATABRICKS_RUNTIME_VERSION") or not os.environ.get("S3_ENDPOINT", "").startswith("http://s3:"):
    raise SystemExit("reset.py is for the local stack only")
spark = session.build("reset", [ds.tenant])
for t in [*ds.tables, normalize.UNMAPPED_TABLE]:
    spark.sql(f"DROP TABLE IF EXISTS {ds.tenant}.{ds.namespace}.{t} PURGE")
Path = spark._jvm.org.apache.hadoop.fs.Path
root = f"s3a://{ds.bucket}/"
fs = Path(root).getFileSystem(spark._jsc.hadoopConfiguration())
for d in (ds.landing_prefix, f"checkpoints/ingest/{ds.name}"):
    fs.delete(Path(root + d), True)
print(f"RESET {ds.name}")
