"""Landing bucket (OTLP JSON) -> Iceberg tables, driven by one dataset file.

  ingest.py --dataset /datasets/endpoint_security.yaml

Processes what has landed since the last run and stops. A rerun adds nothing: the checkpoint skips
objects already read, and MERGE on event_uid skips records already stored (a retried batch, or the
same source line collected twice).
"""
import argparse
import json
import os
import re
import time

import pyarrow as pa
from pyspark import StorageLevel
from pyspark.sql import functions as F

import normalize
import session

OBJECT_SCHEMA = "path string, modificationTime timestamp, length long, content binary"
PROPERTIES = {
    "format-version": "2",
    "write.parquet.compression-codec": "zstd",
    # Size each bloom filter by the values it holds; the default is 1 MiB per column and row group.
    "write.parquet.bloom-filter-adaptive-enabled": "true",
    "write.metadata.delete-after-commit.enabled": "true",
    "write.metadata.previous-versions-max": "50",
}


def lit(s):
    return "'" + s.replace("\\", "\\\\").replace("'", "\\'") + "'"


def bloom(column):
    return f"write.parquet.bloom-filter-enabled.column.{column}"


def properties(props):
    return ", ".join(f"{lit(k)}={lit(v)}" for k, v in props.items())


def ensure_table(spark, name, schema, doc, partition, sort, index_columns):
    """Create the table, or add the columns that are new in the dataset file. A changed type stops
    the job: it needs a decision, not a guess. A column removed from the file stays, as null."""
    if not spark.catalog.tableExists(name):
        cols = ", ".join(f"`{n}` {t} COMMENT {lit(d)}" for n, t, d in schema)
        props = dict(PROPERTIES, **{bloom(c): "true" for c in index_columns})
        spark.sql(f"CREATE TABLE {name} ({cols}) USING iceberg"
                  + (f" PARTITIONED BY ({', '.join(partition)})" if partition else "")
                  + f" COMMENT {lit(doc)} TBLPROPERTIES ({properties(props)})")
        if sort:
            how = "DISTRIBUTED BY PARTITION LOCALLY ORDERED BY" if partition else "ORDERED BY"
            spark.sql(f"ALTER TABLE {name} WRITE {how} {', '.join(sort)}")
        return
    have = {f.name: f.dataType.simpleString() for f in spark.table(name).schema.fields}
    changed = {n: (have[n], t) for n, t, _ in schema if n in have and have[n] != t}
    if changed:
        raise SystemExit(f"{name}: column types differ from the dataset file (table, file): {changed}")
    added = [(n, t, d) for n, t, d in schema if n not in have]
    if added:
        spark.sql(f"ALTER TABLE {name} ADD COLUMNS (" + ", ".join(f"`{n}` {t} COMMENT {lit(d)}" for n, t, d in added) + ")")
        new_idx = {bloom(c): "true" for c in index_columns if c not in have}
        if new_idx:
            spark.sql(f"ALTER TABLE {name} SET TBLPROPERTIES ({properties(new_idx)})")
        print(f"{name}: added columns {[n for n, _, _ in added]}")


class Ingest:
    def __init__(self, spark, dataset_file):
        self.spark, self.ds = spark, normalize.load_dataset(dataset_file)
        if session.bucket(self.ds.tenant) != self.ds.bucket:
            raise SystemExit(f"bucket {self.ds.bucket!r} in the dataset file is not the tenant's bucket")
        self.root = f"s3a://{self.ds.bucket}"
        self.schemas = {t.name: t.schema for t in self.ds.tables.values()}
        self.schemas[normalize.UNMAPPED_TABLE] = normalize.UNMAPPED_COLUMNS
        self.time_columns = {normalize.UNMAPPED_TABLE: "event_time"}
        for t in self.ds.tables.values():
            m = next(filter(None, (re.match(r"(?:years|months|days|hours)\((\w+)\)", p) for p in t.partition)), None)
            self.time_columns[t.name] = m and m[1]
        self.stats = {}

    def table(self, name):
        return f"{self.ds.tenant}.{self.ds.namespace}.{name}"

    def ensure_tables(self):
        self.spark.sql(f"CREATE NAMESPACE IF NOT EXISTS {self.ds.tenant}.{self.ds.namespace}")
        for t in self.ds.tables.values():
            ensure_table(self.spark, self.table(t.name), t.schema, t.doc, t.partition, t.sort, t.index_columns)
        ensure_table(self.spark, self.table(normalize.UNMAPPED_TABLE), normalize.UNMAPPED_COLUMNS,
                     "Records no route accepted, or that did not fit, with the reason", ["days(event_time)"], ["event_time ASC"], [])

    def rows(self, objects):
        """One pass over the objects -> (tbl, row JSON) for all tables."""
        norm = normalize.Normalizer(self.ds)

        def batch(tbl, row):
            return pa.RecordBatch.from_arrays([pa.array(tbl, pa.string()), pa.array(row, pa.string())], ["tbl", "row"])

        def convert(batches):
            tbl, row = [], []
            for b in batches:
                for path, content in zip(b.column("path").to_pylist(), b.column("content")):
                    for t, r in norm.object(path, content.as_py()):
                        tbl.append(t)
                        row.append(normalize.row_json(r))
                        if len(tbl) >= 5000:
                            yield batch(tbl, row)
                            tbl, row = [], []
            if tbl:
                yield batch(tbl, row)

        return objects.select("path", "content").mapInArrow(convert, "tbl string, row string")

    def merge(self, spark, rows, name):
        schema = self.schemas[name]
        ddl = ", ".join(f"`{n}` {t}" for n, t, _ in schema if n != "ingest_time")
        # FAILFAST: normalize.py has checked every value, so a mismatch here is a bug, never a null.
        opts = {"mode": "FAILFAST", "timestampFormat": "yyyy-MM-dd'T'HH:mm:ss.SSSSSSXXX"}
        src = (rows.where(F.col("tbl") == name).select(F.from_json("row", ddl, opts).alias("r")).select("r.*")
               .withColumn("ingest_time", F.current_timestamp()).dropDuplicates(["event_uid"]))
        on, tc = "t.event_uid = s.event_uid", self.time_columns[name]
        if tc:
            # The same record always has the same time, so only the partitions of this batch can hold
            # it. Without this bound every batch would scan the whole table.
            lo, hi, nulls = src.agg(F.min(tc).cast("string"), F.max(tc).cast("string"), F.count_if(F.col(tc).isNull())).first()
            if lo is not None and not nulls:
                on += f" AND t.`{tc}` BETWEEN TIMESTAMP {lit(lo)} AND TIMESTAMP {lit(hi)}"
        src.createOrReplaceTempView("ingest_batch")
        names = [n for n, _, _ in schema]
        before = self.snapshot(spark, name)
        spark.sql(f"MERGE INTO {self.table(name)} t USING ingest_batch s ON {on} WHEN NOT MATCHED THEN INSERT "
                  f"({', '.join(f'`{n}`' for n in names)}) VALUES ({', '.join(f's.`{n}`' for n in names)})")
        after = self.snapshot(spark, name)
        return int(after[1] or 0) if after[0] != before[0] else 0

    def snapshot(self, spark, name):
        r = spark.sql(f"SELECT snapshot_id, summary['added-records'] FROM {self.table(name)}.snapshots "
                      "ORDER BY committed_at DESC LIMIT 1").first()
        return tuple(r) if r else (None, None)

    def batch(self, objects, batch_id):
        spark = objects.sparkSession
        rows = self.rows(objects).persist(StorageLevel.MEMORY_AND_DISK)
        try:
            for name, seen in sorted((r["tbl"], r["count"]) for r in rows.groupBy("tbl").count().collect()):
                s = self.stats.setdefault(name, {"read": 0, "added": 0})
                s["read"] += seen
                s["added"] += self.merge(spark, rows, name)
        finally:
            rows.unpersist()

    def run(self, checkpoint=None, max_files=20):
        path = f"{self.root}/{self.ds.landing_prefix}"
        hpath = self.spark._jvm.org.apache.hadoop.fs.Path(path)
        if not hpath.getFileSystem(self.spark._jsc.hadoopConfiguration()).exists(hpath):
            print(f"nothing has landed under {path}")
            return self.stats
        query = (self.spark.readStream.format("binaryFile").schema(OBJECT_SCHEMA)
                 .option("recursiveFileLookup", "true").option("maxFilesPerTrigger", max_files)
                 # Default 7d: objects much older than the newest one would be skipped without a word.
                 .option("maxFileAge", "3650d")
                 .load(path).writeStream.foreachBatch(self.batch).trigger(availableNow=True)
                 .option("checkpointLocation", checkpoint or f"{self.root}/checkpoints/ingest/{self.ds.name}")
                 .queryName(f"ingest_{self.ds.name}").start())
        query.awaitTermination()
        return self.stats


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--dataset", required=True)
    p.add_argument("--checkpoint", help="default: checkpoints/ingest/<dataset> in the tenant's bucket. A new path reads "
                   "everything that landed again, for example after a routing fix; stored rows are not duplicated")
    p.add_argument("--max-files", type=int, default=20, help="objects per micro-batch. An object holds up to 5000 records, "
                   "and a batch is held in memory uncompressed")
    p.add_argument("--tables-only", action="store_true", help="create or extend the tables, read nothing")
    a = p.parse_args()
    t0 = time.time()
    try:
        tenant = normalize.load_dataset(a.dataset).tenant  # a wrong file stops here, before Spark starts
    except normalize.DatasetError as e:
        raise SystemExit(f"error: {e}")
    spark = session.build("ingest", [tenant], {
        "spark.sql.execution.arrow.maxRecordsPerBatch": "16",  # whole objects are the records here
        "spark.sql.files.maxPartitionBytes": "8m",             # compressed; keeps tasks small
        "spark.sql.files.openCostInBytes": "256k",
    })
    spark.sparkContext.addPyFile(os.path.abspath(normalize.__file__))
    t1 = time.time()
    job = Ingest(spark, a.dataset)
    job.ensure_tables()
    t2 = time.time()
    if not a.tables_only:
        job.run(a.checkpoint, a.max_files)
    print("INGEST " + json.dumps({"dataset": job.ds.name, "tables": job.stats, "seconds": {
        "session": round(t1 - t0, 1), "tables": round(t2 - t1, 1), "ingest": round(time.time() - t2, 1)}}))
    spark.stop()


if __name__ == "__main__":
    main()
