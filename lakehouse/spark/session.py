"""The one SparkSession builder: Iceberg, one catalog per tenant, S3 credentials per bucket.

Environment (compose.yaml sets it):
  LAKE_TENANTS                 comma-separated tenants this process may use, e.g. "endpoint"
  LAKE_<TENANT>_BUCKET         the tenant's bucket
  LAKE_<TENANT>_ACCESS_KEY, LAKE_<TENANT>_SECRET_KEY
  S3_ENDPOINT                  S3 URL; unset means AWS
"""
import os

from pyspark.sql import SparkSession


def _env(tenant, name):
    key = f"LAKE_{tenant.upper()}_{name}"
    value = os.environ.get(key)
    if not value:
        raise SystemExit(f"{key} is not set")
    return value


def bucket(tenant):
    return _env(tenant, "BUCKET")


def build(app, tenants=None, conf=None):
    """Session with a catalog named after each tenant (default: LAKE_TENANTS). `conf` adds or
    overrides settings. On Databricks the platform owns the session, catalogs and credentials."""
    if os.environ.get("DATABRICKS_RUNTIME_VERSION"):
        return SparkSession.builder.getOrCreate()
    tenants = tenants or [t for t in os.environ.get("LAKE_TENANTS", "").split(",") if t]
    if not tenants:
        raise SystemExit("LAKE_TENANTS is not set")
    c = {
        "spark.master": os.environ.get("SPARK_MASTER", "local[4]"),
        "spark.driver.memory": os.environ.get("SPARK_DRIVER_MEMORY", "4g"),
        "spark.ui.enabled": "false",
        "spark.sql.extensions": "org.apache.iceberg.spark.extensions.IcebergSparkSessionExtensions",
        "spark.sql.session.timeZone": "UTC",
        "spark.sql.shuffle.partitions": "8",
        "spark.sql.warehouse.dir": "/tmp/spark-warehouse",
        "spark.hadoop.fs.s3a.path.style.access": "true",
        "spark.hadoop.fs.s3a.endpoint.region": os.environ.get("AWS_REGION", "us-east-1"),
        # Keys are set per bucket only: a bucket of another tenant has none and fails at once.
        "spark.hadoop.fs.s3a.aws.credentials.provider": "org.apache.hadoop.fs.s3a.SimpleAWSCredentialsProvider",
    }
    endpoint = os.environ.get("S3_ENDPOINT")
    if endpoint:
        c["spark.hadoop.fs.s3a.endpoint"] = endpoint
        c["spark.hadoop.fs.s3a.connection.ssl.enabled"] = str(endpoint.startswith("https:")).lower()
    for t in tenants:
        b = bucket(t)
        c.update({
            f"spark.hadoop.fs.s3a.bucket.{b}.access.key": _env(t, "ACCESS_KEY"),
            f"spark.hadoop.fs.s3a.bucket.{b}.secret.key": _env(t, "SECRET_KEY"),
            f"spark.sql.catalog.{t}": "org.apache.iceberg.spark.SparkCatalog",
            # Files only, no catalog service. Safe for one writer per table at a time, which is how
            # ingest.py runs; production uses a real catalog (Unity Catalog, Glue, REST).
            f"spark.sql.catalog.{t}.type": "hadoop",
            f"spark.sql.catalog.{t}.warehouse": f"s3a://{b}/warehouse",
        })
    c.update(conf or {})
    b = SparkSession.builder.appName(app)
    for k, v in c.items():
        b = b.config(k, v)
    spark = b.getOrCreate()
    spark.sparkContext.setLogLevel(os.environ.get("SPARK_LOG_LEVEL", "ERROR"))
    return spark
