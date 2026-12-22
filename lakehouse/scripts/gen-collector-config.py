#!/usr/bin/python3
"""Dataset YAML -> collector configuration for the lakehouse-dev distribution.

  gen-collector-config.py --dataset lakehouse/datasets/payments.yaml --input DIR \
      --agent-keyset FILE --registry http://127.0.0.1:18620/v1/deks > payments.collector.yaml

Repeat the four options together for more datasets in one collector. awss3 takes its credentials
from the process environment, so datasets in one process share one S3 identity: tenants that must
stay apart run in separate processes (one collector per tenant).
"""
import argparse
import os
import sys

import yaml

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "spark"))
import normalize  # noqa: E402  (validates the dataset file)


def literal(v):
    """The collector reads "$$" as "$" and expands "${...}"; dataset files are literal text."""
    if isinstance(v, str):
        return v.replace("$", "$$")
    if isinstance(v, list):
        return [literal(x) for x in v]
    if isinstance(v, dict):
        return {literal(k): literal(x) for k, x in v.items()}
    return v


def build(entries, a):
    receivers, processors, exporters, extensions, pipelines = {}, {}, {}, {}, {}
    for ds, indir, keyset, registry in entries:
        inputs = []
        for name, src in ds.sources.items():
            rid = f"file_log/{ds.name}_{name}"
            receivers[rid] = {
                "include": [literal(os.path.join(os.path.abspath(indir), src["file"]))],
                "start_at": "beginning",
                "include_file_name": True,
                # Part of event_uid: tells two identical lines apart, and lets a line that is
                # collected twice keep its identity.
                "include_file_record_offset": True,
                "resource": {"source": name},
                "operators": literal(src.get("operators") or []),
            }
            inputs.append(rid)
        extensions[f"devtokenkeys/{ds.name}"] = {"agent_keyset": literal(os.path.abspath(keyset)), "registry_endpoint": registry}
        processors[f"tokenize/{ds.name}"] = {
            "key_provider": f"devtokenkeys/{ds.name}",
            "include_pii_pack": True,
            "include_credentials_pack": True,
            "field_rules": literal(ds.field_rules),
            "no_index_classes": list(ds.no_index_classes),
        }
        exporters[f"awss3/{ds.name}"] = {
            "marshaler": "otlp_json",
            "timeout": "30s",
            "s3uploader": {
                "region": a.region, "s3_bucket": ds.bucket, "s3_prefix": ds.landing_prefix,
                "s3_partition_format": "year=%Y/month=%m/day=%d/hour=%H", "s3_partition_timezone": "UTC",
                "compression": "gzip", "unique_key_func_name": "uuidv7",
                "endpoint": a.s3_endpoint, "s3_force_path_style": True,
                "disable_ssl": a.s3_endpoint.startswith("http:"),
            },
            # One object per batch: large batches avoid small files. A full queue makes the file
            # readers wait and a failed upload is retried without limit, so nothing is dropped
            # while the collector runs.
            "sending_queue": {
                "enabled": True, "sizer": "items", "queue_size": 200000, "num_consumers": 4, "block_on_overflow": True,
                "batch": {"flush_timeout": a.flush, "min_size": a.batch, "max_size": a.batch},
            },
            "retry_on_failure": {"enabled": True, "max_elapsed_time": 0},
        }
        pipelines[f"logs/{ds.name}"] = {"receivers": inputs, "processors": [f"tokenize/{ds.name}"], "exporters": [f"awss3/{ds.name}"]}
    extensions["health_check"] = {"endpoint": f"127.0.0.1:{a.health_port}"}
    reader = {"pull": {"exporter": {"prometheus": {"host": "127.0.0.1", "port": a.metrics_port}}}}
    return {
        "receivers": receivers, "processors": processors, "exporters": exporters, "extensions": extensions,
        "service": {"extensions": list(extensions), "telemetry": {"metrics": {"level": "detailed", "readers": [reader]}}, "pipelines": pipelines},
    }


class Dumper(yaml.SafeDumper):
    def ignore_aliases(self, data):
        return True


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    for name, text in [("dataset", "dataset YAML"), ("input", "directory that holds the source files"),
                       ("agent-keyset", "agent keyset from `detokenizer keygen`"), ("registry", "data key registration URL (loopback)")]:
        p.add_argument("--" + name, action="append", required=True, help=text)
    p.add_argument("--s3-endpoint", default="http://127.0.0.1:18600")
    p.add_argument("--region", default="us-east-1")
    p.add_argument("--health-port", type=int, default=18630)
    p.add_argument("--metrics-port", type=int, default=18631)
    p.add_argument("--batch", type=int, default=5000, help="log records per object")
    p.add_argument("--flush", default="30s", help="longest wait before a smaller object is written")
    a = p.parse_args()
    if len({len(a.dataset), len(a.input), len(a.agent_keyset), len(a.registry)}) != 1:
        p.error("give --dataset, --input, --agent-keyset and --registry the same number of times")
    try:
        entries = [(normalize.load_dataset(d), i, k, r) for d, i, k, r in zip(a.dataset, a.input, a.agent_keyset, a.registry)]
    except normalize.DatasetError as e:
        sys.exit(f"error: {e}")
    if len({e[0].name for e in entries}) != len(entries):
        p.error("the same dataset is given twice")
    if len({e[0].tenant for e in entries}) > 1:
        print("warning: several tenants in one collector share its S3 credentials", file=sys.stderr)
    print("# Generated by gen-collector-config.py; do not edit.")
    yaml.dump(build(entries, a), sys.stdout, Dumper=Dumper, sort_keys=False, width=1000, allow_unicode=True)


if __name__ == "__main__":
    main()
