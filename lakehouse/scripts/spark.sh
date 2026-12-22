#!/usr/bin/env bash
# spark.sh <tenant> <script.py> [args]    run a job from lakehouse/spark with that tenant's keys, e.g.
#   spark.sh payments ingest.py --dataset /datasets/payments.yaml
#   spark.sh payments query.py - <queries.sql
#   MOUNT=$PWD/lakehouse/test spark.sh payments /work/my_test.py      MOUNT appears read-only at /work
set -euo pipefail
export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"
tenant="$1"; shift
exec docker compose -f "$(cd "$(dirname "$0")/.." && pwd)/compose.yaml" run --rm -T \
  ${MOUNT:+-v "$MOUNT:/work:ro"} "spark-$tenant" "$@"
