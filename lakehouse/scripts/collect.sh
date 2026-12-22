#!/usr/bin/env bash
# Run the collector over the source files of one dataset once: read, tokenize, upload to S3, stop.
#
#   collect.sh --dataset lakehouse/datasets/payments.yaml --input DIR --agent-keyset FILE \
#              --registry http://127.0.0.1:18620/v1/deks [--work DIR] [other gen-collector-config.py options]
#
# The detokenizer must be running (it registers the data keys). Uses the S3 keys of the dataset's
# tenant collector. Exits non-zero unless every record read was uploaded. Ports: 18630, 18631.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
build="$here/../_build"
args=() work="" dataset="" health=18630 metrics=18631
while [ $# -gt 0 ]; do
  case "$1" in
    --work) work="$2"; shift 2; continue ;;
    --dataset) dataset="$2" ;;
    --health-port) health="$2" ;;
    --metrics-port) metrics="$2" ;;
  esac
  args+=("$1" "$2"); shift 2
done
tenant=$(sed -nE 's/^tenant: *([a-z0-9_]+).*/\1/p' "$dataset")
name=$(sed -nE 's/^dataset: *([a-z0-9_]+).*/\1/p' "$dataset")
work="${work:-$build/lakehouse/run-$name}"
mkdir -p "$work"
/usr/bin/python3 "$here/scripts/gen-collector-config.py" --flush 2s "${args[@]}" >"$work/collector.yaml"

# Only the tenant collector's keys: never the user's AWS profile or instance metadata.
unset AWS_SESSION_TOKEN AWS_PROFILE
set -a; . "${LAKE_STATE:-$build/lakehouse}/$tenant-collector.env"; set +a
export AWS_SHARED_CREDENTIALS_FILE=/dev/null AWS_CONFIG_FILE=/dev/null AWS_EC2_METADATA_DISABLED=true
"$build/lakehouse-dev/otelcol-lakehouse-dev" --config "$work/collector.yaml" >"$work/collector.log" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true' EXIT

total() { # sum of one counter over its label sets
  curl -fs "http://127.0.0.1:$metrics/metrics" | awk -v m="$1" 'index($1, m) == 1 {s += $2} END {printf "%d", s}'
}
stable=0 last=-1 read=0 sent=0 before="" idle=0
while [ $idle -lt 120 ]; do # give up after 2 minutes without progress
  kill -0 $pid 2>/dev/null || { echo "collector stopped early; see $work/collector.log" >&2; exit 1; }
  read=$(total otelcol_receiver_accepted_log_records || echo 0)
  sent=$(total otelcol_exporter_sent_log_records || echo 0)
  if [ "$read" -gt 0 ] && [ "$read" = "$sent" ] && [ "$read" = "$last" ]; then stable=$((stable + 1)); else stable=0; fi
  [ $stable -ge 4 ] && break
  last=$read
  [ "$read $sent" = "$before" ] && idle=$((idle + 1)) || idle=0
  before="$read $sent"
  sleep 1
done
curl -fs "http://127.0.0.1:$metrics/metrics" >"$work/metrics.txt" || true
echo "COLLECT $name read=$read sent=$sent log=$work/collector.log"
[ "$read" -gt 0 ] && [ "$read" = "$sent" ]
