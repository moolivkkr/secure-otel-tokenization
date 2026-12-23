#!/usr/bin/env bash
# A saved lakehouse environment to demonstrate and to measure. See README.md in this directory.
#
#   demo.sh build [endpoint|payments ...]   create it: ROWS=1000000 PEOPLE=2000 CUSTOMERS=20000 DAYS=30
#   demo.sh ingest [endpoint|payments ...]  load the tables again from what is on S3 already
#   demo.sh up | down | status              start or stop it; the data stays
#   demo.sh shell endpoint|payments         SQL shell with the prepared queries
#   demo.sh notebook [endpoint|payments]    the same in the browser, as notebooks (default: both)
#   demo.sh present                         for the slides: start, notebooks, and sign your browser in to them
#   demo.sh run endpoint|payments [NAME,..] run the prepared queries (default: all)
#   demo.sh login                           renew the users' credentials (valid for 60 minutes)
#   demo.sh verify                          compare the loaded data with what was generated
#   demo.sh loadtest                        measure queries and reveals; writes results/
#   demo.sh memtest [1g 4g ...]            memory and time by number of rows, per Spark memory size
#   demo.sh revealtest                      cost of reveals: one request, columns, each value once
#   demo.sh jointest                        joins of 1 to 4 whole tables, with and without reveal
#   demo.sh save FILE.tar | restore FILE.tar  everything in one archive, including private keys
#
# State: lakehouse/.demo (keys, users, audit logs; mode 0700, git-ignored) and the Docker volume
# otel-lakehouse-demo_s3 (the data). One is useless without the other.
set -euo pipefail
demo="$(cd "$(dirname "$0")" && pwd)"
here="$(cd "$demo/.." && pwd)"
export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"
export COMPOSE_PROJECT_NAME="${DEMO_PROJECT:-otel-lakehouse-demo}" LAKE_S3_PORT=18804
PLATFORM_STATE="$here/.demo" KMS_PORT=18800 ENDPOINT_PORT=18801 PAYMENTS_PORT=18802 ZTS_PORT=18809
export LAKE_STATE="$PLATFORM_STATE/s3" LAKE_SPARK_MASTER="${LAKE_SPARK_MASTER:-local[8]}" LAKE_SPARK_MEM="${LAKE_SPARK_MEM:-12g}" LAKE_SPARK_DRIVER_MEM="${LAKE_SPARK_DRIVER_MEM:-5g}"
. "$here/scripts/platform.sh"
volume="${COMPOSE_PROJECT_NAME}_s3"
say() { echo "[$(date +%H:%M:%S)] $*"; }
all="endpoint payments"
is_up() { _alive detokenizer-endpoint && _alive detokenizer-payments && _alive zts && _listening "$LAKE_S3_PORT"; }
need_up() { is_up || { echo "not running: demo.sh up" >&2; exit 1; }; }
job() { local t="$1"; MOUNT="$demo" platform_spark "$@" 2>>"$S/log/spark-$t.log"; }
login() {
  platform_login endpoint alice cyber-analyst; platform_login endpoint tina soc-tier1
  platform_login payments frank fraud-analyst; platform_login payments pam payments-investigator
}
up() {
  mkdir -p "$S/log"; chmod 700 "$S"
  "$here/scripts/stack.sh" up >"$S/log/stack.log" 2>&1 || { tail -20 "$S/log/stack.log"; exit 1; }
  is_up || { platform_stop; platform_start $all; }
  login >"$S/log/login.log" || { tail -3 "$S/log/login.log"; exit 1; }
}
# NOTEBOOK_PORT and NOTEBOOK_NAME: a second set beside the first, for a test. The slides link to 18810.
notebook_name() { echo "$COMPOSE_PROJECT_NAME-${NOTEBOOK_NAME:-notebook}-$1"; }
notebook_keep() { # what was changed and saved in the browser, before the container goes
  local f="$S/$1/notebooks/$(date +%Y%m%d-%H%M%S).ipynb"
  mkdir -p "$S/$1/notebooks"
  if (umask 077; docker exec "$(notebook_name "$1")" cat "/tmp/demo/$1.ipynb" >"$f" 2>/dev/null) && [ -s "$f" ]; then echo "$1: the notebook as last saved is kept in $f"; else rm -f "$f"; fi
}
notebook_stop() { notebook_keep "$1"; docker rm -f "$(notebook_name "$1")" >/dev/null 2>&1 || true; rm -f "$S/$1/notebook.url" "$S/$1/sign-in.html"; }
notebook() { # JupyterLab and the Spark UI on this machine only; the token in the URL is the password
  local t="$1" port ui token url; port=$((${NOTEBOOK_PORT:-18810} + $([ "$t" = endpoint ] && echo 0 || echo 2))); ui=$((port+1))
  notebook_stop "$t"; token="$(openssl rand -hex 24)"; url="http://localhost:$port/lab/tree/$t.ipynb"
  JUPYTER_TOKEN="$token" LAKE_SPARK_IMAGE=otel-lakehouse/notebook:dev LAKE_SPARK_MASTER="local[4]" LAKE_SPARK_DRIVER_MEM=2g LAKE_SPARK_MEM=6g \
    DETOK_URL_ENDPOINT="https://host.docker.internal:$ENDPOINT_PORT" DETOK_URL_PAYMENTS="https://host.docker.internal:$PAYMENTS_PORT" \
    docker compose -f "$here/compose.yaml" run -d --rm --no-deps --name "$(notebook_name "$t")" -p "127.0.0.1:$port:8888" -p "127.0.0.1:$ui:4040" \
    -e JUPYTER_TOKEN -e SPARK_UI_PORT="$ui" -v "$demo:/work:ro" -v "$S/creds/$t:/creds:ro" -v "$S/zts/platform-ca.pem:/run/detok-ca.pem:ro" \
    "spark-$t" /work/notebook/start.py >/dev/null 2>>"$S/log/notebook-$t.log"
  (umask 077; echo "$url?token=$token" >"$S/$t/notebook.url")
  for _ in $(seq 60); do curl -sf -o /dev/null "http://localhost:$port/api" && break; sleep 0.5; done
  curl -sf -o /dev/null "http://localhost:$port/api" || { docker logs "$(notebook_name "$t")" 2>&1 | tail -20; exit 1; }
  echo "$t notebook:  $(cat "$S/$t/notebook.url")"; echo "$t Spark UI:  http://localhost:$ui/  (after the first cell has run)"
}
down() { local t; for t in $all; do notebook_stop "$t"; done; platform_stop; "$here/scripts/stack.sh" down >/dev/null 2>&1; }

collect_one() {
  local t="$1" hp more t0 t1; hp=$([ "$t" = endpoint ] && echo 18805 || echo 18807)
  more=$([ "$t" = endpoint ] && echo "--people ${PEOPLE:-2000}" || echo "--customers ${CUSTOMERS:-20000} --merchants ${MERCHANTS:-300}")
  local src="$S/source/$t"; mkdir -p "$src"
  /usr/bin/python3 -B "$here/samples/$t/generate.py" --out "$src" --rows "${ROWS:-1000000}" --seed "${SEED:-7}" --days "${DAYS:-30}" $more >/dev/null
  cp "$src/planted.json" "$S/$t/planted.json"; say "$t: generated $(du -sh "$src" | cut -f1)"
  platform_agent "$t"
  CREDS="" job "$t" reset.py --dataset "/datasets/$(platform_dataset "$t").yaml" >/dev/null
  t0=$(date +%s); platform_collect "$t" "$src" "$S/$t/collect" "$hp"; t1=$(date +%s)
  platform_stop "agent-$t"
  awk -v t="$t" -v s=$((t1-t0)) -v mb="$(du -sm "$src" | cut -f1)" 'index($1,"otelcol_receiver_accepted_log_records")==1 {n+=$2} index($1,"otelcol_process_cpu_seconds")==1 {c=$2}
    END {printf "{\"tenant\": \"%s\", \"test\": \"collect\", \"records\": %d, \"source_mb\": %d, \"seconds\": %d, \"cpu_seconds\": %d}\n", t, n, mb, s, c}' "$S/$t/collect/metrics.txt" | tee "$S/$t/collect.json"
}
ingest_one() {
  local t="$1" ds t0 t1 t2; ds="/datasets/$(platform_dataset "$t").yaml"
  t0=$(date +%s); CREDS="" job "$t" ingest.py --dataset "$ds" --max-files "${MAX_FILES:-20}" | grep '^INGEST'
  t1=$(date +%s); CREDS="" job "$t" maintain.py --dataset "$ds" --keep-days 0 | grep '^MAINTAIN'; t2=$(date +%s)
  echo "{\"tenant\": \"$t\", \"test\": \"ingest\", \"seconds\": $((t1-t0)), \"compact_seconds\": $((t2-t1))}" | tee "$S/$t/ingest.json"
}
reingest_one() { CREDS="" job "$1" reset.py --keep-landing --dataset "/datasets/$(platform_dataset "$1").yaml" >/dev/null; ingest_one "$1"; }
# Never call these functions with || or &&: that switches off "set -e" inside them.
collect_all() { # both at once, output in order
  local t p="" rc=0 j
  for t in "$@"; do ( collect_one "$t" ) >"$S/log/collect-$t.log" 2>&1 & p="$p $!"; done
  for j in $p; do wait "$j" || rc=1; done
  for t in "$@"; do cat "$S/log/collect-$t.log"; done
  [ $rc = 0 ] || { echo "FAIL collect"; exit 1; }
}

# GNU tar of the Spark image: the S3 gateway keeps bucket permissions in extended attributes.
archive() { docker run --rm --network none --user 0 --entrypoint tar -v "$volume:/data" -v "$1:/io" otel-lakehouse/spark:dev --xattrs --xattrs-include='user.*' "${@:2}"; }

case "${1:-}" in
  build)
    shift; [ $# -gt 0 ] || set -- $all
    up
    collect_all "$@"
    for t in "$@"; do ingest_one "$t"; done # one after the other: a load needs up to 12 GB of memory
    say "built; the source files ($S/source) are no longer needed" ;;
  ingest) # again from what has landed on S3, after an interrupted build
    shift; [ $# -gt 0 ] || set -- $all
    need_up; for t in "$@"; do reingest_one "$t"; done ;;
  up) up; say "up. Try: demo.sh shell endpoint" ;;
  down) down; say "stopped; data and keys are kept" ;;
  status) is_up && echo "running" || echo "stopped"; du -sh "$S" 2>/dev/null || true; cat "$S"/*/collect.json "$S"/*/ingest.json 2>/dev/null || true ;;
  login) need_up; login ;;
  shell) need_up; job "$2" /work/shell.py ;;
  notebook)
    shift; [ $# -gt 0 ] || set -- $all
    need_up; docker build -q -t otel-lakehouse/notebook:dev "$demo/notebook" >/dev/null
    for t in "$@"; do notebook "$t"; done ;;
  present) # The slides link to the notebooks without the token. Opening them once with it sets a cookie in the browser.
    up; docker build -q -t otel-lakehouse/notebook:dev "$demo/notebook" >/dev/null
    for t in $all; do notebook "$t" | grep -v 'notebook: '; done
    for t in $all; do # through a private file, so that the token is not in the list of running programs
      (umask 077; echo "<meta http-equiv=refresh content=\"0;url=$(cat "$S/$t/notebook.url")\">" >"$S/$t/sign-in.html")
      ${DEMO_OPEN:-open} "$S/$t/sign-in.html"
    done
    say "ready, for 60 minutes (demo.sh login renews). Open the slides in the browser that has just opened the notebooks." ;;
  run) need_up; job "$2" /work/shell.py --run "${3:-all}" ;;
  verify)
    need_up; rc=0
    for t in $all; do docker compose -f "$here/compose.yaml" run --rm -T -v "$demo:/work:ro" -v "$S/creds/$t:/creds:ro" -v "$S/$t:/state:ro" \
      -v "$S/zts/platform-ca.pem:/run/detok-ca.pem:ro" -e DETOK_URL="https://host.docker.internal:$(platform_port "$t")" "spark-$t" /work/verify.py 2>>"$S/log/spark-$t.log" || rc=1; done; exit $rc ;;
  loadtest)
    need_up; mkdir -p "$demo/results"
    for t in $all; do # its own detokenizer: the volume cap and rate limits of the demo stay as they are
      platform_detokenizer load "$t" 18803 "$S/$t/audit-load.jsonl" -values-per-hour 1000000000 -batch-rate 1000000 -rate 1000000
      CAP_PORT=18803 job "$t" /work/loadtest.py "${@:2}" | grep -v '^DONE' | tee "$S/$t/load.jsonl"
      platform_stop load; rm -f "$S/$t/audit-load.jsonl"
    done
    cat "$S"/*/collect.json "$S"/*/ingest.json "$S"/*/load.jsonl | sed 's/^[A-Z]* //' >"$demo/results/$(date +%F).jsonl"; say "written to results/$(date +%F).jsonl" ;;
  memtest) # [memory sizes], default 1g 2g 4g 8g
    need_up; shift; [ $# -gt 0 ] || set -- 1g 2g 4g 8g
    mkdir -p "$demo/results"; f="$demo/results/$(date +%F)-memory.jsonl"; : >"$f"; t="${TENANT:-payments}"
    for m in "$@"; do # its own detokenizer and audit log; millions of audit records are not kept
      platform_detokenizer load "$t" 18803 "$S/$t/audit-mem.jsonl" -values-per-hour 1000000000 -batch-rate 1000000 -rate 1000000
      LAKE_SPARK_DRIVER_MEM="$m" CAP_PORT=18803 job "$t" /work/memtest.py --rows "${ROWS:-1000,10000,100000,1000000}" | sed -n 's/^MEM //p' | tee -a "$f" || echo "Spark with $m stopped early"
      platform_stop load; ls -l "$S/$t/audit-mem.jsonl" | awk '{print "audit log: " $5/1e6 " MB"}'; rm -f "$S/$t/audit-mem.jsonl"
    done
    say "written to $f" ;;
  revealtest) # TENANT=payments
    need_up; mkdir -p "$demo/results"; f="$demo/results/$(date +%F)-reveal.jsonl"; t="${TENANT:-payments}"
    platform_detokenizer load "$t" 18803 "$S/$t/audit-load.jsonl" -values-per-hour 1000000000 -batch-rate 1000000 -rate 1000000
    CAP_PORT=18803 job "$t" /work/revealtest.py "${@:2}" | sed -n 's/^REVEAL //p' | tee -a "$f"
    platform_stop load; rm -f "$S/$t/audit-load.jsonl"; say "added to $f" ;;
  jointest)
    need_up; mkdir -p "$demo/results"; f="$demo/results/$(date +%F)-join.jsonl"
    platform_detokenizer load endpoint 18803 "$S/endpoint/audit-load.jsonl" -values-per-hour 1000000000 -batch-rate 1000000 -rate 1000000
    CAP_PORT=18803 job endpoint /work/jointest.py "${@:2}" | sed -n 's/^JOIN //p' | tee "$f"
    platform_stop load; rm -f "$S/endpoint/audit-load.jsonl"; say "written to $f" ;;
  save)
    f="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"; [ ! -e "$f" ] || { echo "$f exists" >&2; exit 1; }
    down; umask 077; tmp="$(mktemp -d "$(dirname "$f")/.demo-save.XXXX")"; trap 'rm -rf "$tmp"' EXIT
    archive "$tmp" -cf /io/s3.tar -C /data .
    tar -C "$here" --exclude .demo/source --exclude '.demo/*/collect' --exclude .demo/run -cf "$tmp/state.tar" .demo
    tar -C "$tmp" -cf "$f" s3.tar state.tar; chmod 600 "$f"
    say "saved $(du -h "$f" | cut -f1) to $f. It holds private keys. Start again with: demo.sh up" ;;
  restore)
    f="$(cd "$(dirname "$2")" && pwd)/$(basename "$2")"
    [ ! -e "$S" ] || { echo "$S exists: move it away first" >&2; exit 1; }
    ! docker volume inspect "$volume" >/dev/null 2>&1 || { echo "volume $volume exists: remove it first (this deletes its data)" >&2; exit 1; }
    tmp="$(mktemp -d "$(dirname "$f")/.demo-restore.XXXX")"; trap 'rm -rf "$tmp"' EXIT
    tar -C "$tmp" -xf "$f"; tar -C "$here" -xf "$tmp/state.tar"
    docker volume create --label com.docker.compose.project="$COMPOSE_PROJECT_NAME" --label com.docker.compose.volume=s3 "$volume" >/dev/null
    archive "$tmp" -xf /io/s3.tar -C /data; up; say "restored and running" ;;
  *) sed -n '2,20p' "$0"; exit 2 ;;
esac
