#!/usr/bin/env bash
# Set up the demo on a Mac, from a fresh clone to open notebooks.
#
#   ./install.sh                 check, compile, load 50,000 rows per data set, verify, open the notebooks
#   ./install.sh --rows 1000000  the full-size demo (needs about 11 GB of disk)
#   ./install.sh --check         only check what is missing; changes nothing
#   ./install.sh --no-open       everything except opening the notebooks
#
# It installs nothing on the system except PyYAML, in your own Python folder. An existing demo is never replaced:
# then it only starts it. To load new data over it, run lakehouse/demo/demo.sh build yourself.
set -euo pipefail
cd "$(dirname "$0")"
export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"
rows=50000 check="" open=1
while [ $# -gt 0 ]; do
  case "$1" in
    --rows) rows="${2:-}"; [[ $rows =~ ^[1-9][0-9]*$ ]] || { echo "--rows needs a number" >&2; exit 2; }; shift 2 ;;
    --check) check=1; shift ;;
    --no-open) open=""; shift ;;
    *) sed -n '2,11p' "$0"; exit 2 ;;
  esac
done
demo=lakehouse/demo/demo.sh
volume="${DEMO_PROJECT:-otel-lakehouse-demo}_s3"
programs="_build/lakehouse-dev/otelcol-lakehouse-dev _build/detokenizer _build/kmslocal _build/ztslocal _build/identity-agent"
missing=0
ok() { echo "  ok       $*"; }
bad() { echo "  MISSING  $*"; missing=1; }
note() { echo "  note     $*"; }

echo "Checking this machine"
[ "$(uname)" = Darwin ] && ok "macOS" || bad "macOS: the scripts were only made for and run on a Mac"
if xcode-select -p >/dev/null 2>&1; then ok "Xcode Command Line Tools"; else bad "Xcode Command Line Tools: xcode-select --install"; fi
v="$(go env GOVERSION 2>/dev/null | sed 's/^go//' || true)"
if [ -z "$v" ]; then bad "Go 1.26 or later: https://go.dev/dl/ or: brew install go"
elif [ "$(printf '1.26\n%s\n' "$v" | sort -V | head -1)" = 1.26 ]; then ok "Go $v"
else bad "Go 1.26 or later; this is $v"; fi
if memory="$(docker info --format '{{.MemTotal}}' 2>/dev/null)" && [ "${memory:-0}" -gt 0 ]; then
  gb=$((memory / 1000000000)); ok "Docker is running, with $gb GB of memory"
  [ "$gb" -ge 16 ] || note "one load job may use 12 GB: give Docker 16 GB (Docker Desktop, Settings, Resources)"
  docker compose version >/dev/null 2>&1 && ok "Docker Compose" || bad "Docker Compose: comes with Docker Desktop"
else bad "Docker: install Docker Desktop and start it"; fi
need=$((rows >= 500000 ? 20 : 10)); free=$(($(df -k . | awk 'NR==2 {print $4}') / 1000000))
[ "$free" -ge "$need" ] && ok "$free GB of free disk space" || bad "$need GB of free disk space; there are $free"
exists=""; [ ! -f lakehouse/.demo/endpoint/ingest.json ] || [ ! -f lakehouse/.demo/payments/ingest.json ] || exists=1
if [ -n "$exists" ]; then note "there is a demo already: it will be started, not replaced"
elif [ -d lakehouse/.demo ]; then note "an earlier load did not finish: it will be done again"
else
  busy=""; for p in 18800 18801 18802 18804 18805 18806 18807 18808 18809 18810 18811 18812 18813; do ! nc -z 127.0.0.1 "$p" 2>/dev/null || busy="$busy $p"; done
  [ -z "$busy" ] && ok "ports 18800-18813 are free" || bad "free ports; something is using:$busy"
  ! docker volume inspect "$volume" >/dev/null 2>&1 || bad "a clean start: the Docker volume $volume has the data of another demo, whose keys are not in this folder. If that demo is in another folder on this Mac, use it there. Remove the volume only if you no longer need its data"
fi
if /usr/bin/python3 -c 'import yaml' 2>/dev/null; then ok "PyYAML"
elif [ -n "$check" ]; then note "PyYAML is not there; ./install.sh adds it"; fi
[ $missing = 0 ] || { echo; echo "Fix the lines marked MISSING, then run ./install.sh again."; exit 1; }
[ -z "$check" ] || { echo; echo "Ready to install."; exit 0; }

if ! /usr/bin/python3 -c 'import yaml' 2>/dev/null; then
  echo; echo "Adding PyYAML to your own Python folder"
  /usr/bin/python3 -m pip install --user --quiet --disable-pip-version-check --only-binary=:all: pyyaml==6.0.3
fi

compiled=1; for p in $programs; do [ -x "$p" ] || compiled=""; done
if [ -n "$exists" ] && [ -n "$compiled" ]; then echo; echo "Already compiled. After a change to the Go code: make lakehouse-programs"
else
  echo; echo "Compiling (the first time it also downloads the Go modules)"
  log=_build/install.log; mkdir -p _build
  make lakehouse-programs >"$log" 2>&1 || { tail -20 "$log"; echo "FAIL compile; the whole log is in $log" >&2; exit 1; }
fi

if [ -n "$exists" ]; then echo; echo "Starting the existing demo"; "$demo" up
else
  echo; echo "Loading $rows rows per data set through the collector (the first time it also builds the Spark image)"
  ROWS="$rows" "$demo" build
  echo; echo "Comparing the tables with what was generated"
  out="$("$demo" verify)" && rc=0 || rc=$?
  grep -v '^PASS' <<<"$out" || true
  echo "$(grep -c '^PASS' <<<"$out" || true) checks passed"
  [ $rc = 0 ] || { echo "FAIL verify" >&2; exit 1; }
fi
if [ -n "$open" ]; then echo; echo "Opening the notebooks"; "$demo" present
else echo; echo "Done. Next: $demo present"; fi
