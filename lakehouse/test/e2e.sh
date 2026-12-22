#!/usr/bin/env bash
# The whole flow for both datasets, with the reveal keys in a local KMS:
#   generate source files -> collector (tokenize) -> S3 -> Iceberg -> SELECT detok(...) per role.
#
#   e2e.sh [endpoint|payments ...]     ROWS=500 SEED=7 KEEP=1 (leave S3 and the tables up to query)
#
# Needs: make detokenizer kmslocal build-lakehouse-dev. Runs in its own compose project, volume and
# ports (18650-18659), so it never touches the tables of the development stack.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
root="$(cd "$here/.." && pwd)"
b="$root/_build"
W="$b/lakehouse-e2e"
ROWS="${ROWS:-500}" SEED="${SEED:-7}"
[ $# -gt 0 ] || set -- endpoint payments
tenants=("$@")
export COMPOSE_PROJECT_NAME=otel-lakehouse-e2e LAKE_S3_PORT=18654
export DETOK_URL_ENDPOINT=http://host.docker.internal:18651 DETOK_URL_PAYMENTS=http://host.docker.internal:18652
export AWS_REGION=us-east-1 AWS_ENDPOINT_URL_KMS=http://127.0.0.1:18650 AWS_SECRET_ACCESS_KEY=local
export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
unset AWS_SESSION_TOKEN AWS_PROFILE

for p in 18650 18651 18652 18653; do
  if lsof -nP -t -iTCP:$p -sTCP:LISTEN >/dev/null; then echo "port $p is in use; stop that process first" >&2; exit 1; fi
done
rm -rf "$W"; mkdir -p "$W/kms"; chmod -R 700 "$W"
pids=()
cleanup() {
  for p in ${pids[@]+"${pids[@]}"}; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done
  [ -n "${KEEP:-}" ] || "$here/scripts/stack.sh" down >/dev/null 2>&1 || true
}
trap cleanup EXIT
wait_http() { for _ in $(seq 60); do curl -fs "$1" >/dev/null 2>&1 && return; sleep 0.25; done; echo "FAIL $1 not up"; tail -20 "$2"; exit 1; }
port() { case "$1" in endpoint) echo 18651 ;; payments) echo 18652 ;; esac; }
dataset() { case "$1" in endpoint) echo endpoint_security ;; payments) echo payments ;; esac; }
service() { env AWS_ACCESS_KEY_ID=AKIDDETOK "$b/detokenizer" "$@"; }
# In the background use exec, so that $! is the detokenizer itself and stopping it works.
service_bg() { exec env AWS_ACCESS_KEY_ID=AKIDDETOK "$b/detokenizer" "$@"; }

"$here/scripts/stack.sh" up >"$W/stack.log" 2>&1 || { tail -20 "$W/stack.log"; exit 1; }

# --- keys: made by the key administrator, used by the detokenizer only --------------------------------
cat >"$W/kms/policy.json" <<'J'
{"AKIDKEYADMIN": ["kms:CreateKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
 "AKIDDETOK":    ["kms:GetPublicKey", "kms:Decapsulate", "kms:DeriveSharedSecret", "kms:Decrypt"]}
J
"$b/kmslocal" -listen 127.0.0.1:18650 -state "$W/kms/state.json" -region us-east-1 -policy "$W/kms/policy.json" >"$W/kms/log" 2>&1 &
pids+=($!)
wait_http http://127.0.0.1:18650/_calls "$W/kms/log"

for t in "${tenants[@]}"; do
  d="$W/$t"; mkdir -p "$d/keys" "$d/mount"
  # The PII pack needs a key for each of its classes, also those the dataset has no column for.
  classes=$(sed -nE 's/^classes: *\[(.*)\].*/\1/p' "$here/datasets/$(dataset "$t").yaml" | tr -d ' ')
  classes=$(tr , '\n' <<<"$classes,card,ssn,email,iban,phone" | sort -u | paste -sd, -)
  AWS_ACCESS_KEY_ID=AKIDKEYADMIN "$b/detokenizer" kms-setup -tenant "$t" -out "$d/keys/kms.json" -classes "$classes" >"$d/kms-setup.log" 2>&1
  service agent-keyset -tenant-dir "$d/keys" -out "$d/agent.json" >"$d/agent-keyset.log" 2>&1
  cp "$here/test/policy-$t.yaml" "$d/keys/policy.yaml"
  service_bg serve -mode dev -tenant-dir "$d/keys" -listen "127.0.0.1:$(port "$t")" -audit "$d/audit.jsonl" >"$d/detokenizer.log" 2>&1 &
  pids+=($!)
  wait_http "http://127.0.0.1:$(port "$t")/healthz" "$d/detokenizer.log"
  /usr/bin/python3 -B "$here/samples/$t/generate.py" --out "$d/samples" --rows "$ROWS" --seed "$SEED" >/dev/null
  cp "$d/samples/planted.json" "$here/test/checks.py" "$d/mount/"
done

run_tenant() { # everything for one tenant; output is one PASS/FAIL line per check
  local t="$1" d="$W/$1" ds hp; ds="$here/datasets/$(dataset "$1").yaml"
  hp=$([ "$t" = endpoint ] && echo 18655 || echo 18657)
  job() { MOUNT="$d/mount" "$here/scripts/spark.sh" "$t" "$@" 2>>"$d/spark.log"; }
  collect() {
    "$here/scripts/collect.sh" --work "$d/$1" --dataset "$ds" --input "$d/samples" --agent-keyset "$d/agent.json" \
      --registry "http://127.0.0.1:$(port "$t")/v1/deks" --s3-endpoint "http://127.0.0.1:$LAKE_S3_PORT" \
      --health-port "$hp" --metrics-port $((hp + 1))
  }
  job reset.py --dataset "/datasets/$(dataset "$t").yaml" >/dev/null || { echo "FAIL $t: reset"; tail -20 "$d/spark.log"; return 1; }
  collect run1 || { echo "FAIL $t: collect"; tail -5 "$d/run1/collector.log"; return 1; }
  job ingest.py --dataset "/datasets/$(dataset "$t").yaml" | grep '^INGEST' | tee "$d/ingest1.txt" || { echo "FAIL $t: ingest"; tail -30 "$d/spark.log"; return 1; }
  # The same files again: new ciphertext, same events.
  collect run2 || { echo "FAIL $t: second collect"; return 1; }
  job ingest.py --dataset "/datasets/$(dataset "$t").yaml" | grep '^INGEST' | tee "$d/ingest2.txt" || { echo "FAIL $t: second ingest"; return 1; }
  if grep -q '"added": [1-9]' "$d/ingest2.txt" || ! grep -q '"read": [1-9]' "$d/ingest2.txt"; then
    echo "FAIL $t: collecting the same files again added rows (or read none)"
  else echo "PASS $t: collecting the same files again adds no row"; fi
  job /work/checks.py check "$t" | tee "$d/checks.txt" || true
  grep -q '^DONE' "$d/checks.txt" || { echo "FAIL $t: checks stopped early"; grep -vE '^\s+at ' "$d/spark.log" | tail -30; }
}
for t in "${tenants[@]}"; do run_tenant "$t" >"$W/$t.out" 2>&1 & jobs_="${jobs_:-} $!"; done
for j in $jobs_; do wait "$j" || true; done
for t in "${tenants[@]}"; do echo "== $t"; cat "$W/$t.out"; done

# --- the volume cap: a detokenizer that allows 20 values an hour, same keys ---------------------------
for t in "${tenants[@]}"; do
  service_bg serve -mode dev -tenant-dir "$W/$t/keys" -listen 127.0.0.1:18653 -values-per-hour 20 -audit "$W/$t/audit-cap.jsonl" >"$W/$t/cap.log" 2>&1 &
  cap=$!; pids+=($cap)
  wait_http http://127.0.0.1:18653/healthz "$W/$t/cap.log"
  DETOK_URL_ENDPOINT=http://host.docker.internal:18653 DETOK_URL_PAYMENTS=http://host.docker.internal:18653 \
    MOUNT="$W/$t/mount" "$here/scripts/spark.sh" "$t" /work/checks.py cap "$t" 2>>"$W/$t/spark.log" | tee -a "$W/$t.out" || true
  kill $cap || true; wait $cap 2>/dev/null || true
done

echo "== detokenizers and audit"
/usr/bin/python3 -B "$here/test/host_checks.py" "$W" "${tenants[@]}" | tee "$W/host.out" || true
grep -q '^DONE' "$W/host.out" || echo "FAIL host checks stopped early" | tee -a "$W/host.out"

pass=$(cat "$W"/*.out | grep -c '^PASS' || true) fail=$(cat "$W"/*.out | grep -c '^FAIL' || true)
echo "RESULT $pass passed, $fail failed (rows=$ROWS seed=$SEED, logs in $W)"
[ -z "${KEEP:-}" ] || echo "S3 is still up; stop it with: COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME $here/scripts/stack.sh down"
[ "$fail" = 0 ]
