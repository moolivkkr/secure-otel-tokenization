#!/usr/bin/env bash
# The whole flow for both datasets, with workload identities for agents and users:
#   generate source files -> collector (agent identity, tokenize) -> S3 -> Iceberg
#   -> SELECT detok(...) with the short-lived credential of each user.
#
#   e2e.sh [endpoint|payments ...]     ROWS=500 SEED=7 KEEP=1 (leave S3 and the tables up to query)
#
# Needs: make detokenizer kmslocal ztslocal identity-agent build-lakehouse-dev. Runs in its own
# compose project, volume and ports (18650-18659), so it never touches another stack's tables.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
W="$(cd "$here/.." && pwd)/_build/lakehouse-e2e"
ROWS="${ROWS:-500}" SEED="${SEED:-7}"
[ $# -gt 0 ] || set -- endpoint payments
tenants=("$@")
export COMPOSE_PROJECT_NAME=otel-lakehouse-e2e LAKE_S3_PORT=18654
PLATFORM_STATE="$W" KMS_PORT=18650 ENDPOINT_PORT=18651 PAYMENTS_PORT=18652 ZTS_PORT=18659
. "$here/scripts/platform.sh"

[ ! -d "$W/run" ] || platform_stop   # left over from a run that was killed
rm -rf "$W"; mkdir -p "$W"; chmod 700 "$W"
cleanup() {
  platform_stop
  [ -n "${KEEP:-}" ] || "$here/scripts/stack.sh" down >/dev/null 2>&1 || true
}
trap cleanup EXIT
"$here/scripts/stack.sh" up >"$W/stack.log" 2>&1 || { tail -20 "$W/stack.log"; exit 1; }
platform_start "${tenants[@]}"

{ # --- who gets a credential, and who does not
  ok() { if "${@:2}" >>"$W/log/login.log" 2>&1; then echo "PASS login: $1"; else echo "FAIL login: $1"; fi; }
  no() { if "${@:2}" >>"$W/log/login.log" 2>&1; then echo "FAIL login: $1"; else echo "PASS login: $1"; fi; }
  for t in "${tenants[@]}"; do
    platform_agent "$t"
    if [ "$t" = endpoint ]; then
      ok "alice becomes cyber-analyst" platform_login endpoint alice cyber-analyst
      ok "tina becomes soc-tier1" platform_login endpoint tina soc-tier1
      no "tina cannot become cyber-analyst" platform_login endpoint tina cyber-analyst
      no "nora has no role to get" platform_login endpoint nora soc-tier1
    else
      ok "frank becomes fraud-analyst" platform_login payments frank fraud-analyst
      ok "pam becomes payments-investigator" platform_login payments pam payments-investigator
      no "frank cannot become payments-investigator" platform_login payments frank payments-investigator
      no "nora has no role to get" platform_login payments nora fraud-analyst
    fi
    no "a $t user cannot get the agent's role" platform_login "$t" "$([ "$t" = endpoint ] && echo tina || echo frank)" otel-producers
    d="$W/$t"; mkdir -p "$d/mount"
    /usr/bin/python3 -B "$here/samples/$t/generate.py" --out "$d/samples" --rows "$ROWS" --seed "$SEED" >/dev/null
    cp "$d/samples/planted.json" "$here/test/checks.py" "$d/mount/"
  done
  # A failed login leaves an earlier credential alone; sign in again, so that the tests use a fresh one.
  [[ " ${tenants[*]} " != *" endpoint "* ]] || platform_login endpoint tina soc-tier1 >>"$W/log/login.log"
  [[ " ${tenants[*]} " != *" payments "* ]] || platform_login payments frank fraud-analyst >>"$W/log/login.log"
} >"$W/login.out"
cat "$W/login.out"

run_tenant() { # everything for one tenant; output is one PASS/FAIL line per check
  local t="$1" d="$W/$1" hp ds; ds="/datasets/$(platform_dataset "$1").yaml"
  hp=$([ "$t" = endpoint ] && echo 18655 || echo 18657)
  job() { MOUNT="$d/mount" platform_spark "$t" "$@" 2>>"$d/spark.log"; }
  collect() { platform_collect "$t" "$d/samples" "$d/$1" "$hp"; }
  ingest() { CREDS="" job ingest.py --dataset "$ds" | grep '^INGEST' | tee "$d/$1"; }   # ingest never sees a user credential
  CREDS="" job reset.py --dataset "$ds" >/dev/null || { echo "FAIL $t: reset"; tail -20 "$d/spark.log"; return 1; }
  collect run1 || { echo "FAIL $t: collect"; tail -5 "$d/run1/collector.log"; return 1; }
  ingest ingest1.txt || { echo "FAIL $t: ingest"; tail -30 "$d/spark.log"; return 1; }
  # The same files again: new ciphertext, same events.
  collect run2 || { echo "FAIL $t: second collect"; return 1; }
  ingest ingest2.txt || { echo "FAIL $t: second ingest"; return 1; }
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
  platform_detokenizer cap "$t" 18653 "$W/$t/audit-cap.jsonl" -values-per-hour 20
  CAP_PORT=18653 MOUNT="$W/$t/mount" platform_spark "$t" /work/checks.py cap "$t" 2>>"$W/$t/spark.log" | tee -a "$W/$t.out" || true
  platform_stop cap
done

echo "== detokenizers and audit"
python3 -B "$here/test/host_checks.py" "$W" "${tenants[@]}" | tee "$W/host.out" || true
grep -q '^DONE' "$W/host.out" || echo "FAIL host checks stopped early" | tee -a "$W/host.out"

pass=$(cat "$W"/*.out | grep -c '^PASS' || true) fail=$(cat "$W"/*.out | grep -c '^FAIL' || true)
echo "RESULT $pass passed, $fail failed (rows=$ROWS seed=$SEED, logs in $W)"
[ -z "${KEEP:-}" ] || echo "S3 is still up; stop it with: COMPOSE_PROJECT_NAME=$COMPOSE_PROJECT_NAME $here/scripts/stack.sh down"
[ "$fail" = 0 ]
