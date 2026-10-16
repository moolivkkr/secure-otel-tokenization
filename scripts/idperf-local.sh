#!/usr/bin/env bash
# Time cost of identity and key management, live against the dev Athenz:
#   1. idperf: bootstrap, refresh, token issuance (cold/cached), verification, key fetch,
#      data key create/register, analyst reveal (first/warm)
#   2. identity-agent process: launch -> ready (N runs)
#   3. cyber-otel: launch -> healthy with devtokenkeys vs athenzkeys (N runs each)
# Output: _build/idperf-run/results.jsonl
set -euo pipefail
root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
L="$b/idperf-run"
N="${N:-10}"
. "$root/scripts/lib-live.sh"
RES="$L/results.jsonl"; : >"$RES"

DETOK_RATE=1000000 start_detokenizer
for _ in $(seq 1 50); do curl -sk https://127.0.0.1:8443/healthz >/dev/null 2>&1 && break; sleep 0.2; done
"$b/idperf" -env "$tenant_dir/env" -n "$N" -detok https://127.0.0.1:8443 -detok-ca "$L/detok/ca.pem" \
  -identity-registry "$L/detok/identity-registry.json" | tee -a "$RES"

ms_since() { python3 -c "import time,sys; print(round((time.time()-float(sys.argv[1]))*1000,1))" "$1"; }
stat_line() { # stat_line <name> <values...>
  python3 - "$@" <<'PY' | tee -a "$RES"
import json, sys, statistics
name, vals = sys.argv[1], sorted(float(v) for v in sys.argv[2:])
print(json.dumps({"Name": name, "N": len(vals), "P50ms": vals[len(vals)//2], "P95ms": vals[min(len(vals)-1, int(len(vals)*0.95))], "Maxms": vals[-1], "Meanms": round(statistics.mean(vals), 1)}))
PY
}

# 2. identity-agent launch -> ready
vals=()
for i in $(seq 1 "$N"); do
  out="$L/ia-$i"; rm -rf "$out"; mkdir -p "$out"
  t0=$(python3 -c 'import time;print(time.time())')
  "$b/identity-agent" -device-cert "$DEVICE_CERT" -device-key "$DEVICE_KEY" -zts-ca "$ZTS_CA" -zts-url "$ZTS_URL" \
    -tenant "$TENANT" -service cyber-otel -machine "$MACHINE" -namespace "$NAMESPACE" -bundle-url "$BUNDLE_URL" \
    -out "$out" >"$out.log" 2>&1 &
  p=$!
  while [ ! -f "$out/ready" ]; do sleep 0.01; done
  vals+=("$(ms_since "$t0")")
  kill $p; wait $p 2>/dev/null || true
done
stat_line "identity-agent process: launch -> ready (bootstrap + bundle + files)" "${vals[@]}"

# 3. cyber-otel launch -> healthy, devtokenkeys vs athenzkeys (identity ready beforehand)
start_identity cyber-otel; wait_ready cyber-otel
DEV="$L/devdetok"; mkdir -p "$DEV"
"$b/detokenizer" keygen -agent "$DEV/agent.json" -service "$DEV/service.json"
# devtokenkeys registers data keys at start (tokenize registers one per class before any record),
# so its registry must be up, as in production.
printf 'groups:\n  cyber-analyst: [analyst]\n' >"$DEV/policy.yaml"
"$b/detokenizer" serve -mode dev -listen 127.0.0.1:8480 -keys "$DEV/service.json" -policy "$DEV/policy.yaml" \
  -registry "$DEV/registry.jsonl" -audit "$DEV/audit.jsonl" >"$DEV/detokenizer.log" 2>&1 &
pids+=($!)
for _ in $(seq 1 50); do curl -fs http://127.0.0.1:8480/healthz >/dev/null 2>&1 && break; sleep 0.1; done
for kp in devtokenkeys athenzkeys; do
  if [ $kp = devtokenkeys ]; then
    ext="  devtokenkeys:
    agent_keyset: $DEV/agent.json
    registry_endpoint: http://127.0.0.1:8480/v1/deks"
  else
    ext="  athenzkeys:
    cert_file: $L/id-cyber-otel/cert.pem
    key_file: $L/id-cyber-otel/key.pem
    zts_url: $ZTS_URL
    zts_ca_file: $ZTS_CA
    tenant: $TENANT
    endpoint: https://127.0.0.1:8443
    ca_file: $L/detok/ca.pem"
  fi
  cat >"$L/agent-$kp.yaml" <<EOF2
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
processors:
  tokenize:
    key_provider: $kp
    include_credentials_pack: false
exporters:
  debug:
    verbosity: basic
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
$ext
service:
  extensions: [health_check, $kp]
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      processors: [tokenize]
      exporters: [debug]
EOF2
  vals=()
  for i in $(seq 1 "$N"); do
    t0=$(python3 -c 'import time;print(time.time())')
    "$b/cyber-otel-dev/cyber-otel" --config "$L/agent-$kp.yaml" >"$L/agent-$kp-$i.out" 2>&1 &
    p=$!
    until curl -fs http://127.0.0.1:13133/ >/dev/null 2>&1; do
      kill -0 $p 2>/dev/null || { echo "FAIL: cyber-otel ($kp) exited:"; tail -2 "$L/agent-$kp-$i.out"; exit 1; }
      sleep 0.01
    done
    vals+=("$(ms_since "$t0")")
    kill $p; wait $p 2>/dev/null || true
  done
  stat_line "cyber-otel launch -> healthy, key provider $kp" "${vals[@]}"
done
