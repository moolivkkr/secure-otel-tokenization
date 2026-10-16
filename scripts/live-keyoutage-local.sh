#!/usr/bin/env bash
# Key-service outage during data-key rotation, live against the dev Athenz: cyber-otel tokenizes
# under load with 1-minute data keys while the detokenization service is stopped for ~2 minutes.
# Pass = nothing is masked (the current registered key stays in use), every token's data key is
# in the registry (no token was made with an unregistered key), rotation resumes after recovery,
# and nothing leaves in cleartext.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
L="$b/live-keyoutage"
DURATION="${DURATION:-4m}"
RATE="${RATE:-50}"
OUTAGE_AT="${OUTAGE_AT:-50}"     # seconds into the load
OUTAGE_FOR="${OUTAGE_FOR:-130}"  # seconds; spans at least one rotation
. "$root/scripts/lib-live.sh"

start_identity cyber-otel
wait_ready cyber-otel
start_detokenizer

cat >"$L/cyber-otel.yaml" <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
processors:
  memory_limiter:
    check_interval: 1s
    limit_percentage: 80
  tokenize:
    key_provider: athenzkeys
    rotation_interval: 1m
    max_key_age: 10m
  batch:
exporters:
  debug:
    verbosity: detailed
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
  athenzkeys:
    cert_file: $L/id-cyber-otel/cert.pem
    key_file: $L/id-cyber-otel/key.pem
    zts_url: $ZTS_URL
    zts_ca_file: $ZTS_CA
    tenant: $TENANT
    endpoint: https://127.0.0.1:8443
    ca_file: $D/ca.pem
service:
  extensions: [health_check, athenzkeys]
  telemetry:
    metrics:
      level: detailed
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, tokenize, batch]
      exporters: [debug]
EOF
"$b/cyber-otel-dev/cyber-otel" --config "$L/cyber-otel.yaml" >"$L/cyber-otel.out" 2>&1 &
pids+=($!)
wait_health 13133 "$L/cyber-otel.out"

card="4111 1111 1111 1111"; email="alice.smith@example.com"
"$b/telemetrygen" logs --otlp-endpoint 127.0.0.1:4317 --otlp-insecure --rate "$RATE" --duration "$DURATION" \
  --body "refund card $card for $email" >"$L/telemetrygen.log" 2>&1 &
gen=$!
sleep "$OUTAGE_AT"
kill "$DETOK_PID"; wait "$DETOK_PID" 2>/dev/null || true
echo "detokenization service stopped at ${OUTAGE_AT}s for ${OUTAGE_FOR}s"
sleep "$OUTAGE_FOR"
serve_detokenizer
echo "detokenization service restarted"
wait "$gen"
sleep 20 # drain, and let the loop register the post-recovery key

accepted=$(metric 8888 otelcol_receiver_accepted_log_records)
sent=$(metric 8888 otelcol_exporter_sent_log_records)
tok_fail=$(metric 8888 otelcol_processor_tokenize_failures)
warns=$(grep -c 'next data key not registered' "$L/cyber-otel.out" || true)
used=$(grep -oE 'tok:[a-z]+:v[0-9]+:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.' "$L/cyber-otel.out" | awk -F. '{print $2}' | sort -u)
reg=$(grep -o '"id":"[^"]*"' "$D/tenants/$TENANT/registry.jsonl" | cut -d'"' -f4 | sort -u)
unregistered=$(comm -23 <(echo "$used") <(echo "$reg") | grep -c . || true)
echo "agent accepted=$accepted sent=$sent tokenize_failures=${tok_fail:-0} rotation_warnings=$warns data_keys_used=$(echo "$used" | grep -c .) registered=$(echo "$reg" | grep -c .)"

check "load generated" test "$accepted" -gt 0
check "agent sent everything it accepted" test "$sent" -eq "$accepted"
check "outage seen by the agent (rotation warnings logged)" test "$warns" -gt 0
check "nothing masked during the outage (tokenize failures = 0)" test "${tok_fail:-0}" -eq 0
check "every token's data key is registered (all revealable)" test "$unregistered" -eq 0
# The first rotation falls inside the outage, so card uses its start-up key until recovery, then
# the key registered after recovery.
check "rotation resumed after recovery (>= 2 card data keys used)" test "$(grep -oE 'tok:card:v[0-9]+:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.' "$L/cyber-otel.out" | sort -u | wc -l)" -ge 2
for v in "$card" "$email"; do check "no cleartext in the agent output: ${v:0:8}..." absent "$v" "$L/cyber-otel.out"; done
exit $fail
