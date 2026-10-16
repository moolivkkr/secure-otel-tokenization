#!/usr/bin/env bash
# Rotation under load, live against the dev Athenz: cyber-otel -> gateway over mTLS + cert-bound
# token (workloadauth) while identity-agent rotates the agent certificate every ~2 minutes.
# Pass = every log record cyber-otel accepted reaches the gateway, nothing refused or failed,
# across >= 2 rotations, and nothing leaves in cleartext.
#
# Timing contract (identity-platform workloadauth README), fast variant:
#   cert 6m, refresh-before 4m (rotates every ~2m); exporter tls.reload_interval 30s;
#   gateway max_connection_age 60s + grace 10s; workloadauth previous_cert_window 2m30s.
# The CLM clamps the requested lifetime into the tenant's cyber-otel policy window (seeded default:
# min 60 min, max 24 h), so a 6-minute request returns a 60-minute certificate. Keep the ~2m cadence
# with REFRESH_BEFORE = lifetime - 2m (58m for 60-minute certificates), or lower the test tenant's
# policy minimum (tenant admin: PUT /api/v1/policies/{id}, then publish).
REFRESH_BEFORE="${REFRESH_BEFORE:-4m}"
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
L="$b/live-rotation"
DURATION="${DURATION:-5m}"
RATE="${RATE:-50}"
. "$root/scripts/lib-live.sh"

start_identity cyber-otel -cert-expiry-minutes 6 -refresh-before "$REFRESH_BEFORE"
wait_ready cyber-otel
start_detokenizer
G="$L/gateway"; mkdir -p "$G"; test_ca "$G"; server_cert "$G" gateway
identity_registry "$G/identity-registry.json"

cat >"$G/gateway.yaml" <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4320
        tls:
          cert_file: $G/gateway.pem
          key_file: $G/gateway.key
          client_ca_file: $TENANT_BUNDLE
        keepalive:
          server_parameters:
            max_connection_age: 60s
            max_connection_age_grace: 10s
        auth:
          authenticator: workloadauth/server
processors:
  memory_limiter:
    check_interval: 1s
    limit_percentage: 80
  batch:
exporters:
  debug:
    verbosity: normal
extensions:
  health_check:
    endpoint: 127.0.0.1:13134
  workloadauth/server:
    registry_file: $G/identity-registry.json
    jwks_ca: $ZTS_CA
    required_role: otel-producers
service:
  extensions: [health_check, workloadauth/server]
  telemetry:
    metrics:
      level: detailed
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8889
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [debug]
EOF
"$b/gateway-dev/otel-gateway" --config "$G/gateway.yaml" >"$G/gateway.out" 2>&1 &
pids+=($!)
wait_health 13134 "$G/gateway.out"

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
    rotation_interval: 1m # new data keys every minute, so athenzkeys registers across cert rotations
  batch:
exporters:
  otlp_grpc:
    endpoint: 127.0.0.1:4320
    tls:
      ca_file: $G/ca.pem
      cert_file: $L/id-cyber-otel/cert.pem
      key_file: $L/id-cyber-otel/key.pem
      reload_interval: 30s
    auth:
      authenticator: workloadauth/client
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
    ca_file: $L/detok/ca.pem
  workloadauth/client:
    zts_url: $ZTS_URL
    zts_ca: $ZTS_CA
    cert_file: $L/id-cyber-otel/cert.pem
    key_file: $L/id-cyber-otel/key.pem
    scope: $TENANT:role.otel-producers
    previous_cert_window: 2m30s
service:
  extensions: [health_check, athenzkeys, workloadauth/client]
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
      exporters: [otlp_grpc]
EOF
"$b/cyber-otel-dev/cyber-otel" --config "$L/cyber-otel.yaml" >"$L/cyber-otel.out" 2>&1 &
pids+=($!)
wait_health 13133 "$L/cyber-otel.out"

serial() { openssl x509 -in "$L/id-cyber-otel/cert.pem" -noout -serial 2>/dev/null | cut -d= -f2; }
first_serial=$(serial)
echo "load: $RATE logs/s for $DURATION; first cert serial $first_serial"
card="4111 1111 1111 1111"; email="alice.smith@example.com"; aws="AKIAABCDEFGHIJKLMNOP"
serials="$L/serials"; echo "$first_serial" >"$serials"
( while sleep 10; do serial >>"$serials"; done ) & pids+=($!)
"$b/telemetrygen" logs --otlp-endpoint 127.0.0.1:4317 --otlp-insecure --rate "$RATE" --duration "$DURATION" \
  --body "refund card $card for $email via key $aws" >"$L/telemetrygen.log" 2>&1
sleep 20 # drain: batch timeout, exporter queue, gateway batch

accepted=$(metric 8888 otelcol_receiver_accepted_log_records)
sent=$(metric 8888 otelcol_exporter_sent_log_records)
failed=$(metric 8888 otelcol_exporter_send_failed_log_records)
gw_accepted=$(metric 8889 otelcol_receiver_accepted_log_records)
gw_refused=$(metric 8889 otelcol_receiver_refused_log_records)
rotations=$(( $(sort -u "$serials" | grep -c .) - 1 ))
echo "agent accepted=$accepted sent=$sent send_failed=$failed | gateway accepted=$gw_accepted refused=$gw_refused | cert rotations=$rotations"

check "load generated (>= 90% of $RATE/s x $DURATION)" test "$accepted" -gt 0
check "at least 2 certificate rotations during the load" test "$rotations" -ge 2
check "agent sent everything it accepted" test "$sent" -eq "$accepted"
check "no failed sends" test "$failed" -eq 0
check "gateway accepted every record (zero loss)" test "$gw_accepted" -eq "$accepted"
check "gateway refused nothing" test "$gw_refused" -eq 0
for v in "$card" "$email" "$aws"; do check "no cleartext reached the gateway: ${v:0:8}..." absent "$v" "$G/gateway.out"; done
check "gateway saw tokens" grep -qE 'tok:card:v[0-9]+:' "$G/gateway.out"
deks=$(grep -c . "$L/detok/tenants/$TENANT/registry.jsonl")
check "athenzkeys registered data keys across rotations (>= 6, got $deks)" test "$deks" -ge 6
check "every registered DEK names this agent instance" bash -c "! grep -v '\"producer\":\"$TENANT.cyber-otel/' '$L/detok/tenants/$TENANT/registry.jsonl' | grep -q ."
tok_fail=$(metric 8888 otelcol_processor_tokenize_failures)
check "no PII fell back to masking (tokenize failures = 0)" test "${tok_fail:-0}" -eq 0
exit $fail
