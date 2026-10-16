#!/usr/bin/env bash
# Sustained end-to-end load: loadgen -> cyber-otel (agent) -> otel-gateway -> loadgen sink, real
# binaries on this machine, against the live dev Athenz for the auth configurations.
#
# Configurations (same messages and same five PII patterns everywhere):
#   none          agent forwards only; plaintext agent->gateway             (transport baseline)
#   upstream      agent runs upstream redactionprocessor (PII regexes); plaintext
#   tok-noauth    agent tokenize (PII pack) + devtokenkeys; plaintext
#   tok-mtls      agent tokenize + devtokenkeys; mTLS agent->gateway (Athenz cert, no token)
#   tok-fullauth  agent tokenize + athenzkeys; mTLS + cert-bound token (workloadauth)
# Matrix: SIZES x PIIS x CONFIGS, each DURATION at RATE records/s, configs interleaved per cell.
# Output: _build/load-e2e/results.jsonl (one line per run), <run>.sample.jsonl (first SAMPLE_N
# records as received at the sink, i.e. what landed after the gateway).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
L="$b/load-e2e"
DURATION="${DURATION:-5m}"
RATE="${RATE:-2000}"
SIZES="${SIZES:-256 1024 8192}"
PIIS="${PIIS:-0 2 10}"
CONFIGS="${CONFIGS:-none upstream tok-noauth tok-mtls tok-fullauth}"
. "$root/scripts/lib-live.sh"
RES="$L/results.jsonl"; : >"$RES"

# --- one-time setup -------------------------------------------------------------------------------
start_identity cyber-otel # default lifetime: no rotation during the perf runs
wait_ready cyber-otel
start_detokenizer # athenz mode on 8443 (athenzkeys)
DEV="$L/devdetok"; mkdir -p "$DEV"
"$b/detokenizer" keygen -agent "$DEV/agent.json" -service "$DEV/service.json" -classes card,ssn,email,iban,phone
printf 'groups:\n  cyber-analyst: [analyst]\n' >"$DEV/policy.yaml"
"$b/detokenizer" serve -mode dev -listen 127.0.0.1:8480 -keys "$DEV/service.json" -policy "$DEV/policy.yaml" \
  -registry "$DEV/registry.jsonl" -audit "$DEV/audit.jsonl" >"$DEV/detokenizer.log" 2>&1 &
pids+=($!)
G="$L/gw"; mkdir -p "$G"; test_ca "$G"; server_cert "$G" gateway
identity_registry "$G/identity-registry.json"
REGEXES=$(python3 -c "
import re
for r in re.findall(r\"regex: '(.*)'\", open('$root/internal/patternengine/rulepacks/pii.yaml').read()):
    print(\"        - '\" + r.replace(\"'\", \"''\") + \"'\")")

# --- per-run configs ------------------------------------------------------------------------------
gateway_yaml() { # gateway_yaml <config>
  local tls="" auth="" ext="health_check" extdef=""
  case "$1" in
    tok-mtls) tls="1" ;;
    tok-fullauth) tls="1"; auth="1"; ext="health_check, workloadauth/server"
      extdef="  workloadauth/server:
    registry_file: $G/identity-registry.json
    jwks_ca: $ZTS_CA
    required_role: otel-producers" ;;
  esac
  cat <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4320
        max_recv_msg_size_mib: 64
$( [ -n "$tls" ] && cat <<T
        tls:
          cert_file: $G/gateway.pem
          key_file: $G/gateway.key
          client_ca_file: $TENANT_BUNDLE
        keepalive:
          server_parameters:
            max_connection_age: 5m
            max_connection_age_grace: 30s
T
)
$( [ -n "$auth" ] && printf '        auth:\n          authenticator: workloadauth/server\n' )
processors:
  memory_limiter:
    check_interval: 1s
    limit_percentage: 80
  batch:
exporters:
  otlp_grpc:
    endpoint: 127.0.0.1:4330
    tls:
      insecure: true
extensions:
  health_check:
    endpoint: 127.0.0.1:13134
$extdef
service:
  extensions: [$ext]
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, batch]
      exporters: [otlp_grpc]
EOF
}

agent_yaml() { # agent_yaml <config>
  local procs="memory_limiter, batch" pdef="" ext="health_check" extdef="" tls="      insecure: true" auth=""
  case "$1" in
    upstream) procs="memory_limiter, redaction, batch"
      pdef="  redaction:
    allow_all_keys: true
    summary: silent
    blocked_values:
$REGEXES" ;;
    tok-noauth|tok-mtls) procs="memory_limiter, tokenize, batch"
      pdef="  tokenize:
    key_provider: devtokenkeys
    include_credentials_pack: false"
      ext="health_check, devtokenkeys"
      extdef="  devtokenkeys:
    agent_keyset: $DEV/agent.json
    registry_endpoint: http://127.0.0.1:8480/v1/deks" ;;
    tok-fullauth) procs="memory_limiter, tokenize, batch"
      pdef="  tokenize:
    key_provider: athenzkeys
    include_credentials_pack: false"
      ext="health_check, athenzkeys, workloadauth/client"
      extdef="  athenzkeys:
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
    scope: $TENANT:role.otel-producers"
      auth="    auth:
      authenticator: workloadauth/client" ;;
  esac
  case "$1" in tok-mtls|tok-fullauth) tls="      ca_file: $G/ca.pem
      cert_file: $L/id-cyber-otel/cert.pem
      key_file: $L/id-cyber-otel/key.pem
      reload_interval: 1m" ;; esac
  cat <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
        max_recv_msg_size_mib: 64
processors:
  memory_limiter:
    check_interval: 1s
    limit_percentage: 80
$pdef
  batch:
exporters:
  otlp_grpc:
    endpoint: 127.0.0.1:4320
    tls:
$tls
$auth
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
$extdef
service:
  extensions: [$ext]
  telemetry:
    metrics:
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      processors: [$procs]
      exporters: [otlp_grpc]
EOF
}

# start_timed <name> <cmd...>: run under /usr/bin/time -l (rusage to $L/<name>.time); sets TIMED_PID
start_timed() {
  local name="$1"; shift
  /usr/bin/time -l -o "$L/$name.time" "$@" >"$L/$name.out" 2>&1 &
  TIMED_PID=$!
}
stop_timed() { # stop_timed <time-wrapper pid>: SIGTERM the collector under time, wait for rusage
  local child; child=$(pgrep -P "$1" || true)
  [ -n "$child" ] && kill -TERM "$child" 2>/dev/null || true
  wait "$1" 2>/dev/null || true
}
cpu_s() { awk '/ user / {u=$3} / sys/ {s=$5} END {printf "%.2f", u+s}' "$1"; }

# --- matrix ---------------------------------------------------------------------------------------
for size in $SIZES; do
  for npii in $PIIS; do
    for cfg in $CONFIGS; do
      run="$cfg-$size-$npii"
      gateway_yaml "$cfg" >"$L/$run.gateway.yaml"
      agent_yaml "$cfg" >"$L/$run.agent.yaml"
      start_timed "$run.gateway" "$b/gateway-dev/otel-gateway" --config "$L/$run.gateway.yaml"; gw=$TIMED_PID
      wait_health 13134 "$L/$run.gateway.out"
      start_timed "$run.agent" "$b/cyber-otel-dev/cyber-otel" --config "$L/$run.agent.yaml"; ag=$TIMED_PID
      wait_health 13133 "$L/$run.agent.out"
      out=$("$b/loadgen" -target 127.0.0.1:4317 -sink 127.0.0.1:4330 -rate "$RATE" -duration "$DURATION" -size "$size" -pii "$npii" -sample-out "$L/$run.sample.jsonl" -sample-n "${SAMPLE_N:-20}")
      stop_timed "$ag"; stop_timed "$gw"
      agent_cpu=$(cpu_s "$L/$run.agent.time"); gw_cpu=$(cpu_s "$L/$run.gateway.time")
      python3 - "$out" "$cfg" "$agent_cpu" "$gw_cpu" >>"$RES" <<'PY'
import json, sys
r = json.loads(sys.argv[1]); r["Config"] = sys.argv[2]
r["AgentCPUs"], r["GatewayCPUs"] = float(sys.argv[3]), float(sys.argv[4])
n = max(r["Received"], 1)
r["AgentCPUusPerRecord"] = r["AgentCPUs"] * 1e6 / n
r["GatewayCPUusPerRecord"] = r["GatewayCPUs"] * 1e6 / n
print(json.dumps(r))
PY
      tail -1 "$RES" | python3 -c "import json,sys;r=json.load(sys.stdin);print(f\"{r['Config']:13} size={r['Size']:5} pii={r['PII']:2}  recv {r['Received']}/{r['Sent']} lost={r['Lost']} leaks={r['CleartextLeaks']}  p50={r['LatencyP50ms']:.0f}ms p99={r['LatencyP99ms']:.0f}ms  agent={r['AgentCPUusPerRecord']:.1f}us/rec gw={r['GatewayCPUusPerRecord']:.1f}us/rec\")"
    done
  done
done
