#!/usr/bin/env bash
# Live end-to-end on this machine against the dev Athenz (no Kubernetes): real identity-agent
# certificates (cyber-otel + analyst) from ZTS, detokenizer in athenz mode, cyber-otel with the
# athenzkeys key provider, telemetrygen logs, analyst reveal with a real cert-bound ZTS token.
#
# Needs: a dev-agent.sh tenant (~/.vertix-dev-agent/<tenant>/), make build of _build/identity-agent,
# _build/detokenizer, _build/cyber-otel-dev/cyber-otel, _build/telemetrygen.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
L="$b/live"
. "$root/scripts/lib-live.sh"

# 1. Workload identities (cyber-otel, analyst) and 2. the detokenizer in athenz mode.
start_identity cyber-otel
start_identity analyst
wait_ready cyber-otel analyst
start_detokenizer

# 3. cyber-otel agent: tokenize (PII tokens + credentials masked) with athenzkeys.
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
      level: none
  pipelines:
    logs:
      receivers: [otlp]
      processors: [memory_limiter, tokenize, batch]
      exporters: [debug]
EOF
"$b/cyber-otel-dev/cyber-otel" --config "$L/cyber-otel.yaml" >"$L/cyber-otel.out" 2>&1 &
pids+=($!)
wait_health 13133 "$L/cyber-otel.out"

card="4111 1111 1111 1111"; email="alice.smith@example.com"; aws="AKIAABCDEFGHIJKLMNOP"
"$b/telemetrygen" logs --otlp-endpoint 127.0.0.1:4317 --otlp-insecure --logs 2 \
  --body "refund card $card for $email via key $aws" >/dev/null 2>&1
sleep 3

for v in "$card" "$email" "$aws"; do check "cleartext absent from cyber-otel output: ${v:0:8}..." absent "$v" "$L/cyber-otel.out"; done
check "AWS key masked" grep -qF "[REDACTED:aws-access-key-id]" "$L/cyber-otel.out"
tok=$(grep -oE 'tok:card:v[0-9]+:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+~' "$L/cyber-otel.out" | head -1)
check "card token produced" test -n "$tok"
instance=$(grep -o '"instance":"[^"]*"' "$L/identity-cyber-otel.log" | head -1 | cut -d'"' -f4)
check "DEK registered with producer = $TENANT.cyber-otel/$instance" grep -qF "\"producer\":\"$TENANT.cyber-otel/$instance\"" "$D/tenants/$TENANT/registry.jsonl"

reveal() { # reveal <identity dir> <role>
  "$b/detokenizer" reveal -cert "$L/$1/cert.pem" -key "$L/$1/key.pem" -zts-url "$ZTS_URL" -zts-ca "$ZTS_CA" \
    -tenant "$TENANT" -role "$2" -endpoint https://127.0.0.1:8443 -ca "$D/ca.pem" -case CASE-LIVE-1 -token "$tok" 2>&1 || true
}
out=$(reveal id-analyst cyber-analyst)
check "analyst reveals the card via a real cert-bound ZTS token" grep -qF "\"value\":\"$card\"" <<<"$out"
out=$(reveal id-cyber-otel otel-producers)
check "agent identity cannot reveal (403)" grep -q '^403' <<<"$out"
out=$(reveal id-cyber-otel cyber-analyst)
check "agent cannot even get a cyber-analyst token" grep -qiE 'access token|403' <<<"$out"
check "audit: analyst reveal recorded with tenant + bound-token" grep -qF "\"tenant\":\"$TENANT\",\"principal\":\"$TENANT.analyst\",\"auth_method\":\"bound-token\"" "$D/audit.jsonl"
check "audit free of the value" absent "$card" "$D/audit.jsonl"
exit $fail
