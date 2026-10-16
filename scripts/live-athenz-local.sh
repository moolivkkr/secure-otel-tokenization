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
tenant_dir="${TENANT_DIR:-$(ls -td ~/.vertix-dev-agent/*/ | head -1)}"
set -a; . "$tenant_dir/env"; set +a
mkdir -p "$L"; chmod 700 "$L"

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

# 1. Workload identities: identity-agent for cyber-otel and for the analyst.
for svc in cyber-otel analyst; do
  out="$L/id-$svc"; rm -rf "$out"; mkdir -p "$out"; chmod 700 "$out"
  "$b/identity-agent" -device-cert "$DEVICE_CERT" -device-key "$DEVICE_KEY" -zts-ca "$ZTS_CA" -zts-url "$ZTS_URL" \
    -tenant "$TENANT" -service "$svc" -machine "$MACHINE" -namespace "$NAMESPACE" -bundle-url "$BUNDLE_URL" \
    -out "$out" -bootstrap-timeout 2m >"$L/identity-$svc.log" 2>&1 &
  pids+=($!)
done
for _ in $(seq 1 120); do [ -f "$L/id-cyber-otel/ready" ] && [ -f "$L/id-analyst/ready" ] && break; sleep 1; done
[ -f "$L/id-cyber-otel/ready" ] || { echo "FAIL: identity-agent not ready"; tail "$L"/identity-*.log; exit 1; }

# 2. Detokenizer: test server cert, per-tenant keys, identity registry for the live ZTS.
D="$L/detok"; rm -rf "$D"; mkdir -p "$D/tenants/$TENANT"; chmod -R 700 "$D"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=detok-test-ca" \
  -keyout "$D/ca.key" -out "$D/ca.pem" 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=detokenizer" -keyout "$D/server.key" -out "$D/server.csr" 2>/dev/null
printf "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n" >"$D/ext.cnf"
openssl x509 -req -in "$D/server.csr" -CA "$D/ca.pem" -CAkey "$D/ca.key" -CAcreateserial -days 1 -extfile "$D/ext.cnf" -out "$D/server.pem" 2>/dev/null
"$b/detokenizer" keygen -agent "$D/tenants/$TENANT/agent.json" -service "$D/tenants/$TENANT/service.json"
python3 - "$D/identity-registry.json" "$TENANT" "$ZTS_URL" "$TENANT_BUNDLE" "$BASE_DOMAIN" <<'PY'
import json, sys
out, tenant, zts, bundle, base = sys.argv[1:]
json.dump({"tenants": [{"tenant": tenant, "issuers": [{
    "iss": zts, "provider": "athenz", "jwks_uri": zts + "/oauth2/keys?rfc=true", "audiences": [tenant],
    "x509_bundle_pem": open(bundle).read(), "spiffe_trust_domain": f"{tenant}.{base}",
    "required_capabilities": ["mtls_client_auth", "cert_bound_tokens"]}]}]}, open(out, "w"), indent=1)
PY
"$b/detokenizer" serve -mode athenz -listen 127.0.0.1:8443 -tenants-dir "$D/tenants" -tls-cert "$D/server.pem" \
  -tls-key "$D/server.key" -identity-registry "$D/identity-registry.json" -zts-ca "$ZTS_CA" -namespace "$NAMESPACE" \
  -audit "$D/audit.jsonl" >"$D/detokenizer.log" 2>&1 &
pids+=($!)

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
for _ in $(seq 1 60); do curl -fs http://127.0.0.1:13133/ >/dev/null 2>&1 && break; sleep 0.5; done
curl -fs http://127.0.0.1:13133/ >/dev/null || { echo "FAIL: cyber-otel not healthy"; tail -30 "$L/cyber-otel.out"; exit 1; }

card="4111 1111 1111 1111"; email="alice.smith@example.com"; aws="AKIAABCDEFGHIJKLMNOP"
"$b/telemetrygen" logs --otlp-endpoint 127.0.0.1:4317 --otlp-insecure --logs 2 \
  --body "refund card $card for $email via key $aws" >/dev/null 2>&1
sleep 3

fail=0
check() { if "${@:2}"; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi; }
absent() { ! grep -qF -- "$1" "$2"; }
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
