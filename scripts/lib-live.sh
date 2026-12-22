#!/usr/bin/env bash
# Shared setup for the live Athenz scripts (sourced). Needs: root, b (=_build), L (work dir).
tenant_dir="${TENANT_DIR:-$(ls -td ~/.vertix-dev-agent/*/ | head -1)}"
set -a; . "$tenant_dir/env"; set +a
mkdir -p "$L"; chmod 700 "$L"

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

fail=0
check() { if "${@:2}"; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi; }
absent() { ! grep -qF -- "$1" "$2"; }

# start_identity <service> [extra identity-agent flags...]: writes $L/id-<service>/{cert,key,ca}.pem
start_identity() {
  local svc="$1"; shift
  local out="$L/id-$svc"; rm -rf "$out"; mkdir -p "$out"; chmod 700 "$out"
  "$b/identity-agent" -device-cert "$DEVICE_CERT" -device-key "$DEVICE_KEY" -zts-ca "$ZTS_CA" -zts-url "$ZTS_URL" \
    -tenant "$TENANT" -service "$svc" -machine "$MACHINE" -namespace "$NAMESPACE" -bundle-url "$BUNDLE_URL" \
    -out "$out" -bootstrap-timeout 2m "$@" >"$L/identity-$svc.log" 2>&1 &
  pids+=($!)
}

wait_ready() { # wait_ready <service>...
  for svc in "$@"; do
    for _ in $(seq 1 120); do [ -f "$L/id-$svc/ready" ] && break; sleep 1; done
    [ -f "$L/id-$svc/ready" ] || { echo "FAIL: identity-agent $svc not ready"; tail "$L/identity-$svc.log"; exit 1; }
  done
}

# test_ca <dir>; server_cert <dir> <name>: a throwaway CA + server cert for 127.0.0.1/localhost.
test_ca() {
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj "/CN=live-test-ca" \
    -keyout "$1/ca.key" -out "$1/ca.pem" 2>/dev/null
}
server_cert() {
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$1/$2.key" -out "$1/$2.csr" 2>/dev/null
  printf "subjectAltName=IP:127.0.0.1,DNS:localhost\nextendedKeyUsage=serverAuth\n" >"$1/ext.cnf"
  openssl x509 -req -in "$1/$2.csr" -CA "$1/ca.pem" -CAkey "$1/ca.key" -CAcreateserial -days 1 -extfile "$1/ext.cnf" -out "$1/$2.pem" 2>/dev/null
}

# identity_registry <out>: tenant -> live ZTS issuer (JWKS) + tenant CA bundle.
identity_registry() {
  python3 - "$1" "$TENANT" "$ZTS_URL" "$TENANT_BUNDLE" "$BASE_DOMAIN" <<'PY'
import json, sys
out, tenant, zts, bundle, base = sys.argv[1:]
json.dump({"tenants": [{"tenant": tenant, "issuers": [{
    "iss": zts, "provider": "athenz", "jwks_uri": zts + "/oauth2/keys?rfc=true", "audiences": [tenant],
    "x509_bundle_pem": open(bundle).read(), "spiffe_trust_domain": f"{tenant}.{base}",
    "required_capabilities": ["mtls_client_auth", "cert_bound_tokens"]}]}]}, open(out, "w"), indent=1)
PY
}

# start_detokenizer: athenz mode on 127.0.0.1:8443, state in $D.
start_detokenizer() {
  D="$L/detok"; rm -rf "$D"; mkdir -p "$D/tenants/$TENANT"; chmod -R 700 "$D"
  test_ca "$D"; server_cert "$D" server
  "$b/detokenizer" keygen -agent "$D/tenants/$TENANT/agent.json" -service "$D/tenants/$TENANT/service.json"
  identity_registry "$D/identity-registry.json"
  serve_detokenizer
}

serve_detokenizer() { # (re)start the service on the keys and registry in $D; sets DETOK_PID
  "$b/detokenizer" serve -mode athenz -listen 127.0.0.1:8443 -tenants-dir "$D/tenants" -tls-cert "$D/server.pem" \
    -tls-key "$D/server.key" -identity-registry "$D/identity-registry.json" -zts-ca "$ZTS_CA" -namespace "$NAMESPACE" \
    -analyst-services analyst -audit "$D/audit.jsonl" -rate "${DETOK_RATE:-30}" >>"$D/detokenizer.log" 2>&1 &
  DETOK_PID=$!; pids+=($DETOK_PID)
}

wait_health() { # wait_health <port> <log>
  for _ in $(seq 1 60); do curl -fs "http://127.0.0.1:$1/" >/dev/null 2>&1 && return 0; sleep 0.5; done
  echo "FAIL: not healthy on :$1"; tail -30 "$2"; exit 1
}

metric() { # metric <port> <name> -> summed value
  curl -fs "http://127.0.0.1:$1/metrics" | awk -v m="$2" '$1 ~ "^"m"({|$)" {s+=$2} END {printf "%d", s}'
}
