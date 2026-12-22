#!/usr/bin/env bash
# End to end with the reveal keys in KMS, on this machine:
#   key admin creates KMS keys (kms-setup) -> detokenizer loads them as the service identity ->
#   dev collector tokenizes logs with the KMS public keys -> data keys registered (HPKE,
#   ML-KEM-1024 + P-384) -> analyst reveals, each data key unwrapped by KMS Decapsulate +
#   DeriveSharedSecret -> KMS and detokenizer restart, reveal again -> wrong identities refused.
#
# Which KMS is pure configuration (standard AWS settings, nothing in the code):
#   KMS_MODE=local (default)  starts kmslocal on 127.0.0.1:$KMS_PORT (state + policy in $W/kms)
#                             and sets AWS_ENDPOINT_URL_KMS and local access key IDs.
#   KMS_MODE=aws              no endpoint override; credentials from the named profiles:
#                             KMS_ADMIN_PROFILE (kms:CreateKey, kms:GenerateDataKeyWithoutPlaintext)
#                             KMS_SERVICE_PROFILE (kms:GetPublicKey, Decapsulate, DeriveSharedSecret,
#                             Decrypt on the tenant's keys). Creates real keys: use a test account.
#   AWS_REGION                 default us-east-1.
#
# Needs: make kmslocal detokenizer build-redact-dev telemetrygen.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
W="${W:-$b/kms-e2e}"
KMS_MODE="${KMS_MODE:-local}"
KMS_PORT="${KMS_PORT:-18566}"
DETOK_PORT="${DETOK_PORT:-18580}"
OTLP_PORT="${OTLP_PORT:-18517}"
HEALTH_PORT="${HEALTH_PORT:-18533}"
METRICS_PORT="${METRICS_PORT:-18588}"
export AWS_REGION="${AWS_REGION:-us-east-1}"
TENANT=acme
T="$W/tenants/$TENANT"
detok="http://127.0.0.1:$DETOK_PORT"
col="$b/redact-dev/otelcol-redact-dev"

rm -rf "$W"; mkdir -p "$W/kms" "$T"; chmod -R 700 "$W"

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done; }
trap cleanup EXIT
fail=0
check() { if "${@:2}"; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi; }
absent() { ! grep -qF -- "$1" "$2"; }
wait_http() { # wait_http <url> <log>
  for _ in $(seq 1 60); do curl -fs "$1" >/dev/null 2>&1 && return 0; sleep 0.25; done
  echo "FAIL: $1 not up"; tail -20 "$2"; exit 1
}

# --- identities: the only lines that differ between the local KMS and AWS KMS ----------------------
case "$KMS_MODE" in
local)
  cat >"$W/kms/policy.json" <<'EOF'
{"AKIDKEYADMIN": ["kms:CreateKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
 "AKIDDETOK":    ["kms:GetPublicKey", "kms:Decapsulate", "kms:DeriveSharedSecret", "kms:Decrypt"],
 "AKIDAGENT":    []}
EOF
  export AWS_ENDPOINT_URL_KMS="http://127.0.0.1:$KMS_PORT" AWS_SECRET_ACCESS_KEY=local
  export AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
  ADMIN_ENV=(AWS_ACCESS_KEY_ID=AKIDKEYADMIN) SERVICE_ENV=(AWS_ACCESS_KEY_ID=AKIDDETOK) AGENT_ENV=(AWS_ACCESS_KEY_ID=AKIDAGENT)
  start_kms() {
    "$b/kmslocal" -listen "127.0.0.1:$KMS_PORT" -state "$W/kms/state.json" -region "$AWS_REGION" \
      -policy "$W/kms/policy.json" >>"$W/kms/kmslocal.log" 2>&1 &
    KMS_PID=$!; pids+=($KMS_PID)
    wait_http "http://127.0.0.1:$KMS_PORT/_calls" "$W/kms/kmslocal.log"
  }
  kms_calls() { curl -fs "http://127.0.0.1:$KMS_PORT/_calls"; }
  ;;
aws)
  : "${KMS_ADMIN_PROFILE:?set KMS_ADMIN_PROFILE}" "${KMS_SERVICE_PROFILE:?set KMS_SERVICE_PROFILE}"
  unset AWS_ENDPOINT_URL_KMS AWS_ENDPOINT_URL AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY
  ADMIN_ENV=(AWS_PROFILE="$KMS_ADMIN_PROFILE") SERVICE_ENV=(AWS_PROFILE="$KMS_SERVICE_PROFILE")
  AGENT_ENV=(AWS_PROFILE="${KMS_AGENT_PROFILE:-$KMS_ADMIN_PROFILE}")
  start_kms()  { :; }
  kms_calls()  { echo '{}'; } # use CloudTrail for call counts in AWS
  ;;
*) echo "KMS_MODE must be local or aws"; exit 2 ;;
esac

# env execs the program, so a backgrounded call's $! is the program itself (stoppable by PID).
as_admin()   { env "${ADMIN_ENV[@]}" "$@"; }
as_service() { env "${SERVICE_ENV[@]}" "$@"; }
as_agent()   { env "${AGENT_ENV[@]}" "$@"; }

# --- 1. key administrator creates the tenant's keys --------------------------------------------------
start_kms
as_admin "$b/detokenizer" kms-setup -tenant "$TENANT" -out "$T/kms.json" -classes card,ssn,email,iban,phone >"$W/kms-setup.log" 2>&1
check "kms-setup wrote kms.json (5 classes)" test "$(python3 -c 'import json,sys; print(len(json.load(open(sys.argv[1]))["classes"]))' "$T/kms.json")" = 5
check "kms.json names keys by ARN" grep -q "\"mlkem_key\": \"arn:aws:kms:$AWS_REGION:" "$T/kms.json"
check "tenant directory holds no private key file" test "$(ls "$T")" = "kms.json"
check "kms.json holds no private key fields" absent '"private' "$T/kms.json"

# --- 2. only the service identity can load the reveal keys -------------------------------------------
if as_admin "$b/detokenizer" agent-keyset -tenant-dir "$T" -out "$W/denied.json" >"$W/admin-load.log" 2>&1; then
  check "key admin cannot use the reveal keys" false
else
  check "key admin cannot use the reveal keys (AccessDenied)" grep -q AccessDenied "$W/admin-load.log"
fi
if as_agent "$b/detokenizer" agent-keyset -tenant-dir "$T" -out "$W/denied.json" >"$W/agent-load.log" 2>&1; then
  check "agent identity cannot call KMS" false
else
  check "agent identity cannot call KMS (AccessDenied)" grep -q AccessDenied "$W/agent-load.log"
fi
as_service "$b/detokenizer" agent-keyset -tenant-dir "$T" -out "$W/agent.json" >"$W/agent-keyset.log" 2>&1
check "agent keyset: ML-KEM-1024 + P-384 public keys (KEM 0x51, 1665 B)" python3 - "$W/agent.json" <<'PY'
import base64, json, sys
cs = json.load(open(sys.argv[1]))["classes"]
assert len(cs) == 5 and all(c["kem"] == 0x51 and len(base64.b64decode(c["public"])) == 1568 + 97 for c in cs), cs
PY

# --- 3. detokenizer (service identity) and dev collector ----------------------------------------------
cat >"$W/policy.yaml" <<'POLICY'
groups:
  cyber-analyst: [analyst.alice]
POLICY
start_detok() {
  env "${SERVICE_ENV[@]}" "$b/detokenizer" serve -mode dev -listen "127.0.0.1:$DETOK_PORT" -tenant-dir "$T" -policy "$W/policy.yaml" \
    -audit "$W/audit.jsonl" >>"$W/detokenizer.log" 2>&1 &
  DETOK_PID=$!; pids+=($DETOK_PID)
  wait_http "$detok/healthz" "$W/detokenizer.log"
}
start_detok
check "detokenizer reports which KMS it uses" grep -qE "KMS: (KMS endpoint http://127.0.0.1:$KMS_PORT|AWS KMS)" "$W/detokenizer.log"

sed -e "s#127.0.0.1:4317#127.0.0.1:$OTLP_PORT#; s#127.0.0.1:13133#127.0.0.1:$HEALTH_PORT#; s#port: 8888#port: $METRICS_PORT#" \
  -e "s#http://127.0.0.1:8480/v1/deks#$detok/v1/deks#" "$root/distributions/redact-dev/config-tokenize.yaml" >"$W/collector.yaml"
DEV_AGENT_KEYSET="$W/agent.json" "$col" --config "$W/collector.yaml" >"$W/collector.out" 2>&1 &
pids+=($!)
wait_http "http://127.0.0.1:$HEALTH_PORT/" "$W/collector.out"

card="4111 1111 1111 1111"; email="alice.smith@example.com"; ssn="123-45-6789"; aws_key="AKIAABCDEFGHIJKLMNOP"
"$b/telemetrygen" logs --otlp-endpoint "127.0.0.1:$OTLP_PORT" --otlp-insecure --logs 3 \
  --body "refund card $card for $email ssn $ssn via key $aws_key" >/dev/null 2>&1
sleep 3 # batch flush + data key registration

for v in "$card" "$email" "$ssn" "$aws_key"; do
  check "cleartext absent from exported logs: ${v:0:8}..." absent "$v" "$W/collector.out"
done
check "secret masked" grep -qF "[REDACTED:aws-access-key-id]" "$W/collector.out"
tokens=$(grep -oE 'tok:[a-z0-9_-]+:v[0-9]+:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+~' "$W/collector.out" | sort -u)
check "3 logs x 3 classes -> 9 tokens" test "$(wc -l <<<"$tokens" | tr -d ' ')" -eq 9
deks=$(wc -l <"$T/registry.jsonl" | tr -d ' ')
check "data keys registered, wrapped with KEM 0x51 (MLKEM1024-P384)" python3 - "$T/registry.jsonl" <<'PY'
import base64, json, sys
rs = [json.loads(l) for l in open(sys.argv[1])]
assert rs and all(r["kem"] == 0x51 and len(base64.b64decode(r["wrapped"])) == 1713 for r in rs), rs[:1]
PY
check "registry free of cleartext" absent "$card" "$T/registry.jsonl"

reveal() { # reveal <principal> <token>
  curl -s -o "$W/reveal.json" -w '%{http_code}' -H "X-Dev-Principal: $1" -H 'Content-Type: application/json' \
    -d "{\"token\":\"$2\",\"case_id\":\"CASE-KMS-1\"}" "$detok/v1/reveal"
}
value() { python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("value",""))' "$W/reveal.json"; }
reveal_all() { # reveal_all <label>
  for pair in "card:$card" "email:$email" "ssn:$ssn"; do
    class=${pair%%:*}; want=${pair#*:}
    tok=$(grep "^tok:$class:" <<<"$tokens" | head -1)
    code=$(reveal analyst.alice "$tok")
    check "$1: analyst reveals $class" test "$code" = 200 -a "$(value)" = "$want"
  done
}
calls() { kms_calls | python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',0))"; }

before_d=$(calls Decapsulate); before_e=$(calls DeriveSharedSecret)
reveal_all "first reveal"
d=$(( $(calls Decapsulate) - before_d )); e=$(( $(calls DeriveSharedSecret) - before_e ))
if [ "$KMS_MODE" = local ]; then
  check "each data key unwrapped in KMS: $d Decapsulate, $e DeriveSharedSecret for 3 data keys" test "$d" -eq 3 -a "$e" -eq 3
  reveal_all "second reveal (cached)"
  check "opened data keys cached: no further KMS unwraps" test "$(( $(calls Decapsulate) - before_d ))" -eq 3
fi
check "non-analyst denied (403)" test "$(reveal someone.else "$(head -1 <<<"$tokens")")" = 403
check "audit free of cleartext" absent "$card" "$W/audit.jsonl"

# --- 4. restart KMS and detokenizer: keys come back from KMS, data keys from the registry ----------
kill "$DETOK_PID"; wait "$DETOK_PID" 2>/dev/null || true
for _ in $(seq 1 40); do curl -fs "$detok/healthz" >/dev/null 2>&1 || break; sleep 0.25; done
check "old detokenizer stopped before restart" bash -c "! curl -fs $detok/healthz >/dev/null 2>&1"
if [ "$KMS_MODE" = local ]; then kill "$KMS_PID"; wait "$KMS_PID" 2>/dev/null || true; start_kms; fi
start_detok
reveal_all "after restart"
if [ "$KMS_MODE" = local ]; then
  check "after restart: unwrapped through KMS again" test "$(calls Decapsulate)" -eq 3
  check "local KMS state file is 0600" test "$(stat -f %Lp "$W/kms/state.json")" = 600
fi

# --- 5. the service identity cannot create keys -------------------------------------------------------
if as_service "$b/detokenizer" kms-setup -tenant "$TENANT" -out "$W/rogue.json" -classes card >"$W/svc-setup.log" 2>&1; then
  check "service identity cannot create keys" false
else
  check "service identity cannot create keys (AccessDenied)" grep -q AccessDenied "$W/svc-setup.log"
fi

echo "KMS: $KMS_MODE, region $AWS_REGION; $deks data keys; KMS calls $(kms_calls | tr -d '\n')"
exit $fail
