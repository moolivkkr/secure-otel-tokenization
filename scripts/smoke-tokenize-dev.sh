#!/usr/bin/env bash
# End-to-end two-way tokenization on localhost with static dev keys (no Athenz/Vault yet):
# keygen -> detokenizer -> collector (one tokenize pass on logs) -> telemetrygen logs with
# PII and a secret -> assert PII left only as tokens, secret masked, analysts can reveal, others
# cannot, audit log holds no cleartext.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
b="$root/_build"
keys="$b/dev-keys"
col="$b/redact-dev/otelcol-redact-dev"
out="$b/redact-dev/tokenize.out"
detok="http://127.0.0.1:8480"

card="4111 1111 1111 1111"
email="alice.smith@example.com"
ssn="123-45-6789"
aws_key="AKIAABCDEFGHIJKLMNOP"

rm -rf "$keys" && mkdir -p "$keys"
"$b/detokenizer" keygen -agent "$keys/agent.json" -service "$keys/service.json"
cat >"$keys/policy.yaml" <<'POLICY'
groups:
  cyber-analyst: [analyst.alice, analyst.bob]
POLICY

pids=()
cleanup() { for p in "${pids[@]}"; do kill "$p" 2>/dev/null || true; wait "$p" 2>/dev/null || true; done; }
trap cleanup EXIT

"$b/detokenizer" serve -keys "$keys/service.json" -policy "$keys/policy.yaml" \
  -registry "$keys/registry.jsonl" -audit "$keys/audit.jsonl" >"$keys/detokenizer.log" 2>&1 &
pids+=($!)
DEV_AGENT_KEYSET="$keys/agent.json" "$col" --config "$root/distributions/redact-dev/config-tokenize.yaml" >"$out" 2>&1 &
pids+=($!)

for _ in $(seq 1 50); do
  curl -fs "$detok/healthz" >/dev/null && curl -fs http://127.0.0.1:13133/ >/dev/null && break
  sleep 0.2
done
curl -fs http://127.0.0.1:13133/ >/dev/null || { echo "FAIL: collector not healthy"; tail -20 "$out"; exit 1; }

"$b/telemetrygen" logs --otlp-endpoint 127.0.0.1:4317 --otlp-insecure --logs 3 \
  --body "refund card $card for $email ssn $ssn via key $aws_key" >/dev/null 2>&1
sleep 2 # batch flush + async data key registration

fail=0
check() { if "${@:2}"; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi; }
absent() { ! grep -qF -- "$1" "$2"; }

for v in "$card" "$email" "$ssn" "$aws_key"; do
  check "cleartext absent from exported logs: ${v:0:8}..." absent "$v" "$out"
done
check "secret masked by tokenize (credentials pack, same pass)" grep -qF "[REDACTED:aws-access-key-id]" "$out"

tokens=$(grep -oE 'tok:[a-z0-9_-]+:v[0-9]+:[A-Za-z0-9_-]*\.[A-Za-z0-9_-]{16}\.[A-Za-z0-9_-]+~' "$out" | sort -u)
card_toks=$(grep '^tok:card:' <<<"$tokens" || true)
check "3 logs x 3 classes produced 9 distinct tokens" test "$(wc -l <<<"$tokens" | tr -d ' ')" -eq 9
check "same card -> same index in every token (pivot without reveal)" \
  test "$(cut -d: -f4 <<<"$card_toks" | cut -d. -f1 | sort -u | wc -l | tr -d ' ')" -eq 1

reveal() { # reveal <principal> <token> <case>
  curl -s -o "$b/reveal.json" -w '%{http_code}' -H "X-Dev-Principal: $1" -H 'Content-Type: application/json' \
    -d "{\"token\":\"$2\",\"case_id\":\"$3\"}" "$detok/v1/reveal"
}
original() {
  if [ "$1" = card ]; then echo "$card"; elif [ "$1" = email ]; then echo "$email"; else echo "$ssn"; fi
}
for class in card email ssn; do
  tok=$(grep "^tok:$class:" <<<"$tokens" | head -1)
  want=$(original "$class")
  code=$(reveal analyst.alice "$tok" "CASE-42")
  got=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("value",""))' "$b/reveal.json")
  check "analyst reveals $class" test "$code" = 200 -a "$got" = "$want"
done
tok=$(head -1 <<<"$card_toks")
check "non-analyst denied (403)" test "$(reveal someone.else "$tok" CASE-42)" = 403
check "missing case id rejected (400)" test "$(reveal analyst.bob "$tok" "")" = 400

check "audit has a record per reveal attempt" test "$(wc -l <"$keys/audit.jsonl" | tr -d ' ')" -eq 5
for v in "$card" "$email" "$ssn" "$tok"; do
  check "audit log free of cleartext/token: ${v:0:8}..." absent "$v" "$keys/audit.jsonl"
done
check "registry holds only wrapped keys (no cleartext)" absent "$card" "$keys/registry.jsonl"

metrics=$(curl -fs http://127.0.0.1:8888/metrics)
check "tokens-per-class metric exported" grep -q 'otelcol_processor_tokenize_tokens{.*class="card"' <<<"$metrics"
check "masked-per-rule metric exported" grep -q 'otelcol_processor_tokenize_masked{.*rule_id="aws-access-key-id"' <<<"$metrics"
grep -E 'processor_tokenize_tokens\{' <<<"$metrics" | sed 's/^/  /'
exit $fail
