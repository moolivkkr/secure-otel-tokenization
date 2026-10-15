#!/usr/bin/env bash
# Smoke test for patternredact on localhost, no TLS or auth: start the redact-dev collector, send
# logs/traces/metrics carrying secrets with telemetrygen, and assert that the exported data holds
# redaction markers and none of the raw secrets, and that per-rule match metrics are exposed.
#
# Prereqs (from repo root):
#   (cd distributions/redact-dev && go run go.opentelemetry.io/collector/cmd/builder@v0.163.0 --config manifest.yaml)
#   GOBIN=$PWD/_build go install github.com/open-telemetry/opentelemetry-collector-contrib/cmd/telemetrygen@v0.163.0
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
col="$root/_build/redact-dev/otelcol-redact-dev"
tg="$root/_build/telemetrygen"
out="$root/_build/redact-dev/collector.out"

aws_key="AKIAABCDEFGHIJKLMNOP"
gh_token="ghp_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
card="4111 1111 1111 1111"
bearer="abcdefghijklmnopqrstuv0123"
email="alice@example.com"

"$col" --config "$root/distributions/redact-dev/config.yaml" >"$out" 2>&1 &
pid=$!
trap 'kill $pid 2>/dev/null || true; wait $pid 2>/dev/null || true' EXIT

for _ in $(seq 1 50); do
  curl -fs http://127.0.0.1:13133/ >/dev/null && break
  sleep 0.2
done
curl -fs http://127.0.0.1:13133/ >/dev/null || { echo "FAIL: collector not healthy"; cat "$out"; exit 1; }

common=(--otlp-endpoint 127.0.0.1:4317 --otlp-insecure)
"$tg" logs "${common[@]}" --logs 3 --body "charged card $card using key $aws_key" \
  --telemetry-attributes "auth=\"Bearer $bearer\"" --otlp-attributes "deploy.token=\"$gh_token\"" >/dev/null 2>&1
"$tg" traces "${common[@]}" --traces 2 \
  --telemetry-attributes "db.url=\"postgres://app:s3cr3tpw@db:5432/x\"" --telemetry-attributes "user=\"$email\"" >/dev/null 2>&1
"$tg" metrics "${common[@]}" --metrics 2 --telemetry-attributes "key=\"$aws_key\"" >/dev/null 2>&1

sleep 2 # batch processor timeout is 200ms; leave room for the debug exporter to flush
metrics="$(curl -fs http://127.0.0.1:8888/metrics)"

fail=0
check() { # check <description> <command...>
  if "${@:2}"; then echo "PASS: $1"; else echo "FAIL: $1"; fail=1; fi
}
absent() { ! grep -qF -- "$1" "$out"; }
present() { grep -qF -- "$1" "$out"; }

for secret in "$aws_key" "$gh_token" "$card" "$bearer" "s3cr3tpw" "$email"; do
  check "raw secret absent from exported data: ${secret:0:6}..." absent "$secret"
done
for marker in "[REDACTED:payment-card]" "[REDACTED:aws-access-key-id]" "[REDACTED:github-token]" \
  "[REDACTED:authorization-bearer]" "[REDACTED:url-credentials]" "[HMAC:email:"; do
  check "marker present: $marker" present "$marker"
done
check "per-rule match metric exported" grep -q 'otelcol_processor_patternredact_matches{.*rule_id="aws-access-key-id"' <<<"$metrics"
check "bytes scanned metric exported" grep -q '^otelcol_processor_patternredact_bytes_scanned ' <<<"$metrics"
check "no secret in collector's own metrics" bash -c "! grep -qF '$aws_key' <<<\"\$0\"" "$metrics"

grep -E 'patternredact_matches{' <<<"$metrics" | sed 's/^/  /'
exit $fail
