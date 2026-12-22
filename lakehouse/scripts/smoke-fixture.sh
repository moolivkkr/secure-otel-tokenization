#!/usr/bin/env bash
# The ingest flow on the fixture dataset: files -> collector -> S3 -> Iceberg -> SELECT. Then the
# reruns that must add nothing. Needs `stack.sh up`, _build/lakehouse-dev and _build/detokenizer.
# Drops and refills endpoint.fixture; touches nothing else.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
build="$here/../_build" port=18640
work=$(mktemp -d)
det=""
trap '[ -z "$det" ] || kill $det 2>/dev/null; rm -rf "$work"' EXIT
fail=0
check() { if grep -qF -- "$2" <<<"$3"; then echo "PASS $1"; else echo "FAIL $1: no $2"; fail=1; fi; }

spark() { "$here/scripts/spark.sh" endpoint "$@" 2>"$work/err" || { tail -40 "$work/err" >&2; exit 1; }; }
spark reset.py --dataset /app/testdata/fixture.yaml

mkdir -p "$work/tenant"
"$build/detokenizer" keygen -agent "$work/tenant/agent.json" -service "$work/tenant/service.json" \
  -classes card,ssn,email,iban,phone,username,sid >/dev/null
printf 'groups: {}\ngrants: []\n' >"$work/tenant/policy.yaml"
"$build/detokenizer" serve -mode dev -tenant-dir "$work/tenant" -listen "127.0.0.1:$port" -audit "$work/audit" >"$work/det.log" 2>&1 &
det=$!
sleep 1
collect() {
  "$here/scripts/collect.sh" --work "$work" --dataset "$here/spark/testdata/fixture.yaml" --input "$here/spark/testdata/samples" \
    --agent-keyset "$work/tenant/agent.json" --registry "http://127.0.0.1:$port/v1/deks" || { tail -5 "$work/collector.log"; exit 1; }
}
ingest() { spark ingest.py --dataset /app/testdata/fixture.yaml "$@" | grep '^INGEST'; }

collect
out=$(ingest); echo "$out"
check "logons: 3 rows" '"logons": {"read": 3, "added": 3}' "$out"
check "ssh: 3 rows, two of them identical lines" '"ssh": {"read": 3, "added": 3}' "$out"
check "unmapped: 3 rows" '"unmapped_events": {"read": 3, "added": 3}' "$out"
out=$(ingest); echo "$out"
check "rerun reads nothing" '"tables": {}' "$out"
out=$(ingest --checkpoint "s3a://endpoint-lake/checkpoints/ingest/fixture/again"); echo "$out"
check "everything read again adds nothing" '"logons": {"read": 3, "added": 0}, "ssh": {"read": 3, "added": 0}, "unmapped_events": {"read": 3, "added": 0}' "$out"
collect
out=$(ingest); echo "$out"
check "same files collected again (new ciphertext) add nothing" '"logons": {"read": 3, "added": 0}, "ssh": {"read": 3, "added": 0}, "unmapped_events": {"read": 3, "added": 0}' "$out"

out=$(spark query.py - <<'SQL'
SELECT event_time, event_id, activity_id, user_name_tok, user_name_idx, user_sid_tok, process_id, process_name, elevated, privileges, sha256, message, labels, amount, hired, unmapped FROM endpoint.fixture.logons ORDER BY event_time;
SELECT event_time, hostname, pid, message FROM endpoint.fixture.ssh ORDER BY event_time;
SELECT event_time, source, reason, record FROM endpoint.fixture.unmapped_events ORDER BY reason;
SELECT count(*) AS same_person FROM endpoint.fixture.logons GROUP BY user_name_idx HAVING user_name_idx IS NOT NULL;
SHOW CREATE TABLE endpoint.fixture.logons;
SQL
)
echo "$out" | cut -c1-900
check "DOMAIN\\user and USER have one index" '{"same_person": 2}' "$out"
check "exempt value stays clear without index" '"user_name_tok": "SYSTEM", "user_name_idx": null' "$out"
for v in alice.johnson bob.miller S-1-5-21-1-2-3-1104; do
  if grep -qi -- "$v" <<<"$out"; then echo "FAIL $v is in the tables"; fail=1; else echo "PASS $v is not in the tables"; fi
done
exit $fail
