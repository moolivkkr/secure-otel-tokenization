#!/usr/bin/env bash
# stack.sh up       build the Spark image, start S3, create users, buckets and bucket policies
# stack.sh down     stop and remove this project's containers (data stays in its volume)
# stack.sh verify   show that S3 credentials reach only what they should
#
# Per tenant two S3 users: <tenant>-spark owns the bucket, <tenant>-collector may only write under
# landing/. Keys are random, made on first `up`, and live in
# $LAKE_STATE/*.env (default _build/lakehouse, git-ignored). LAKE_STATE must be an absolute path.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
state="${LAKE_STATE:-$here/../_build/lakehouse}"
export PATH="/Applications/Docker.app/Contents/Resources/bin:$PATH"
url="http://127.0.0.1:${LAKE_S3_PORT:-18600}"
tenants="endpoint payments"
unset AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN  # never the caller's own AWS identity
dc() { docker compose -f "$here/compose.yaml" "$@"; }
rand() { openssl rand -hex 20; }

# s3 <env file> <method> <path> [curl args]: prints the HTTP status. The key goes through stdin, so
# it does not show in the process list.
s3() {
  local f="$1" m="$2" p="$3"; shift 3
  (. "$f"; printf 'user = "%s:%s"\n' "${AWS_ACCESS_KEY_ID:-$ROOT_ACCESS_KEY_ID}" "${AWS_SECRET_ACCESS_KEY:-$ROOT_SECRET_ACCESS_KEY}") |
    curl -s -K - --aws-sigv4 "aws:amz:us-east-1:s3" -o "${S3_OUT:-/dev/null}" -w '%{http_code}' -X "$m" "$@" "$url$p"
}

up() {
  mkdir -p "$state" && chmod 700 "$state"
  umask 077
  [ -f "$state/root.env" ] || printf 'ROOT_ACCESS_KEY_ID=lake-root\nROOT_SECRET_ACCESS_KEY=%s\n' "$(rand)" >"$state/root.env"
  for t in $tenants; do
    T=$(tr '[:lower:]' '[:upper:]' <<<"$t")
    [ -f "$state/$t.env" ] || printf "LAKE_${T}_BUCKET=%s\nLAKE_${T}_ACCESS_KEY=%s\nLAKE_${T}_SECRET_KEY=%s\n" "$t-lake" "$t-spark" "$(rand)" >"$state/$t.env"
    [ -f "$state/$t-collector.env" ] || printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "$t-collector" "$(rand)" >"$state/$t-collector.env"
  done
  docker image inspect otel-lakehouse/spark:dev >/dev/null 2>&1 && [ -z "${REBUILD:-}" ] || dc --profile jobs build spark-endpoint
  dc up -d --wait s3
  admin() { # runs in the s3 container with the root key from its environment; "$@" is read from stdin
    dc exec -T s3 sh -c 'set -e; export ADMIN_ACCESS_KEY_ID=$ROOT_ACCESS_KEY_ID ADMIN_SECRET_ACCESS_KEY=$ROOT_SECRET_ACCESS_KEY ADMIN_ENDPOINT_URL=http://127.0.0.1:7070
      while read -r line; do versitygw admin $line; done' | sed 's/^/  /'
  }
  users=$(admin <<<"list-users")
  buckets=$(admin <<<"list-buckets")
  for t in $tenants; do
    T=$(tr '[:lower:]' '[:upper:]' <<<"$t")
    (. "$state/$t.env"; . "$state/$t-collector.env"; k="LAKE_${T}_SECRET_KEY"
      grep -q "$t-spark" <<<"$users" || echo "create-user --access $t-spark --secret ${!k} --role user"
      grep -q "$t-collector" <<<"$users" || echo "create-user --access $t-collector --secret $AWS_SECRET_ACCESS_KEY --role user"
      grep -q "$t-lake" <<<"$buckets" || echo "create-bucket --bucket $t-lake --owner $t-spark") | admin
    policy='{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Principal":{"AWS":["'$t-collector'"]},"Action":["s3:PutObject"],"Resource":["arn:aws:s3:::'$t-lake'/landing/*"]}]}'
    code=$(s3 "$state/root.env" PUT "/$t-lake?policy=" -H 'Content-Type: application/json' --data-binary "$policy")
    [[ $code == 20? ]] || { echo "bucket policy for $t-lake: HTTP $code" >&2; exit 1; }
  done
  echo "S3 is up at $url; keys in $state"
}

verify() {
  local fail=0 owner="$state/.owner.env"
  want() { if [ "$2" = "$3" ]; then echo "PASS $1 ($3)"; else echo "FAIL $1: want $2, got $3"; fail=1; fi; }
  for t in $tenants; do
    T=$(tr '[:lower:]' '[:upper:]' <<<"$t"); o=$([ "$t" = endpoint ] && echo payments || echo endpoint)
    (umask 077; . "$state/$t.env"; a="LAKE_${T}_ACCESS_KEY"; k="LAKE_${T}_SECRET_KEY"
      printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "${!a}" "${!k}" >"$owner")
    c="$state/$t-collector.env"
    want "$t-spark writes its own bucket" 200 "$(s3 "$owner" PUT "/$t-lake/isolation/probe" --data-binary probe)"
    want "$t-spark lists its own bucket" 200 "$(s3 "$owner" GET "/$t-lake?list-type=2&max-keys=1")"
    want "$t-spark cannot list $o-lake" 403 "$(s3 "$owner" GET "/$o-lake?list-type=2")"
    want "$t-spark cannot read $o-lake" 403 "$(s3 "$owner" GET "/$o-lake/isolation/probe")"
    want "$t-spark cannot write $o-lake" 403 "$(s3 "$owner" PUT "/$o-lake/isolation/x" --data-binary x)"
    want "$t-spark cannot change the policy of $o-lake" 403 "$(s3 "$owner" PUT "/$o-lake?policy=" --data-binary '{}')"
    want "$t-collector writes landing/" 200 "$(s3 "$c" PUT "/$t-lake/landing/_probe" --data-binary probe)"
    want "$t-collector cannot read landing/" 403 "$(s3 "$c" GET "/$t-lake/landing/_probe")"
    want "$t-collector cannot list its bucket" 403 "$(s3 "$c" GET "/$t-lake?list-type=2")"
    want "$t-collector cannot write the warehouse" 403 "$(s3 "$c" PUT "/$t-lake/warehouse/x" --data-binary x)"
    want "$t-collector cannot write $o-lake" 403 "$(s3 "$c" PUT "/$o-lake/landing/x" --data-binary x)"
    want "no key, no access to $t-lake" 403 "$(curl -s -o /dev/null -w '%{http_code}' "$url/$t-lake?list-type=2")"
    s3 "$owner" DELETE "/$t-lake/landing/_probe" >/dev/null
  done
  for t in $tenants; do # after both loops: the read test needs the other tenant's probe to exist
    T=$(tr '[:lower:]' '[:upper:]' <<<"$t")
    (. "$state/$t.env"; a="LAKE_${T}_ACCESS_KEY"; k="LAKE_${T}_SECRET_KEY"
      umask 077; printf 'AWS_ACCESS_KEY_ID=%s\nAWS_SECRET_ACCESS_KEY=%s\n' "${!a}" "${!k}" >"$owner")
    s3 "$owner" DELETE "/$t-lake/isolation/probe" >/dev/null
  done
  rm -f "$owner"
  return $fail
}

case "${1:-}" in
  up) up ;;
  down) dc --profile jobs down ;;
  verify) verify ;;
  *) sed -n '2,8p' "$0"; exit 2 ;;
esac
