# Sourced by test/e2e.sh and demo/demo.sh: the services around the lakehouse, for one state directory.
#
#   PLATFORM_STATE=/abs/dir KMS_PORT= ZTS_PORT= ENDPOINT_PORT= PAYMENTS_PORT=
#   platform_start endpoint payments     local KMS, local ZTS, one detokenizer per tenant (athenz mode)
#   platform_agent <tenant>              the collector's workload certificate; refreshed while it runs
#   platform_login <tenant> <user> <role[,role]> [expiry]   short-lived credential in creds/<tenant>/<user>
#   platform_stop [name ...]             stops only what this library started (pid files in run/)
#
# State: kms/ zts/ creds/ run/ log/ and <tenant>/{tenants/<tenant>,audit.jsonl,agent}. It holds private
# keys: mode 0700, never in git. The whole directory can be archived and started again (same ports).
_lake="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
_bin="$_lake/../_build"
export AWS_REGION=us-east-1 AWS_SECRET_ACCESS_KEY=local AWS_CONFIG_FILE=/dev/null AWS_SHARED_CREDENTIALS_FILE=/dev/null
export AWS_ENDPOINT_URL_KMS="http://127.0.0.1:$KMS_PORT" AWS_EC2_METADATA_DISABLED=true
unset AWS_SESSION_TOKEN AWS_PROFILE AWS_ACCESS_KEY_ID
S="$PLATFORM_STATE"
zts_url="https://127.0.0.1:$ZTS_PORT/zts/v1"

platform_port() { case "$1" in endpoint) echo "$ENDPOINT_PORT" ;; payments) echo "$PAYMENTS_PORT" ;; esac; }
platform_dataset() { case "$1" in endpoint) echo endpoint_security ;; payments) echo payments ;; esac; }

# _bg <name> <command...>: start in the background, remember the process
_bg() {
  local name="$1"; shift
  "$@" >>"$S/log/$name.log" 2>&1 &
  echo "$! $(basename "$1")" >"$S/run/$name.pid"
  disown   # no "Terminated" message when it is stopped
}
_alive() { # <name>: still the process that was started, not a later one with the same number
  local pid cmd; [ -f "$S/run/$1.pid" ] && read -r pid cmd <"$S/run/$1.pid" && ps -p "$pid" -o comm= 2>/dev/null | grep -q "$cmd\$"
}
_listening() { lsof -nP -t -iTCP:"$1" -sTCP:LISTEN >/dev/null; }
_wait() { # <name> <port>
  for _ in $(seq 80); do _alive "$1" && _listening "$2" && return; _alive "$1" || break; sleep 0.25; done
  echo "FAIL $1 did not start"; tail -20 "$S/log/$1.log"; return 1
}

platform_stop() {
  local n pid _c f
  [ $# -gt 0 ] || set -- $(cd "$S/run" 2>/dev/null && ls -- *.pid 2>/dev/null | sed 's/\.pid$//')
  for n in "$@"; do
    f="$S/run/$n.pid"
    if _alive "$n"; then
      read -r pid _c <"$f"; kill "$pid" 2>/dev/null || true
      for _ in $(seq 40); do _alive "$n" || break; sleep 0.1; done
    fi
    rm -f "$f"
  done
}

platform_detokenizer() { # <name> <tenant> <port> <audit file> [serve options]
  local name="$1" t="$2" port="$3" audit="$4"; shift 4
  AWS_ACCESS_KEY_ID=AKIDDETOK _bg "$name" "$_bin/detokenizer" serve -mode athenz -listen "127.0.0.1:$port" -tenants-dir "$S/$t/tenants" \
    -tls-cert "$S/zts/detokenizer/server.pem" -tls-key "$S/zts/detokenizer/server.key" -tls-kex pq-preferred \
    -identity-registry "$S/zts/detokenizer/identity-registry.json" -zts-ca "$S/zts/platform-ca.pem" -audit "$audit" "$@"
  _wait "$name" "$port"
}

platform_start() {
  local t p classes
  mkdir -p "$S"/{kms,zts,creds,run,log}; chmod 700 "$S" "$S"/*/
  for p in "$KMS_PORT" "$ZTS_PORT" $(for t in "$@"; do platform_port "$t"; done); do
    if _listening "$p"; then echo "port $p is in use; stop that process first" >&2; return 1; fi
  done
  # Keys are made by the key administrator and used by the detokenizer only.
  [ -f "$S/kms/policy.json" ] || cat >"$S/kms/policy.json" <<'J'
{"AKIDKEYADMIN": ["kms:CreateKey", "kms:GenerateDataKeyWithoutPlaintext", "kms:DescribeKey"],
 "AKIDDETOK":    ["kms:GetPublicKey", "kms:Decapsulate", "kms:DeriveSharedSecret", "kms:Decrypt"]}
J
  _bg kms "$_bin/kmslocal" -listen "127.0.0.1:$KMS_PORT" -state "$S/kms/state.json" -region us-east-1 -policy "$S/kms/policy.json"
  _wait kms "$KMS_PORT" || return 1
  [ -f "$S/zts/ztslocal.yaml" ] || cp "$_lake/../services/detokenizer/cmd/ztslocal/example.yaml" "$S/zts/ztslocal.yaml"
  _bg zts "$_bin/ztslocal" -listen "127.0.0.1:$ZTS_PORT" -dir "$S/zts"
  _wait zts "$ZTS_PORT" || return 1
  for t in "$@"; do
    mkdir -p "$S/$t/tenants/$t" "$S/$t/agent"; chmod 700 "$S/$t" "$S/$t"/*/ "$S/$t/tenants/$t"
    if [ ! -f "$S/$t/tenants/$t/kms.json" ]; then
      # The PII pack needs a key for each of its classes, also those the dataset has no column for.
      classes=$(sed -nE 's/^classes: *\[(.*)\].*/\1/p' "$_lake/datasets/$(platform_dataset "$t").yaml" | tr -d ' ')
      classes=$(tr , '\n' <<<"$classes,card,ssn,email,iban,phone" | sort -u | paste -sd, -)
      AWS_ACCESS_KEY_ID=AKIDKEYADMIN "$_bin/detokenizer" kms-setup -tenant "$t" -out "$S/$t/tenants/$t/kms.json" -classes "$classes" >"$S/log/$t-kms-setup.log" 2>&1 ||
        { tail -5 "$S/log/$t-kms-setup.log"; return 1; }
    fi
    cp "$_lake/test/policy-$t.yaml" "$S/$t/tenants/$t/policy.yaml"
    platform_detokenizer "detokenizer-$t" "$t" "$(platform_port "$t")" "$S/$t/audit.jsonl" ${DETOK_ARGS:-} || return 1
  done
}

platform_agent() {
  local t="$1" d="$S/zts/tenants/$1/devices/agent-1"
  rm -f "$S/$t/agent/ready"
  APP_ENV=dev ALLOW_FILE_DEVICE_KEY=true DEVICE_KEY_SOURCE=file _bg "agent-$t" "$_bin/identity-agent" \
    -device-cert "$d/cert.pem" -device-key "$d/key.pem" -zts-ca "$S/zts/platform-ca.pem" -zts-url "$zts_url" \
    -tenant "$t" -service cyber-otel -machine agent-1 -namespace dev -allow-non-memory-out=true -out "$S/$t/agent"
  for _ in $(seq 80); do [ -f "$S/$t/agent/ready" ] && return; _alive "agent-$t" || break; sleep 0.25; done
  echo "FAIL agent-$t did not get a certificate"; tail -5 "$S/log/agent-$t.log"; return 1
}

platform_login() {
  local t="$1" u="$2" r="$3" d="$S/zts/tenants/$1/users/$2" out="$S/creds/$1/$2"
  mkdir -p "$out"; chmod 700 "$S/creds/$1" "$out"
  "$_bin/detokenizer" user-login -user-cert "$d/cert.pem" -user-key "$d/key.pem" -zts-url "$zts_url" -zts-ca "$S/zts/platform-ca.pem" \
    -tenant "$t" -role "$r" -expiry "${4:-60m}" -out "$out"
}

platform_collect() { # <tenant> <input dir> <work dir> <health port> [gen-collector-config.py options]
  local t="$1" in="$2" work="$3" hp="$4"; shift 4
  "$_lake/scripts/collect.sh" --work "$work" --dataset "$_lake/datasets/$(platform_dataset "$t").yaml" --input "$in" \
    --identity "$S/$t/agent" --zts-url "$zts_url" --zts-ca "$S/zts/platform-ca.pem" \
    --detokenizer "https://127.0.0.1:$(platform_port "$t")" --detokenizer-ca "$S/zts/platform-ca.pem" \
    --s3-endpoint "http://127.0.0.1:$LAKE_S3_PORT" --health-port "$hp" --metrics-port $((hp + 1)) "$@"
}

platform_spark() { # <tenant> <script.py> [args]; CREDS=dir and MOUNT=dir as in spark.sh
  local t="$1"
  DETOK_CA="$S/zts/platform-ca.pem" DETOK_URL_ENDPOINT="https://host.docker.internal:${CAP_PORT:-$ENDPOINT_PORT}" \
    DETOK_URL_PAYMENTS="https://host.docker.internal:${CAP_PORT:-$PAYMENTS_PORT}" CREDS="${CREDS-$S/creds/$t}" "$_lake/scripts/spark.sh" "$@"
}
