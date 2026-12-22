#!/usr/bin/env bash
# Endpoint resource matrix: the agent collector runs in a container with a hard CPU limit
# (docker --cpus N, GOMAXPROCS=N) and is fed by loadgen over OTLP/gRPC. Configurations, on the
# same messages:
#   none      receive -> batch -> export                          (no tokenization)
#   basic     tokenize with test/perf/rulepacks/basic.yaml + credentials pack
#   advanced  tokenize with test/perf/rulepacks/advanced.yaml (same rules + false-positive stage)
# Messages come from test/perf/corpus.json: PII values that must be tokenized and decoys that must
# not be. Per run: agent CPU (cgroup cpu.stat), CPU throttling, peak memory (cgroup memory.peak),
# end-to-end latency, loss, leaks and decoys intact, startup time, the collector's own metrics, and
# per-second series in _build/perf/runs/<run>/:
#   samples.txt  uptime usage_usec throttled_usec memory.current anon   (agent cgroup, read by the
#                harness through the host cgroup tree, so sampling is not charged to the agent)
#   series.jsonl loadgen: per second sent, received, p50/p99 latency
#   metrics.prom collector internal metrics scraped at the end of the run
#
# The harness container runs loadgen, its sink and the dev detokenizer; the agent shares its
# network namespace, so everything stays on loopback (the dev key provider requires it).
#
# Plan: one line per cell, "cores rate size pii decoys"; every cell runs each of CONFIGS.
# PLAN_FILE overrides the default plan (three sweeps, see default_plan).
# Output: _build/perf/results.jsonl, one JSON object per run.
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
B="$root/_build/perf"
DURATION="${DURATION:-30s}"
WARMUP="${WARMUP:-5s}"
CONFIGS="${CONFIGS:-none basic advanced}"
IMAGE="alpine@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e"
RUN_ID="tokperf-$(date +%s)"
LABEL="tokperf.run=$RUN_ID"
H="$RUN_ID-harness"
RES="$B/results.jsonl"

default_plan() {
  # A: message size x valid PII, 2 decoys, 1 and 2 cores, 2,000 records/s
  for c in 1 2; do for s in 256 1024 8192; do for p in 0 2 10; do echo "$c 2000 $s $p 2"; done; done; done
  # B: decoys per record, 1 core, 1 KiB, 2 PII
  for d in 0 5 10; do echo "1 2000 1024 2 $d"; done
  # C: load x cores, 1 KiB, 2 PII, 2 decoys
  for c in 1 2 4; do for r in 1000 5000 10000 20000; do echo "$c $r 1024 2 2"; done; done
}

cleanup() { # remove only this run's containers
  docker ps -aq --filter "label=$LABEL" | xargs -r docker rm -f >/dev/null 2>&1 || true
}
trap cleanup EXIT

# --- build linux binaries for the Docker host's architecture ----------------------------------------
arch=$(docker info --format '{{.Architecture}}')
case "$arch" in aarch64|arm64) goarch=arm64 ;; x86_64|amd64) goarch=amd64 ;; *) echo "unsupported $arch"; exit 1 ;; esac
mkdir -p "$B/bin" "$B/keys" "$B/runs" "$B/rulepacks"
(cd "$root/distributions/redact-dev" && go run go.opentelemetry.io/collector/cmd/builder@v0.163.0 --config manifest.yaml --skip-compilation >/dev/null 2>&1)
(cd "$root/_build/redact-dev" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -mod=mod -trimpath -o "$B/bin/otelcol" .)
# Build against a copy of go.mod/go.sum, so resolving a stale requirement never edits tracked files.
cp "$root/services/detokenizer/go.mod" "$B/detokenizer.mod"; cp "$root/services/detokenizer/go.sum" "$B/detokenizer.sum"
(cd "$root/services/detokenizer" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -mod=mod -modfile="$B/detokenizer.mod" -trimpath -o "$B/bin/detokenizer" .)
(cd "$root/test/loadgen" && CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$B/bin/loadgen" .)
cp "$root/test/perf/corpus.json" "$B/corpus.json"
cp "$root/test/perf/rulepacks/"*.yaml "$B/rulepacks/"

# --- harness: detokenizer (key registry) + loadgen ------------------------------------------------
docker run -d --name "$H" --label "$LABEL" --cgroupns=host -v /sys/fs/cgroup:/hostcg:ro -v "$B:/perf" "$IMAGE" sleep infinity >/dev/null
docker exec "$H" /perf/bin/detokenizer keygen -agent /perf/keys/agent.json -service /perf/keys/service.json
docker exec "$H" sh -c 'printf "groups:\n  cyber-analyst: [analyst]\n" >/perf/keys/policy.yaml'
docker exec -d "$H" sh -c '/perf/bin/detokenizer serve -keys /perf/keys/service.json -policy /perf/keys/policy.yaml \
  -registry /perf/keys/registry.jsonl -audit /perf/keys/audit.jsonl >/perf/keys/detokenizer.log 2>&1'

agent_yaml() { # agent_yaml <config>
  local procs="batch" pdef="" ext="health_check" extdef=""
  if [ "$1" != none ]; then
    procs="tokenize, batch"
    pdef="  tokenize:
    key_provider: devtokenkeys
    include_pii_pack: false
    include_credentials_pack: true
    rule_packs: [/perf/rulepacks/$1.yaml]"
    ext="health_check, devtokenkeys"
    extdef="  devtokenkeys:
    agent_keyset: /perf/keys/agent.json
    registry_endpoint: http://127.0.0.1:8480/v1/deks"
  fi
  cat <<EOF
receivers:
  otlp:
    protocols:
      grpc:
        endpoint: 127.0.0.1:4317
        max_recv_msg_size_mib: 64
processors:
$pdef
  batch:
exporters:
  otlp_grpc:
    endpoint: 127.0.0.1:4330
    tls:
      insecure: true
extensions:
  health_check:
    endpoint: 127.0.0.1:13133
$extdef
service:
  extensions: [$ext]
  telemetry:
    metrics:
      level: normal
      readers:
        - pull:
            exporter:
              prometheus:
                host: 127.0.0.1
                port: 8888
  pipelines:
    logs:
      receivers: [otlp]
      processors: [$procs]
      exporters: [otlp_grpc]
EOF
}

cg() { # cg <container> <file>: read a cgroup v2 file of the container
  docker exec "$1" cat "/sys/fs/cgroup/$2"
}

run_one() { # run_one <cfg> <cores> <rate> <size> <pii> <decoys>
  local cfg=$1 cores=$2 rate=$3 size=$4 pii=$5 dec=$6
  local name="$cfg-c$cores-r$rate-s$size-p$pii-d$dec" a="$RUN_ID-agent"
  mkdir -p "$B/runs/$name"
  agent_yaml "$cfg" >"$B/runs/$name/agent.yaml"
  local id t0 ok=""
  t0=$(python3 -c 'import time;print(time.time())')
  id=$(docker run -d --name "$a" --label "$LABEL" --network "container:$H" --cpus "$cores" -e "GOMAXPROCS=$cores" \
    -v "$B:/perf:ro" "$IMAGE" /perf/bin/otelcol --config "/perf/runs/$name/agent.yaml")
  for _ in $(seq 1 100); do
    docker exec "$H" wget -q -O /dev/null http://127.0.0.1:13133/ 2>/dev/null && { ok=1; break; }
    sleep 0.1
  done
  local healthy_ms
  healthy_ms=$(python3 -c "import time;print(round((time.time()-$t0)*1000))")
  if [ -z "$ok" ]; then
    echo "FAIL $name: agent not healthy"; docker logs "$a" 2>&1 | tail -20; docker rm -f "$a" >/dev/null; return 1
  fi
  local started cgd="/hostcg/docker/$id" rd="/perf/runs/$name"
  started=$(docker inspect -f '{{.State.StartedAt}}' "$a")
  # Per-second sampler of the agent's cgroup, run by the harness (pid kept to stop it).
  docker exec -d "$H" sh -c "echo \$\$ >$rd/sampler.pid; while :; do
      u=\$(cut -d' ' -f1 /proc/uptime)
      c=\$(awk '/^usage_usec/{a=\$2} /^throttled_usec/{b=\$2} END{print a, b}' $cgd/cpu.stat)
      m=\$(cat $cgd/memory.current); n=\$(awk '/^anon /{print \$2}' $cgd/memory.stat)
      echo \"\$u \$c \$m \$n\"; sleep 1; done >$rd/samples.txt 2>/dev/null"
  local cpu0 thr0 out cpu1 thr1 peak anon
  cpu0=$(cg "$a" cpu.stat | awk '/^usage_usec/ {print $2}')
  thr0=$(cg "$a" cpu.stat | awk '/^throttled_usec/ {print $2}')
  out=$(docker exec "$H" /perf/bin/loadgen -target 127.0.0.1:4317 -sink 127.0.0.1:4330 -rate "$rate" \
    -duration "$DURATION" -warmup "$WARMUP" -drain 10s -size "$size" -pii "$pii" -decoys "$dec" -corpus /perf/corpus.json \
    -series-out "$rd/series.jsonl")
  cpu1=$(cg "$a" cpu.stat | awk '/^usage_usec/ {print $2}')
  thr1=$(cg "$a" cpu.stat | awk '/^throttled_usec/ {print $2}')
  peak=$(cg "$a" memory.peak)
  anon=$(cg "$a" memory.stat | awk '/^anon / {print $2}')
  docker exec "$H" sh -c "kill \$(cat $rd/sampler.pid) 2>/dev/null; rm -f $rd/sampler.pid" || true
  docker exec "$H" wget -q -O "$rd/metrics.prom" http://127.0.0.1:8888/metrics 2>/dev/null || true
  docker logs "$a" >"$B/runs/$name/agent.log" 2>&1 || true
  docker rm -f "$a" >/dev/null
  python3 - "$out" "$cfg" "$cores" "$cpu0" "$cpu1" "$thr0" "$thr1" "$peak" "$anon" "$started" "$healthy_ms" "$B/runs/$name" >>"$RES" <<'PY'
import json, re, sys
from datetime import datetime
r = json.loads(sys.argv[1])
cfg, cores = sys.argv[2], float(sys.argv[3])
cpu0, cpu1, thr0, thr1, peak, anon = map(int, sys.argv[4:10])
started, healthy_ms, rd = sys.argv[10], int(sys.argv[11]), sys.argv[12]

def ts(v):  # RFC 3339 with up to nanoseconds -> datetime
    m = re.match(r"(.*T\d\d:\d\d:\d\d)(\.\d+)?Z", v)
    return datetime.fromisoformat(m.group(1) + (m.group(2) or ".0")[:7].ljust(7, "0") + "+00:00")

ready_ms = None
try:
    for line in open(f"{rd}/agent.log"):
        if "Everything is ready" in line:
            ready_ms = round((ts(line.split()[0]) - ts(started)).total_seconds() * 1000)
            break
except OSError:
    pass

metrics = {}  # collector internal metrics, summed over label sets
try:
    for line in open(f"{rd}/metrics.prom"):
        if line.startswith("#") or not line.strip():
            continue
        m = re.match(r"([a-zA-Z_:][\w:]*)(\{[^}]*\})?\s+(\S+)", line)
        if m and m.group(1).startswith(("otelcol_processor_tokenize", "otelcol_exporter_sent_log",
                                         "otelcol_exporter_send_failed_log", "otelcol_receiver_accepted_log",
                                         "otelcol_receiver_refused_log", "otelcol_process_")):
            metrics[m.group(1)] = metrics.get(m.group(1), 0) + float(m.group(3))
except OSError:
    pass
cpu_s = (cpu1 - cpu0) / 1e6
wall = max(r["DurationS"], 1e-9)
n = max(r["Received"], 1)
r.update({
    "Config": cfg, "Cores": cores,
    "AgentCPUs": round(cpu_s, 3),
    "AgentCPUPctOneCore": round(100 * cpu_s / wall, 2),
    "AgentCPUPctOfLimit": round(100 * cpu_s / wall / cores, 2),
    "AgentCPUusPerRecord": round(cpu_s * 1e6 / n, 2),
    "ThrottledPct": round(100 * (thr1 - thr0) / 1e6 / wall, 2),
    "MemPeakMiB": round(peak / 2**20, 1),
    "MemAnonEndMiB": round(anon / 2**20, 1),
    "StartupReadyMs": ready_ms,       # container start -> "Everything is ready" log line
    "StartupHealthyMs": healthy_ms,   # docker run issued -> health check answers (includes docker)
    "CollectorMetrics": metrics,
})
print(json.dumps(r))
PY
  tail -1 "$RES" | python3 -c "import json,sys;r=json.load(sys.stdin);print(f\"{r['Config']:8} cores={r['Cores']:.0f} rate={r['Rate']:5} size={r['Size']:5} pii={r['PII']:2} decoys={r['Decoys']:2}  recv {r['Received']}/{r['Sent']} p99={r['LatencyP99ms']:.1f}ms  cpu={r['AgentCPUPctOneCore']:.1f}% of a core ({r['AgentCPUPctOfLimit']:.1f}% of limit, thr {r['ThrottledPct']:.0f}%)  {r['AgentCPUusPerRecord']:.1f}us/rec  peak={r['MemPeakMiB']}MiB  decoys intact={r['DecoyIntactPct']:.0f}%  leaks={r['CleartextLeaks']}\")"
}

: >"$RES"
plan=$( [ -n "${PLAN_FILE:-}" ] && cat "$PLAN_FILE" || default_plan )
echo "$RUN_ID: $(wc -l <<<"$plan" | tr -d ' ') cells x [$CONFIGS], $DURATION each"
while read -r cores rate size pii dec; do
  [ -z "$cores" ] && continue
  for cfg in $CONFIGS; do
    run_one "$cfg" "$cores" "$rate" "$size" "$pii" "$dec" || true
  done
done <<<"$plan"
