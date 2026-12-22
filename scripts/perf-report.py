#!/usr/bin/env python3
"""Turn perf-matrix results (and bench-matrix output) into a Markdown report.

    scripts/perf-report.py _build/perf/results.jsonl [_build/perf/microbench-final.txt] > report.md

Per-run files next to results.jsonl (runs/<run>/samples.txt, series.jsonl) add per-second peaks.
"""
import os
import collections
import json
import re
import statistics
import sys

CONFIGS = ["none", "basic", "advanced"]


def load_runs(path):
    runs = [json.loads(l) for l in open(path) if l.strip()]
    by = {}
    for r in runs:
        by[(r["Config"], int(r["Cores"]), r["Rate"], r["Size"], r["PII"], r["Decoys"])] = r
    return runs, by


def load_bench(path):
    d = collections.defaultdict(list)
    for line in open(path):
        m = re.match(r"BenchmarkMatrix/size=(\d+)/pii=(\d+)/decoys=(\d+)/(\w+)-\d+\s.*?([\d.]+) ns/record", line)
        if m:
            s, p, dc, cfg = m.groups()[:4]
            d[(int(s), int(p), int(dc), cfg)].append(float(m.group(5)))
    return {k: statistics.median(v) / 1000 for k, v in d.items()}


def table(head, rows):
    out = ["| " + " | ".join(head) + " |", "|" + "|".join(" --- " for _ in head) + "|"]
    out += ["| " + " | ".join(str(c) for c in r) + " |" for r in rows]
    return "\n".join(out)


def f1(x):
    return f"{x:.1f}"


def main():
    runs, by = load_runs(sys.argv[1])
    bench = load_bench(sys.argv[2]) if len(sys.argv) > 2 else {}
    p = print

    p("## Correctness under load\n")
    rows = []
    for cfg in CONFIGS:
        rs = [r for r in runs if r["Config"] == cfg]
        if not rs:
            continue
        planted = sum(r["DecoysPlanted"] for r in rs)
        intact = sum(r["DecoysIntact"] for r in rs)
        rows.append([cfg, len(rs), sum(r["Received"] for r in rs), sum(r["Lost"] for r in rs),
                     "n/a (no tokenization)" if cfg == "none" else sum(r["CleartextLeaks"] for r in rs),
                     f"{100 * intact / planted:.1f}%" if planted else "-"])
    p(table(["Config", "Runs", "Records received", "Records lost", "PII values leaked", "Decoys left unchanged"], rows))
    p()

    def sweep_a(cores):
        rows = []
        for size in (256, 1024, 8192):
            for pii in (0, 2, 10):
                row: list = [size, pii]
                for cfg in CONFIGS:
                    r = by.get((cfg, cores, 2000, size, pii, 2))
                    row.append(f1(r["AgentCPUusPerRecord"]) if r else "-")
                for cfg in CONFIGS:
                    r = by.get((cfg, cores, 2000, size, pii, 2))
                    row.append(f1(r["MemPeakMiB"]) if r else "-")
                rows.append(row)
        return rows

    for cores in (1, 2):
        p(f"## Message size and PII values: {cores} core{'s' if cores > 1 else ''}, 2,000 records/s, 2 decoys per record\n")
        p("Agent CPU per record (µs, measured from the container's cgroup) and peak container memory (MiB).\n")
        p(table(["Size (B)", "PII/record", "none µs", "basic µs", "advanced µs", "none MiB", "basic MiB", "advanced MiB"],
                sweep_a(cores)))
        p()

    p("## Decoys per record: 1 core, 2,000 records/s, 1 KiB, 2 PII values\n")
    rows = []
    for dc in (0, 2, 5, 10):
        row: list = [dc]
        for cfg in CONFIGS:
            r = by.get((cfg, 1, 2000, 1024, 2, dc))
            row.append(f1(r["AgentCPUusPerRecord"]) if r else "-")
        for cfg in ("basic", "advanced"):
            r = by.get((cfg, 1, 2000, 1024, 2, dc))
            row.append(f"{r['DecoyIntactPct']:.0f}%" if r and dc else "-")
        rows.append(row)
    p(table(["Decoys/record", "none µs", "basic µs", "advanced µs", "basic decoys unchanged", "advanced decoys unchanged"], rows))
    p()

    p("## Load and cores: 1 KiB, 2 PII values, 2 decoys per record\n")
    p("CPU is the agent's use as a share of its limit (`--cpus`); throttled is the share of wall time the "
      "kernel held the agent back at its quota. A run is saturated when records are lost or throttling is high.\n")
    rows = []
    for cores in (1, 2, 4):
        for rate in (1000, 2000, 5000, 10000, 20000):
            for cfg in CONFIGS:
                r = by.get((cfg, cores, rate, 1024, 2, 2))
                if not r:
                    continue
                rows.append([cores, rate, cfg, f"{r['AchievedRate']:.0f}", r["Lost"], f1(r["LatencyP50ms"]),
                             f1(r["LatencyP99ms"]), f"{r['AgentCPUPctOfLimit']:.1f}%", f"{r['ThrottledPct']:.0f}%",
                             f1(r["MemPeakMiB"])])
    p(table(["Cores", "Offered rec/s", "Config", "Achieved rec/s", "Lost", "p50 ms", "p99 ms", "CPU of limit",
             "Throttled", "Peak MiB"], rows))
    p()

    p("## Against the endpoint budget (5% of total CPU at peak)\n")
    p("Agent CPU per record from the 1-core, 2,000 records/s runs, scaled to 1,000 logs/s on a 2-vCPU instance.\n")
    rows = []
    for size in (256, 1024, 8192):
        for pii in (2, 10):
            row: list = [size, pii]
            for cfg in CONFIGS:
                r = by.get((cfg, 1, 2000, size, pii, 2))
                row.append(f"{r['AgentCPUusPerRecord'] * 1000 / 1e6 / 2 * 100:.1f}%" if r else "-")
            rows.append(row)
    p(table(["Size (B)", "PII/record", "none", "basic", "advanced"], rows))
    p()

    p("## Startup and collector metrics\n")
    p("Startup is container start to the collector's \"Everything is ready\" log line. Tokens, false-positive "
      "rejects and tokenize time come from the collector's own metrics (processor_tokenize_*), scraped at the end of each run.\n")
    rows = []
    for cfg in CONFIGS:
        rs = [r for r in runs if r["Config"] == cfg]
        if not rs:
            continue
        st = [r["StartupReadyMs"] for r in rs if r.get("StartupReadyMs")]
        rows.append([cfg, len(rs), f"{statistics.median(st):.0f}" if st else "-", f"{min(st)}–{max(st)}" if st else "-",
                     f"{min(r['MemPeakMiB'] for r in rs):.0f}–{max(r['MemPeakMiB'] for r in rs):.0f}"])
    p(table(["Config", "Runs", "Startup ms (median)", "Startup ms (range)", "Peak MiB (range)"], rows))
    p()

    p("## Every run\n")
    p("One row per run. CPU columns are from the agent's cgroup over the measured window; \"peak 1 s CPU\" and \"peak MiB\" "
      "come from the per-second samples. Tokens and FP rejects are per delivered record; tokenize ms is the mean "
      "processor time per batch. Cleartext PII counts values found at the sink, so it equals the planted PII for none.\n")
    perf = os.path.dirname(os.path.abspath(sys.argv[1]))
    rows = []
    for r in runs:
        name = f'{r["Config"]}-c{int(r["Cores"])}-r{r["Rate"]}-s{r["Size"]}-p{r["PII"]}-d{r["Decoys"]}'
        peak_cpu = "-"
        try:
            prev, best = None, 0.0
            for line in open(os.path.join(perf, "runs", name, "samples.txt")):
                f = line.split()
                if len(f) < 5:
                    continue
                up, use = float(f[0]), int(f[1])
                if prev and up > prev[0]:
                    best = max(best, 100 * (use - prev[1]) / 1e6 / (up - prev[0]))
                prev = (up, use)
            peak_cpu = f"{best:.0f}%"
        except OSError:
            pass
        m = r.get("CollectorMetrics", {})
        n = max(r["Received"], 1)
        tok = f'{m.get("otelcol_processor_tokenize_tokens", 0) / n:.2f}' if r["Config"] != "none" else "-"
        sup = f'{m.get("otelcol_processor_tokenize_suppressed", 0) / n:.2f}' if r["Config"] != "none" else "-"
        cnt = m.get("otelcol_processor_tokenize_duration_count", 0)
        dur = f'{m.get("otelcol_processor_tokenize_duration_sum", 0) / cnt:.2f}' if cnt else "-"
        rows.append([r["Config"], int(r["Cores"]), r["Rate"], r["Size"], r["PII"], r["Decoys"],
                     f"{r['Received']}/{r['Sent']}", f1(r["AgentCPUusPerRecord"]), f"{r['AgentCPUPctOneCore']:.1f}%",
                     f"{r['AgentCPUPctOfLimit']:.1f}%", peak_cpu, f"{r['ThrottledPct']:.0f}%", f1(r["MemPeakMiB"]),
                     f1(r["LatencyP50ms"]), f1(r["LatencyP99ms"]), r.get("StartupReadyMs", "-"), tok, sup, dur,
                     r["CleartextLeaks"], f"{r['DecoyIntactPct']:.0f}%" if r["DecoysPlanted"] else "-"])
    p(table(["Config", "Cores", "Rate", "Size", "PII", "Decoys", "Delivered", "CPU µs/rec", "% core", "% limit",
             "Peak 1 s CPU", "Throttled", "Peak MiB", "p50 ms", "p99 ms", "Startup ms", "Tokens/rec", "FP rejects/rec",
             "Tokenize ms/batch", "Cleartext PII", "Decoys kept"], rows))
    p()

    if bench:
        p("## Processing cost per record, in process (one core, one goroutine)\n")
        p("`make bench-matrix`: the tokenize processor alone on batches of 100 records, median of 3 runs. "
          "No receive, export or batching cost, so these isolate basic vs advanced.\n")
        rows = []
        for size in (256, 1024, 8192):
            for pii in (0, 2, 10):
                for dc in (0, 2, 7):
                    b, a = bench.get((size, pii, dc, "basic")), bench.get((size, pii, dc, "advanced"))
                    if b is None or a is None:
                        continue
                    rows.append([size, pii, dc, f1(b), f1(a), f"{100 * (a - b) / b:+.0f}%"])
        p(table(["Size (B)", "PII/record", "Decoys/record", "basic µs", "advanced µs", "advanced vs basic"], rows))
        p()


if __name__ == "__main__":
    main()
