#!/usr/bin/env python3
"""Compare two perf-matrix runs cell by cell (same plan, same corpus, same durations).

    scripts/perf-compare.py <before dir> <after dir> [out.md] [out.json]

Each dir holds results.jsonl from scripts/perf-matrix.sh. The "none" configuration (no
tokenization) runs code neither change touches, so its before/after spread is the run-to-run
noise; a tokenization change is only visible if its delta falls outside that spread.
"""
import json
import statistics
import sys

METRICS = [
    ("AgentCPUusPerRecord", "CPU per record (µs)"),
    ("AgentCPUPctOfLimit", "CPU, % of limit"),
    ("MemPeakMiB", "Peak memory (MiB)"),
    ("StartupReadyMs", "Startup to ready (ms)"),
    ("LatencyP99ms", "p99 latency (ms)"),
]


def load(d):
    out = {}
    for line in open(f"{d}/results.jsonl"):
        r = json.loads(line)
        key = (r["Config"], int(r["Cores"]), int(r["Rate"]), int(r["Size"]), int(r["PII"]), int(r["Decoys"]))
        out[key] = r
    return out


def pct(a, b):
    return (b - a) / a * 100 if a else 0.0


def compare(before, after):
    keys = sorted(set(before) & set(after))
    res = {"cells": len({k[1:] for k in keys}), "runs": len(keys), "by_config": {}, "rows": []}
    for cfg in ("none", "basic", "advanced"):
        ks = [k for k in keys if k[0] == cfg]
        if not ks:
            continue
        m = {}
        for f, _ in METRICS:
            d = [pct(before[k][f], after[k][f]) for k in ks if before[k].get(f) and after[k].get(f) is not None]
            if d:
                m[f] = {"median": statistics.median(d), "min": min(d), "max": max(d)}
        res["by_config"][cfg] = {
            "runs": len(ks), "metrics": m,
            "lost_after": sum(after[k]["Lost"] for k in ks),
            "leaks_after": sum(after[k]["CleartextLeaks"] for k in ks) if cfg != "none" else None,
            "decoys_after": (sum(after[k]["DecoysIntact"] for k in ks), sum(after[k]["DecoysPlanted"] for k in ks)),
        }
    for k in keys:
        b, a = before[k], after[k]
        res["rows"].append({"key": list(k), "cpu_before": b["AgentCPUusPerRecord"], "cpu_after": a["AgentCPUusPerRecord"],
                            "mem_before": b["MemPeakMiB"], "mem_after": a["MemPeakMiB"],
                            "start_before": b["StartupReadyMs"], "start_after": a["StartupReadyMs"]})
    return res


def markdown(res, before_dir, after_dir):
    L = [f"Cells compared: {res['cells']} ({res['runs']} runs). Before: `{before_dir}`. After: `{after_dir}`.", "",
         "Change after vs before, per run, as a percentage of the before value: median (range).", "",
         "| Metric | " + " | ".join(res["by_config"]) + " |", "|---|" + "---|" * len(res["by_config"])]
    for f, label in METRICS:
        cells = []
        for cfg, c in res["by_config"].items():
            s = c["metrics"].get(f)
            cells.append(f"{s['median']:+.1f}% ({s['min']:+.0f} to {s['max']:+.0f})" if s else "–")
        L.append(f"| {label} | " + " | ".join(cells) + " |")
    L += ["", "| After the change | " + " | ".join(res["by_config"]) + " |", "|---|" + "---|" * len(res["by_config"])]
    L.append("| Records lost | " + " | ".join(str(c["lost_after"]) for c in res["by_config"].values()) + " |")
    L.append("| Cleartext leaks | " + " | ".join("by design" if c["leaks_after"] is None else str(c["leaks_after"]) for c in res["by_config"].values()) + " |")
    L.append("| Look-alikes left intact | " + " | ".join(f"{c['decoys_after'][0]:,} of {c['decoys_after'][1]:,}" for c in res["by_config"].values()) + " |")
    return "\n".join(L) + "\n"


def main():
    b, a = sys.argv[1], sys.argv[2]
    res = compare(load(b), load(a))
    md = markdown(res, b, a)
    if len(sys.argv) > 3:
        open(sys.argv[3], "w").write(md)
    if len(sys.argv) > 4:
        json.dump(res, open(sys.argv[4], "w"), indent=1)
    print(md)


if __name__ == "__main__":
    main()
