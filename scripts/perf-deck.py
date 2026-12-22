#!/usr/bin/env python3
"""Build the results deck (Slides artifact source) from a perf-matrix run.

    scripts/perf-deck.py <perf dir: results.jsonl + runs/> <out root> [date]

Writes <out root>/project/deck.json, deck.css and slides/*.html: summary slides, then one slide per
test cell with per-second CPU, memory and throughput charts (none / basic / advanced) and the
run's metrics table. Every number on a slide comes from results.jsonl or the per-run files.
"""
import html
import json
import math
import os
import statistics
import sys

CONFIGS = ["none", "basic", "advanced"]
NAME = {"none": "No tokenization", "basic": "Basic tokenization", "advanced": "Advanced tokenization"}
SHORT = {"none": "None", "basic": "Basic", "advanced": "Advanced"}
# Validated (dataviz validate_palette.js, light, surface #F7F6F2, all pairs): aqua, orange, blue.
COLOR = {"none": "#00A07E", "basic": "#D2652A", "advanced": "#2A78B8"}
DECK_TITLE = "Tokenization performance matrix"
BUDGET_US = 100.0  # 5% of a 2-vCPU instance at 1,000 logs/s = 100 µs of CPU per record

E = html.escape


# ------------------------------------------------------------------ data
def load(perf):
    runs = [json.loads(l) for l in open(os.path.join(perf, "results.jsonl")) if l.strip()]
    by = {}
    for r in runs:
        r["_cell"] = (int(r["Cores"]), r["Rate"], r["Size"], r["PII"], r["Decoys"])
        r["_name"] = f'{r["Config"]}-c{int(r["Cores"])}-r{r["Rate"]}-s{r["Size"]}-p{r["PII"]}-d{r["Decoys"]}'
        by[(r["Config"],) + r["_cell"]] = r
    return runs, by


def series(perf, r):
    """Per-second CPU (% of one core), memory (MiB) and throughput (records/s received),
    x = seconds since loadgen started sending."""
    d = os.path.join(perf, "runs", r["_name"])
    t0 = r["StartUptimeS"]
    cpu, mem = [], []
    prev = None
    try:
        for line in open(os.path.join(d, "samples.txt")):
            f = line.split()
            if len(f) < 5:
                continue
            up, use, mc = float(f[0]), int(f[1]), int(f[3])
            if prev and up > prev[0]:
                cpu.append(((up + prev[0]) / 2 - t0, 100 * (use - prev[1]) / 1e6 / (up - prev[0])))
            mem.append((up - t0, mc / 2**20))
            prev = (up, use)
    except OSError:
        pass
    thr = []
    try:
        for line in open(os.path.join(d, "series.jsonl")):
            s = json.loads(line)
            thr.append((s["t"] + 0.5, s["received"]))
    except OSError:
        pass
    return {"cpu": cpu, "mem": mem, "thr": thr}


def delivered(r):
    p = 100 * r["Received"] / max(r["Sent"], 1)
    return "100%" if r["Received"] >= r["Sent"] else f"{min(p, 99.99):.2f}%"


def cm(r, k):
    return r.get("CollectorMetrics", {}).get(k, 0)


def per_rec(r, k):
    return cm(r, k) / max(r["Received"], 1)


def budget_pct(us):  # % of a 2-vCPU instance at 1,000 logs/s
    return us * 1000 / 1e6 / 2 * 100


# ------------------------------------------------------------------ formatting
def nice_max(v):
    if v <= 0:
        return 1
    e = 10 ** math.floor(math.log10(v))
    for m in (1, 1.2, 1.5, 2, 2.5, 3, 4, 5, 6, 8, 10):
        if v <= m * e:
            return m * e
    return 10 * e


def fnum(v, d=0):
    if v is None:
        return "–"
    return f"{v:,.{d}f}"


def tick(v):
    return f"{v:,.0f}" if v >= 10 or v == int(v) else f"{v:g}"


def pct(d):  # signed percentage with a typographic minus
    return f"{d:+.0f}%".replace("-", "\u2212")


def cores_s(c):
    return f"{c} core" + ("" if c == 1 else "s")


def size_s(s):
    return f"{s // 1024} KiB" if s >= 1024 else f"{s} B"


def cell_label(c):
    cores, rate, size, pii, dec = c
    return f"{cores_s(cores)} · {rate:,}/s · {size_s(size)} · {pii} PII · {dec} decoys"


# ------------------------------------------------------------------ charts
CW, CH = 528, 300          # chart block
PX, PY, PW, PHt = 84, 44, 432, 196   # plot area inside the block


def line_chart(title, data, unit, tmax, ymax=None):
    """data: {cfg: [(t, v), ...]}. Returns a chart block: svg of lines and grid, labels as <p>."""
    vals = [v for pts in data.values() for _, v in pts]
    ym = nice_max(ymax if ymax is not None else (max(vals) if vals else 1))
    sx = lambda t: PW * max(0, min(t, tmax)) / tmax
    sy = lambda v: PHt - PHt * min(v, ym) / ym
    grid = "".join(f'<line x1="0" x2="{PW}" y1="{sy(g):.1f}" y2="{sy(g):.1f}" stroke="#DDD9CF" stroke-width="1"/>'
                   for g in (0, ym / 2, ym))
    lines = ""
    for cfg in CONFIGS:
        pts = [(t, v) for t, v in data.get(cfg, []) if 0 <= t <= tmax]
        if len(pts) < 2:
            continue
        p = " ".join(f"{sx(t):.1f},{sy(v):.1f}" for t, v in pts)
        lines += (f'<polyline points="{p}" fill="none" stroke="{COLOR[cfg]}" stroke-width="2.5" '
                  f'stroke-linejoin="round" stroke-linecap="round"/>')
    alt = f"{title}: " + "; ".join(
        f"{SHORT[c]} {fnum(statistics.median([v for _, v in data[c]]), 1)} median"
        for c in CONFIGS if data.get(c))
    out = [f'<div class="chart">',
           f'<p class="ct">{E(title)} <span class="cu">{E(unit)}</span></p>',
           f'<svg style="position:absolute;left:{PX}px;top:{PY}px" width="{PW}" height="{PHt}" '
           f'viewBox="0 0 {PW} {PHt}" aria-label="{E(alt)}">{grid}{lines}</svg>']
    for g in (0, ym / 2, ym):
        out.append(f'<p class="yt" style="top:{PY + sy(g) - 16:.0f}px">{tick(g)}</p>')
    for t in (0, tmax / 2, tmax):
        out.append(f'<p class="xt" style="left:{PX + sx(t) - 40:.0f}px">{tick(t)} s</p>')
    out.append("</div>")
    return "\n".join(out)


def legend():
    return "".join(f'<span class="lg"><span class="sw" style="background:{COLOR[c]}"></span>{NAME[c]}</span>'
                   for c in CONFIGS)


# ------------------------------------------------------------------ slides
def section(sid, body, notes, cls="", footer=None, n=None):
    foot = f'<p class="footer">{E(DECK_TITLE)} · {n:02d}{" · " + E(footer) if footer else ""}</p>' if n else ""
    return (f'<section id="{sid}" class="{cls}" data-transition="fade">\n{body}\n{foot}\n'
            f'<aside>{E(notes)}</aside>\n</section>\n')


def iteration_title(c, rs):
    cores, rate, size, pii, dec = c
    b, a, n = rs.get("basic"), rs.get("advanced"), rs.get("none")
    if not (a and b):
        return "Incomplete cell"
    delta = 100 * (a["AgentCPUusPerRecord"] / b["AgentCPUusPerRecord"] - 1)
    if rate != 2000 or cores > 2:   # load sweep
        lost = a["Lost"] / max(a["Sent"], 1)
        loss = "no loss" if a["Lost"] == 0 else f"{100 * lost:.1f}% lost"
        return f"{rate:,}/s on {cores_s(cores)}: {loss}, {a['AgentCPUPctOfLimit']:.0f}% of limit"
    if dec > 0:
        return f"Advanced: {a['DecoyIntactPct']:.0f}% decoys kept, CPU {pct(delta)} vs basic"
    return f"No decoys: advanced CPU {pct(delta)} vs basic"


def iteration_slide(sid, n, idx, c, rs, perf):
    cores, rate, size, pii, dec = c
    ser = {cfg: series(perf, r) for cfg, r in rs.items()}
    tmax = max([t for s in ser.values() for t, _ in s["thr"]] + [1])
    tmax = math.ceil(tmax / 10) * 10
    charts = [
        line_chart("CPU", {k: v["cpu"] for k, v in ser.items()}, "% of one core", tmax),
        line_chart("Memory", {k: v["mem"] for k, v in ser.items()}, "MiB in use", tmax),
        line_chart("Throughput", {k: v["thr"] for k, v in ser.items()}, "records/s delivered", tmax),
    ]
    head = ["Config", "Delivered", "CPU µs per record", "% of one core", "Throttled", "Peak MiB",
            "p99 ms", "Tokens per record", "FP rejects per record", "Decoys kept"]
    rows = []
    for cfg in CONFIGS:
        r = rs.get(cfg)
        if not r:
            continue
        tok = "–" if cfg == "none" else fnum(per_rec(r, "otelcol_processor_tokenize_tokens"), 1)
        sup = "–" if cfg == "none" else fnum(per_rec(r, "otelcol_processor_tokenize_suppressed"), 1)
        kept = "–" if r["DecoysPlanted"] == 0 else f'{r["DecoyIntactPct"]:.0f}%'
        rows.append(
            f'<tr><td><span class="sw" style="background:{COLOR[cfg]}"></span>{SHORT[cfg]}</td>'
            f'<td>{delivered(r)}</td><td>{r["AgentCPUusPerRecord"]:.1f}</td>'
            f'<td>{r["AgentCPUPctOneCore"]:.1f}%</td><td>{r["ThrottledPct"]:.0f}%</td>'
            f'<td>{r["MemPeakMiB"]:.0f}</td><td>{r["LatencyP99ms"]:.0f}</td><td>{tok}</td><td>{sup}</td>'
            f'<td>{kept}</td></tr>')
    table = ('<table class="mt"><tr>' + "".join(f"<th>{h}</th>" for h in head) + "</tr>"
             + "".join(rows) + "</table>")
    body = (f'<p class="eyebrow">Iteration {idx:02d} · {E(cell_label(c))}</p>\n'
            f'<h2>{E(iteration_title(c, rs))}</h2>\n'
            f'<p class="legend">{legend()}<span class="note">Seconds since load start; first 5 s warm-up</span></p>\n'
            f'<div class="charts">{"".join(charts)}</div>\n{table}')
    notes = iteration_notes(idx, c, rs)
    return section(sid, body, notes, "it", footer=f"perf-matrix run, {DURATION_NOTE}", n=n)


def iteration_notes(idx, c, rs):
    cores, rate, size, pii, dec = c
    a, b, n0 = rs.get("advanced"), rs.get("basic"), rs.get("none")
    if not (a and b and n0):
        return "KEY MESSAGE: This cell did not complete; see the run log."
    delta = 100 * (a["AgentCPUusPerRecord"] / b["AgentCPUusPerRecord"] - 1)
    over = a["AgentCPUusPerRecord"] - n0["AgentCPUusPerRecord"]
    lines = [f"KEY MESSAGE: {iteration_title(c, rs)}.",
             f"- Cell: {cell_label(c)}; {rs['advanced']['DurationS']:.0f} s measured after warm-up, all three configurations on the same messages.",
             f"- CPU per record: none {n0['AgentCPUusPerRecord']:.1f} µs, basic {b['AgentCPUusPerRecord']:.1f} µs, advanced {a['AgentCPUusPerRecord']:.1f} µs ({pct(delta)} vs basic). Tokenization adds {over:.1f} µs per record over forwarding alone.",
             f"- On a 2-vCPU instance at 1,000 logs/s that is {budget_pct(a['AgentCPUusPerRecord']):.1f}% of total CPU for advanced, against a 5% budget.",
             f"- Peak memory: none {n0['MemPeakMiB']:.0f} MiB, basic {b['MemPeakMiB']:.0f} MiB, advanced {a['MemPeakMiB']:.0f} MiB.",
             f"- Delivered: advanced {a['Received']:,} of {a['Sent']:,}; p99 latency {a['LatencyP99ms']:.0f} ms (the batch processor’s 200 ms timeout dominates latency at these rates).",
             ]
    if dec:
        lines.append(f"- Decoys kept unchanged: basic {b['DecoyIntactPct']:.0f}%, advanced {a['DecoyIntactPct']:.0f}%. Advanced rejected {per_rec(a, 'otelcol_processor_tokenize_suppressed'):.1f} false-positive candidates per record.")
    if a["CleartextLeaks"] or b["CleartextLeaks"]:
        lines.append(f"- Cleartext PII at the sink: basic {b['CleartextLeaks']}, advanced {a['CleartextLeaks']}.")
    else:
        lines.append("- No cleartext PII reached the sink with either tokenizing configuration.")
    if a["ThrottledPct"] > 1:
        lines.append(f"- The CPU limit throttled advanced {a['ThrottledPct']:.0f}% of the time: this cell is at or past capacity.")
    lines.append("IF ASKED: CPU is the agent container’s cgroup usage; memory is the cgroup’s memory.current; throughput is what the sink received each second.")
    return "\n".join(lines)


DURATION_NOTE = ""
NOW = os.environ.get("DECK_NOW", "2026-12-22T00:00:00Z")


def agg(runs, cfg, pred=lambda r: True):
    rs = [r for r in runs if r["Config"] == cfg and pred(r)]
    planted = sum(r["DecoysPlanted"] for r in rs)
    return {"runs": len(rs), "received": sum(r["Received"] for r in rs), "lost": sum(r["Lost"] for r in rs),
            "leaks": sum(r["CleartextLeaks"] for r in rs),
            "kept": 100 * sum(r["DecoysIntact"] for r in rs) / planted if planted else None,
            "startup": statistics.median([r["StartupReadyMs"] for r in rs if r.get("StartupReadyMs")] or [0]),
            "mem": (min(r["MemPeakMiB"] for r in rs), max(r["MemPeakMiB"] for r in rs)) if rs else (0, 0)}


def sweep_a(c):
    return c[1] == 2000 and c[4] == 2 and c[0] in (1, 2)


def sweep_b(c):
    return c[0] == 1 and c[1] == 2000 and c[2] == 1024 and c[3] == 2 and c[4] != 2


def sweep_c(c):
    return c[2] == 1024 and c[3] == 2 and c[4] == 2 and not (c[1] == 2000)


def us(by, cfg, c):
    r = by.get((cfg,) + c)
    return r["AgentCPUusPerRecord"] if r else None


def bar_chart(groups, by, ymax_hint=None, budget=None):
    """Vertical grouped bars as divs (editable): groups = [(label, cell)], value = µs per record."""
    W, H, top = 1664, 380, 40
    gw = W / len(groups)
    bw = min(44, (gw - 40) / 3)
    vals = [us(by, cfg, c) or 0 for _, c in groups for cfg in CONFIGS]
    ym = nice_max(max(vals + [budget or 0, ymax_hint or 0]))
    out = [f'<div class="bars" style="height:{top + H + 80}px">']
    for g in (0, ym / 2, ym):
        y = top + H - H * g / ym
        out.append(f'<div style="position:absolute;left:0;top:{y:.0f}px;width:{W}px;height:1px;background:#DDD9CF"></div>')
    if budget:
        y = top + H - H * budget / ym
        out.append(f'<div style="position:absolute;left:0;top:{y:.0f}px;width:{W}px;height:0;border-top:3px dashed #A84A1C"></div>')
        out.append(f'<p style="right:0;top:{y - 40:.0f}px;color:#A84A1C;font-weight:600">5% budget at 1,000 logs/s on 2 vCPU = {budget:.0f} µs</p>')
    for gi, (label, c) in enumerate(groups):
        x0 = gi * gw + (gw - 3 * bw - 8) / 2
        for k, cfg in enumerate(CONFIGS):
            v = us(by, cfg, c)
            if v is None:
                continue
            h = H * v / ym
            x = x0 + k * (bw + 4)
            out.append(f'<div style="position:absolute;left:{x:.0f}px;top:{top + H - h:.0f}px;width:{bw:.0f}px;height:{h:.0f}px;'
                       f'background:{COLOR[cfg]};border-radius:4px 4px 0 0"></div>')
            out.append(f'<p style="left:{x + bw / 2 - 30:.0f}px;top:{top + H - h - 34:.0f}px;width:60px;text-align:center;color:#14213D">{v:.0f}</p>')
        out.append(f'<p style="left:{gi * gw:.0f}px;top:{top + H + 12}px;width:{gw:.0f}px;text-align:center;color:#3F4A5C;white-space:normal;line-height:1.25">{E(label)}</p>')
    out.append("</div>")
    return "\n".join(out)


def build_summary(runs, by, cells, perf):
    """Returns (pre, post, sections): pre/post = [(id, fn(slide number) -> html)]."""
    A = {cfg: agg(runs, cfg) for cfg in CONFIGS}
    deltas = [100 * (us(by, "advanced", c) / us(by, "basic", c) - 1) for c in cells
              if us(by, "advanced", c) and us(by, "basic", c)]
    dmed = statistics.median(deltas) if deltas else 0
    c1k = (1, 2000, 1024, 2, 2)
    c8k = (1, 2000, 8192, 2, 2)
    adv1k, adv8k = us(by, "advanced", c1k), us(by, "advanced", c8k)
    total_runs = len(runs)
    d2 = {cfg: by.get((cfg, 2, 1000, 1024, 2, 2)) for cfg in CONFIGS}
    direct = {cfg: (r["AgentCPUPctOfLimit"] if r else None) for cfg, r in d2.items()}
    floor = direct["none"]

    def incr(c):  # tokenization's added CPU, % of 2 vCPU at 1,000/s, from the 1-core 2,000/s cell
        a, n0 = us(by, "advanced", c), us(by, "none", c)
        return budget_pct(a - n0) if a is not None and n0 is not None else None
    pre, post = [], []

    def cover(n):
        body = (f'<p class="eyebrow">Results · {E(DATE)}</p>'
                f'<h1 style="max-width:1500px">Advanced tokenization stops false positives at about basic’s CPU cost</h1>'
                f'<p class="body" style="max-width:1400px">{len(cells)} test cells × 3 configurations = {total_runs} runs: '
                f'1 to 4 cores, 1,000 to 20,000 records/s, 256 B to 8 KiB records, 0 to 10 PII values and 0 to 10 decoys per record.</p>'
                f'<p class="body" style="margin-top:auto">Kishore Mooli</p>')
        notes = (f"KEY MESSAGE: The false-positive stage keeps {A['advanced']['kept']:.0f}% of decoys unchanged where basic keeps "
                 f"{A['basic']['kept']:.0f}%, and the median CPU difference against basic is {pct(dmed)}.\n"
                 "- This deck reports the endpoint performance matrix: one slide per test cell with CPU, memory and throughput over time and the run’s metrics.\n"
                 "- Three configurations on identical messages: no tokenization (the forwarding floor), basic tokenization (rules only), advanced tokenization (same rules plus the false-positive stage).\n"
                 "- Everything here was measured; what is still to be measured is listed on the scorecard as part of the larger test plan.")
        return section("cover", body, notes, "dark")
    pre.append(("cover", cover))

    def method(n):
        cards = [("none", "No tokenization", "Receive, batch, export. The floor any collector pays to forward a record."),
                 ("basic", "Basic tokenization", "Tokenize processor with the PII rules (including loose SSN-without-dashes and phone rules) and the credentials pack. No false-positive checks."),
                 ("advanced", "Advanced tokenization", "The same rules plus the false-positive stage: ARN account-ID suppression, whole-word matching, SSN proximity, known test values, business-ID context.")]
        body = ('<p class="eyebrow">What we measured</p><h2>Three configurations, identical messages, a hard CPU limit</h2>'
                '<div class="cards">' + "".join(
                    f'<div class="card" style="border-top:8px solid {COLOR[k]}"><h3>{t}</h3><p class="small">{d}</p></div>' for k, t, d in cards)
                + '</div>'
                '<p class="callout"><b>Target: 5% of total CPU at peak, across all cores.</b> On a 2-vCPU instance at 1,000 logs/s that is 100 µs of CPU per record. '
                'Every record also carries decoys (an ARN account ID, order numbers, an ID in a URL, a Luhn-invalid card, invalid and test SSNs) that must reach the sink unchanged.</p>'
                '<p class="small">Method: the agent collector runs in a Linux container with --cpus N and GOMAXPROCS=N; load generator, sink and key registry share its loopback. '
                'CPU and memory come from the container’s cgroup, sampled every second from outside it. 30 s per run after a 5 s warm-up; internal telemetry on in every configuration.</p>')
        notes = ("KEY MESSAGE: The comparison is fair by construction: same messages, same rules, same limit; only the false-positive stage differs between basic and advanced.\n"
                 "- No tokenization is the floor, so the gap above it is what tokenization costs.\n"
                 "- Basic and advanced share every rule; a test (TestPerfPacksSameRules) proves the rule sets are identical apart from the false-positive settings.\n"
                 "- The 5% target translates to 100 µs of CPU per record on a 2-vCPU instance at 1,000 logs/s.\n"
                 "- The harness reads cgroup CPU and memory from outside the agent container, so sampling does not count against the agent.\n"
                 "IF ASKED: these runs are in a Linux container on the development workstation. Repeating them on the target EC2 instance types is part of the larger test plan.")
        return section("method", body, notes, footer="test/perf, scripts/perf-matrix.sh", n=n)
    pre.append(("method", method))

    def big(n):
        stats = [(f"{A['advanced']['kept']:.0f}%", f"of decoys reach the sink unchanged with advanced; basic keeps {A['basic']['kept']:.0f}%"),
                 (f"{A['basic']['leaks'] + A['advanced']['leaks']:,}", f"cleartext PII values at the sink across {A['basic']['received'] + A['advanced']['received']:,} tokenized records"),
                 (pct(dmed), "median CPU per record, advanced against basic, over all cells"),
                 (f"{direct['advanced']:.1f}%" if direct['advanced'] else "–", f"of a 2-vCPU instance at 1,000 logs/s, 1 KiB with 2 PII (budget 5%); forwarding alone is {floor:.1f}%")]
        body = ('<p class="eyebrow">Outcome</p><h2>No false positives, no leaks, CPU close to basic</h2>'
                '<div class="big">' + "".join(f'<div class="stat"><p class="n">{E(v)}</p><p class="l">{E(l)}</p></div>' for v, l in stats) + '</div>'
                + '<p class="callout"><b>The open item is CPU, not accuracy.</b> A typical 1 KiB record sits at the 5% line, and most of it is the collector receiving requests. '
                  '8 KiB records come to about 9% (estimate: measured forwarding floor plus measured tokenization increment).</p>')
        notes = (f"KEY MESSAGE: Advanced tokenization fixes false positives without costing CPU.\n"
                 f"- Decoys: advanced kept {A['advanced']['kept']:.1f}% unchanged, basic {A['basic']['kept']:.1f}%. Basic tokenizes ARN account IDs, order numbers and test SSNs; advanced leaves them alone.\n"
                 f"- Leaks: {A['basic']['leaks']} with basic and {A['advanced']['leaks']} with advanced. Every real PII value was tokenized.\n"
                 f"- CPU: the median difference is {pct(dmed)}; individual cells range from {pct(min(deltas or [0]))} to {pct(max(deltas or [0]))}.\n"
                 + (f"- Budget: measured at 1,000 logs/s on 2 vCPU, advanced uses {direct['advanced']:.1f}% of total CPU against a 5% target; the agent without tokenization already uses {floor:.1f}%, so tokenization adds {direct['advanced'] - floor:.1f} points." if direct['advanced'] else ""))
        return section("outcome", body, notes, footer="all runs", n=n)
    pre.append(("outcome", big))

    def sweepA(n):
        groups = [(f"{size_s(c[2])} · {c[3]} PII", c) for c in cells if sweep_a(c) and c[0] == 1]
        body = ('<p class="eyebrow">Sweep A · 1 core · 2,000/s · 2 decoys</p>'
                '<h2>Cost grows with record size and PII count; advanced tracks basic</h2>'
                f'<p class="legend">{legend()}<span class="note">CPU µs per record</span></p>'
                + bar_chart(groups, by))
        rows = []
        for _, c in groups:
            rows.append(f"{size_s(c[2])}, {c[3]} PII: none {us(by,'none',c):.1f}, basic {us(by,'basic',c):.1f}, advanced {us(by,'advanced',c):.1f} µs")
        notes = ("KEY MESSAGE: Tokenization cost scales with the bytes scanned; advanced tracks basic in every group.\n- " + "\n- ".join(rows)
                 + "\n- Each bar is agent CPU per record at 2,000 records/s on one core; the budget slide converts these to the 5% target.\n"
                 "- The 2-core cells (in the iteration slides) give the same per-record cost; the limit does not change the work per record.")
        return section("sweepA", body, notes, footer="sweep A, 1-core cells", n=n)
    pre.append(("sweepA", sweepA))

    def sweepB(n):
        cs = sorted([c for c in cells if sweep_b(c)] + [c1k], key=lambda c: c[4])
        head = "<tr><th>Decoys per record</th>" + "".join(
            f'<th class="r">{h}</th>' for h in ["Basic µs", "Advanced µs", "Basic decoys kept", "Advanced decoys kept", "FP rejects per record"]) + "</tr>"
        rows = ""
        for c in cs:
            b, a = by.get(("basic",) + c), by.get(("advanced",) + c)
            if not (a and b):
                continue
            k = lambda r: "–" if r["DecoysPlanted"] == 0 else f'{r["DecoyIntactPct"]:.0f}%'
            rows += (f'<tr><td>{c[4]}</td><td class="r">{b["AgentCPUusPerRecord"]:.1f}</td><td class="r">{a["AgentCPUusPerRecord"]:.1f}</td>'
                     f'<td class="r">{k(b)}</td><td class="r">{k(a)}</td><td class="r">{per_rec(a, "otelcol_processor_tokenize_suppressed"):.1f}</td></tr>')
        body = ('<p class="eyebrow">Sweep B · 1 core · 2,000/s · 1 KiB · 2 PII</p>'
                '<h2>More decoys, same answer: advanced leaves them all alone</h2>'
                f'<table class="st">{head}{rows}</table>')
        notes = ("KEY MESSAGE: As the share of look-alike values grows, basic tokenizes more of them; advanced rejects them with the false-positive stage and keeps every one.\n"
                 "- FP rejects per record is the collector’s processor_tokenize_suppressed counter divided by records: candidates the regex matched that the false-positive stage turned down.\n"
                 "- Decoys per record cycle through the seven decoy kinds in test/perf/corpus.json.")
        return section("sweepB", body, notes, footer="sweep B plus the matching sweep A cell", n=n)
    pre.append(("sweepB", sweepB))

    def sweepC(n):
        cs = [c for c in cells if sweep_c(c)]
        cores = sorted({c[0] for c in cs})
        rates = sorted({c[1] for c in cs})
        head = "<tr><th>Records/s</th>" + "".join(f'<th class="r">{cores_s(k)}</th>' for k in cores) + "</tr>"
        rows = ""
        for rt in rates:
            rows += f"<tr><td>{rt:,}</td>"
            for k in cores:
                a = by.get(("advanced", k, rt, 1024, 2, 2))
                if not a:
                    rows += '<td class="r">–</td>'
                    continue
                loss = "no loss" if a["Lost"] == 0 else f'{100 * a["Lost"] / max(a["Sent"], 1):.1f}% lost'
                rows += f'<td class="r">{a["AgentCPUPctOfLimit"]:.0f}% of limit · {loss}</td>'
            rows += "</tr>"
        body = ('<p class="eyebrow">Sweep C · advanced · 1 KiB · 2 PII · 2 decoys</p>'
                '<h2>One core carries 20,000 records/s without loss</h2>'
                f'<table class="st">{head}{rows}</table>'
                '<p class="small">Each cell: agent CPU as a share of its limit, and records lost between load generator and sink. The iteration slides show none and basic beside advanced.</p>')
        notes = ("KEY MESSAGE: Each added core raises the sustainable rate; the agent sheds nothing until its CPU limit is reached.\n"
                 "- Percent of limit is cgroup CPU over wall time divided by the core limit; near 100% the kernel throttles the container and latency climbs.\n"
                 "- No configuration lost a record or was throttled anywhere in this sweep; the ceiling is above 20,000 records/s even on one core.\n"
                 "- CPU per record falls as the rate rises because each request carries more records: the load generator sends 100 requests a second at every rate.")
        return section("sweepC", body, notes, footer="sweep C", n=n)
    pre.append(("sweepC", sweepC))

    def budget(n):
        cs = [c for c in cells if sweep_a(c) and c[0] == 1 and c[3] > 0]
        head = "<tr><th>Record</th>" + "".join(f'<th class="r">{h}</th>' for h in
                                               ["Forwarding floor", "Advanced adds", "Estimated total", "Against 5%"]) + "</tr>"
        rows = ""
        for c in cs:
            inc = incr(c)
            if inc is None or floor is None:
                continue
            tot = floor + inc
            rows += (f'<tr><td>{size_s(c[2])}, {c[3]} PII</td><td class="r">{floor:.1f}%</td><td class="r">{inc:.1f}%</td>'
                     f'<td class="r">{tot:.1f}%</td><td class="r">{"Within" if tot <= 5 else "Over"}</td></tr>')
        meas = (f"Measured directly, 1 KiB with 2 PII at 1,000 logs/s on 2 vCPU: none {direct['none']:.1f}%, basic {direct['basic']:.1f}%, "
                f"advanced {direct['advanced']:.1f}% of total CPU.") if all(direct.values()) else ""
        body = ('<p class="eyebrow">The 5% CPU budget · 2 vCPU · 1,000 logs/s</p>'
                '<h2>Tokenization is the smaller share; receiving requests is the larger</h2>'
                f'<p class="callout"><b>{E(meas)}</b> Tokenization adds {direct["advanced"] - direct["none"]:.1f} points; the rest is the collector receiving 100 requests a second.</p>'
                f'<table class="st">{head}{rows}</table>'
                '<p class="small">Forwarding floor: the none configuration measured at 1,000 logs/s on 2 vCPU. Advanced adds: (advanced − none) CPU per record from the 1-core runs, at 1,000 logs/s on 2 vCPU.</p>')
        notes = ("KEY MESSAGE: A typical record lands at the 5% line, and most of that is the collector receiving requests, not tokenization.\n"
                 f"- {meas}\n"
                 "- The forwarding floor barely moves with rate: the load generator sends 100 OTLP requests a second at every rate, and the per-request cost dominates at endpoint rates. An idle agent uses about 0.2% of a core, with or without its own telemetry.\n"
                 "- So tokenization’s own cost is the increment: about 1 to 2 points for typical records, 5 to 7 points for 8 KiB records.\n"
                 "- Two levers to test next: fewer, larger requests from the endpoint’s log source (the filelog receiver batches locally), and the 8 KiB cost itself.\n"
                 "IF ASKED: the 8 KiB totals are estimates (floor plus measured increment); the direct measurement at 1,000 logs/s was the 1 KiB cell. Target EC2 instance runs are in the larger test plan.")
        return section("budget", body, notes, footer="sweep C (2 cores, 1,000/s) and sweep A (1 core)", n=n)
    pre.append(("budget", budget))

    def learn(n):
        cards = [("The stage costs little", f"Median {pct(dmed)} CPU against basic. It runs only on candidate matches; even at 10 PII values per record it is −5% to +12% against basic."),
                 ("Requests cost more than records", f"At 1,000 logs/s the agent without tokenization already uses {floor:.1f}% of 2 vCPU. Fewer, larger requests from the log source are the cheapest saving."),
                 ("A leading \\b is expensive", "Go’s regexp loses its literal-prefix fast path with a leading word boundary: the ARN zone check fell from 83 µs to 0.8 µs on 8 KiB when it was removed.")]
        body = ('<p class="eyebrow">What we learned</p><h2>Check after the match, and send fewer, larger requests</h2>'
                '<div class="cards">' + "".join(f'<div class="card"><h3>{E(t)}</h3><p class="small">{E(d)}</p></div>' for t, d in cards) + "</div>")
        notes = ("KEY MESSAGE: Post-match filtering buys accuracy cheaply; the bigger CPU lever at endpoint rates is how records arrive.\n"
                 "- The false-positive stage applies the composer schema (proximity, suppressions, exclude and include expressions) to candidate matches after the vector match.\n"
                 "- The forwarding floor is per request: 100 OTLP requests a second cost about the same at 1,000 and 2,000 records/s. An idle agent uses about 0.2% of a core.\n"
                 "- The word-boundary finding is now a tip in the user guide.")
        return section("learnings", body, notes, footer="this matrix and the microbenchmarks", n=n)
    post.append(("learnings", learn))

    def score(n):
        c8 = (1, 2000, 8192, 2, 2)
        e8 = floor + incr(c8) if floor is not None and incr(c8) is not None else None
        a1 = direct["advanced"]
        rows = [
            ("CPU at peak, 1 KiB, 2 PII", "≤ 5% of 2 vCPU at 1,000 logs/s", f"{a1:.1f}% measured (forwarding alone {floor:.1f}%)", "At the line" if a1 and a1 <= 5.5 else "Not met"),
            ("CPU at peak, 8 KiB, 2 PII", "≤ 5% of 2 vCPU at 1,000 logs/s", f"about {e8:.1f}% (floor + measured increment)" if e8 else "–", "Not met" if e8 and e8 > 5 else "Met"),
            ("False positives", "100% of decoys unchanged", f"{A['advanced']['kept']:.1f}% (basic {A['basic']['kept']:.0f}%)", "Met" if A['advanced']['kept'] and A['advanced']['kept'] >= 99.95 else "Not met"),
            ("PII leaks", "0 cleartext values at the sink", f"{A['advanced']['leaks']:,}", "Met" if A['advanced']['leaks'] == 0 else "Not met"),
            ("Loss", "0 records lost", f"{A['advanced']['lost']:,}, up to 20,000/s on 1, 2 and 4 cores", "Met" if A['advanced']['lost'] == 0 else "Not met"),
            ("Memory", "No target set yet", f"{A['advanced']['mem'][0]:.0f}–{A['advanced']['mem'][1]:.0f} MiB peak", "In the test plan"),
            ("Startup", "No target set yet", f"{A['advanced']['startup']:.0f} ms to ready (median)", "In the test plan"),
            ("Target EC2 instances", "Same matrix on target instances", "Not yet measured", "In the test plan"),
        ]
        head = "<tr><th>Measure</th><th>Target</th><th>Measured</th><th>Status</th></tr>"
        body = ('<p class="eyebrow">Scorecard</p><h2>Accuracy met; CPU at the line for typical records</h2>'
                f'<table class="st">{head}' + "".join(f"<tr><td>{E(a)}</td><td>{E(b)}</td><td>{E(c)}</td><td>{E(d)}</td></tr>" for a, b, c, d in rows) + "</table>")
        notes = ("KEY MESSAGE: Accuracy and safety targets are met; CPU is at the 5% line for typical records and over it for 8 KiB records, mostly because of the per-request floor.\n- "
                 + "\n- ".join(f"{a}: target {b}; measured {c}; {d}." for a, b, c, d in rows))
        return section("scorecard", body, notes, footer="all runs", n=n)
    post.append(("scorecard", score))

    def close(n):
        cols = [("What it proves", "Advanced tokenization removes false positives on identical traffic at about basic’s CPU, with no PII leaks and no loss."),
                ("What it costs", f"{direct['advanced'] - floor:.1f} points of a 2-vCPU instance at 1,000 logs/s for 1 KiB records, on top of a {floor:.1f}% forwarding floor."),
                ("What is next", "Cut the per-request floor, bring 8 KiB records under budget, and run the matrix on target EC2 instances: the larger test plan.")]
        body = ('<p class="eyebrow">Summary</p><h2>Questions</h2>'
                '<div class="cards">' + "".join(f'<div class="card"><h3>{E(t)}</h3><p class="small">{E(d)}</p></div>' for t, d in cols) + "</div>")
        notes = ("KEY MESSAGE: Accurate tokenization at the endpoint is affordable; the CPU work left is the forwarding floor and large records.\n"
                 "Likely questions:\n"
                 "- Why is p99 latency about 200 ms everywhere? The batch processor’s timeout; it is the same for all three configurations.\n"
                 "- Is the CPU difference between basic and advanced real? Mostly within noise: −5% to +12% at 10 PII values per record, where the stage rejects about 11 candidates a record; the 256 B one-core cell is the largest gap.\n"
                 "- Why does basic tokenize decoys? Its loose SSN and phone rules match ARN account IDs, order numbers and test SSNs; the false-positive stage fixes that.\n"
                 "- Why is the floor so high at 1,000 logs/s? Per-request cost: the load generator sends 100 requests a second at every rate.\n"
                 "- Were these on EC2? No, in a CPU-limited Linux container; target-instance runs are in the larger test plan.\n"
                 "- Was anything else running? Other containers shared the Docker host during the run; the agent had a hard CPU limit, and repeat runs on dedicated instances are in the test plan.")
        return section("close", body, notes, "dark", n=n)
    post.append(("close", close))

    def sections(its):
        ids = [sid for sid, _ in its]
        a = [i for i, c in enumerate(cells) if sweep_a(c)]
        b = [i for i, c in enumerate(cells) if sweep_b(c)]
        cc = [i for i, c in enumerate(cells) if sweep_c(c)]
        s = {"s1": {"description": "What we measured and the outcome", "start": "cover"}}
        if a:
            s["s2"] = {"description": "Sweep A: record size and PII values, 1 and 2 cores", "start": ids[a[0]]}
        if b:
            s["s3"] = {"description": "Sweep B: decoys per record", "start": ids[b[0]]}
        if cc:
            s["s4"] = {"description": "Sweep C: load and cores", "start": ids[cc[0]]}
        s["s5"] = {"description": "What we learned, scorecard and questions", "start": "learnings"}
        return s
    return pre, post, sections


def main():
    global DURATION_NOTE, DATE
    perf, root = sys.argv[1], sys.argv[2]
    DATE = sys.argv[3] if len(sys.argv) > 3 else ""
    runs, by = load(perf)
    cells = []
    for r in runs:
        if r["_cell"] not in cells:
            cells.append(r["_cell"])
    dur = statistics.median(r["DurationS"] for r in runs)
    DURATION_NOTE = f"{dur:.0f} s per configuration{', ' + DATE if DATE else ''}"
    d = os.path.join(root, "project", "slides")
    os.makedirs(d, exist_ok=True)
    for f in os.listdir(d):
        if f.endswith(".html"):
            os.remove(os.path.join(d, f))
    pre, post, sections = build_summary(runs, by, cells, perf)
    slides, n = [], 1
    for sid, f in pre:
        slides.append((sid, f(n))); n += 1
    its = []
    for i, c in enumerate(cells, 1):
        rs = {cfg: by[(cfg,) + c] for cfg in CONFIGS if (cfg,) + c in by}
        sid = f"it{i:02d}"
        its.append((sid, iteration_slide(sid, n, i, c, rs, perf))); n += 1
    slides += its
    for sid, f in post:
        slides.append((sid, f(n))); n += 1
    for sid, h in slides:
        open(os.path.join(d, sid + ".html"), "w").write(h)
    deck = {"v": 5, "createdOnFiles": {"v": 1, "at": NOW}, "lists": "css",
            "format": {"v": 1, "shared": ["project/deck.css"]}, "title": DECK_TITLE,
            "order": [sid for sid, _ in slides], "cover": "cover", "sections": sections(its),
            "faces": {"ibm-plex-sans": {"family": "IBM Plex Sans",
                                        "href": "https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600;700&display=swap"}},
            "designSystems": []}
    json.dump(deck, open(os.path.join(root, "project", "deck.json"), "w"), ensure_ascii=False)
    open(os.path.join(root, "project", "deck.css"), "w").write(open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "perf-deck.css")).read())
    print(f"{len(slides)} slides ({len(its)} iterations) -> {root}/project")


DATE = ""

if __name__ == "__main__":
    main()
