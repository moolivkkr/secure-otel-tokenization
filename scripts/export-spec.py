#!/usr/bin/env python3
"""Technical specification: diagrams, HTML, PDF and DOCX from docs/design/technical-specification.md.

    PLAYWRIGHT=<path to the playwright package> scripts/export-spec.py

1. Draws docs/design/diagrams/*.svg: the diagrams from the definitions below, the charts from docs/results/2026-10-16.
2. Converts the Markdown with pandoc (a container, pinned by digest) and writes the .html (one file, pictures inside).
3. Prints the .pdf with Chromium (needs `node` and the network for the IBM Plex fonts) and builds the .docx with pandoc.
"""
import html
import io
import json
import math
import os
import re
import shutil
import subprocess
import tempfile
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DESIGN = os.path.join(ROOT, "docs/design")
NAME = "technical-specification"
RESULTS = os.path.join(ROOT, "docs/results/2026-10-16")
PANDOC = "pandoc/core@sha256:5b8a29d9b70d5d8ca766e5d1dcfc41916b23ab79276a80527be70516110f4c1e"  # 3.6
DOCKER = shutil.which("docker") or "/Applications/Docker.app/Contents/Resources/bin/docker"

INK, SOFT, LINE, BLUE, ORANGE = "#1F2430", "#5B6475", "#B9BBB2", "#1F6FCB", "#D2652A"
GROUP, FOCUS, RED = "#F1F1EC", "#D9E6F5", "#C23B3B"
FONT = "'IBM Plex Sans', 'Helvetica Neue', Arial, sans-serif"
W = 720


# --- drawing -------------------------------------------------------------------------------------------------------

class Svg:
    def __init__(self, height, title):
        self.h, self.title, self.out = height, title, []
        self.text(0, 16, title, 14, bold=True)

    def text(self, x, y, s, size=11, color=INK, anchor="start", bold=False, halo=False):
        self.out.append(f'<text x="{x:g}" y="{y:g}" font-size="{size}" fill="{color}" text-anchor="{anchor}"'
                        + (' font-weight="600"' if bold else "")
                        + (' stroke="#fff" stroke-width="4" paint-order="stroke"' if halo else "") + f">{html.escape(s)}</text>")

    def rect(self, x, y, w, h, fill="#fff", stroke=LINE, width=1.2):
        self.out.append(f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="6" fill="{fill}" stroke="{stroke}" stroke-width="{width}"/>')

    def box(self, x, y, w, h, head, *lines, focus=False, fill=None, stroke=None, bold=True):
        self.rect(x, y, w, h, fill or (FOCUS if focus else "#fff"), stroke or (BLUE if focus else LINE), 1.8 if focus else 1.2)
        top = y + h / 2 - 7 * len(lines) + 4
        self.text(x + w / 2, top, head, 12, anchor="middle", bold=bold)
        for i, s in enumerate(lines):
            self.text(x + w / 2, top + 14.5 * (i + 1), s, 11, SOFT, "middle")

    def group(self, x, y, w, h, label, bottom=False):
        self.rect(x, y, w, h, GROUP)
        self.text(x + 12, y + h - 9 if bottom else y + 17, label, 11, SOFT)

    def path(self, pts, color="#8B8E84", width=1.3, dash=False, both=False, head=True):
        self.out.append(f'<polyline points="{" ".join(f"{x:g},{y:g}" for x, y in pts)}" fill="none" stroke="{color}" stroke-width="{width}"'
                        + (' stroke-dasharray="5 4"' if dash else "") + "/>")
        if head:
            self.head(pts[-2], pts[-1], color, width)
        if both:
            self.head(pts[1], pts[0], color, width)

    def head(self, a, b, color, width):
        t, s = math.atan2(b[1] - a[1], b[0] - a[0]), 6 + width
        p = [b] + [(b[0] - s * math.cos(t + d), b[1] - s * math.sin(t + d)) for d in (0.42, -0.42)]
        self.out.append(f'<polygon points="{" ".join(f"{x:.1f},{y:.1f}" for x, y in p)}" fill="{color}"/>')

    def save(self, name):
        with open(os.path.join(DESIGN, "diagrams", name + ".svg"), "w") as f:
            f.write(f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="-1 0 {W + 2} {self.h}" width="{W + 2}" height="{self.h}" role="img" '
                    f'aria-label="{html.escape(self.title)}" font-family="{FONT}">\n' + "\n".join(self.out) + "\n</svg>\n")


def sequence(name, title, actors, steps, left=150):
    """steps: ("phase", text...) | (from, to, label[, "key"|"back"|"keyback"]) | (actor, actor, label, side) for a step in one place."""
    gap = (W - left - 60) / (len(actors) - 1)
    xs = [left + i * gap for i in range(len(actors))]
    y, body = 84, []
    for n, s in enumerate(steps):
        if s[0] == "phase":
            if n:
                body.append(("rule", y - 8))
                y += 14
            body.append(("phase", y, s[1:]))
            continue
        a, b, label, kind = (*s, "")[:4]
        body.append(("msg", y, xs[a], xs[b] if b < len(xs) else W, label, kind))
        y += 32
    g = Svg(y + 4, title)
    for x in xs:
        g.out.append(f'<line x1="{x:g}" y1="60" x2="{x:g}" y2="{y}" stroke="#D5D6CF" stroke-dasharray="3 4"/>')
    for x, a in zip(xs, actors):
        g.box(x - min(gap - 8, 116) / 2, 32, min(gap - 8, 116), 28, a)
    for e in body:
        if e[0] == "rule":
            g.out.append(f'<line x1="0" y1="{e[1]}" x2="{W}" y2="{e[1]}" stroke="#DCDDD6"/>')
        elif e[0] == "phase":
            for i, t in enumerate(e[2]):
                g.text(0, e[1] + 6 + 14 * i, t, 11, SOFT)
        else:
            _, y, a, b, label, kind = e
            key = kind.startswith("key")
            color, width = (BLUE, 2.2) if key else ("#8B8E84", 1.3)
            if a == b:
                g.path([(a, y - 4), (a + 18, y - 4), (a + 18, y + 10), (a + 1, y + 10)], color, width)
                right = "left" not in kind
                g.text(a + 26 if right else a - 10, y + 7, label, 11, anchor="start" if right else "end", bold=key, halo=True)
            else:
                g.path([(a, y + 10), (b, y + 10)], color, width, dash="back" in kind)
                g.text((a + b) / 2, y + 3, label, 11, SOFT if kind == "back" else INK, "middle", key, halo=True)
    g.save(name)


def diagrams():
    g = Svg(394, "Tokens are created on the machine; only the key services can reverse them")
    g.group(0, 32, 335, 92, "Identity services (exist)")
    g.group(357, 32, 363, 92, "Key services")
    g.box(14, 58, 145, 52, "CLM", "device certificates")
    g.box(176, 58, 145, 52, "Athenz ZTS", "certificates, tokens")
    g.box(371, 58, 165, 52, "Detokenization", "keys, registry, reveal, audit")
    g.box(560, 58, 146, 52, "AWS KMS", "reveal private keys")
    g.path([(536, 84), (560, 84)], both=True)
    g.group(0, 170, 498, 124, "Each machine: two services", bottom=True)
    g.box(14, 184, 217, 80, "identity-agent", "device cert to Athenz cert", "writes /run/identity")
    g.box(266, 184, 218, 80, "cyber-otel agent", "tokenize PII, mask secrets", "athenzkeys + workloadauth", focus=True)
    g.box(541, 184, 179, 62, "Analyst", "own certificate; reveal by case")
    for x, both, label in ((86, False, "device cert"), (212, True, "register"), (294, True, "tokens"), (413, True, "keys")):
        g.path([(x, 110), (x, 184)], both=both)
        g.text(x + 7, 151, label, 11, SOFT)
    g.path([(630, 184), (630, 151), (497, 151), (497, 110)])
    g.text(560, 144, "reveal", 11, SOFT)
    g.path([(375, 264), (375, 332)])
    g.text(383, 316, "mTLS + bound token", 11, SOFT)
    g.box(266, 332, 218, 56, "Gateway", "verifies mTLS + token")
    g.box(541, 332, 179, 56, "Destinations", "tokens and masks only")
    g.path([(484, 360), (541, 360)])
    g.save("context")

    g = Svg(470, "Tokenization runs inside the agent before batching; only central services reverse it")
    g.group(0, 32, 392, 432, "Each machine (EC2-style container)")
    g.box(14, 60, 364, 54, "identity-agent (user identity)", "device cert from CLM; new certificate at 2/3 lifetime")
    g.box(14, 138, 364, 54, "/run/identity (memory-backed)", "cert.pem, key.pem, ca.pem; mode 0640, group otel")
    g.path([(196, 114), (196, 138)])
    g.rect(14, 214, 364, 236)
    g.text(28, 234, "cyber-otel (user otel)", 12, bold=True)
    for y, s in ((246, "filelog / OTLP receiver"), (296, "memory_limiter"), (396, "batch, OTLP exporter")):
        g.box(28, y, 206, 34, s, bold=False)
    g.box(28, 346, 206, 34, "tokenize: tokens + masks", focus=True)
    for y in (280, 330, 380):
        g.path([(131, y), (131, y + 16)])
    g.box(258, 246, 106, 34, "athenzkeys", bold=False)
    g.box(258, 296, 106, 34, "workloadauth", bold=False)
    g.path([(311, 192), (311, 246)])
    g.path([(258, 268), (246, 268), (246, 358), (234, 358)])
    g.path([(311, 330), (311, 413), (234, 413)])
    g.box(424, 60, 138, 54, "Athenz ZTS", "certificates, tokens")
    g.box(582, 60, 138, 54, "CLM", "device certs, policy")
    g.path([(378, 87), (424, 87)], both=True)
    g.box(424, 146, 296, 72, "Detokenization service", "GET keys, POST data keys, POST reveal, POST index", "data-key registry; policy per role and class")
    g.box(424, 246, 138, 54, "AWS KMS", "reveal private keys")
    g.box(582, 246, 138, 54, "Audit sink", "written before the value")
    g.path([(493, 218), (493, 246)], both=True)
    g.path([(651, 218), (651, 246)])
    g.path([(364, 258), (408, 258), (408, 182), (424, 182)], both=True)
    g.box(424, 334, 296, 66, "Gateway", "OTLP receiver + workloadauth server", "verifies chain, token, role; forwards")
    g.path([(234, 422), (408, 422), (408, 367), (424, 367)])
    g.box(424, 424, 296, 40, "Destinations: tokens and masks only", bold=False)
    g.path([(572, 400), (572, 424)])
    g.save("deployment")

    sequence("outbound", "Outbound: the agent wraps and registers a data key, then tokenizes locally",
             ["identity-agent", "cyber-otel", "Athenz ZTS", "Detokenization", "Gateway"], [
                 ("phase", "At start and", "each refresh"), (0, 2, "O1 register: attestation + CSR"), (2, 0, "O2 workload certificate", "back"), (0, 0, "O3 write files"),
                 ("phase", "At start and", "every 4 h", "per class"), (1, 2, "O4 token request"), (2, 1, "bound token", "back"), (1, 3, "O5 GET class keys"),
                 (3, 1, "public + index key", "back"), (1, 1, "O6 wrap new key (ML-KEM-1024 + P-384)", "key"), (1, 3, "O7 POST wrapped key", "key"),
                 ("phase", "Per record"), (1, 1, "O8 tokenize"), (1, 4, "O9 OTLP, mTLS + token"), (4, 9, "O10 out")])
    sequence("inbound", "Inbound: the data key is unwrapped only for a verified analyst",
             ["Analyst client", "Athenz ZTS", "Detokenization", "AWS KMS", "Audit sink"], [
                 ("phase", "Per analyst", "session"), (0, 1, "I1 register"), (1, 0, "analyst certificate", "back"), (0, 1, "I2 token request"), (1, 0, "bound token", "back"),
                 ("phase", "Per reveal"), (0, 2, "I3 POST reveal (token, case ID)"), (2, 2, "I4 verify caller, role and class", "left"), (2, 2, "I5 limits, parse token", "left"),
                 (2, 3, "I6 unwrap", "key"), (3, 2, "shared secrets", "keyback"), (2, 2, "I7 decrypt (AES-GCM)", "left"), (2, 4, "I8 audit record"), (2, 0, "I9 original value", "back")])
    sequence("cert-rotation", "Certificate rotation: two tokens keep every connection accepted",
             ["identity-agent", "cyber-otel", "Athenz ZTS", "Gateway"], [
                 ("phase", "New certificate"), (0, 0, "R1 at 2/3 lifetime"), (1, 2, "R2 token for new cert"), (2, 1, "bound token (new)", "back"),
                 ("phase", "Old connection", "(old cert)"), (1, 3, "R3 Bearer new + previous token", "key"), (3, 3, "R4 primary fails, previous matches", "keyleft"),
                 ("phase", "Reconnected", "(new cert)"), (1, 3, "R5 reconnect after max_connection_age"), (3, 3, "R6 primary matches new cert", "left"),
                 ("phase", "After window"), (1, 3, "R7 one token after the window")])
    sequence("key-rotation", "Every data key is registered before use; rotation never waits on the network",
             ["tokenize", "rotation loop", "Detokenization"], [
                 ("phase", "At start"), (0, 2, "K1 GET keys, POST data key", "key"), (2, 0, "registered, per class", "back"),
                 ("phase", "Before", "expiry"), (1, 2, "K2 GET class keys"), (2, 1, "public + index key", "back"), (1, 1, "K3 new key, hybrid HPKE wrap"),
                 (1, 2, "K4 POST wrapped key", "key"), (2, 1, "registered", "back"), (1, 0, "next key ready"), (0, 0, "K5 swap in, no network", "key"),
                 ("phase", "Service", "down"), (1, 1, "K6 retry 1 s to 1 min, warn"), (0, 0, "K7 keep key to max_key_age")])

    g = Svg(432, "Any identity or key problem stops startup; at run time the current key carries on")
    steps = [("athenzkeys starts", "certificate with instance ID; ZTS token (O4)"), ("tokenize finds its key provider", "key_provider names a loaded extension"),
             ("Register a data key per class (O5 to O7)", "every configured class; before any record"), ("Compile rule packs", "max_rules and max_pattern_length enforced")]
    g.rect(410, 34, 310, 304, "#FBEFEF", RED, 1.4)
    for i, s in enumerate(("Start fails", "the collector exits with the error", "nothing is received or sent", "fix identity, keys or config, then restart")):
        g.text(565, 164 + 17 * i, s, 12 if i == 0 else 11, INK if i == 0 else SOFT, "middle", i == 0)
    for i, s in enumerate(steps):
        y = 34 + 82 * i
        g.box(0, y, 330, 58, *s)
        g.path([(330, y + 29), (410, y + 29)])
        g.text(370, y + 23, "error", 11, SOFT, "middle")
        g.path([(165, y + 58), (165, y + 82)])
    g.box(0, 362, 330, 58, "Running", "next keys registered ahead of expiry (K2 to K5)", focus=True)
    g.box(410, 362, 310, 64, "Next key cannot be registered", "current key stays in use; warning logged", "masked only after max_key_age (24 h)")
    g.path([(330, 391), (410, 391)])
    g.text(370, 385, "later", 11, SOFT, "middle")
    g.save("startup")

    g = Svg(284, "Spark sees tokens; values appear only in the result, under the analyst's own rights")
    g.box(0, 34, 150, 58, "Collector", "tokenize, as in 8.1")
    g.box(190, 34, 150, 58, "S3 landing", "tokens and masks")
    g.box(380, 34, 150, 58, "Iceberg tables", "_tok and _idx columns")
    g.path([(150, 63), (190, 63)])
    g.path([(340, 63), (380, 63)])
    g.text(170, 56, "L1", 11, SOFT, "middle")
    g.text(360, 56, "L2", 11, SOFT, "middle")
    g.box(0, 150, 150, 68, "Analyst", "long-term certificate")
    g.box(380, 150, 150, 68, "Spark query", "join on _idx,", "then detok(_tok, case)", focus=True)
    g.box(190, 226, 150, 52, "ZTS", "confirms the person")
    g.box(580, 34, 140, 58, "AWS KMS", "reveal private keys")
    g.box(580, 150, 140, 68, "Detokenization", "grant per class,", "audit, then value")
    g.path([(455, 92), (455, 150)])
    g.text(463, 125, "L4 filter, join", 11, SOFT)
    g.path([(75, 218), (75, 252), (190, 252)], both=True)
    g.text(82, 244, "L3 user-login", 11, SOFT)
    g.path([(150, 180), (380, 180)])
    g.text(265, 173, "query, 60-minute credential", 11, SOFT, "middle")
    g.path([(530, 172), (580, 172)], BLUE, 2.2)
    g.path([(580, 200), (530, 200)], BLUE, 2.2, dash=True)
    g.text(555, 163, "L5", 11, anchor="middle", bold=True)
    g.text(555, 215, "L6", 11, anchor="middle", bold=True)
    g.path([(650, 150), (650, 92)], both=True)
    g.text(658, 125, "unwrap", 11, SOFT)
    g.save("spark")


# --- charts --------------------------------------------------------------------------------------------------------

def rows(name):
    with open(os.path.join(RESULTS, name)) as f:
        return [json.loads(line) for line in f]


def axis(g, lo, hi, ticks, top, bottom, x0, x1):
    at = lambda v: x0 + (x1 - x0) * (math.log(v) - math.log(lo)) / (math.log(hi) - math.log(lo))
    for v, label in ticks:
        g.out.append(f'<line x1="{at(v):.1f}" y1="{top}" x2="{at(v):.1f}" y2="{bottom}" stroke="#E2E3DC"/>')
        g.text(at(v), bottom + 16, label, 11, SOFT, "middle")
    return at


def dot(g, x, y, color, hollow=False, square=False, r=4.6):
    if square:
        g.out.append(f'<rect x="{x - 4.5:.1f}" y="{y - 4.5:.1f}" width="9" height="9" fill="{color}"/>')
    else:
        g.out.append(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="{r}" fill="{"#fff" if hollow else color}" stroke="{color}" stroke-width="1.6"/>')


def span(g, a, b, y):
    g.out.append(f'<line x1="{a:.1f}" y1="{y}" x2="{b:.1f}" y2="{y}" stroke="#CFD0C8" stroke-width="2"/>')


def legend(g, items, y=52):
    x = 5
    for label, color, hollow, square in items:
        dot(g, x, y - 4, color, hollow, square)
        g.text(x + 11, y, label, 11)
        x += 32 + 6.1 * len(label)


def charts():
    cpu = {(d["Config"], d["Size"], d["PII"]): d["AgentCPUusPerRecord"] for d in rows("load-e2e.jsonl")}
    old = {(d["Config"], d["Size"], d["PII"]): d["AgentCPUusPerRecord"] for d in rows("load-e2e-2026-10-15-baseline.jsonl")}
    cases = [(s, p) for s in (256, 1024, 8192) for p in (0, 2, 10)]
    label = lambda s, p: f"{'256 B' if s == 256 else f'{s // 1024} KiB'}, {p} PII"
    us = lambda *v: [(n, f"{n} µs") for n in v]
    grey = "#8B8E84"

    g = Svg(376, "Upstream masking costs up to 9.3 times more agent CPU than tokenization with authentication")
    g.text(0, 33, "Agent CPU per record, 2,000 records/s, one minute per case, log scale. Exception: 256 B with 10 values.", 11, SOFT)
    legend(g, [("Upstream masking", ORANGE, 0, 1), ("Tokenize + full authentication", BLUE, 0, 0), ("Forwarding only", grey, 1, 0)], 56)
    g.text(W, 74, "Upstream ÷ tokenize", 11, SOFT, "end")
    at = axis(g, 10, 1000, us(10, 20, 50, 100, 200, 500, 1000), 80, 352, 120, 590)
    for i, c in enumerate(cases):
        y = 95 + 30 * i
        up, tok, fwd = (cpu[(k, *c)] for k in ("upstream", "tok-fullauth", "none"))
        g.text(0, y + 4, label(*c))
        span(g, at(tok), at(up), y)
        dot(g, at(fwd), y, grey, True)
        dot(g, at(up), y, ORANGE, square=True)
        dot(g, at(tok), y, BLUE)
        g.text(W, y + 4, f"{up / tok:.1f}×", 11, INK, "end", up > tok)
    g.save("chart-cpu")

    g = Svg(376, "Agent CPU after the data-key change is within run-to-run noise")
    g.text(0, 33, "Agent CPU per record, 15 October (hollow) and 16 October (filled), log scale. Forwarding, whose code did not change, moved as much.", 11, SOFT)
    legend(g, [("Tokenize + full authentication", BLUE, 0, 0), ("Forwarding only", grey, 0, 0)], 56)
    g.text(640, 74, "Tokenize", 11, SOFT, "end")
    g.text(W, 74, "Forwarding", 11, SOFT, "end")
    at = axis(g, 10, 200, us(10, 20, 50, 100, 200), 80, 352, 120, 570)
    for i, c in enumerate(cases):
        y = 95 + 30 * i
        g.text(0, y + 4, label(*c))
        for k, color, x in (("none", grey, W), ("tok-fullauth", BLUE, 640)):
            a, b = old[(k, *c)], cpu[(k, *c)]
            span(g, at(a), at(b), y)
            dot(g, at(a), y, color, True)
            dot(g, at(b), y, color)
            g.text(x, y + 4, f"{round(100 * (b / a - 1)):+d}%".replace("-", "−"), 11, INK, "end")
    g.save("chart-before-after")

    t = {d["Name"]: d for d in rows("idperf.jsonl")}
    find = lambda s: next(v for k, v in t.items() if k.startswith(s))
    # The wrap was 0.046 ms with X25519; 0.33 ms is the hybrid wrap, measured in December (D-003 amendment).
    # Tokenizing one value is a benchmark figure (section 8.1), not in idperf.jsonl.
    items = [("O3 identity-agent ready", find("identity-agent process"), "once per start"), ("cyber-otel healthy, keys registered", find("cyber-otel launch -> healthy, key provider athenzkeys"), "once per start"),
             ("Certificate refresh", find("identity refresh"), "per rotation"), ("I9 reveal, first", find("analyst reveal POST /v1/reveal, first"), "first reveal"),
             ("O4 / I2 token, first", find("ZTS access token fetch only, cold"), "per rotation"), ("O1 register", find("identity bootstrap"), "once per start"),
             ("O9 / I4 verify, first", find("token + mTLS chain verification, first"), "first request"), ("O7 data-key registration", find("data key registration"), "per key rotation"),
             ("I9 reveal, warm", find("analyst reveal POST /v1/reveal, warm"), "per reveal"), ("O5 class keys fetch", find("class keys fetch"), "per key rotation"),
             ("O9 / I4 verify, warm", find("token + mTLS chain verification, warm"), "per request"), ("O6 data-key wrap (December)", {"P50ms": 0.33, "P95ms": 0.33}, "per key rotation"),
             ("O4 token, cached", find("access token, cached"), "per request"), ("O8 tokenize one value", {"P50ms": 0.0007, "P95ms": 0.0007}, "per value")]
    g = Svg(434, "Identity round trips run only at start, rotation or first reveal")
    g.text(0, 33, "Median (dot) and 95th percentile (line), log scale. Blue: steps that repeat per record or request.", 11, SOFT)
    g.text(620, 48, "How often", 11, SOFT)
    at = axis(g, 1e-4, 1000, [(1e-4, "0.1 µs"), (1e-3, "1 µs"), (1e-2, "10 µs"), (0.1, "100 µs"), (1, "1 ms"), (10, "10 ms"), (100, "100 ms"), (1000, "1 s")], 54, 410, 215, 600)
    for i, (name, d, often) in enumerate(items):
        y, p50, p95 = 68 + 25 * i, d["P50ms"], d["P95ms"]
        hot = often in ("per request", "per value")
        g.text(0, y + 4, name)
        span(g, at(p50), at(p95), y)
        dot(g, at(p50), y, BLUE if hot else grey)
        value = f"{p50:.1f} ms" if p50 >= 1 else f"{p50 * 1000:.0f} µs" if p50 >= 0.001 else f"{p50 * 1000:.1f} µs"
        end = max(at(p95), at(p50) + 5) + 7
        g.text(at(p50) - 10 if end > 555 else end, y + 4, value, 11, INK, "end" if end > 555 else "start", hot, halo=True)
        g.text(620, y + 4, often, 11, SOFT)
    g.save("chart-identity")


# --- documents -----------------------------------------------------------------------------------------------------

CSS = """
@page{size:Letter;margin:20mm 18mm 18mm}
*{box-sizing:border-box}
body{font:15px/1.5 'IBM Plex Sans','Helvetica Neue',Arial,sans-serif;color:#1F2430;max-width:860px;margin:40px auto;padding:0 24px}
h1{font-size:30px;line-height:1.2;color:#14213D;margin:0 0 8px}h1+p{color:#5B6475;margin:0 0 24px}
h2{font-size:22px;color:#14213D;margin:34px 0 10px;padding-top:12px;border-top:3px solid #D2652A}h3{font-size:16.5px;color:#14213D;margin:24px 0 8px}
p,ul,ol{margin:0 0 11px}li{margin-bottom:4px}
code{font:0.88em 'IBM Plex Mono','SF Mono',Menlo,monospace;background:#F3F1EA;padding:1px 4px;border-radius:3px;overflow-wrap:anywhere}
pre{background:#F3F1EA;padding:12px 14px;border-radius:6px;white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.4}pre code{padding:0;background:none;font-size:12px}
table{border-collapse:collapse;width:100%;margin:6px 0 16px;font-size:13px;line-height:1.4}
th,td{border:1px solid #DDD9CF;padding:6px 9px;text-align:left;vertical-align:top;overflow-wrap:break-word}th{background:#ECEAE3;font-weight:600}
figure{margin:12px 0 16px}figure svg{display:block;width:100%;height:auto}figcaption{color:#5B6475;font-size:12.5px;margin-top:8px}
@media print{body{max-width:none;margin:0;padding:0;font-size:10.5pt}h2,h3{break-after:avoid}tr,figure,li{break-inside:avoid}
pre{break-inside:auto}thead{display:table-header-group}table{font-size:9pt}pre code{font-size:8.3pt}p{orphans:3;widows:3}figure{break-before:auto}}
"""

PRINT = r"""
const { chromium } = require(process.env.PLAYWRIGHT || 'playwright');
(async () => {
  const [page, pdf, dir] = process.argv.slice(1);
  const b = await chromium.launch(), t = await b.newPage({ viewport: { width: 900, height: 1200 }, deviceScaleFactor: 2.5 });
  await t.goto('file://' + page, { waitUntil: 'networkidle' });
  await t.evaluate(() => document.fonts.ready);
  if (!(await t.evaluate(() => document.fonts.check("12px 'IBM Plex Sans'") && [...document.fonts].some((f) => f.status === 'loaded')))) throw new Error('fonts did not load');
  // Text outside a drawing or over the edge of its box.
  const bad = await t.evaluate(() => [...document.querySelectorAll('figure svg')].flatMap((s) => { const r = s.getBoundingClientRect(); return [...s.querySelectorAll('text')].filter((e) => { const q = e.getBoundingClientRect(); return q.left < r.left - 1 || q.right > r.right + 1 || q.bottom > r.bottom + 1; }).map((e) => e.textContent); }));
  if (bad.length) console.log('text outside its drawing: ' + bad.join(' | '));
  const n = await t.$$('figure svg');
  for (let i = 0; i < n.length; i++) await n[i].screenshot({ path: `${dir}/figure-${i}.png` });
  const small = 'font:7.5pt Helvetica,Arial;color:#5B6475;width:100%;padding:0 18mm;display:flex;justify-content:space-between';
  await t.pdf({ path: pdf, preferCSSPageSize: true, printBackground: true, outline: true, tagged: true, displayHeaderFooter: true, headerTemplate: '<span></span>',
    footerTemplate: `<div style="${small}"><span>Two-Way Tokenization with Workload Identity: Technical Specification</span><span>Page <span class="pageNumber"></span> of <span class="totalPages"></span></span></div>` });
  await b.close();
})().catch((e) => { console.error(e); process.exit(1); });
"""


def pandoc(work, *args):
    subprocess.run([DOCKER, "run", "--rm", "--network", "none", "--user", f"{os.getuid()}:{os.getgid()}", "-v", f"{work}:/data", PANDOC, *args], check=True)


def column_widths(table):
    """<colgroup> from the content: room for the longest word, the rest by the amount of text."""
    cells = [[html.unescape(re.sub(r"<[^>]+>", "", c)) for c in re.findall(r"<t[hd][^>]*>(.*?)</t[hd]>", r, re.S)] for r in re.findall(r"<tr.*?</tr>", table, re.S)]
    n = len(cells[0])
    word = [min(26, max(max((len(w) for w in re.split(r"[\s/]+", r[i])), default=0) for r in cells)) + 3 for i in range(n)]
    text = [math.sqrt(sum(len(r[i]) for r in cells) / len(cells)) for i in range(n)]
    free = max(0, 104 - sum(word))
    width = [w + free * t / sum(text) for w, t in zip(word, text)]
    cols = "".join(f'<col style="width: {100 * w / sum(width):.0f}%" />' for w in width)
    return re.sub(r"<table[^>]*>(\s*<colgroup>.*?</colgroup>)?", f"<table>\n<colgroup>{cols}</colgroup>", table, count=1, flags=re.S)


def style_docx(path):
    """Borders, a shaded header row and the document's colours, which pandoc's default styles lack."""
    src = zipfile.ZipFile(path)
    files = {i.filename: src.read(i) for i in src.infolist()}
    s = files["word/styles.xml"].decode()
    edge = "".join(f'<w:{e} w:val="single" w:sz="4" w:space="0" w:color="DDD9CF"/>' for e in ("top", "left", "bottom", "right", "insideH", "insideV"))
    table = ('<w:style w:type="table" w:default="1" w:styleId="Table"><w:name w:val="Table"/><w:pPr><w:spacing w:before="40" w:after="40"/></w:pPr><w:rPr><w:sz w:val="17"/></w:rPr>'
             f'<w:tblPr><w:tblBorders>{edge}</w:tblBorders><w:tblCellMar><w:left w:w="90" w:type="dxa"/><w:right w:w="90" w:type="dxa"/></w:tblCellMar></w:tblPr>'
             '<w:tblStylePr w:type="firstRow"><w:rPr><w:b/></w:rPr><w:tcPr><w:shd w:val="clear" w:color="auto" w:fill="ECEAE3"/></w:tcPr></w:tblStylePr></w:style>')
    s, n = re.subn(r'<w:style [^>]*w:styleId="Table".*?</w:style>', table, s, flags=re.S)
    assert n == 1, "table style not found"
    s = s.replace("0F4761", "14213D").replace("4F81BD", "14213D").replace("345A8A", "14213D")
    files["word/styles.xml"] = s.encode()
    d = files["word/document.xml"].decode()
    d = d.replace("<w:tr>", "<w:tr><w:trPr><w:cantSplit/></w:trPr>")
    files["word/document.xml"] = d.encode()
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as z:
        for k, v in files.items():
            z.writestr(k, v)
    with open(path, "wb") as f:
        f.write(out.getvalue())


def main():
    os.makedirs(os.path.join(DESIGN, "diagrams"), exist_ok=True)
    diagrams()
    charts()
    with tempfile.TemporaryDirectory(dir=os.environ.get("TMPDIR")) as work:
        work = os.path.realpath(work)
        shutil.copy(os.path.join(DESIGN, NAME + ".md"), os.path.join(work, "in.md"))
        pandoc(work, "-f", "gfm", "-t", "html5", "--wrap=none", "--no-highlight", "in.md", "-o", "body.html")
        with open(os.path.join(work, "body.html")) as f:
            body = f.read()
        body = re.sub(r"<table.*?</table>", lambda m: column_widths(m.group()), body, flags=re.S)
        pictures = []

        def picture(m):
            pictures.append(m[1])
            with open(os.path.join(DESIGN, m[1])) as f:
                return f"<figure>{f.read()}<figcaption>{m[2]}</figcaption></figure>"
        body = re.sub(r'<p><img src="(diagrams/[^"]+)" alt="([^"]*)" ?/?></p>', picture, re.sub(r"<figure>\s*(<img[^>]*>)\s*<figcaption.*?</figcaption>\s*</figure>", r"<p>\1</p>", body, flags=re.S))
        title = re.search(r"<h1[^>]*>(.*?)</h1>", body, re.S)[1]
        page = (f'<!doctype html>\n<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{title}</title>'
                '<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=IBM+Plex+Mono&family=IBM+Plex+Sans:wght@400;600;700&display=swap">'
                f"<style>{CSS}</style></head><body>\n{body}\n</body></html>\n")
        out = os.path.join(DESIGN, NAME)
        with open(out + ".html", "w") as f:
            f.write(page)
        subprocess.run(["node", "-e", PRINT, out + ".html", out + ".pdf", work], check=True)
        n = iter(range(len(pictures)))
        word = re.sub(r"<figure><svg.*?</svg>", lambda m: f'<figure><img src="figure-{next(n)}.png" style="width:6.3in" />', page, flags=re.S)
        with open(os.path.join(work, "word.html"), "w") as f:
            f.write(re.sub(r"<title>.*?</title>|<link[^>]*>|<style>.*?</style>", "", word, flags=re.S))
        pandoc(work, "-f", "html", "-t", "docx", "word.html", "-o", "out.docx")
        style_docx(os.path.join(work, "out.docx"))
        shutil.copy(os.path.join(work, "out.docx"), out + ".docx")
        print(f"{len(pictures)} pictures; wrote {NAME}.html, .pdf, .docx")


if __name__ == "__main__":
    main()
