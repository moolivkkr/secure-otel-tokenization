#!/usr/bin/env python3
"""Build the December 2026 update of the Secure Telemetry Tokenization deck.

    scripts/build-deck-v2.py <perf dir> <example.txt> <out root>

Starts from the October deck (docs/presentation/source/project), corrects the slides the
December performance matrix supersedes, and adds slides on the tokenization flow, false-positive
handling and the matrix results. Matrix slides come from scripts/perf-deck.py, so every number is
read from the run data. <example.txt> is the real output of one record through the basic and
advanced packs (input / basic / advanced lines).
"""
import html
import importlib.util
import json
import os
import re
import shutil
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OLD = os.path.join(ROOT, "docs", "presentation", "source", "project")
E = html.escape
TITLE = "Secure telemetry tokenization"

spec = importlib.util.spec_from_file_location("perfdeck", os.path.join(ROOT, "scripts", "perf-deck.py"))
pd = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pd)
# Orange means the OpenTelemetry baseline in this deck, so basic tokenization is gold here.
# Validated with the dataviz palette validator: #00A07E, #C9A227, #2A78B8 on #F7F6F2, all pairs.
pd.COLOR = {"none": "#00A07E", "basic": "#C9A227", "advanced": "#2A78B8"}
pd.NAME = {"none": "No tokenization", "basic": "Basic: rules only", "advanced": "Ours: with false-positive checks"}
pd.DECK_TITLE = TITLE
pd.SHORT = {"none": "None", "basic": "Basic", "advanced": "Ours"}
pd.DATE = "2026-12-21"


def footer(n, src=""):
    return f'<p class="footer">{TITLE} · {n:02d}{" · " + E(src) if src else ""}</p>'


def sec(sid, body, notes, n, src="", cls="r"):
    return f'<section id="{sid}" class="{cls}" data-transition="fade">\n{body}\n{footer(n, src)}\n<aside>{E(notes)}</aside>\n</section>\n'


# ----------------------------------------------------------------------------- new slides
def iterations2(n):
    th = 'style="color:#F7F6F2;text-align:left"'
    rows = [
        ("8", "False-positive stage", "Composer DLP schema applied after the match: exclusions, whole word, suppressions, proximity",
         "Look-alikes left alone: 100% with the stage, 29% without; ARN account IDs never tokenized"),
        ("9", "Endpoint matrix", "99 runs in a CPU-limited container: 1–4 cores, 1,000–20,000 records/s, 256 B–8 KiB, PII and look-alikes",
         "No loss up to 20,000/s; a 1 KiB record sits at the 5% line, mostly forwarding cost"),
    ]
    trs = "".join(
        f'<tr style="background:{"#F7F6F2" if i % 2 == 0 else "#ECEAE3"}"><td>{a}</td><td><b>{E(b)}</b></td><td>{E(c)}</td><td>{E(d)}</td></tr>'
        for i, (a, b, c, d) in enumerate(rows))
    body = ('<p class="eyebrow">Iterations, continued</p>'
            '<h2>Two more iterations: accuracy, then endpoint cost</h2>'
            '<table class="it2"><tr style="background:#14213D">'
            f'<th {th} width="6%">#</th><th {th} width="22%">Iteration</th><th {th} width="38%">What we built</th><th {th} width="34%">What it proved</th></tr>'
            f'{trs}</table>'
            '<div class="cards">'
            '<div class="card"><h3>A secret always wins</h3><p class="small">In <b>postgres://svc:Sup3rS3cret@db.example.com</b> the email rule used to win and tokenize the password. Overlapping matches now resolve as one cluster, and a mask rule in the cluster masks all of it.</p></div>'
            '<div class="card"><h3>A leading \\b is expensive</h3><p class="small">Go’s regexp loses its literal fast path when a pattern starts with a word boundary. Removing it took the ARN check from 83 µs to 0.8 µs on an 8 KiB value.</p></div>'
            '</div>')
    notes = ("KEY MESSAGE: The last two iterations made the tokenizer accurate on look-alike numbers and measured what it really costs an endpoint.\n"
             "- Iteration 8 brought the composer DLP false-positive schema into the tokenizer, applied after the vector match.\n"
             "- Iteration 9 is the endpoint matrix: 33 cells × 3 configurations, CPU and memory read from the container’s cgroup every second.\n"
             "- Two defects found on the way: a password inside a connection URL could end up inside an email token (fixed: a secret always wins its cluster), and a leading word boundary made one check 100 times slower.")
    return sec("iterations2", body, notes, n)


def flow(n):
    steps = [
        ("1", "Walk the record", "Log body and every string attribute, one value at a time."),
        ("2", "One-pass prefilter", "Aho-Corasick over every rule’s literals, plus run, class and length checks."),
        ("3", "Match and validate", "Only candidate rules run their regex; Luhn, IBAN and SSN checks drop impossible values."),
        ("4", "False-positive checks", "Exclusions, whole word, suppressions, proximity. A rejected match is retried inside."),
        ("5", "Resolve overlaps", "A secret always wins its cluster. Existing tokens are never touched."),
        ("6", "Tokenize", "Normalize, HMAC index, AES-256-GCM under the class’s data key, header authenticated."),
        ("7", "Fail closed", "Secrets are masked. A value that cannot be tokenized is masked, never passed through."),
    ]
    tiles = "".join(f'<div class="step"><p class="sn">{a}</p><h3>{E(b)}</h3><p class="small">{E(c)}</p></div>' for a, b, c in steps)
    tiles += ('<div class="step last"><p class="sn">→</p><h3>Batch and export</h3>'
              '<p class="small">Only tokens and masks reach the batch queue, retries and the network.</p></div>')
    body = ('<p class="eyebrow">How tokenization works · on the agent</p>'
            '<h2>Seven steps turn a log record into tokens before it is batched</h2>'
            f'<div class="steps">{tiles}</div>')
    notes = ("KEY MESSAGE: Every value is checked, tokenized or masked inside the tokenize processor, before anything is queued or sent.\n"
             "- Steps 1–3 are the vector-based engine: one pass over the value decides which rules can possibly match, and only those run a regex.\n"
             "- Step 4 is new this round: the false-positive checks from the composer DLP schema, applied to candidates only, so clean text pays nothing.\n"
             "- Step 5: overlapping matches form one cluster. If any rule in it masks (a secret), the whole cluster is masked, so a secret never ends up inside a revealable token.\n"
             "- Step 6: equal values get equal indexes across the fleet, so analysts can pivot without revealing.\n"
             "- Step 7: fail closed. Nothing leaves in cleartext because tokenization failed.\n"
             "IF ASKED: the walk also covers resource attributes, spans and metric data points in the other pipelines; attribute keys are left as they are.")
    return sec("flow", body, notes, n, "components/processor/tokenizeprocessor, internal/patternengine, internal/tokencrypto")


def mark(text, keep):
    """HTML for one record: tokens, masks and kept look-alikes highlighted."""
    out, pos = [], 0
    pat = re.compile(r"tok:[a-z0-9_-]+:v\d+:[^~\s]+~|\[REDACTED:[^\]]+\]|" + "|".join(re.escape(k) for k in keep))
    for m in pat.finditer(text):
        out.append(E(text[pos:m.start()]))
        v = m.group(0)
        cls = "tk" if v.startswith("tok:") else "mk" if v.startswith("[REDACTED") else "kp"
        out.append(f'<span class="{cls}">{E(v)}</span>')
        pos = m.end()
    out.append(E(text[pos:]))
    return "".join(out)


KEEP = ["123456789012", "2125550142", "078-05-1120"]


def example(n, ex):
    body = ('<p class="eyebrow">How tokenization works · one record</p>'
            '<h2>One record, end to end: PII becomes tokens, the rest stays readable</h2>'
            '<p class="lbl">In: a log line on the endpoint</p>'
            f'<p class="code">{mark(ex["input"], [])}</p>'
            '<p class="lbl">Out: what leaves the machine</p>'
            f'<p class="code">{mark(ex["advanced"], KEEP)}</p>'
            '<p class="legend"><span class="tk">tok:…~</span> tokenized PII'
            '<span class="mk">[REDACTED:…]</span> secret, masked'
            '<span class="kp">123456789012</span> look-alike, left alone</p>')
    notes = ("KEY MESSAGE: Email, card and SSN become tokens; the AWS key is masked; the ARN account ID, the order number and the known test SSN stay readable.\n"
             "- This is real output: the record went through the tokenize processor with the advanced rule pack and the credentials pack (test/perf, December 2026).\n"
             "- Each token reads tok:<class>:v1:<index>.<data-key id>.<ciphertext>~. The next slide shows the anatomy.\n"
             "- The AWS access key is a secret: masked with its rule id, never revealable.\n"
             "- The three green values look like PII to a loose rule. The false-positive checks keep them readable; the false-positive section shows how.")
    return sec("example", body, notes, n, "real output, test/perf advanced pack")


def keys(n):
    cards = [
        ("One data key per agent and class", "AES-256, random, held in memory only, rotated every 4 hours."),
        ("Wrapped, then registered", "HPKE (X25519) to the class’s reveal public key, and registered with the detokenization service before its first token."),
        ("Next key ready early", "Prepared and registered ahead of rotation, off the record path. If that fails, the current key serves up to 24 hours, then the class is masked."),
        ("Only the service can reveal", "It alone holds the reveal private keys. A reveal needs a role and a case ID, is rate limited and audited."),
    ]
    body = ('<p class="eyebrow">How tokenization works · keys</p>'
            '<h2>Each data key is registered before its first token</h2>'
            '<div class="cards">' + "".join(f'<div class="card"><h3>{E(a)}</h3><p class="small">{E(b)}</p></div>' for a, b in cards) + '</div>'
            '<p class="callout"><b>The agent can make tokens but never open them:</b> it holds the reveal public key and the index key, never a private key. '
            'The detokenization service checks every wrapped key opens before it accepts it into the registry.</p>')
    notes = ("KEY MESSAGE: No token is ever made with a key the service cannot open, and the agent can never reveal what it tokenized.\n"
             "- Data keys are per agent and per class, so a leaked key exposes one machine, one class and one 4-hour window.\n"
             "- Registration happens before first use: a crash between tokenizing and registering can no longer leave tokens nobody can reveal.\n"
             "- Rotation is prepared in the background. A key-service outage of up to 24 hours costs nothing; after that the class is masked rather than leaked.\n"
             "- Reveal: role, case ID, 30 reveals a minute, every attempt audited, value never logged.")
    return sec("keys", body, notes, n, "internal/tokencrypto (sealer, opener)")


def fpproblem(n):
    rows = [
        ("ARN account ID", "arn:aws:iam::123456789012:role/deploy", "Account ID masked, ARN broken", "Left alone: ARN account-ID suppression"),
        ("Order number", "order #2125550142", "Tokenized as a phone", "Left alone: order, invoice or ticket nearby"),
        ("ID in a URL", "/orders/3105550188", "Tokenized as a phone", "Left alone: inside a URL"),
        ("Known test SSN", "078-05-1120", "Tokenized as an SSN", "Left alone: known false-positive value"),
        ("Number without context", "ref 234567891", "Tokenized as an SSN", "Left alone: no SSN wording within 40 characters"),
        ("Luhn-invalid card", "4111 1111 1111 1112", "Left alone: validator", "Left alone: validator"),
        ("Invalid SSN area", "666-12-3456", "Left alone: validator", "Left alone: validator"),
    ]
    trs = "".join(f"<tr><td>{E(a)}</td><td class=\"mono\">{E(b)}</td><td>{E(c)}</td><td>{E(d)}</td></tr>" for a, b, c, d in rows)
    body = ('<p class="eyebrow">False positives · the problem</p>'
            '<h2>Loose rules turn look-alike numbers into tokens</h2>'
            '<table class="st"><tr><th>Look-alike</th><th>Example</th><th>Rules only (basic)</th><th>With false-positive checks (ours)</th></tr>'
            f'{trs}</table>'
            '<p class="small">Rules that catch SSNs without dashes and US phone numbers also match account IDs, order numbers and IDs. '
            'A false token hides a value analysts need and costs a reveal request to read it back.</p>')
    notes = ("KEY MESSAGE: Without false-positive checks, five of seven look-alike kinds were tokenized or broken; with them, all seven stay readable.\n"
             "- These are the seven look-alikes planted in every record of the performance matrix (test/perf/corpus.json).\n"
             "- Validators already catch the last two: a card that fails Luhn, an SSN with an impossible area number.\n"
             "- The first five need context, not arithmetic: an ARN, the word ‘order’ in front, a URL around it, a published test value, no SSN wording nearby.\n"
             "- The worst one is the ARN: basic masks part of the account ID, so the ARN no longer identifies the role at all.")
    return sec("fpproblem", body, notes, n, "test/perf/corpus.json, TestPerfPacksQuality")


def fpstage(n):
    boxes = [
        ("Exclude", "Ignore and exclude expressions: the value has a known non-PII form."),
        ("Text filters", "Starts with, ends with, contains, does not contain."),
        ("Whole word", "No letter or digit glued to either side of the match."),
        ("Suppressions", "Prefix or suffix nearby, keywords, known values, in a URL or file path, inside a pattern."),
        ("Proximity", "Negative keywords reject; required context must be within N characters."),
    ]
    row = ""
    for i, (a, b) in enumerate(boxes):
        if i:
            row += '<p class="arrow">→</p>'
        row += f'<div class="fpbox"><h3>{E(a)}</h3><p class="small">{E(b)}</p></div>'
    body = ('<p class="eyebrow">False positives · how</p>'
            '<h2>Checks run after the match, only on candidates</h2>'
            '<p class="small"><b>Candidate:</b> a match the regex found and the validator accepted. In order, cheapest first:</p>'
            f'<div class="fprow">{row}</div>'
            '<div class="cards">'
            '<div class="card"><h3>Clean text pays nothing</h3><p class="small">The checks run only where a rule already matched. Across the matrix, CPU with them is a median 1% lower than without; the cells range from −15% to +14%.</p></div>'
            '<div class="card"><h3>A real value next to a look-alike is still caught</h3><p class="small">A rejected candidate is retried inside its span, so one false match cannot hide a true one.</p></div>'
            '<div class="card"><h3>Every rejection is counted</h3><p class="small">processor_tokenize_suppressed, per rule: how often each check fires in production.</p></div>'
            '</div>')
    notes = ("KEY MESSAGE: Accuracy comes from checks applied after the match, so it costs nothing on clean text.\n"
             "- The order is cheapest first: string tests, then neighbouring characters, then keyword windows.\n"
             "- Suppressions are shared, named entries; a rule refers to them, or a suppression applies to whole entity types.\n"
             "- Retry inside: ‘qty 42 4111 1111 1111 1111’ was the original card leak; the same mechanism keeps a true value findable after a false one is rejected.\n"
             "- The suppressed counter tells operators which checks fire, so a check that hides real PII would show up in the metrics.")
    return sec("fpstage", body, notes, n, "internal/patternengine/falsepositive.go")


def fpschema(n):
    yaml = """- id: ssn-nodash          # excerpt
  regex: '[0-8][0-9]{8}'
  whole_word_only: true
  proximity:
    context_keywords: [ssn, social security, tax id]
    context_required: true
    distance_chars: 40

suppressions:
  - id: phone-business-ids
    applies_to_entity_types: [phone]
    prefix_patterns: ['(?i)(order|invoice|ticket|po)[\\s#:]*$']
    suppress_in_url: true"""
    body = ('<p class="eyebrow">False positives · configuration</p>'
            '<h2>Rules use the composer DLP schema</h2>'
            '<div class="two">'
            f'<pre class="yaml">{E(yaml)}</pre>'
            '<div class="col">'
            '<div class="card"><h3>Same field names as composer</h3><p class="small">Proximity, suppressions, include and exclude patterns, whole word, known false-positive values.</p></div>'
            '<div class="card"><h3>Stricter at load time</h3><p class="small">Every field is evaluated. A field the tokenizer cannot honour, such as a score penalty, is rejected when the pack loads, not silently ignored.</p></div>'
            '<div class="card"><h3>Secrets are never suppressed by default</h3><p class="small">A suppression without entity types applies only to tokenize rules, never to masked secrets.</p></div>'
            '</div></div>')
    notes = ("KEY MESSAGE: The tokenizer reads the same false-positive schema as the composer DLP rules, and refuses what it cannot do instead of pretending.\n"
             "- Left: the two advanced rules from the perf pack. The SSN-without-dashes rule only fires with SSN wording within 40 characters; phone numbers after ‘order’, ‘invoice’, ‘ticket’ or ‘PO’, or inside a URL, are not phones.\n"
             "- In composer’s runtime several of these fields are stored but not evaluated (prefix and suffix patterns, known values, keyword distance). Here every accepted field is evaluated, and unsupported ones fail the load.\n"
             "- Keyword matching is whole-word by default, so ‘ssn’ does not match inside ‘lessns’.")
    return sec("fpschema", body, notes, n, "test/perf/rulepacks/advanced.yaml")


def fparn(n, ex):
    def arn(line):
        m = re.search(r"role=arn:aws:iam::\S+", line)
        return m.group(0) if m else ""
    rows = [("In", arn(ex["input"]), []), ("Rules only (basic)", arn(ex["basic"]), []), ("With the check (ours)", arn(ex["advanced"]), ["123456789012"])]
    trs = "".join(f'<tr><td>{E(a)}</td><td class="mono">{mark(b, k)}</td></tr>' for a, b, k in rows)
    body = ('<p class="eyebrow">False positives · ARNs</p>'
            '<h2>AWS account IDs inside ARNs are never tokenized</h2>'
            f'<table class="st">{trs}</table>'
            '<div class="two">'
            '<pre class="yaml">suppressions:\n  - id: aws-arn-account-id\n    suppress_inside_patterns:\n      - \'arn:aws[a-z-]*:[a-z0-9-]*:[a-z0-9-]*:(?P&lt;zone&gt;[0-9]{12}):\'</pre>'
            '<div class="col"><p class="small">In the built-in PII pack, so it covers every tokenize rule. The <b>zone</b> group limits it to the 12-digit account field: role and resource names are still scanned. '
            'A literal prefilter on <b>arn:aws</b> means records without an ARN skip the check.</p></div>'
            '</div>')
    notes = ("KEY MESSAGE: An ARN’s account ID is never mistaken for an SSN or a phone number, whatever rules a team adds.\n"
             "- Real output: with loose SSN and phone rules, basic masked part of the account ID; the ARN no longer identifies anything.\n"
             "- The suppression sits in the PII pack with no entity types, so it applies to every tokenize rule, including ones a team writes later; it never applies to secrets.\n"
             "- Only the account field is protected. Role names, resource names and anything else in the ARN are still scanned.\n"
             "- Cost: the check runs only on values containing ‘arn:aws’; without a leading word boundary it takes 0.8 µs on an 8 KiB value.")
    return sec("fparn", body, notes, n, "internal/patternengine/rulepacks/pii.yaml")


# ----------------------------------------------------------------------------- old slides
def old(sid):
    return open(os.path.join(OLD, "slides", sid + ".html")).read()


def sub(s, a, b, sid):
    if a not in s:
        raise SystemExit(f"{sid}: text not found: {a[:70]}")
    return s.replace(a, b)


def notes_of(s, new):
    return re.sub(r"<aside>.*?</aside>", "<aside>" + E(new) + "</aside>", s, flags=re.S)


def edit_old(sid, s, num, d):
    """Corrections the December matrix makes to the October slides. num: id -> slide number."""
    if sid == "cover":
        s = sub(s, "the iterations, what we learned, the architecture, and what it costs the machine it runs on.",
                "the iterations, how tokenization works, how we cut false positives, and what it costs the machine it runs on.", sid)
        s = sub(s, "Measured 15–16 October 2026 · raw results in docs/results/2026-10-16",
                "Measured October and December 2026 · raw results in docs/results · Kishore Mooli", sid)
        s = sub(s, "• Four parts: why, how we got here in seven iterations, the architecture, and what it costs your machines.",
                "• Five parts: why, how we got here in nine iterations, how tokenization works, how we cut false positives, and what it costs your machines.", sid)
    if sid == "baseline":
        s = sub(s, "purple is no processing at all", "green is no processing at all", sid)
    if sid == "results":
        s = sub(s, "slide 16", f"slide {num['worstcase']}", sid)
    if sid == "iterations":
        s = sub(s, "Seven iterations to the final design", "Nine iterations to the final design", sid)
    if sid in ("cpu", "memory"):
        s = s.replace("#8E7CC3", "#00A07E")
    if sid == "cpu":
        s = sub(s, "Ours stays inside the 5% CPU budget", "Ours costs 2–8× less CPU per record than OpenTelemetry’s redaction", sid)
        s = sub(s, "Agent CPU, % of one core at 1,000 logs/s, 2 PII values per record",
                "Agent CPU per record, µs, at 2,000 records/s, 2 PII values per record (October runs, PII rules only)", sid)
        for a, b in [("1.3%", "13 µs"), ("5.1%", "51 µs"), ("2.8%", "28 µs"), ("1.8%", "18 µs"), ("11.8%", "118 µs"), ("3.4%", "34 µs"),
                     ("3.2%", "32 µs"), ("67.3%", "673 µs"), ("8.1%", "81 µs")]:
            s = sub(s, f">{a}<", f">{b}<", sid)
        s = re.sub(r'<p style="font-size:24px;line-height:1.45;color:#14213D;background:#E3EBF4[^>]*>.*?</p>',
                   '<p style="font-size:24px;line-height:1.45;color:#14213D;background:#E3EBF4;padding:20px 28px;border-radius:12px;border-left:8px solid #2A78B8">'
                   f'<b>Per record, ours is 2–8× cheaper,</b> and the gap grows with record size. What that means against the 5% budget is measured directly, at the target rate, on slide {num["budget"]}.</p>',
                   s, count=1, flags=re.S)
        s = re.sub(r"(Secure telemetry tokenization · \d\d) · [^<]*", r"\1 · make load-e2e, October 2026, 1-minute runs at 2,000 records/s", s)
        s = notes_of(s, "KEY MESSAGE: Per record, ours costs 2–8× less CPU than OpenTelemetry’s default redaction, and the gap grows with record size.\n"
                        "- Green is the floor: what any collector pays just to forward. Orange is OpenTelemetry’s redaction processor; blue is ours.\n"
                        "- The baseline grows with record size because it runs every regex over every byte; ours barely moves.\n"
                        "- 8 KiB is the money shot: 673 µs against 81 µs per record, about 8× less, and ours is reversible.\n"
                        f"- These are per-record costs at 2,000 records/s. The earlier version of this slide halved them to estimate 1,000 logs/s; the December matrix showed that understates the cost, because part of the agent’s CPU is per request, not per record. Slide {num['budget']} has the direct measurement.")
    if sid == "endpoint":
        s = sub(s, "Tokenizing costs the endpoint less than OpenTelemetry’s default redaction", "Tokenizing adds 1.4 points to what forwarding already costs", sid)
        s = sub(s, ">3.4%<", f">{d['adv']:.1f}%<", sid)
        s = sub(s, "of one core at 1,000 logs/s (1 KiB, 2 PII, full auth): 1.7% of a 2-vCPU instance, inside the 5% budget",
                f"of a 2-vCPU instance at 1,000 logs/s (1 KiB, 2 PII, ours), measured directly; forwarding alone is {d['none']:.1f}%", sid)
        s = sub(s, ">63 MiB<", f">{d['mem']:.0f} MiB<", sid)
        s = sub(s, "peak memory in that run; forwarding alone peaked at 67 MiB", f"peak memory in that run; forwarding alone peaked at {d['memnone']:.0f} MiB", sid)
        s = sub(s, ">65 ms<", f">{d['startup']:.0f} ms<", sid)
        s = sub(s, "agent start to healthy, including key fetch and data-key registration",
                "container start to ready, including key fetch and data-key registration (median)", sid)
        s = sub(s, "End-to-end latency did not change: p50 208–306 ms in every configuration, set by batching at two hops.",
                f"Latency did not change: p99 {d['p99lo']:.0f}–{d['p99hi']:.0f} ms in every configuration, set by the batch processor’s timeout.", sid)
        s = re.sub(r"(Secure telemetry tokenization · \d\d) · [^<]*",
                   r"\1 · CPU-limited Linux container, December 2026 matrix; target EC2 instances are in the test plan", s)
        s = notes_of(s, f"KEY MESSAGE: At 1,000 logs/s on 2 vCPU the agent uses {d['adv']:.1f}% of total CPU; {d['none']:.1f} points of that is forwarding, which any collector pays.\n"
                        "- This replaces the October figure of 1.7%, which halved a 2,000 records/s measurement. Measured directly at 1,000 logs/s the forwarding floor is higher, because the agent pays per request as well as per record; the load generator sends 100 requests a second.\n"
                        f"- Tokenization itself adds {d['adv'] - d['none']:.1f} points. That is the part this project controls; the floor is the next thing to cut.\n"
                        f"- Memory {d['mem']:.0f} MiB peak, against {d['memnone']:.0f} MiB forwarding only. Startup about {d['startup']:.0f} ms to ready, including key fetch.\n"
                        "- Measured in a CPU-limited container; running the same matrix on target EC2 instance types is the first item in the test plan.")
    if sid == "ux":
        s = sub(s, "Nothing to notice: about 1.7% of a 2-vCPU instance, 63 MiB",
                f"About {d['adv']:.0f}% of a 2-vCPU instance at 1,000 logs/s, most of it forwarding; about {d['mem']:.0f} MiB", sid)
        s = sub(s, "<li>Secrets read [REDACTED:rule-id] and are never revealable</li>",
                "<li>Secrets read [REDACTED:rule-id] and are never revealable</li>\n<li>Order numbers, ARNs and test values stay readable</li>", sid)
        s = sub(s, "• Endpoint owner: low CPU, normal memory, ready in about 160 ms, and certificate rotation drops nothing.",
                f"• Endpoint owner: about {d['adv']:.0f}% of a 2-vCPU instance at 1,000 logs/s, most of it the cost of forwarding at all; normal memory; ready in about 160 ms; certificate rotation drops nothing.", sid)
        s = sub(s, "• SOC analyst: sees tokens, but still pivots, because the same card always has the same index.",
                "• SOC analyst: sees tokens, but still pivots, because the same card always has the same index. Look-alikes such as order numbers and ARN account IDs stay readable.", sid)
    if sid == "worstcase":
        s = sub(s, "One heavier case, and what the test plan confirms", "One heavier case, and where CPU stands against the budget", sid)
        s = sub(s, ">1.7–4.0%<", f">{d['adv']:.1f}%<", sid)
        s = sub(s, "Of total CPU on a 2-vCPU instance at 1,000 logs/s: 1.7% for a typical 1 KiB record, 4.0% for the heaviest 8 KiB case.",
                f"Of a 2-vCPU instance at 1,000 logs/s for a 1 KiB record, measured directly; {d['none']:.1f}% is forwarding. 8 KiB records come to about {d['e8']:.0f}% (estimate).", sid)
        s = sub(s, "Measured in the development environment, one run per case (about ±10%). The test plan repeats the matrix on target EC2 instance types.",
                "Measured in a CPU-limited container. The test plan repeats the matrix on target EC2 instance types.", sid)
        s = notes_of(s, "KEY MESSAGE: One case where the OpenTelemetry baseline is cheaper, and a CPU budget we sit right at for typical records.\n"
                        "- Short, PII-dense records (10 values in 256 bytes) cost about 18% more than the OpenTelemetry baseline, because every value needs its own encryption. It was the only case out of 45 in October.\n"
                        f"- CPU budget: 5% of total CPU at peak. Measured directly at 1,000 logs/s on 2 vCPU, a 1 KiB record with two PII values comes to {d['adv']:.1f}%, of which {d['none']:.1f} points is forwarding. 8 KiB records come to about {d['e8']:.0f}% by estimate.\n"
                        "- Two levers: fewer, larger requests from the log source (the per-request floor), and the 8 KiB scanning cost.\n"
                        "- One-liner: “We show you where we cost more. That’s why the rest of the numbers are credible.”")
    if sid == "scorecard":
        s = sub(s, "<td>1.7% of 2 vCPUs (3.4% of one core) at 1,000 logs/s</td><td style=",
                f"<td>{d['adv']:.1f}% of 2 vCPUs at 1,000 logs/s; forwarding alone {d['none']:.1f}%</td><td style=", sid)
        s = re.sub(r"<b>Within budget</b> · EC2 run in test plan", "<b>At the line</b> · cut per-request cost; EC2 run in test plan", s)
        row = re.search(r"<tr[^>]*><td>No loss on rotation, NFR-REL-01</td>.*?</tr>", s, flags=re.S).group(0)
        new = (row.replace("No loss on rotation, NFR-REL-01", "No false tokens on look-alikes")
                  .replace("<td>0 lost</td>", "<td>Look-alikes unchanged</td>")
                  .replace("<td>15,002 of 15,002</td>", f"<td>{d['kept']:,} of {d['kept']:,} in 99 matrix runs</td>"))
        s = s.replace(row, row + "\n" + new, 1)
        s = re.sub(r"(Secure telemetry tokenization · \d\d) · [^<]*", r"\1 · 45 October load runs and 99 December matrix runs, zero records lost; raw results in docs/results", s)
        s = notes_of(s, "KEY MESSAGE: Every security and correctness requirement is met, look-alikes are left alone, and CPU sits at the 5% line for typical records.\n"
                        "- Met outright: no leaks, exact reveal, latency, zero loss on rotation, and no false tokens on the seven look-alike kinds.\n"
                        f"- Agent CPU: {d['adv']:.1f}% of a 2-vCPU instance at 1,000 logs/s, measured directly, against 5%. {d['none']:.1f} points of it is forwarding; the work is to cut that per-request floor and confirm on target EC2 instances.\n"
                        "- Gateway throughput extrapolates to about 88,000 records/s per core, against a 50,000 target. The load test is in the plan.\n"
                        "- No keys on disk is met by design for production builds; provisioning the key store is in the plan.")
    if sid == "next":
        s = sub(s, "Load matrix on target EC2 instance types at peak rates, reading files; identity-agent steady state",
                "Matrix on target EC2 instance types at peak rates, reading files; cut the per-request floor and the 8 KiB cost to fit 5%", sid)
        s = sub(s, "• First priority: the load matrix on target EC2 instance types at peak rates, including identity-agent at steady state.",
                "• First priority: the matrix on target EC2 instance types at peak rates, reading files rather than OTLP requests, which tests the per-request floor directly. Then the 8 KiB scanning cost.", sid)
    if sid == "close":
        s = sub(s, ">Secure<", ">Secure and accurate<", sid)
        s = sub(s, "0 leaks; the agent cannot reveal; every hop is certificate-bound",
                "0 leaks; look-alike numbers left alone; the agent cannot reveal", sid)
        s = sub(s, "Inside the 5% CPU budget, about 63 MiB, no added latency",
                f"At the 5% CPU line at 1,000 logs/s, mostly forwarding; about {d['mem']:.0f} MiB; no added latency", sid)
        s = sub(s, "• Recap in three words: secure, light, reliable.",
                "• Recap: secure and accurate, light, reliable.", sid)
        s = sub(s, "• “When will we have EC2 numbers?” It’s the first item in the test plan.",
                "• “When will we have EC2 numbers?” It’s the first item in the test plan.\n"
                "• “Why did the CPU number go up since October?” October halved a 2,000 records/s measurement; December measured 1,000 logs/s directly, and the per-request part of the cost does not halve.\n"
                "• “Do the false-positive checks slow things down?” Median −1% against the same rules without them; −15% to +14% across cells.\n"
                "• “Can teams add their own suppressions?” Yes, in the composer schema; unsupported fields are rejected when the pack loads.", sid)
    return s


# ----------------------------------------------------------------------------- assemble
def main():
    perf, expath, root = sys.argv[1], sys.argv[2], sys.argv[3]
    lines = open(expath).read().splitlines()
    ex = {lines[i].rstrip(":"): lines[i + 1] for i in range(0, len(lines) - 1, 2)}
    runs, by = pd.load(perf)
    cells = []
    for r in runs:
        if r["_cell"] not in cells:
            cells.append(r["_cell"])
    import statistics
    pd.DURATION_NOTE = f"{statistics.median(r['DurationS'] for r in runs):.0f} s per configuration, 2026-12-21"
    pre, post, _ = pd.build_summary(runs, by, cells, perf)
    P = dict(pre + post)
    d2 = {c: by[(c, 2, 1000, 1024, 2, 2)] for c in pd.CONFIGS}
    c8 = (1, 2000, 8192, 2, 2)
    tok = [r for r in runs if r["Config"] != "none"]
    d = {"adv": d2["advanced"]["AgentCPUPctOfLimit"], "none": d2["none"]["AgentCPUPctOfLimit"],
         "mem": d2["advanced"]["MemPeakMiB"], "memnone": d2["none"]["MemPeakMiB"],
         "startup": statistics.median(r["StartupReadyMs"] for r in tok),
         "p99lo": min(r["LatencyP99ms"] for r in runs), "p99hi": max(r["LatencyP99ms"] for r in runs),
         "e8": d2["none"]["AgentCPUPctOfLimit"] + pd.budget_pct(pd.us(by, "advanced", c8) - pd.us(by, "none", c8)),
         "kept": sum(r["DecoysIntact"] for r in runs if r["Config"] == "advanced")}

    def cellslide(c, sid):
        i = cells.index(c) + 1
        rs = {cfg: by[(cfg,) + c] for cfg in pd.CONFIGS}
        return lambda n: pd.iteration_slide(sid, n, i, c, rs, perf).replace(f"Iteration {i:02d} ·", f"Test cell {i:02d} of {len(cells)} ·").replace("<h2>Advanced:", "<h2>Ours:")

    order = [
        ("cover", "old"), ("problem", "old"), ("baseline", "old"), ("results", "old"),
        ("iterations", "old"), ("iterations2", iterations2), ("engine", "old"), ("learnings", "old"),
        ("architecture", "old"), ("flow", flow), ("example", lambda n: example(n, ex)), ("token", "old"), ("keys", keys),
        ("decisions", "old"), ("costpath", "old"),
        ("fpproblem", fpproblem), ("fpstage", fpstage), ("fpschema", fpschema), ("fparn", lambda n: fparn(n, ex)), ("sweepB", P["sweepB"]),
        ("method", P["method"]), ("outcome", P["outcome"]), ("sweepA", P["sweepA"]), ("sweepC", P["sweepC"]), ("budget", P["budget"]),
        ("cell1k", cellslide((1, 2000, 1024, 2, 2), "cell1k")), ("cell20k", cellslide((1, 20000, 1024, 2, 2), "cell20k")),
        ("learnings2", P["learnings"]),
        ("endpoint", "old"), ("cpu", "old"), ("memory", "old"), ("ux", "old"), ("worstcase", "old"),
        ("scorecard", "old"), ("next", "old"), ("close", "old"),
    ]
    num = {sid: i + 1 for i, (sid, _) in enumerate(order)}
    out = os.path.join(root, "project")
    if os.path.isdir(os.path.join(out, "slides")):
        shutil.rmtree(os.path.join(out, "slides"))
    os.makedirs(os.path.join(out, "slides"))
    for sid, src in order:
        n = num[sid]
        if src == "old":
            s = edit_old(sid, old(sid), num, d)
            s = re.sub(r"Secure telemetry tokenization · \d\d", f"{TITLE} · {n:02d}", s)
        else:
            s = src(n)
            s = re.sub(r'<section id="([^"]+)" class="', r'<section id="\1" class="r ', s, count=1)
            s = re.sub(r'<section id="[^"]+"', f'<section id="{sid}"', s, count=1)
            s = s.replace("<h3>Advanced tokenization</h3>", "<h3>Ours: advanced tokenization</h3>")
        open(os.path.join(out, "slides", sid + ".html"), "w").write(s)
    css = open(os.path.join(ROOT, "scripts", "perf-deck.css")).read()
    scoped = []
    for line in css.splitlines():
        sel, _, rest = line.partition("{")
        if not rest:
            continue
        parts = [p.strip() for p in sel.split(",")]
        parts = [("section.r" + p[len("section"):]) if p.startswith("section") else ".r " + p for p in parts]
        scoped.append(", ".join(parts) + " {" + rest)
    scoped.append(open(os.path.join(ROOT, "scripts", "build-deck-v2.css")).read())
    open(os.path.join(out, "deck.css"), "w").write("\n".join(scoped) + "\n")
    olddeck = json.load(open(os.path.join(OLD, "deck.json")))
    deck = {"v": 5, "createdOnFiles": {"v": 1, "at": pd.NOW}, "lists": "css", "format": {"v": 1, "shared": ["project/deck.css"]},
            "title": "Secure Telemetry Tokenization · December 2026", "order": [sid for sid, _ in order], "cover": "cover",
            "sections": {
                "s1": {"description": "Why we tokenize at the endpoint, and what the solution delivers", "start": "cover"},
                "s2": {"description": "Nine iterations and what each one taught us", "start": "iterations"},
                "s3": {"description": "The architecture and how tokenization works, step by step", "start": "architecture"},
                "s4": {"description": "How false positives are handled", "start": "fpproblem"},
                "s5": {"description": "December performance matrix: CPU, memory and throughput", "start": "method"},
                "s6": {"description": "What it costs the endpoint, scorecard and next steps", "start": "endpoint"}},
            "faces": olddeck["faces"], "designSystems": []}
    json.dump(deck, open(os.path.join(out, "deck.json"), "w"), ensure_ascii=False)
    print(f"{len(order)} slides -> {out}")


if __name__ == "__main__":
    main()
