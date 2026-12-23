#!/usr/bin/env python3
"""Build the December 2026 update of the Secure Telemetry Tokenization deck.

    scripts/build-deck-v2.py <perf dir> <example.txt> <out root>

Starts from the October deck (docs/presentation/source/project), corrects the slides the
December performance matrix supersedes, and adds slides on the tokenization flow, false-positive
handling and the matrix results. Matrix slides come from scripts/perf-deck.py, so every number is
read from the run data. <example.txt> is the real output of one record through the basic and
advanced packs (input / basic / advanced lines).
Run build-deck-demo.py afterwards: this script writes the deck without the lakehouse demo appendix.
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
pd.DATE = "2026-12-22"
FP = {"med": 0.0, "lo": 0.0, "hi": 0.0}  # advanced vs basic CPU per cell, set in main()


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


def keyflow(n):
    def flow(num, text, when, left=False):
        return (f'<div class="fl"><p class="fn">{num} {E(text)}</p>'
                f'<div class="ln{" l" if left else ""}"></div><p class="fw">{E(when)}</p></div>')
    body = ('<p class="eyebrow">How tokenization works · key flows</p>'
            '<h2>Data keys travel one way: the agent seals, only the detokenization service opens</h2>'
            '<div class="kf">'
            '<div class="zone"><h3>Endpoint agent</h3>'
            '<p class="small">Creates its own data key per class (AES-256, memory only) and seals it with ML-KEM-1024 + P-384.</p>'
            '<p class="small"><b>Holds:</b> the class’s public key, the index key, its own data keys. No AWS credentials.</p>'
            '<p class="small"><b>Cannot:</b> open any token, its own included.</p></div>'
            '<div class="flows">'
            + flow("①", "Public key and index key for the class", "At start and at each rotation", left=True)
            + flow("②", "Data key, sealed to that public key", "Registered before its first token")
            + '</div>'
            '<div class="zone svc"><h3>Detokenization service</h3>'
            '<p class="small">Opens a sealed key only through <b>AWS KMS</b>, which holds both private halves; they never leave it.</p>'
            '<p class="small"><b>Holds:</b> the registry of sealed data keys and the audit log. No private key on disk.</p>'
            '<p class="small"><b>Only place</b> a data key is ever opened.</p></div>'
            '</div>'
            '<div class="fprow">'
            '<div class="fpbox"><h3>③ Telemetry</h3><p class="small">Tokens and masks only. Each token names the data key that made it.</p></div>'
            '<p class="arrow">→</p>'
            '<div class="fpbox"><h3>Gateway and destinations</h3><p class="small">SIEM and log stores hold tokens. No key of any kind.</p></div>'
            '<p class="arrow">→</p>'
            f'<div class="fpbox dk"><h3>④ Reveal, on request</h3><p class="small">An analyst sends one token to the service: slide {n + 3}.</p></div>'
            '</div>'
            '<p class="callout"><b>The agent never retrieves a data key; it creates one.</b> Only the sealed copy travels. It is opened only through KMS, by the detokenization service, for an authorized reveal. '
            'Laptops and EC2 work the same: agents never call KMS.</p>')
    notes = ("KEY MESSAGE: Keys move in one direction. The agent can seal values but can never open them; only the detokenization service can.\n"
             "- ① At start, and again at each rotation, the agent asks the service for each class’s public key and the index key. That is the only key the agent ever retrieves, and it is public.\n"
             "- ② The agent creates a random data key in memory, seals it to the class’s public key with HPKE (hybrid ML-KEM-1024 + P-384), and registers the sealed copy before it makes its first token. The service checks that it opens and that the sending agent is the one named on it.\n"
             "- The private halves are AWS KMS keys. Agents never call KMS and hold no AWS credentials, which is why the same design works on laptops and workstations as on EC2.\n"
             "- ③ Telemetry carries tokens only. Each token carries the ID of the data key that made it, which is how the service finds the key later.\n"
             "- ④ Reveal is the only time a data key is opened; the next slides cover rotation, then reveal.\n"
             "- Cost, measured in the development environment in October: 0.90 ms to fetch a class’s keys, 0.84 ms to register a data key. About 30 registrations per agent a day, about 8 KB of registry.\n"
             "IF ASKED, why is the index key on the agent? It makes equal values produce equal tokens across the fleet, so analysts can correlate without revealing. The trade-off: someone who has taken over an agent could test guessed values against tokens. Per-tenant index keys bound that to one tenant.\n"
             "IF ASKED, why not a symmetric KMS key and GenerateDataKey? Then the plain data key would travel from KMS through the service to every agent, and ‘the agent cannot reveal’ would rest on IAM policy. With a public key on the agent, the plain data key never leaves it and the agent cannot reveal by construction.")
    return sec("keyflow", body, notes, n, "internal/tokencrypto, services/detokenizer; timings: technical specification §12")


def crypto(n):
    rows = [
        ("PII inside tokens", "AES-256-GCM, new data key every 4 h", "Agent memory only", "Yes"),
        ("Index for equal values", "HMAC-SHA256", "Agent memory; KMS ciphertext at rest", "Yes"),
        ("Sealing data keys", "HPKE, hybrid ML-KEM-1024 + P-384", "Both private halves in AWS KMS", "Yes"),
        ("Links to the detokenization service", "TLS 1.3, SecP384r1MLKEM1024 only", "Session only", "Yes"),
        ("Agent to gateway (OTLP)", "TLS 1.3, X25519MLKEM768", "Session only; tokens only", "Yes; below P-384 *"),
    ]
    trs = "".join(f'<tr><td><b>{E(a)}</b></td><td>{E(b)}</td><td>{E(c)}</td><td>{E(d)}</td></tr>' for a, b, c, d in rows)
    body = ('<p class="eyebrow">How tokenization works · cryptography</p>'
            '<h2>Everything that protects stored data is quantum-safe, and no private key leaves KMS</h2>'
            '<table class="st"><tr><th width="24%">Protects</th><th width="28%">Algorithm</th><th width="28%">Where the secret lives</th><th width="20%">Quantum-safe</th></tr>'
            f'{trs}</table>'
            '<div class="cards">'
            '<div class="card"><h3>Harvest now, decrypt later</h3><p class="small">Sealed keys are kept for years; a copied registry must stay closed.</p></div>'
            '<div class="card"><h3>Data key never travels</h3><p class="small">Sealed on the agent; agents need no AWS credentials.</p></div>'
            '<div class="card"><h3>AWS check in test plan</h3><p class="small">Unwrap tested on an in-memory KMS; the emulator lacks ML-KEM.</p></div>'
            '</div>'
            '<p class="small">* The upstream collector’s TLS settings offer no P-384 hybrid yet; this link carries no PII and no keys.</p>')
    notes = ("KEY MESSAGE: Values are encrypted with AES-256, data keys are sealed with a hybrid post-quantum scheme, and the private keys live only in AWS KMS.\n"
             "- AES-256 keeps about 128-bit strength against a quantum computer and is the NSA CNSA 2.0 bulk cipher. There is no AES-512; 256 is the largest key size.\n"
             "- The quantum risk is the key that seals data keys. X25519 and RSA would fall to a quantum computer; ML-KEM-1024 is NIST’s post-quantum standard (FIPS 203), paired with P-384 so the seal holds if either half holds.\n"
             "- Both private halves are KMS keys: unwrapping calls KMS Decapsulate and DeriveSharedSecret. Only the detokenization service’s role may call them.\n"
             "- Cost: a sealed data key is 1.7 KB instead of 80 bytes; sealing takes 0.33 ms once per class every 4 hours, so the record path does not change.\n"
             "- Old keys sealed with X25519 still open, so the switch needs no migration.\n"
             "IF ASKED, is the hybrid standard final? It comes from an IETF draft (draft-ietf-hpke-pq), so its wire format may change. Every registry entry records its algorithm, so a change is a version rotation.")
    return sec("crypto", body, notes, n, "internal/tokencrypto, internal/kmskeys, services/detokenizer/tlsconf.go")


def keyrotate(n):
    body = ('<p class="eyebrow">How tokenization works · rotation</p>'
            '<h2>Keys rotate every 4 hours off the record path, and an outage is absorbed for 24 hours</h2>'
            '<div class="tl">'
            '<div class="tb start"><p class="tt">Agent starts</p><p class="small">Registers one data key per class. If any class has no keys, the agent does not start.</p></div>'
            '<div class="tb"><p class="tt">Key 1 in use · 4 h</p><p class="small">5 minutes before it ends, key 2 is created and registered in the background.</p></div>'
            '<div class="tb"><p class="tt">Key 2 in use · 4 h</p><p class="small">The switch is instant: key 2 is already registered.</p></div>'
            '<div class="tb"><p class="tt">Key 3 …</p><p class="small">About 6 keys per class a day. A restart always starts a new key.</p></div>'
            '</div>'
            '<div class="tl">'
            '<div class="tb warn"><p class="tt">Service unreachable at rotation</p><p class="small">The current key, already registered, stays in use. Retries back off from 1 second to 1 minute, with a warning per class.</p></div>'
            '<div class="tb warn"><p class="tt">Service back</p><p class="small">The next key registers and rotation resumes. Nothing is lost and every token is revealable.</p></div>'
            '<div class="tb stop"><p class="tt">Still down after 24 h</p><p class="small">That class is masked, never sent in cleartext. Counted in processor_tokenize_failures.</p></div>'
            '</div>'
            '<div class="cards">'
            '<div class="card"><h3>Outage, tested</h3><p class="small">Service stopped for 130 s across a rotation, with 1-minute keys: 12,002 of 12,002 records arrived, 0 masked, every token’s key in the registry.</p></div>'
            '<div class="card"><h3>Rotation under load, tested</h3><p class="small">15,002 of 15,002 records across a certificate and key rotation. A leaked data key exposes one agent, one class, one 4-hour window.</p></div>'
            '<div class="card"><h3>Master keys: by version</h3><p class="small">A new version is a new pair of KMS keys; agents switch at their next data-key rotation. Old versions stay until their tokens’ retention ends.</p></div>'
            '</div>')
    notes = ("KEY MESSAGE: Rotation never waits on the network, and a key-service outage costs nothing for a day; after that the agent masks rather than leaks.\n"
             "- The rule that makes this safe: no token is ever made with a key the service has not accepted. The first key per class is registered at start; each next key is registered 5 minutes before it is needed.\n"
             "- If registration fails, the agent keeps using the current key, which is already registered, so every token stays revealable. Default limit 24 hours (max_key_age), configurable.\n"
             "- Past the limit, values of that class are masked with the rule ID: readable as ‘there was an SSN here’, but not revealable.\n"
             "- Both tests ran live in the development environment against the real identity services (make live-keyoutage, make live-rotation).\n"
             "- Master keys (the KMS key pairs that seal data keys) rotate by version, not automatically: KMS does not rotate asymmetric keys. Every token carries its version, so old and new coexist. Rotating never re-encrypts data: the data keys are what encrypt values.\n"
             "- Deleting an old version’s KMS keys when its retention ends makes those tokens permanently unrevealable: crypto-shredding as a retention control.\n"
             "IF ASKED, can we retire a version early? Yes: re-seal its registry entries to the new version; tokens and stored telemetry stay as they are. Running a master-key rotation end to end is part of the larger test plan.")
    return sec("keyrotate", body, notes, n, "internal/tokencrypto/sealer.go; tests: technical specification §13")


def reveal(n):
    steps = [
        ("1", "Analyst asks", "One token and a case ID, with the analyst’s own workload identity."),
        ("2", "Who is asking", "Identity verified; the analyst must hold the reveal role in their own tenant."),
        ("3", "Rate limit", "30 reveals a minute per analyst by default."),
        ("4", "Class allowed?", "Checked against the class in the token, before any decryption."),
        ("5", "Find the data key", "The token names its data key; looked up in the caller’s tenant only."),
        ("6", "Open the data key", "AWS KMS does both halves (ML-KEM-1024, P-384); private keys never leave it. Then cached."),
        ("7", "Decrypt", "AES-GCM over the header too: a tampered or moved token fails here."),
    ]
    tiles = "".join(f'<div class="step"><h3><span class="sn">{a}</span> {E(b)}</h3><p class="small">{E(c)}</p></div>' for a, b, c in steps)
    tiles += ('<div class="step last"><h3><span class="sn">→</span> Value and audit record</h3>'
              '<p class="small">Who, case, class, key, producing agent, token hash. Never the value.</p></div>')
    body = ('<p class="eyebrow">How tokenization works · detokenization</p>'
            '<h2>A reveal is one audited request, and the data key is opened only inside the service</h2>'
            f'<div class="steps cmp">{tiles}</div>'
            '<p class="callout"><b>Measured in October, before KMS:</b> 3,000 of 3,000 tokens revealed exactly; 19.8 ms end to end for an analyst’s first reveal, 0.83 ms after that. With KMS, the first reveal per data key adds two KMS calls. '
            'Every attempt is audited, including refusals; a token from another tenant is simply unknown.</p>')
    notes = ("KEY MESSAGE: Detokenization is a deliberate, per-value, audited act. Nothing in the telemetry path can do it.\n"
             "- Steps 2–4 refuse before any cryptography: wrong identity, no role, over the rate limit, or not allowed this class.\n"
             "- Step 5 is the data-key retrieval: the token carries its data-key ID, and the service finds the sealed key that agent registered.\n"
             "- Step 6 opens it through AWS KMS: Decapsulate for the ML-KEM-1024 half and DeriveSharedSecret for the P-384 half. The private keys never leave KMS, and only the detokenization service’s role may call these. The opened key stays in memory for later reveals. Measured end to end in October, before the keys moved to KMS: 19.8 ms for an analyst’s first reveal, including connection setup, and 0.83 ms after that. With KMS, the first reveal under each data key adds two KMS calls; that is measured in AWS as part of the larger test plan.\n"
             "- Step 7: the header (class, key version, index, data-key ID) is authenticated, so a token edited or pasted under another key fails.\n"
             "- The audit record has the token’s SHA-256, not the token or the value, so the audit log is not a second copy of the PII.\n"
             "IF ASKED, can a SIEM search without revealing? Yes: equal values have equal indexes, so pivots and joins work on tokens.")
    return sec("reveal", body, notes, n, "services/detokenizer; timings: technical specification §12")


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
            f'<div class="card"><h3>Clean text pays nothing</h3><p class="small">The checks run only where a rule already matched. Across the matrix, CPU with them is a median {FP["med"]:+.0f}% against the same rules without; cells range from {FP["lo"]:+.0f}% to {FP["hi"]:+.0f}%.</p></div>'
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
        s = sub(s, "Tokenizing costs the endpoint less than OpenTelemetry’s default redaction", f"Tokenizing adds {d['adv'] - d['none']:.1f} points to what forwarding already costs", sid)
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
    if sid == "architecture":
        s = sub(s, "Reveal private key, data-key registry, audit log", "Reveal keys in AWS KMS (ML-KEM-1024 + P-384), data-key registry, audit log", sid)
    if sid == "scorecard":
        s = sub(s, "<td>No keys on disk, NFR-SEC-01</td><td>None</td><td>By design outside dev builds</td><td style=\"color:#6B57A8\"><b>Key store in test plan</b></td>",
                "<td>No keys on disk, NFR-SEC-01</td><td>None</td><td>Reveal keys in AWS KMS; agents memory only</td><td style=\"color:#6B57A8\"><b>Built</b> · AWS check in test plan</td>", sid)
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
                        "- No keys on disk: the reveal private keys are now AWS KMS keys and index keys are stored only as KMS ciphertext; agents hold keys in memory only. The unwrap is tested against an in-memory KMS; confirming it in AWS is in the test plan. The October version of this row said ‘met by design’; that overstated it, because the service loaded private keys from files.")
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
                f"• “Do the false-positive checks slow things down?” Median {FP['med']:+.0f}% against the same rules without them; {FP['lo']:+.0f}% to {FP['hi']:+.0f}% across cells.\n"
                "• “Can teams add their own suppressions?” Yes, in the composer schema; unsupported fields are rejected when the pack loads.", sid)
    return s


# ----------------------------------------------------------------------------- assemble
def inproc_startup(perf):
    """Median in-process startup (collector 'Starting' to 'Everything is ready', from agent logs) per config."""
    from datetime import datetime
    out = {}
    for r in os.listdir(os.path.join(perf, "runs")):
        f = os.path.join(perf, "runs", r, "agent.log")
        if not os.path.exists(f):
            continue
        st = en = None
        for line in open(f):
            if st is None and "Starting otelcol" in line:
                st = line[:23]
            if "Everything is ready" in line:
                en = line[:23]
                break
        if st and en:
            t = lambda x: datetime.strptime(x, "%Y-%m-%dT%H:%M:%S.%f")
            out.setdefault(r.split("-")[0], []).append((t(en) - t(st)).total_seconds() * 1000)
    import statistics
    return {k: statistics.median(v) for k, v in out.items()}


def pqperf(n, cmp, sb, sa, before, after):
    bc = cmp["by_config"]
    cpu = {c: bc[c]["metrics"]["AgentCPUusPerRecord"] for c in bc}
    mem = {c: bc[c]["metrics"]["MemPeakMiB"] for c in bc}
    noise = max(abs(cpu["none"]["min"]), abs(cpu["none"]["max"]))
    # The headline claims no measurable change: hold it to the data.
    assert all(abs(cpu[c]["median"]) <= noise for c in ("basic", "advanced")), cpu
    def cell(m):
        return f'{m["median"]:+.1f}%<br><span class="rng">{m["min"]:+.0f} to {m["max"]:+.0f}</span>'
    k = ("advanced", 2, 1000, 1024, 2, 2)
    kn = ("none", 2, 1000, 1024, 2, 2)
    rows = (f'<tr><td><b>CPU per record</b></td><td>{cell(cpu["none"])}</td><td>{cell(cpu["basic"])}</td><td>{cell(cpu["advanced"])}</td></tr>'
            f'<tr><td><b>Peak memory</b></td><td>{cell(mem["none"])}</td><td>{cell(mem["basic"])}</td><td>{cell(mem["advanced"])}</td></tr>'
            f'<tr><td><b>Startup, in process (median)</b></td><td>{sb["none"]:.0f} → {sa["none"]:.0f} ms</td><td>{sb["basic"]:.0f} → {sa["basic"]:.0f} ms</td><td>{sb["advanced"]:.0f} → {sa["advanced"]:.0f} ms</td></tr>')
    body = ('<p class="eyebrow">Results · post-quantum switch</p>'
            '<h2>The post-quantum switch did not change the cost per record</h2>'
            f'<p class="small">Same {cmp["cells"]} cells, same messages and rules, before and after; change per run, median and range. No tokenization is the control: its code did not change, so its spread is the run-to-run noise.</p>'
            '<table class="st pq"><tr><th width="31%"></th><th width="23%">No tokenization (control)</th><th width="23%">Basic</th><th width="23%">Ours</th></tr>'
            f'{rows}</table>'
            '<div class="cards">'
            f'<div class="card"><h3>Within the noise</h3><p class="small">Ours moved {cpu["advanced"]["median"]:+.1f}% per record; the unchanged control moved {cpu["none"]["median"]:+.1f}%, ranging ±{noise:.0f}%.</p></div>'
            f'<div class="card"><h3>Cost is at start and rotation</h3><p class="small">Sealing 5 classes’ keys: 0.45 → 3.2 ms on one core. In-process startup rose about {sa["advanced"] - sb["advanced"]:.0f} ms.</p></div>'
            f'<div class="card"><h3>Still 0 lost, 0 leaked</h3><p class="small">{cmp["runs"]} runs after the switch; every look-alike left intact by ours.</p></div>'
            '</div>')
    notes = ("KEY MESSAGE: Sealing data keys with ML-KEM-1024 + P-384 costs milliseconds at start and rotation, and nothing measurable per record.\n"
             f"- We re-ran the full matrix ({cmp['runs']} runs) after the switch: same plan, messages, rules, durations and harness as {before}.\n"
             f"- The control (no tokenization) runs code the switch does not touch; it moved {cpu['none']['median']:+.1f}% at the median and between {cpu['none']['min']:+.0f}% and {cpu['none']['max']:+.0f}% per cell. That is the host’s run-to-run noise. Basic and ours moved {cpu['basic']['median']:+.1f}% and {cpu['advanced']['median']:+.1f}%, inside it.\n"
             f"- At the budget cell (2 vCPU, 1,000 logs/s, 1 KiB, 2 PII) ours measured {after[k]['AgentCPUPctOfLimit']:.2f}% after and {before_r(before, k):.2f}% before; the control measured {after[kn]['AgentCPUPctOfLimit']:.2f}% and {before_r(before, kn):.2f}%. Differences of a third of a point either way are noise.\n"
             "- Startup is where the cost shows: sealing one data key per class with the hybrid takes about 0.6 ms instead of 0.1 ms, and the registry entry is 2.4 KB instead of 276 bytes.\n"
             "IF ASKED, why not lower? The record path never touches the post-quantum part: values are still AES-256-GCM under a data key that changes every 4 hours.")
    return sec("pqperf", body, notes, n, f"scripts/perf-compare.py; before {before}, after {pd.DATE}")


BEFORE = {}


def before_r(_, k):
    return BEFORE[k]["AgentCPUPctOfLimit"]


def main():
    perf, expath, root = sys.argv[1], sys.argv[2], sys.argv[3]
    before = sys.argv[4] if len(sys.argv) > 4 else None  # earlier matrix run, for the post-quantum comparison slide
    lines = open(expath).read().splitlines()
    ex = {lines[i].rstrip(":"): lines[i + 1] for i in range(0, len(lines) - 1, 2)}
    runs, by = pd.load(perf)
    cells = []
    for r in runs:
        if r["_cell"] not in cells:
            cells.append(r["_cell"])
    import statistics
    pd.DURATION_NOTE = f"{statistics.median(r['DurationS'] for r in runs):.0f} s per configuration, {pd.DATE}"
    rel = [by[("advanced",) + c]["AgentCPUusPerRecord"] / by[("basic",) + c]["AgentCPUusPerRecord"] * 100 - 100 for c in cells]
    FP.update(med=statistics.median(rel), lo=min(rel), hi=max(rel))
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

    pq = []
    if before:
        cs = importlib.util.spec_from_file_location("perfcompare", os.path.join(ROOT, "scripts", "perf-compare.py"))
        pc = importlib.util.module_from_spec(cs)
        cs.loader.exec_module(pc)
        bres, ares = pc.load(before), pc.load(perf)
        BEFORE.update(bres)
        cmp = pc.compare(bres, ares)
        label = "the December 21 run" if "2026-12-21" in before else os.path.basename(before.rstrip("/"))
        sb, sa = inproc_startup(before), inproc_startup(perf)
        pq = [("pqperf", lambda n: pqperf(n, cmp, sb, sa, label, ares))]
    order = [
        ("cover", "old"), ("problem", "old"), ("baseline", "old"), ("results", "old"),
        ("iterations", "old"), ("iterations2", iterations2), ("engine", "old"), ("learnings", "old"),
        ("architecture", "old"), ("flow", flow), ("example", lambda n: example(n, ex)), ("token", "old"), ("keyflow", keyflow), ("crypto", crypto), ("keyrotate", keyrotate), ("reveal", reveal),
        ("decisions", "old"), ("costpath", "old"),
        ("fpproblem", fpproblem), ("fpstage", fpstage), ("fpschema", fpschema), ("fparn", lambda n: fparn(n, ex)), ("sweepB", P["sweepB"]),
        ("method", P["method"]), ("outcome", P["outcome"]), ("sweepA", P["sweepA"]), ("sweepC", P["sweepC"]), ("budget", P["budget"]),
    ] + pq + [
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
