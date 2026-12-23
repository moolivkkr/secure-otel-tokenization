#!/usr/bin/env python3
"""Rebuild the appendix "lakehouse demo" of the deck: the data, the live run-through with links, and the metrics.

    scripts/build-deck-demo.py [deck project dir]     needs PyYAML (/usr/bin/python3 on the Mac has it)

Replaces the appendix slides in docs/presentation/source; the other slides are edited there by hand. Numbers come from lakehouse/demo/results, the tables from
lakehouse/datasets. The links hold no access token: `demo.sh present` signs the browser in, and then they work.
"""
import glob
import html
import json
import os
import re
import statistics
import sys

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
DEMO = os.path.join(ROOT, "lakehouse", "demo")
OUT = sys.argv[1] if len(sys.argv) > 1 else os.path.join(ROOT, "docs", "presentation", "source", "project")
DAY = "2026-12-23"
PORT = {"endpoint": 18810, "payments": 18812}
E = html.escape
MARK = "/* lakehouse demo appendix */"


def results(suffix=""):
    with open(os.path.join(DEMO, "results", f"{DAY}{suffix}.jsonl"), encoding="utf-8") as f:
        return [json.loads(line) for line in f if line.strip()]


def book(tenant, cell=""):
    return f"http://localhost:{PORT[tenant]}/lab/tree/{tenant}.ipynb" + (f"#cell-id=q{cell}" if cell else "")


def spark_ui(tenant):
    return f"http://localhost:{PORT[tenant] + 1}/SQL/"


def a(url, text):
    return f'<a href="{url}">{E(text)}</a>'


def table(head, rows, right=(), cls="st s7", widths=()):
    def tag(i):
        return ' class="r"' if i in right else ""
    w = [f' style="width:{x}"' if x else "" for x in widths] or [""] * len(head)
    out = "<tr>" + "".join(f"<th{tag(i)}{w[i]}>{h}</th>" for i, h in enumerate(head)) + "</tr>"
    return f'<table class="{cls}">{out}' + "".join("<tr>" + "".join(f"<td{tag(i)}>{c}</td>" for i, c in enumerate(r)) + "</tr>" for r in rows) + "</table>"


def slide(sid, eyebrow, title, body, src, notes):
    return lambda n: (f'<section id="{sid}" class="r" data-transition="fade">\n<p class="eyebrow">Appendix · {E(eyebrow)}</p><h2>{E(title)}</h2>{body}\n'
                      f'<p class="footer">Secure telemetry tokenization · {n:02d} · {E(src)}</p>\n<aside>{E(notes)}</aside>\n</section>\n')


def median(rows, key):
    return statistics.median(r[key] for r in rows)


def pick(found, **want):
    found = [r for r in found if all(r.get(k) == v for k, v in want.items())]
    if not found:
        sys.exit(f"no result for {want}")
    return found


# ---------------------------------------------------------------- the data

WHAT = {
    "authentication": "Logons, logoffs, sudo", "process_activity": "Process starts and exits", "network_activity": "Connections and listeners",
    "account_change": "Accounts created, changed, added to groups", "user_directory": "Active Directory: SID to account lookup",
    "unmapped_events": "Records that fit no table, kept with the reason",
    "payment_events": "Authorizations, captures, refunds, voids", "chargebacks": "Steps of each card dispute", "payouts": "Bank transfers to merchants and sellers",
}


def data_table(tenant, dataset, load):
    with open(os.path.join(ROOT, "lakehouse", "datasets", dataset + ".yaml"), encoding="utf-8") as f:
        spec = yaml.safe_load(f)["tables"]
    rows, total, size = [], 0, 0
    for s in sorted(pick(load, tenant=tenant, test="storage"), key=lambda s: (s["table"] == "unmapped_events", -s["rows"])):
        cols = spec.get(s["table"], {}).get("columns")
        rows.append([f"<b>{s['table']}</b>", WHAT[s["table"]], f"{s['rows']:,}", len(cols) if cols else "–", sum("class" in c for c in cols) if cols else "–", f"{s['mb']:,.0f} MB"])
        total, size = total + s["rows"], size + s["mb"]
    return table(["Table", "One row is", "Rows", "Fields", "Tokenized fields", "Size"], rows, right=(2, 3, 4, 5), widths=("20%", "35%", "13%", "9%", "13%", "10%")), total, size


# ---------------------------------------------------------------- the run-through

SAY = {
    "endpoint": {
        "01": "One address fails on 41 accounts, 92 times. Grouped on tokens",
        "02": "It got in once, as tara.nguyen",
        "03": "Name, email and SID stay tokens for tier 1",
        "04": "The same SQL, another person: now readable",
        "05": "18 events from 4 tables and 4 log formats, by one index",
        "06": "Two machines reached the attacker’s server",
        "07": "The event holds only a SID; a join gives the account",
        "08": "What a copy of the bucket shows: tokens",
    },
    "payments": {
        "01": "One device tries 40 cards. Counted without a card number",
        "02": "12 purchases; card and last four stay tokens",
        "03": "The same SQL, another person: now with card numbers",
        "04": "Five cardholders, 12 disputes, joined on the card index",
        "05": "One bank account, paid under three names",
        "06": "About 90% of the money has already left, in each currency",
        "07": "The last four digits have no index: they link nothing",
    },
}
ASK = {
    "endpoint": {"01": "Who fails on many accounts?", "02": "Did it get in?", "03": "Who is that? (tier 1)", "04": "Who is that? (analyst)", "05": "What happened that night?",
                 "06": "Which other machines?", "07": "Who became administrator?", "08": "What is stored in S3?"},
    "payments": {"01": "Which devices try many cards?", "02": "What did it buy? (fraud)", "03": "What did it buy? (investigator)", "04": "Whose cards were they?", "05": "Which accounts have many names?",
                 "06": "How much has left?", "07": "What is stored in S3?"},
}
ROLE = {"tina": "tina, SOC tier 1", "alice": "alice, cyber analyst", "frank": "frank, fraud analyst", "pam": "pam, investigator"}


def story(tenant, stories):
    names = [os.path.basename(p)[:-4] for p in sorted(glob.glob(os.path.join(DEMO, "queries", tenant, "*.sql")))]
    if [n[:2] for n in names] != list(SAY[tenant]):
        sys.exit(f"{tenant}: the slide and the queries differ")
    rows = []
    for n in names:
        r = pick(stories, tenant=tenant, query=n)[0]
        with open(os.path.join(DEMO, "queries", tenant, n + ".sql"), encoding="utf-8") as f:
            if f"-- user: {r['user']}\n" not in f.read():
                sys.exit(f"{n}: another user than measured")
        rows.append([f"<b>{a(book(tenant, n[:2]), n[:2] + ' ' + ASK[tenant][n[:2]])}</b>", ROLE[r["user"]], E(SAY[tenant][n[:2]]), f"{r['seconds']:.1f} s" + ("*" if r["includes_warm_up"] else "")])
    return table(["Click to open", "Who asks", "What to point out", "Time"], rows, right=(3,), widths=("30%", "17%", "44%", "9%"))


OPEN_LINKS = '<p class="small">{links} · * The first query includes Spark’s warm-up. One run each, not a benchmark.</p>'


def build():
    load, stories = results(), results("-stories")
    reveal, before, join = results("-reveal"), results("-reveal-before"), results("-join")
    slides = []

    # 1 start
    def card(t, name, what):
        return (f'<div class="card" style="border-top:8px solid #2A78B8"><h3>{name}</h3><p class="small">{what}</p>'
                f'<p class="open">{a(book(t), "Open the notebook")}</p><p class="open">{a(spark_ui(t), "Open the Spark UI")}</p></div>')
    slides.append(("demostart", slide(
        "demostart", "live demo · start", "One command starts the demo and signs you in",
        '<p class="cmd">cd lakehouse/demo &amp;&amp; ./demo.sh present</p>'
        '<div class="cards">' + card("endpoint", "Endpoint security", "A password spray that succeeded. Eight queries, as a tier 1 and a cyber analyst.")
        + card("payments", "Payments", "Card testing, fraud, and where the money went. Seven queries, as a fraud analyst and an investigator.")
        + '<div class="card" style="border-top:8px solid #D2652A"><h3>Then, in each notebook</h3><p class="small">Run the first cell: it starts Spark, about 10 seconds. The Spark UI opens only after that. Shift+Enter runs a cell; its first line says who asks.</p></div></div>'
        '<p class="callout"><b>The links hold no password.</b> They work on the presenting machine, in the browser the command opened. Credentials last 60 minutes, as they would in production; <b>./demo.sh login</b> renews them without a restart.</p>',
        "lakehouse/demo/README.md",
        "KEY MESSAGE: This is a running system, not a recording: Spark reads tokenized tables from S3 and reveals values only for people who may see them.\n"
        "BEFORE THE MEETING:\n- Run ./demo.sh present. It opens both notebooks in your default browser and signs it in. Show this deck in that same browser, or links stop at a login page.\n"
        "- Run the first cell of each notebook, so that Spark is warm.\n- present starts both notebooks afresh. Your saved changes are kept as a copy in lakehouse/.demo/<tenant>/notebooks, but are not in the new notebook. During the demo use ./demo.sh login, which leaves them alone.\n"
        "DURING:\n- Each link in the next slides opens a new tab at that query. Spark keeps running, so the first cell is not needed again.\n"
        "- A user can reveal 10,000 values an hour, also here.\n"
        "IF ASKED, why not put the password in the link? Whoever has the deck could then act as every demo user. A deck is copied and mailed; a password should not be in it.")))

    # 2, 3 data
    body, total, size = data_table("endpoint", "endpoint_security", load)
    slides.append(("demodata1", slide(
        "demodata1", "the data · endpoint security", f"{total:,} endpoint records, five sources, six tables", body
        + '<p class="callout"><b>Sources:</b> Windows Security, Sysmon, osquery, syslog and an Active Directory export. 2,000 people, 30 days. Column names follow OCSF. One attack is hidden in it. All of it is synthetic.</p>',
        f"lakehouse/datasets/endpoint_security.yaml; {DAY}",
        "KEY MESSAGE: The tables look like a real security lake: real event types and full columns, with only the personal fields tokenized.\n"
        "- Tokenized: logon name, SID, person name, email, host name, IP address, device ID, and parts of addresses and contacts.\n"
        "- In clear: times, result codes, process names, department. Analysts filter and count on them as usual.\n"
        "- Most tokenized fields have two columns: the token, and an index that is equal for equal values. Joins and filters use the index.\n"
        f"- {size / 1000:.1f} GB in Iceberg. Tokens are random data and do not compress, so they are most of it.\n"
        "- Records that fit no table are not dropped: they are kept, with the reason.\n"
        "IF ASKED: the people, machines and addresses are made up; the event formats follow the real products.")))
    body, total, size = data_table("payments", "payments", load)
    slides.append(("demodata2", slide(
        "demodata2", "the data · payments", f"{total:,} payment records, own bucket, own keys", body
        + '<p class="callout"><b>Sources:</b> card gateway, legacy switch (ISO 8583), dispute service and payout journal. 20,000 customers, 30 days. All of it is synthetic.</p>'
        '<div class="cards"><div class="card"><h3>Nothing is left partly readable</h3><p class="small">Last four digits, BIN, expiry, city and postcode are tokens too, without an index. Two equal values look different, so they link nothing.</p></div>'
        '<div class="card"><h3>Its own everything</h3><p class="small">Bucket, S3 keys, reveal keys, policy, audit log and detokenizer are separate from the endpoint team’s.</p></div></div>',
        f"lakehouse/datasets/payments.yaml; {DAY}",
        "KEY MESSAGE: A second team with other data and other rules runs on the same design, fully separated.\n"
        "- Security codes, PIN blocks, and track and chip data are masked, never tokenized: PCI DSS 3.3.1 forbids keeping them after authorization, encrypted or not.\n"
        "- In clear: amounts, currencies, merchants, result codes, transaction IDs. Totals need no reveal.\n"
        f"- {size / 1000:.1f} GB in Iceberg.\n- No role may search by card number or IBAN: that would allow testing guessed numbers.")))

    # 4, 5 run-through
    links = {t: f"{a(book(t), 'Whole notebook')} · {a(spark_ui(t), 'Spark UI')}" for t in PORT}
    slides.append(("demorun1", slide(
        "demorun1", "live demo · endpoint security", "One attack, eight queries, two levels of access",
        story("endpoint", stories) + OPEN_LINKS.format(links=links["endpoint"]), f"lakehouse/demo/queries/endpoint; {DAY}",
        "KEY MESSAGE: The investigation runs on tokens; values are revealed only at the end, and only what this person may see.\n"
        "- 01: 192.0.2.66 fails on 41 accounts between 02:05 and 02:50. Counting accounts needs no name.\n"
        "- 02: at 02:52 it gets in as tara.nguyen on SRV-GW01. To show the difference, first run it with the _tok columns, without detok.\n"
        "- 03 and 04 are the moment of the demo. Show that the SQL is identical; only the person differs.\n"
        "- 05: PowerShell on WS-0177, a connection to 192.0.2.140, then a new account support.sync added to Administrators.\n"
        "- 06: WS-0177 and app09 talked to that address.\n- 07: a true join, on the SID, with the directory as it was at that time. It also shows an earlier, ordinary change by adm.jwalker.\n"
        "- 08: end here. This is all that somebody with a copy of the bucket gets.\n"
        "IF ASKED, what is SEC-1001? The case number. It gives no rights; it is written to the audit log with every reveal, as the reason. Its format is checked; it is not yet compared with a ticketing system.")))
    slides.append(("demorun2", slide(
        "demorun2", "live demo · payments", "From forty tested cards to the account that was paid",
        story("payments", stories) + OPEN_LINKS.format(links=links["payments"]), f"lakehouse/demo/queries/payments; {DAY}",
        "KEY MESSAGE: A fraud team can count, link and total on tokens, and only the investigator sees card numbers.\n"
        "- 01: one device, 40 cards, 52 attempts, 35 declined. The next devices use 3 cards.\n"
        "- 02 and 03: the same SQL. frank sees the account email; pam also sees the card.\n"
        "- 04: Harriet Osgood, Bettina Holloway, Callum Reyes, Yvonne Tremblay and Desmond Pike. Some files write the card with spaces or dashes; the index is the same.\n"
        "- 05: DE43999999990066017743, six payouts under three names.\n"
        "- 06: bought 7,868.76 EUR, 5,992.65 GBP and 6,218.31 USD; paid out 7,081.88, 5,393.38 and 5,596.47.\n"
        "- 07: end on the stored row.")))

    # 6 load and query
    def lq(t, **want):
        return pick(load, tenant=t, **want)[0]
    T = ("endpoint", "payments")
    c, i = {t: lq(t, test="collect") for t in T}, {t: lq(t, test="ingest") for t in T}
    find = {t: lq(t, test="find", how="index filter")["median_s"] for t in T}
    many = {t: lq(t, test="concurrent", at_once=16) for t in T}

    def q(name, **want):
        return [name] + [f"{lq(t, **want)['median_s']:.2f} s" for t in T]
    big = {t: max(s["rows"] for s in pick(load, tenant=t, test="storage")) for t in T}
    slides.append(("demoquery", slide(
        "demoquery", "performance · load and query", f"Finding one value takes {min(find.values()):.1f} to {max(find.values()):.1f} seconds",
        '<div class="two"><div class="half"><h3>Loading</h3>' + table(["", "Endpoint", "Payments"], [
            ["Source records"] + [f"{c[t]['records']:,}" for t in T],
            ["Source size"] + [f"{c[t]['source_mb'] / 1000:.1f} GB" for t in T],
            ["Collect, tokenize, upload"] + [f"{c[t]['seconds']} s" for t in T],
            ["Records per second"] + [f"{round(c[t]['records'] / c[t]['seconds'], -2):,.0f}" for t in T],
            ["S3 to Iceberg"] + [f"{i[t]['seconds']} s" for t in T],
            ["Merge small files"] + [f"{i[t]['compact_seconds']} s" for t in T],
        ], right=(1, 2), cls="st s7 hw", widths=("48%", "26%", "26%")) + '</div><div class="half"><h3>Querying</h3>' + table(["Median", "Endpoint", "Payments"], [
            q("Find one value by its index", test="find", how="index filter"),
            q("The same with a full scan", test="find", how="full scan of the same columns"),
            q("Count all rows, reveal top 10", test="aggregate"),
            q("Reveal 1,000 values", test="reveal", tasks=1, tokens=1000),
            q("Reveal 100,000 values, 8 tasks", test="reveal", tasks=8, tokens=100000),
            ["16 analysts at once"] + [f"{many[t]['p50_s']:.2f} s" for t in T],
        ], right=(1, 2), cls="st s7 hw", widths=("52%", "24%", "24%")) + '</div></div>'
        '<p class="callout"><b>These are not Databricks or AWS figures.</b> One Mac ran everything: Spark with 8 tasks, and local programs for S3, KMS and identity. In the cloud, network distance adds to every request.</p>',
        f"lakehouse/demo/results/{DAY}.jsonl; loading measured 2026-12-22",
        "KEY MESSAGE: Tokenized tables stay fast to search, because searches and counts run on the index.\n"
        f"- The largest endpoint table has {big['endpoint']:,} rows, the largest payments table {big['payments']:,}.\n"
        "- No record was lost in loading: demo.sh verify compares the tables with what was generated.\n"
        f"- 16 analysts shared one Spark process with 8 tasks, which is what limits them. 95% of their queries finished within {many['endpoint']['p95_s']:.2f} s and {many['payments']['p95_s']:.2f} s.\n"
        "- Endpoint records are larger and pass more parsing than payment records, so they collect more slowly.\n"
        "IF ASKED about scale: larger tables on Databricks are not tested yet.")))

    # 7 reveal
    def ms(rows, n):
        return f"{median(pick(rows, test='request', tokens=n), 'median_ms'):.1f} ms"

    def full(rows, test):
        r = pick(rows, test=test, rows=big["payments"])
        return f"{median(r, 'median_s'):.2f} s · {median(r, 'python_peak_mb') / 1000:.1f} GB"
    rows = [[f"One request, {n:,} token{'s' if n > 1 else ''}", ms(before, n), f"<b>{ms(reveal, n)}</b>"] for n in (1, 5000)]
    rows += [[f"All {big['payments']:,} rows, {k} column{'s' if k > 1 else ''}", full(before, f"{k} columns"), f"<b>{full(reveal, f'{k} columns')}</b>"] for k in (1, 3)]
    rows += [[f"The same, {k} column{'s' if k > 1 else ''}, each value once", "–", f"<b>{full(reveal, f'{k} columns, each value once')}</b>"] for k in (1, 3)]
    slides.append(("demoreveal", slide(
        "demoreveal", "performance · what a reveal costs", "Large reveals now take less time and memory",
        table(["Payments, median of three runs", "Before the changes", "Now"], rows, right=(1, 2), widths=("48%", "26%", "26%"))
        + '<div class="cards"><div class="card"><h3>Batched</h3><p class="small">10,000 rows at a time; duplicate tokens dropped; up to 5,000 tokens a request.</p></div>'
        '<div class="card"><h3>Shared</h3><p class="small">The connection stays open, and all revealed columns share one Python worker.</p></div>'
        '<div class="card"><h3>Once per value</h3><p class="small">reveal_columns reveals each distinct value once and joins it back.</p></div></div>',
        f"lakehouse/demo/results/{DAY}-reveal.jsonl and -reveal-before.jsonl",
        "KEY MESSAGE: Reveals are batched, and four changes made large ones cheaper; small analyst queries were already fast and stayed the same.\n"
        "- GB is the peak of all Python workers together, for 8 tasks. Without any reveal the same rows take about 0.3 s.\n"
        "- The server still checks certificate, token and rights on every request, also on an open connection.\n"
        "- Each value once pays off where values repeat: 19,265 customer emails fill most of a million rows. It also counts less against the hourly cap.\n"
        "- These runs used a test detokenizer without the 10,000 values an hour cap. A real analyst is stopped long before a million rows.\n"
        "- What did not change noticeably: finding a value, reveals of up to 10,000 values, and 16 analysts at once.")))

    # 8 joins
    names = ["Every logon", "Every logon, with the person’s name", "Every connection, with the person and their logons on that machine in that hour", "The same, plus the processes of that hour", "One summary line per person"]
    keys = list(dict.fromkeys(r["query"] for r in join))
    if len(keys) != len(names):
        sys.exit("join results changed")
    rows, med = [], []
    for name, k in zip(names, keys):
        r = pick(join, query=k)
        med.append((median(r, "no_reveal_s"), median(r, "reveal_s")))
        rows.append([name, r[0]["tables"], f"{r[0]['rows']:,}", f"{r[0]['revealed']:,}", f"{med[-1][0]:.2f} s", f"<b>{med[-1][1]:.2f} s</b>"])
    slides.append(("demojoin", slide(
        "demojoin", "performance · joins", "Reveal cost follows the values shown, not the joins",
        table(["Whole endpoint tables, joined on the index", "Tables", "Rows", "Values shown", "No reveal", "With reveal"], rows, right=(1, 2, 3, 4, 5), widths=("43%", "9%", "11%", "14%", "11%", "12%"))
        + '<p class="callout"><b>Joins need no reveal.</b> They run on the indexes, and only the final result is decrypted. A person’s name comes from one directory row, so it is the same token on every joined row and each batch reveals it once.</p>'
        '<p class="small">Median of three runs on one Mac, with a test detokenizer that has no hourly cap. With the normal cap of 10,000 values an hour, the first four queries are refused; the summary per person fits.</p>',
        f"lakehouse/demo/results/{DAY}-join.jsonl; demo.sh jointest",
        "KEY MESSAGE: Joining more tables adds little; showing more values is what costs.\n"
        f"- From three tables to four: {med[2][1]:.2f} s to {med[3][1]:.2f} s with reveal, and {med[2][0]:.2f} s to {med[3][0]:.2f} s without. The added time is mostly the join itself.\n"
        f"- The summary per person joins four whole tables and answers in {med[4][1]:.2f} s.\n"
        "- In the live demo, query 05 combines four tables and 07 joins two, on small filtered sets. These are the whole tables.\n"
        "- A limit of the test data: network events cannot be joined to their process by process ID, because the generator gives each background event a random one. The test matches on person, machine and hour.\n"
        "- Not tested: much larger tables, and Databricks.")))

    path = os.path.join(OUT, "deck.json")
    with open(path, encoding="utf-8") as f:
        deck = json.load(f)
    mine = [s for s, _ in slides]
    deck["order"] = [s for s in deck["order"] if s not in mine]
    for n, (sid, make) in enumerate(slides, len(deck["order"]) + 1):
        with open(os.path.join(OUT, "slides", sid + ".html"), "w", encoding="utf-8") as f:
            f.write(make(n))
    deck["order"] += mine
    deck["sections"]["s7"] = {"description": "Appendix: the lakehouse demo, its data, the live run-through and its performance", "start": mine[0]}
    with open(path, "w", encoding="utf-8") as f:
        json.dump(deck, f, ensure_ascii=False)
    css = os.path.join(OUT, "deck.css")
    with open(css, encoding="utf-8") as f:
        text = re.split(re.escape(MARK), f.read())[0].rstrip("\n")
    with open(css, "w", encoding="utf-8") as f, open(os.path.join(ROOT, "scripts", "build-deck-demo.css"), encoding="utf-8") as g:
        f.write(f"{text}\n{MARK}\n{g.read()}")
    print(f"{len(mine)} appendix slides, {len(deck['order'])} in all -> {OUT}")


build()
