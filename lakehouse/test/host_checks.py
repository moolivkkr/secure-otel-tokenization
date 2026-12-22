"""Checks from outside Spark: the two detokenizers and their audit logs. host_checks.py <work dir> <tenant>..."""
import json
import re
import sys
import urllib.error
import urllib.request

W, TENANTS = sys.argv[1], sys.argv[2:]
PORT = {"endpoint": 18651, "payments": 18652}
CASE = {"endpoint": "SEC-1001", "payments": "FRD-2002"}


def check(ok, what, detail=""):
    print(("PASS " if ok else "FAIL ") + what + ("" if ok else f" [{str(detail)[:500]}]"))


def reveal(tenant, tokens, user, principal="svc.spark-lakehouse"):
    body = {"case_id": "TEST-1", "tokens": tokens}
    if user:
        body["on_behalf_of"] = user
    req = urllib.request.Request(f"http://127.0.0.1:{PORT[tenant]}/v1/reveal", json.dumps(body).encode(),
                                 {"Content-Type": "application/json", "X-Dev-Principal": principal})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode()


def outcome(res):
    return res[1]["results"][0] if res[0] == 200 else {"error": res[0]}


sample = {t: re.search(r"^SAMPLE (\S+)$", open(f"{W}/{t}.out").read(), re.M)[1] for t in TENANTS}
right = {"endpoint": "alice", "payments": "pam"}
for t in TENANTS:
    tok = sample[t]
    check("value" in outcome(reveal(t, [tok], right[t])), f"{t}: control: {right[t]} reveals the sample token here")
    for o in TENANTS:
        if o != t:
            r = outcome(reveal(o, [tok], right[o]))
            check(r.get("error") == "unknown_key" or r.get("error") == "forbidden", f"{o}: a token of {t} cannot be opened, even by {right[o]}", r)
            r = outcome(reveal(t, [tok], right[o]))
            check(r.get("error") == "forbidden", f"{t}: {right[o]} of {o} has no right here", r)
    r = reveal(t, [tok], None)
    check(r[0] != 200 or "value" not in r[1]["results"][0], f"{t}: Spark without a user reveals nothing", r)
    r = reveal(t, [tok], right[t], principal=right[t])
    check(r[0] == 403, f"{t}: a person cannot act as the delegate", r)

    text = open(f"{W}/{t}/audit.jsonl", encoding="utf-8").read()
    recs = [json.loads(x) for x in text.splitlines()]
    done = [r for r in recs if r["outcome"] == "revealed" and r.get("case_id") == CASE[t]]
    check(done and all(r.get("delegate") == "svc.spark-lakehouse" and r["principal"] and r.get("query_id") and r.get("token_sha256") for r in done),
          f"{t}: {len(done)} reveals audited with user, delegate, case and query")
    check(any(r["principal"] == "nora" and r["outcome"] == "denied" for r in recs), f"{t}: refused reveals are audited")
    planted = json.load(open(f"{W}/{t}/samples/planted.json", encoding="utf-8"))
    low = text.lower()
    # Short values (an expiry, "Ann") occur inside hashes and times by chance.
    bad = [v for c, vs in planted["sensitive"].items() for v in vs if len(v) >= 8 and v.lower() in low]
    check(not bad and "tok:" not in low, f"{t}: the audit log holds no value and no token", bad[:3])
    log = open(f"{W}/{t}/detokenizer.log", encoding="utf-8").read() + "".join(open(f"{W}/{t}/{r}/collector.log", encoding="utf-8").read() for r in ("run1", "run2"))
    bad = [v for c, vs in planted["sensitive"].items() for v in vs if len(v) >= 8 and v.lower() in log.lower()]
    check(not bad, f"{t}: service logs hold no value", bad[:3])
print("DONE")
