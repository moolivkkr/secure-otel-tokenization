"""Checks from outside Spark: direct attacks on the detokenizers, and their audit logs. host_checks.py <work dir> <tenant>..."""
import http.client
import json
import os
import re
import ssl
import sys
import urllib.parse

W, TENANTS = sys.argv[1], sys.argv[2:]
PORT = {"endpoint": 18651, "payments": 18652}
ZTS = 18659
CASE = {"endpoint": "SEC-1001", "payments": "FRD-2002"}
RIGHT = {"endpoint": "alice", "payments": "pam"}
OTHER = {"endpoint": "tina", "payments": "frank"}


def check(ok, what, detail=""):
    print(("PASS " if ok else "FAIL ") + what + ("" if ok else f" [{str(detail)[:500]}]"))


def call(port, method, path, body, cert=None, token=None, form=False):
    """cert: a directory with cert.pem and key.pem. -> (status, parsed body), or (0, reason) if TLS fails."""
    ctx = ssl.create_default_context(cafile=f"{W}/zts/platform-ca.pem")
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    if cert:
        ctx.load_cert_chain(f"{cert}/cert.pem", f"{cert}/key.pem")
    h = {"Content-Type": "application/x-www-form-urlencoded" if form else "application/json"}
    if token:
        h["Authorization"] = "Bearer " + token
    c = http.client.HTTPSConnection("127.0.0.1", port, context=ctx, timeout=10)
    try:
        c.request(method, path, urllib.parse.urlencode(body) if form else json.dumps(body), h)
        r = c.getresponse()
        data = r.read().decode()
    except (ssl.SSLError, OSError) as e:
        return 0, type(e).__name__
    finally:
        c.close()
    try:
        return r.status, json.loads(data)
    except ValueError:
        return r.status, data


def cred(tenant, user):
    return f"{W}/creds/{tenant}/{user}"


def bearer(tenant, user):
    with open(cred(tenant, user) + "/token", encoding="ascii") as f:
        return f.read()


def reveal(at, tok, cert, token, **extra):
    return call(PORT[at], "POST", "/v1/reveal", {"case_id": "TEST-1", "tokens": [tok], **extra}, cert, token)


def outcome(res):
    return res[1]["results"][0] if res[0] == 200 else {"error": res[0]}


def refused(res):
    return res[0] in (0, 401, 403)


sample = {t: re.search(r"^SAMPLE (\S+)$", open(f"{W}/{t}.out").read(), re.M)[1] for t in TENANTS}
for t in TENANTS:
    tok, me, you = sample[t], RIGHT[t], OTHER[t]
    mine, mytok = cred(t, me), bearer(t, me)
    check("value" in outcome(reveal(t, tok, mine, mytok)), f"{t}: control: {me} reveals the sample token here")
    r = reveal(t, tok, None, mytok)
    check(refused(r), f"{t}: a stolen token without a certificate is refused", r)
    r = reveal(t, tok, cred(t, you), mytok)
    check(r[0] == 401, f"{t}: {me}'s token with {you}'s certificate is refused", r)
    r = reveal(t, tok, mine, None)
    check(r[0] == 401, f"{t}: a certificate without a token is refused", r)
    long_term = f"{W}/zts/tenants/{t}/users/{me}"
    r = reveal(t, tok, long_term, mytok)
    check(r[0] == 401, f"{t}: the long-term certificate is no credential here", r)
    r = reveal(t, tok, mine, mytok, on_behalf_of=you)
    check(r[0] == 403, f"{t}: naming another user is refused", r)
    r = call(PORT[t], "GET", "/v1/keys/email", {}, mine, mytok)
    check(r[0] == 403, f"{t}: a user cannot fetch the agents' keys", r)

    agent = f"{W}/{t}/agent"
    r = call(ZTS, "POST", "/zts/v1/oauth2/token", {"grant_type": "client_credentials", "scope": f"{t}:role.otel-producers"}, agent, form=True)
    atok = r[1].get("access_token") if r[0] == 200 else None
    check(atok, f"{t}: control: the agent gets its own token", r)
    r = reveal(t, tok, agent, atok)
    check(r[0] == 403 or outcome(r).get("error") == "forbidden", f"{t}: the collector's identity reveals nothing", r)
    role = "cyber-analyst" if t == "endpoint" else "payments-investigator"
    r = call(ZTS, "POST", "/zts/v1/oauth2/token", {"grant_type": "client_credentials", "scope": f"{t}:role.{role}"}, agent, form=True)
    check(r[0] != 200, f"{t}: the collector cannot get an analyst role", r[0])
    for o in TENANTS:
        if o != t:
            r = reveal(o, tok, mine, mytok)
            check(r[0] in (401, 403), f"{o}: {me} of {t} is refused", r)
            r = outcome(reveal(o, tok, cred(o, RIGHT[o]), bearer(o, RIGHT[o])))
            check(r.get("error") in ("unknown_key", "forbidden"), f"{o}: a token of {t} cannot be opened, even by {RIGHT[o]}", r)

    text = open(f"{W}/{t}/audit.jsonl", encoding="utf-8").read()
    recs = [json.loads(x) for x in text.splitlines()]
    done = [r for r in recs if r["outcome"] == "revealed" and r.get("case_id") == CASE[t]]
    people = {f"{t}.user.{me}", f"{t}.user.{you}"}
    check(done and {r["principal"] for r in done} == people and all(r["auth_method"] == "bound-token" and "delegate" not in r
          and r.get("query_id") and r.get("token_sha256") for r in done),
          f"{t}: {len(done)} reveals audited with the user's own verified identity, case and query", done[:1])
    kex = {r.get("tls_kex") for r in done}
    check(kex and kex <= {"CurveP384", "SecP384r1MLKEM1024"}, f"{t}: the audit log holds the key exchange of each reveal", kex)
    print(f"INFO {t}: key exchange used by Spark: {', '.join(sorted(kex))}")
    check(any(r["principal"] == f"{t}.user.{you}" and r["outcome"] == "denied" for r in recs), f"{t}: refused reveals are audited")
    planted = json.load(open(f"{W}/{t}/samples/planted.json", encoding="utf-8"))
    # Short values (an expiry, "Ann") occur inside hashes and times by chance. Host names of test
    # machines occur in nothing the services log.
    secret = [v.lower() for c, vs in planted["sensitive"].items() for v in vs if len(v) >= 8]
    bad = [v for v in secret if v in text.lower()]
    check(not bad and "tok:" not in text, f"{t}: the audit log holds no value and no token", bad[:3])
    logs = [f"{W}/log/{n}" for n in os.listdir(f"{W}/log")] + [f"{W}/{t}/{r}/collector.log" for r in ("run1", "run2")] + [f"{W}/{t}/spark.log"]
    log = "".join(open(p, encoding="utf-8", errors="replace").read() for p in logs).lower()
    bad = [v for v in secret if v in log]
    check(not bad and mytok not in log, f"{t}: service, collector and Spark logs hold no value and no credential", bad[:3])
print("DONE")
