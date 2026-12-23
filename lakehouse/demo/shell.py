"""SQL shell of the demo. Runs in the Spark container of one tenant; demo.sh starts it.

  shell.py [--run all|NAME,NAME ...]     without --run: interactive

In the shell:  \\l          list the prepared queries
               \\r NAME     run one as its user (01 is enough for 01-spray)
               \\u USER     sign in as another user        \\q  leave
               SQL;        any statement, ending with ;   {{index:<class>:<value>}} is the index of a value

The container holds the credentials of all demo users of the tenant, so that one screen can show
two people. Production gives a session one user's credential only.
"""
import argparse
import glob
import os
import re
import sys
import time

import detok
import session

HERE = os.path.dirname(os.path.abspath(__file__))
TENANT = os.environ["LAKE_TENANTS"]


def load():
    out = {}
    for path in sorted(glob.glob(f"{HERE}/queries/{TENANT}/*.sql")):
        text = open(path, encoding="utf-8").read()
        head = dict(re.findall(r"(?m)^-- (user|title|say): (.*)$", text))
        out[os.path.basename(path)[:-4]] = dict(head, sql=re.sub(r"(?m)^-- .*\n", "", text).strip().rstrip(";"))
    return out


class Shell:
    def __init__(self, conf=None):
        self.spark, self.user, self.config, self.queries = session.build("demo", conf=conf), None, None, load()

    def sign_in(self, user):
        if not re.fullmatch(r"[a-z0-9_-]+", user) or not os.path.isdir(f"/creds/{user}"):
            raise detok.DetokError(f"no credential for {user!r}: demo.sh login")
        self.config = detok.config_from_env(credential_dir=f"/creds/{user}")
        detok.register(self.spark, self.config)
        self.user = user

    def sql(self, text):
        t0 = time.time()
        text = re.sub(r"\{\{index:([a-z0-9_-]+):(.+?)\}\}", lambda m: "'" + detok.token_index(m[1], m[2], self.config, self.spark) + "'", text)
        rows = self.spark.sql(text)
        cols, data = rows.columns, rows.collect()
        return cols, [[None if v is None else str(v) for v in r] for r in data], time.time() - t0

    def show(self, cols, rows, seconds, width=60):
        def cut(v):
            v = "" if v is None else re.sub(r"\s+", " ", v)
            return v if len(v) <= width else v[:width - 1] + "…"
        table = [[cut(v) for v in r] for r in rows[:50]]
        w = [max([len(c)] + [len(r[i]) for r in table]) for i, c in enumerate(cols)]
        print("  ".join(c.ljust(n) for c, n in zip(cols, w)))
        print("  ".join("-" * n for n in w))
        for r in table:
            print("  ".join(v.ljust(n) for v, n in zip(r, w)).rstrip())
        print(f"({len(rows)} rows, {seconds:.1f} s, as {self.user})\n", flush=True)

    def run(self, name):
        hits = [n for n in self.queries if n.startswith(name)]
        if len(hits) != 1:
            print(f"no single query named {name!r}: \\l lists them")
            return False
        q = self.queries[hits[0]]
        print(f"== {hits[0]}  [{q['user']}]\n   {q['title']}\n   {q['say']}\n\n{q['sql']};\n", flush=True)
        return self.guard(lambda: (self.sign_in(q["user"]), self.show(*self.sql(q["sql"]))))

    def guard(self, f):
        try:
            f()
            return True
        except Exception as e:  # noqa: BLE001 - keep the shell alive; show the cause, not the Java stack
            found = re.search(r"DetokError: (.*)", str(e))
            print("ERROR " + (found[1] if found else str(e).split("\n\n")[0].split("\nJVM")[0])[:600] + "\n", flush=True)
            return False

    def interactive(self):
        self.guard(lambda: self.sign_in(next(iter(self.queries.values()))["user"]))
        print(__doc__.split("In the shell:")[1].split("\n\nThe container")[0].join(["In the shell:", "\n"]))
        buf = ""
        while True:
            print(f"{TENANT}/{self.user}> " if not buf else "   ...> ", end="", flush=True)
            line = sys.stdin.readline()
            if not line or line.strip() == "\\q":
                return
            s = line.strip()
            if not buf and s.startswith("\\"):
                cmd, _, arg = s.partition(" ")
                if cmd == "\\l":
                    for n, q in self.queries.items():
                        print(f"  {n:28} {q['user']:7} {q['title']}")
                elif cmd == "\\r":
                    self.run(arg.strip())
                elif cmd == "\\u":
                    self.guard(lambda: self.sign_in(arg.strip()))
                else:
                    print("commands: \\l  \\r NAME  \\u USER  \\q")
                continue
            buf += line
            if s.endswith(";"):
                text, buf = buf.strip().rstrip(";"), ""
                if text:
                    self.guard(lambda: self.show(*self.sql(text)))


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--run")
    a = p.parse_args()
    sh = Shell()
    if a.run is None:
        return sh.interactive()
    names = list(sh.queries) if a.run == "all" else a.run.split(",")
    sys.exit(0 if all([sh.run(n) for n in names]) else 1)


if __name__ == "__main__":
    main()
