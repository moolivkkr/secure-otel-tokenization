"""Run a file of SQL statements (`-` reads stdin) and print each result as JSON lines.

  query.py -                      plain SQL, tokens stay tokens
  query.py --user alice FILE      registers detok/detok_text and runs as that user (local simulation)

Statements end with ";" at the end of a line. {{index:<class>:<value>}} becomes the quoted index of the
value, computed once on the driver, so Iceberg can prune on <column>_idx.
"""
import argparse
import contextlib
import json
import re
import sys

import session


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("file")
    p.add_argument("--user")
    a = p.parse_args()
    with (contextlib.nullcontext(sys.stdin) if a.file == "-" else open(a.file, encoding="utf-8")) as f:
        text = re.sub(r"(?m)^\s*--.*$", "", f.read())
    spark = session.build("query")
    who = contextlib.nullcontext()
    if a.user:
        import detok
        detok.register(spark)
        who = detok.as_user(spark, a.user)

    def index(m):
        if not a.user:
            sys.exit("{{index:...}} needs --user")
        return "'" + detok.token_index(m[1], m[2], spark=spark) + "'"

    with who:
        for sql in filter(None, (s.strip() for s in re.split(r";\s*(?:\n|$)", text))):
            for row in spark.sql(re.sub(r"\{\{index:([a-z0-9_-]+):(.+?)\}\}", index, sql)).collect():
                print(json.dumps(row.asDict(recursive=True), default=str, ensure_ascii=False))
            print("--")
    spark.stop()


if __name__ == "__main__":
    main()
