"""Run a file of SQL statements (`-` reads stdin) and print each result as JSON lines.

  query.py -                          plain SQL, tokens stay tokens
  query.py --credential DIR FILE      registers detok/detok_text and runs as the owner of that credential

DIR holds cert.pem, key.pem and token, as written by `detokenizer user-login`. DETOK_URL and DETOK_CA_FILE say where
the detokenizer is.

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
    p.add_argument("--credential", metavar="DIR")
    a = p.parse_args()
    with (contextlib.nullcontext(sys.stdin) if a.file == "-" else open(a.file, encoding="utf-8")) as f:
        text = re.sub(r"(?m)^\s*--.*$", "", f.read())
    config = None
    if a.credential:
        import detok
        try:
            config = detok.config_from_env(credential_dir=a.credential)
            config.credential.principal()  # before Spark starts
        except detok.DetokError as e:
            sys.exit("query.py: %s" % e)
    spark = session.build("query")
    if config:
        detok.register(spark, config)

    def index(m):
        if not config:
            sys.exit("{{index:...}} needs --credential")
        return "'" + detok.token_index(m[1], m[2], config, spark) + "'"

    for sql in filter(None, (s.strip() for s in re.split(r";\s*(?:\n|$)", text))):
        for row in spark.sql(re.sub(r"\{\{index:([a-z0-9_-]+):(.+?)\}\}", index, sql)).collect():
            print(json.dumps(row.asDict(recursive=True), default=str, ensure_ascii=False))
        print("--")
    spark.stop()


if __name__ == "__main__":
    main()
