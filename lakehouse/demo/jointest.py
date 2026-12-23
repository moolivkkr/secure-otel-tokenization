"""Joins over whole tables of the endpoint tenant, joined on indexes, with and without revealing the result.

  jointest.py [--repeat 3]          demo.sh jointest starts it. One JSON line per query.

"no reveal" is the same query that returns the tokens, so the difference is what detok costs. Rows go to a sink that
discards them. The numbers of rows and of revealed values are part of the result: a join that finds nothing is fast too.
"""
import argparse
import json
import statistics
import time

import detok
import session

NS, CASE = "endpoint.security", "SEC-1001"
# The directory has a version per change: the latest one of each account.
WHO = f"""(SELECT * FROM (SELECT user_name_idx, user_full_name_tok, user_email_addr_tok, user_department,
           row_number() OVER (PARTITION BY user_name_idx ORDER BY valid_from DESC) v FROM {NS}.user_directory WHERE user_name_idx IS NOT NULL) WHERE v = 1)"""
# Events of one person on one machine in one hour.
HOURLY = "(SELECT user_name_idx, device_hostname_idx, date_trunc('hour', event_time) hour, {what} FROM " + NS + ".{table} GROUP BY 1, 2, 3)"

# name, tables, columns in clear, token columns, FROM ...
QUERIES = [
    ("every logon", 1, "a.event_time, a.status", ["a.device_hostname_tok", "a.src_endpoint_ip_tok"],
     f"{NS}.authentication a WHERE a.user_name_idx IS NOT NULL"),
    ("every logon with the person", 2, "a.event_time, a.status, d.user_department", ["d.user_full_name_tok", "a.device_hostname_tok", "a.src_endpoint_ip_tok"],
     f"{NS}.authentication a JOIN {WHO} d ON d.user_name_idx = a.user_name_idx"),
    ("every connection with the person and their logons on that machine in that hour", 3,
     "n.event_time, n.process_name, n.dst_endpoint_port, a.logons, a.failed, d.user_department",
     ["d.user_full_name_tok", "n.device_hostname_tok", "n.dst_endpoint_ip_tok"],
     f"""{NS}.network_activity n JOIN {WHO} d ON d.user_name_idx = n.user_name_idx
         LEFT JOIN {HOURLY.format(what="count(*) logons, count_if(status_id = 2) failed", table="authentication")} a
           ON a.user_name_idx = n.user_name_idx AND a.device_hostname_idx = n.device_hostname_idx AND a.hour = date_trunc('hour', n.event_time)"""),
    ("the same, with the processes of that hour", 4,
     "n.event_time, n.process_name, n.dst_endpoint_port, a.logons, a.failed, p.processes, d.user_department",
     ["d.user_full_name_tok", "n.device_hostname_tok", "n.dst_endpoint_ip_tok"],
     f"""{NS}.network_activity n JOIN {WHO} d ON d.user_name_idx = n.user_name_idx
         LEFT JOIN {HOURLY.format(what="count(*) logons, count_if(status_id = 2) failed", table="authentication")} a
           ON a.user_name_idx = n.user_name_idx AND a.device_hostname_idx = n.device_hostname_idx AND a.hour = date_trunc('hour', n.event_time)
         LEFT JOIN {HOURLY.format(what="count(*) processes", table="process_activity")} p
           ON p.user_name_idx = n.user_name_idx AND p.device_hostname_idx = n.device_hostname_idx AND p.hour = date_trunc('hour', n.event_time)"""),
    ("one line per person: logons, processes, connections", 4, "a.logons, a.failed, p.processes, n.connections, d.user_department",
     ["d.user_full_name_tok", "d.user_email_addr_tok"],
     f"""{WHO} d
         JOIN (SELECT user_name_idx, count(*) logons, count_if(status_id = 2) failed FROM {NS}.authentication GROUP BY user_name_idx) a ON a.user_name_idx = d.user_name_idx
         LEFT JOIN (SELECT user_name_idx, count(*) processes FROM {NS}.process_activity GROUP BY user_name_idx) p ON p.user_name_idx = d.user_name_idx
         LEFT JOIN (SELECT user_name_idx, count(*) connections FROM {NS}.network_activity GROUP BY user_name_idx) n ON n.user_name_idx = d.user_name_idx"""),
]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--repeat", type=int, default=3)
    a = p.parse_args()
    spark = session.build("jointest")
    detok.register(spark, detok.config_from_env(credential_dir="/creds/alice"))

    def timed(q):
        ts = []
        for _ in range(a.repeat + 1):  # the first is the warm-up
            t = time.time()
            spark.sql(q).write.format("noop").mode("overwrite").save()
            ts.append(time.time() - t)
        return round(statistics.median(ts[1:]), 2)

    for name, tables, clear, tokens, source in QUERIES:
        names = [c.split(".")[1][:-4] for c in tokens]
        plain = f"SELECT {clear}, {', '.join(tokens)} FROM {source}"
        reveal = f"SELECT {clear}, {', '.join(f'''detok({c}, '{CASE}') {n}''' for c, n in zip(tokens, names))} FROM {source}"
        n = spark.sql(f"SELECT count(*) n, {', '.join(f'count({c}) {x}' for c, x in zip(tokens, names))} FROM {source}").first().asDict()
        rows = n.pop("n")
        found = [c for c in ("a.logons", "p.processes") if c in clear]
        matched = spark.sql(f"SELECT {', '.join(f'count({c})' for c in found)} FROM {source}").first() if found else []
        # A few rows as shown to the analyst, to see that the join and the reveal did happen.
        sample = spark.sql(f"SELECT {', '.join(names)} FROM ({reveal} LIMIT 200)").collect()
        clear_values = sum(1 for r in sample for v in r if v is not None and not v.startswith("tok:"))
        values = sum(1 for r in sample for v in r if v is not None)
        print("JOIN " + json.dumps(dict(test="join", query=name, tables=tables, rows=rows, revealed=sum(n.values()), columns=len(tokens),
              matched=dict(zip(found, matched)),               sample_revealed=f"{clear_values}/{values}", no_reveal_s=timed(plain), reveal_s=timed(reveal))), flush=True)
    print("DONE")


main()
