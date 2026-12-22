-- user: tina
-- title: Which source addresses fail to log on to many different accounts?
-- say: Grouping and counting run on the indexes. Only the ten addresses in the result are revealed.
SELECT detok(ip_tok, 'SEC-1001') AS source_ip, accounts, failures, first_seen, last_seen
FROM (SELECT src_endpoint_ip_idx, first(src_endpoint_ip_tok) AS ip_tok, count(DISTINCT user_name_idx) AS accounts,
             count(*) AS failures, min(event_time) AS first_seen, max(event_time) AS last_seen
      FROM endpoint.security.authentication
      WHERE status_id = 2 AND src_endpoint_ip_idx IS NOT NULL
      GROUP BY src_endpoint_ip_idx ORDER BY accounts DESC, failures DESC LIMIT 10)
ORDER BY accounts DESC, failures DESC;
