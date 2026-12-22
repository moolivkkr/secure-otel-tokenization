-- user: alice
-- title: Which other machines talked to that external address?
-- say: Search by the index of an address nobody stored in clear.
SELECT detok(device_hostname_tok, 'SEC-1001') AS host, connections, first_seen, last_seen
FROM (SELECT first(device_hostname_tok) AS device_hostname_tok, count(*) AS connections, min(event_time) AS first_seen, max(event_time) AS last_seen
      FROM endpoint.security.network_activity
      WHERE dst_endpoint_ip_idx = {{index:ip:192.0.2.140}}
      GROUP BY device_hostname_idx)
ORDER BY first_seen;
