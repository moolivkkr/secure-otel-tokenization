-- user: alice
-- title: What did the account do that night, across Windows, Sysmon, osquery and syslog?
-- say: Four tables and four log formats, joined by one index. Names inside command lines are revealed too.
WITH u AS (SELECT {{index:username:tara.nguyen}} AS ix)
SELECT event_time, source, what, detok(host_tok, 'SEC-1001') AS host, detok_text(detail, 'SEC-1001') AS detail
FROM (
  SELECT event_time, source, concat('logon ', status) AS what, device_hostname_tok AS host_tok, concat('from ', src_endpoint_ip_tok) AS detail
  FROM endpoint.security.authentication, u WHERE user_name_idx = u.ix
  UNION ALL
  SELECT event_time, source, concat('process ', process_name), device_hostname_tok, substr(process_cmd_line, 1, 400)
  FROM endpoint.security.process_activity, u WHERE user_name_idx = u.ix
  UNION ALL
  SELECT event_time, source, 'connection', device_hostname_tok, concat('to ', dst_endpoint_ip_tok, ' port ', dst_endpoint_port)
  FROM endpoint.security.network_activity, u WHERE user_name_idx = u.ix
  UNION ALL
  SELECT event_time, source, concat('account ', activity_name), device_hostname_tok, concat(user_name_tok, coalesce(concat(' group ', group_name), ''))
  FROM endpoint.security.account_change, u WHERE actor_user_name_idx = u.ix
)
WHERE event_time >= TIMESTAMP '2026-12-16 00:00:00'
ORDER BY event_time;
