-- user: tina
-- title: Did the address get in?
-- say: The filter uses the index of the address, so Iceberg skips files. Tier 1 may see user, host and address.
SELECT event_time, source, detok(user_name_tok, 'SEC-1001') AS user_name, detok(device_hostname_tok, 'SEC-1001') AS host, auth_protocol
FROM endpoint.security.authentication
WHERE src_endpoint_ip_idx = {{index:ip:192.0.2.66}} AND status_id = 1
ORDER BY event_time;
