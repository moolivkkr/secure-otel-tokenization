-- user: alice
-- title: Who was added to Administrators that night? The event holds only a SID.
-- say: The SID resolves to an account through the directory version valid at that time.
SELECT e.event_time, detok(e.user_sid_tok, 'SEC-1001') AS sid, detok(d.user_name_tok, 'SEC-1001') AS user_name,
       detok(e.actor_user_name_tok, 'SEC-1001') AS added_by, detok(e.device_hostname_tok, 'SEC-1001') AS host
FROM endpoint.security.account_change e
JOIN endpoint.security.user_directory d ON d.user_sid_idx = e.user_sid_idx
WHERE e.group_name = 'Administrators' AND e.event_time >= TIMESTAMP '2026-12-16 00:00:00'
  AND d.valid_from = (SELECT max(v.valid_from) FROM endpoint.security.user_directory v
                      WHERE v.user_sid_idx = e.user_sid_idx AND v.valid_from <= e.event_time)
ORDER BY e.event_time;
