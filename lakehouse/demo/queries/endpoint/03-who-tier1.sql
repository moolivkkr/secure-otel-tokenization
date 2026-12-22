-- user: tina
-- title: Who is that? (tier 1)
-- say: Same query as the next one. Tier 1 has no right to SID, name and email: they stay tokens.
SELECT detok(user_name_tok, 'SEC-1001') AS user_name, detok(user_full_name_tok, 'SEC-1001') AS full_name,
       detok(user_email_addr_tok, 'SEC-1001') AS email, detok(user_sid_tok, 'SEC-1001') AS sid, user_department
FROM endpoint.security.user_directory
WHERE user_name_idx = {{index:username:tara.nguyen}};
