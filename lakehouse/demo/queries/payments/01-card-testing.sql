-- user: frank
-- title: Which devices try many different cards?
-- say: Counting distinct cards needs no card number, only the index of the token.
SELECT detok(device_tok, 'FRD-2002') AS device_id, detok(ip_tok, 'FRD-2002') AS ip, cards, attempts, declined, first_seen, last_seen
FROM (SELECT device_id_idx, first(device_id_tok) AS device_tok, first(client_ip_tok) AS ip_tok, count(DISTINCT card_idx) AS cards,
             count(*) AS attempts, count_if(status = 'declined') AS declined, min(event_time) AS first_seen, max(event_time) AS last_seen
      FROM payments.payments.payment_events
      WHERE event_type = 'authorization' AND device_id_idx IS NOT NULL
      GROUP BY device_id_idx ORDER BY cards DESC, attempts DESC LIMIT 10)
ORDER BY cards DESC, attempts DESC;
