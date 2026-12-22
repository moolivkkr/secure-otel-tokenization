-- user: frank
-- title: What is really stored in S3?
-- say: The index of the full card joins records. The last four digits have no index, so they link nothing.
SELECT event_time, amount, card_tok, card_idx, card_last4_tok, billing_city_tok
FROM payments.payments.payment_events
WHERE client_ip_idx = {{index:ip:2001:db8:f4a:7d::66}} AND status = 'approved' AND amount > 10
ORDER BY event_time LIMIT 1;
