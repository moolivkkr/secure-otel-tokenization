-- user: frank
-- title: What did that address buy? (fraud analyst)
-- say: This role may see the account email. It has no right to the card or its last four digits: they stay tokens.
SELECT event_time, amount, currency, merchant_name, detok(customer_email_tok, 'FRD-2002') AS account,
       detok(card_tok, 'FRD-2002') AS card, detok(card_last4_tok, 'FRD-2002') AS last4
FROM payments.payments.payment_events
WHERE client_ip_idx = {{index:ip:2001:db8:f4a:7d::66}} AND event_type = 'authorization'
  AND status = 'approved' AND amount > 10
ORDER BY event_time;
