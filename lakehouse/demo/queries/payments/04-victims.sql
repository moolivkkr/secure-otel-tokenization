-- user: pam
-- title: Whose cards were they, and what did the cardholders dispute?
-- say: Purchases join chargebacks on the card index. The real cardholders differ from the accounts that paid.
SELECT detok(any_value(c.cardholder_name_tok), 'FRD-2002') AS cardholder, detok(any_value(c.card_tok), 'FRD-2002') AS card,
       count(DISTINCT c.dispute_id) AS disputes, sum(c.dispute_amount) AS amount, c.dispute_currency AS currency
FROM payments.payments.chargebacks c
WHERE c.event_type = 'opened' AND c.card_idx IN (
  SELECT card_idx FROM payments.payments.payment_events
  WHERE client_ip_idx = {{index:ip:2001:db8:f4a:7d::66}} AND status = 'approved')
GROUP BY c.card_idx, c.dispute_currency
ORDER BY amount DESC;
