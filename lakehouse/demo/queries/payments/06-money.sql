-- user: pam
-- title: How much was bought and how much has already left?
-- say: Amounts are clear, so they aggregate as usual.
SELECT currency, sum(bought) AS bought, sum(paid_out) AS paid_out
FROM (SELECT currency, amount AS bought, 0 AS paid_out FROM payments.payments.payment_events
      WHERE client_ip_idx = {{index:ip:2001:db8:f4a:7d::66}} AND event_type = 'authorization' AND status = 'approved' AND amount > 10
      UNION ALL
      SELECT source_currency, 0, source_amount FROM payments.payments.payouts
      WHERE event_type = 'created' AND beneficiary_iban_idx = (
        SELECT first(beneficiary_iban_idx) FROM payments.payments.payouts WHERE beneficiary_email_idx = {{index:email:marek.dolan@example.com}}))
GROUP BY currency ORDER BY currency;
