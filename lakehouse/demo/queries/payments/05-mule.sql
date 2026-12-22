-- user: pam
-- title: Which bank accounts are paid under several names?
-- say: One IBAN, several beneficiaries: visible from the indexes alone, then revealed.
SELECT detok(iban_tok, 'FRD-2002') AS iban, names, payouts, first_paid, last_paid
FROM (SELECT first(beneficiary_iban_tok) AS iban_tok, count(DISTINCT beneficiary_name_idx) AS names, count(DISTINCT payout_id) AS payouts,
             min(event_time) AS first_paid, max(event_time) AS last_paid
      FROM payments.payments.payouts WHERE beneficiary_iban_idx IS NOT NULL
      GROUP BY beneficiary_iban_idx HAVING count(DISTINCT beneficiary_name_idx) > 1
      ORDER BY names DESC, payouts DESC LIMIT 10)
ORDER BY names DESC, payouts DESC;
