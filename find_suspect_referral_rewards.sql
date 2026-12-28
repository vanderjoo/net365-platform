-- Read-only. Run against a COPY of the live database.
-- Lists referral rewards that do not match a successful purchase by the referred customer.
-- A listed row needs review; it is not proof of abuse on its own.
SELECT r.id, r.paid_at, r.referrer_id, r.referred_id, r.transaction_reference,
       r.transaction_amount AS claimed_amount, t.amount AS recorded_amount,
       t.status, t.tx_type, r.reward_amount, r.reward_currency
FROM referral_rewards r
LEFT JOIN transactions t
       ON t.reference = r.transaction_reference AND t.user_id = r.referred_id
WHERE t.id IS NULL
   OR t.status NOT IN ('fulfilled', 'completed')
   OR t.tx_type IN ('wallet_funding', 'wallet_deposit', 'transfer', 'referral')
   OR ABS(t.amount - r.transaction_amount) > 0.01
ORDER BY r.paid_at DESC;
