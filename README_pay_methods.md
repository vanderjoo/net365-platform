# Net365 Pay methods: pay without typing a card

Everything is OFF until you switch it on. Nothing about today's checkout changes until then.

## What customers get
At payment time (mobile app, website, Telegram, WhatsApp) a "How would you like to pay?" choice appears:
- **Bank transfer**: a one-time account number for this order only (valid 30 min by default), shown on a Net365 page with timer and copy buttons, and inside Telegram/WhatsApp. Delivery is automatic when Paystack confirms.
- **Bank USSD**, **Pay with bank**: Paystack's page opens directly on that method.
- **Google Pay**: Paystack's secure card page, where the Google Pay button appears once Paystack has enabled it.
- **Card**: unchanged. "See every option on Paystack" gives the normal full page.
No balance is stored. Net365 never sees card numbers.

## Files (put next to app.py)
net365_paychannels.py (new), app.py, admin.html, mobile.html, index.html, server.js (bot), test_paychannels.py.

## Turn it on (in this order)
1. Deploy the files and restart. Log should show: "Pay methods module loaded".
2. Paystack dashboard: Settings > Preferences > Payment channels. Enable Pay with Transfer, USSD, Pay with Bank, Google Pay if listed.
3. Admin > **Pay methods** > click **Test with Paystack** on each method. Green means Paystack accepted it. Red shows Paystack's own message (usually "not enabled on your account": ask Paystack support).
4. Tick the methods that passed, tick "Show the choice to customers", Save.
5. Optional: a branded address such as https://pay.net365co.com (must forward to this app) so the transfer page link looks familiar.
6. Test on staging with a real N100 top-up by bank transfer before production. Bot: set PAY_METHODS=0 on the bot service to hide the choice there only.

## Safety
- Master switch off = identical behaviour to before. Inline transfer failing falls back to Paystack's own page.
- Business payments with a Paystack subaccount/split are never sent inline (so splits are not bypassed).
- Confirmation uses the same Paystack webhook and verify path as card payments.
- Admin > Pay methods shows usage and the last problems.

## Tested (mocked Paystack, no real money)
32 server tests, real PaymentProcessor hook, browser test of the picker and transfer page, 14 bot checks. WhatsApp list message is written but not exercised against Meta: test it once on staging.
