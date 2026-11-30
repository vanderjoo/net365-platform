# Install: Quick Recharge switch, Home Adverts, balance sync, automatic location

Replace on the server: `app.py`, `index.html`, `admin.html`, `net365_smartshare.py`. Add: `net365_homeads.py`. Restart once.

## Quick Recharge through VTpass (admin.html > Provider Routing, top card)
Two buttons: "VTpass first, Reloadly on standby" and "Reloadly first, VTpass on standby". Switch back any time; it applies to the next order.
The VTpass button is greyed out, with the reason shown, until the server has `PROVIDER_ROUTER_ENABLED=true`, the VTpass keys, and VTpass switched on.
The fix in app.py: paying Quick Recharge from the wallet used to call Reloadly directly and ignore the admin setting. It now follows the switch.
Reloadly is only tried if the first processor definitely did not accept the order. If the outcome is unknown the debit is kept for review, never refunded or retried.
Still direct to Reloadly: scheduled payments and bulk recharge (not changed in this batch).

## Customer balance
Stored in the `wallets` table (user_id, currency, balance). Check one customer:
`SELECT currency, balance FROM wallets WHERE user_id = ?;` and every movement: `SELECT * FROM wallet_transactions WHERE user_id = ? ORDER BY id DESC LIMIT 20;`
The page read the balance once when it opened, so a second browser showed an older number. It now refreshes when the tab is focused, after each payment, and has a refresh button.

## Automatic location
Order: customer's own choice, Cloudflare country header, a lookup on the visitor's IP (via ip_intel, cached 6 hours), timezone, language, Nigeria. Private addresses are never looked up.

## Home Adverts (admin.html > Home Adverts)
Slider under Ask Net365. The chat animation is the default slide. Add Net365 messages or partner adverts (shown as "Sponsored"), by country and date, with views and clicks. Only https:// or /path links are accepted.
Tables are created on start: `home_ads`, `home_ad_settings`. app.py calls `init_homeads(...)` next to the profile module.

## Ask Net365 questions
About 20 everyday situations (paid but not received, wrong number, refund, token, balance, support, safety, and so on) with buttons to the right screen. Answers only describe what the app does; refund and timing policy is not stated, it sends people to Transactions and support.
