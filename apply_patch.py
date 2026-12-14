"""Apply the WhatsApp channel-fee + message-meter patch to copies of server.js and app.py.
Every replacement asserts it matched the expected number of places, so a changed file fails loudly."""
import re
import sys


def sub(text, old, new, count=1, label=""):
    n = text.count(old)
    if n != count:
        sys.exit(f"PATCH FAILED ({label or old[:50]!r}): expected {count} match(es), found {n}")
    return text.replace(old, new)


# ------------------------------------------------------------------ server.js
js = open("server.js", encoding="utf-8").read()

js = sub(js,
"const feeFor = (amount) => Math.max(Math.round(amount * FEE_PERCENT) / 100, FEE_MIN_NGN);\n",
"""// WhatsApp only: Meta bills every message Net365 sends there (Telegram is free), so a flat WhatsApp fee can be added.
// WA_FEE_FLAT_NGN=0 (default) changes nothing. WA_FEE_WAIVE_ABOVE_NGN waives it on big tickets whose margin already covers
// the messages (0 = never waive). MUST equal the same two values on the Flask side or the server refuses the payment.
const WA_FEE_FLAT_NGN = Number(env('WA_FEE_FLAT_NGN', 0));
const WA_FEE_WAIVE_ABOVE_NGN = Number(env('WA_FEE_WAIVE_ABOVE_NGN', 0));
const waSurcharge = (amount, wa) => {
  if (!wa || isTg(wa) || !(WA_FEE_FLAT_NGN > 0)) return 0;
  if (WA_FEE_WAIVE_ABOVE_NGN > 0 && Number(amount) >= WA_FEE_WAIVE_ABOVE_NGN) return 0;
  return WA_FEE_FLAT_NGN;
};
const feeFor = (amount, wa) => Math.round((Math.max(Math.round(amount * FEE_PERCENT) / 100, FEE_MIN_NGN) + waSurcharge(amount, wa)) * 100) / 100;
""", label="feeFor")

# every NGN call site has `wa` in scope
js = sub(js, "const fee = v.product === 'jamb' ? 0 : feeFor(amount);", "const fee = v.product === 'jamb' ? 0 : feeFor(amount, wa);", label="svcConfirm")
js = sub(js, "const fee = feeFor(v.plan.price);", "const fee = feeFor(v.plan.price, wa);", label="insConfirm")
js = sub(js, "d.utilityFee = feeFor(amount);", "d.utilityFee = feeFor(amount, wa);", label="quickCard")
js = sub(js, "const fee = amt ? feeFor(amt) : 0;", "const fee = amt ? feeFor(amt, wa) : 0;", label="elecCard")
js = sub(js, "d.utilityFee = feeFor(amt);", "d.utilityFee = feeFor(amt, wa);", label="ecPay")
js = sub(js, "s.data.fee = feeFor(amount); s.data.total", "s.data.fee = feeFor(amount, wa); s.data.total", label="airConfirm")
js = sub(js, "s.data.utilityFee = feeFor(amount);", "s.data.utilityFee = feeFor(amount, wa);", label="handleMessage bill")
assert len(re.findall(r"feeFor\([^)]*\)", js)) >= 7

# message meter: counts every delivered WhatsApp message (the unit Meta bills)
js = sub(js,
"""async function graph(payload) {
  const url = `${GRAPH_BASE}/${GRAPH_VERSION}/${PHONE_NUMBER_ID}/messages`;
  return axios.post(url, { messaging_product: 'whatsapp', recipient_type: 'individual', ...payload }, {
    headers: { Authorization: `Bearer ${ACCESS_TOKEN}`, 'Content-Type': 'application/json' },
    timeout: 15000,
  });
}
""",
"""// Cost meter (in memory, resets on restart). GET /internal/wa-cost shows messages, purchases and cost per purchase.
const WA_MSG_COST_NGN = Number(env('WA_MSG_COST_NGN', 14));        // about US$0.0101 at N1,340; check Meta's rate card
const WA_CHAT_DAILY_ALERT = Number(env('WA_CHAT_DAILY_ALERT', 40)); // log a warning when one chat passes this many a day
const waMeter = { day: '', msgs: 0, completions: 0, perChat: new Map() };
function waMeterTick(to, kind) {
  const day = new Date().toISOString().slice(0, 10);
  if (waMeter.day !== day) { waMeter.day = day; waMeter.msgs = 0; waMeter.completions = 0; waMeter.perChat = new Map(); }
  if (kind === 'completion') { waMeter.completions += 1; return; }
  waMeter.msgs += 1;
  const n = (waMeter.perChat.get(to) || 0) + 1;
  waMeter.perChat.set(to, n);
  if (n === WA_CHAT_DAILY_ALERT) log('⚠️ chat passed the daily WhatsApp message alert', mask(to), n);
}
async function graph(payload) {
  const url = `${GRAPH_BASE}/${GRAPH_VERSION}/${PHONE_NUMBER_ID}/messages`;
  const r = await axios.post(url, { messaging_product: 'whatsapp', recipient_type: 'individual', ...payload }, {
    headers: { Authorization: `Bearer ${ACCESS_TOKEN}`, 'Content-Type': 'application/json' },
    timeout: 15000,
  });
  try { waMeterTick(payload.to); } catch (e) { /* the meter must never break a send */ }
  return r;
}
""", label="graph")

# lean mode on WhatsApp: skip the extras that cost a message each
js = sub(js,
"const RECEIPT_SHARE = !/^(0|false|no|off)$/i.test(env('RECEIPT_SHARE', 'true'));\n",
"""const RECEIPT_SHARE = !/^(0|false|no|off)$/i.test(env('RECEIPT_SHARE', 'true'));
// WhatsApp only: WA_LEAN=true (default) drops the separate "send this receipt on" message and asks for a rating on 1 in
// WA_RATING_EVERY purchases instead of every one. Each of those is a billed message. WA_LEAN=false restores the old behaviour.
const WA_LEAN = !/^(0|false|no|off)$/i.test(env('WA_LEAN', 'true'));
const WA_RATING_EVERY = Math.max(1, Number(env('WA_RATING_EVERY', 5)));
""", label="lean consts")

js = sub(js,
"  try { await sendReceiptShare(wa, n); } catch (e) { log('receipt share failed', e.message); }\n"
"  if (n.rate_ref && ['topup', 'utility', 'giftcard'].includes(n.kind || 'topup')) {\n",
"""  if (!isTg(wa) && ['topup', 'utility', 'giftcard', 'merchant'].includes(n.kind || 'topup')) { try { waMeterTick(wa, 'completion'); } catch (e) { /* meter only */ } }
  const waLean = WA_LEAN && !isTg(wa);
  if (!waLean) { try { await sendReceiptShare(wa, n); } catch (e) { log('receipt share failed', e.message); } }
  if (n.rate_ref && ['topup', 'utility', 'giftcard'].includes(n.kind || 'topup') && (!waLean || Math.random() < 1 / WA_RATING_EVERY)) {
""", label="completion extras")

js = sub(js,
"app.post('/internal/notify', (req, res) => {",
"""app.get('/internal/wa-cost', (req, res) => {
  const given = Buffer.from(String(req.headers['x-bot-secret'] || ''));
  const want = Buffer.from(String(BOT_SECRET || ''));
  if (!want.length || given.length !== want.length || !crypto.timingSafeEqual(given, want)) return res.status(403).json({ ok: false });
  const per = waMeter.completions ? waMeter.msgs / waMeter.completions : null;
  const top = [...waMeter.perChat.entries()].sort((a, b) => b[1] - a[1]).slice(0, 5).map(([k, v]) => ({ chat: mask(k), msgs: v }));
  res.json({ ok: true, day: waMeter.day, messages: waMeter.msgs, purchases: waMeter.completions,
    msgs_per_purchase: per === null ? null : Number(per.toFixed(1)),
    est_cost_ngn: Math.round(waMeter.msgs * WA_MSG_COST_NGN),
    est_cost_per_purchase_ngn: per === null ? null : Math.round(per * WA_MSG_COST_NGN),
    wa_fee_flat_ngn: WA_FEE_FLAT_NGN, wa_fee_waive_above_ngn: WA_FEE_WAIVE_ABOVE_NGN, busiest_chats: top });
});

app.post('/internal/notify', (req, res) => {""", label="cost endpoint")

open("out/server.js", "w", encoding="utf-8").write(js)

# ------------------------------------------------------------------ app.py
py = open("app.py", encoding="utf-8").read()

py = sub(py,
'''def server_fee_for(service_amount, currency="NGN"):
    """THE fee rule (server-authoritative). Customer pays airtime + this fee.
    FEE_PERCENT (default 2.5) of the airtime; FEE_MIN_NGN (default 0) is a floor for NGN only."""
    pct = _env_float("FEE_PERCENT", 2.5)
    fee = float(service_amount) * pct / 100.0
    if str(currency or "").upper() == "NGN":
        fee = max(fee, _env_float("FEE_MIN_NGN", 0))
    return round(fee, 2)
''',
'''def channel_surcharge(service_amount, currency="NGN", channel=None):
    """Flat extra fee for WhatsApp purchases only (Meta bills each message Net365 sends there; Telegram and the web cost
    nothing per message). WA_FEE_FLAT_NGN=0 (default) means no surcharge. WA_FEE_WAIVE_ABOVE_NGN waives it on large tickets
    whose margin already covers the messages (0 = never waive). Must equal the same two values in the bot (server.js)."""
    if str(channel or "").strip().lower() != "whatsapp" or str(currency or "").upper() != "NGN":
        return 0.0
    flat = _env_float("WA_FEE_FLAT_NGN", 0)
    if flat <= 0:
        return 0.0
    waive = _env_float("WA_FEE_WAIVE_ABOVE_NGN", 0)
    try:
        if waive > 0 and float(service_amount) >= waive:
            return 0.0
    except (TypeError, ValueError):
        return 0.0
    return round(flat, 2)


def server_fee_for(service_amount, currency="NGN", channel=None):
    """THE fee rule (server-authoritative). Customer pays airtime + this fee.
    FEE_PERCENT (default 2.5) of the airtime; FEE_MIN_NGN (default 0) is a floor for NGN only.
    channel="whatsapp" adds the optional WhatsApp surcharge (see channel_surcharge)."""
    pct = _env_float("FEE_PERCENT", 2.5)
    fee = float(service_amount) * pct / 100.0
    if str(currency or "").upper() == "NGN":
        fee = max(fee, _env_float("FEE_MIN_NGN", 0))
    fee += channel_surcharge(service_amount, currency, channel)
    return round(fee, 2)
''', label="server_fee_for")

py = sub(py,
'''        pct = _env_float("FEE_PERCENT", 2.5)
        service_amount = round(total_amount / (1 + pct / 100.0), 2)
        if currency == "NGN":
            floor = _env_float("FEE_MIN_NGN", 0)
            if total_amount - service_amount < floor:
                service_amount = round(total_amount - floor, 2)
''',
'''        pct = _env_float("FEE_PERCENT", 2.5)
        _flat = channel_surcharge(total_amount, currency, (data or {}).get("source"))
        service_amount = round((total_amount - _flat) / (1 + pct / 100.0), 2)
        if currency == "NGN":
            floor = _env_float("FEE_MIN_NGN", 0)
            if total_amount - service_amount < floor + _flat:
                service_amount = round(total_amount - floor - _flat, 2)
''', label="invert")

py = sub(py,
"    required = server_fee_for(service_amount, currency)\n    allowed_discount = 0.0\n",
'    required = server_fee_for(service_amount, currency, channel=(data or {}).get("source"))\n    allowed_discount = 0.0\n',
label="required")

py = sub(py,
'fee = 0.0 if product == "jamb" else (server_fee_for(amount, "NGN") if src in ("telegram", "whatsapp") else 0.0)',
'fee = 0.0 if product == "jamb" else (server_fee_for(amount, "NGN", channel=src) if src in ("telegram", "whatsapp") else 0.0)',
label="education")
py = sub(py,
'fee = server_fee_for(amount, "NGN") if src in ("telegram", "whatsapp") else 0.0',
'fee = server_fee_for(amount, "NGN", channel=src) if src in ("telegram", "whatsapp") else 0.0',
count=2, label="bills/insurance")
py = sub(py,
'                _svc_fee = server_fee_for(amount, "NGN")\n            _charge = round(amount + _svc_fee, 2)',
'                _svc_fee = server_fee_for(amount, "NGN", channel=_chat_src)\n            _charge = round(amount + _svc_fee, 2)',
label="utility init")

open("out/app.py", "w", encoding="utf-8").write(py)
print("patched OK")
