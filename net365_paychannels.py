"""
Net365 pay methods: let customers pay without typing a card.

What it adds (everything is OFF until the admin switches it on, and every part fails soft to today's behaviour)
  * Bank transfer  - a one-time account number for THIS order only (Paystack "Pay with Transfer"), shown on a Net365 page and inside
                     Telegram/WhatsApp. The customer pays from their own banking app; delivery is automatic when Paystack confirms.
  * Bank USSD      - Paystack's hosted page opened straight on USSD.
  * Pay with bank  - Paystack's hosted page opened straight on "Pay with Bank".
  * Google Pay     - Paystack's secure card page, where the Google Pay button appears once Paystack has enabled it for the account.
  * Card           - unchanged; always available.

How it plugs in (one small hook, no change to any purchase route)
  PaymentProcessor.init_paystack_payment() calls apply(...). If the customer picked a method (header X-Pay-Channel or body pay_channel)
  AND the admin enabled it, the Paystack request is restricted to that channel, or for bank transfer the account is created inline.
  Any problem returns None and the normal Paystack checkout is created exactly as before.

No wallet, no stored balance, no card data: each order is paid on its own, and Net365 never sees a card number.
"""
import html
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta

import requests
from flask import Response, has_request_context, jsonify, request

logger = logging.getLogger(__name__)

PAYSTACK = "https://api.paystack.co"

# key, label, one-line help, icon, Paystack channels to open
METHODS = [
    ("bank_transfer", "Bank transfer", "Pay from your own banking app. No card, no link to trust.", "🏦", ["bank_transfer"]),
    ("ussd", "Bank USSD", "Dial a short code on any phone. No data needed.", "📞", ["ussd"]),
    ("bank", "Pay with bank", "Approve the payment from your bank account.", "🏛️", ["bank"]),
    ("google_pay", "Google Pay", "One tap with a card saved in Google Wallet.", "📲", ["card"]),
    ("card", "Card", "Visa, Mastercard or Verve on Paystack's secure page.", "💳", ["card"]),
]
KEYS = [m[0] for m in METHODS]
CHANNELS = {m[0]: m[4] for m in METHODS}

DEFAULTS = {
    "enabled": "0",
    "m_bank_transfer": "0", "m_ussd": "0", "m_bank": "0", "m_google_pay": "0", "m_card": "1",
    "show_all": "1",
    "transfer_inline": "1", "transfer_minutes": "30",
    "pay_base_url": "",
    "trust": "You pay on Paystack's secure system. Net365 never sees your card number, PIN or bank login.",
}

_settings_cache = {"at": 0.0, "v": None}
_verify_cache = {}
_lock = threading.Lock()
_DB = {"db": None}


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _conn():
    db = _DB["db"]
    c = db.get_db_connection()
    try:
        c.row_factory = __import__("sqlite3").Row
        c.execute("PRAGMA busy_timeout=8000")
    except Exception:
        pass
    return c


def _ensure_tables():
    c = _conn()
    try:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS pc_settings (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS pc_transfers (
            reference TEXT PRIMARY KEY, amount REAL, bank TEXT, account_number TEXT, account_name TEXT,
            expires_ts REAL, callback_url TEXT, paid_at TEXT, created_at TEXT);
        CREATE TABLE IF NOT EXISTS pc_log (id INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT, channel TEXT, mode TEXT, ok INTEGER, note TEXT, created_at TEXT);
        CREATE INDEX IF NOT EXISTS ix_pc_log_t ON pc_log(id);
        """)
        for k, v in DEFAULTS.items():
            c.execute("INSERT OR IGNORE INTO pc_settings(k, v) VALUES(?,?)", (k, v))
        c.commit()
    finally:
        c.close()


def settings(fresh=False):
    """All settings as strings, cached for 20 seconds. Falls back to defaults if the table cannot be read."""
    now = time.time()
    if not fresh and _settings_cache["v"] is not None and now - _settings_cache["at"] < 20:
        return _settings_cache["v"]
    out = dict(DEFAULTS)
    try:
        c = _conn()
        try:
            for r in c.execute("SELECT k, v FROM pc_settings"):
                out[r["k"]] = r["v"] if r["v"] is not None else ""
        finally:
            c.close()
    except Exception:
        logger.warning("pay channel settings unreadable, using defaults", exc_info=True)
        out["enabled"] = "0"
    _settings_cache["v"], _settings_cache["at"] = out, now
    return out


def _log(reference, channel, mode, ok, note=""):
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO pc_log(reference, channel, mode, ok, note, created_at) VALUES(?,?,?,?,?,?)",
                      (str(reference or "")[:80], channel, mode, 1 if ok else 0, str(note or "")[:300], _now()))
            c.commit()
        finally:
            c.close()
    except Exception:
        pass


def enabled_methods(s=None):
    s = s or settings()
    if s.get("enabled") != "1":
        return []
    return [m for m in METHODS if s.get("m_" + m[0]) == "1"]


def requested_channel():
    """The method the customer picked for THIS request, only if it is switched on. None means 'do what you always did'."""
    try:
        if not has_request_context():
            return None
        raw = request.headers.get("X-Pay-Channel") or ""
        if not raw:
            d = request.get_json(silent=True)
            if isinstance(d, dict):
                raw = d.get("pay_channel") or ""
        raw = str(raw).strip().lower()
        if not raw or raw == "all" or raw not in KEYS:
            return None
        s = settings()
        if s.get("enabled") != "1" or s.get("m_" + raw) != "1":
            return None
        return raw
    except Exception:
        return None


def _find(obj, *names):
    """First value for any of these keys, searching nested dicts."""
    if isinstance(obj, dict):
        for n in names:
            v = obj.get(n)
            if v not in (None, "", {}):
                return v
        for v in obj.values():
            r = _find(v, *names)
            if r not in (None, ""):
                return r
    return None


def charge_transfer(secret, email, amount_kobo, reference, callback_url, page_base):
    """Create a one-time account number for this order (Paystack Charge API, bank_transfer). Returns (page_url, error)."""
    s = settings()
    try:
        mins = max(15, min(480, int(float(s.get("transfer_minutes") or 30))))
    except (TypeError, ValueError):
        mins = 30
    exp = datetime.utcnow() + timedelta(minutes=mins)
    body = {"email": email, "amount": str(int(amount_kobo)), "reference": reference,
            "bank_transfer": {"account_expires_at": exp.strftime("%Y-%m-%dT%H:%M:%S.000Z")}}
    try:
        r = requests.post(PAYSTACK + "/charge", headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"}, json=body, timeout=25)
        try:
            j = r.json()
        except Exception:
            j = {}
        if r.status_code not in (200, 201) or not j.get("status"):
            return None, (j.get("message") or ("Paystack error %s" % r.status_code))
        d = j.get("data") or {}
        acct = _find(d, "account_number")
        if not acct:
            return None, "Paystack did not return an account number (is Pay with Transfer enabled on your account?)"
        name = _find(d, "account_name") or "Net365 / Paystack"
        bank = d.get("bank")
        bank = (bank.get("name") if isinstance(bank, dict) else bank) or _find(d, "bank_name") or "Bank"
        exp_ts = (exp - datetime(1970, 1, 1)).total_seconds()
        raw_exp = _find(d, "account_expires_at", "expires_at")
        if raw_exp:
            try:
                t = datetime.strptime(str(raw_exp)[:19], "%Y-%m-%dT%H:%M:%S")
                exp_ts = (t - datetime(1970, 1, 1)).total_seconds()
            except Exception:
                pass
        c = _conn()
        try:
            c.execute("INSERT OR REPLACE INTO pc_transfers(reference, amount, bank, account_number, account_name, expires_ts, callback_url, created_at) VALUES(?,?,?,?,?,?,?,?)",
                      (reference, float(amount_kobo) / 100.0, str(bank), str(acct), str(name), exp_ts, callback_url, _now()))
            c.commit()
        finally:
            c.close()
        base = (s.get("pay_base_url") or os.getenv("PAY_BASE_URL") or page_base or "").rstrip("/")
        return "%s/pay/transfer/%s" % (base, reference), None
    except Exception as e:
        return None, "Could not reach Paystack: %s" % e


def apply(payload, extra, secret, email, amount_kobo, reference, callback_url, page_base):
    """Called by init_paystack_payment before it talks to Paystack. Returns a Net365 page URL when the account was created inline,
    otherwise None (after possibly restricting payload['channels']). Must never raise into the payment."""
    ch = requested_channel()
    if not ch:
        return None
    if "channels" in payload:
        return None
    s = settings()
    split = any(k in payload for k in ("subaccount", "split_code", "transaction_charge", "split", "bearer"))
    if ch == "bank_transfer" and s.get("transfer_inline") == "1" and not split:
        url, err = charge_transfer(secret, email, amount_kobo, reference, callback_url, page_base)
        if url:
            _log(reference, ch, "inline", True)
            return url
        _log(reference, ch, "hosted_fallback", False, err)
        logger.warning("Inline bank transfer failed, using Paystack's page instead: %s", err)
    payload["channels"] = list(CHANNELS[ch])
    _log(reference, ch, "hosted", True)
    return None


# ---------------------------------------------------------------- transfer status

def _paid_locally(db, reference):
    try:
        tx = db.get_transaction(reference)
        if tx and str(tx.get("status") or "").lower() in ("fulfilled", "completed", "success", "paid", "delivered"):
            return True
    except Exception:
        pass
    return False


def _paystack_status(reference):
    now = time.time()
    hit = _verify_cache.get(reference)
    if hit and now - hit[0] < 4:
        return hit[1]
    secret = os.getenv("PAYSTACK_SECRET_KEY")
    st = ""
    if secret:
        try:
            r = requests.get(PAYSTACK + "/transaction/verify/" + reference, headers={"Authorization": "Bearer " + secret}, timeout=15)
            if r.status_code == 200:
                st = str(((r.json() or {}).get("data") or {}).get("status") or "").lower()
        except Exception:
            st = ""
    _verify_cache[reference] = (now, st)
    if len(_verify_cache) > 500:
        for k in list(_verify_cache)[:250]:
            _verify_cache.pop(k, None)
    return st


def transfer_state(reference, check=True):
    c = _conn()
    try:
        row = c.execute("SELECT * FROM pc_transfers WHERE reference=?", (reference,)).fetchone()
    finally:
        c.close()
    if not row:
        return None
    left = int(max(0, row["expires_ts"] - (datetime.utcnow() - datetime(1970, 1, 1)).total_seconds()))
    paid = bool(row["paid_at"])
    status = ""
    if check and not paid:
        if _paid_locally(_DB["db"], reference):
            paid = True
        else:
            status = _paystack_status(reference)
            paid = status == "success"
        if paid:
            try:
                c = _conn()
                try:
                    c.execute("UPDATE pc_transfers SET paid_at=? WHERE reference=? AND paid_at IS NULL", (_now(), reference))
                    c.commit()
                finally:
                    c.close()
            except Exception:
                pass
    return {"reference": reference, "amount": row["amount"], "bank": row["bank"], "account_number": row["account_number"],
            "account_name": row["account_name"], "seconds_left": left, "expired": (left <= 0 and not paid), "paid": paid,
            "status": status, "callback_url": row["callback_url"]}


def _naira(n):
    return "₦{:,.2f}".format(float(n or 0))


def transfer_page(ref, st):
    s = settings()
    data = {"ref": ref, "amount": st["amount"], "bank": st["bank"], "acct": st["account_number"], "name": st["account_name"],
            "left": st["seconds_left"], "paid": st["paid"], "next": st["callback_url"] or "/", "trust": s.get("trust") or ""}
    blob = json.dumps(data).replace("</", "<\\/")
    return TRANSFER_HTML.replace("__DATA__", blob).replace("__AMOUNT__", html.escape(_naira(st["amount"])))


# ---------------------------------------------------------------- routes

def init_paychannels(app, db, login_required, admin_required):
    _DB["db"] = db
    try:
        _ensure_tables()
    except Exception as e:
        logger.error("Pay methods setup failed (payments are unaffected): %s", e, exc_info=True)

    @app.route("/api/pay/options", methods=["GET"], endpoint="pc_options")
    def _options():
        s = settings()
        ms = enabled_methods(s)
        out = []
        for key, label, sub, icon, _chs in ms:
            out.append({"key": key, "label": label, "sub": sub, "icon": icon, "recommended": key == "bank_transfer"})
        resp = jsonify({"success": True, "enabled": bool(out), "methods": out, "show_all": s.get("show_all") == "1", "trust": s.get("trust") or ""})
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.route("/pay/transfer/<reference>", methods=["GET"], endpoint="pc_transfer_page")
    def _page(reference):
        reference = re.sub(r"[^A-Za-z0-9_\-]", "", reference)[:80]
        st = transfer_state(reference, check=False)
        if not st:
            return Response("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><body style='font-family:system-ui;padding:30px'><h2>This payment page was not found</h2><p>Go back to Net365 and start the payment again.</p>", status=404, mimetype="text/html")
        return Response(transfer_page(reference, st), mimetype="text/html", headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})

    @app.route("/api/pay/transfer/<reference>", methods=["GET"], endpoint="pc_transfer_status")
    def _status(reference):
        reference = re.sub(r"[^A-Za-z0-9_\-]", "", reference)[:80]
        st = transfer_state(reference, check=True)
        if not st:
            return jsonify({"success": False, "error": "not_found"}), 404
        st = dict(st)
        base = (settings().get("pay_base_url") or os.getenv("PAY_BASE_URL") or "").rstrip("/") or request.host_url.rstrip("/")
        st["page_url"] = "%s/pay/transfer/%s" % (base, reference)
        st["success"] = True
        resp = jsonify(st)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.route("/net365-paychannel.js", methods=["GET"], endpoint="pc_picker_js")
    def _picker_js():
        return Response(PICKER_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    @app.route("/admin_paychannels.js", methods=["GET"], endpoint="pc_admin_js")
    def _admin_js():
        return Response(ADMIN_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    # ---- admin
    @app.route("/api/admin/paychannels", methods=["GET"], endpoint="pc_admin_get")
    @admin_required
    def _admin_get():
        s = settings(fresh=True)
        c = _conn()
        try:
            since = (datetime.utcnow() - timedelta(days=30)).strftime("%Y-%m-%d %H:%M:%S")
            use = [dict(r) for r in c.execute("SELECT channel, mode, ok, COUNT(*) n FROM pc_log WHERE created_at>=? GROUP BY channel, mode, ok", (since,))]
            errs = [dict(r) for r in c.execute("SELECT created_at, channel, mode, note, reference FROM pc_log WHERE ok=0 ORDER BY id DESC LIMIT 12")]
            tr = c.execute("SELECT COUNT(*) n, SUM(CASE WHEN paid_at IS NOT NULL THEN 1 ELSE 0 END) p FROM pc_transfers WHERE created_at>=?", (since,)).fetchone()
        finally:
            c.close()
        return jsonify({"success": True, "settings": s, "methods": [{"key": m[0], "label": m[1], "sub": m[2], "icon": m[3]} for m in METHODS],
                        "usage": use, "errors": errs, "transfers": {"created": tr["n"] or 0, "paid": tr["p"] or 0},
                        "has_key": bool(os.getenv("PAYSTACK_SECRET_KEY"))})

    @app.route("/api/admin/paychannels", methods=["POST"], endpoint="pc_admin_set")
    @admin_required
    def _admin_set():
        d = request.get_json(silent=True) or {}
        incoming = d.get("settings") or {}
        clean = {}
        for k, v in incoming.items():
            if k not in DEFAULTS:
                continue
            v = str(v if v is not None else "")
            if k == "transfer_minutes":
                try:
                    v = str(max(15, min(480, int(float(v)))))
                except ValueError:
                    v = "30"
            elif k == "pay_base_url":
                v = v.strip().rstrip("/")
                if v and not re.match(r"^https://[A-Za-z0-9.\-]+(:\d+)?$", v):
                    return jsonify({"success": False, "error": "Pay page address must look like https://pay.net365co.com"}), 400
            elif k == "trust":
                v = v.strip()[:240]
            elif k in DEFAULTS and DEFAULTS[k] in ("0", "1"):
                v = "1" if v in ("1", "true", "True", "on") else "0"
            clean[k] = v
        c = _conn()
        try:
            for k, v in clean.items():
                c.execute("INSERT OR REPLACE INTO pc_settings(k, v) VALUES(?,?)", (k, v))
            c.commit()
        finally:
            c.close()
        settings(fresh=True)
        return jsonify({"success": True})

    @app.route("/api/admin/paychannels/test", methods=["POST"], endpoint="pc_admin_test")
    @admin_required
    def _admin_test():
        """Ask Paystack for a N100 test checkout on the chosen method, so you can see at once whether the method is enabled on your account."""
        d = request.get_json(silent=True) or {}
        ch = str(d.get("channel") or "")
        if ch not in KEYS:
            return jsonify({"success": False, "error": "Unknown method"}), 400
        secret = os.getenv("PAYSTACK_SECRET_KEY")
        if not secret:
            return jsonify({"success": False, "error": "PAYSTACK_SECRET_KEY is not set on this server"}), 400
        ref = "PCTEST_%s_%s" % (datetime.utcnow().strftime("%Y%m%d%H%M%S"), os.urandom(3).hex().upper())
        email = str(d.get("email") or "test@net365co.com")[:120]
        if ch == "bank_transfer":
            url, err = charge_transfer(secret, email, 10000, ref, "/", request.host_url.rstrip("/"))
            if not url:
                return jsonify({"success": False, "error": err})
            st = transfer_state(ref, check=False)
            return jsonify({"success": True, "message": "Paystack created a one-time account (%s %s). Open the page to see how customers see it. Do not pay it." % (st["bank"], st["account_number"]), "url": url})
        body = {"email": email, "amount": 10000, "currency": "NGN", "reference": ref, "channels": CHANNELS[ch]}
        try:
            r = requests.post(PAYSTACK + "/transaction/initialize", headers={"Authorization": "Bearer " + secret, "Content-Type": "application/json"}, json=body, timeout=25)
            j = r.json() if r.content else {}
            if r.status_code == 200 and j.get("status"):
                return jsonify({"success": True, "message": "Paystack accepted the request. Open the page: the %s option must appear. If it does not, ask Paystack to enable it on your account." % dict((m[0], m[1]) for m in METHODS)[ch], "url": j["data"]["authorization_url"]})
            return jsonify({"success": False, "error": j.get("message") or ("Paystack error %s" % r.status_code)})
        except Exception as e:
            return jsonify({"success": False, "error": "Could not reach Paystack: %s" % e})

    logger.info("Pay methods module loaded (everything is OFF until enabled in the admin)")
    return {"requested_channel": requested_channel, "apply": apply}


# ---------------------------------------------------------------- pages and scripts

TRANSFER_HTML = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="robots" content="noindex"><meta name="theme-color" content="#0b1020"><title>Pay by bank transfer - Net365</title>
<style>
:root{--bg:#f3f6fb;--card:#fff;--ink:#0f1630;--mut:#5b6685;--line:#e3e8f3;--brand:#1f6bff;--ok:#12a36b;--warn:#d97706;--bad:#d03a3a}
@media (prefers-color-scheme:dark){:root{--bg:#0b1020;--card:#131b33;--ink:#eaf0ff;--mut:#9aa7cf;--line:#232f55}}
*{box-sizing:border-box}html,body{margin:0}body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink);min-height:100vh;padding:max(14px,env(safe-area-inset-top)) 14px 30px}
.wrap{max-width:460px;margin:0 auto}.top{display:flex;align-items:center;justify-content:space-between;margin:6px 0 14px}.logo{font-weight:900;font-size:20px;letter-spacing:.3px}.logo b{color:var(--brand)}
.lock{font-size:12px;color:var(--mut);display:flex;gap:5px;align-items:center}
.card{background:var(--card);border:1px solid var(--line);border-radius:20px;padding:18px;box-shadow:0 8px 30px rgba(20,30,70,.08)}
.amt{text-align:center;margin:2px 0 14px}.amt small{display:block;color:var(--mut);font-size:12.5px}.amt strong{font-size:34px;letter-spacing:-.5px}
.row{display:flex;align-items:center;justify-content:space-between;gap:10px;padding:12px 0;border-top:1px solid var(--line)}.row:first-of-type{border-top:0}
.row span{font-size:12px;color:var(--mut);display:block}.row b{font-size:17px;word-break:break-all}.acct{font-size:25px!important;letter-spacing:1.5px;font-variant-numeric:tabular-nums}
.cp{border:1px solid var(--line);background:transparent;color:var(--brand);font-weight:800;border-radius:10px;padding:8px 12px;cursor:pointer;font-size:13px}.cp.done{color:var(--ok)}
.timer{display:flex;align-items:center;gap:10px;margin:14px 0 6px}.bar{flex:1;height:8px;border-radius:9px;background:var(--line);overflow:hidden}.bar i{display:block;height:100%;width:100%;background:linear-gradient(90deg,#35e0a1,#2fd7e6);transition:width 1s linear}
.t{font-variant-numeric:tabular-nums;font-weight:800;font-size:14px;min-width:48px;text-align:right}
.note{font-size:13px;color:var(--mut);line-height:1.5;margin:8px 0}.exact{background:rgba(217,119,6,.12);border:1px solid rgba(217,119,6,.35);border-radius:12px;padding:10px 12px;font-size:13px;margin:10px 0}
ol{margin:10px 0 4px 18px;padding:0;font-size:14px;line-height:1.7}.go{width:100%;border:0;border-radius:14px;padding:14px;font-weight:900;font-size:15px;color:#fff;background:linear-gradient(135deg,#1f6bff,#6a3dff);cursor:pointer;margin-top:12px}
.go:disabled{opacity:.6}.status{display:flex;gap:9px;align-items:center;justify-content:center;font-size:14px;font-weight:700;margin:14px 0 2px}.dot{width:10px;height:10px;border-radius:50%;background:var(--warn);animation:p 1.2s infinite}
@keyframes p{0%,100%{opacity:.35;transform:scale(.8)}50%{opacity:1;transform:scale(1.15)}}
.ok .dot{background:var(--ok);animation:none}.bad .dot{background:var(--bad);animation:none}.trust{font-size:12px;color:var(--mut);text-align:center;margin-top:14px;line-height:1.5}
.alt{text-align:center;margin-top:10px;font-size:13px}.alt a{color:var(--brand);font-weight:700;text-decoration:none}
</style></head><body><div class="wrap">
<div class="top"><div class="logo">Net<b>365</b></div><div class="lock">🔒 Secure bank transfer</div></div>
<div class="card" id="card">
 <div class="amt"><small>Send exactly</small><strong id="amt">__AMOUNT__</strong></div>
 <div class="row"><div><span>Bank</span><b id="bank"></b></div></div>
 <div class="row"><div><span>Account number</span><b class="acct" id="acct"></b></div><button class="cp" data-c="acct">Copy</button></div>
 <div class="row"><div><span>Account name</span><b id="name"></b></div><button class="cp" data-c="name">Copy</button></div>
 <div class="timer"><div class="bar"><i id="bar"></i></div><div class="t" id="t">--:--</div></div>
 <div class="exact">This account is for <b>this order only</b>. Send the exact amount above, or it cannot be matched.</div>
 <ol><li>Open your banking app and choose <b>Transfer</b>.</li><li>Paste the account number and pick the bank shown.</li><li>Pay the exact amount. We confirm it automatically and deliver.</li></ol>
 <div class="status" id="st"><span class="dot"></span><span id="stx">Waiting for your transfer…</span></div>
 <button class="go" id="chk">I have paid</button>
 <div class="alt"><a href="/" id="back">Pay another way</a></div>
</div>
<div class="trust" id="trust"></div>
</div>
<script>
(function(){
 var D=__DATA__, $=function(i){return document.getElementById(i)}, total=Math.max(1,D.left||1800), left=D.left, done=false, busy=false;
 $('bank').textContent=D.bank; $('acct').textContent=D.acct; $('name').textContent=D.name; $('trust').textContent=D.trust;
 var cps=document.querySelectorAll('.cp');
 for(var i=0;i<cps.length;i++)cps[i].addEventListener('click',function(){var b=this,v=$(b.getAttribute('data-c')).textContent;
  function ok(){b.textContent='Copied';b.className='cp done';setTimeout(function(){b.textContent='Copy';b.className='cp'},1600)}
  if(navigator.clipboard&&navigator.clipboard.writeText){navigator.clipboard.writeText(v).then(ok,function(){legacy(v);ok()})}else{legacy(v);ok()}});
 function legacy(v){try{var t=document.createElement('textarea');t.value=v;t.style.position='fixed';t.style.opacity='0';document.body.appendChild(t);t.select();document.execCommand('copy');document.body.removeChild(t)}catch(e){}}
 function paint(){var m=Math.floor(left/60),s=left%60;$('t').textContent=(m<10?'0':'')+m+':'+(s<10?'0':'')+s;$('bar').style.width=Math.max(0,Math.min(100,left/total*100))+'%'}
 function success(){if(done)return;done=true;$('st').className='status ok';$('stx').textContent='Payment received. Taking you back…';$('chk').disabled=true;setTimeout(function(){location.href=D.next||'/'},1100)}
 function expired(){if(done)return;$('st').className='status bad';$('stx').textContent='This account has expired. Please do not pay it. Go back and start again.';$('chk').disabled=true;$('chk').style.display='none'}
 function check(manual){if(busy||done)return;busy=true;if(manual){$('chk').textContent='Checking…';}
  fetch('/api/pay/transfer/'+encodeURIComponent(D.ref),{cache:'no-store'}).then(function(r){return r.json()}).then(function(j){busy=false;$('chk').textContent='I have paid';
   if(!j||!j.success)return; if(j.paid)return success(); left=j.seconds_left; paint(); if(j.expired)return expired(); if(manual)$('stx').textContent='Not received yet. Banks can take a minute. We keep checking.';
  }).catch(function(){busy=false;$('chk').textContent='I have paid'})}
 $('chk').addEventListener('click',function(){check(true)});
 if(D.paid)return success(); paint(); if(left<=0)return expired();
 setInterval(function(){if(done)return;left=Math.max(0,left-1);paint();if(left<=0)check(false)},1000);
 setInterval(function(){if(!document.hidden)check(false)},5000);
 document.addEventListener('visibilitychange',function(){if(!document.hidden)check(false)});
 check(false);
})();
</script></body></html>"""


PICKER_JS = r"""(function(){
  if (window.N3Pay) return; var OPT = null, at = 0, pending = null, shown = null;
  function load(){
    if (OPT && Date.now() - at < 60000) return Promise.resolve(OPT);
    if (pending) return pending;
    pending = fetch('/api/pay/options', {credentials: 'same-origin', cache: 'no-store'}).then(function(r){ return r.ok ? r.json() : null; })
      .then(function(d){ OPT = d; at = Date.now(); pending = null; return d; }).catch(function(){ pending = null; return null; });
    return pending;
  }
  function last(){ try { return localStorage.getItem('n3pc_last') || ''; } catch (e) { return ''; } }
  function remember(k){ try { localStorage.setItem('n3pc_last', k); } catch (e) {} }
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function css(){
    if (document.getElementById('n3pc-css')) return;
    var s = document.createElement('style'); s.id = 'n3pc-css';
    s.textContent = '#n3pc{position:fixed;inset:0;z-index:2147483000;display:flex;align-items:flex-end;justify-content:center;background:rgba(6,10,24,.55);backdrop-filter:blur(3px);-webkit-backdrop-filter:blur(3px);animation:n3pcf .18s ease}'
    + '@keyframes n3pcf{from{opacity:0}to{opacity:1}}@keyframes n3pcu{from{transform:translateY(40px);opacity:.4}to{transform:none;opacity:1}}'
    + '#n3pc .bx{width:100%;max-width:520px;max-height:92vh;overflow:auto;background:var(--card,#fff);color:var(--ink,#0f1630);border-radius:22px 22px 0 0;padding:16px 16px calc(18px + env(safe-area-inset-bottom));position:relative;animation:n3pcu .24s cubic-bezier(.2,.8,.2,1);box-shadow:0 -14px 50px rgba(0,0,0,.35)}'
    + '@media (min-width:700px){#n3pc{align-items:center}#n3pc .bx{border-radius:22px}}'
    + '#n3pc h3{margin:2px 34px 4px 0;font-size:18px}#n3pc .sub{font-size:12.5px;opacity:.75;margin:0 0 10px;line-height:1.45}'
    + '#n3pc .x{position:absolute;right:10px;top:8px;width:34px;height:34px;border:0;border-radius:50%;background:rgba(128,128,150,.18);color:inherit;font-size:20px;cursor:pointer;line-height:1}'
    + '#n3pc .m{display:flex;align-items:center;gap:12px;width:100%;text-align:left;padding:12px;margin:8px 0;border-radius:16px;border:1.5px solid rgba(128,128,150,.28);background:transparent;color:inherit;cursor:pointer;font:inherit;transition:transform .12s,border-color .12s,background .12s}'
    + '#n3pc .m:hover,#n3pc .m:focus-visible{border-color:#1f6bff;background:rgba(31,107,255,.07);outline:0}#n3pc .m:active{transform:scale(.985)}'
    + '#n3pc .ic{flex:0 0 42px;height:42px;border-radius:13px;display:grid;place-items:center;font-size:22px;background:rgba(31,107,255,.12)}'
    + '#n3pc .tt{font-weight:800;font-size:15px;display:flex;gap:6px;align-items:center;flex-wrap:wrap}#n3pc .ds{font-size:12.5px;opacity:.72;margin-top:2px;line-height:1.35}'
    + '#n3pc .ch{font-size:10.5px;font-weight:800;border-radius:20px;padding:2px 8px;background:#12a36b;color:#fff}#n3pc .ch.l{background:#6a3dff}'
    + '#n3pc .tr{font-size:12px;opacity:.8;margin:12px 2px 2px;line-height:1.5;text-align:center}#n3pc .all{display:block;margin:6px auto 0;border:0;background:none;color:#1f6bff;font-weight:700;font-size:13px;cursor:pointer}';
    document.head.appendChild(s);
  }
  function show(d){
    if (shown) return shown;
    shown = new Promise(function(resolve){
      css();
      var ov = document.createElement('div'); ov.id = 'n3pc'; ov.setAttribute('role', 'dialog'); ov.setAttribute('aria-modal', 'true'); ov.setAttribute('aria-label', 'Choose how to pay');
      var lk = last();
      var items = d.methods.slice().sort(function(a, b){ return (b.key === lk) - (a.key === lk) || (b.recommended ? 1 : 0) - (a.recommended ? 1 : 0); });
      ov.innerHTML = '<div class="bx"><button class="x" data-back aria-label="Back">×</button><h3>How would you like to pay?</h3><p class="sub">Pick what is easiest. You pay for this order only, and nothing is stored.</p>'
        + items.map(function(m){ return '<button class="m" data-k="' + esc(m.key) + '"><span class="ic">' + esc(m.icon) + '</span><span><span class="tt">' + esc(m.label)
          + (m.key === lk ? ' <span class="ch l">Last used</span>' : (m.recommended ? ' <span class="ch">Easiest</span>' : '')) + '</span><span class="ds">' + esc(m.sub) + '</span></span></button>'; }).join('')
        + (d.show_all ? '<button class="all" data-k="all">See every option on Paystack</button>' : '')
        + '<div class="tr">🔒 ' + esc(d.trust || '') + '</div></div>';
      function done(v){ document.removeEventListener('keydown', key, true); if (ov.parentNode) ov.parentNode.removeChild(ov); shown = null; resolve(v); }
      function key(e){ if (e.key === 'Escape') { e.preventDefault(); done(null); } }
      ov.addEventListener('click', function(e){
        if (e.target === ov || (e.target.closest && e.target.closest('[data-back]'))) return done(null);
        var b = e.target.closest && e.target.closest('[data-k]'); if (!b) return;
        var k = b.getAttribute('data-k'); if (k !== 'all') remember(k); done(k === 'all' ? '' : k);
      });
      document.addEventListener('keydown', key, true);
      document.body.appendChild(ov);
      var f = ov.querySelector('.m'); if (f) try { f.focus({preventScroll: true}); } catch (e) {}
    });
    return shown;
  }
  /* Resolves '' (no choice needed: carry on as before), null (customer went back), or a method key such as 'bank_transfer'. */
  function choose(){
    if (shown) return shown;
    return load().then(function(d){
      if (!d || !d.enabled || !d.methods || !d.methods.length) return '';
      if (d.methods.length === 1) return d.methods[0].key === 'card' ? '' : d.methods[0].key;
      return show(d);
    }).catch(function(){ return ''; });
  }
  window.N3Pay = {choose: choose, options: load};
  load();
})();
"""


ADMIN_JS = r"""(function(){
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function post(p, b){ return api(p, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(b || {})}); }
  function toast(m){ if (typeof showToast === 'function') showToast(m); else alert(m); }
  var bd = 'border-top:1px solid var(--border-color,#e2e8f0);';
  var btn = function(label, fn, cls){ return '<button class="btn ' + (cls || 'btn-secondary') + '" style="padding:4px 10px;font-size:12px;margin:1px;" onclick="' + fn + '">' + label + '</button>'; };
  window.loadPayChannels = async function(){
    var host = document.getElementById('payChannelsPanel'); if (!host) return;
    var d = null; try { d = await api('/api/admin/paychannels'); } catch (e) {}
    if (!d || !d.success) { host.innerHTML = '<span style="color:#c93434">Could not load Pay methods. Make sure net365_paychannels.py is on the server and the app was restarted.</span>'; return; }
    var s = d.settings, use = {};
    d.usage.forEach(function(u){ var k = u.channel; use[k] = use[k] || {n: 0, bad: 0}; use[k].n += u.n; if (!u.ok) use[k].bad += u.n; });
    var rows = d.methods.map(function(m){
      var u = use[m.key] || {n: 0, bad: 0};
      return '<tr style="' + bd + '"><td style="padding:8px 4px;width:34px;"><input type="checkbox" id="pcm_' + m.key + '" ' + (s['m_' + m.key] === '1' ? 'checked' : '') + '></td>'
        + '<td><b>' + esc(m.icon) + ' ' + esc(m.label) + '</b><div style="font-size:12px;opacity:.7;">' + esc(m.sub) + '</div></td>'
        + '<td style="font-size:12px;">' + u.n + ' use(s) in 30 days' + (u.bad ? ' <span style="color:#c93434">· ' + u.bad + ' fell back</span>' : '') + '</td>'
        + '<td>' + btn('Test with Paystack', 'pcTest(\'' + m.key + '\')') + '</td></tr>'; }).join('');
    var errs = d.errors.length ? d.errors.map(function(e){ return '<div style="font-size:12px;' + bd + 'padding:4px 0;">' + esc(e.created_at) + ' · <b>' + esc(e.channel) + '</b> · ' + esc(e.mode) + ' · ' + esc(e.note) + '</div>'; }).join('') : '<div style="font-size:12px;opacity:.7;">No problems recorded.</div>';
    host.innerHTML = '<h3 style="margin:0 0 6px;">Pay methods</h3>'
      + '<div style="font-size:13px;opacity:.85;margin-bottom:8px;">Lets customers pay by bank transfer, USSD, Pay with bank, Google Pay or card, without storing any balance. Each method must also be enabled in your Paystack dashboard (Settings, Preferences, Payment channels). Use <b>Test with Paystack</b> to check each one before you switch it on.</div>'
      + (d.has_key ? '' : '<div style="color:#c93434;font-size:13px;margin-bottom:6px;">PAYSTACK_SECRET_KEY is not set on this server, so tests cannot run.</div>')
      + '<label style="font-size:14px;display:block;margin:6px 0;"><input type="checkbox" id="pc_enabled" ' + (s.enabled === '1' ? 'checked' : '') + '> <b>Show the "How would you like to pay?" choice to customers</b></label>'
      + '<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;"><th></th><th>Method (tick = offered)</th><th>Last 30 days</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
      + '<div style="display:flex;flex-wrap:wrap;gap:12px;margin-top:10px;align-items:flex-end;">'
      + '<label style="font-size:13px;"><input type="checkbox" id="pc_transfer_inline" ' + (s.transfer_inline === '1' ? 'checked' : '') + '> Show the transfer account on a Net365 page and in chat (recommended)</label>'
      + '<label style="font-size:12px;">Account valid for (minutes, 15 to 480)<br><input class="pg-in" id="pc_transfer_minutes" style="width:90px" value="' + esc(s.transfer_minutes) + '"></label>'
      + '<label style="font-size:13px;"><input type="checkbox" id="pc_show_all" ' + (s.show_all === '1' ? 'checked' : '') + '> Offer "See every option on Paystack"</label></div>'
      + '<div style="margin-top:8px;"><label style="font-size:12px;">Branded pay-page address (optional, for example https://pay.net365co.com, must forward to this app)<br><input class="pg-in" id="pc_pay_base_url" style="width:100%;max-width:420px" value="' + esc(s.pay_base_url) + '" placeholder="https://pay.net365co.com"></label></div>'
      + '<div style="margin-top:8px;"><label style="font-size:12px;">Trust message shown to customers<br><textarea class="pg-in" id="pc_trust" style="width:100%;height:56px;">' + esc(s.trust) + '</textarea></label></div>'
      + '<div style="margin-top:8px;">' + btn('Save', 'pcSave()', 'btn-primary') + '</div>'
      + '<div id="pcTestOut" style="margin-top:10px;font-size:13px;"></div>'
      + '<h4 style="margin:16px 0 4px;">Bank transfers (30 days)</h4><div style="font-size:13px;">' + d.transfers.created + ' account(s) created, ' + d.transfers.paid + ' paid.</div>'
      + '<h4 style="margin:16px 0 4px;">Recent problems</h4>' + errs;
  };
  window.pcSave = async function(){
    var s = {enabled: document.getElementById('pc_enabled').checked ? '1' : '0', transfer_inline: document.getElementById('pc_transfer_inline').checked ? '1' : '0',
      show_all: document.getElementById('pc_show_all').checked ? '1' : '0', transfer_minutes: document.getElementById('pc_transfer_minutes').value,
      pay_base_url: document.getElementById('pc_pay_base_url').value, trust: document.getElementById('pc_trust').value};
    ['bank_transfer', 'ussd', 'bank', 'google_pay', 'card'].forEach(function(k){ var e = document.getElementById('pcm_' + k); if (e) s['m_' + k] = e.checked ? '1' : '0'; });
    var r = await post('/api/admin/paychannels', {settings: s}); toast(r.success ? 'Saved' : (r.error || 'Failed')); loadPayChannels();
  };
  window.pcTest = async function(k){
    var out = document.getElementById('pcTestOut'); out.innerHTML = 'Asking Paystack…';
    var r = await post('/api/admin/paychannels/test', {channel: k});
    out.innerHTML = r.success ? ('<div style="color:#16a34a"><b>OK.</b> ' + esc(r.message) + ' <a href="' + esc(r.url) + '" target="_blank" rel="noopener">Open the test page</a></div>')
      : ('<div style="color:#c93434"><b>Paystack said:</b> ' + esc(r.error || 'Failed') + '<br>This method is probably not enabled on your Paystack account yet.</div>');
  };
})();
"""
