"""
Net365 x OPay (Nigeria): pay with OPay (wallet, card, bank, USSD...) through OPay's hosted Cashier page.

Flow
  1. Net365 calls  POST {base}/api/v1/international/cashier/create  and gets data.cashierUrl.
  2. The customer is sent to that OPay page (works on a phone: it can open the OPay app), pays, and is returned to Net365.
  3. OPay calls  POST /webhooks/opay  (this module). The callback is only a NUDGE: Net365 asks OPay for the real status
     (cashier/status) before delivering anything, as OPay's own docs recommend, so a forged callback can never fulfil an order.
  4. If the callback never arrives, the normal "verify on return" path calls verify() here, so nothing is lost.

Environment (set on the Flask service, never in code):
  OPAY_ENABLED=true
  OPAY_ENV=sandbox | live              (default sandbox)
  OPAY_MERCHANT_ID=...                 OPAY_PUBLIC_KEY=...        OPAY_SECRET_KEY=...
  Optional: OPAY_BASE_URL (override the API host), OPAY_STRICT_SIGNATURE=true (reject callbacks whose signature does not match),
            OPAY_CREATE_AUTH=public|signature (how /cashier/create is authorised; default public as in OPay's docs),
            OPAY_EXPIRE_MINUTES=30

Security
  * Amounts are always taken from OPay's own status answer, never from the callback body or the browser.
  * The secret key never leaves the server and is never logged. Requests are signed with HMAC-SHA512 over the key-sorted JSON body.
  * Callback signature: HMAC of the documented string with the secret key. OPay's page shows both SHA-512 and SHA3-512, so either is
    accepted; because the real status is fetched from OPay anyway, a mismatch is logged and (unless OPAY_STRICT_SIGNATURE) not fatal.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime

import requests
from flask import jsonify, request

logger = logging.getLogger("net365.opay")

_d = {}
_seen = {}                      # callback de-duplication / rate limiting in memory
_lock = threading.Lock()
PREFIX = "OPY"
SUCCESS_STATES = ("SUCCESS",)
PENDING_STATES = ("INITIAL", "PENDING")


def _on(name, default="false"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def configured():
    return bool(os.getenv("OPAY_MERCHANT_ID") and os.getenv("OPAY_PUBLIC_KEY") and os.getenv("OPAY_SECRET_KEY"))


def enabled():
    """OPay is offered only when switched on AND fully configured."""
    return _on("OPAY_ENABLED") and configured()


def live():
    return os.getenv("OPAY_ENV", "sandbox").strip().lower() == "live"


def base_url():
    return (os.getenv("OPAY_BASE_URL") or ("https://api.opaycheckout.com" if live() else "https://sandboxapi.opaycheckout.com")).rstrip("/")


def new_reference():
    return f"{PREFIX}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:8].upper()}"


def _kobo(amount_ngn):
    return int(round(float(amount_ngn) * 100))


# ------------------------------------------------------------------------------------------------ signing
def _sorted(o):
    if isinstance(o, dict):
        return {k: _sorted(o[k]) for k in sorted(o)}
    if isinstance(o, list):
        return [_sorted(x) for x in o]
    return o


def sign_body(body: dict) -> str:
    """HMAC-SHA512 (hex) of the key-sorted, compact JSON body, keyed with the secret key (OPay 'API Calls Signature')."""
    text = json.dumps(_sorted(body), separators=(",", ":"), ensure_ascii=False)
    return hmac.new(os.getenv("OPAY_SECRET_KEY", "").encode("utf-8"), text.encode("utf-8"), hashlib.sha512).hexdigest()


def _headers(token):
    return {"Authorization": f"Bearer {token}", "MerchantId": os.getenv("OPAY_MERCHANT_ID", ""), "Content-Type": "application/json"}


def _post(path, body, auth):
    """auth = 'public' or 'signature'. Returns (http_status, json or {})."""
    token = os.getenv("OPAY_PUBLIC_KEY", "") if auth == "public" else sign_body(body)
    # Send exactly the text that was signed (sorted, compact) so the server hashes the same bytes.
    raw = json.dumps(_sorted(body), separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    r = requests.post(base_url() + path, data=raw, headers=_headers(token), timeout=(5, 25))
    try:
        return r.status_code, r.json()
    except Exception:
        return r.status_code, {}


def _ok(j):
    return str((j or {}).get("code")) in ("00000", "00")


def _with_fallback(path, body, first):
    """OPay's pages disagree on whether create/status take the public key or a signature, so try the documented one first and the
    other once if (and only if) OPay answers 'authentication failed' (02000)."""
    other = "signature" if first == "public" else "public"
    status, j = _post(path, body, first)
    if str((j or {}).get("code")) == "02000":
        status, j = _post(path, body, other)
    return status, j


# ------------------------------------------------------------------------------------------------ create / verify
def create_cashier(reference, amount_ngn, *, email="", phone="", name="", description="Net365 payment", return_url="", callback_url="",
                   user_ip=""):
    """Returns (cashier_url, order_no, error). error is None on success."""
    if not enabled():
        return None, None, "OPay is not enabled on this server"
    kobo = _kobo(amount_ngn)
    if kobo <= 0:
        return None, None, "Invalid amount"
    desc = re.sub(r"\s+", " ", str(description or "Net365 payment")).strip()[:120] or "Net365 payment"
    body = {
        "reference": reference,
        "country": "NG",
        "amount": {"total": kobo, "currency": "NGN"},
        "returnUrl": return_url,
        "cancelUrl": return_url,
        "expireAt": int(os.getenv("OPAY_EXPIRE_MINUTES", "30") or 30),
        "productList": [{"productId": "net365", "name": desc[:60], "description": desc, "price": kobo, "quantity": 1}],
    }
    if callback_url:
        body["callbackUrl"] = callback_url
    ui = {k: v for k, v in (("userEmail", email), ("userMobile", phone), ("userName", name)) if v}
    if ui:
        body["userInfo"] = ui
    if user_ip:
        body["userClientIP"] = str(user_ip)[:45]
    try:
        status, j = _with_fallback("/api/v1/international/cashier/create", body, os.getenv("OPAY_CREATE_AUTH", "public").strip().lower())
    except requests.RequestException as e:
        logger.warning("opay create failed to connect: %s", type(e).__name__)
        return None, None, "Could not reach OPay. Please try again."
    data = (j or {}).get("data") or {}
    if _ok(j) and data.get("cashierUrl"):
        return data["cashierUrl"], data.get("orderNo"), None
    logger.warning("opay create refused: http=%s code=%s msg=%s", status, (j or {}).get("code"), (j or {}).get("message"))
    return None, None, f"OPay: {(j or {}).get('message') or 'could not start the payment'}"


def query_status(reference):
    """The authoritative state of an order, straight from OPay. Returns {ok, status, amount, currency, order_no, failure} or {ok: False}."""
    if not configured():
        return {"ok": False, "error": "not configured"}
    body = {"reference": str(reference), "country": "NG"}
    try:
        http, j = _with_fallback("/api/v1/international/cashier/status", body, "signature")
    except requests.RequestException as e:
        return {"ok": False, "error": f"unreachable: {type(e).__name__}", "transient": True}
    if not _ok(j):
        code = str((j or {}).get("code"))
        return {"ok": False, "error": (j or {}).get("message") or f"http {http}", "code": code, "not_found": code == "02006",
                "transient": http >= 500 or code == "50003"}
    data = (j or {}).get("data") or {}
    amt = data.get("amount") or {}
    try:
        naira = float(amt.get("total") or 0) / 100.0
    except (TypeError, ValueError):
        naira = 0.0
    return {"ok": True, "status": str(data.get("status") or "").upper(), "amount": naira, "currency": str(amt.get("currency") or "NGN").upper(),
            "order_no": data.get("orderNo"), "reference": str(data.get("reference") or reference),
            "failure": data.get("failureReason") or "", "voided": bool(data.get("isVoided"))}


def verify(reference):
    """Same result shape as the other gateways' verify_*_payment: {success, pending, amount, currency, reference, error}."""
    q = query_status(reference)
    if not q.get("ok"):
        return {"success": False, "pending": bool(q.get("transient")), "error": q.get("error") or "Verification failed"}
    if q["reference"] != str(reference):
        logger.error("opay reference mismatch: asked %s got %s", reference, q["reference"])
        return {"success": False, "error": "Reference mismatch"}
    if q["status"] in SUCCESS_STATES and not q["voided"]:
        return {"success": True, "status": q["status"], "amount": q["amount"], "currency": q["currency"], "reference": q["reference"],
                "customer": {}, "authorization": None, "provider_order_no": q["order_no"]}
    if q["status"] in PENDING_STATES:
        return {"success": False, "pending": True, "status": q["status"], "error": "Payment not completed yet"}
    return {"success": False, "status": q["status"], "error": q["failure"] or f"Payment {q['status'].lower() or 'not successful'}"}


# ------------------------------------------------------------------------------------------------ callback
def _callback_string(p: dict) -> str:
    """The exact string OPay signs for a transaction-status callback (field order from OPay's 'Callback Notification Signature')."""
    refunded = "t" if p.get("refunded") in (True, "true", "True", 1, "1") else "f"
    return ('{Amount:"%s",Currency:"%s",Reference:"%s",Refunded:%s,Status:"%s",Timestamp:"%s",Token:"%s",TransactionID:"%s"}'
            % (p.get("amount", ""), p.get("currency", ""), p.get("reference", ""), refunded, p.get("status", ""),
               p.get("timestamp", ""), p.get("token") or "", p.get("transactionId", "")))


def callback_signature_ok(payload: dict, given: str) -> bool:
    given = str(given or "").strip().lower()
    if not given:
        return False
    key = os.getenv("OPAY_SECRET_KEY", "").encode("utf-8")
    text = _callback_string(payload or {}).encode("utf-8")
    cands = [hmac.new(key, text, hashlib.sha512).hexdigest()]
    try:
        cands.append(hmac.new(key, text, hashlib.sha3_512).hexdigest())
    except Exception:
        pass
    return any(hmac.compare_digest(c, given) for c in cands)


def _throttled(key, n, per):
    now = time.time()
    with _lock:
        arr = [t for t in _seen.get(key, []) if now - t < per]
        if len(arr) >= n:
            _seen[key] = arr
            return True
        arr.append(now)
        _seen[key] = arr
        if len(_seen) > 5000:
            _seen.clear()
    return False


def init_opay(app, db, finalize, admin_required=None):
    """finalize(reference) -> {success, ...}  is the app's _finalize_transaction (verifies again, then delivers)."""
    _d["db"], _d["finalize"] = db, finalize

    @app.route("/webhooks/opay", methods=["POST"])
    def opay_webhook():
        ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")
        if _throttled("cb:" + ip, 120, 60):
            return jsonify({"status": "slow down"}), 429
        data = request.get_json(silent=True) or {}
        payload = data.get("payload") if isinstance(data.get("payload"), dict) else None
        if not payload or str(data.get("type") or "transaction-status") != "transaction-status":
            return jsonify({"status": "ignored"}), 200              # 2xx so OPay stops retrying things we do not use
        reference = str(payload.get("reference") or "")
        if not reference.startswith(PREFIX + "_"):
            return jsonify({"status": "ignored"}), 200
        sig_ok = callback_signature_ok(payload, data.get("sha512") or data.get("signature"))
        if not sig_ok:
            logger.warning("opay callback signature mismatch for %s (checking the real status with OPay instead)", reference)
            if _on("OPAY_STRICT_SIGNATURE"):
                return jsonify({"error": "invalid signature"}), 401
        status = str(payload.get("status") or "").upper()
        if status not in SUCCESS_STATES:
            return jsonify({"status": "noted"}), 200                # failed / closed: nothing to deliver; the order simply expires
        wid = f"opay:{payload.get('transactionId') or reference}:{status}"
        try:
            if db.has_processed_webhook(wid):
                return jsonify({"status": "already processed"}), 200
        except Exception:
            pass

        def work():
            try:
                res = finalize(reference)               # re-verifies with OPay (verify) before anything is delivered
                if res and (res.get("success") or res.get("already_fulfilled")):
                    db.record_webhook(wid, reference)
                logger.info("opay callback %s -> fulfilled=%s", reference, bool(res and res.get("success")))
            except Exception:
                logger.exception("opay callback processing failed for %s (the return-page check will still complete it)", reference)
        threading.Thread(target=work, daemon=True, name="opay-callback").start()
        return jsonify({"status": "ok"}), 200               # acknowledge at once; OPay retries for 72h on non-2xx

    @app.route("/api/payment/methods", methods=["GET"])
    def payment_methods():
        """Public. Lets the website, the app and the bots show 'Pay with OPay' only when it really works."""
        try:
            import net365_monnify as _mnf
            mnf = _mnf.enabled()
        except Exception:
            mnf = False
        order, off = [], []
        try:
            import net365_paypref as _pp
            order, off = _pp.order(), _pp.off_list()
        except Exception:
            pass
        resp = jsonify({"success": True, "opay": enabled(), "monnify": mnf, "order": order, "off": off})
        resp.headers["Cache-Control"] = "no-store"
        return resp

    if admin_required:
        @app.route("/api/admin/opay/status", methods=["GET"])
        @admin_required
        def opay_admin_status():
            mid = os.getenv("OPAY_MERCHANT_ID", "")
            return jsonify({"success": True, "enabled": enabled(), "switched_on": _on("OPAY_ENABLED"), "configured": configured(),
                            "environment": "live" if live() else "sandbox", "api_host": base_url(),
                            "merchant_id": (mid[:3] + "..." + mid[-3:]) if len(mid) > 6 else ("set" if mid else ""),
                            "strict_signature": _on("OPAY_STRICT_SIGNATURE"),
                            "callback_url": (os.getenv("PAYMENT_SERVICE_URL", "") or "").rstrip("/") + "/webhooks/opay"})

    logger.info("OPay ready (%s, %s)", "ON" if enabled() else "OFF", "live" if live() else "sandbox")
