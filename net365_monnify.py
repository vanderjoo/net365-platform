"""
Net365 x Monnify (by Moniepoint): pay by card, bank transfer, USSD or phone number through Monnify's hosted checkout page.

Flow (endpoints and fields from Monnify's API reference)
  1. POST /api/v1/auth/login  (Basic apiKey:secretKey)             -> Bearer token, valid 1 hour (cached here)
  2. POST /api/v1/merchant/transactions/init-transaction           -> responseBody.checkoutUrl   (customer is sent there)
  3. Customer pays and is returned to Net365's /payment/callback, which already hands over to the normal verify-and-deliver path.
  4. Monnify also calls POST /webhooks/monnify (SUCCESSFUL_TRANSACTION). The callback is only a NUDGE: Net365 asks Monnify for the real
     status (GET /api/v2/merchant/transactions/query?paymentReference=...) before delivering anything, as Monnify's docs say to.

Environment (set on the Flask service, never in code or chat):
  MONNIFY_ENABLED=true
  MONNIFY_ENV=sandbox | live                (default sandbox)
  MONNIFY_API_KEY=...   MONNIFY_SECRET_KEY=...   MONNIFY_CONTRACT_CODE=...
  Optional: MONNIFY_BASE_URL (override host), MONNIFY_STRICT_SIGNATURE=true (reject callbacks whose signature does not match),
            MONNIFY_WEBHOOK_IPS=35.242.133.146 (comma list; when set, other source IPs are refused)

Security
  * Amounts and the paid state always come from Monnify's own status answer, never from the callback body or the browser.
  * The webhook signature is HMAC-SHA512 (hex) of the raw request body keyed with the client secret, header 'monnify-signature'.
    A mismatch is logged and, unless MONNIFY_STRICT_SIGNATURE, not fatal (the real status is fetched from Monnify anyway).
  * Secrets are never logged.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime

import requests
from flask import jsonify, request

logger = logging.getLogger("net365.monnify")

PREFIX = "MNF"
_d = {}
_tok = {"v": "", "exp": 0.0}
_seen = {}
_lock = threading.Lock()
PAID_STATES = ("PAID", "OVERPAID")                       # amount is still checked against what is due
PENDING_STATES = ("PENDING", "PARTIALLY_PAID")


def _on(name, default="false"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def configured():
    return bool(os.getenv("MONNIFY_API_KEY") and os.getenv("MONNIFY_SECRET_KEY") and os.getenv("MONNIFY_CONTRACT_CODE"))


def enabled():
    """Monnify is offered only when switched on AND fully configured."""
    return _on("MONNIFY_ENABLED") and configured()


def live():
    return os.getenv("MONNIFY_ENV", "sandbox").strip().lower() == "live"


def base_url():
    return (os.getenv("MONNIFY_BASE_URL") or ("https://api.monnify.com" if live() else "https://sandbox.monnify.com")).rstrip("/")


def new_reference():
    return f"{PREFIX}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{uuid.uuid4().hex[:8].upper()}"


def request_ip_hint():
    """This server's public IP as Monnify sees it (cached). Needed if the Monnify dashboard has an IP allow-list."""
    if "ip" not in _tok:
        try:
            _tok["ip"] = requests.get("https://api.ipify.org", timeout=4).text.strip()[:45]
        except Exception:
            _tok["ip"] = "unknown ip"
    return _tok["ip"]


# ------------------------------------------------------------------------------------------------ auth
def _token(force=False):
    """Bearer token from /api/v1/auth/login, cached until a few minutes before it expires. Returns '' when it cannot be had."""
    with _lock:
        if not force and _tok["v"] and time.time() < _tok["exp"]:
            return _tok["v"]
    cred = base64.b64encode(f"{os.getenv('MONNIFY_API_KEY', '')}:{os.getenv('MONNIFY_SECRET_KEY', '')}".encode()).decode()
    try:
        r = requests.post(base_url() + "/api/v1/auth/login", headers={"Authorization": f"Basic {cred}"}, timeout=(5, 20))
        j = r.json()
    except Exception as e:
        logger.warning("monnify login failed: %s", type(e).__name__)
        return ""
    body = (j or {}).get("responseBody") or {}
    tok = body.get("accessToken") or ""
    if not ((j or {}).get("requestSuccessful") and tok):
        logger.warning("monnify login refused: %s", (j or {}).get("responseMessage"))
        return ""
    ttl = int(body.get("expiresIn") or 3600)
    with _lock:
        _tok["v"], _tok["exp"] = tok, time.time() + max(60, ttl - 300)
    return tok


def _call(method, path, **kw):
    """Authorised call; retries once with a fresh token if Monnify says the token is no good (401).
    Pass timeout=(connect, read) to override the default (5, 25)."""
    timeout = kw.pop("timeout", (5, 25))
    for attempt in (0, 1):
        tok = _token(force=bool(attempt))
        if not tok:
            raise RuntimeError("monnify auth failed")
        r = requests.request(method, base_url() + path,
                             headers={"Authorization": f"Bearer {tok}"},  # same minimal headers as the passing test; json= sets Content-Type
                             timeout=timeout, **kw)
        if r.status_code != 401 or attempt:
            if r.status_code >= 400:
                # Say WHY Monnify refused (never the keys): status, content type and the start of the body. Helps with 403s from a firewall
                # or an IP allow-list, which come back as a web page rather than JSON.
                body = re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " ", r.text or ""))[:240]
                ray = r.headers.get("CF-RAY") or (re.search(r"Ray ID:?\s*([0-9a-f]{8,})", re.sub(r"<[^>]+>", " ", r.text or "")) or [None, ""])[1]
                logger.warning("monnify %s %s -> http %s (%s) from %s%s: %s", method, path, r.status_code, r.headers.get("Content-Type", "?"),
                               request_ip_hint(), f" [Cloudflare Ray ID {ray} - quote this to Monnify support]" if ray else "", body or "(empty body)")
            try:
                return r.status_code, r.json()
            except Exception:
                return r.status_code, {}
    return 401, {}


# ------------------------------------------------------------------------------------------------ create / verify
def create_checkout(reference, amount_ngn, *, email="", name="", description="Net365 payment", return_url=""):
    """Returns (checkout_url, transaction_reference, error). error is None on success."""
    if not enabled():
        return None, None, "Monnify is not enabled on this server"
    try:
        amount = round(float(amount_ngn), 2)
    except (TypeError, ValueError):
        return None, None, "Invalid amount"
    if amount < 20:
        return None, None, "Monnify needs at least ₦20"
    if not email:
        return None, None, "An email address is needed for the receipt"
    desc = re.sub(r"\s+", " ", str(description or "Net365 payment")).strip()[:120] or "Net365 payment"
    body = {"amount": amount, "customerName": (name or email.split("@")[0])[:60], "customerEmail": email, "paymentReference": reference,
            "paymentDescription": desc, "currencyCode": "NGN", "contractCode": os.getenv("MONNIFY_CONTRACT_CODE", ""),
            "redirectUrl": return_url}
    try:
        status, j = _call("POST", "/api/v1/merchant/transactions/init-transaction", json=body)
    except Exception as e:
        logger.warning("monnify create failed: %s", type(e).__name__)
        return None, None, "Could not reach Monnify. Please try again."
    rb = (j or {}).get("responseBody") or {}
    if (j or {}).get("requestSuccessful") and rb.get("checkoutUrl"):
        return rb["checkoutUrl"], rb.get("transactionReference"), None
    logger.warning("monnify create refused: http=%s code=%s msg=%s", status, (j or {}).get("responseCode"), (j or {}).get("responseMessage"))
    hint = " (access denied: check the contract code and any IP allow-list in the Monnify dashboard)" if status == 403 else ""
    return None, None, f"Monnify: {(j or {}).get('responseMessage') or 'could not start the payment'}{hint}"


def query_status(reference):
    """The authoritative state of an order from Monnify, looked up by OUR paymentReference."""
    if not configured():
        return {"ok": False, "error": "not configured"}
    try:
        http, j = _call("GET", "/api/v2/merchant/transactions/query", params={"paymentReference": str(reference)})
    except Exception as e:
        return {"ok": False, "error": f"unreachable: {type(e).__name__}", "transient": True}
    rb = (j or {}).get("responseBody") or {}
    if not ((j or {}).get("requestSuccessful") and rb):
        msg = (j or {}).get("responseMessage") or f"http {http}"
        return {"ok": False, "error": msg, "not_found": http == 404, "transient": http >= 500 or http == 429}

    def num(v):
        try:
            return float(v)
        except (TypeError, ValueError):
            return 0.0
    _paid, _settle = num(rb.get("amountPaid")), num(rb.get("settlementAmount"))
    _fee = round(_paid - _settle, 2) if _settle > 0 and _paid >= _settle else (num(rb.get("fee")) if rb.get("fee") not in (None, "") else None)
    return {"ok": True, "gateway_fee": _fee, "status": str(rb.get("paymentStatus") or "").upper(), "amount": num(rb.get("amountPaid")),
            "due": num(rb.get("totalPayable")), "currency": str(rb.get("currency") or rb.get("currencyCode") or "NGN").upper(),
            "reference": str(rb.get("paymentReference") or reference), "txn": rb.get("transactionReference"),
            "method": rb.get("paymentMethod") or ""}


def verify(reference):
    """Same result shape as the other gateways' verify_*_payment: {success, pending, amount, currency, reference, error}."""
    q = query_status(reference)
    if not q.get("ok"):
        return {"success": False, "pending": bool(q.get("transient")), "error": q.get("error") or "Verification failed"}
    if q["reference"] != str(reference):
        logger.error("monnify reference mismatch: asked %s got %s", reference, q["reference"])
        return {"success": False, "error": "Reference mismatch"}
    if q["status"] in PAID_STATES:
        return {"success": True, "status": q["status"], "amount": q["amount"], "currency": q["currency"], "reference": q["reference"],
                "customer": {}, "authorization": None, "provider_order_no": q["txn"], "channel": q.get("method") or "", "gateway_fee": q.get("gateway_fee")}
    if q["status"] in PENDING_STATES:
        return {"success": False, "pending": True, "status": q["status"], "error": "Payment not completed yet"}
    return {"success": False, "status": q["status"], "error": f"Payment {q['status'].lower() or 'not successful'}"}


# ------------------------------------------------------------------------------------------------ webhook
def signature_ok(raw: bytes, given: str) -> bool:
    given = str(given or "").strip().lower()
    if not given:
        return False
    mine = hmac.new(os.getenv("MONNIFY_SECRET_KEY", "").encode("utf-8"), raw or b"", hashlib.sha512).hexdigest()
    return hmac.compare_digest(mine, given)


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


# ------------------------------------------------------------------------------------------------ bills payment (supplier)
# Paths and fields are from Monnify's Bills Payment API reference. Same login/token and same account as collections.
BILLS = "/api/v1/vas/bills-payment"


def bills_enabled():
    """Monnify as a bills SUPPLIER. Separate switch from MONNIFY_ENABLED (which is the customer-facing payment option)."""
    return _on("MONNIFY_BILLS_ENABLED") and configured()


def _paged(path, params, max_pages=10):
    """Collect every page. The docs show both 0- and 1-based page numbers, so the first call sends no page and we then follow
    whatever 'nextPage' Monnify returns until it is null."""
    items, page = [], None
    for _ in range(max_pages):
        p = dict(params)
        if page is not None:
            p["page"] = page
        status, j = _call("GET", path, params=p, timeout=(5, 12))     # catalogue lookups must not hold a page hostage
        rb = (j or {}).get("responseBody")
        if not ((j or {}).get("requestSuccessful") and isinstance(rb, dict)):
            raise RuntimeError(f"monnify {path} -> http {status}: {(j or {}).get('responseMessage') or 'no answer'}")
        items.extend(rb.get("content") or [])
        page = rb.get("nextPage")
        if page is None:
            break
    return items


def bills_categories():
    return _paged(BILLS + "/biller-categories", {"size": 100})


def bills_billers(category=None):
    p = {"size": 100}
    if category:
        p["category_code"] = category
    return _paged(BILLS + "/billers", p)


def bills_products(biller_code):
    return _paged(BILLS + "/biller-products", {"size": 100, "biller_code": biller_code})


def bills_validate(product_code, customer_id):
    return _call("POST", BILLS + "/validate-customer", json={"productCode": str(product_code), "customerId": str(customer_id)})


def bills_vend(body):
    return _call("POST", BILLS + "/vend", json=body)


def bills_requery(reference):
    return _call("GET", BILLS + "/requery", params={"reference": reference})


def bills_balance():
    """Wallet balance in naira, if MONNIFY_WALLET_ACCOUNT (the wallet account number shown in the Monnify dashboard) is set."""
    acct = os.getenv("MONNIFY_WALLET_ACCOUNT", "").strip()
    if not acct:
        return None
    try:
        _, j = _call("GET", "/api/v1/disbursements/wallet/balance", params={"accountNumber": acct})
        return float(((j or {}).get("responseBody") or {}).get("availableBalance"))
    except Exception:
        return None


def init_monnify(app, db, finalize, admin_required=None):
    """finalize(reference) -> {success, ...} is the app's _finalize_transaction (verifies again, then delivers)."""
    _d["db"], _d["finalize"] = db, finalize

    @app.route("/webhooks/monnify", methods=["POST"])
    def monnify_webhook():
        ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "?")
        allow = [x.strip() for x in os.getenv("MONNIFY_WEBHOOK_IPS", "").split(",") if x.strip()]
        if allow and ip not in allow:
            return jsonify({"error": "forbidden"}), 403
        if _throttled("cb:" + ip, 120, 60):
            return jsonify({"status": "slow down"}), 429
        raw = request.get_data() or b""
        data = request.get_json(silent=True) or {}
        ev = data.get("eventData") if isinstance(data.get("eventData"), dict) else None
        if not ev or str(data.get("eventType") or "") != "SUCCESSFUL_TRANSACTION":
            return jsonify({"status": "ignored"}), 200          # 2xx so Monnify stops resending things we do not use
        reference = str(ev.get("paymentReference") or "")
        if not reference.startswith(PREFIX + "_"):
            return jsonify({"status": "ignored"}), 200
        if not signature_ok(raw, request.headers.get("monnify-signature")):
            logger.warning("monnify callback signature mismatch for %s (checking the real status with Monnify instead)", reference)
            if _on("MONNIFY_STRICT_SIGNATURE"):
                return jsonify({"error": "invalid signature"}), 401
        wid = f"monnify:{ev.get('transactionReference') or reference}:{ev.get('paymentStatus')}"
        try:
            if db.has_processed_webhook(wid):
                return jsonify({"status": "already processed"}), 200
        except Exception:
            pass

        def work():
            try:
                res = finalize(reference)               # re-verifies with Monnify (verify) before anything is delivered
                if res and (res.get("success") or res.get("already_fulfilled")):
                    db.record_webhook(wid, reference)
                logger.info("monnify callback %s -> fulfilled=%s", reference, bool(res and res.get("success")))
            except Exception:
                logger.exception("monnify callback processing failed for %s (the return-page check will still complete it)", reference)
        threading.Thread(target=work, daemon=True, name="monnify-callback").start()
        return jsonify({"status": "ok"}), 200               # acknowledge at once

    if admin_required:
        @app.route("/api/admin/monnify/status", methods=["GET"])
        @admin_required
        def monnify_admin_status():
            k = os.getenv("MONNIFY_API_KEY", "")
            return jsonify({"success": True, "enabled": enabled(), "switched_on": _on("MONNIFY_ENABLED"), "configured": configured(),
                            "environment": "live" if live() else "sandbox", "api_host": base_url(),
                            "api_key": (k[:8] + "...") if len(k) > 8 else ("set" if k else ""),
                            "strict_signature": _on("MONNIFY_STRICT_SIGNATURE"),
                            "bills_enabled": bills_enabled(), "bills_services": os.getenv("MONNIFY_BILLS_SERVICES", "airtime"),
                            "callback_url": (os.getenv("PAYMENT_SERVICE_URL", "") or "").rstrip("/") + "/webhooks/monnify",
                            "token_ok": bool(_token()) if configured() else False})

        @app.route("/api/admin/monnify/bills", methods=["GET"])
        @admin_required
        def monnify_admin_bills():
            """Browse Monnify's catalogue to find product codes: no args = categories, ?category=X = billers, ?biller=Y = products."""
            try:
                biller, category = request.args.get("biller", "").strip(), request.args.get("category", "").strip()
                if biller:
                    rows = [{"code": p.get("code"), "name": p.get("name"), "price": p.get("price"), "priceType": p.get("priceType"),
                             "min": p.get("minAmount"), "max": p.get("maxAmount"),
                             "categories": [c.get("code") for c in p.get("categories") or []]} for p in bills_products(biller)]
                elif category:
                    rows = [{"code": b.get("code"), "name": b.get("name"), "categories": [c.get("code") for c in b.get("categories") or []]}
                            for b in bills_billers(category)]
                else:
                    rows = [{"code": c.get("code"), "name": c.get("name")} for c in bills_categories()]
                return jsonify({"success": True, "count": len(rows), "items": rows})
            except Exception as e:
                return jsonify({"success": False, "error": str(e)[:300]}), 502

    logger.info("Monnify ready (%s, %s)", "ON" if enabled() else "OFF", "live" if live() else "sandbox")
