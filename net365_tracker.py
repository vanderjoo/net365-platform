"""Net365 live order tracker (customer side).

Turns a transaction into the stages a customer understands:

    Order placed  ->  Payment confirmed  ->  Sent to network  ->  Delivered

It never shows which supplier handled an order (VTpass, Reloadly, Monnify...): the customer only sees Net365.

Where each stage comes from
    placed     transactions.created_at
    paid       wallet orders are paid when placed; card/bank orders count as paid once the order has moved past
               'pending' (the payment check locks it as 'processing'), or once a delivery attempt exists
    sent       first provider_attempts row for the reference (VTpass/Monnify path) or status 'processing'
    delivered  status completed / fulfilled / success, time = updated_at
    problems   fulfillment_failed -> "retrying automatically" (the app's recovery sweep retries these);
               failed -> "could not be delivered" (refund handled by Net365); refunded -> "refunded"

Routes (customer must be signed in; only their own orders are returned)
    GET /api/user/orders/live            unfinished orders from the last 3 hours + orders delivered in the last 10 minutes
    GET /api/user/orders/<ref>/track     the stage trail for one order
"""
from __future__ import annotations

import json
import logging
import sqlite3
from datetime import datetime, timezone

from flask import g, jsonify

logger = logging.getLogger(__name__)

_db = None

DONE = {"completed", "fulfilled", "success", "successful", "delivered"}
RETRYING = {"fulfillment_failed"}
FAILED = {"failed", "cancelled", "canceled", "expired"}
REFUNDED = {"refunded", "reversed"}
NOT_ORDERS = {"wallet_funding", "reward", "referral", "transfer", "withdrawal", "payout"}
WALLET_PROVIDERS = {"wallet", "net365_wallet", "balance"}
SLOW_AFTER_SECONDS = 180          # after this, offer help on the tracker
LIVE_WINDOW_SECONDS = 3 * 3600
SHOW_DELIVERED_SECONDS = 10 * 60

SERVICE_NAMES = {"topup": "Airtime", "airtime": "Airtime", "data": "Data", "electricity": "Electricity",
                 "tv": "Cable TV", "utility": "Bill payment", "education": "Education PIN", "insurance": "Insurance",
                 "giftcard": "Gift card", "bulk_recharge": "Bulk recharge"}


def _parse(ts):
    if not ts:
        return None
    s = str(ts).strip().replace(" ", "T")
    try:
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)   # SQLite CURRENT_TIMESTAMP is UTC


def _iso(d):
    return d.isoformat(timespec="seconds") if d else None


def _payload(tx):
    p = tx.get("payload")
    if isinstance(p, dict):
        return p
    try:
        return json.loads(p or "{}") or {}
    except Exception:
        return {}


def _service(tx, p):
    for k in (p.get("service"), p.get("service_type"), p.get("category"), tx.get("tx_type")):
        if k and str(k).lower() in SERVICE_NAMES:
            return str(k).lower()
    return str(tx.get("tx_type") or "order").lower()


def _attempts(reference):
    """Delivery attempts for this order, oldest first. Supplier names are dropped here."""
    try:
        c = _db.get_db_connection()
        c.row_factory = sqlite3.Row
        try:
            if not c.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='provider_attempts'").fetchone():
                return []
            rows = c.execute("SELECT status, created_at, updated_at FROM provider_attempts WHERE reference=? "
                             "ORDER BY id", (reference,)).fetchall()
        finally:
            c.close()
        return [dict(r) for r in rows]
    except Exception:
        logger.debug("tracker: could not read provider_attempts", exc_info=True)
        return []


def track(tx):
    """-> customer-safe tracker dict for one transaction."""
    p = _payload(tx)
    status = str(tx.get("status") or "pending").lower()
    created = _parse(tx.get("created_at") or tx.get("timestamp"))
    updated = _parse(tx.get("updated_at")) or created
    attempts = _attempts(tx.get("reference"))
    first_attempt = _parse(attempts[0]["created_at"]) if attempts else None
    now = datetime.now(timezone.utc)

    by_wallet = str(tx.get("provider") or p.get("payment_method") or "").lower() in WALLET_PROVIDERS
    moved_on = status not in ("pending", "initiated", "authorized")
    paid = by_wallet or moved_on or bool(attempts)
    sent = bool(attempts) or status in DONE | RETRYING | {"processing"}
    delivered = status in DONE

    if status in REFUNDED:
        state, headline, note = "refunded", "Refunded", "This order was refunded. Check your wallet or the card you paid with."
    elif status in FAILED:
        state, headline, note = "failed", "Couldn't be delivered", \
            "The network didn't accept this order. Net365 will refund you; tap Get help if you've not been refunded."
    elif status in RETRYING:
        state, headline, note = "retrying", "Retrying automatically", \
            "The network had a hiccup. We're retrying for you — there's nothing you need to do."
    elif delivered:
        state, headline, note = "delivered", "Delivered", "All done."
    elif sent:
        state, headline, note = "sending", "Sent to the network", "Waiting for the network to confirm. This usually takes seconds."
    elif paid:
        state, headline, note = "paid", "Payment confirmed", "Sending your order to the network now."
    else:
        state, headline, note = "awaiting_payment", "Waiting for payment", "Finish paying to complete this order."

    age = (now - created).total_seconds() if created else 0
    slow = state in ("paid", "sending", "retrying") and age > SLOW_AFTER_SECONDS
    if slow and state != "retrying":
        note = "This is taking longer than usual. We're still on it — tap Get help if you need us."

    paid_at = created if by_wallet else (first_attempt or (updated if moved_on else None))
    steps = [
        {"key": "placed", "label": "Order placed", "done": True, "at": _iso(created)},
        {"key": "paid", "label": "Payment confirmed", "done": paid, "at": _iso(paid_at) if paid else None},
        {"key": "sent", "label": "Sent to network", "done": sent, "at": _iso(first_attempt or (updated if sent else None)) if sent else None},
        {"key": "delivered", "label": "Delivered", "done": delivered, "at": _iso(updated) if delivered else None},
    ]
    if state in ("retrying", "failed", "refunded"):
        steps[3] = {"key": state, "label": headline, "done": state == "refunded", "problem": state != "refunded",
                    "at": _iso(updated)}

    svc = _service(tx, p)
    recipient = p.get("phone") or p.get("recipient_phone") or p.get("meter_number") or p.get("smartcard_number") \
        or p.get("customer_id") or p.get("recipient") or ""
    recipient = str(recipient)
    if len(recipient) > 4:
        recipient = "•••" + recipient[-4:]
    token = (p.get("token") or p.get("electricity_token") or p.get("purchased_code")) if delivered else None

    return {
        "reference": tx.get("reference"),
        "service": svc,
        "service_name": SERVICE_NAMES.get(svc, (tx.get("description") or "Order")),
        "description": tx.get("description"),
        "amount": tx.get("amount"),
        "currency": tx.get("currency") or "NGN",
        "recipient": recipient,
        "state": state,
        "headline": headline,
        "note": note,
        "slow": slow,
        "final": state in ("delivered", "failed", "refunded"),
        "steps": steps,
        "token": token,
        "created_at": _iso(created),
        "updated_at": _iso(updated),
        "seconds": int(((updated if delivered else now) - created).total_seconds()) if created else None,
    }


def _mine(uid):
    try:
        return _db.get_transactions(uid, 100, 0) or []
    except Exception:
        logger.exception("tracker: could not load transactions")
        return []


def init_tracker(app, db, login_required):
    global _db
    _db = db

    @app.get("/api/user/orders/live")
    @login_required
    def orders_live():
        now = datetime.now(timezone.utc)
        out = []
        for tx in _mine(g.current_user_id):
            if str(tx.get("tx_type") or "").lower() in NOT_ORDERS:
                continue
            created = _parse(tx.get("created_at") or tx.get("timestamp"))
            if not created or (now - created).total_seconds() > LIVE_WINDOW_SECONDS:
                continue
            t = track(tx)
            if t["state"] == "awaiting_payment":
                continue                    # abandoned checkouts are not "orders on the way"
            if t["state"] == "delivered":
                upd = _parse(t["updated_at"]) or created
                if (now - upd).total_seconds() > SHOW_DELIVERED_SECONDS:
                    continue
            if t["state"] in ("failed", "refunded"):
                upd = _parse(t["updated_at"]) or created
                if (now - upd).total_seconds() > 30 * 60:
                    continue
            out.append(t)
            if len(out) >= 5:
                break
        active = any(o["state"] in ("paid", "sending", "retrying") for o in out)
        resp = jsonify(success=True, orders=out, active=active, poll_seconds=5 if active else 0)
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.get("/api/user/orders/<reference>/track")
    @login_required
    def order_track(reference):
        want = str(reference).strip()
        tx = next((t for t in _mine(g.current_user_id) if str(t.get("reference") or t.get("id") or "") == want), None)
        if not tx:
            return jsonify(success=False, error="Order not found in your account"), 404
        resp = jsonify(success=True, order=track(tx))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    logger.info("Order tracker loaded (/api/user/orders/*)")
