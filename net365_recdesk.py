"""
Net365 Money-at-Risk desk (Refunds & Recovery command center).

GET /api/admin/recdesk?days=14
Answers four questions for the person on duty:
  1. How much customer money is stuck right now (paid but not delivered), and for how long?
  2. Which orders do I act on first? (oldest, biggest first, with the existing retry / refund actions one click away)
  3. How much is waiting to be refunded, and how much was refunded recently?
  4. Where do problems come from (service, supplier) and are they getting better or worse?

Read-only. It reads the transactions table and any refund queue tables it can find; it never changes money.
Actions use the endpoints you already have: POST /api/admin/retry-fulfillment/<ref> and POST /api/admin/recovery/refund.
Tolerant of missing tables/columns (introspects with PRAGMA).
"""
import json
import logging
from flask import jsonify, request

log = logging.getLogger(__name__)

STUCK = ("paid", "processing", "fulfillment_failed", "needs_review")
SALE_EXCLUDE = ("wallet_funding", "transfer")
SERVICE_MAP = {"topup": "Airtime", "airtime": "Airtime", "scheduled_airtime": "Airtime", "data": "Data", "electricity": "Electricity",
               "utility": "Electricity", "scheduled_utility": "Electricity", "tv": "Cable TV", "education": "Education",
               "giftcard": "Gift cards", "insurance": "Insurance", "bulk_recharge": "Bulk / cart", "cart": "Bulk / cart"}


def _cols(conn, table):
    try:
        return [r[1] for r in conn.execute(f'PRAGMA table_info("{table}")').fetchall()]
    except Exception:
        return []


def _payload(raw):
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw or "{}")
    except Exception:
        return {}


def _bucket(mins):
    if mins is None:
        return "unknown"
    if mins < 15:
        return "under15"
    if mins < 60:
        return "m15_60"
    if mins < 1440:
        return "h1_24"
    return "over24"


BUCKETS = [("under15", "Under 15 min"), ("m15_60", "15 to 60 min"), ("h1_24", "1 to 24 hours"), ("over24", "Over 24 hours")]


def build(db, days=14):
    conn = db.get_db_connection()
    days = max(3, min(90, int(days)))
    out = {"days": days}
    tcols = _cols(conn, "transactions")
    has_updated = "updated_at" in tcols
    sel = ("reference, user_id, status, amount, currency, tx_type, provider, created_at, payload"
           + (", updated_at" if has_updated else ""))
    ph = ",".join("?" * len(STUCK))

    # 1) stuck orders: paid or in progress but not delivered
    rows = conn.execute(
        f"SELECT {sel}, CAST((julianday('now') - julianday(created_at)) * 1440 AS INTEGER) AS age_min "
        f"FROM transactions WHERE status IN ({ph}) AND tx_type NOT IN (?, ?) ORDER BY created_at ASC LIMIT 500",
        (*STUCK, *SALE_EXCLUDE)).fetchall()
    stuck, b = [], {k: {"count": 0, "amount": 0.0} for k, _ in BUCKETS}
    for r in rows:
        r = dict(r)
        p = _payload(r.get("payload"))
        amt = float(r.get("amount") or 0)
        k = _bucket(r.get("age_min"))
        if k in b:
            b[k]["count"] += 1
            b[k]["amount"] += amt
        stuck.append({"reference": r["reference"], "status": r["status"], "amount": amt, "currency": r.get("currency") or "NGN",
                      "service": SERVICE_MAP.get(r.get("tx_type"), r.get("tx_type") or "Other"), "tx_type": r.get("tx_type"),
                      "provider": r.get("provider") or "", "age_min": r.get("age_min"), "bucket": k,
                      "channel": p.get("source") or "", "user_id": r.get("user_id"), "created_at": r.get("created_at")})
    stuck.sort(key=lambda x: (-(x["age_min"] or 0), -x["amount"]))
    out["stuck"] = {"count": len(stuck), "amount": round(sum(s["amount"] for s in stuck), 2),
                    "buckets": [{"key": k, "label": lbl, **b[k]} for k, lbl in BUCKETS], "items": stuck[:100]}

    # 2) unconfirmed payments: checkout opened, no result for over 30 minutes (may be paid at the gateway; verify)
    un = conn.execute(
        "SELECT COUNT(*), COALESCE(SUM(amount),0) FROM transactions WHERE status='pending' AND tx_type NOT IN (?, ?) "
        "AND created_at <= datetime('now','-30 minutes') AND created_at >= datetime('now','-3 days')", SALE_EXCLUDE).fetchone()
    out["unconfirmed"] = {"count": un[0], "amount": round(float(un[1] or 0), 2)}

    # 3) refund queues (whatever refund tables exist) and recent refunds
    queues = []
    try:
        for (name,) in conn.execute("SELECT name FROM sqlite_master WHERE type='table' AND name LIKE '%refund%'").fetchall():
            cols = _cols(conn, name)
            if "status" not in cols:
                continue
            amt = "SUM(amount)" if "amount" in cols else "NULL"
            res = conn.execute(f'SELECT status, COUNT(*), {amt} FROM "{name}" GROUP BY status').fetchall()
            queues.append({"table": name, "by_status": [{"status": r[0], "count": r[1], "amount": float(r[2]) if r[2] is not None else None} for r in res]})
    except Exception:
        log.debug("refund tables scan failed", exc_info=True)
    out["refund_queues"] = queues
    rf = conn.execute("SELECT COUNT(*), COALESCE(SUM(amount),0) FROM transactions WHERE status='refunded' AND created_at >= datetime('now','-7 days')").fetchone()
    out["refunded_7d"] = {"count": rf[0], "amount": round(float(rf[1] or 0), 2)}

    # 4) where problems come from: last N days, orders that ended in a bad state vs all orders
    bad = ("failed", "fulfillment_failed", "needs_review", "refunded") + STUCK
    allrows = conn.execute(
        "SELECT status, tx_type, provider, date(created_at) AS d, amount FROM transactions WHERE created_at >= datetime('now', ?) "
        "AND tx_type NOT IN (?, ?) AND status NOT IN ('pending')", (f"-{days} days", *SALE_EXCLUDE)).fetchall()
    by_s, by_p, by_d = {}, {}, {}
    for r in allrows:
        r = dict(r)
        svc = SERVICE_MAP.get(r["tx_type"], r["tx_type"] or "Other")
        prov = r.get("provider") or "unknown"
        is_bad = r["status"] in bad
        for dct, key in ((by_s, svc), (by_p, prov), (by_d, r["d"])):
            x = dct.setdefault(key, {"n": 0, "bad": 0, "bad_amt": 0.0})
            x["n"] += 1
            if is_bad:
                x["bad"] += 1
                x["bad_amt"] += float(r["amount"] or 0)

    def rows_of(d, label):
        res = [{label: k, "orders": v["n"], "problems": v["bad"], "rate": round(100.0 * v["bad"] / v["n"], 1) if v["n"] else 0.0,
                "amount": round(v["bad_amt"], 2)} for k, v in d.items()]
        return sorted(res, key=lambda x: (-x["rate"], -x["orders"]))
    out["by_service"] = rows_of(by_s, "service")
    out["by_provider"] = rows_of(by_p, "provider")
    out["by_day"] = sorted(rows_of(by_d, "day"), key=lambda x: x["day"])

    # 5) plain-language read-out
    notes = []
    s = out["stuck"]
    over = next((x for x in s["buckets"] if x["key"] == "over24"), {"count": 0, "amount": 0})
    if over["count"]:
        notes.append(f"{over['count']} paid order(s) worth ₦{over['amount']:,.0f} are older than 24 hours. Clear these first.")
    elif s["count"]:
        notes.append(f"{s['count']} paid order(s) worth ₦{s['amount']:,.0f} are still being delivered or reviewed. None is older than 24 hours.")
    else:
        notes.append("No paid order is waiting for delivery.")
    if out["unconfirmed"]["count"]:
        notes.append(f"{out['unconfirmed']['count']} checkout(s) have had no result for over 30 minutes. Some may be paid at the gateway: check them.")
    worst = [p for p in out["by_provider"] if p["orders"] >= 20 and p["rate"] >= 5 and p["provider"] != "unknown"]
    if worst:
        w = worst[0]
        notes.append(f"{w['provider']} has a {w['rate']}% problem rate over {days} days ({w['problems']} of {w['orders']} orders). Consider routing away from it.")
    out["notes"] = notes
    return out


def init_recdesk(app, db, admin_required):
    @app.route("/api/admin/recdesk", methods=["GET"])
    @admin_required
    def recdesk():
        try:
            return jsonify({"success": True, **build(db, request.args.get("days", 14))})
        except Exception as e:
            log.exception("recdesk failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500
