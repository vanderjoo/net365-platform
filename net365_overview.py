"""Net365 admin Overview "mission control": one screen that tells you how the business is doing right now.

Adds ONE read-only endpoint (admin secret required):
  GET /api/admin/overview?tz=<minutes east of UTC>
It returns today vs yesterday revenue, an hour-by-hour pulse, what needs attention (failed/stuck payments, open alerts),
gateway health, people numbers, wallet totals, visits and a live feed of the latest payments.
Revenue by channel and the 7/30 day trends come from /api/admin/txdir/summary (net365_txdir.py), which the page also calls.
Everything tolerates missing tables or columns, so it can never break the admin.
"""
import json
import logging
import sqlite3
import time
from datetime import datetime, timedelta

from flask import jsonify, request

log = logging.getLogger("net365.overview")
_d = {}
NON_SALES = ("wallet_funding", "transfer")
FAILED = ("failed", "fulfillment_failed")


def _conn():
    c = _d["db"].get_db_connection()
    try:
        c.row_factory = sqlite3.Row
    except Exception:
        pass
    return c


def _cols(c, t):
    try:
        return {r[1] for r in c.execute(f"PRAGMA table_info({t})")}
    except Exception:
        return set()


def _has(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE name=?", (t,)).fetchone())


def _num(v):
    try:
        return float(v or 0)
    except Exception:
        return 0.0


def _q(c, sql, p=()):
    try:
        return c.execute(sql, p).fetchall()
    except Exception as e:
        log.debug("overview query skipped: %s", e)
        return []


def _one(c, sql, p=(), d=0):
    r = _q(c, sql, p)
    return (r[0][0] if r and r[0][0] is not None else d)


def _fmt(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _build(tz):
    c = _conn()
    out = {"success": True}
    try:
        try:
            c.execute("PRAGMA query_only = ON")
        except Exception:
            pass
        now = datetime.utcnow()
        loc = now + timedelta(minutes=tz)
        l0 = loc.replace(hour=0, minute=0, second=0, microsecond=0)
        t0 = l0 - timedelta(minutes=tz)             # start of local today, in UTC
        y0 = t0 - timedelta(days=1)
        w0 = t0 - timedelta(days=6)
        tcols = _cols(c, "transactions")
        out["local_hour"] = loc.hour
        if not tcols:
            out["empty"] = True
            return out
        ns = ",".join("'%s'" % x for x in NON_SALES)
        sale = f"COALESCE(tx_type,'') NOT IN ({ns})"
        ok = "status='fulfilled'"
        # today vs yesterday, same time of day
        def rev(a, b, cond=ok + " AND " + sale):
            r = _q(c, f"SELECT COALESCE(SUM(amount),0), COUNT(*) FROM transactions WHERE {cond} AND created_at>=? AND created_at<?", (_fmt(a), _fmt(b)))
            return (_num(r[0][0]), int(r[0][1])) if r else (0.0, 0)
        tr, tn = rev(t0, now)
        yr, yn = rev(y0, y0 + (now - t0))
        yfull, _ = rev(y0, t0)
        out["today"] = {"revenue": tr, "sales": tn, "yesterday_same_time": yr, "yesterday_sales_same_time": yn, "yesterday_total": yfull}
        w, wn = rev(w0, now)
        out["week"] = {"revenue": w, "sales": wn}
        out["buyers_today"] = int(_one(c, f"SELECT COUNT(DISTINCT user_id) FROM transactions WHERE {ok} AND {sale} AND user_id IS NOT NULL AND created_at>=?", (_fmt(t0),)))
        att = int(_one(c, f"SELECT COUNT(*) FROM transactions WHERE {sale} AND created_at>=?", (_fmt(t0),)))
        out["attempts_today"] = att
        out["success_today"] = round(100 * tn / att, 1) if att else None
        # hourly pulse (local hours) today vs yesterday
        def hours(a, b):
            h = [0.0] * 24
            for r in _q(c, f"SELECT created_at, amount FROM transactions WHERE {ok} AND {sale} AND created_at>=? AND created_at<?", (_fmt(a), _fmt(b))):
                try:
                    d = datetime.strptime(str(r[0])[:19], "%Y-%m-%d %H:%M:%S") + timedelta(minutes=tz)
                    h[d.hour] += _num(r[1])
                except Exception:
                    pass
            return [round(x) for x in h]
        out["pulse"] = {"today": hours(t0, now), "yesterday": hours(y0, t0)}
        # needs attention
        thirty = _fmt(now - timedelta(minutes=30))
        wk = _fmt(now - timedelta(days=7))
        ff = _q(c, "SELECT COUNT(*), COALESCE(SUM(amount),0) FROM transactions WHERE status='fulfillment_failed' AND created_at>=?", (wk,))
        pend = _q(c, "SELECT COUNT(*), COALESCE(SUM(amount),0) FROM transactions WHERE status IN ('pending','processing','paid') AND created_at<? AND created_at>=?", (thirty, wk))
        fl = _q(c, "SELECT COUNT(*), COALESCE(SUM(amount),0) FROM transactions WHERE status='failed' AND created_at>=?", (_fmt(t0),))
        out["attention"] = {
            "fulfillment_failed": {"n": int(ff[0][0]) if ff else 0, "value": _num(ff[0][1]) if ff else 0},
            "stuck_pending": {"n": int(pend[0][0]) if pend else 0, "value": _num(pend[0][1]) if pend else 0},
            "failed_today": {"n": int(fl[0][0]) if fl else 0, "value": _num(fl[0][1]) if fl else 0},
            "alerts": [dict(r) for r in _q(c, "SELECT id, severity, title, created_at FROM admin_alert WHERE resolved_at IS NULL ORDER BY id DESC LIMIT 6")] if _has(c, "admin_alert") else [],
        }
        # gateways (from the gateway watcher, last window)
        gws = []
        if _has(c, "gateway_attempt"):
            names = [r[0] for r in _q(c, "SELECT DISTINCT gateway FROM gateway_attempt WHERE at>=datetime('now','-1 day')")]
            try:
                import net365_gwwatch as G
                for n in names:
                    h = G.health(n)
                    gws.append({"gateway": n, "status": h["status"], "pct": h["pct"], "ok": h["ok"], "fail": h["fail"], "last_error": (h.get("last_error") or "")[:120]})
            except Exception as e:
                log.debug("gateway health unavailable: %s", e)
        out["gateways"] = gws
        # people
        ucols = _cols(c, "users")
        if ucols:
            out["people"] = {
                "total": int(_one(c, "SELECT COUNT(*) FROM users")),
                "new_today": int(_one(c, "SELECT COUNT(*) FROM users WHERE created_at>=?", (_fmt(t0),))),
                "new_week": int(_one(c, "SELECT COUNT(*) FROM users WHERE created_at>=?", (_fmt(w0),))),
                "suspended": int(_one(c, "SELECT COUNT(*) FROM users WHERE LOWER(COALESCE(account_status,'active'))<>'active'")) if "account_status" in ucols else 0,
            }
        # wallets
        wc = _cols(c, "wallets")
        bal = next((x for x in ("balance", "balance_ngn", "available_balance") if x in wc), None)
        if bal:
            r = _q(c, f"SELECT COALESCE(SUM({bal}),0), COUNT(CASE WHEN {bal}>0 THEN 1 END) FROM wallets" + (" WHERE COALESCE(currency,'NGN')='NGN'" if "currency" in wc else ""))
            if r:
                out["wallets"] = {"balance": _num(r[0][0]), "holders": int(r[0][1])}
        topups = _num(_one(c, f"SELECT COALESCE(SUM(amount),0) FROM transactions WHERE tx_type='wallet_funding' AND {ok} AND created_at>=?", (_fmt(t0),)))
        out.setdefault("wallets", {})["topups_today"] = topups
        # visits
        if _has(c, "visitor_logs"):
            vc = _cols(c, "visitor_logs")
            ip = "ip_address" if "ip_address" in vc else ("ip" if "ip" in vc else None)
            v = int(_one(c, "SELECT COUNT(*) FROM visitor_logs WHERE visited_at>=?", (_fmt(t0),)))
            u = int(_one(c, f"SELECT COUNT(DISTINCT {ip}) FROM visitor_logs WHERE visited_at>=?", (_fmt(t0),))) if ip else None
            out["visits"] = {"today": v, "unique_today": u, "conversion": round(100 * out["buyers_today"] / u, 1) if u else None}
        # live feed
        o = ", (SELECT origin FROM tx_origin x WHERE x.reference=t.reference) AS origin" if _has(c, "tx_origin") else ", NULL AS origin"
        feed = []
        for r in _q(c, f"SELECT t.reference, t.user_id, t.status, t.amount, t.currency, t.tx_type, t.created_at, t.payload, t.provider{o} FROM transactions t ORDER BY t.created_at DESC LIMIT 12"):
            try:
                pl = json.loads(r["payload"]) if r["payload"] else {}
            except Exception:
                pl = {}
            src = (pl.get("source") if isinstance(pl, dict) else None) or r["origin"] or "site"
            feed.append({"reference": r["reference"], "status": r["status"], "amount": _num(r["amount"]), "currency": r["currency"] or "NGN",
                         "tx_type": r["tx_type"], "created_at": r["created_at"], "channel": str(src).lower(),
                         "gateway": (r["provider"] or "").lower(), "network": (pl.get("network") if isinstance(pl, dict) else "") or "",
                         "guest": r["user_id"] is None})
        out["feed"] = feed
        return out
    finally:
        c.close()


def init_overview(app, db, admin_required):
    _d["db"] = db

    @app.route("/api/admin/overview", methods=["GET"])
    @admin_required
    def admin_overview_data():
        try:
            tz = max(-840, min(840, int(request.args.get("tz") or 0)))
        except Exception:
            tz = 0
        t0 = time.time()
        try:
            d = _build(tz)
        except Exception as e:
            log.exception("overview failed")
            return jsonify({"success": False, "error": str(e)}), 500
        d["ms"] = int((time.time() - t0) * 1000)
        return jsonify(d)
