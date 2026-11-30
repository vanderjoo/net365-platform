"""Net365 fee rules, real gateway cost recording and profit alerts.

1. FEE RULES (table fee_rule). One row per service, each in one of three modes:
     off     nothing changes: the existing fee behaviour is used.
     shadow  nothing changes for the customer, but every checkout logs "what we charged" against "what the rule would have charged",
             so the admin sees the money at stake before switching anything on.
     live    the rule sets the fee. fee = max(percent x amount, minimum fee), capped by the maximum fee, plus an optional surcharge
             for small purchases. A minimum purchase amount can also be enforced.
   Applies to the bill and bundle checkouts (electricity, tv, data bundles, education, insurance). Airtime top-ups keep using
   FEE_PERCENT / FEE_MIN_NGN from the environment because the top-up flow validates the fee the page sends.
   When a live fee applies on the website or mobile pages, the server first answers 409 FEE_CONFIRM with the fee and total. The
   page shows it and the customer confirms; the page then repeats the request with fee_ack. Telegram and WhatsApp see their own totals.

2. ACTUAL GATEWAY COST (table gateway_fee_actual). When a payment is verified and the gateway reports its fee, it is stored. Paystack
   reports it directly; Monnify is derived from the settlement amount when given. Observed cost is compared with the assumed rate.

3. ALERTS (Telegram + email through net365_gwwatch.alert_admin), checked every 30 minutes:
     * a service lost money over the last 7 days (once a day while it persists, one recovery message when it turns positive)
     * a gateway's observed cost differs from the assumed rate by more than 0.2 points over at least 20 payments

Endpoints (admin secret): GET /api/admin/fees, POST /api/admin/fees/rule, POST /api/admin/fees/check
"""
import logging
import sqlite3
import threading
import time
from datetime import datetime, timedelta

from flask import jsonify, request

log = logging.getLogger("net365.fees")
_d = {}
MODES = ("off", "shadow", "live")
SERVICES = ("electricity", "tv", "data", "education", "insurance")
CHAT = ("telegram", "whatsapp")
DEFAULT_RULE = {"mode": "off", "pct": 2.5, "min_fee": 30.0, "max_fee": 0.0, "min_amount": 0.0, "low_below": 0.0, "low_surcharge": 0.0}


def _conn():
    return _d["db"].get_db_connection()


def _num(v, d=0.0):
    try:
        f = float(v)
        return f if f == f and abs(f) != float("inf") else d
    except Exception:
        return d


def _schema():
    c = _conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS profit_assumption (k TEXT PRIMARY KEY, v TEXT)")
        c.execute("""CREATE TABLE IF NOT EXISTS fee_rule (service TEXT PRIMARY KEY, mode TEXT, pct REAL, min_fee REAL, max_fee REAL,
                     min_amount REAL, low_below REAL, low_surcharge REAL, updated_at TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS fee_shadow_log (id INTEGER PRIMARY KEY AUTOINCREMENT, service TEXT, amount REAL, charged_fee REAL,
                     rule_fee REAL, source TEXT, at TEXT DEFAULT (datetime('now')))""")
        c.execute("""CREATE TABLE IF NOT EXISTS gateway_fee_actual (reference TEXT PRIMARY KEY, gateway TEXT, amount REAL, fee REAL, at TEXT DEFAULT (datetime('now')))""")
        c.execute("CREATE INDEX IF NOT EXISTS ix_shadow_service ON fee_shadow_log(service, at)")
        c.execute("CREATE INDEX IF NOT EXISTS ix_gfa_gateway ON gateway_fee_actual(gateway, at)")
        for s in SERVICES:
            c.execute("INSERT OR IGNORE INTO fee_rule(service, mode, pct, min_fee, max_fee, min_amount, low_below, low_surcharge, updated_at) VALUES(?,?,?,?,?,?,?,?,datetime('now'))",
                      (s, "off", DEFAULT_RULE["pct"], DEFAULT_RULE["min_fee"], 0, 0, 0, 0))
        # One-time preset: UTILITY_COT_PERCENT (default 2.5) switches the bill services that are still Off to Live at that percentage.
        # Set UTILITY_COT_PERCENT=0 to skip it. Services you already set to Show only or Live are left alone.
        import os
        try:
            pct = float(os.getenv("UTILITY_COT_PERCENT", "2.5"))
        except ValueError:
            pct = 2.5
        done = c.execute("SELECT 1 FROM profit_assumption WHERE k='cot_preset_v1'").fetchone() if _has_table(c, "profit_assumption") else True
        if not done and pct > 0:
            c.execute("UPDATE fee_rule SET mode='live', pct=?, min_fee=0, updated_at=datetime('now') WHERE mode='off'", (min(pct, 25.0),))
            c.execute("INSERT OR REPLACE INTO profit_assumption(k,v) VALUES('cot_preset_v1', datetime('now'))")
            log.warning("COT preset applied: %s%% live on bill services that were off", pct)
        c.commit()
    finally:
        c.close()


def _has_table(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE name=?", (t,)).fetchone())


def rules():
    c = _conn()
    try:
        c.row_factory = sqlite3.Row
        return {r["service"]: dict(r) for r in c.execute("SELECT * FROM fee_rule")}
    except Exception:
        return {}
    finally:
        c.close()


def rule_fee(r, amount):
    fee = max(amount * _num(r.get("pct")) / 100.0, _num(r.get("min_fee")))
    if _num(r.get("max_fee")) > 0:
        fee = min(fee, _num(r["max_fee"]))
    if _num(r.get("low_below")) > 0 and amount < _num(r["low_below"]):
        fee += _num(r.get("low_surcharge"))
    return round(fee, 2)


def decide(service, amount, base_fee, src, data):
    """Called by a checkout BEFORE the payment is created. Returns {"fee", "block"?, "need_ack"?}. Never raises."""
    try:
        r = rules().get(service)
        if not r or r.get("mode") not in ("shadow", "live"):
            return {"fee": base_fee}
        new = rule_fee(r, amount)
        if r["mode"] == "shadow":
            try:
                c = _conn()
                try:
                    c.execute("INSERT INTO fee_shadow_log(service, amount, charged_fee, rule_fee, source) VALUES(?,?,?,?,?)", (service, amount, base_fee, new, src or "web"))
                    c.commit()
                finally:
                    c.close()
            except Exception:
                pass
            return {"fee": base_fee}
        if src in CHAT:
            new = max(new, _num(base_fee))      # the bots print their own total from FEE_PERCENT, so never charge less than that
        out = {"fee": new}
        if _num(r.get("min_amount")) > 0 and amount < _num(r["min_amount"]):
            out["block"] = f"The minimum for this purchase is ₦{_num(r['min_amount']):,.0f}."
            return out
        if new > 0 and src not in CHAT:
            ack = str((data or {}).get("fee_ack") or "")
            try:
                ok = abs(float(ack) - new) < 0.005
            except Exception:
                ok = False
            if not ok:
                out["need_ack"] = True
        return out
    except Exception:
        log.exception("fee decide failed; using the existing fee")
        return {"fee": base_fee}


def record_actual(reference, provider, res):
    """Store the real gateway fee when the verification result carries one. Never raises."""
    try:
        if not isinstance(res, dict) or not res.get("success"):
            return
        fee = res.get("gateway_fee")
        if fee is None or fee < 0:
            return
        c = _conn()
        try:
            c.execute("INSERT OR IGNORE INTO gateway_fee_actual(reference, gateway, amount, fee) VALUES(?,?,?,?)",
                      (str(reference), str(provider or "").lower(), _num(res.get("amount")), float(fee)))
            c.commit()
        finally:
            c.close()
    except Exception:
        pass


# ------------------------------------------------------------------ observed cost and drift
def observed(days=14):
    c = _conn()
    try:
        rows = c.execute("SELECT gateway, COUNT(*), COALESCE(SUM(amount),0), COALESCE(SUM(fee),0) FROM gateway_fee_actual WHERE at >= datetime('now', ?) GROUP BY gateway",
                         (f"-{days} days",)).fetchall()
    except Exception:
        return []
    finally:
        c.close()
    import net365_profit as PF
    A = PF.assumptions()
    out = []
    for g, n, amt, fee in rows:
        if not amt:
            continue
        # assumed cost over the SAME payments, using the rate card
        c2 = _conn()
        try:
            ps = c2.execute("SELECT amount FROM gateway_fee_actual WHERE gateway=? AND at >= datetime('now', ?)", (g, f"-{days} days")).fetchall()
        finally:
            c2.close()
        assumed = sum(PF._gw_cost(A, g if g in PF.KNOWN_GW else "other", _num(p[0])) for p in ps)
        out.append({"gateway": g, "payments": n, "amount": round(amt, 2), "observed_cost": round(fee, 2), "observed_pct": round(100 * fee / amt, 3),
                    "assumed_cost": round(assumed, 2), "assumed_pct": round(100 * assumed / amt, 3), "gap_pts": round(100 * (fee - assumed) / amt, 3)})
    return out


def run_checks():
    """Loss-making services and cost drift -> Telegram + email. Safe to call any time."""
    sent = []
    try:
        import net365_gwwatch as G
        import net365_profit as PF
    except Exception:
        return sent
    try:
        d = PF._engine(7, 0)
    except Exception:
        d = {}
    for i in (d.get("by_service") or []):
        key = f"loss:{i['key']}"
        if i["sales"] >= 5 and i["contribution"] < 0:
            nm = i["key"].replace("_", " ").title()
            if G.alert_admin(key, "warning", f"{nm} is losing money",
                             f"Last 7 days: {nm} lost about ₦{abs(i['contribution']):,.0f} on {i['sales']} sales (margin {i['margin_pct']}%). "
                             f"Open Profitability Intelligence to raise its fee, set a minimum amount or change its route.", remind_hours=24):
                sent.append(key)
        elif i["sales"] >= 5 and i["contribution"] > 0:
            G.resolve_alert(key, f"{i['key'].replace('_', ' ').title()} is profitable again", f"{i['key'].replace('_', ' ').title()} made about ₦{i['contribution']:,.0f} over the last 7 days.")
    for o in observed():
        key = f"drift:{o['gateway']}"
        if o["payments"] >= 20 and abs(o["gap_pts"]) >= 0.2:
            nm = o["gateway"].title()
            if G.alert_admin(key, "warning", f"{nm} costs have changed",
                             f"Over {o['payments']} recent payments {nm} actually cost {o['observed_pct']}% of what it collected, against {o['assumed_pct']}% assumed "
                             f"(gap {o['gap_pts']:+.2f} points). Update the rate in Profitability Intelligence, then review your fees.", remind_hours=48):
                sent.append(key)
        elif o["payments"] >= 20:
            G.resolve_alert(key, f"{o['gateway'].title()} costs are back in line", f"Observed {o['observed_pct']}% against {o['assumed_pct']}% assumed.")
    return sent


def _loop():
    time.sleep(120)
    while True:
        try:
            run_checks()
        except Exception:
            log.exception("profit checks failed")
        time.sleep(1800)


# ------------------------------------------------------------------ routes
def shadow_summary(days=14):
    c = _conn()
    try:
        rows = c.execute("SELECT service, COUNT(*), COALESCE(SUM(charged_fee),0), COALESCE(SUM(rule_fee),0) FROM fee_shadow_log WHERE at >= datetime('now', ?) GROUP BY service",
                         (f"-{days} days",)).fetchall()
    except Exception:
        rows = []
    finally:
        c.close()
    return {r[0]: {"checkouts": r[1], "charged": round(r[2], 2), "rule": round(r[3], 2), "extra": round(r[3] - r[2], 2)} for r in rows}


def init_fees(app, db, admin_required):
    _d["db"] = db
    _schema()
    threading.Thread(target=_loop, daemon=True, name="profit-alerts").start()

    @app.route("/api/admin/fees", methods=["GET"])
    @admin_required
    def admin_fees():
        return jsonify({"success": True, "rules": rules(), "shadow": shadow_summary(), "observed": observed(), "services": list(SERVICES)})

    @app.route("/api/admin/fees/rule", methods=["POST"])
    @admin_required
    def admin_fee_rule():
        b = request.get_json(silent=True) or {}
        svc = str(b.get("service") or "").lower()
        if svc not in SERVICES:
            return jsonify({"success": False, "error": "Unknown service"}), 400
        cur = rules().get(svc) or dict(DEFAULT_RULE)
        mode = b.get("mode", cur["mode"])
        if mode not in MODES:
            return jsonify({"success": False, "error": "Mode must be off, shadow or live"}), 400
        vals = {k: max(0.0, min(1e7, _num(b.get(k), cur.get(k)))) for k in ("pct", "min_fee", "max_fee", "min_amount", "low_below", "low_surcharge")}
        vals["pct"] = min(vals["pct"], 25.0)
        c = _conn()
        try:
            c.execute("UPDATE fee_rule SET mode=?, pct=?, min_fee=?, max_fee=?, min_amount=?, low_below=?, low_surcharge=?, updated_at=datetime('now') WHERE service=?",
                      (mode, vals["pct"], vals["min_fee"], vals["max_fee"], vals["min_amount"], vals["low_below"], vals["low_surcharge"], svc))
            if mode == "shadow" and cur.get("mode") != "shadow":
                c.execute("DELETE FROM fee_shadow_log WHERE service=?", (svc,))
            c.commit()
        finally:
            c.close()
        log.warning("fee rule changed: %s -> %s %s", svc, mode, vals)
        return jsonify({"success": True, "rules": rules()})

    @app.route("/api/admin/fees/check", methods=["POST"])
    @admin_required
    def admin_fee_check():
        return jsonify({"success": True, "sent": run_checks()})
