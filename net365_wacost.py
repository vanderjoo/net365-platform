"""
Net365 WhatsApp profitability: set the WhatsApp message cost, watch real profit by channel, and simulate fees.

What the admin gets (all under /api/admin/wacost*):
  GET  /api/admin/wacost             settings + the fee the server enforces now + the bot's live message meter (if reachable)
  POST /api/admin/wacost/settings    msg_cost_ngn, msgs_per_purchase, target_margin_ngn
  GET  /api/admin/wacost/summary     fulfilled purchases by channel (whatsapp / telegram / web): margin before and after message cost,
                                     and WhatsApp by ticket size, with the loss-making share
  GET  /api/admin/wacost/simulate    one purchase: web vs WhatsApp margin, the flat fee that breaks even, and a table by ticket size

Net margin = supplier commission + customer fee - gateway cost (the same rule as the credits rate card, net365_adrates).
WhatsApp also pays msgs_per_purchase x msg_cost_ngn to Meta. Telegram and web pay nothing per message.
The enforced WhatsApp fee itself is set by WA_FEE_FLAT_NGN / WA_FEE_WAIVE_ABOVE_NGN on the Flask and bot services (see README).
"""
import json
import logging
import os
from datetime import datetime, timedelta, timezone

from flask import jsonify, request

logger = logging.getLogger("net365.wacost")

DEFAULTS = {"msg_cost_ngn": 14.0, "msgs_per_purchase": 6.0, "target_margin_ngn": 0.0}
LIMITS = {"msg_cost_ngn": (0.0, 1000.0), "msgs_per_purchase": (0.0, 100.0), "target_margin_ngn": (-1000.0, 100000.0)}
BANDS = [(0, 1000, "under 1,000"), (1000, 2000, "1,000 to 1,999"), (2000, 5000, "2,000 to 4,999"),
         (5000, 10000, "5,000 to 9,999"), (10000, 10 ** 12, "10,000 and over")]
SIM_TICKETS = [500, 1000, 2000, 5000, 10000, 20000]


def _ac():
    import net365_adcredits as ac
    return ac


def _ar():
    import net365_adrates as ar
    return ar


_GET_CONN = None   # set by init_wacost: the app's own database connection, so this page never depends on another module for storage


def _conn():
    if _GET_CONN is not None:
        return _GET_CONN()
    return _ac()._conn()


def _gateway_cost(total):
    """Gateway cost for one payment. Uses the credits rate card (net365_adrates) when it is installed; otherwise a placeholder
    (1.5% + N100 from N2,500, capped at N2,000, the same one wa_breakeven.py uses) so the simulator still works."""
    try:
        return _ar().gateway_cost(total)
    except Exception:
        return min(float(total) * 0.015 + (100.0 if float(total) >= 2500 else 0.0), 2000.0)


def _schema():
    c = _conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS wa_cost_settings (key TEXT PRIMARY KEY, value TEXT)")
        c.commit()
    finally:
        c.close()


def get_settings():
    out = dict(DEFAULTS)
    c = _conn()
    try:
        for r in c.execute("SELECT key, value FROM wa_cost_settings").fetchall():
            if r["key"] in out:
                try:
                    out[r["key"]] = float(r["value"])
                except (TypeError, ValueError):
                    pass
    finally:
        c.close()
    return out


def save_settings(d):
    clean = {}
    for k, (lo, hi) in LIMITS.items():
        if k in d and d[k] not in (None, ""):
            try:
                v = float(d[k])
            except (TypeError, ValueError):
                return False, f"{k} must be a number", {}
            if not (lo <= v <= hi):
                return False, f"{k} must be between {lo:g} and {hi:g}", {}
            clean[k] = v
    if not clean:
        return False, "nothing to save", {}
    c = _conn()
    try:
        for k, v in clean.items():
            c.execute("INSERT INTO wa_cost_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (k, str(v)))
        c.commit()
    finally:
        c.close()
    return True, "", clean


def enforced_fee():
    """The WhatsApp fee this Flask service is enforcing right now (from its own environment)."""
    def f(name):
        try:
            return float(os.getenv(name, 0) or 0)
        except ValueError:
            return 0.0
    return {"flat_ngn": f("WA_FEE_FLAT_NGN"), "waive_above_ngn": f("WA_FEE_WAIVE_ABOVE_NGN"),
            "percent": f("FEE_PERCENT") if os.getenv("FEE_PERCENT") else 2.5}


def surcharge(ticket, flat, waive):
    if flat <= 0:
        return 0.0
    return 0.0 if (waive > 0 and ticket >= waive) else float(flat)


def measured_from_bot():
    """The bot's own message counter (GET /internal/wa-cost). None when the bot is not reachable: never blocks the page."""
    try:
        import requests
        base = os.getenv("CHAT_BOT_NOTIFY_URL", "http://127.0.0.1:3001/internal/notify").rsplit("/internal/notify", 1)[0]
        r = requests.get(base + "/internal/wa-cost", headers={"X-Bot-Secret": os.getenv("WHATSAPP_BOT_SECRET", "")}, timeout=3)
        if r.status_code == 200 and r.json().get("ok"):
            return r.json()
    except Exception:
        pass
    return None


# ------------------------------------------------------------------ the maths
def purchase_margin(ticket, comm_pct, fee_pct, flat=0.0, waive=0.0, wa=False, msgs=0.0, msg_cost=0.0, comm_ngn=None):
    """One purchase. Returns dict(commission, fee, gateway, messages, net). Uses the rate card's gateway cost rule."""
    ticket = float(ticket)
    comm = float(comm_ngn) if comm_ngn is not None else ticket * float(comm_pct) / 100.0
    fee = ticket * float(fee_pct) / 100.0 + (surcharge(ticket, flat, waive) if wa else 0.0)
    gw = _gateway_cost(ticket + fee)
    msg = float(msgs) * float(msg_cost) if wa else 0.0
    return {"commission": round(comm, 2), "fee": round(fee, 2), "gateway": round(gw, 2), "messages": round(msg, 2),
            "net": round(comm + fee - gw - msg, 2)}


def breakeven_flat(ticket, comm_pct, fee_pct, msgs, msg_cost, target=0.0):
    """Smallest whole-naira flat WhatsApp fee that gives at least `target` net on this ticket (0 if none is needed)."""
    for flat in range(0, 2001):
        if purchase_margin(ticket, comm_pct, fee_pct, flat, 0, True, msgs, msg_cost)["net"] >= target:
            return flat
    return None


def recommend(comm_pct, fee_pct, msgs, msg_cost, target, min_ticket=500, max_ticket=20000):
    """Flat fee + waive threshold so every ticket from min_ticket up is at least `target`.
    Waive starts at the smallest ticket from which no fee is needed at all. The flat fee is then searched upward and checked on
    every ticket below the waive line, because a bigger fee can push a payment over the gateway's flat-charge threshold."""
    tickets = list(range(int(min_ticket), int(max_ticket) + 1, 100))
    ok_free = {t: purchase_margin(t, comm_pct, fee_pct, 0, 0, True, msgs, msg_cost)["net"] >= target for t in tickets}
    waive = next((t for t in tickets if all(ok_free[x] for x in tickets if x >= t)), None)
    if waive is None:
        waive = max_ticket + 100                      # fee needed across the whole range
    paying = [t for t in tickets if t < waive]
    if not paying:
        return {"flat": 0, "waive_above": 0, "note": ""}
    for flat in range(1, 2001):
        if all(purchase_margin(t, comm_pct, fee_pct, flat, 0, True, msgs, msg_cost)["net"] >= target for t in paying):
            return {"flat": flat, "waive_above": waive if waive <= max_ticket else 0, "note": ""}
    return {"flat": None, "waive_above": None, "note": "No flat fee up to N2,000 covers this: reduce messages per purchase or raise the normal fee."}


def simulate(ticket, comm_pct, fee_pct, flat, waive, msgs, msg_cost, target):
    web = purchase_margin(ticket, comm_pct, fee_pct)
    wa = purchase_margin(ticket, comm_pct, fee_pct, flat, waive, True, msgs, msg_cost)
    table = []
    for t in SIM_TICKETS:
        w = purchase_margin(t, comm_pct, fee_pct)
        a = purchase_margin(t, comm_pct, fee_pct, flat, waive, True, msgs, msg_cost)
        table.append({"ticket": t, "web": w["net"], "whatsapp": a["net"], "fee": a["fee"], "breakeven_flat": breakeven_flat(t, comm_pct, fee_pct, msgs, msg_cost, target)})
    return {"web": web, "whatsapp": wa, "breakeven_flat": breakeven_flat(ticket, comm_pct, fee_pct, msgs, msg_cost, target),
            "recommended": recommend(comm_pct, fee_pct, msgs, msg_cost, target), "table": table}


# ------------------------------------------------------------------ real purchases
def summary(days=30):
    days = max(1, min(int(days or 30), 365))
    st = get_settings()
    since = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    try:
        ac, ar = _ac(), _ar()
        types = tuple(ac.EARN_SERVICES.keys())
    except Exception as e:
        raise RuntimeError("Real-purchase margins need the credits rate card (net365_adcredits.py and net365_adrates.py) on the server: %s" % e)
    c = _conn()
    try:
        rows = c.execute(
            "SELECT reference, tx_type, amount, currency, payload, reloadly_result FROM transactions "
            "WHERE status = 'fulfilled' AND created_at >= ? AND tx_type IN (%s)" % ",".join("?" * len(types)), (since, *types)).fetchall()
    finally:
        c.close()
    ch = {k: {"purchases": 0, "volume": 0.0, "fee": 0.0, "margin_before": 0.0, "message_cost": 0.0, "estimated": 0} for k in ("whatsapp", "telegram", "web")}
    bands = [{"band": b[2], "purchases": 0, "before": 0.0, "after": 0.0, "losing": 0} for b in BANDS]
    msgs = st["msgs_per_purchase"]
    cost_each = msgs * st["msg_cost_ngn"]
    for r in rows:
        if str(r["currency"] or "NGN").upper() != "NGN":
            continue
        try:
            payload = json.loads(r["payload"] or "{}") if r["payload"] else {}
        except Exception:
            payload = {}
        src = str(payload.get("source") or "").lower()
        key = src if src in ("whatsapp", "telegram") else "web"
        holder = {}
        try:
            ar.compute_for_tx(r["reference"], r, ac.EARN_SERVICES[str(r["tx_type"]).lower()], holder)
        except Exception:
            logger.debug("wacost: could not work out %s", r["reference"], exc_info=True)
            continue
        info = holder.get("info")
        if not info:
            continue
        d = ch[key]
        d["purchases"] += 1
        d["volume"] += float(info.get("amount") or 0)
        d["fee"] += float(info.get("fee") or 0)
        d["margin_before"] += float(info["net_margin"])
        d["estimated"] += 1 if info.get("estimated") else 0
        if key == "whatsapp":
            d["message_cost"] += cost_each
            amt = float(info.get("amount") or 0)
            for i, (lo, hi, _) in enumerate(BANDS):
                if lo <= amt < hi:
                    bands[i]["purchases"] += 1
                    bands[i]["before"] += float(info["net_margin"])
                    bands[i]["after"] += float(info["net_margin"]) - cost_each
                    bands[i]["losing"] += 1 if (float(info["net_margin"]) - cost_each) < st["target_margin_ngn"] else 0
                    break
    for d in ch.values():
        d["margin_after"] = d["margin_before"] - d["message_cost"]
        d["per_purchase"] = round(d["margin_after"] / d["purchases"], 2) if d["purchases"] else None
        for k in ("volume", "fee", "margin_before", "message_cost", "margin_after"):
            d[k] = round(d[k], 2)
    for b in bands:
        n = b["purchases"]
        b["avg_before"] = round(b["before"] / n, 2) if n else None
        b["avg_after"] = round(b["after"] / n, 2) if n else None
        b["before"], b["after"] = round(b["before"], 2), round(b["after"], 2)
    return {"days": days, "settings": st, "channels": ch, "whatsapp_by_ticket": bands, "cost_per_purchase": round(cost_each, 2)}


# ------------------------------------------------------------------ admin API
def init_wacost(app, admin_required, get_conn=None):
    global _GET_CONN
    if get_conn is not None:
        _GET_CONN = get_conn
    try:
        _schema()
    except Exception:
        # keep the routes alive: the page then shows a clear error instead of a 404
        logger.exception("wacost: schema setup failed (settings cannot be saved until this is fixed)")

    def num(name, default):
        try:
            return float(request.args.get(name, default))
        except (TypeError, ValueError):
            return float(default)

    @app.get("/api/admin/wacost")
    @admin_required
    def wacost_overview():
        try:
            return jsonify(success=True, settings=get_settings(), enforced=enforced_fee(), measured=measured_from_bot())
        except Exception as e:
            logger.exception("wacost overview failed")
            return jsonify(success=False, error=str(e)), 500

    @app.post("/api/admin/wacost/settings")
    @admin_required
    def wacost_settings():
        ok, err, saved = save_settings(request.get_json(silent=True) or {})
        if not ok:
            return jsonify(success=False, error=err), 400
        logger.warning("WACOST: settings changed %s", saved)
        return jsonify(success=True, saved=saved)

    @app.get("/api/admin/wacost/summary")
    @admin_required
    def wacost_summary():
        try:
            return jsonify(success=True, **summary(request.args.get("days", 30)))
        except Exception as e:
            logger.exception("wacost summary failed")
            return jsonify(success=False, error=str(e)), 500

    @app.get("/api/admin/wacost/simulate")
    @admin_required
    def wacost_simulate():
        st = get_settings()
        try:
            ticket = num("ticket", 5000)
            if ticket <= 0:
                return jsonify(success=False, error="ticket must be above zero"), 400
            e = enforced_fee()
            out = simulate(ticket, num("comm_pct", 3), num("fee_pct", e["percent"]), num("flat", e["flat_ngn"]), num("waive", e["waive_above_ngn"]),
                           num("msgs", st["msgs_per_purchase"]), num("msg_cost", st["msg_cost_ngn"]), num("target", st["target_margin_ngn"]))
            return jsonify(success=True, **out)
        except Exception as ex:
            logger.exception("wacost simulate failed")
            return jsonify(success=False, error=str(ex)), 500
