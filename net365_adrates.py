"""
Net365 Ad Credits v2: earn credits from the REAL margin of each transaction (the rate card), not from a guessed fee.

Why: ad views are a promise Net365 pays out of what it actually keeps. What it keeps per payment is
    NET MARGIN = supplier commission (rate card) + any customer fee - the cost of taking the payment (gateway)
so credits are sized from that, and never paid on a payment that lost money.

Earning modes (Admin > Ad Credits > "Earning rules"):
  legacy  the Phase 2 formula (estimated fee x service %). Stays the default until you switch, so nothing changes by itself.
  margin  views = net margin x the share you set for that service / the naira value of one view.
  flat    a fixed number of views per payment per service, but only when the payment made at least the minimum net margin.
  hybrid  the larger of margin and flat, but never more than the whole net margin.
Always on top of every mode (unchanged from Phase 2): the inventory meter, the daily cap per user, the hold period, rollout and holdout.

Seeded rate cards (edit any row in admin; commissions change):
  vtpass   the "API" column of VTpass's published commission page
  monnify  the "Billers and Pricing" sheet
A transaction uses the rate of the provider that actually delivered it (read from provider_attempts). A product with no rate
row falls back to "default commission %" and is flagged ESTIMATED in the log.

Every decision (including "no margin, no credits") is written to ad_earn_log so the economics are visible, not guessed.
Installed by init_adcredits(); nothing to add in app.py.
"""
from __future__ import annotations

import json
import logging
import time
from datetime import datetime, timedelta, timezone

from flask import jsonify, request

logger = logging.getLogger(__name__)

_ready = False
_cache = {"t": 0.0, "s": None, "rates_t": 0.0, "rates": None}

SERVICES = ("airtime", "data", "electricity", "tv", "education", "insurance")
MODES = ("legacy", "margin", "flat", "hybrid")

DEFAULTS = {
    "earn_mode": "legacy",
    "share_pct": json.dumps({s: 20 for s in SERVICES}),     # % of the NET margin returned as ad views, per service
    "flat_views": json.dumps({"airtime": 1, "data": 1, "electricity": 2, "tv": 2, "education": 1, "insurance": 2}),
    "min_net_margin_ngn": "10",        # below this net margin a payment earns nothing
    "tx_view_cap": "200",              # most views one payment can ever earn
    "default_commission_pct": "1.0",   # used when a product has no rate row (flagged ESTIMATED)
    "gateway_pct": "1.5",              # what taking a card/bank payment costs, as % of what the customer paid
    "gateway_flat_ngn": "100",         # fixed part of that cost ...
    "gateway_flat_from_ngn": "2500",   # ... charged only when the payment is at least this much
    "gateway_cap_ngn": "2000",         # most the gateway can charge on one payment
    "min_one_view": "0",               # round a tiny positive margin up to one view (Phase 2 did this)
}
# Defaults for the gateway lines are common published card rates. Replace them with YOUR real contract before relying on the numbers.


def _ac():
    import net365_adcredits as ac
    return ac


def _conn():
    return _ac()._conn()


def _commit(c):
    return _ac()._commit(c)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")


# ------------------------------------------------------------------ rate card seed
# (provider, service, product, label, pct, flat_ngn, cap_ngn)
_SEED = []


def _add(provider, service, rows):
    for product, label, pct, cap in rows:
        _SEED.append((provider, service, product, label, pct, None, cap))


_add("vtpass", "airtime", [("mtn", "MTN Airtime", 3.0, None), ("airtel", "Airtel Airtime", 3.4, None),
                           ("glo", "Glo Airtime", 4.0, None), ("9mobile", "9mobile Airtime", 4.0, None)])
_add("vtpass", "data", [("mtn", "MTN Data", 3.0, None), ("airtel", "Airtel Data", 3.4, None),
                        ("glo", "Glo Data", 4.0, None), ("9mobile", "9mobile Data", 4.0, None)])
_add("vtpass", "electricity", [("aba", "Aba Power", 1.7, None), ("abuja", "Abuja (AEDC)", 1.2, 1300), ("benin", "Benin (BEDC)", 1.5, None),
                               ("eko", "Eko (EKEDC)", 1.0, None), ("enugu", "Enugu (EEDC)", 1.4, None), ("ibadan", "Ibadan (IBEDC)", 1.1, None),
                               ("ikeja", "Ikeja Electric", 1.0, 1500), ("jos", "Jos (JED)", 0.9, None), ("kaduna", "Kaduna (KAEDCO)", 1.5, None),
                               ("kano", "Kano (KEDCO)", 1.0, None), ("portharcourt", "Port Harcourt (PHED)", 1.1, None), ("yola", "Yola (YEDC)", 1.2, None)])
_add("vtpass", "tv", [("dstv", "DStv", 1.5, None), ("gotv", "GOtv", 1.5, None), ("startimes", "StarTimes", 2.0, None)])
_SEED.append(("vtpass", "education", "waec", "WAEC result checker PIN", None, 250.0, None))
_add("monnify", "airtime", [("mtn", "MTN Airtime", 3.0, None), ("airtel", "Airtel Airtime", 3.0, None),
                            ("glo", "Glo Airtime", 5.0, None), ("9mobile", "9mobile Airtime", 4.5, None)])
_add("monnify", "data", [("mtn", "MTN Data", 3.0, None), ("airtel", "Airtel Data", 3.0, None),
                         ("glo", "Glo Data", 5.0, None), ("9mobile", "9mobile Data", 4.5, None)])
_add("monnify", "electricity", [("benin", "Benin (BEDC)", 1.8, None), ("ikeja", "Ikeja Electric", 0.8, None), ("abuja", "Abuja (AEDC)", 1.5, None),
                                ("eko", "Eko (EKEDC)", 1.0, None), ("enugu", "Enugu (EEDC)", 1.8, None), ("ibadan", "Ibadan (IBEDC)", 0.9, None),
                                ("jos", "Jos (JED)", 1.5, None), ("kaduna", "Kaduna (KAEDCO)", 1.5, None), ("kano", "Kano (KEDCO)", 1.3, None),
                                ("portharcourt", "Port Harcourt (PHED)", 1.4, None), ("aba", "Aba Power", 1.5, None), ("yola", "Yola (YEDC)", 1.1, None)])
_add("monnify", "tv", [("dstv", "DStv", 1.5, None), ("gotv", "GOtv", 1.5, None), ("startimes", "StarTimes", 1.5, None)])


def _schema():
    c = _conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS ad_rate_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        c.execute("""CREATE TABLE IF NOT EXISTS ad_rate_card (
            id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, service TEXT NOT NULL, product TEXT NOT NULL,
            label TEXT, commission_pct REAL, flat_ngn REAL, cap_ngn REAL, updated_at TEXT)""")
        c.execute("CREATE UNIQUE INDEX IF NOT EXISTS uq_rate_card ON ad_rate_card(provider, service, product)")
        c.execute("""CREATE TABLE IF NOT EXISTS ad_earn_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT UNIQUE NOT NULL, user_id INTEGER, created_at TEXT NOT NULL,
            service TEXT, product TEXT, provider TEXT, mode TEXT, amount REAL, commission REAL, fee REAL, gateway REAL,
            net_margin REAL, share_pct REAL, value_ngn REAL, views INTEGER, reason TEXT, estimated INTEGER DEFAULT 0)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_earn_log_ts ON ad_earn_log(created_at)")
        if not c.execute("SELECT 1 FROM ad_rate_card LIMIT 1").fetchone():          # first run only: never overwrite your edits
            for p, s, prod, label, pct, flat, cap in _SEED:
                c.execute("INSERT OR IGNORE INTO ad_rate_card (provider, service, product, label, commission_pct, flat_ngn, cap_ngn, updated_at) "
                          "VALUES (?,?,?,?,?,?,?,?)", (p, s, prod, label, pct, flat, cap, _now()))
        _commit(c)
    finally:
        c.close()


# ------------------------------------------------------------------ settings
def settings(force=False):
    if not force and _cache["s"] is not None and time.time() - _cache["t"] < 5:
        return _cache["s"]
    s = dict(DEFAULTS)
    try:
        c = _conn()
        try:
            for r in c.execute("SELECT key, value FROM ad_rate_settings").fetchall():
                if r["key"] in DEFAULTS:
                    s[r["key"]] = r["value"]
        finally:
            c.close()
    except Exception:
        logger.warning("adrates: settings unreadable; defaults used", exc_info=True)
    _cache.update(t=time.time(), s=s)
    return s


def _f(key, default=0.0):
    try:
        return float(settings().get(key, default))
    except (TypeError, ValueError):
        return default


def _map(key):
    base = json.loads(DEFAULTS[key])
    try:
        base.update({k: float(v) for k, v in json.loads(settings().get(key) or "{}").items() if k in SERVICES})
    except Exception:
        pass
    return base


def active():
    return _ready and str(settings().get("earn_mode")) in ("margin", "flat", "hybrid")


_NUM = {"min_net_margin_ngn": (0, 1e6), "tx_view_cap": (1, 100000), "default_commission_pct": (0, 30), "gateway_pct": (0, 10),
        "gateway_flat_ngn": (0, 1000), "gateway_flat_from_ngn": (0, 1e6), "gateway_cap_ngn": (0, 100000)}


def save_settings(updates):
    saved = {}
    for k, v in (updates or {}).items():
        if k not in DEFAULTS:
            return False, f"Unknown setting: {k}", {}
        if k == "earn_mode":
            if str(v) not in MODES:
                return False, "earn_mode must be legacy, margin, flat or hybrid", {}
            v = str(v)
        elif k in ("share_pct", "flat_views"):
            try:
                d = v if isinstance(v, dict) else json.loads(v)
                hi = 100 if k == "share_pct" else 1000
                clean = {}
                for s in SERVICES:
                    if s in d:
                        n = float(d[s])
                        if n < 0 or n > hi:
                            return False, f"{k} for {s} must be between 0 and {hi}", {}
                        clean[s] = n
                v = json.dumps(clean)
            except Exception:
                return False, f"{k} must look like " + '{"airtime": 20, ...}', {}
        elif k == "min_one_view":
            v = "1" if str(v).lower() in ("1", "true", "yes", "on") else "0"
        else:
            try:
                n = float(v)
            except (TypeError, ValueError):
                return False, f"{k} must be a number", {}
            lo, hi = _NUM[k]
            if n < lo or n > hi:
                return False, f"{k} must be between {lo} and {hi}", {}
            v = str(int(n)) if n == int(n) else str(n)
        saved[k] = str(v)
    c = _conn()
    try:
        for k, v in saved.items():
            c.execute("INSERT INTO ad_rate_settings(key, value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        _commit(c)
    finally:
        c.close()
    _cache["t"] = 0.0
    return True, "", saved


# ------------------------------------------------------------------ rate card
def rates(force=False):
    if not force and _cache["rates"] is not None and time.time() - _cache["rates_t"] < 5:
        return _cache["rates"]
    out = {}
    try:
        c = _conn()
        try:
            for r in c.execute("SELECT * FROM ad_rate_card").fetchall():
                out[(r["provider"], r["service"], r["product"])] = dict(r)
        finally:
            c.close()
    except Exception:
        logger.warning("adrates: rate card unreadable", exc_info=True)
    _cache.update(rates=out, rates_t=time.time())
    return out


def save_rate(data):
    prov = str(data.get("provider") or "").strip().lower()
    svc = str(data.get("service") or "").strip().lower()
    prod = str(data.get("product") or "").strip().lower()
    if not prov or not prod or svc not in SERVICES:
        return False, "provider, service and product are required"
    try:
        pct = None if data.get("commission_pct") in (None, "") else float(data["commission_pct"])
        flat = None if data.get("flat_ngn") in (None, "") else float(data["flat_ngn"])
        cap = None if data.get("cap_ngn") in (None, "", 0, "0") else float(data["cap_ngn"])
    except (TypeError, ValueError):
        return False, "Commission, flat amount and cap must be numbers"
    if pct is None and flat is None:
        return False, "Enter a commission % or a flat naira amount"
    if (pct is not None and not (0 <= pct <= 30)) or (flat is not None and not (0 <= flat <= 100000)) or (cap is not None and cap < 0):
        return False, "Commission must be 0 to 30 %, flat 0 to 100,000, cap 0 or more"
    c = _conn()
    try:
        c.execute("""INSERT INTO ad_rate_card (provider, service, product, label, commission_pct, flat_ngn, cap_ngn, updated_at)
                     VALUES (?,?,?,?,?,?,?,?) ON CONFLICT(provider, service, product) DO UPDATE SET label=excluded.label,
                     commission_pct=excluded.commission_pct, flat_ngn=excluded.flat_ngn, cap_ngn=excluded.cap_ngn, updated_at=excluded.updated_at""",
                  (prov, svc, prod, str(data.get("label") or prod)[:60], pct, flat, cap, _now()))
        _commit(c)
    finally:
        c.close()
    _cache["rates_t"] = 0.0
    return True, ""


def delete_rate(provider, service, product):
    c = _conn()
    try:
        c.execute("DELETE FROM ad_rate_card WHERE provider=? AND service=? AND product=?", (provider, service, product)); _commit(c)
    finally:
        c.close()
    _cache["rates_t"] = 0.0


# ------------------------------------------------------------------ the maths
def gateway_cost(charge):
    """What taking this payment cost: pct of what the customer paid, plus a fixed part from a threshold, capped."""
    charge = float(charge or 0)
    cost = charge * _f("gateway_pct", 1.5) / 100.0
    if charge >= _f("gateway_flat_from_ngn", 2500):
        cost += _f("gateway_flat_ngn", 100)
    cap = _f("gateway_cap_ngn", 2000)
    return min(cost, cap) if cap > 0 else cost


def commission(amount, rate):
    """(naira commission, estimated?) for a service amount."""
    if rate is None:
        return float(amount) * _f("default_commission_pct", 1.0) / 100.0, True
    if rate.get("flat_ngn") is not None:
        return float(rate["flat_ngn"]), False
    c = float(amount) * float(rate.get("commission_pct") or 0) / 100.0
    cap = rate.get("cap_ngn")
    return (min(c, float(cap)) if cap else c), False


def work_out(service, product, provider, service_amount, fee=0.0, charge=None, mode=None):
    """Pure calculation, also used by the admin what-if calculator. Returns the full breakdown including fractional views."""
    mode = mode or settings().get("earn_mode")
    rate = rates().get((provider, service, product))
    comm, est = commission(service_amount, rate)
    gw = gateway_cost(charge if charge is not None else float(service_amount) + float(fee or 0))
    net = comm + float(fee or 0) - gw
    share = _map("share_pct").get(service, 0.0)
    flat = _map("flat_views").get(service, 0.0)
    vv = max(0.1, _ac()._f("view_value_ngn", 1))
    out = {"commission": round(comm, 2), "fee": round(float(fee or 0), 2), "gateway": round(gw, 2), "net_margin": round(net, 2),
           "share_pct": share, "flat_views": flat, "estimated": est, "provider": provider, "product": product, "service": service,
           "mode": mode, "base_views": 0.0, "reason": "ok"}
    if mode == "legacy":
        out["reason"] = "legacy"
        return out
    if net <= 0:
        out["reason"] = "no_margin"
        return out
    if net < _f("min_net_margin_ngn", 10):
        out["reason"] = "below_min_margin"
        return out
    by_margin = net * share / 100.0 / vv
    if mode == "margin":
        base = by_margin
    elif mode == "flat":
        base = flat
    else:                                   # hybrid: whichever is larger, but never more than the whole net margin
        base = min(max(by_margin, flat), net / vv)
    out["base_views"] = round(min(base, _f("tx_view_cap", 200)), 4)
    if out["base_views"] <= 0:
        out["reason"] = "too_small"
    return out


def _identify(reference, service, payload, result):
    """Which supplier delivered the order and which product it was. Looks at provider_attempts first (exact), then the payload."""
    provider, key = "", ""
    try:
        c = _conn()
        try:
            r = c.execute("SELECT provider, network FROM provider_attempts WHERE reference=? AND status IN ('success','pending') "
                          "ORDER BY id DESC LIMIT 1", (reference,)).fetchone()
        finally:
            c.close()
        if r:
            provider, key = str(r["provider"] or ""), str(r["network"] or "")
    except Exception:
        pass
    if not provider:
        provider = str((result or {}).get("provider") or "reloadly")
    if not key:
        try:
            import net365_providers as np
            if service in ("airtime", "data"):
                key = np.network_for(payload.get("operator_name") or payload.get("network"), payload.get("phone")) or str(payload.get("network") or "")
            elif service == "electricity":
                key = str(payload.get("disco") or "") or np.disco_for(payload.get("biller_name"))
            else:
                key = str(payload.get("product") or "")
        except Exception:
            key = str(payload.get("product") or payload.get("network") or payload.get("disco") or "")
    return provider.lower(), str(key).lower()


def compute_for_tx(reference, tx, service, holder=None):
    """Called by award_for_reference. Returns base views (float) or 0.0; fills holder['info'] with the breakdown for the log."""
    try:
        payload = json.loads(tx["payload"] or "{}") if tx["payload"] else {}
    except Exception:
        payload = {}
    try:
        result = json.loads(tx["reloadly_result"] or "{}") if tx["reloadly_result"] else {}
    except Exception:
        result = {}
    charge = float(tx["amount"] or 0)
    try:
        fee = float(payload.get("fee_amount") or 0)
    except (TypeError, ValueError):
        fee = 0.0
    try:
        svc_amount = float(payload.get("service_amount") or (charge - fee))
    except (TypeError, ValueError):
        svc_amount = charge - fee
    provider, product = _identify(reference, service, payload, result)
    info = work_out(service, product, provider, svc_amount, fee, charge)
    info.update(amount=round(svc_amount, 2))
    if holder is not None:
        holder["info"] = info
    return info["base_views"], info["reason"]


def log_decision(reference, user_id, info, views, reason):
    if not info:
        return
    vv = max(0.1, _ac()._f("view_value_ngn", 1))
    c = _conn()
    try:
        c.execute("""INSERT OR IGNORE INTO ad_earn_log (reference, user_id, created_at, service, product, provider, mode, amount, commission, fee,
                     gateway, net_margin, share_pct, value_ngn, views, reason, estimated) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                  (reference, user_id, _now(), info.get("service"), info.get("product"), info.get("provider"), info.get("mode"),
                   info.get("amount"), info.get("commission"), info.get("fee"), info.get("gateway"), info.get("net_margin"),
                   info.get("share_pct"), round(views * vv, 2), int(views), reason, 1 if info.get("estimated") else 0))
        _commit(c)
    finally:
        c.close()


def economics(days=30):
    days = max(1, min(int(days or 30), 365))
    since = (datetime.now(timezone.utc).replace(tzinfo=None) - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
    c = _conn()
    try:
        tot = c.execute("SELECT COUNT(*) n, COALESCE(SUM(amount),0) vol, COALESCE(SUM(commission),0) comm, COALESCE(SUM(gateway),0) gw, "
                        "COALESCE(SUM(fee),0) fee, COALESCE(SUM(net_margin),0) net, COALESCE(SUM(views),0) views, COALESCE(SUM(value_ngn),0) val, "
                        "COALESCE(SUM(estimated),0) est FROM ad_earn_log WHERE created_at >= ?", (since,)).fetchone()
        by = c.execute("SELECT service, product, provider, COUNT(*) n, SUM(amount) vol, SUM(net_margin) net, SUM(views) views, "
                       "SUM(CASE WHEN reason='no_margin' THEN 1 ELSE 0 END) nomargin, MAX(estimated) est FROM ad_earn_log WHERE created_at >= ? "
                       "GROUP BY service, product, provider ORDER BY SUM(net_margin) ASC", (since,)).fetchall()
        spent = c.execute("SELECT COALESCE(-SUM(views),0) FROM ad_credit_ledger WHERE kind='spend' AND created_at >= ?",
                          (since.replace(" ", "T"),)).fetchone()[0]
    finally:
        c.close()
    t = dict(tot)
    t["payout_ratio_pct"] = round(100.0 * t["val"] / t["net"], 1) if t["net"] > 0 else None
    return {"days": days, "totals": t, "views_spent": int(spent or 0), "by_product": [dict(r) for r in by]}


# ------------------------------------------------------------------ admin API
def init_adrates(app, admin_required):
    global _ready
    try:
        _schema()
        _ready = True
    except Exception:
        logger.exception("adrates: schema setup failed; credits stay on the Phase 2 formula")
        return

    @app.get("/api/admin/adrates")
    @admin_required
    def adrates_overview():
        try:
            rows = sorted(rates(force=True).values(), key=lambda r: (r["service"], r["product"], r["provider"]))
            return jsonify(success=True, settings=dict(settings(force=True)), share_pct=_map("share_pct"), flat_views=_map("flat_views"),
                           rates=rows, services=list(SERVICES), modes=list(MODES), view_value=_ac()._f("view_value_ngn", 1))
        except Exception as e:
            logger.exception("adrates overview failed")
            return jsonify(success=False, error=str(e)), 500

    @app.post("/api/admin/adrates/settings")
    @admin_required
    def adrates_settings():
        ok, err, saved = save_settings(request.get_json(silent=True) or {})
        if not ok:
            return jsonify(success=False, error=err), 400
        logger.warning("ADRATES: settings changed %s", list(saved.keys()))
        return jsonify(success=True, saved=saved)

    @app.post("/api/admin/adrates/rate")
    @admin_required
    def adrates_rate():
        ok, err = save_rate(request.get_json(silent=True) or {})
        return (jsonify(success=True), 200) if ok else (jsonify(success=False, error=err), 400)

    @app.post("/api/admin/adrates/rate/delete")
    @admin_required
    def adrates_rate_delete():
        d = request.get_json(silent=True) or {}
        delete_rate(str(d.get("provider") or ""), str(d.get("service") or ""), str(d.get("product") or ""))
        return jsonify(success=True)

    @app.get("/api/admin/adrates/simulate")
    @admin_required
    def adrates_simulate():
        a = request.args
        try:
            amount = float(a.get("amount"))
            fee = float(a.get("fee") or 0)
        except (TypeError, ValueError):
            return jsonify(success=False, error="amount must be a number"), 400
        service = str(a.get("service") or "")
        if service not in SERVICES:
            return jsonify(success=False, error="unknown service"), 400
        mode = a.get("mode") or None
        if mode and mode not in MODES:
            return jsonify(success=False, error="unknown mode"), 400
        res = work_out(service, str(a.get("product") or "").lower(), str(a.get("provider") or "vtpass").lower(), amount, fee, None,
                       mode if mode and mode != "legacy" else (mode or settings().get("earn_mode")))
        vv = max(0.1, _ac()._f("view_value_ngn", 1))
        res["views"] = int(res["base_views"])
        res["value_ngn"] = round(res["views"] * vv, 2)
        return jsonify(success=True, **res)

    @app.get("/api/admin/adrates/economics")
    @admin_required
    def adrates_economics():
        try:
            return jsonify(success=True, **economics(request.args.get("days", 30)))
        except Exception as e:
            logger.exception("adrates economics failed")
            return jsonify(success=False, error=str(e)), 500
