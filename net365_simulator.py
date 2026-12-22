"""Net365 Simulator (Mission Control): forecast, live pulse, plan-vs-actual and optimiser for the admin.

What it adds (read-only on payments; creates only sim_* tables):
  GET  /api/admin/sim/state          calibration: what your real data says (retention, transactions per customer, ticket, mix, fees)
  GET  /api/admin/sim/pulse          live: today vs a normal day, month-to-date vs plan, month-end forecast, alerts, recent orders
  GET  /api/admin/sim/history        daily history from the snapshot table (fast)
  POST /api/admin/sim/snapshot       rebuild the daily snapshots now
  GET/POST /api/admin/sim/scenarios  saved scenarios;  POST .../<id>/plan  makes one the plan that Pulse tracks;  DELETE .../<id>
  GET  /admin_simulator.js           the admin UI (it installs its own "Simulator" tab)

Money maths is NOT duplicated: contribution per payment comes from net365_profit (platform fee + supplier margin - gateway cost),
so the simulator, the Profitability tab and the Agents tab always agree.

Proactive alerts: a background sweep (default every 30 min) checks Pulse and, when a notify(title, message) callable is given to
init_simulator, sends each new 'action' alert once per 12 hours. Without notify it only records them for the admin page.
"""
import json
import logging
import math
import os
import sqlite3
import threading
import time
from collections import defaultdict
from datetime import datetime, timedelta

from flask import Response, jsonify, request

log = logging.getLogger("net365.sim")
_d = {}
_cache = {}
HERE = os.path.dirname(os.path.abspath(__file__))
MAX_SCENARIOS = 60


# ------------------------------------------------------------------ plumbing
def _np():
    import net365_profit as NP
    return NP


def _conn():
    c = _d["db"].get_db_connection()
    try:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=8000")
    except Exception:
        pass
    return c


def _has(c, t):
    return bool(c.execute("SELECT 1 FROM sqlite_master WHERE name=?", (t,)).fetchone())


def _num(v, d=0.0):
    try:
        f = float(v)
        return f if math.isfinite(f) else d
    except Exception:
        return d


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _schema():
    c = _conn()
    try:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS sim_scenarios (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, params TEXT NOT NULL, headline TEXT, targets TEXT,
            is_plan INTEGER DEFAULT 0, plan_start TEXT, created_at TEXT, updated_at TEXT);
        CREATE TABLE IF NOT EXISTS sim_daily (
            day TEXT PRIMARY KEY, tx INTEGER, throughput REAL, face REAL, fee REAL, supplier REAL, gateway_cost REAL, contribution REAL,
            buyers INTEGER, new_buyers INTEGER, new_users INTEGER, active_30d INTEGER, failed INTEGER, attempts INTEGER, computed_at TEXT);
        CREATE TABLE IF NOT EXISTS sim_meta (k TEXT PRIMARY KEY, v TEXT);
        """)
        c.commit()
    finally:
        c.close()


def _cached(key, ttl, fn):
    hit = _cache.get(key)
    if hit and time.time() - hit[0] < ttl:
        return hit[1]
    val = fn()
    _cache[key] = (time.time(), val)
    return val


# ------------------------------------------------------------------ data
def _sales_filter():
    return ("LOWER(t.status) IN ('fulfilled','completed') AND LOWER(COALESCE(t.tx_type,'')) NOT IN ('wallet_funding','transfer','cart','bulk_recharge') "
            "AND UPPER(COALESCE(t.currency,'NGN'))='NGN'")


def _loaded(days, tz):
    """Rows with economics attached, using exactly the profit module's maths. Cached for 45 s."""
    def go():
        NP = _np()
        A = NP.assumptions()
        c = _conn()
        try:
            c.execute("PRAGMA query_only = ON")
            rows = NP._load(c, datetime.utcnow() - timedelta(days=days + 1), tz)
        finally:
            c.close()
        ratio = NP._econ(rows, A) if rows else 0.0
        return rows, A, ratio
    return _cached(("rows", days, tz), 45, go)


def _first_purchase(c, tz):
    """user_id -> local date of first successful sale (all time)."""
    out = {}
    for r in c.execute(f"SELECT t.user_id, MIN(t.created_at) f FROM transactions t WHERE {_sales_filter()} AND t.user_id IS NOT NULL GROUP BY t.user_id"):
        try:
            out[r[0]] = (datetime.strptime(str(r[1])[:19], "%Y-%m-%d %H:%M:%S") + timedelta(minutes=tz)).strftime("%Y-%m-%d")
        except Exception:
            pass
    return out


def _retention(c, tz):
    """Share of each first-purchase cohort that bought again k calendar months later (completed months only)."""
    months = defaultdict(lambda: defaultdict(int))
    for r in c.execute(f"SELECT t.user_id, substr(t.created_at,1,7) ym FROM transactions t WHERE {_sales_filter()} AND t.user_id IS NOT NULL "
                       "GROUP BY t.user_id, ym"):
        months[r[0]][r[1]] = 1
    cur = (datetime.utcnow() + timedelta(minutes=tz)).strftime("%Y-%m")

    def add(ym, k):
        y, m = int(ym[:4]), int(ym[5:7])
        t = y * 12 + (m - 1) + k
        return "%04d-%02d" % (t // 12, t % 12 + 1)
    num = defaultdict(int)
    den = defaultdict(int)
    used = 0
    for u, ms in months.items():
        f = min(ms)
        if f >= cur:
            continue
        used += 1
        for k in range(0, 7):
            tgt = add(f, k)
            if tgt >= cur:
                break
            den[k] += 1
            if tgt in ms:
                num[k] += 1
    curve = [round(num[k] / den[k], 4) if den[k] >= 20 else None for k in range(7)]
    r1 = curve[1] if len(curve) > 1 else None
    r = None
    tail = [(k, v) for k, v in enumerate(curve) if k >= 1 and v]
    if r1 and len(tail) >= 2:
        k2, v2 = tail[-1]
        if k2 > 1 and v2 > 0:
            r = round(min(0.99, max(0.3, (v2 / r1) ** (1.0 / (k2 - 1)))), 4)
    return {"curve": curve, "r1": r1, "r": r, "cohort_users": used, "cohort_sizes": [den[k] for k in range(7)]}


def _state(tz):
    NP = _np()
    rows, A, ratio = _loaded(70, tz)
    c = _conn()
    try:
        c.execute("PRAGMA query_only = ON")
        out = {"success": True, "assumptions": A, "generated": _now(), "notes": []}
        agent = {}
        if _has(c, "ag_settings"):
            agent["settings"] = {r[0]: r[1] for r in c.execute("SELECT k, v FROM ag_settings")}
            agent["tiers"] = [dict(name=r[0], min_gmv_30d=r[1], share_pct=r[2]) for r in c.execute("SELECT name, min_gmv_30d, share_pct FROM ag_tiers ORDER BY min_gmv_30d")]
            agent["approved"] = c.execute("SELECT COUNT(*) FROM agents WHERE status='approved'").fetchone()[0]
            agent["attached"] = c.execute("SELECT COUNT(*) FROM ag_customers").fetchone()[0]
            agent["attached_30d"] = c.execute("SELECT COUNT(*) FROM ag_customers WHERE attached_at >= datetime('now','-30 days')").fetchone()[0]
            agent["commission_30d"] = round(c.execute("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE kind='commission' AND status='ok' AND created_at >= datetime('now','-30 days')").fetchone()[0], 2)
            agent["enabled"] = agent["settings"].get("enabled") == "1"
        out["agents"] = agent
        reg_total = c.execute("SELECT COUNT(*) FROM users").fetchone()[0] if _has(c, "users") else 0
        reg_30 = c.execute("SELECT COUNT(*) FROM users WHERE created_at >= datetime('now','-30 days')").fetchone()[0] if reg_total else 0
        first = _first_purchase(c, tz) if _has(c, "transactions") else {}
        ret = _retention(c, tz) if first else {"curve": [], "r1": None, "r": None, "cohort_users": 0}
    finally:
        c.close()
    today = (datetime.utcnow() + timedelta(minutes=tz)).strftime("%Y-%m-%d")
    d30 = (datetime.utcnow() + timedelta(minutes=tz) - timedelta(days=29)).strftime("%Y-%m-%d")
    d60 = (datetime.utcnow() + timedelta(minutes=tz) - timedelta(days=59)).strftime("%Y-%m-%d")
    sales = [r for r in rows if r["st"] == "fulfilled" and r["svc"] not in NP.NON_SALES and not r.get("bundle")]
    cur = [r for r in sales if r["day"] >= d30]
    prev = [r for r in sales if d60 <= r["day"] < d30]
    buyers30 = {r["u"] for r in cur if r["u"] is not None}
    buyersP = {r["u"] for r in prev if r["u"] is not None}
    n = len(cur)
    skey = NP._skey
    svc_n, svc_amt, gw_n = defaultdict(int), defaultdict(float), defaultdict(int)
    feecnt, feepct_sum = 0, 0.0
    for r in cur:
        k = skey(r)
        svc_n[k] += 1
        svc_amt[k] += r["amt"]
        gw_n[r["gwk"]] += 1
        if r["fee"] > 0 and r["face"] > 0:
            feecnt += 1
            feepct_sum += r["fee"] / r["face"] * 100
    mix = {k: round(v / n, 4) for k, v in svc_n.items()} if n else {}
    ticket_svc = {k: round(svc_amt[k] / svc_n[k], 2) for k in svc_n}
    avg_ticket = round(sum(r["amt"] for r in cur) / n, 2) if n else None
    con = sum(r["con"] for r in cur)
    thru = sum(r["amt"] for r in cur)
    att = [r for r in rows if r["day"] >= d30 and r["svc"] not in NP.NON_SALES and not r.get("bundle") and r["st"] in ("fulfilled", "failed", "fulfillment_failed")]
    succ = round(100.0 * sum(1 for r in att if r["st"] == "fulfilled") / len(att), 1) if att else None
    new30 = sum(1 for u in buyers30 if first.get(u) and first[u] >= d30)
    attached30 = out["agents"].get("attached_30d", 0) if out["agents"] else 0
    # monthly history from snapshots
    hist = _monthly()
    out["actual"] = {
        "registered_total": reg_total, "registered_30d": reg_30, "activated_total": len(first), "active_30d": len(buyers30), "active_prev_30d": len(buyersP),
        "new_buyers_30d": new30, "organic_new_30d": max(0, new30 - attached30),
        "tx_30d": n, "tx_per_active": round(n / len(buyers30), 2) if buyers30 else None, "avg_ticket": avg_ticket,
        "mix": mix, "ticket_by_svc": ticket_svc, "route": {k: round(v / n, 4) for k, v in gw_n.items()} if n else {},
        "fee_coverage": round(feecnt / n, 4) if n else None, "fee_pct_avg": round(feepct_sum / feecnt, 3) if feecnt else None,
        "throughput_30d": round(thru, 2), "contribution_30d": round(con, 2), "contribution_per_tx": round(con / n, 2) if n else None,
        "success_rate": succ, "retention": ret, "wallet_cost_rate_pct": round(ratio * 100, 3), "monthly": hist,
        "activation_rate": round(len(first) / reg_total, 4) if reg_total else None,
    }
    if not A.get("customised"):
        out["notes"].append("Supplier margins and gateway charges are typical rates, not your contracts. Set yours in Profitability > Assumptions so the simulator earns what you earn.")
    ag = out["agents"].get("settings") if out["agents"] else None
    if ag:
        pm, am = A["svc_margin"], {"airtime": ag.get("margin_airtime"), "data": ag.get("margin_data"), "electricity": ag.get("margin_electricity"), "tv": ag.get("margin_cable"), "education": ag.get("margin_pins")}
        diff = [f"{k} {pm.get(k)}% in Profitability vs {am[k]}% in Agents" for k in am if am[k] not in (None, "") and abs(_num(am[k]) - _num(pm.get(k))) >= 0.5]
        if diff:
            out["notes"].append("Two margin sets disagree: " + "; ".join(diff) + ". Agent commission is paid on the Agents figure, so align them.")
    if not rows:
        out["notes"].append("No transactions in the last 70 days, so the simulator is using defaults.")
    return out


# ------------------------------------------------------------------ snapshots
def _snapshot(days=120, tz=60):
    NP = _np()
    rows, A, _r = _loaded(days, tz)
    if not rows:
        return {"days": 0}
    c = _conn()
    try:
        first = _first_purchase(c, tz)
        newu = {}
        if _has(c, "users"):
            for r in c.execute("SELECT substr(datetime(created_at, ?),1,10) d, COUNT(*) FROM users GROUP BY d", (f"{tz:+d} minutes",)):
                newu[r[0]] = r[1]
        by = defaultdict(lambda: {"tx": 0, "thru": 0.0, "face": 0.0, "fee": 0.0, "sup": 0.0, "gwc": 0.0, "con": 0.0, "b": set(), "fail": 0, "att": 0})
        for r in rows:
            if r["svc"] in NP.NON_SALES:
                continue
            a = by[r["day"]]
            if r.get("bundle"):
                if r["st"] == "fulfilled":
                    a["con"] += r["con"]; a["gwc"] += r["gwc"]
                continue
            if r["st"] == "fulfilled":
                a["tx"] += 1; a["thru"] += r["amt"]; a["face"] += r["face"]; a["fee"] += r["fee"]; a["sup"] += r["sup"]; a["gwc"] += r["gwc"]; a["con"] += r["con"]; a["att"] += 1
                if r["u"] is not None:
                    a["b"].add(r["u"])
            elif r["st"] in NP.FAILED:
                a["fail"] += 1; a["att"] += 1
        order = sorted(by)
        out = []
        for i, d in enumerate(order):
            win = set()
            for dd in order[max(0, i - 29):i + 1]:
                win |= by[dd]["b"]
            a = by[d]
            nb = sum(1 for u in a["b"] if first.get(u) == d)
            out.append((d, a["tx"], round(a["thru"], 2), round(a["face"], 2), round(a["fee"], 2), round(a["sup"], 2), round(a["gwc"], 2), round(a["con"], 2),
                        len(a["b"]), nb, newu.get(d, 0), len(win) if i >= 29 else None, a["fail"], a["att"], _now()))
        c.executemany("INSERT INTO sim_daily VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(day) DO UPDATE SET tx=excluded.tx, throughput=excluded.throughput, "
                      "face=excluded.face, fee=excluded.fee, supplier=excluded.supplier, gateway_cost=excluded.gateway_cost, contribution=excluded.contribution, "
                      "buyers=excluded.buyers, new_buyers=excluded.new_buyers, new_users=excluded.new_users, active_30d=COALESCE(excluded.active_30d, sim_daily.active_30d), "
                      "failed=excluded.failed, attempts=excluded.attempts, computed_at=excluded.computed_at", out)
        c.execute("INSERT INTO sim_meta(k,v) VALUES('last_snapshot',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (_now(),))
        c.commit()
        return {"days": len(out)}
    finally:
        c.close()


def _monthly():
    c = _conn()
    try:
        return [dict(r) for r in c.execute(
            "SELECT substr(day,1,7) month, SUM(throughput) throughput, SUM(contribution) contribution, SUM(tx) tx, SUM(new_buyers) new_buyers, "
            "SUM(new_users) new_users, MAX(active_30d) active_30d, COUNT(*) days FROM sim_daily GROUP BY month ORDER BY month DESC LIMIT 7")][::-1]
    except Exception:
        return []
    finally:
        c.close()


# ------------------------------------------------------------------ pulse
def _plan(c):
    r = c.execute("SELECT id, name, targets, plan_start, headline FROM sim_scenarios WHERE is_plan=1 ORDER BY id DESC LIMIT 1").fetchone()
    if not r:
        return None
    try:
        return {"id": r["id"], "name": r["name"], "start": r["plan_start"], "targets": json.loads(r["targets"] or "[]"), "headline": json.loads(r["headline"] or "{}")}
    except Exception:
        return None


def _pulse(tz):
    NP = _np()
    rows, A, _r = _loaded(60, tz)
    c = _conn()
    try:
        plan = _plan(c)
    finally:
        c.close()
    now_loc = datetime.utcnow() + timedelta(minutes=tz)
    today = now_loc.strftime("%Y-%m-%d")
    out = {"success": True, "now": now_loc.strftime("%Y-%m-%d %H:%M"), "alerts": [], "plan": None}
    if not rows:
        out["empty"] = True
        return out
    sale = lambda r: r["st"] == "fulfilled" and r["svc"] not in NP.NON_SALES and not r.get("bundle")
    hour = lambda r: (r["ts"] + timedelta(minutes=tz)).hour
    hrs_today = [0.0] * 24
    cnt_today = [0] * 24
    typ = defaultdict(lambda: [0.0] * 24)
    typn = defaultdict(lambda: [0] * 24)
    for r in rows:
        if r["svc"] in NP.NON_SALES:
            continue
        h = hour(r)
        if r.get("bundle"):
            if r["st"] == "fulfilled" and r["day"] == today:
                hrs_today[h] += r["con"]
            continue
        if not sale(r):
            continue
        if r["day"] == today:
            hrs_today[h] += r["con"]; cnt_today[h] += 1
        else:
            wd = datetime.strptime(r["day"], "%Y-%m-%d")
            if wd.weekday() == now_loc.weekday() and (now_loc - wd).days <= 28:
                typ[r["day"]][h] += r["con"]; typn[r["day"]][h] += 1
    ndays = max(1, len(typ))
    typical = [sum(v[h] for v in typ.values()) / ndays for h in range(24)] if typ else [0.0] * 24
    typical_n = [sum(v[h] for v in typn.values()) / ndays for h in range(24)] if typn else [0.0] * 24
    hnow = now_loc.hour
    frac = now_loc.minute / 60.0
    exp_now = sum(typical[:hnow]) + typical[hnow] * frac
    exp_now_n = sum(typical_n[:hnow]) + typical_n[hnow] * frac
    got = sum(hrs_today[:hnow + 1])
    got_n = sum(cnt_today[:hnow + 1])
    ratio = (got / exp_now) if exp_now > 0 else None
    rest = sum(typical[hnow + 1:]) + typical[hnow] * (1 - frac)
    eod = got + rest * (min(3.0, max(0.3, ratio)) if ratio else 1.0)
    out["today"] = {"contribution": round(got, 2), "tx": got_n, "expected_by_now": round(exp_now, 2), "expected_tx_by_now": round(exp_now_n, 1), "pace_ratio": round(ratio, 3) if ratio is not None else None,
                    "projected_end_of_day": round(eod, 2), "typical_day_total": round(sum(typical), 2), "hourly": [round(x, 2) for x in hrs_today], "typical_hourly": [round(x, 2) for x in typical],
                    "hour": hnow, "baseline_days": ndays}
    # throughput and success today
    tt = [r for r in rows if r["day"] == today and sale(r)]
    att = [r for r in rows if r["day"] == today and r["svc"] not in NP.NON_SALES and not r.get("bundle") and r["st"] in ("fulfilled", "failed", "fulfillment_failed")]
    out["today"]["throughput"] = round(sum(r["amt"] for r in tt), 2)
    out["today"]["success_rate"] = round(100.0 * len(tt) / len(att), 1) if att else None
    last_hour = {r["u"] for r in tt if r["u"] is not None and (datetime.utcnow() - r["ts"]).total_seconds() <= 3600}
    out["today"]["buyers_last_hour"] = len(last_hour)
    first_seen = {}
    c = _conn()
    try:
        first_seen = _first_purchase(c, tz)
    finally:
        c.close()
    out["today"]["new_buyers"] = len({r["u"] for r in tt if r["u"] is not None and first_seen.get(r["u"]) == today})
    # month to date and forecast
    ndays_s = 56
    today_dt = now_loc.replace(hour=0, minute=0, second=0, microsecond=0)
    S, dates = NP._series(rows, lambda r: "all", ndays_s, today_dt)
    ser = S["all"][0] if "all" in S else [0.0] * ndays_s
    rser = S["all"][1] if "all" in S else [0.0] * ndays_s
    f = NP._forecast(ser, dates, 31)
    mstart = today_dt.replace(day=1)
    mtd = sum(v for v, d in zip(ser, dates) if d >= mstart)
    nxt = (mstart + timedelta(days=32)).replace(day=1)
    dim = (nxt - mstart).days
    elapsed = today_dt.day
    left = dim - elapsed
    daily = f.get("daily", [])
    proj_end = mtd + sum(daily[:max(0, left)]) + 0.0
    out["month"] = {"month": mstart.strftime("%Y-%m"), "mtd": round(mtd, 2), "days_elapsed": elapsed, "days_in_month": dim, "projected_end": round(proj_end, 2),
                    "low": round(mtd + max(0.0, sum(daily[:max(0, left)]) - (f.get("expected", 0) - f.get("low", 0))), 2) if f.get("ok") else None,
                    "high": round(mtd + sum(daily[:max(0, left)]) + (f.get("high", 0) - f.get("expected", 0)), 2) if f.get("ok") else None,
                    "confidence": f.get("confidence"), "slope_pct": f.get("slope_pct")}
    out["series"] = [{"d": d.strftime("%Y-%m-%d"), "c": round(v, 2), "r": round(rv, 2)} for d, v, rv in zip(dates, ser, rser)][-30:]
    out["forecast"] = [{"d": (dates[-1] + timedelta(days=i + 1)).strftime("%Y-%m-%d"), "c": v} for i, v in enumerate(daily[:14])]
    # plan comparison
    if plan:
        try:
            sy, sm = int(plan["start"][:4]), int(plan["start"][5:7])
            idx = (mstart.year * 12 + mstart.month) - (sy * 12 + sm)
            tg = plan["targets"][idx] if 0 <= idx < len(plan["targets"]) else None
        except Exception:
            tg, idx = None, None
        if tg:
            exp = tg.get("contribution", 0) * elapsed / dim
            out["plan"] = {"name": plan["name"], "month_index": idx + 1, "target_month": tg.get("contribution", 0), "expected_by_now": round(exp, 2), "actual": round(mtd, 2),
                           "ratio": round(mtd / exp, 3) if exp > 0 else None, "projected_vs_target": round(proj_end / tg["contribution"], 3) if tg.get("contribution") else None,
                           "target_throughput": tg.get("throughput"), "target_new": tg.get("new"), "target_active": tg.get("active"), "all_targets": plan["targets"], "start": plan["start"]}
            # actual cumulative from snapshots
            c = _conn()
            try:
                cum, tot = [], 0.0
                for r in c.execute("SELECT substr(day,1,7) m, SUM(contribution) con, SUM(new_buyers) nb, MAX(active_30d) act FROM sim_daily WHERE day >= ? GROUP BY m ORDER BY m", (plan["start"] + "-01",)):
                    tot += r["con"] or 0
                    cum.append({"month": r["m"], "contribution": round(r["con"] or 0, 2), "new_buyers": r["nb"], "active": r["act"], "cumulative": round(tot, 2)})
                out["plan"]["actual_months"] = cum
            finally:
                c.close()
    # alerts
    al = out["alerts"]
    if ratio is not None and exp_now > 1000 and ratio < 0.7:
        al.append({"sev": "danger", "id": "pace_day", "text": f"Today is running at {round(100 * ratio)}% of a normal {now_loc.strftime('%A')} by this hour (₦{got:,.0f} vs ₦{exp_now:,.0f}).", "next": "Check gateway health and failed payments."})
    if ratio is not None and ratio > 1.3 and exp_now > 1000:
        al.append({"sev": "good", "id": "pace_day_up", "text": f"Today is {round(100 * (ratio - 1))}% ahead of a normal {now_loc.strftime('%A')}.", "next": "Good moment to push an offer."})
    if out["today"]["success_rate"] is not None and len(att) >= 15 and out["today"]["success_rate"] < 80:
        al.append({"sev": "danger", "id": "success_low", "text": f"Only {out['today']['success_rate']}% of today's attempts succeed.", "next": "Open Provider Routing and Transactions filtered to failed."})
    if out["plan"] and out["plan"]["ratio"] is not None and elapsed >= 3:
        r = out["plan"]["ratio"]
        if r < 0.75:
            al.append({"sev": "danger", "id": "plan_behind", "text": f"Month-to-date contribution is {round(100 * r)}% of the plan pace for '{plan['name']}'.", "next": "Open Plan vs Actual to see which assumption is off."})
        elif r < 0.9:
            al.append({"sev": "warning", "id": "plan_slip", "text": f"Contribution is {round(100 * r)}% of plan pace.", "next": "Watch retention and transactions per customer."})
        elif r >= 1.1:
            al.append({"sev": "good", "id": "plan_ahead", "text": f"Ahead of plan: {round(100 * r)}% of pace.", "next": "Consider hiring the next batch of agents."})
    if f.get("ok") and f.get("slope_pct") is not None and f["slope_pct"] < -3:
        al.append({"sev": "warning", "id": "trend_down", "text": f"Daily contribution is trending down about {abs(f['slope_pct'])}% a day.", "next": "Look at customers going quiet in Profitability."})
    # ticker
    tick = []
    for r in sorted((r for r in rows if sale(r)), key=lambda r: r["ts"], reverse=True)[:14]:
        tick.append({"svc": NP._skey(r), "amt": round(r["amt"]), "con": round(r["con"], 2), "ch": r["ch"], "gw": r["gwk"], "min_ago": max(0, int((datetime.utcnow() - r["ts"]).total_seconds() // 60))})
    out["ticker"] = tick
    return out


# ------------------------------------------------------------------ alert sweep
_sent = {}


def _sweep(tz, notify):
    p = _pulse(tz)
    c = _conn()
    try:
        c.execute("INSERT INTO sim_meta(k,v) VALUES('alerts',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (json.dumps(p.get("alerts", [])),))
        c.commit()
    finally:
        c.close()
    if not notify:
        return
    for a in p.get("alerts", []):
        if a["sev"] != "danger":
            continue
        if time.time() - _sent.get(a["id"], 0) < 12 * 3600:
            continue
        _sent[a["id"]] = time.time()
        try:
            notify("Net365 Simulator alert", a["text"] + " " + a.get("next", ""))
        except Exception:
            log.exception("simulator notify failed")


# ------------------------------------------------------------------ routes
def init_simulator(app, db, admin_required, notify=None, tz_default=60):
    _d["db"] = db
    _schema()

    def tz():
        try:
            return max(-840, min(840, int(request.args.get("tz") or tz_default)))
        except Exception:
            return tz_default

    @app.route("/api/admin/sim/state", methods=["GET"], endpoint="sim_state")
    @admin_required
    def sim_state():
        try:
            z = tz()
            return jsonify(_cached(("state", z), 120 if not request.args.get("fresh") else 0, lambda: _state(z)))
        except Exception as e:
            log.exception("sim state failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500

    @app.route("/api/admin/sim/pulse", methods=["GET"], endpoint="sim_pulse")
    @admin_required
    def sim_pulse():
        try:
            return jsonify(_pulse(tz()))
        except Exception as e:
            log.exception("sim pulse failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500

    @app.route("/api/admin/sim/history", methods=["GET"], endpoint="sim_history")
    @admin_required
    def sim_history():
        days = max(7, min(400, int(request.args.get("days") or 90)))
        c = _conn()
        try:
            rows = [dict(r) for r in c.execute("SELECT * FROM sim_daily ORDER BY day DESC LIMIT ?", (days,))][::-1]
            last = c.execute("SELECT v FROM sim_meta WHERE k='last_snapshot'").fetchone()
        finally:
            c.close()
        return jsonify({"success": True, "rows": rows, "last_snapshot": last[0] if last else None})

    @app.route("/api/admin/sim/snapshot", methods=["POST"], endpoint="sim_snapshot")
    @admin_required
    def sim_snapshot():
        try:
            _cache.clear()
            return jsonify({"success": True, **_snapshot(max(30, min(400, int((request.get_json(silent=True) or {}).get("days") or 120))), tz())})
        except Exception as e:
            log.exception("snapshot failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500

    @app.route("/api/admin/sim/scenarios", methods=["GET", "POST"], endpoint="sim_scenarios")
    @admin_required
    def sim_scenarios():
        c = _conn()
        try:
            if request.method == "POST":
                b = request.get_json(silent=True) or {}
                name = str(b.get("name") or "").strip()[:60]
                params = json.dumps(b.get("params") or {})
                if not name or len(params) > 30000:
                    return jsonify({"success": False, "error": "Give the scenario a name (and keep it reasonable in size)."}), 400
                if c.execute("SELECT COUNT(*) FROM sim_scenarios").fetchone()[0] >= MAX_SCENARIOS:
                    return jsonify({"success": False, "error": "Scenario limit reached. Delete some first."}), 400
                cur = c.execute("INSERT INTO sim_scenarios(name, params, headline, targets, created_at, updated_at) VALUES(?,?,?,?,?,?)",
                                (name, params, json.dumps(b.get("headline") or {})[:4000], json.dumps(b.get("targets") or [])[:20000], _now(), _now()))
                c.commit()
                return jsonify({"success": True, "id": cur.lastrowid})
            items = []
            for r in c.execute("SELECT id, name, params, headline, targets, is_plan, plan_start, created_at FROM sim_scenarios ORDER BY is_plan DESC, id DESC"):
                try:
                    items.append({"id": r["id"], "name": r["name"], "params": json.loads(r["params"]), "headline": json.loads(r["headline"] or "{}"), "targets": json.loads(r["targets"] or "[]"),
                                  "is_plan": bool(r["is_plan"]), "plan_start": r["plan_start"], "created_at": r["created_at"]})
                except Exception:
                    continue
            return jsonify({"success": True, "items": items})
        finally:
            c.close()

    @app.route("/api/admin/sim/scenarios/<int:sid>", methods=["DELETE"], endpoint="sim_scenario_delete")
    @admin_required
    def sim_scenario_delete(sid):
        c = _conn()
        try:
            c.execute("DELETE FROM sim_scenarios WHERE id=?", (sid,))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True})

    @app.route("/api/admin/sim/scenarios/<int:sid>/plan", methods=["POST"], endpoint="sim_scenario_plan")
    @admin_required
    def sim_scenario_plan(sid):
        b = request.get_json(silent=True) or {}
        start = str(b.get("start") or (datetime.utcnow() + timedelta(minutes=tz())).strftime("%Y-%m"))[:7]
        c = _conn()
        try:
            if not c.execute("SELECT 1 FROM sim_scenarios WHERE id=?", (sid,)).fetchone():
                return jsonify({"success": False, "error": "Not found"}), 404
            c.execute("UPDATE sim_scenarios SET is_plan=0")
            c.execute("UPDATE sim_scenarios SET is_plan=1, plan_start=?, updated_at=? WHERE id=?", (start, _now(), sid))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True, "start": start})

    @app.route("/admin_simulator.js", methods=["GET"], endpoint="sim_admin_js")
    def sim_admin_js():
        # Public like admin_profit.js: it holds no data; every API it calls needs admin auth.
        p = os.path.join(HERE, "admin_simulator.js")
        if os.path.exists(p):
            with open(p, "rb") as fh:
                resp = Response(fh.read(), mimetype="application/javascript")
            resp.headers["Cache-Control"] = "no-cache"
            return resp
        return Response("/* admin_simulator.js not found next to net365_simulator.py */", status=404, mimetype="application/javascript")

    if os.getenv("SIM_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on"):
        def loop():
            time.sleep(90)
            first = True
            while True:
                try:
                    c = _conn()
                    try:
                        last = c.execute("SELECT v FROM sim_meta WHERE k='last_snapshot'").fetchone()
                    finally:
                        c.close()
                    stale = (not last) or (datetime.utcnow() - datetime.strptime(last[0], "%Y-%m-%d %H:%M:%S")).total_seconds() > 6 * 3600
                    if first or stale:
                        _snapshot(180 if (not last) else 10, tz_default)
                        first = False
                    _sweep(tz_default, notify)
                except Exception:
                    log.exception("simulator background sweep failed")
                time.sleep(max(300, int(os.getenv("SIM_SWEEP_SEC", "1800"))))
        threading.Thread(target=loop, daemon=True, name="net365-sim").start()
    return {"state": _state, "pulse": _pulse, "snapshot": _snapshot}
