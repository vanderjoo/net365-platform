"""Net365 Growth Engine (Profitability): where the money comes from, where it will come from, and where to focus.

Three layers on ONE page:
  DESCRIPTIVE   what happened: revenue and estimated contribution by sales channel, service, gateway and channel x service,
                change versus the previous period, customer concentration, leakage (money lost to failures).
  PREDICTIVE    what is likely next: 30-day forecast per channel and service (trend + weekday pattern, with a likely range),
                month-end projection, customers who are drifting away and the money at risk.
  PRESCRIPTIVE  what to do: a ranked list of moves (scale, fix, defocus, save, win back) each with an estimated money impact,
                a Focus Score and quadrant (Star / Protect / Rising / Defocus) for every channel and service, and a suggested
                split of effort and promo budget.

HONESTY ABOUT COST: Net365 stores the platform fee on every payment (that part is real). It does NOT store supplier discount or
gateway charges per payment, so contribution is MODELLED:   contribution = platform fee + supplier margin - gateway cost.
Supplier margin % per service and gateway charges are editable assumptions (table profit_assumption, defaults are typical Nigerian
rates and are labelled as estimates). Change them to your contracts and every number follows. Revenue and counts are exact.

Endpoints (admin secret required):
  GET  /api/admin/profit/engine?days=30&tz=60     the whole analysis
  GET  /api/admin/profit/assumptions              current assumptions (with defaults)
  POST /api/admin/profit/assumptions              {"svc_margin": {...}, "gateway": {...}} partial update
  GET  /api/admin/profit/export?fmt=xlsx|csv      workbook (segments, matrix, forecast, moves, at-risk customers, assumptions)
Read-only on payments; the only table it creates is profit_assumption.
"""
import csv
import io
import json
import logging
import math
import sqlite3
import statistics
import time
from collections import defaultdict
from datetime import datetime, timedelta

from flask import Response, jsonify, request

log = logging.getLogger("net365.profit")
_d = {}
_cache = {}

NON_SALES = ("wallet_funding", "transfer")
FAILED = ("failed", "fulfillment_failed")
MAX_ROWS = 400000

# Same starting rates as the existing Profitability & Budget Monitor; airtime is 4% because Reloadly averages about 4%.
DEFAULT_SVC_MARGIN = {"airtime": 4.0, "data": 3.0, "electricity": 1.3, "tv": 1.5, "education": 0.0, "default": 0.0}
SERVICE_MAP = {"topup": "airtime", "airtime": "airtime", "scheduled_airtime": "airtime", "data": "data", "electricity": "electricity", "utility": "electricity",
               "scheduled_utility": "electricity", "tv": "tv", "education": "education"}
BUNDLES = ("cart", "bulk_recharge")
WALLET_LIKE = ("wallet", "reloadly", "vtpass")
KNOWN_GW = ("paystack", "monnify", "opay", "flutterwave")
DEFAULT_MISC = {"allowance_pct": 0.5, "fee_included_pct": 2.5, "fee_mode": "auto"}
# pct of amount, flat naira, cap naira, flat applies from this amount
DEFAULT_GATEWAY = {"paystack": {"pct": 1.5, "flat": 100, "cap": 2000, "flat_from": 2500}, "monnify": {"pct": 1.5, "flat": 0, "cap": 2000, "flat_from": 0},
                   "opay": {"pct": 1.5, "flat": 100, "cap": 2000, "flat_from": 2500}, "flutterwave": {"pct": 1.5, "flat": 100, "cap": 2000, "flat_from": 2500},
                   "other": {"pct": 1.5, "flat": 100, "cap": 2000, "flat_from": 2500}}


# ------------------------------------------------------------------ plumbing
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


def _num(v, d=0.0):
    try:
        f = float(v)
        return f if math.isfinite(f) else d
    except Exception:
        return d


def _schema():
    c = _conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS profit_assumption (k TEXT PRIMARY KEY, v TEXT)")
        c.commit()
    finally:
        c.close()


def assumptions():
    out = {"svc_margin": dict(DEFAULT_SVC_MARGIN), "gateway": json.loads(json.dumps(DEFAULT_GATEWAY)), "customised": False, **DEFAULT_MISC}
    c = _conn()
    try:
        for k, v in c.execute("SELECT k, v FROM profit_assumption"):
            try:
                val = json.loads(v)
            except Exception:
                continue
            if k == "svc_margin" and isinstance(val, dict):
                out["svc_margin"].update({str(a).lower(): _num(b) for a, b in val.items()})
                out["customised"] = True
            if k == "misc" and isinstance(val, dict):
                for a in ("allowance_pct", "fee_included_pct"):
                    if a in val:
                        out[a] = _num(val[a])
                if val.get("fee_mode") in ("auto", "always", "never"):
                    out["fee_mode"] = val["fee_mode"]
                out["customised"] = True
            if k == "gateway" and isinstance(val, dict):
                for g, spec in val.items():
                    if isinstance(spec, dict):
                        out["gateway"].setdefault(str(g).lower(), dict(DEFAULT_GATEWAY["other"])).update({a: _num(b) for a, b in spec.items() if a in ("pct", "flat", "cap", "flat_from")})
                out["customised"] = True
    except Exception:
        pass
    finally:
        c.close()
    return out


def _gw_cost(A, gw, amt):
    spec = A["gateway"].get(gw) or A["gateway"]["other"]
    cost = amt * spec["pct"] / 100.0 + (spec["flat"] if amt >= spec.get("flat_from", 0) else 0)
    if spec.get("cap"):
        cost = min(cost, spec["cap"])
    return max(0.0, cost)


def _svc_key(svc):
    return SERVICE_MAP.get((svc or "").lower(), "other")


def _svc_margin(A, svc):
    m = A["svc_margin"]
    k = _svc_key(svc)
    return m.get(k, m.get("default", 0.0))


def _split_fee(A, amt, fee_in_payload, sa_in_payload):
    """(face value, customer fee). Real stored fee wins; otherwise infer like the existing monitor (fee is inside the amount)."""
    if fee_in_payload > 0 and 0 < sa_in_payload <= amt:
        return sa_in_payload, fee_in_payload
    p = A["fee_included_pct"] / 100.0
    mode = A["fee_mode"]
    if mode == "never" or p <= 0:
        return amt, 0.0
    face = amt / (1 + p)
    if mode == "auto" and abs(face - round(face)) >= 0.011:
        return amt, 0.0
    return face, amt - face


# ------------------------------------------------------------------ data load
def _load(c, since, tz):
    """Rows for sales + failures + wallet top-ups since `since` (UTC datetime)."""
    tcols = _cols(c, "transactions")
    if not tcols:
        return []
    o = "LEFT JOIN tx_origin o ON o.reference = t.reference" if _has(c, "tx_origin") else ""
    oc = "o.origin" if o else "NULL"
    pl = "t.payload" if "payload" in tcols else "NULL"
    prov = "t.provider" if "provider" in tcols else "NULL"
    sql = (f"SELECT t.reference, t.user_id, t.status, t.amount, t.tx_type, {prov} AS provider, t.created_at, {pl} AS payload, {oc} AS origin "
           f"FROM transactions t {o} WHERE t.created_at >= ? AND t.status IN ('fulfilled','failed','fulfillment_failed','pending','processing','paid') "
           f"ORDER BY t.created_at DESC LIMIT {MAX_ROWS}")
    rows = []
    for r in c.execute(sql, (since.strftime("%Y-%m-%d %H:%M:%S"),)):
        try:
            ts = datetime.strptime(str(r["created_at"])[:19], "%Y-%m-%d %H:%M:%S")
        except Exception:
            continue
        p = {}
        if r["payload"]:
            try:
                p = json.loads(r["payload"])
                if not isinstance(p, dict):
                    p = {}
            except Exception:
                p = {}
        src = str(p.get("source") or r["origin"] or "site").lower()
        svc = str(r["tx_type"] or "unknown").lower()
        gw = str(r["provider"] or p.get("payment_method") or "unknown").lower()
        amt = _num(r["amount"])
        fee = _num(p.get("fee_amount"))
        sa = _num(p.get("service_amount"), amt - fee if fee else amt)
        loc = ts + timedelta(minutes=tz)
        rows.append({"ref": str(r["reference"] or ""), "u": r["user_id"], "st": r["status"], "amt": amt, "svc": svc, "gw": gw, "ch": src, "fee": fee, "sa": sa,
                     "ts": ts, "day": loc.strftime("%Y-%m-%d"), "net": str(p.get("network") or "").lower(), "hasfee": fee > 0})
    return rows


def _collect_cost(A, gw, amt):
    return _gw_cost(A, gw if gw in KNOWN_GW else "other", amt) + amt * A["allowance_pct"] / 100.0


def _econ(rows, A):
    """Attach face value, fee, supplier margin, costs and contribution to every row. Mirrors the existing Profitability monitor:
    wallet funding and transfers are not sales; cart/bulk payment rows carry only the payment cost; BULK-/cart children carry none;
    wallet-paid purchases carry an allocated share of the wallet top-up cost."""
    tu = [r for r in rows if r["svc"] == "wallet_funding" and r["st"] == "fulfilled"]
    tu_amt = sum(r["amt"] for r in tu)
    tu_cost = sum(_collect_cost(A, r["gw"], r["amt"]) for r in tu)
    ratio = tu_cost / tu_amt if tu_amt else (A["gateway"]["paystack"]["pct"] + A["allowance_pct"]) / 100.0
    for r in rows:
        r["bundle"] = r["svc"] in BUNDLES
        r["gwk"] = "wallet" if r["gw"] in WALLET_LIKE else (r["gw"] if r["gw"] in KNOWN_GW else "other")
        r["face"] = r["amt"]
        r["con"] = r["sup"] = r["gwc"] = 0.0
        if r["st"] != "fulfilled" or r["svc"] in NON_SALES:
            continue
        if r["bundle"]:
            r["gwc"] = _collect_cost(A, r["gw"], r["amt"])
            r["con"] = -r["gwc"]
            continue
        face, fee = _split_fee(A, r["amt"], r["fee"], r["sa"])
        r["face"], r["fee"] = face, fee
        r["sup"] = face * _svc_margin(A, r["svc"]) / 100.0
        if r["ref"].startswith("BULK-") or r["gw"] == "cart":
            r["gwc"] = 0.0
        elif r["gwk"] == "wallet":
            r["gwc"] = r["amt"] * ratio
        else:
            r["gwc"] = _collect_cost(A, r["gw"], r["amt"])
        r["con"] = fee + r["sup"] - r["gwc"]
    return ratio


def _agg(rows, keyf):
    g = defaultdict(lambda: {"gross": 0.0, "rev": 0.0, "con": 0.0, "fee": 0.0, "sup": 0.0, "gwc": 0.0, "sales": 0, "att": 0, "fail": 0, "fail_v": 0.0, "buyers": set()})
    for r in rows:
        if r["svc"] in NON_SALES:
            continue
        k = keyf(r)
        a = g[k]
        if r.get("bundle"):
            if r["st"] == "fulfilled":
                a["con"] += r["con"]; a["gwc"] += r["gwc"]
            continue
        if r["st"] == "fulfilled":
            a["gross"] = a.get("gross", 0.0) + r["amt"]
            a["rev"] += r["face"]; a["con"] += r["con"]; a["fee"] += r["fee"]; a["sup"] += r["sup"]; a["gwc"] += r["gwc"]; a["sales"] += 1; a["att"] += 1
            if r["u"] is not None:
                a["buyers"].add(r["u"])
        elif r["st"] in FAILED:
            a["att"] += 1; a["fail"] += 1; a["fail_v"] += r["amt"]
    out = {}
    for k, a in g.items():
        out[k] = {"key": k, "revenue": round(a["rev"], 2), "gross": round(a["gross"], 2), "contribution": round(a["con"], 2), "fee": round(a["fee"], 2), "supplier": round(a["sup"], 2),
                  "gateway_cost": round(a["gwc"], 2), "sales": a["sales"], "buyers": len(a["buyers"]), "failed": a["fail"], "failed_value": round(a["fail_v"], 2),
                  "success_rate": round(100 * a["sales"] / a["att"], 1) if a["att"] else None,
                  "margin_pct": round(100 * a["con"] / a["rev"], 2) if a["rev"] else 0.0,
                  "avg_ticket": round(a["rev"] / a["sales"], 2) if a["sales"] else 0.0}
    return out


# ------------------------------------------------------------------ forecasting
def _skey(r):
    """Service name shown to humans: topup->airtime, utility->electricity, etc. Cart/bulk payment rows are cost only, so they get their own line."""
    return "bundled" if r.get("bundle") else SERVICE_MAP.get(r["svc"], r["svc"])


def _series(rows, keyf, days, today_local):
    """Daily contribution and revenue per key for the last `days` local days (zero filled)."""
    idx = {(today_local - timedelta(days=i)).strftime("%Y-%m-%d"): days - 1 - i for i in range(days)}
    S = defaultdict(lambda: ([0.0] * days, [0.0] * days))
    for r in rows:
        if r["st"] != "fulfilled" or r["svc"] in NON_SALES:
            continue
        i = idx.get(r["day"])
        if i is None:
            continue
        s = S[keyf(r)]
        s[0][i] += r["con"]; s[1][i] += (0.0 if r.get("bundle") else r["face"])
    return S, [(today_local - timedelta(days=days - 1 - i)) for i in range(days)]


def _forecast(y, dates, horizon):
    """Trend + weekday seasonality on a daily series. Returns dict with next-`horizon`-day expectation and a likely range."""
    n = len(y)
    active = sum(1 for v in y if v)
    if n < 7 or active < 3:
        return {"ok": False, "reason": "not enough history", "expected": sum(y[-7:]) / 7 * horizon if n else 0.0, "low": 0.0, "high": 0.0, "daily": [], "slope_pct": 0.0, "confidence": "low"}
    mean = sum(y) / n or 1e-9
    dow = defaultdict(list)
    for v, d in zip(y, dates):
        dow[d.weekday()].append(v)
    use_season = n >= 28
    si = {k: (sum(v) / len(v)) / mean for k, v in dow.items()} if use_season else {}
    si = {k: min(2.0, max(0.4, v)) for k, v in si.items()}
    des = [v / si.get(d.weekday(), 1.0) if use_season else v for v, d in zip(y, dates)]
    xs = list(range(n))
    xm, ym = (n - 1) / 2, sum(des) / n
    den = sum((x - xm) ** 2 for x in xs) or 1
    slope = sum((x - xm) * (v - ym) for x, v in zip(xs, des)) / den
    icpt = ym - slope * xm
    slope_eff = slope * 0.6                      # damp the trend: it rarely continues forever
    level = icpt + slope * (n - 1)
    resid = [v - (icpt + slope * x) for x, v in zip(xs, des)]
    sd = statistics.pstdev(resid) if len(resid) > 1 else 0.0
    daily, total = [], 0.0
    last = dates[-1]
    for h in range(1, horizon + 1):
        d = last + timedelta(days=h)
        val = (level + slope_eff * h) * (si.get(d.weekday(), 1.0) if use_season else 1.0)
        if mean > 0:
            val = max(0.0, val)
        daily.append(round(val, 2)); total += val
    band = 1.28 * sd * math.sqrt(horizon) * 1.0
    base = sum(y[-14:]) / min(14, n)
    return {"ok": True, "expected": round(total, 2), "low": round(max(0.0, total - band), 2), "high": round(total + band, 2), "daily": daily,
            "slope_pct": round(100 * slope_eff / (abs(ym) or 1), 2), "baseline_30": round(base * horizon, 2),
            "confidence": "high" if n >= 56 and active >= 30 else ("medium" if n >= 28 and active >= 14 else "low"), "weekday_pattern": use_season}


def _momentum(series):
    n = len(series)
    if n < 28:
        h = n // 2
        a, b = sum(series[:h]), sum(series[h:])
    else:
        a, b = sum(series[-28:-14]), sum(series[-14:])
    return round((b - a) / a, 3) if a else (1.0 if b else 0.0)


def _pct_rank(vals):
    n = len(vals)
    if n <= 1:
        return [0.5] * n
    order = sorted(range(n), key=lambda i: vals[i])
    r = [0.0] * n
    for pos, i in enumerate(order):
        r[i] = pos / (n - 1)
    return r


def _score(items):
    """items: list of dicts with contribution, margin_pct, momentum, success_rate -> adds focus score and quadrant."""
    if not items:
        return
    share = [i["contribution"] for i in items]
    sp, mp, gp, cp = _pct_rank(share), _pct_rank([i["margin_pct"] for i in items]), _pct_rank([i["momentum"] for i in items]), _pct_rank([i["success_rate"] or 0 for i in items])
    for k, i in enumerate(items):
        i["focus_score"] = round(100 * (0.35 * sp[k] + 0.25 * mp[k] + 0.25 * gp[k] + 0.15 * cp[k]))
        big = sp[k] >= 0.5
        up = i["momentum"] > 0.03
        i["quadrant"] = ("star" if big and up else "protect" if big else "rising" if up else "defocus")


# ------------------------------------------------------------------ the whole analysis
def _engine(days, tz):
    A = assumptions()
    c = _conn()
    try:
        try:
            c.execute("PRAGMA query_only = ON")
        except Exception:
            pass
        now = datetime.utcnow()
        hist = max(days * 2, 70)
        rows = _load(c, now - timedelta(days=hist + 1), tz)
        names = {}
    finally:
        c.close()
    if not rows:
        return {"success": True, "empty": True, "assumptions": A}
    ratio = _econ(rows, A)
    loc_now = now + timedelta(minutes=tz)
    today = loc_now.replace(hour=0, minute=0, second=0, microsecond=0)
    cur_from = (today - timedelta(days=days - 1)).strftime("%Y-%m-%d")
    prev_from = (today - timedelta(days=2 * days - 1)).strftime("%Y-%m-%d")
    cur = [r for r in rows if r["day"] >= cur_from]
    prev = [r for r in rows if prev_from <= r["day"] < cur_from]

    def tot(rs):
        a = _agg(rs, lambda r: "all").get("all") or {"revenue": 0, "contribution": 0, "sales": 0, "buyers": 0, "success_rate": None, "fee": 0, "supplier": 0, "gateway_cost": 0, "failed_value": 0, "failed": 0}
        return a
    T, P = tot(cur), tot(prev)
    keyfs = {"channel": lambda r: r["ch"], "service": _skey, "gateway": lambda r: r["gwk"]}
    ndays = min(hist, 56)
    out = {"success": True, "days": days, "totals": T, "previous": P, "assumptions": A, "topup_cost_rate": round(ratio * 100, 2)}
    dims = {}
    fc = {}
    for dim, kf in keyfs.items():
        a_cur, a_prev = _agg(cur, kf), _agg(prev, kf)
        S, dates = _series(rows, kf, ndays, today)
        items = []
        pos_total = sum(max(0.0, x["contribution"]) for x in a_cur.values())
        for k, v in a_cur.items():
            ser = S[k][0] if k in S else [0.0] * ndays
            v["momentum"] = _momentum(ser)
            pc = a_prev.get(k, {}).get("contribution", 0.0)
            v["change_pct"] = round(100 * (v["contribution"] - pc) / pc, 1) if pc else None
            # share of the money that is actually earned (losing lines count as 0), so shares always add up to 100 and stay between 0 and 100
            v["share_pct"] = round(100 * max(0.0, v["contribution"]) / pos_total, 1) if pos_total > 0 else (round(100 * v["revenue"] / T["revenue"], 1) if T["revenue"] else 0.0)
            v["rev_share_pct"] = round(100 * v["revenue"] / T["revenue"], 1) if T["revenue"] else 0.0
            f = _forecast(ser, dates, 30)
            v["forecast_30"] = {kk: f[kk] for kk in ("expected", "low", "high", "confidence", "slope_pct") if kk in f}
            if dim != "gateway":
                fc[(dim, k)] = f
            items.append(v)
        items.sort(key=lambda x: -x["contribution"])
        if dim != "gateway":
            _score([i for i in items if i["sales"] > 0])
        dims[dim] = items
        out["by_" + dim] = items
    # total forecast
    S, dates = _series(rows, lambda r: "all", ndays, today)
    ser_t = S["all"][0] if "all" in S else [0.0] * ndays
    rser_t = S["all"][1] if "all" in S else [0.0] * ndays
    ft, fr = _forecast(ser_t, dates, 30), _forecast(rser_t, dates, 30)
    mstart = today.replace(day=1)
    mtd_c = sum(v for v, d in zip(ser_t, dates) if d >= mstart)
    nxt = (mstart + timedelta(days=32)).replace(day=1)
    left = (nxt - today).days - 1
    out["forecast"] = {"contribution": {k: ft.get(k) for k in ("expected", "low", "high", "confidence", "slope_pct", "baseline_30", "weekday_pattern")},
                       "revenue": {k: fr.get(k) for k in ("expected", "low", "high")},
                       "history": [{"d": d.strftime("%m-%d"), "c": round(v, 2), "r": round(rv)} for d, v, rv in zip(dates, ser_t, rser_t)][-45:],
                       "projection": [{"d": (dates[-1] + timedelta(days=i + 1)).strftime("%m-%d"), "c": v} for i, v in enumerate(ft.get("daily", []))],
                       "month": {"mtd": round(mtd_c, 2), "days_left": left, "expected_end": round(mtd_c + sum(ft.get("daily", [])[:max(0, left)]), 2)}}
    # channel x service matrix
    mat = _agg(cur, lambda r: (r["ch"], _skey(r)))
    cells = []
    for (ch, sv), v in mat.items():
        cells.append({"channel": ch, "service": sv, "contribution": v["contribution"], "revenue": v["revenue"], "margin_pct": v["margin_pct"], "sales": v["sales"], "success_rate": v["success_rate"]})
    out["matrix"] = sorted(cells, key=lambda x: -x["contribution"])[:80]
    # customers: concentration, repeat, drifting away
    out["customers"] = _customers(cur, rows, today, tz)
    out["fee_coverage"] = _fee_coverage(cur, A)
    # leakage
    stuck = [r for r in cur if r["st"] == "fulfillment_failed"]
    failed = [r for r in cur if r["st"] == "failed"]
    avgm = max(0.01, T["contribution"] / T["revenue"]) if T["revenue"] else 0.02
    out["leakage"] = {"paid_not_delivered_n": len(stuck), "paid_not_delivered_value": round(sum(r["amt"] for r in stuck), 2),
                      "failed_n": len(failed), "failed_value": round(sum(r["amt"] for r in failed), 2),
                      "lost_contribution_est": round((sum(r["amt"] for r in stuck) + sum(r["amt"] for r in failed)) * avgm, 2)}
    out["executive"] = {"gross": T.get("gross", 0.0), "successful": T["sales"], "failed": T["failed"], "failed_value": T["failed_value"], "fees": T["fee"],
                        "commission": T["supplier"], "costs": T["gateway_cost"], "contribution": T["contribution"], "face_value": T["revenue"],
                        "margin_pct": T["margin_pct"] if "margin_pct" in T else 0.0,
                        "leakage": out["leakage"]["paid_not_delivered_value"] + out["leakage"]["failed_value"]}
    out["signals"] = _signals(out, dims)
    out["moves"] = _moves(out, dims, fc, A, days)
    out["allocation"] = _allocation(dims)
    notes = []
    if T["revenue"] and not T["fee"]:
        notes.append("No platform fee was found on these payments, so contribution here is supplier margin minus gateway cost only.")
    if not A["customised"]:
        notes.append("Supplier margins and gateway charges are typical Nigerian rates, not your contracts. Set yours in Assumptions for exact numbers.")
    out["notes"] = notes
    out["ledger"] = {"fee": T["fee"], "supplier": T["supplier"], "gateway_cost": -T["gateway_cost"], "contribution": T["contribution"]}
    return out


def _fee_coverage(cur, A):
    """For every channel x service: how many sales actually carried a customer fee (as STORED on the payment), and the fee we did not collect."""
    p = A["fee_included_pct"] / 100.0
    try:
        import net365_fees as NF
        modes = {k: v.get("mode") for k, v in NF.rules().items()}
    except Exception:
        modes = {}
    cells = {}
    for r in cur:
        if r["st"] != "fulfilled" or r["svc"] in NON_SALES or r.get("bundle"):
            continue
        sv = SERVICE_MAP.get(r["svc"], r["svc"])
        for key in ((r["ch"], sv), (r["ch"], "_all"), ("_all", sv), ("_all", "_all")):
            c = cells.setdefault(key, {"sales": 0, "with_fee": 0, "gross": 0.0, "fee": 0.0, "missed": 0.0, "missed_sales": 0})
            c["sales"] += 1
            c["gross"] += r["amt"]
            if r["hasfee"]:
                c["with_fee"] += 1
                c["fee"] += r["fee"]
            else:
                c["missed_sales"] += 1
                c["missed"] += r["amt"] * p / (1 + p)
    rows = []
    for (ch, sv), c in cells.items():
        rows.append({"channel": ch, "service": sv, "sales": c["sales"], "with_fee": c["with_fee"], "coverage_pct": round(100 * c["with_fee"] / c["sales"], 1) if c["sales"] else None,
                     "fee_collected": round(c["fee"], 2), "fee_missed_est": round(c["missed"], 2), "gross": round(c["gross"], 2)})
    return {"rows": rows, "rate_pct": A["fee_included_pct"], "rule_modes": modes,
            "note": "A sale counts as 'carried a fee' when a fee was stored on the payment. JAMB is never charged a fee, so education can show gaps that are intended. Missed fee = what the sale would have added at your fee rate."}


def _customers(cur, rows, today, tz):
    by = defaultdict(list)
    for r in rows:
        if r["st"] == "fulfilled" and r["svc"] not in NON_SALES and r["u"] is not None:
            by[r["u"]].append(r)
    first_seen = {u: min(x["ts"] for x in rs) for u, rs in by.items()}
    cur_start = min((r["ts"] for r in cur), default=None)
    buyers_cur = set(r["u"] for r in cur if r["st"] == "fulfilled" and r["svc"] not in NON_SALES and r["u"] is not None)
    cnt = defaultdict(int)
    con = defaultdict(float)
    for r in cur:
        if r["st"] == "fulfilled" and r["svc"] not in NON_SALES and r["u"] is not None:
            cnt[r["u"]] += 1; con[r["u"]] += r["con"]
    repeat = sum(1 for u in buyers_cur if cnt[u] >= 2)
    cs = sorted(con.values(), reverse=True)
    top = max(1, int(len(cs) * 0.1)) if cs else 0
    tc = sum(cs)
    conc = round(100 * sum(cs[:top]) / tc, 1) if tc > 0 else None
    # drifting away: >=3 purchases, silent for > 2.5x their usual gap
    now_loc = today + timedelta(days=1)
    risk = []
    for u, rs in by.items():
        ts = sorted(x["ts"] for x in rs)
        if len(ts) < 3:
            continue
        gaps = [(b - a).total_seconds() / 86400 for a, b in zip(ts, ts[1:]) if (b - a).total_seconds() > 3600]
        if not gaps:
            continue
        g = max(1.0, statistics.median(gaps))
        silent = (datetime.utcnow() - ts[-1]).total_seconds() / 86400
        if silent > max(2.5 * g, 14) and silent < 120:
            span = max(7.0, (ts[-1] - ts[0]).total_seconds() / 86400)
            monthly = sum(x["con"] for x in rs) / span * 30
            risk.append({"user_id": u, "silent_days": round(silent), "usual_gap_days": round(g, 1), "purchases": len(ts),
                         "monthly_value": round(monthly, 2), "last_service": rs[0]["svc"], "last_channel": rs[0]["ch"]})
    risk.sort(key=lambda x: -x["monthly_value"])
    allrisk = len(risk)
    val = sum(x["monthly_value"] for x in risk)
    top_risk = risk[:15]
    _names(top_risk)
    new_n = sum(1 for u in buyers_cur if cur_start and first_seen.get(u) and first_seen[u] >= cur_start)
    return {"buyers": len(buyers_cur), "new_buyers": new_n, "returning_buyers": len(buyers_cur) - new_n, "repeat_buyers": repeat, "repeat_rate": round(100 * repeat / len(buyers_cur), 1) if buyers_cur else None,
            "top10_share": conc, "at_risk_count": allrisk, "at_risk_monthly_value": round(val, 2), "at_risk": top_risk}


def _names(items):
    if not items:
        return
    c = _conn()
    try:
        ids = [i["user_id"] for i in items]
        cols = _cols(c, "users")
        nm = "full_name" if "full_name" in cols else "NULL"
        em = "email" if "email" in cols else "NULL"
        q = ",".join("?" * len(ids))
        m = {r[0]: (r[1], r[2]) for r in c.execute(f"SELECT id, {nm}, {em} FROM users WHERE id IN ({q})", ids)}
        for i in items:
            i["name"], i["email"] = m.get(i["user_id"], (None, None))
    except Exception:
        pass
    finally:
        c.close()


# ------------------------------------------------------------------ prescriptive
def _naira(v):
    a = abs(v)
    return "₦%s" % (f"{v / 1e6:.1f}M" if a >= 1e6 else f"{v / 1e3:.0f}K" if a >= 1e4 else f"{v / 1e3:.1f}K" if a >= 1e3 else f"{v:.0f}")


def _moves(o, dims, fc, A, days):
    M = []
    T = o["totals"]
    tc = T["contribution"] or 0
    label = {"channel": "channel", "service": "service"}
    for dim in ("channel", "service"):
        for i in dims[dim]:
            if "focus_score" not in i:
                continue
            k, f = i["key"], fc.get((dim, i["key"]), {})
            exp30 = i["forecast_30"].get("expected", 0)
            base = i["contribution"] / days * 30 if days else 0
            q = i.get("quadrant")
            if i["contribution"] <= 0 and i["sales"] < 3:
                continue
            if q == "star" and (i["success_rate"] or 0) >= 85:
                gain = max(0.15 * exp30, 0)
                M.append({"kind": "scale", "dim": dim, "key": k, "impact": round(gain, 2), "confidence": i["forecast_30"].get("confidence", "low"),
                          "title": f"Push {k.replace('_', ' ')} ({label[dim]})",
                          "why": f"Biggest earner group: {i['share_pct']}% of contribution, growing {round(100 * i['momentum'])}% (last 14 days vs the 14 before), {i['success_rate']}% of attempts succeed.",
                          "action": "Give it the best placement, the next promo and the next ad budget. A 15% lift here is worth the amount shown per month."})
            if q == "rising" and i["share_pct"] < 25:
                gain = max(0.25 * max(exp30, base), 0)
                M.append({"kind": "scale", "dim": dim, "key": k, "impact": round(gain, 2), "confidence": i["forecast_30"].get("confidence", "low"),
                          "title": f"Back the rising {label[dim]}: {k.replace('_', ' ')}",
                          "why": f"Small today ({i['share_pct']}% of contribution) but growing {round(100 * i['momentum'])}%. Early growth is cheapest to feed.",
                          "action": "Test a targeted offer through Messages to customers who bought something similar, and watch it for two weeks."})
            if i["failed_value"] > 0 and i["success_rate"] is not None and i["success_rate"] < 80 and i["sales"] >= 5:
                lost = i["failed_value"] * (i["margin_pct"] / 100 if i["margin_pct"] > 0 else 0.02)
                M.append({"kind": "fix", "dim": dim, "key": k, "impact": round(lost / days * 30, 2), "confidence": "medium",
                          "title": f"Fix delivery on {k.replace('_', ' ')}",
                          "why": f"Only {i['success_rate']}% of attempts succeed; {_naira(i['failed_value'])} of customer money failed in {days} days.",
                          "action": "Check the supplier and gateway behind it (Provider Routing and Transactions filtered to failed). Fixing success is the fastest profit you can add."})
            if q == "defocus" and i["margin_pct"] < (tc and 100 * tc / max(T["revenue"], 1) * 0.8) and i["momentum"] < -0.05 and i["sales"] >= 5:
                M.append({"kind": "defocus", "dim": dim, "key": k, "impact": round(0.1 * base, 2), "confidence": "medium",
                          "title": f"Reduce effort on {k.replace('_', ' ')}",
                          "why": f"Margin {i['margin_pct']}% is below your average and it is shrinking ({round(100 * i['momentum'])}%).",
                          "action": "Stop spending promo or bonus money here. Move that budget to the Stars. Keep the service available, just do not push it."})
            if q == "protect" and i["momentum"] < -0.08:
                M.append({"kind": "fix", "dim": dim, "key": k, "impact": round(-i["momentum"] * base, 2), "confidence": "medium",
                          "title": f"Protect {k.replace('_', ' ')}: a main earner is slipping",
                          "why": f"{i['share_pct']}% of contribution but down {abs(round(100 * i['momentum']))}% recently.",
                          "action": "Find out why: price change, a gateway failing, a competitor offer. Win back lapsed buyers with a Messages campaign."})
    # gateway savings
    gws = [g for g in o["by_gateway"] if g["key"] != "wallet" and g["revenue"] > 0 and g["sales"] >= 5]
    if len(gws) >= 2:
        cost_pct = lambda g: 100 * g["gateway_cost"] / g["revenue"] if g["revenue"] else 0
        gws.sort(key=cost_pct)
        cheap = gws[0]
        for g in gws[1:]:
            diff = cost_pct(g) - cost_pct(cheap)
            if diff >= 0.25 and (cheap["success_rate"] or 0) >= (g["success_rate"] or 0) - 3:
                save = g["revenue"] * diff / 100 / days * 30 * 0.5
                if save >= 500:
                    M.append({"kind": "save", "dim": "gateway", "key": g["key"], "impact": round(save, 2), "confidence": "medium",
                              "title": f"Send more payments through {cheap['key']} instead of {g['key']}",
                              "why": f"{g['key'].title()} costs about {cost_pct(g):.2f}% of what it collects, {cheap['key'].title()} about {cost_pct(cheap):.2f}%, with similar success ({cheap['success_rate']}% vs {g['success_rate']}%).",
                              "action": "In Provider Routing, make the cheaper gateway the first choice. The saving shown assumes you move half the volume."})
    for g in o["by_gateway"]:
        if g["sales"] >= 5 and g["success_rate"] is not None and g["success_rate"] < 75:
            M.append({"kind": "fix", "dim": "gateway", "key": g["key"], "impact": round(g["failed_value"] * 0.02 / days * 30, 2), "confidence": "medium",
                      "title": f"{g['key'].title()} is failing too often",
                      "why": f"{g['success_rate']}% success. Customers who fail here often do not come back.",
                      "action": "Check gateway health on the Overview and Provider Routing. Consider hiding it until it recovers."})
    cu = o["customers"]
    if cu["at_risk_count"]:
        M.append({"kind": "winback", "dim": "customers", "key": "at_risk", "impact": round(0.3 * cu["at_risk_monthly_value"], 2), "confidence": "medium",
                  "title": f"Win back {cu['at_risk_count']} regular customers who went quiet",
                  "why": f"They used to buy often and have been silent for much longer than their usual gap. They were worth about {_naira(cu['at_risk_monthly_value'])} a month in contribution.",
                  "action": "Send a friendly reminder or small offer through the Messages tab. The impact shown assumes you win back 30%."})
    lk = o["leakage"]
    if lk["paid_not_delivered_n"]:
        M.append({"kind": "fix", "dim": "leakage", "key": "paid_not_delivered", "impact": round(lk["paid_not_delivered_value"] * 0.0 + lk["lost_contribution_est"] / days * 30, 2), "confidence": "high",
                  "title": f"{lk['paid_not_delivered_n']} customers paid and got nothing",
                  "why": f"{_naira(lk['paid_not_delivered_value'])} is stuck. Besides refunds, this is how customers are lost.",
                  "action": "Open Refunds & Recovery or Transactions (filter: fulfillment failed) and retry or refund today."})
    M = [m for m in M if m["impact"] > 0]
    pri = {"fix": 0, "save": 1, "scale": 2, "winback": 3, "defocus": 4}
    M.sort(key=lambda m: -m["impact"])
    for n, m in enumerate(M, 1):
        m["rank"] = n
    return M[:14]


def _signals(o, dims):
    """Plain-language notices: what happened, why it matters, what to look at."""
    S = []
    svc = dims["service"]
    loss = [i for i in svc if i["contribution"] < 0 and i["sales"] >= 3]
    for i in loss[:3]:
        S.append({"sev": "danger", "kind": "profit", "text": f"{i['key'].replace('_', ' ').title()} is losing money: {_naira(i['contribution'])} on {i['sales']} sales ({i['margin_pct']}% margin).",
                  "next": "Raise its customer fee, move it to a cheaper gateway, or set a minimum order amount."})
    pos = [i for i in svc if i["contribution"] > 0]
    if pos and o["totals"]["contribution"] > 0:
        t = max(pos, key=lambda i: i["contribution"])
        if 100 * t["contribution"] / o["totals"]["contribution"] >= 35:
            S.append({"sev": "info", "kind": "profit", "text": f"{t['key'].replace('_', ' ').title()} produced {round(100 * t['contribution'] / o['totals']['contribution'])}% of all contribution.",
                      "next": "That is a dependency. Protect its success rate and its supplier rate."})
    for g in o["by_gateway"]:
        if g["sales"] >= 5 and g["success_rate"] is not None and g["success_rate"] < 80:
            S.append({"sev": "warning", "kind": "provider", "text": f"{g['key'].title()} payments succeed only {g['success_rate']}% of the time.", "next": "Check gateway health and consider hiding it until it recovers."})
    cu = o["customers"]
    if cu["at_risk_count"]:
        S.append({"sev": "warning", "kind": "customer", "text": f"{cu['at_risk_count']} regular customers have gone quiet.", "next": "Send a win-back message from the Messages tab."})
    lk = o["leakage"]
    if lk["paid_not_delivered_n"]:
        S.append({"sev": "danger", "kind": "revenue", "text": f"{lk['paid_not_delivered_n']} payments ({_naira(lk['paid_not_delivered_value'])}) were paid but not delivered.", "next": "Retry or refund them in Transactions or Refunds & Recovery."})
    if len(svc) >= 2:
        per = [(i, i["contribution"] / i["sales"]) for i in svc if i["sales"] >= 3]
        if len(per) >= 2:
            best = max(per, key=lambda x: x[1])
            air = next((p for p in per if p[0]["key"] == "airtime"), None)
            if air and best[0]["key"] != "airtime" and best[1] > air[1] * 1.2:
                S.append({"sev": "info", "kind": "opportunity", "text": f"{best[0]['key'].replace('_', ' ').title()} earns {_naira(best[1])} per sale against {_naira(air[1])} for airtime.", "next": "Promote it more to your existing buyers."})
    return S[:7]


def thresholds(A, fee_pct=None, amounts=(200, 500, 1000, 2000, 5000, 10000, 20000, 50000)):
    """Expected contribution of ONE purchase, by service and payment route, before it is processed."""
    out = []
    svcs = [k for k in ("airtime", "data", "electricity", "tv", "education") if k in A["svc_margin"]]
    routes = ["paystack", "monnify", "opay", "flutterwave", "wallet"]
    for sv in svcs:
        for gw in routes:
            cells, be = [], None
            for amt in amounts:
                c = _quote(A, sv, gw, amt, fee_pct)
                cells.append({"amount": amt, "contribution": c["contribution"]})
            # smallest amount (step 50) that earns something
            for amt in range(50, 100001, 50):
                if _quote(A, sv, gw, amt, fee_pct)["contribution"] > 0:
                    be = amt
                    break
            out.append({"service": sv, "gateway": gw, "cells": cells, "min_profitable": be})
    return {"amounts": list(amounts), "rows": out}


def _quote(A, svc, gw, amt, fee_pct=None, wallet_rate=0.012):
    """Contribution of ONE purchase where the customer pays `amt` (fee inside) via `gw`. fee_pct overrides the customer fee rate (0 = no fee)."""
    p = (A["fee_included_pct"] if fee_pct is None else fee_pct) / 100.0
    face = amt / (1 + p) if p > 0 else amt
    f = amt - face
    sup = face * _svc_margin(A, svc) / 100.0
    cost = amt * wallet_rate if gw == "wallet" else _collect_cost(A, gw, amt)
    return {"amount": amt, "face": round(face, 2), "customer_fee": round(f, 2), "supplier_margin": round(sup, 2), "payment_cost": round(cost, 2),
            "contribution": round(f + sup - cost, 2)}


def _allocation(dims):
    out = {}
    for dim in ("channel", "service"):
        items = [i for i in dims[dim] if "focus_score" in i]
        if not items:
            out[dim] = []
            continue
        w = []
        for i in items:
            mom = max(-0.5, min(1.0, i["momentum"]))
            w.append(max(0.0, (i.get("focus_score", 50) / 100) ** 2 * (1 + mom)))
        s = sum(w) or 1
        rows = []
        for i, x in zip(items, w):
            cur = i["share_pct"]
            sug = round(50 * x / s + 0.5 * i['share_pct'], 1)  # half what you earn today, half what the score says deserves more
            losing = i["contribution"] <= 0
            if losing:
                sug = min(sug, i["share_pct"])      # never send more attention to a line that currently loses money: fix it first
            rows.append({"key": i["key"], "current_share": cur, "suggested_focus": min(100.0, max(0.0, sug)), "delta": round(min(100.0, max(0.0, sug)) - cur, 1), "focus_score": i.get("focus_score"), "quadrant": i.get("quadrant"), "losing": losing})
        out[dim] = rows
    return out


# ------------------------------------------------------------------ routes
def _export_sheets(d):
    sh = []
    for dim in ("channel", "service", "gateway"):
        rows = [[i["key"], i["revenue"], i["contribution"], i["margin_pct"], i.get("share_pct"), i["sales"], i["buyers"], i["success_rate"], i.get("momentum"), i.get("change_pct"),
                 i.get("focus_score"), i.get("quadrant"), i["forecast_30"].get("expected"), i["forecast_30"].get("low"), i["forecast_30"].get("high")] for i in d.get("by_" + dim, [])]
        sh.append((dim.title(), [dim.title(), "Revenue", "Est. contribution", "Margin %", "Share of contribution %", "Sales", "Buyers", "Success %", "Momentum", "Change vs before %", "Focus score", "Quadrant",
                                 "Next 30d expected", "Next 30d low", "Next 30d high"], rows))
    sh.append(("Channel x Service", ["Channel", "Service", "Revenue", "Est. contribution", "Margin %", "Sales", "Success %"],
               [[m["channel"], m["service"], m["revenue"], m["contribution"], m["margin_pct"], m["sales"], m["success_rate"]] for m in d.get("matrix", [])]))
    sh.append(("Recommended moves", ["Rank", "Type", "Area", "Name", "Est. monthly impact", "Confidence", "Move", "Why", "What to do"],
               [[m["rank"], m["kind"], m["dim"], m["key"], m["impact"], m["confidence"], m["title"], m["why"], m["action"]] for m in d.get("moves", [])]))
    fc = d.get("fee_coverage", {}).get("rows", [])
    sh.append(("Fee coverage", ["Channel", "Service", "Sales", "Sales with a fee", "Coverage %", "Fee collected", "Fee not collected (est.)"],
               [[x["channel"], x["service"], x["sales"], x["with_fee"], x["coverage_pct"], x["fee_collected"], x["fee_missed_est"]] for x in fc]))
    sh.append(("Forecast", ["Day", "Expected contribution"], [[p["d"], p["c"]] for p in d.get("forecast", {}).get("projection", [])]))
    sh.append(("Customers drifting away", ["User id", "Name", "Email", "Silent days", "Usual gap days", "Purchases", "Est. monthly value", "Last service", "Last channel"],
               [[u["user_id"], u.get("name"), u.get("email"), u["silent_days"], u["usual_gap_days"], u["purchases"], u["monthly_value"], u["last_service"], u["last_channel"]] for u in d.get("customers", {}).get("at_risk", [])]))
    A = d.get("assumptions", {})
    ar = [["Supplier margin %", k, v, "", "", ""] for k, v in A.get("svc_margin", {}).items()]
    ar += [["Gateway", g, s.get("pct"), s.get("flat"), s.get("cap"), s.get("flat_from")] for g, s in A.get("gateway", {}).items()]
    sh.append(("Assumptions", ["Type", "Name", "Percent", "Flat", "Cap", "Flat from"], ar))
    return sh


def init_profit(app, db, admin_required):
    _d["db"] = db
    _schema()

    @app.route("/api/admin/profit/engine", methods=["GET"])
    @admin_required
    def profit_engine():
        try:
            days = max(7, min(180, int(request.args.get("days") or 30)))
            tz = max(-840, min(840, int(request.args.get("tz") or 0)))
        except Exception:
            days, tz = 30, 0
        key = (days, tz)
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < 45 and not request.args.get("fresh"):
            return jsonify(hit[1])
        t0 = time.time()
        try:
            d = _engine(days, tz)
        except Exception as e:
            log.exception("profit engine failed")
            return jsonify({"success": False, "error": str(e)}), 500
        d["ms"] = int((time.time() - t0) * 1000)
        _cache[key] = (time.time(), d)
        return jsonify(d)

    @app.route("/api/admin/profit/assumptions", methods=["GET", "POST"])
    @admin_required
    def profit_assumptions():
        if request.method == "POST":
            body = request.get_json(silent=True) or {}
            c = _conn()
            try:
                for k in ("svc_margin", "gateway"):
                    if isinstance(body.get(k), dict):
                        cur = {}
                        r = c.execute("SELECT v FROM profit_assumption WHERE k=?", (k,)).fetchone()
                        if r:
                            try:
                                cur = json.loads(r[0])
                            except Exception:
                                cur = {}
                        for a, b in body[k].items():
                            a = str(a).lower()[:40]
                            if k == "svc_margin":
                                cur[a] = max(0.0, min(50.0, _num(b)))
                            elif isinstance(b, dict):
                                cur.setdefault(a, {}).update({x: max(0.0, _num(y)) for x, y in b.items() if x in ("pct", "flat", "cap", "flat_from")})
                        c.execute("INSERT INTO profit_assumption(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, json.dumps(cur)))
                if isinstance(body.get("misc"), dict):
                    cur = {}
                    r = c.execute("SELECT v FROM profit_assumption WHERE k='misc'").fetchone()
                    if r:
                        try:
                            cur = json.loads(r[0])
                        except Exception:
                            cur = {}
                    m = body["misc"]
                    for a in ("allowance_pct", "fee_included_pct"):
                        if a in m:
                            cur[a] = max(0.0, min(100.0, _num(m[a])))
                    if m.get("fee_mode") in ("auto", "always", "never"):
                        cur["fee_mode"] = m["fee_mode"]
                    c.execute("INSERT INTO profit_assumption(k,v) VALUES('misc',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (json.dumps(cur),))
                if body.get("reset"):
                    c.execute("DELETE FROM profit_assumption")
                c.commit()
            finally:
                c.close()
            _cache.clear()
        return jsonify({"success": True, "assumptions": assumptions()})

    @app.route("/api/admin/profit/preview", methods=["GET"])
    @admin_required
    def profit_preview():
        """What would a purchase earn BEFORE it is processed? Compares every payment route and suggests a fee that makes it worthwhile."""
        A = assumptions()
        _fp = lambda: (max(0.0, min(100.0, _num(request.args.get("fee_pct")))) if request.args.get("fee_pct") not in (None, "") else None)
        svc = str(request.args.get("service") or "airtime").lower()
        amt = max(1.0, _num(request.args.get("amount"), 1000))
        routes = ["paystack", "monnify", "opay", "flutterwave", "wallet"]
        quotes = []
        for gw in routes:
            q = _quote(A, svc, gw, amt, _fp())
            q["gateway"] = gw
            quotes.append(q)
        quotes.sort(key=lambda x: -x["contribution"])
        best = quotes[0]
        target = max(0.0, _num(request.args.get("target"), 0))
        need = 0.0
        if best["contribution"] < target:
            need = round(target - best["contribution"], 2)
        return jsonify({"success": True, "service": svc, "amount": amt, "best": best["gateway"], "quotes": quotes, "extra_fee_needed_for_target": need,
                        "verdict": "profitable" if best["contribution"] > 0 else "no profit", "assumptions_customised": A["customised"]})

    @app.route("/api/admin/profit/thresholds", methods=["GET"])
    @admin_required
    def profit_thresholds():
        fp = request.args.get("fee_pct")
        fp = max(0.0, min(100.0, _num(fp))) if fp not in (None, "") else None
        return jsonify({"success": True, **thresholds(assumptions(), fp), "fee_pct": fp, "assumptions_customised": assumptions()["customised"]})

    @app.route("/api/admin/profit/export", methods=["GET"])
    @admin_required
    def profit_export():
        try:
            days = max(7, min(180, int(request.args.get("days") or 30)))
            tz = max(-840, min(840, int(request.args.get("tz") or 0)))
        except Exception:
            days, tz = 30, 0
        d = _engine(days, tz)
        if d.get("empty"):
            return jsonify({"success": False, "error": "No transactions to analyse yet."}), 404
        stamp = datetime.utcnow().strftime("%Y%m%d-%H%M")
        sheets = _export_sheets(d)
        if (request.args.get("fmt") or "xlsx").lower() == "csv":
            buf = io.StringIO()
            w = csv.writer(buf)
            for name, head, rows in sheets:
                w.writerow([f"# {name}"]); w.writerow(head)
                for r in rows:
                    w.writerow(r)
                w.writerow([])
            return Response("﻿" + buf.getvalue(), mimetype="text/csv; charset=utf-8", headers={"Content-Disposition": f'attachment; filename="net365-growth-engine-{stamp}.csv"'})
        from net365_txdir import _xlsx
        return Response(_xlsx(sheets), mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": f'attachment; filename="net365-growth-engine-{stamp}.xlsx"'})
