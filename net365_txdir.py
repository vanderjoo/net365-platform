"""Net365 Transactions command center: see where revenue comes from at a glance, search every payment, export to CSV or Excel.

What it adds
  * a tiny tracker (table tx_origin) that records the SALES CHANNEL of every new payment: telegram, whatsapp, web (main site),
    mobile (mobile page), utilities (utilities page), schedule (auto-runs). Payments made before this was installed are shown as
    "site" (Website, older) because the website never recorded which page they came from.
  * summary numbers for the same filters as the list: revenue by channel / service / gateway / payment type, daily trend by
    channel, hour of day, channel x service and channel x gateway grids, change versus the previous period, plain-language insights.
  * a paged, searchable list, a detail view for one payment, and CSV / real .xlsx export (no extra libraries needed).

Revenue means money customers paid for purchases that were fulfilled, in NGN. Wallet top-ups and wallet-to-wallet transfers are not
sales, so they are counted separately and never added to revenue.

Endpoints (admin secret required):
  GET /api/admin/txdir            list (filters, sort, paging)
  GET /api/admin/txdir/summary    totals, channel / service / gateway splits, trend, hours, grids, insights
  GET /api/admin/txdir/export     fmt=csv|xlsx, same filters, optional mask=1
  GET /api/admin/txdir/<ref>      one payment in depth
"""
import csv
import io
import json
import logging
import math
import os
import re
import sqlite3
import time
import zipfile
from datetime import datetime, timedelta, timezone
from xml.sax.saxutils import escape as _xesc

from flask import Response, jsonify, request

log = logging.getLogger("net365.txdir")
_d = {}
_cache = {}

SIZES = (10, 50, 100, 500, 1000, 5000)
NON_SALES = ("wallet_funding", "transfer")
CHANNELS = {"telegram": "Telegram", "whatsapp": "WhatsApp", "web": "Website", "mobile": "Mobile page", "utilities": "Utilities page",
            "schedule": "Auto-runs", "site": "Website (older)", "admin": "Admin"}
FAILED = ("failed", "fulfillment_failed")


# ------------------------------------------------------------------ helpers
def _conn():
    c = _d["db"].get_db_connection()
    try:
        c.row_factory = sqlite3.Row
    except Exception:
        pass
    return c


def _cols(c, table):
    k = ("cols", table)
    hit = _cache.get(k)
    if hit and time.time() - hit[0] < 120:
        return hit[1]
    try:
        cols = [r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()]
    except Exception:
        cols = []
    _cache[k] = (time.time(), cols)
    return cols


def _num(v, d=0.0):
    try:
        return float(v)
    except Exception:
        return d


def _int(v, lo, hi, d):
    try:
        return max(lo, min(hi, int(float(v))))
    except Exception:
        return d


def _like(s):
    return "%" + str(s).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _jsrc(alias="t"):
    return f"CASE WHEN json_valid({alias}.payload) THEN json_extract({alias}.payload,'$.source') END"


def _chan_expr(c):
    """SQL for the sales channel of a payment row aliased t (LEFT JOIN tx_origin o ON o.reference=t.reference)."""
    return f"COALESCE(o.origin, {_jsrc()}, 'site')" if "payload" in _cols(c, "transactions") else "COALESCE(o.origin, 'site')"


def _tz(args):
    return _int(args.get("tz"), -840, 840, 0)


def _local(col, tz):
    return f"datetime({col}, '{tz:+d} minutes')"


# ------------------------------------------------------------------ origin tracker
def _schema():
    c = _d["db"].get_db_connection()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS tx_origin (reference TEXT PRIMARY KEY, origin TEXT, device TEXT, country TEXT, at TEXT DEFAULT CURRENT_TIMESTAMP)")
        c.commit()
    finally:
        c.close()


def _detect_origin(payload):
    try:
        src = str((payload or {}).get("source") or "").lower() if isinstance(payload, dict) else ""
        if src in ("telegram", "whatsapp"):
            return src
        try:
            h = request.headers
        except RuntimeError:
            return "schedule"
        if h.get("X-Bot-Secret"):
            return "whatsapp" if "whatsapp" in str(request.path).lower() else "telegram"
        ref = (h.get("Referer") or "").lower()
        path = re.sub(r"^https?://[^/]+", "", ref)
        if path.startswith("/mobile"):
            return "mobile"
        if path.startswith("/utilit"):
            return "utilities"
        if "/admin" in path:
            return "admin"
        return "web"
    except Exception:
        return "web"


def _wrap_create_pending(db):
    orig = getattr(db, "create_pending", None)
    if not orig or getattr(orig, "_txorigin", False):
        return

    def wrapped(*a, **kw):
        out = orig(*a, **kw)
        try:
            ref = kw.get("reference") or (a[0] if a else None)
            if ref:
                payload = kw.get("payload")
                origin = _detect_origin(payload)
                device = country = None
                try:
                    ua = request.headers.get("User-Agent", "")
                    device = "mobile" if re.search(r"Mobi|Android|iPhone|iPad", ua) else "desktop"
                    country = request.headers.get("CF-IPCountry")
                except RuntimeError:
                    pass
                c = _d["db"].get_db_connection()
                try:
                    c.execute("INSERT OR IGNORE INTO tx_origin (reference, origin, device, country) VALUES (?,?,?,?)", (str(ref), origin, device, country))
                    c.commit()
                finally:
                    c.close()
        except Exception:
            log.debug("origin not recorded", exc_info=True)
        return out
    wrapped._txorigin = True
    db.create_pending = wrapped


# ------------------------------------------------------------------ filters
def _build(args, c, for_summary=False):
    tc = _cols(c, "transactions")
    where, params = [], []
    chan = _chan_expr(c)
    tz = _tz(args)
    q = (args.get("q") or "").strip()[:80]
    if q:
        lq = _like(q.lower())
        parts = ["LOWER(t.reference) LIKE ? ESCAPE '\\'"]
        p = [lq]
        if q.isdigit():
            parts.append("t.user_id = ?"); p.append(int(q))
        if "@" in q or not q.isdigit():
            parts.append("t.user_id IN (SELECT id FROM users WHERE LOWER(email) LIKE ? ESCAPE '\\' OR LOWER(full_name) LIKE ? ESCAPE '\\' LIMIT 500)")
            p += [lq, lq]
        where.append("(" + " OR ".join(parts) + ")"); params += p
    st = [x for x in (args.get("status") or "").split(",") if re.fullmatch(r"[a-z_]{2,30}", x)]
    if st:
        where.append("t.status IN (" + ",".join("?" * len(st)) + ")"); params += st
    sv = [x for x in (args.get("service") or "").split(",") if re.fullmatch(r"[a-z_0-9]{2,30}", x)]
    if sv and "tx_type" in tc:
        where.append("t.tx_type IN (" + ",".join("?" * len(sv)) + ")"); params += sv
    gw = [x for x in (args.get("gateway") or "").split(",") if re.fullmatch(r"[a-z_0-9]{2,30}", x)]
    if gw and "provider" in tc:
        where.append("LOWER(COALESCE(t.provider,'')) IN (" + ",".join("?" * len(gw)) + ")"); params += gw
    ch = [x for x in (args.get("channel") or "").split(",") if x in CHANNELS]
    if ch:
        where.append(f"{chan} IN (" + ",".join("?" * len(ch)) + ")"); params += ch
    pc = [x for x in (args.get("paytype") or "").split(",") if re.fullmatch(r"[a-z_0-9 ]{2,30}", x)]
    if pc:
        where.append("t.reference IN (SELECT reference FROM tx_channel WHERE LOWER(channel) IN (" + ",".join("?" * len(pc)) + "))"); params += pc
    cur = (args.get("currency") or "").upper()
    if re.fullmatch(r"[A-Z]{3}", cur) and "currency" in tc:
        where.append("COALESCE(t.currency,'NGN') = ?"); params.append(cur)
    if args.get("from"):
        where.append(f"t.created_at >= datetime(? || ' 00:00:00', '{-tz:+d} minutes')"); params.append(str(args["from"])[:10])
    if args.get("to"):
        where.append(f"t.created_at < datetime(? || ' 00:00:00', '+1 day', '{-tz:+d} minutes')"); params.append(str(args["to"])[:10])
    if args.get("min_amount"):
        where.append("t.amount >= ?"); params.append(_num(args["min_amount"]))
    if args.get("max_amount"):
        where.append("t.amount <= ?"); params.append(_num(args["max_amount"]))
    if args.get("user_id", "").isdigit():
        where.append("t.user_id = ?"); params.append(int(args["user_id"]))
    if args.get("guest") == "1":
        where.append("t.user_id IS NULL")
    sort = args.get("sort") or "newest"
    order = {"newest": "t.created_at DESC, t.rowid DESC", "oldest": "t.created_at ASC, t.rowid ASC", "amount_desc": "t.amount DESC, t.rowid DESC",
             "amount_asc": "t.amount ASC, t.rowid ASC", "status": "t.status ASC, t.created_at DESC"}.get(sort, "t.created_at DESC, t.rowid DESC")
    return (" WHERE " + " AND ".join(where)) if where else "", params, order, chan


FROM = "FROM transactions t LEFT JOIN tx_origin o ON o.reference = t.reference"


# ------------------------------------------------------------------ row enrichment
_SENSITIVE = re.compile(r"phone|account|email|pin|token|secret|card|password|authorization|meter|subscriber", re.I)


def _safe_payload(p):
    out = {}
    for k, v in (p or {}).items():
        if isinstance(v, (dict, list)):
            continue
        if _SENSITIVE.search(str(k)):
            s = str(v or "")
            out[k] = ("••••" + s[-4:]) if len(s) > 6 and not s.startswith("gAAAA") else "••••"
        else:
            out[k] = v
    return out


def _decode_payload(raw):
    if isinstance(raw, dict):
        return raw
    try:
        return json.loads(raw) if raw else {}
    except Exception:
        return {}


def _rows(c, args, limit, offset):
    where, params, order, chan = _build(args, c)
    tc = _cols(c, "transactions")
    want = [x for x in ("reference", "user_id", "status", "amount", "currency", "tx_type", "provider", "created_at", "updated_at", "payload",
                        "error", "error_message", "failure_reason", "fulfilled_at", "provider_reference", "fee", "refund_status") if x in tc]
    sel = ", ".join("t." + x for x in want) + f", {chan} AS channel, o.device AS device, o.country AS origin_country"
    rows = [dict(r) for r in c.execute(f"SELECT {sel} {FROM}{where} ORDER BY {order} LIMIT ? OFFSET ?", params + [limit, offset]).fetchall()]
    refs = [r["reference"] for r in rows]
    uids = sorted({r["user_id"] for r in rows if r.get("user_id")})
    users, paytype = {}, {}
    for i in range(0, len(uids), 400):
        part = uids[i:i + 400]
        for u in c.execute(f"SELECT id, full_name, email FROM users WHERE id IN ({','.join('?' * len(part))})", part):
            users[u["id"]] = (u["full_name"], u["email"])
    if "tx_channel" in [t[0] for t in c.execute("SELECT name FROM sqlite_master WHERE type='table'")]:
        for i in range(0, len(refs), 400):
            part = refs[i:i + 400]
            for r in c.execute(f"SELECT reference, channel FROM tx_channel WHERE reference IN ({','.join('?' * len(part))})", part):
                paytype[r["reference"]] = r["channel"]
    try:
        import net365_txdesc as T
    except Exception:
        T = None
    for r in rows:
        p = _decode_payload(r.pop("payload", None))
        r["customer_name"], r["customer_email"] = users.get(r.get("user_id"), (None, None))
        r["guest"] = not r.get("user_id")
        r["pay_type"] = (paytype.get(r["reference"]) or "").replace("_", " ")
        if T:
            try:
                e = T.enrich(dict(r, payload=p))
                r["description"] = e.get("description")
                r["recipient_masked"] = e.get("recipient_masked")
                r["pay_line"] = e.get("pay_line")
            except Exception:
                pass
        r["gateway"] = str(r.get("provider") or p.get("payment_method") or "").lower()
        r["service_amount"] = p.get("service_amount")
        r["fee_amount"] = p.get("fee_amount")
        r["network"] = p.get("network") or p.get("operator_name") or p.get("biller_name") or ""
        r["_payload"] = p
    return rows


# ------------------------------------------------------------------ summary
def _sum_block(c, where, params, chan, tz, label):
    """Totals for the filtered set. Revenue = fulfilled sales in NGN."""
    sales = "COALESCE(t.tx_type,'') NOT IN ('wallet_funding','transfer')"
    r = c.execute(
        f"SELECT COUNT(*) n, "
        f"SUM(CASE WHEN t.status='fulfilled' AND {sales} AND COALESCE(t.currency,'NGN')='NGN' THEN t.amount ELSE 0 END) rev, "
        f"SUM(CASE WHEN t.status='fulfilled' AND {sales} THEN 1 ELSE 0 END) sold, "
        f"SUM(CASE WHEN t.status IN ('failed','fulfillment_failed') AND {sales} THEN 1 ELSE 0 END) failed, "
        f"SUM(CASE WHEN t.status IN ('failed','fulfillment_failed') AND {sales} AND COALESCE(t.currency,'NGN')='NGN' THEN t.amount ELSE 0 END) failed_value, "
        f"SUM(CASE WHEN t.status IN ('pending','processing','paid') AND {sales} THEN 1 ELSE 0 END) pending, "
        f"SUM(CASE WHEN t.status IN ('pending','processing','paid') AND {sales} AND COALESCE(t.currency,'NGN')='NGN' THEN t.amount ELSE 0 END) pending_value, "
        f"SUM(CASE WHEN t.status='fulfilled' AND t.tx_type='wallet_funding' AND COALESCE(t.currency,'NGN')='NGN' THEN t.amount ELSE 0 END) topups, "
        f"COUNT(DISTINCT CASE WHEN t.status='fulfilled' AND {sales} THEN t.user_id END) buyers "
        f"{FROM}{where}", params).fetchone()
    d = dict(r)
    sold = d["sold"] or 0
    done = sold + (d["failed"] or 0)
    d["success_rate"] = round(100.0 * sold / done, 1) if done else None
    d["avg_ticket"] = round((d["rev"] or 0) / sold, 2) if sold else 0
    return d


def _group(c, where, params, expr, tz, extra_filter="", limit=12):
    sales = "COALESCE(t.tx_type,'') NOT IN ('wallet_funding','transfer')"
    rows = c.execute(
        f"SELECT {expr} AS k, "
        f"SUM(CASE WHEN t.status='fulfilled' AND {sales} AND COALESCE(t.currency,'NGN')='NGN' THEN t.amount ELSE 0 END) rev, "
        f"SUM(CASE WHEN t.status='fulfilled' AND {sales} THEN 1 ELSE 0 END) sold, "
        f"SUM(CASE WHEN t.status IN ('failed','fulfillment_failed') AND {sales} THEN 1 ELSE 0 END) failed, COUNT(*) n "
        f"{FROM}{where} GROUP BY k ORDER BY rev DESC, n DESC LIMIT ?", params + [limit]).fetchall()
    out = []
    for r in rows:
        done = (r["sold"] or 0) + (r["failed"] or 0)
        out.append({"key": r["k"] if r["k"] not in (None, "") else "unknown", "revenue": _num(r["rev"]), "sold": r["sold"] or 0, "failed": r["failed"] or 0, "n": r["n"],
                    "success_rate": round(100.0 * (r["sold"] or 0) / done, 1) if done else None})
    return out


def _previous(args):
    """Same filters shifted to the equally long period before (only when a date range is given)."""
    try:
        f, t = datetime.strptime(args["from"][:10], "%Y-%m-%d"), datetime.strptime(args["to"][:10], "%Y-%m-%d")
    except Exception:
        return None
    days = (t - f).days + 1
    a = dict(args.items())
    a["from"] = (f - timedelta(days=days)).strftime("%Y-%m-%d")
    a["to"] = (f - timedelta(days=1)).strftime("%Y-%m-%d")
    return a, days


def _insights(s, prev):
    out = []
    tot = s["totals"]
    ch = [x for x in s["by_channel"] if x["revenue"] > 0]
    rev = tot["rev"] or 0
    if ch and rev:
        top = ch[0]
        sh = round(100 * top["revenue"] / rev)
        out.append(f"{CHANNELS.get(top['key'], top['key'].title())} brings the most money: {sh}% of revenue.")
        if len(ch) > 1 and ch[1]["revenue"]:
            out.append(f"{CHANNELS.get(ch[1]['key'], ch[1]['key'].title())} is second with {round(100 * ch[1]['revenue'] / rev)}%.")
    if prev and prev["rev"]:
        dlt = round(100 * ((tot["rev"] or 0) - prev["rev"]) / prev["rev"])
        out.append(f"Revenue is {'up' if dlt >= 0 else 'down'} {abs(dlt)}% compared with the previous period.")
    gws = [g for g in s["by_gateway"] if (g["sold"] + g["failed"]) >= 5 and g["success_rate"] is not None]
    if len(gws) >= 2:
        best, worst = max(gws, key=lambda g: g["success_rate"]), min(gws, key=lambda g: g["success_rate"])
        if best["success_rate"] - worst["success_rate"] >= 8:
            out.append(f"{worst['key'].title()} completes only {worst['success_rate']}% of payments, against {best['success_rate']}% on {best['key'].title()}.")
    bad = [x for x in s["by_channel"] if (x["sold"] + x["failed"]) >= 5 and x["success_rate"] is not None and x["success_rate"] < 70]
    for x in bad[:1]:
        out.append(f"{CHANNELS.get(x['key'], x['key'].title())} has a low success rate ({x['success_rate']}%): worth a look.")
    hrs = s.get("hours") or []
    if hrs and max(h["rev"] for h in hrs) > 0:
        pk = max(hrs, key=lambda h: h["rev"])
        out.append(f"Busiest hour is {pk['hour']:02d}:00 (your local time).")
    if tot["pending"] and tot["pending_value"]:
        out.append(f"₦{tot['pending_value']:,.0f} is still pending ({tot['pending']} payments).")
    if tot["failed_value"]:
        out.append(f"₦{tot['failed_value']:,.0f} of attempted purchases failed ({tot['failed']} payments).")
    return out[:7]


def _summary(args):
    c = _conn()
    try:
        try:
            c.execute("PRAGMA query_only = ON")
        except Exception:
            pass
        tz = _tz(args)
        where, params, _o, chan = _build(args, c)
        s = {"success": True}
        s["totals"] = _sum_block(c, where, params, chan, tz, "now")
        s["by_channel"] = _group(c, where, params, chan, tz, limit=10)
        s["by_service"] = _group(c, where, params, "COALESCE(t.tx_type,'unknown')", tz)
        s["by_gateway"] = _group(c, where, params, "LOWER(COALESCE(NULLIF(t.provider,''),'unknown'))", tz)
        if c.execute("SELECT 1 FROM sqlite_master WHERE name='tx_channel'").fetchone():
            s["by_paytype"] = _group(c, where.replace("FROM", "FROM"), params,
                                     "COALESCE((SELECT REPLACE(LOWER(x.channel),'_',' ') FROM tx_channel x WHERE x.reference=t.reference),'not recorded')", tz)
        else:
            s["by_paytype"] = []
        s["by_status"] = [{"key": r[0], "n": r[1], "value": _num(r[2])} for r in c.execute(
            f"SELECT t.status, COUNT(*), SUM(CASE WHEN COALESCE(t.currency,'NGN')='NGN' THEN t.amount ELSE 0 END) {FROM}{where} GROUP BY t.status ORDER BY 2 DESC", params)]
        sales = "COALESCE(t.tx_type,'') NOT IN ('wallet_funding','transfer')"
        sold = f"t.status='fulfilled' AND {sales} AND COALESCE(t.currency,'NGN')='NGN'"
        w2 = (where + " AND " if where else " WHERE ") + sold
        # grids
        s["grid_service"] = [{"channel": r[0], "service": r[1] or "unknown", "revenue": _num(r[2]), "n": r[3]} for r in c.execute(
            f"SELECT {chan}, t.tx_type, SUM(t.amount), COUNT(*) {FROM}{w2} GROUP BY 1, 2", params)]
        s["grid_gateway"] = [{"channel": r[0], "gateway": r[1], "revenue": _num(r[2]), "n": r[3]} for r in c.execute(
            f"SELECT {chan}, LOWER(COALESCE(NULLIF(t.provider,''),'unknown')), SUM(t.amount), COUNT(*) {FROM}{w2} GROUP BY 1, 2", params)]
        # trend by day (or week when long) and channel
        loc = _local("t.created_at", tz)
        span = c.execute(f"SELECT MIN(date({loc})), MAX(date({loc})) {FROM}{w2}", params).fetchone()
        days = 0
        if span and span[0] and span[1]:
            days = (datetime.strptime(span[1], "%Y-%m-%d") - datetime.strptime(span[0], "%Y-%m-%d")).days + 1
        bucket = f"date({loc})" if days <= 100 else f"strftime('%Y-%m', {loc})"
        trend = {}
        for r in c.execute(f"SELECT {bucket} b, {chan} ch, SUM(t.amount) {FROM}{w2} GROUP BY 1, 2 ORDER BY 1", params):
            trend.setdefault(r[0], {})[r[1]] = _num(r[2])
        s["trend"] = {"unit": "day" if days <= 100 else "month", "points": [{"t": k, "by": v} for k, v in trend.items()]}
        hours = {h: {"hour": h, "rev": 0.0, "n": 0} for h in range(24)}
        for r in c.execute(f"SELECT CAST(strftime('%H', {loc}) AS INTEGER), SUM(t.amount), COUNT(*) {FROM}{w2} GROUP BY 1", params):
            hours[r[0]] = {"hour": r[0], "rev": _num(r[1]), "n": r[2]}
        s["hours"] = list(hours.values())
        s["top_customers"] = [{"user_id": r[0], "name": r[1], "email": r[2], "revenue": _num(r[3]), "n": r[4]} for r in c.execute(
            f"SELECT t.user_id, u.full_name, u.email, SUM(t.amount) rv, COUNT(*) {FROM} JOIN users u ON u.id = t.user_id{w2} GROUP BY t.user_id ORDER BY rv DESC LIMIT 5", params)]
        prev = _previous(args)
        s["previous"] = None
        if prev:
            pw, pp, _po, pch = _build(prev[0], c)
            s["previous"] = _sum_block(c, pw, pp, pch, tz, "prev")
            s["previous_by_channel"] = _group(c, pw, pp, pch, tz, limit=10)
        s["insights"] = _insights(s, s["previous"])
        s["channels"] = CHANNELS
        return s
    finally:
        c.close()


# ------------------------------------------------------------------ minimal .xlsx writer (no extra libraries)
def _col(n):
    s = ""
    n += 1
    while n:
        n, r = divmod(n - 1, 26)
        s = chr(65 + r) + s
    return s


def _sheet_name(n):
    return _xesc("".join(ch for ch in str(n) if ch not in "[]:*?/\\"))[:31]


def _xlsx(sheets):
    """sheets: list of (name, header_list, rows_list). Numbers stay numbers; datetimes as text; bold header; frozen first row."""
    def sheet_xml(header, rows):
        out = ['<?xml version="1.0" encoding="UTF-8" standalone="yes"?><worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">',
               '<sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews>',
               '<cols>' + "".join(f'<col min="{i + 1}" max="{i + 1}" width="{max(12, min(42, len(str(h)) + 6))}" customWidth="1"/>' for i, h in enumerate(header)) + '</cols><sheetData>']
        def cell(ref, v, style=0):
            if v is None or v == "":
                return ""
            if isinstance(v, bool):
                v = int(v)
            if isinstance(v, (int, float)) and not (isinstance(v, float) and (math.isnan(v) or math.isinf(v))):
                return f'<c r="{ref}" s="{style}"><v>{v}</v></c>'
            return f'<c r="{ref}" t="inlineStr" s="{style}"><is><t xml:space="preserve">{_xesc(str(v))[:2000]}</t></is></c>'
        out.append('<row r="1">' + "".join(cell(f"{_col(i)}1", h, 1) for i, h in enumerate(header)) + '</row>')
        for ri, row in enumerate(rows, start=2):
            out.append(f'<row r="{ri}">' + "".join(cell(f"{_col(i)}{ri}", v, 2 if isinstance(v, float) else 0) for i, v in enumerate(row)) + '</row>')
        out.append('</sheetData></worksheet>')
        return "".join(out)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("[Content_Types].xml", '<?xml version="1.0" encoding="UTF-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/>'
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>'
                   '<Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>'
                   + "".join(f'<Override PartName="/xl/worksheets/sheet{i + 1}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' for i in range(len(sheets)))
                   + '</Types>')
        z.writestr("_rels/.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        z.writestr("xl/workbook.xml", '<?xml version="1.0" encoding="UTF-8"?><workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
                   'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"><sheets>'
                   + "".join('<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (_sheet_name(n), i + 1, i + 1) for i, (n, _h, _r) in enumerate(sheets)) + '</sheets></workbook>')
        z.writestr("xl/_rels/workbook.xml.rels", '<?xml version="1.0" encoding="UTF-8"?><Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
                   + "".join(f'<Relationship Id="rId{i + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet" Target="worksheets/sheet{i + 1}.xml"/>' for i in range(len(sheets)))
                   + f'<Relationship Id="rId{len(sheets) + 1}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>')
        z.writestr("xl/styles.xml", '<?xml version="1.0" encoding="UTF-8"?><styleSheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main">'
                   '<numFmts count="1"><numFmt numFmtId="164" formatCode="#,##0.00"/></numFmts>'
                   '<fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><color rgb="FFFFFFFF"/><sz val="11"/><name val="Calibri"/></font></fonts>'
                   '<fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FF4F46E5"/></patternFill></fill></fills>'
                   '<borders count="1"><border/></borders><cellStyleXfs count="1"><xf/></cellStyleXfs>'
                   '<cellXfs count="3"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" applyFont="1" applyFill="1"/>'
                   '<xf numFmtId="164" fontId="0" fillId="0" borderId="0" applyNumberFormat="1"/></cellXfs></styleSheet>')
        for i, (_n, h, r) in enumerate(sheets):
            z.writestr(f"xl/worksheets/sheet{i + 1}.xml", sheet_xml(h, r))
    return buf.getvalue()


# ------------------------------------------------------------------ routes
def init_txdir(app, db, admin_required):
    _d["db"] = db
    _schema()
    _wrap_create_pending(db)

    @app.route("/api/admin/txdir", methods=["GET"])
    @admin_required
    def txdir_list():
        t0 = time.time()
        a = request.args
        size = int(a.get("size") or 50)
        size = size if size in SIZES else 50
        page = _int(a.get("page"), 1, 10_000_000, 1)
        c = _conn()
        try:
            try:
                c.execute("PRAGMA query_only = ON")
            except Exception:
                pass
            where, params, _o, _c = _build(a, c)
            cap = _int(os.getenv("USERDIR_COUNT_CAP"), 1000, 10_000_000, 100000)
            n = c.execute(f"SELECT COUNT(*) FROM (SELECT 1 {FROM}{where} LIMIT ?)", params + [cap + 1]).fetchone()[0]
            rows = _rows(c, a, size, (page - 1) * size)
            for r in rows:
                r.pop("_payload", None)
        except sqlite3.OperationalError as e:
            log.warning("txdir list: %s", e)
            return jsonify({"success": False, "error": "The search could not run on this database: " + str(e)}), 500
        finally:
            c.close()
        total = min(n, cap)
        return jsonify({"success": True, "transactions": rows, "page": page, "size": size, "total": total, "total_capped": n > cap,
                        "pages": max(1, math.ceil(total / size)), "ms": int((time.time() - t0) * 1000)})

    @app.route("/api/admin/txdir/summary", methods=["GET"])
    @admin_required
    def txdir_summary():
        t0 = time.time()
        key = ("sum", request.query_string)
        hit = _cache.get(key)
        if hit and time.time() - hit[0] < 20:
            return jsonify(hit[1])
        try:
            s = _summary(request.args)
        except sqlite3.OperationalError as e:
            log.warning("txdir summary: %s", e)
            return jsonify({"success": False, "error": str(e)}), 500
        s["ms"] = int((time.time() - t0) * 1000)
        _cache[key] = (time.time(), s)
        return jsonify(s)

    @app.route("/api/admin/txdir/export", methods=["GET"])
    @admin_required
    def txdir_export():
        a = request.args
        fmt = "xlsx" if a.get("fmt") == "xlsx" else "csv"
        mask = a.get("mask") in ("1", "true")
        cap = _int(os.getenv("USERDIR_EXPORT_MAX"), 1000, 10_000_000, 200000)
        limit = min(_int(a.get("limit"), 1, 10_000_000, 100000), cap if fmt == "csv" else min(cap, 100000))
        header = ["Date (UTC)", "Reference", "Customer", "Email", "Service", "Description", "Amount", "Currency", "Status", "Gateway", "Sales channel", "Payment type", "Fee", "Error"]

        def m_email(e):
            e = str(e or "")
            return (e[:1] + "***" + e[e.find("@"):]) if (mask and "@" in e) else e

        def line(r):
            return [r.get("created_at") or "", r["reference"], r.get("customer_name") or ("Guest" if r["guest"] else ""), m_email(r.get("customer_email")),
                    r.get("tx_type") or "", r.get("description") or "", _num(r.get("amount")), r.get("currency") or "NGN", r.get("status") or "",
                    r.get("gateway") or "", CHANNELS.get(r.get("channel"), r.get("channel")), r.get("pay_type") or "", r.get("fee_amount") if r.get("fee_amount") is not None else (r.get("fee") or ""),
                    r.get("error") or r.get("error_message") or r.get("failure_reason") or ""]

        def batches():
            ids = set(x for x in (a.get("refs") or "").split(",") if x)
            sent, off = 0, 0
            while sent < limit:
                c = _conn()
                try:
                    c.execute("PRAGMA query_only = ON")
                    rows = _rows(c, a, min(500, limit - sent), off)
                finally:
                    c.close()
                if not rows:
                    break
                off += len(rows)
                if ids:
                    rows = [r for r in rows if r["reference"] in ids]
                sent += len(rows) if ids else len(rows)
                if rows:
                    yield rows
                if off >= cap:
                    break

        stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M") + ("-masked" if mask else "")
        client_ip = request.remote_addr
        try:
            lc = _d["db"].get_db_connection()
            lc.execute("CREATE TABLE IF NOT EXISTS userdir_export_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT DEFAULT CURRENT_TIMESTAMP, rows INTEGER, masked INTEGER, filters TEXT, ip TEXT)")
            lc.commit(); lc.close()
        except Exception:
            pass

        def audit(n):
            try:
                lc = _d["db"].get_db_connection()
                lc.execute("INSERT INTO userdir_export_log (rows, masked, filters, ip) VALUES (?,?,?,?)",
                           (n, 1 if mask else 0, "transactions " + json.dumps({k: v for k, v in a.items() if k not in ("limit",)})[:480], client_ip))
                lc.commit(); lc.close()
            except Exception:
                pass

        if fmt == "csv":
            def gen():
                buf = io.StringIO()
                buf.write("﻿")
                csv.writer(buf).writerow(header)
                yield buf.getvalue()
                n = 0
                for rows in batches():
                    buf = io.StringIO()
                    w = csv.writer(buf)
                    for r in rows:
                        w.writerow(line(r))
                    n += len(rows)
                    yield buf.getvalue()
                audit(n)
            return Response(gen(), mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="net365-transactions-{stamp}.csv"', "Cache-Control": "no-store"})
        rows_all = []
        for rows in batches():
            rows_all += [line(r) for r in rows]
        try:
            s = _summary(a)
        except Exception:
            s = {"by_channel": [], "by_service": [], "by_gateway": [], "by_paytype": [], "totals": {}}
        tot = s.get("totals") or {}
        rev = tot.get("rev") or 0
        def split(name, items, lab=lambda k: k):
            return (name, [name.split(" by ")[-1].title(), "Revenue (NGN)", "Share %", "Sold", "Failed", "Success rate %"],
                    [[lab(x["key"]), x["revenue"], round(100 * x["revenue"] / rev, 1) if rev else 0, x["sold"], x["failed"], x["success_rate"] if x["success_rate"] is not None else ""] for x in items])
        summary = ("Summary", ["Measure", "Value"], [["Revenue (fulfilled sales, NGN)", float(rev)], ["Sales completed", tot.get("sold") or 0], ["Failed", tot.get("failed") or 0],
                   ["Success rate %", tot.get("success_rate") if tot.get("success_rate") is not None else ""], ["Average ticket (NGN)", float(tot.get("avg_ticket") or 0)],
                   ["Wallet top-ups (NGN)", float(tot.get("topups") or 0)], ["Pending value (NGN)", float(tot.get("pending_value") or 0)], ["Exported rows", len(rows_all)]])
        data = _xlsx([("Transactions", header, rows_all), summary, split("Revenue by channel", s.get("by_channel", []), lambda k: CHANNELS.get(k, k)),
                      split("Revenue by service", s.get("by_service", [])), split("Revenue by gateway", s.get("by_gateway", [])), split("Revenue by payment type", s.get("by_paytype", []))])
        audit(len(rows_all))
        return Response(data, mimetype="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        headers={"Content-Disposition": f'attachment; filename="net365-transactions-{stamp}.xlsx"', "Cache-Control": "no-store"})

    @app.route("/api/admin/txdir/<path:reference>", methods=["GET"])
    @admin_required
    def txdir_one(reference):
        c = _conn()
        try:
            try:
                c.execute("PRAGMA query_only = ON")
            except Exception:
                pass
            rows = _rows(c, {"q": reference, "size": "50"}, 50, 0)
            r = next((x for x in rows if x["reference"] == reference), None)
            if not r:
                return jsonify({"success": False, "error": "Transaction not found"}), 404
            r["payload"] = _safe_payload(r.pop("_payload", {}))
            ev = []
            if "reference" in _cols(c, "user_events"):
                ev = [dict(x) for x in c.execute("SELECT event_type, status, details, created_at FROM user_events WHERE reference = ? ORDER BY id", (reference,))]
            led = []
            lc = _cols(c, "wallet_transactions")
            if True:
                if "reference" in lc:
                    want = [x for x in ("type", "tx_type", "amount", "currency", "description", "created_at") if x in lc]
                    led = [dict(x) for x in c.execute(f"SELECT {', '.join(want)} FROM wallet_transactions WHERE reference = ?", (reference,))]
            related = []
            if r.get("user_id"):
                related = [{"reference": x["reference"], "status": x["status"], "amount": x["amount"], "currency": x.get("currency"), "created_at": x["created_at"],
                            "description": x.get("description") or x.get("tx_type")} for x in _rows(c, {"user_id": str(r["user_id"]), "size": "6"}, 6, 0) if x["reference"] != reference][:5]
            return jsonify({"success": True, "transaction": r, "events": ev, "ledger": led, "related": related, "channels": CHANNELS})
        finally:
            c.close()

    log.info("Transactions command center ready (/api/admin/txdir); channel tracker on")
    return True
