"""Net365 Users directory: search, filter, page, sort, export and understand every customer from one admin screen.

Built to be safe on a large database:
  * every list is paged on the server (10 to 5000 rows); the intelligence (balances, last purchase, channel, score...) is only
    worked out for the rows on the page, never for the whole table;
  * the module reads your tables with PRAGMA at run time, so a table or column that does not exist is simply left out;
  * everything is read-only except the phone-conflict fix, which only changes users.phone on the account you pick.

Endpoints (all need the admin secret):
  GET  /api/admin/userdir                 list + search + filters + sort + paging
  GET  /api/admin/userdir/summary         headline numbers and segment counts
  GET  /api/admin/userdir/<id>            one customer in depth
  GET  /api/admin/userdir/export          CSV with the same filters (optionally masked)
  GET  /api/admin/userdir/phone-conflicts accounts fighting over one phone number
  POST /api/admin/userdir/phone-fix       clear the number on the other account and re-sync the owner

Environment (optional): USERDIR_VIP_NGN (default 100000), USERDIR_EXPORT_MAX (default 200000), USERDIR_COUNT_CAP (default 100000).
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
from datetime import datetime, timezone

from flask import Response, jsonify, request

log = logging.getLogger("net365.userdir")
_d = {}
_cache = {}

SIZES = (10, 50, 100, 500, 1000, 5000)
SORTS = {
    "newest": "u.id DESC", "oldest": "u.id ASC", "name": "LOWER(COALESCE(u.full_name,'')) ASC", "email": "LOWER(COALESCE(u.email,'')) ASC",
}
DIAL = {  # dial prefix -> ISO2 (longest prefix wins)
    "1": "US", "7": "RU", "20": "EG", "27": "ZA", "30": "GR", "31": "NL", "32": "BE", "33": "FR", "34": "ES", "39": "IT", "40": "RO", "41": "CH",
    "44": "GB", "45": "DK", "46": "SE", "47": "NO", "48": "PL", "49": "DE", "52": "MX", "55": "BR", "60": "MY", "61": "AU", "62": "ID", "63": "PH",
    "64": "NZ", "65": "SG", "66": "TH", "81": "JP", "82": "KR", "84": "VN", "86": "CN", "90": "TR", "91": "IN", "92": "PK", "93": "AF", "94": "LK",
    "98": "IR", "212": "MA", "213": "DZ", "216": "TN", "220": "GM", "221": "SN", "223": "ML", "224": "GN", "225": "CI", "226": "BF", "227": "NE",
    "228": "TG", "229": "BJ", "230": "MU", "231": "LR", "232": "SL", "233": "GH", "234": "NG", "235": "TD", "237": "CM", "241": "GA", "243": "CD",
    "244": "AO", "250": "RW", "251": "ET", "252": "SO", "254": "KE", "255": "TZ", "256": "UG", "258": "MZ", "260": "ZM", "263": "ZW", "264": "NA",
    "351": "PT", "353": "IE", "354": "IS", "358": "FI", "380": "UA", "420": "CZ", "971": "AE", "972": "IL", "966": "SA", "974": "QA", "20": "EG",
}
SEGMENTS = {
    "gmail": "Gmail users", "new7": "New this week", "never_bought": "Never bought", "buyers": "Has bought", "active30": "Active (30 days)",
    "at_risk": "At risk (30 to 90 days)", "dormant": "Dormant (90+ days)", "vip": "High value", "wallet": "Wallet holders",
    "unver_phone": "Phone not verified", "unver_email": "Email not verified", "no_phone": "No phone", "telegram": "On Telegram",
    "whatsapp": "On WhatsApp", "no_chat": "Not on a chat bot", "restricted": "Suspended or blocked", "risky": "Failed payments (30 days)",
    "phone_clash": "Phone number clash",
}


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


def _pick(cols, *cands):
    for x in cands:
        if x in cols:
            return x
    return None


def _has(c, table, *need):
    cols = _cols(c, table)
    return bool(cols) and all(n in cols for n in need)


def _num(v, default=0.0):
    try:
        return float(v)
    except Exception:
        return default


def _int(v, lo, hi, default):
    try:
        return max(lo, min(hi, int(float(v))))
    except Exception:
        return default


def _like(s):
    return "%" + str(s).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _vip():
    return _num(os.getenv("USERDIR_VIP_NGN"), 100000.0) or 100000.0


def _cap():
    return _int(os.getenv("USERDIR_COUNT_CAP"), 1000, 10_000_000, 100000)


def _parse_dt(s):
    if not s:
        return None
    s = str(s).replace("T", " ").replace("Z", "")[:19]
    try:
        return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
    except Exception:
        try:
            return datetime.strptime(s[:10], "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except Exception:
            return None


def _days_ago(s):
    d = _parse_dt(s)
    return None if d is None else max(0.0, (datetime.now(timezone.utc) - d).total_seconds() / 86400.0)


def _country_from_phone(phone):
    digits = "".join(ch for ch in str(phone or "") if ch.isdigit())
    if not digits:
        return None
    for n in (3, 2, 1):
        if digits[:n] in DIAL and (str(phone).strip().startswith("+") or len(digits) > 10 or n > 1):
            return DIAL[digits[:n]]
    return None


def _to_iso2(country):
    s = str(country or "").strip()
    if len(s) == 2 and s.isalpha():
        return s.upper()
    names = {"nigeria": "NG", "ghana": "GH", "kenya": "KE", "united kingdom": "GB", "uk": "GB", "united states": "US", "usa": "US",
             "south africa": "ZA", "canada": "CA", "germany": "DE", "france": "FR", "india": "IN", "uae": "AE", "united arab emirates": "AE"}
    return names.get(s.lower())


def _chunks(seq, n=400):
    for i in range(0, len(seq), n):
        yield seq[i:i + n]


# ------------------------------------------------------------------ search
def _field_exprs(c):
    uc = _cols(c, "users")
    return {
        "email": "u.email" if "email" in uc else "NULL",
        "name": "u.full_name" if "full_name" in uc else ("u.name" if "name" in uc else "NULL"),
        "phone": "u.phone" if "phone" in uc else "NULL",
        "created": "u.created_at" if "created_at" in uc else "NULL",
        "status": "COALESCE(u.account_status,'active')" if "account_status" in uc else "'active'",
        "uc": uc,
    }


def _token_clause(tok, f, c):
    """one search word -> (sql, params). Fields: email, name, phone, id."""
    key, val = None, tok
    m = re.match(r"^(id|name|email|phone|domain|at|country):(.+)$", tok, re.I)
    if m:
        key, val = m.group(1).lower(), m.group(2)
    val = val.strip()
    if not val:
        return None
    parts, par = [], []
    ph_master = _has(c, "user_phones", "user_id", "phone_e164")
    if key == "id":
        if val.isdigit():
            return "u.id = ?", [int(val)]
        return "0", []
    if key in ("domain", "at") or (key is None and val.startswith("@")):
        return f"LOWER({f['email']}) LIKE ? ESCAPE '\\'", ["%@" + _like(val.lstrip("@").lower())[1:]]
    if key == "email" or (key is None and "@" in val):
        return f"LOWER({f['email']}) LIKE ? ESCAPE '\\'", [_like(val.lower())]
    if key == "name":
        return f"LOWER({f['name']}) LIKE ? ESCAPE '\\'", [_like(val.lower())]
    if key == "country":
        v = val.upper()
        return f"(EXISTS (SELECT 1 FROM visitor_logs v WHERE v.user_id=u.id AND UPPER(v.country) = ?))" if _has(c, "visitor_logs", "user_id", "country") else "0", [v] if _has(c, "visitor_logs", "user_id", "country") else []
    digits = re.sub(r"\D", "", val)
    looks_phone = key == "phone" or (digits and len(digits) >= 6 and len(digits) >= len(val) - 3)
    if looks_phone and digits:
        tail = digits.lstrip("0") or digits
        parts.append(f"REPLACE(REPLACE({f['phone']},'+',''),' ','') LIKE ? ESCAPE '\\'")
        par.append(_like(tail))
        if ph_master:
            parts.append("EXISTS (SELECT 1 FROM user_phones p WHERE p.user_id=u.id AND p.phone_e164 LIKE ? ESCAPE '\\')")
            par.append(_like(tail))
        return "(" + " OR ".join(parts) + ")", par
    if digits and digits == val and len(digits) <= 9:
        return f"(u.id = ? OR {f['phone']} LIKE ? ESCAPE '\\')", [int(digits), _like(digits)]
    lv = _like(val.lower())
    return f"(LOWER({f['name']}) LIKE ? ESCAPE '\\' OR LOWER({f['email']}) LIKE ? ESCAPE '\\')", [lv, lv]


def _search_clause(q, f, c):
    """'mike | igbokwe', 'mike or igbokwe', 'gmail', '@gmail.com', 'name:mike email:@yahoo' -> OR of AND groups."""
    q = str(q or "").strip()[:200]
    if not q:
        return None
    ors, params = [], []
    for grp in re.split(r"\s*\|\s*|\s+or\s+", q, flags=re.I):
        ands = []
        for tok in grp.split():
            cl = _token_clause(tok, f, c)
            if cl:
                ands.append(cl[0])
                params.extend(cl[1])
        if ands:
            ors.append("(" + " AND ".join(ands) + ")")
    return ("(" + " OR ".join(ors) + ")", params) if ors else None


def _ful(c):
    return "t.user_id = u.id AND t.status = 'fulfilled'" if _has(c, "transactions", "user_id", "status") else None


def _segment_clause(seg, c):
    ful = _ful(c)
    link = _has(c, "whatsapp_links", "user_id", "wa_number")
    uc = _cols(c, "users")
    if seg == "gmail":
        return "LOWER(u.email) LIKE '%@gmail.%'", []
    if seg == "new7":
        return "u.created_at >= datetime('now','-7 days')", []
    if seg == "unver_phone":
        return "COALESCE(u.phone_verified,0) = 0", []
    if seg == "unver_email":
        return "COALESCE(u.email_verified,0) = 0", []
    if seg == "no_phone":
        return "(u.phone IS NULL OR TRIM(u.phone) = '')", []
    if seg == "restricted":
        return "COALESCE(u.account_status,'active') IN ('suspended','blocked')", []
    if seg == "wallet" and _has(c, "wallets", "user_id", "balance"):
        return "EXISTS (SELECT 1 FROM wallets w WHERE w.user_id=u.id AND w.balance > 0)", []
    if seg == "telegram" and link:
        return "EXISTS (SELECT 1 FROM whatsapp_links l WHERE l.user_id=u.id AND l.active=1 AND l.wa_number LIKE '999%')", []
    if seg == "whatsapp" and link:
        return "EXISTS (SELECT 1 FROM whatsapp_links l WHERE l.user_id=u.id AND l.active=1 AND l.wa_number NOT LIKE '999%')", []
    if seg == "no_chat":
        return ("NOT EXISTS (SELECT 1 FROM whatsapp_links l WHERE l.user_id=u.id AND l.active=1)", []) if link else ("1", [])
    if seg == "phone_clash" and _has(c, "user_phones", "user_id", "phone_e164"):
        return ("(u.id IN (SELECT up.user_id FROM user_phones up JOIN users u2 ON u2.phone=up.phone_e164 AND u2.id<>up.user_id) "
                "OR u.id IN (SELECT u2.id FROM user_phones up JOIN users u2 ON u2.phone=up.phone_e164 AND u2.id<>up.user_id))"), []
    if ful:
        if seg == "buyers":
            return f"EXISTS (SELECT 1 FROM transactions t WHERE {ful})", []
        if seg == "never_bought":
            return f"NOT EXISTS (SELECT 1 FROM transactions t WHERE {ful})", []
        if seg == "active30":
            return f"EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.created_at >= datetime('now','-30 days'))", []
        if seg == "at_risk":
            return (f"EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.created_at >= datetime('now','-90 days')) "
                    f"AND NOT EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.created_at >= datetime('now','-30 days'))"), []
        if seg == "dormant":
            return (f"EXISTS (SELECT 1 FROM transactions t WHERE {ful}) "
                    f"AND NOT EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.created_at >= datetime('now','-90 days'))"), []
        if seg == "vip":
            return (f"(SELECT COALESCE(SUM(t.amount),0) FROM transactions t WHERE {ful} AND COALESCE(t.currency,'NGN')='NGN') >= ?"), [_vip()]
        if seg == "risky":
            return ("(SELECT COUNT(*) FROM transactions t WHERE t.user_id=u.id AND t.status='failed' AND t.created_at >= datetime('now','-30 days')) >= 3"), []
    return "0", []


def _build(args, c):
    f = _field_exprs(c)
    where, params = [], []
    if args.get("include_deleted") not in ("1", "true", "yes"):
        where.append(f"{f['status']} != 'deleted'")
    sc = _search_clause(args.get("q"), f, c)
    if sc:
        where.append(sc[0]); params.extend(sc[1])
    st = (args.get("status") or "").strip().lower()
    if st in ("active", "suspended", "blocked", "deleted"):
        where.append(f"{f['status']} = ?"); params.append(st)
    dom = (args.get("domain") or "").strip().lower().lstrip("@")
    if dom == "other":
        where.append("LOWER(u.email) NOT LIKE '%@gmail.%' AND LOWER(u.email) NOT LIKE '%@yahoo.%' AND LOWER(u.email) NOT LIKE '%@outlook.%' "
                     "AND LOWER(u.email) NOT LIKE '%@hotmail.%' AND LOWER(u.email) NOT LIKE '%@icloud.%'")
    elif dom:
        where.append("LOWER(u.email) LIKE ? ESCAPE '\\'"); params.append("%@" + _like(dom)[1:])
    for key, col in (("email_verified", "u.email_verified"), ("phone_verified", "u.phone_verified")):
        v = args.get(key)
        if v in ("1", "0") and col.split(".")[1] in f["uc"]:
            where.append(f"COALESCE({col},0) = ?"); params.append(int(v))
    seg = (args.get("segment") or "").strip()
    for s in [x for x in seg.split(",") if x in SEGMENTS][:4]:
        cl = _segment_clause(s, c)
        where.append("(" + cl[0] + ")"); params.extend(cl[1])
    ch = (args.get("channel") or "").strip().lower()
    if ch in ("telegram", "whatsapp"):
        cl = _segment_clause(ch, c); where.append("(" + cl[0] + ")"); params.extend(cl[1])
    elif ch == "web_only":
        cl = _segment_clause("no_chat", c); where.append("(" + cl[0] + ")"); params.extend(cl[1])
    if args.get("created_from"):
        where.append("u.created_at >= ?"); params.append(str(args["created_from"])[:10])
    if args.get("created_to"):
        where.append("u.created_at < date(?, '+1 day')"); params.append(str(args["created_to"])[:10])
    ful = _ful(c)
    if ful and args.get("min_spend"):
        where.append(f"(SELECT COALESCE(SUM(t.amount),0) FROM transactions t WHERE {ful} AND COALESCE(t.currency,'NGN')='NGN') >= ?")
        params.append(_num(args.get("min_spend")))
    if args.get("min_balance") and _has(c, "wallets", "user_id", "balance"):
        where.append("(SELECT COALESCE(SUM(w.balance),0) FROM wallets w WHERE w.user_id=u.id AND COALESCE(w.currency,'NGN')='NGN') >= ?")
        params.append(_num(args.get("min_balance")))
    country = (args.get("country") or "").strip().upper()
    if country and _has(c, "visitor_logs", "user_id", "country"):
        where.append("EXISTS (SELECT 1 FROM visitor_logs v WHERE v.user_id=u.id AND UPPER(v.country)=?)"); params.append(country)
    sort = (args.get("sort") or "newest").strip()
    d = "DESC" if (args.get("dir") or "").lower() != "asc" else "ASC"
    if sort in SORTS:
        order = SORTS[sort]
        if sort in ("name", "email") and d == "DESC":
            order = order.replace("ASC", "DESC")
    elif sort == "last_tx" and ful:
        order = f"(SELECT MAX(t.created_at) FROM transactions t WHERE {ful}) {d}"
    elif sort == "spend" and ful:
        order = f"(SELECT COALESCE(SUM(t.amount),0) FROM transactions t WHERE {ful} AND COALESCE(t.currency,'NGN')='NGN') {d}"
    elif sort == "tx_count" and ful:
        order = f"(SELECT COUNT(*) FROM transactions t WHERE {ful}) {d}"
    elif sort == "balance" and _has(c, "wallets", "user_id", "balance"):
        order = f"(SELECT COALESCE(SUM(w.balance),0) FROM wallets w WHERE w.user_id=u.id AND COALESCE(w.currency,'NGN')='NGN') {d}"
    else:
        order = "u.id DESC"
    return f, (" WHERE " + " AND ".join(where)) if where else "", params, order + ", u.id DESC"


# ------------------------------------------------------------------ enrichment (page rows only)
def _enrich(c, rows):
    ids = [r["id"] for r in rows]
    if not ids:
        return rows
    ph = lambda part: ",".join("?" * len(part))
    wallets, tx, spark, chans, vis, links, master, credits, points, topsvc = {}, {}, {}, {}, {}, {}, {}, {}, {}, {}
    now = time.time()

    wc = _cols(c, "wallets")
    if "user_id" in wc and _pick(wc, "balance", "available_balance"):
        bcol = _pick(wc, "balance", "available_balance")
        ccol = "currency" if "currency" in wc else "'NGN'"
        for part in _chunks(ids):
            for r in c.execute(f"SELECT user_id, {ccol} AS cur, {bcol} AS bal FROM wallets WHERE user_id IN ({ph(part)})", part):
                wallets.setdefault(r["user_id"], {})[str(r["cur"] or "NGN")] = _num(r["bal"])

    if _has(c, "transactions", "user_id", "status", "amount", "created_at"):
        tc = _cols(c, "transactions")
        cur = "COALESCE(currency,'NGN')" if "currency" in tc else "'NGN'"
        typ = "tx_type" if "tx_type" in tc else "NULL"
        for part in _chunks(ids):
            for r in c.execute(
                f"SELECT user_id, COUNT(*) AS n, SUM(CASE WHEN status='fulfilled' THEN 1 ELSE 0 END) AS ful, "
                f"SUM(CASE WHEN status='failed' AND created_at >= datetime('now','-30 days') THEN 1 ELSE 0 END) AS fail30, "
                f"SUM(CASE WHEN status IN ('pending','processing','paid') AND created_at >= datetime('now','-2 days') THEN 1 ELSE 0 END) AS pend, "
                f"MIN(CASE WHEN status='fulfilled' THEN created_at END) AS first_ful, MAX(CASE WHEN status='fulfilled' THEN created_at END) AS last_ful, "
                f"MAX(created_at) AS last_any FROM transactions WHERE user_id IN ({ph(part)}) GROUP BY user_id", part):
                tx[r["user_id"]] = dict(r)
            for r in c.execute(f"SELECT user_id, {cur} AS cur, SUM(amount) AS s FROM transactions WHERE status='fulfilled' AND user_id IN ({ph(part)}) "
                               f"GROUP BY user_id, {cur}", part):
                tx.setdefault(r["user_id"], {}).setdefault("spend", {})[str(r["cur"])] = _num(r["s"])
            for r in c.execute(f"SELECT user_id, {typ} AS t, COUNT(*) AS n FROM transactions WHERE status='fulfilled' AND user_id IN ({ph(part)}) "
                               f"GROUP BY user_id, {typ}", part):
                if r["t"]:
                    topsvc.setdefault(r["user_id"], []).append((r["n"], str(r["t"])))
            for r in c.execute(f"SELECT user_id, CAST((julianday('now') - julianday(created_at)) / 7 AS INTEGER) AS wk, COUNT(*) AS n "
                               f"FROM transactions WHERE status='fulfilled' AND created_at >= datetime('now','-84 days') AND user_id IN ({ph(part)}) "
                               f"GROUP BY user_id, wk", part):
                arr = spark.setdefault(r["user_id"], [0] * 12)
                if 0 <= r["wk"] < 12:
                    arr[11 - r["wk"]] = r["n"]
            # Sales channel of each purchase: recorded origin (net365_txdir), else the chat bot named in the payload, else "site" (website, older).
            has_origin = _has(c, "tx_origin", "reference", "origin")
            has_payload = "payload" in tc
            ch_expr = "COALESCE(" + ("o.origin, " if has_origin else "") + ("CASE WHEN json_valid(t.payload) THEN json_extract(t.payload,'$.source') END, " if has_payload else "") + "'site')"
            try:
                for r in c.execute(f"SELECT t.user_id AS user_id, {ch_expr} AS channel, COUNT(*) AS n FROM transactions t "
                                   + ("LEFT JOIN tx_origin o ON o.reference = t.reference " if has_origin else "")
                                   + f"WHERE t.status='fulfilled' AND COALESCE(t.tx_type,'') NOT IN ('wallet_funding','transfer') AND t.user_id IN ({ph(part)}) "
                                   f"GROUP BY t.user_id, channel", part):
                    chans.setdefault(r["user_id"], {})[str(r["channel"])] = r["n"]
            except sqlite3.OperationalError:
                pass

    vc = _cols(c, "visitor_logs")
    if "user_id" in vc and "visited_at" in vc:
        pick = lambda n: n if n in vc else "NULL"
        for part in _chunks(ids):
            for r in c.execute(f"SELECT user_id, {pick('country')} AS country, {pick('city')} AS city, {pick('device_type')} AS device, "
                               f"{pick('os_name')} AS os, {pick('browser')} AS browser, MAX(visited_at) AS seen, COUNT(*) AS visits "
                               f"FROM visitor_logs WHERE user_id IN ({ph(part)}) GROUP BY user_id", part):
                vis[r["user_id"]] = dict(r)

    if _has(c, "whatsapp_links", "user_id", "wa_number"):
        lc = _cols(c, "whatsapp_links")
        lu = "last_used_at" if "last_used_at" in lc else "NULL"
        for part in _chunks(ids):
            for r in c.execute(f"SELECT user_id, wa_number, active, {lu} AS last_used FROM whatsapp_links WHERE user_id IN ({ph(part)})", part):
                links.setdefault(r["user_id"], []).append(dict(r))

    if _has(c, "user_phones", "user_id", "phone_e164"):
        for part in _chunks(ids):
            for r in c.execute(f"SELECT user_id, phone_e164, verified FROM user_phones WHERE user_id IN ({ph(part)})", part):
                master[r["user_id"]] = dict(r)

    try:  # ad credits / points: only tables that clearly hold a per-user balance
        for t in _tables(c):
            tl = t.lower()
            tcols = _cols(c, t)
            if "user_id" not in tcols:
                continue
            if "credit" in tl and not any(x in tl for x in ("ledger", "log", "history", "event")):
                bc = _pick(tcols, "balance", "credits", "credit_balance", "available_credits", "available")
                if bc:
                    for part in _chunks(ids):
                        for r in c.execute(f"SELECT user_id, SUM({bc}) AS s FROM {t} WHERE user_id IN ({ph(part)}) GROUP BY user_id", part):
                            credits[r["user_id"]] = credits.get(r["user_id"], 0) + _num(r["s"])
            if tl in ("points_ledger", "reward_points", "points"):
                pc = _pick(tcols, "points", "delta", "amount")
                if pc:
                    for part in _chunks(ids):
                        for r in c.execute(f"SELECT user_id, SUM({pc}) AS s FROM {t} WHERE user_id IN ({ph(part)}) GROUP BY user_id", part):
                            points[r["user_id"]] = _num(r["s"])
    except Exception:
        log.warning("credits lookup skipped", exc_info=True)

    vip = _vip()
    for r in rows:
        uid = r["id"]
        t = tx.get(uid, {})
        spend = t.get("spend", {})
        spend_ngn = spend.get("NGN", 0.0)
        ful = int(t.get("ful") or 0)
        last_ful, last_any = t.get("last_ful"), t.get("last_any")
        rec = _days_ago(last_ful)
        age = _days_ago(r.get("created_at"))
        v = vis.get(uid, {})
        seen = r.get("last_login") or v.get("seen")
        seen_days = _days_ago(seen)
        status = str(r.get("account_status") or "active")
        restricted = status in ("suspended", "blocked")
        wal = wallets.get(uid, {})
        wal_ngn = wal.get("NGN", 0.0)
        # category
        if restricted:
            seg = "Restricted"
        elif ful == 0:
            seg = "New" if (age is not None and age <= 7) else "Never bought"
        elif rec is not None and rec <= 30:
            seg = "High value" if spend_ngn >= vip else "Active"
        elif rec is not None and rec <= 90:
            seg = "At risk"
        else:
            seg = "Dormant"
        # customer score 0-100 (see README text in the UI: recency 35, frequency 25, value 20, trust 15, presence 5, minus failures)
        sc = 0.0
        if rec is not None:
            sc += 35 * max(0.0, 1 - rec / 120.0)
        sc += 25 * min(ful, 20) / 20.0
        if spend_ngn > 0:
            sc += 20 * min(1.0, math.log10(1 + spend_ngn) / math.log10(1 + vip * 3))
        sc += (5 if r.get("email_verified") else 0) + (7 if r.get("phone_verified") else 0) + (3 if links.get(uid) else 0)
        if seen_days is not None and seen_days <= 30:
            sc += 5
        n_all = int(t.get("n") or 0)
        if n_all:
            sc -= 15 * min(1.0, (int(t.get("fail30") or 0) / max(1, n_all)) * 2)
        if restricted:
            sc -= 20
        sc = int(max(0, min(100, round(sc))))
        # channels
        cc = dict(chans.get(uid, {}))
        lk = [x for x in links.get(uid, []) if x.get("active")]
        tg = any(str(x["wa_number"]).startswith("999") for x in lk)
        wa = any(not str(x["wa_number"]).startswith("999") for x in lk)
        known = {k: v for k, v in cc.items() if k != "site"} or cc
        if known:
            primary = max(known.items(), key=lambda kv: kv[1])[0]
            if primary == "site":
                primary = "web"
        elif tg:
            primary = "telegram"
        elif wa:
            primary = "whatsapp"
        elif v.get("device"):
            primary = "mobile web" if str(v["device"]).lower() in ("mobile", "tablet", "phone") else "web"
        else:
            primary = "unknown"
        # location
        iso = _to_iso2(v.get("country")) or _to_iso2(r.get("country")) or _country_from_phone((master.get(uid) or {}).get("phone_e164") or r.get("phone"))
        place = ", ".join(x for x in (v.get("city"), v.get("country")) if x) or (iso or "")
        flags = []
        if restricted:
            flags.append("restricted")
        if int(t.get("fail30") or 0) >= 3:
            flags.append("failed_payments")
        if ful and not r.get("phone_verified"):
            flags.append("buys_unverified_phone")
        m = master.get(uid)
        if m and r.get("phone") and str(m.get("phone_e164")) != str(r.get("phone")) and re.sub(r"\D", "", str(r["phone"])).lstrip("0") not in str(m.get("phone_e164")):
            flags.append("phone_mismatch")
        if wal_ngn > 0 and rec is not None and rec > 90:
            flags.append("idle_wallet")
        # one-line insight
        if restricted:
            insight = f"Account is {status}."
        elif "failed_payments" in flags:
            insight = f"{t.get('fail30')} failed payments in 30 days: check their gateway or card."
        elif seg == "Dormant" and wal_ngn > 0:
            insight = f"Quiet for {int(rec)} days with ₦{wal_ngn:,.0f} sitting in the wallet: a good moment for a nudge."
        elif seg == "At risk":
            insight = f"Last bought {int(rec)} days ago and slipping away: a reminder or small offer could win them back."
        elif seg == "Never bought":
            insight = "Signed up but has not bought yet." + (" Phone not verified." if not r.get("phone_verified") else " Verified and ready.")
        elif seg == "High value":
            insight = f"Top customer: ₦{spend_ngn:,.0f} spent over {ful} purchases."
        elif seg == "New":
            insight = "Joined this week."
        else:
            insight = ""
        top = sorted(topsvc.get(uid, []), reverse=True)
        r.update({
            "wallets": wal, "wallet_ngn": wal_ngn, "credits": credits.get(uid), "points": points.get(uid),
            "tx_count": n_all, "tx_fulfilled": ful, "tx_failed_30d": int(t.get("fail30") or 0), "tx_pending": int(t.get("pend") or 0),
            "spend": spend, "spend_ngn": spend_ngn, "avg_ticket": round(spend_ngn / ful, 2) if ful else 0,
            "first_tx": t.get("first_ful"), "last_tx": last_ful, "last_attempt": last_any, "days_since_tx": None if rec is None else round(rec, 1),
            "last_seen": seen, "visits": v.get("visits"), "device": v.get("device"), "os": v.get("os"), "browser": v.get("browser"),
            "country_iso": iso, "location": place, "segment": seg, "score": sc, "primary_channel": primary, "channels": cc,
            "telegram": tg, "whatsapp": wa, "spark": spark.get(uid, [0] * 12), "top_service": top[0][1] if top else None,
            "flags": flags, "insight": insight, "master_phone": (m or {}).get("phone_e164"), "master_verified": bool((m or {}).get("verified")) if m else None,
        })
    return rows


def _tables(c):
    k = ("tables",)
    hit = _cache.get(k)
    if hit and time.time() - hit[0] < 300:
        return hit[1]
    try:
        t = [r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
    except Exception:
        t = []
    _cache[k] = (time.time(), t)
    return t


def _select_users(c, f, where, params, order, limit, offset):
    uc = f["uc"]
    want = ["id", "email", "full_name", "phone", "phone_verified", "email_verified", "account_status", "status_reason", "created_at", "country"]
    last_login = _pick(uc, "last_login_at", "last_login", "last_seen_at")
    sel = ", ".join(f"u.{x} AS {x}" if x in uc else f"NULL AS {x}" for x in want)
    sel += f", u.{last_login} AS last_login" if last_login else ", NULL AS last_login"
    sql = f"SELECT {sel} FROM users u{where} ORDER BY {order} LIMIT ? OFFSET ?"
    return [dict(r) for r in c.execute(sql, list(params) + [limit, offset]).fetchall()]


def _capped_count(c, where, params):
    cap = _cap()
    n = c.execute(f"SELECT COUNT(*) FROM (SELECT 1 FROM users u{where} LIMIT ?)", list(params) + [cap + 1]).fetchone()[0]
    return min(n, cap), n > cap


# ------------------------------------------------------------------ routes
def init_userdir(app, db, admin_required):
    _d["db"] = db

    @app.route("/api/admin/userdir", methods=["GET"])
    @admin_required
    def userdir_list():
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
            f, where, params, order = _build(a, c)
            total, capped = _capped_count(c, where, params)
            rows = _select_users(c, f, where, params, order, size, (page - 1) * size)
            rows = _enrich(c, rows)
        except sqlite3.OperationalError as e:
            log.warning("userdir list failed: %s", e)
            return jsonify({"success": False, "error": "The search could not run on this database: " + str(e)}), 500
        finally:
            c.close()
        return jsonify({"success": True, "users": rows, "page": page, "size": size, "total": total, "total_capped": capped,
                        "pages": max(1, math.ceil(total / size)), "ms": int((time.time() - t0) * 1000), "vip_ngn": _vip()})

    @app.route("/api/admin/userdir/summary", methods=["GET"])
    @admin_required
    def userdir_summary():
        if request.args.get("fresh") != "1":
            hit = _cache.get(("summary",))
            if hit and time.time() - hit[0] < 60:
                return jsonify(hit[1])
        t0 = time.time()
        c = _conn()
        out = {"success": True, "segments": {}}
        try:
            try:
                c.execute("PRAGMA query_only = ON")
            except Exception:
                pass
            base = {"include_deleted": "0"}
            f, where, params, _o = _build(base, c)
            out["total"], out["total_capped"] = _capped_count(c, where, params)
            for k in ("active", "suspended", "blocked"):
                w2 = (where + " AND " if where else " WHERE ") + f"{f['status']} = '{k}'"
                out.setdefault("status", {})[k] = _capped_count(c, w2, params)[0]
            for seg in SEGMENTS:
                cl = _segment_clause(seg, c)
                w2 = (where + " AND " if where else " WHERE ") + "(" + cl[0] + ")"
                try:
                    out["segments"][seg] = _capped_count(c, w2, list(params) + list(cl[1]))[0]
                except Exception:
                    out["segments"][seg] = None
            if _has(c, "wallets", "balance"):
                out["wallet_total_ngn"] = _num(c.execute("SELECT COALESCE(SUM(balance),0) FROM wallets WHERE COALESCE(currency,'NGN')='NGN' AND balance>0").fetchone()[0])
            if _has(c, "visitor_logs", "user_id", "country"):
                out["countries"] = [{"country": r[0], "users": r[1]} for r in c.execute(
                    "SELECT UPPER(country), COUNT(DISTINCT user_id) n FROM visitor_logs WHERE user_id IS NOT NULL AND country IS NOT NULL AND country != '' "
                    "GROUP BY UPPER(country) ORDER BY n DESC LIMIT 8").fetchall()]
            if _has(c, "whatsapp_links", "user_id", "wa_number"):
                out["on_telegram"] = out["segments"].get("telegram")
                out["on_whatsapp"] = out["segments"].get("whatsapp")
            days = []
            for i in range(13, -1, -1):
                n = c.execute("SELECT COUNT(*) FROM users WHERE date(created_at) = date('now', ?)", (f"-{i} days",)).fetchone()[0]
                days.append(n)
            out["signups_14d"] = days
        except sqlite3.OperationalError as e:
            log.warning("userdir summary: %s", e)
            out["error"] = str(e)
        finally:
            c.close()
        out["ms"] = int((time.time() - t0) * 1000)
        _cache[("summary",)] = (time.time(), out)
        return jsonify(out)

    @app.route("/api/admin/userdir/<int:uid>", methods=["GET"])
    @admin_required
    def userdir_one(uid):
        c = _conn()
        try:
            try:
                c.execute("PRAGMA query_only = ON")
            except Exception:
                pass
            f = _field_exprs(c)
            rows = _select_users(c, f, " WHERE u.id = ?", [uid], "u.id", 1, 0)
            if not rows:
                return jsonify({"success": False, "error": "User not found"}), 404
            rows = _enrich(c, rows)
            u = rows[0]
            extra = {}
            if _has(c, "transactions", "user_id", "created_at"):
                tc = _cols(c, "transactions")
                want = [x for x in ("reference", "status", "amount", "currency", "tx_type", "created_at", "provider", "payload") if x in tc]
                txs = [dict(r) for r in c.execute(f"SELECT {', '.join(want)} FROM transactions WHERE user_id = ? ORDER BY created_at DESC LIMIT 15", (uid,))]
                try:
                    import net365_txdesc as T
                    txs = [T.enrich(x) for x in txs]
                except Exception:
                    pass
                for x in txs:
                    x.pop("payload", None)
                extra["transactions"] = txs
                extra["by_service"] = [{"service": str(r[0] or "other"), "n": r[1], "amount": _num(r[2])} for r in c.execute(
                    "SELECT " + ("tx_type" if "tx_type" in tc else "NULL") + ", COUNT(*), SUM(amount) FROM transactions WHERE user_id=? AND status='fulfilled' "
                    "GROUP BY 1 ORDER BY 2 DESC LIMIT 8", (uid,)).fetchall()]
                extra["monthly"] = [{"month": r[0], "n": r[1], "amount": _num(r[2])} for r in c.execute(
                    "SELECT strftime('%Y-%m', created_at), COUNT(*), SUM(amount) FROM transactions WHERE user_id=? AND status='fulfilled' "
                    "AND created_at >= datetime('now','-6 months') GROUP BY 1 ORDER BY 1", (uid,)).fetchall()]
            if _has(c, "user_events", "user_id", "event_type"):
                extra["events"] = [dict(r) for r in c.execute("SELECT event_type, status, details, created_at FROM user_events WHERE user_id=? ORDER BY id DESC LIMIT 20", (uid,))]
            vc = _cols(c, "visitor_logs")
            if "user_id" in vc:
                want = [x for x in ("country", "city", "device_type", "os_name", "browser", "ip_address", "visited_at") if x in vc]
                extra["visits"] = [dict(r) for r in c.execute(f"SELECT {', '.join(want)} FROM visitor_logs WHERE user_id=? ORDER BY visited_at DESC LIMIT 8", (uid,))]
                for v in extra["visits"]:
                    ip = str(v.get("ip_address") or "")
                    v["ip_address"] = ip[:ip.rfind(".")] + ".x" if ip.count(".") == 3 else ("(hidden)" if ip else "")
            if _has(c, "wallet_transactions", "user_id"):
                wc = _cols(c, "wallet_transactions")
                want = [x for x in ("reference", "type", "tx_type", "amount", "currency", "description", "created_at") if x in wc]
                extra["wallet_ledger"] = [dict(r) for r in c.execute(f"SELECT {', '.join(want)} FROM wallet_transactions WHERE user_id=? ORDER BY id DESC LIMIT 10", (uid,))]
            if _has(c, "whatsapp_links", "user_id", "wa_number"):
                extra["chats"] = [{"channel": "telegram" if str(r["wa_number"]).startswith("999") else "whatsapp", "active": bool(r["active"]),
                                   "last_used": r["last_used_at"] if "last_used_at" in r.keys() else None,
                                   "id": ("…" + str(r["wa_number"])[-4:])} for r in c.execute("SELECT * FROM whatsapp_links WHERE user_id=?", (uid,))]
            return jsonify({"success": True, "user": u, **extra})
        finally:
            c.close()

    @app.route("/api/admin/userdir/export", methods=["GET"])
    @admin_required
    def userdir_export():
        a = request.args
        mask = a.get("mask") in ("1", "true")
        limit = min(_int(a.get("limit"), 1, 10_000_000, 100000), _int(os.getenv("USERDIR_EXPORT_MAX"), 1000, 10_000_000, 200000))
        ids = [int(x) for x in (a.get("ids") or "").split(",") if x.strip().isdigit()][:5000]
        c0 = _conn()
        try:
            f, where, params, order = _build(a, c0)
            if ids:
                where = (where + " AND " if where else " WHERE ") + "u.id IN (" + ",".join("?" * len(ids)) + ")"
                params = list(params) + ids
        finally:
            c0.close()
        cols = ["id", "name", "email", "phone", "status", "segment", "score", "email_verified", "phone_verified", "wallet_ngn", "credits", "points",
                "tx_fulfilled", "spend_ngn", "avg_ticket", "first_purchase", "last_purchase", "last_seen", "days_since_purchase", "top_service",
                "primary_channel", "telegram", "whatsapp", "location", "joined"]

        def m_email(e):
            e = str(e or "")
            return (e[:1] + "***" + e[e.find("@"):]) if (mask and "@" in e) else e

        def m_phone(p):
            p = str(p or "")
            return ("***" + p[-4:]) if (mask and len(p) > 4) else p

        client_ip = request.remote_addr
        def gen():
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(cols)
            yield buf.getvalue()
            sent, off = 0, 0
            while sent < limit:
                c = _conn()
                try:
                    c.execute("PRAGMA query_only = ON")
                    rows = _select_users(c, f, where, params, order, min(500, limit - sent), off)
                    rows = _enrich(c, rows)
                finally:
                    c.close()
                if not rows:
                    break
                buf = io.StringIO()
                w = csv.writer(buf)
                for r in rows:
                    w.writerow([r["id"], r.get("full_name") or "", m_email(r.get("email")), m_phone(r.get("phone")), r.get("account_status"),
                                r.get("segment"), r.get("score"), int(bool(r.get("email_verified"))), int(bool(r.get("phone_verified"))),
                                r.get("wallet_ngn"), r.get("credits") if r.get("credits") is not None else "", r.get("points") if r.get("points") is not None else "",
                                r.get("tx_fulfilled"), r.get("spend_ngn"), r.get("avg_ticket"), r.get("first_tx") or "", r.get("last_tx") or "",
                                r.get("last_seen") or "", r.get("days_since_tx") if r.get("days_since_tx") is not None else "", r.get("top_service") or "",
                                r.get("primary_channel"), int(bool(r.get("telegram"))), int(bool(r.get("whatsapp"))), r.get("location") or "", r.get("created_at") or ""])
                yield buf.getvalue()
                sent += len(rows)
                off += len(rows)
            try:
                c = _d["db"].get_db_connection()
                c.execute("CREATE TABLE IF NOT EXISTS userdir_export_log (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT DEFAULT CURRENT_TIMESTAMP, rows INTEGER, masked INTEGER, filters TEXT, ip TEXT)")
                c.execute("INSERT INTO userdir_export_log (rows, masked, filters, ip) VALUES (?,?,?,?)",
                          (sent, 1 if mask else 0, json.dumps({k: v for k, v in a.items() if k not in ("limit",)})[:500], client_ip))
                c.commit()
                c.close()
            except Exception:
                log.warning("export log failed", exc_info=True)
        fname = "net365-users-" + datetime.now(timezone.utc).strftime("%Y%m%d-%H%M") + ("-masked" if mask else "") + ".csv"
        return Response(gen(), mimetype="text/csv", headers={"Content-Disposition": f'attachment; filename="{fname}"', "Cache-Control": "no-store"})

    @app.route("/api/admin/userdir/phone-conflicts", methods=["GET"])
    @admin_required
    def userdir_phone_conflicts():
        c = _conn()
        try:
            if not _has(c, "user_phones", "user_id", "phone_e164"):
                return jsonify({"success": True, "conflicts": []})
            rows = [dict(r) for r in c.execute(
                "SELECT up.user_id AS master_user, up.phone_e164 AS phone, up.verified AS master_verified, a.email AS master_email, a.full_name AS master_name, "
                "u2.id AS holder_user, u2.email AS holder_email, u2.full_name AS holder_name, COALESCE(u2.phone_verified,0) AS holder_verified "
                "FROM user_phones up JOIN users u2 ON u2.phone = up.phone_e164 AND u2.id <> up.user_id LEFT JOIN users a ON a.id = up.user_id LIMIT 200")]
            return jsonify({"success": True, "conflicts": rows})
        finally:
            c.close()

    @app.route("/api/admin/userdir/phone-fix", methods=["POST"])
    @admin_required
    def userdir_phone_fix():
        """Clear the number on the account that is blocking the owner, then copy the owner's master number across."""
        d = request.get_json(silent=True) or {}
        try:
            holder, owner = int(d.get("holder_user")), int(d.get("master_user"))
        except Exception:
            return jsonify({"success": False, "error": "holder_user and master_user are required"}), 400
        c = _d["db"].get_db_connection()
        try:
            cols = _cols(c, "users")
            sets = "phone = NULL" + (", phone_verified = 0" if "phone_verified" in cols else "")
            c.execute(f"UPDATE users SET {sets} WHERE id = ?", (holder,))
            c.commit()
            try:
                c.execute("INSERT INTO user_events (user_id, event_type, status, details) VALUES (?,?,?,?)",
                          (holder, "admin_phone_conflict_fix", "success", f"Number cleared on this account so it could move to account {owner}"))
                c.commit()
            except Exception:
                pass
        finally:
            c.close()
        synced = False
        try:
            import net365_phone_unify as P
            synced = P.pull_master_to_users(owner) == "pulled"
        except Exception:
            log.warning("pull after phone-fix failed", exc_info=True)
        _cache.clear()
        return jsonify({"success": True, "synced": synced})

    def _indexes():
        """Plain read-speed indexes (they change no data). Skipped silently if a table or column is missing."""
        try:
            c = _d["db"].get_db_connection()
            wanted = [("transactions", "user_id, status, created_at"), ("transactions", "reference"), ("visitor_logs", "user_id, visited_at"),
                      ("wallets", "user_id"), ("users", "created_at"), ("users", "email"), ("whatsapp_links", "user_id")]
            for tbl, cols in wanted:
                have = _cols(c, tbl)
                if have and all(x.strip() in have for x in cols.split(",")):
                    c.execute(f"CREATE INDEX IF NOT EXISTS ud_ix_{tbl}_{cols.replace(', ', '_')} ON {tbl} ({cols})")
            c.commit()
            c.close()
        except Exception:
            log.warning("userdir index setup skipped", exc_info=True)
    import threading
    threading.Thread(target=_indexes, daemon=True, name="userdir-indexes").start()

    log.info("Users directory ready (/api/admin/userdir)")
    return True
