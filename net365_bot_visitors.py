"""Bot visitor tracking for Telegram and WhatsApp (tables: bot_visitors, bot_visitor_events).

The Node bot posts batches to /api/whatsapp/visitors/track (X-Bot-Secret). The admin portal reads
/api/admin/bot-visitors* (X-Admin-Secret). No message text, PINs or card data are stored.
All times are UTC.
"""
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from statistics import median

from flask import jsonify, request

logger = logging.getLogger(__name__)

PLATFORMS = ("telegram", "whatsapp")
PAYMENT_EVENTS = ("payment_initiated", "payment_completed")
# Recorded on the visitor but not counted as something the person did.
SYSTEM_EVENTS = ("payment_completed",)
FMT = "%Y-%m-%d %H:%M:%S"
WAT = timedelta(hours=1)  # Nigerian time, used for days and hours in reports
SERVICES = ("airtime", "data", "electricity", "cable_tv", "bills", "airtime_abroad", "gift_cards")
MIN_SAMPLE = 10  # below this a percentage is not worth drawing a conclusion from

SCHEMA = (
    """CREATE TABLE IF NOT EXISTS bot_visitors (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        platform TEXT NOT NULL,
        platform_user_id TEXT NOT NULL,
        phone_number TEXT, username TEXT, first_name TEXT, last_name TEXT, language TEXT,
        first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
        total_interactions INTEGER NOT NULL DEFAULT 0,
        last_activity TEXT, referral_source TEXT,
        created_at TEXT NOT NULL,
        UNIQUE (platform, platform_user_id))""",
    """CREATE TABLE IF NOT EXISTS bot_visitor_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        visitor_id INTEGER NOT NULL,
        event_id TEXT UNIQUE,
        event TEXT NOT NULL,
        created_at TEXT NOT NULL)""",
    "CREATE INDEX IF NOT EXISTS idx_bve_visitor ON bot_visitor_events(visitor_id, event, created_at)",
    "CREATE INDEX IF NOT EXISTS idx_bve_created ON bot_visitor_events(created_at)",
    "CREATE INDEX IF NOT EXISTS idx_bv_last_seen ON bot_visitors(last_seen)",
)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _clean(value, size=100):
    if value is None:
        return None
    text = re.sub(r"[\x00-\x1f\x7f]", " ", str(value)).strip()
    return text[:size] or None


def _when(value):
    """Time sent by the bot (epoch milliseconds); falls back to now if missing or implausible."""
    now = _now()
    try:
        t = datetime.fromtimestamp(float(value) / 1000, timezone.utc).replace(tzinfo=None)
    except (TypeError, ValueError, OverflowError, OSError):
        return now.strftime(FMT)
    if t > now + timedelta(minutes=5) or t < now - timedelta(days=2):
        t = now
    return t.strftime(FMT)


def _record(conn, item):
    """Store one event. Returns False if it was invalid or already recorded."""
    if not isinstance(item, dict):
        return False
    platform = item.get("platform")
    uid = str(item.get("user_id") or "")
    event = _clean(item.get("event"), 40)
    if platform not in PLATFORMS or not re.fullmatch(r"\d{1,20}", uid) or not event:
        return False
    event_id = _clean(item.get("event_id"), 150)
    if event_id and conn.execute("SELECT 1 FROM bot_visitor_events WHERE event_id = ?", (event_id,)).fetchone():
        return False

    at = _when(item.get("at"))
    phone = re.sub(r"\D", "", str(item.get("phone") or ""))[:15] or None
    if platform == "whatsapp":
        phone = phone or uid
    profile = [phone] + [_clean(item.get(k)) for k in ("username", "first_name", "last_name", "language")]
    referral = _clean(item.get("referral"), 120)

    conn.execute(
        """INSERT OR IGNORE INTO bot_visitors
           (platform, platform_user_id, first_seen, last_seen, created_at) VALUES (?,?,?,?,?)""",
        (platform, uid, at, at, _now().strftime(FMT)),
    )
    vid = conn.execute(
        "SELECT id FROM bot_visitors WHERE platform = ? AND platform_user_id = ?", (platform, uid)
    ).fetchone()[0]
    # COALESCE keeps what we already know when an update carries no value; the first referral wins.
    conn.execute(
        """UPDATE bot_visitors SET
             phone_number = COALESCE(?, phone_number), username = COALESCE(?, username),
             first_name = COALESCE(?, first_name), last_name = COALESCE(?, last_name),
             language = COALESCE(?, language), referral_source = COALESCE(referral_source, ?)
           WHERE id = ?""",
        (*profile, referral, vid),
    )
    if event not in SYSTEM_EVENTS:
        conn.execute(
            """UPDATE bot_visitors SET total_interactions = total_interactions + 1,
                 first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?),
                 last_activity = CASE WHEN ? >= last_seen THEN ? ELSE last_activity END
               WHERE id = ?""",
            (at, at, at, event, vid),
        )
    conn.execute(
        "INSERT INTO bot_visitor_events (visitor_id, event_id, event, created_at) VALUES (?,?,?,?)",
        (vid, event_id, event, at),
    )
    return True


def _pct(part, whole):
    return round(100 * part / whole, 1) if whole else None


def _report(visitors, events, days, now):
    """visitors: rows from base_sql(). events: (visitor_id, event, created_at) for the last 2 x days."""
    start = (now - timedelta(days=days)).strftime(FMT)
    before = (now - timedelta(days=2 * days)).strftime(FMT)
    by_id = {v["id"]: v for v in visitors}
    current, previous = {}, {}
    for e in events:
        if e["visitor_id"] in by_id:
            (current if e["created_at"] >= start else previous).setdefault(e["visitor_id"], []).append(e)

    def totals(group, low, high):
        flat = [e for items in group.values() for e in items]
        return {
            "new": sum(low <= v["first_seen"] < high for v in visitors),
            "active": sum(any(e["event"] not in SYSTEM_EVENTS for e in items) for items in group.values()),
            "interactions": sum(e["event"] not in SYSTEM_EVENTS for e in flat),
            "payments": sum(e["event"] == "payment_completed" for e in flat),
        }

    # A comparison is only fair if tracking was already running for the whole earlier period.
    comparable = bool(visitors) and min(v["first_seen"] for v in visitors) <= before
    cohort = [v for v in visitors if v["first_seen"] >= start]

    def journey(v):
        """How far a new visitor got. Each step requires the one before it."""
        names = [e["event"] for e in sorted(current.get(v["id"], []), key=lambda e: e["created_at"])]
        started = "payment_initiated" in names
        paid = started and "payment_completed" in names[names.index("payment_initiated"):]
        explored = started or any(n in SERVICES for n in names)
        return explored, started, paid

    def returned(v):
        stamps = [e["created_at"] for e in current.get(v["id"], []) if e["event"] not in SYSTEM_EVENTS]
        return len({(datetime.strptime(s, FMT) + WAT).date() for s in stamps}) > 1

    def summary(group):
        steps = [journey(v) for v in group]
        return {
            "visitors": len(group),
            "explored": sum(s[0] for s in steps),
            "started_payment": sum(s[1] for s in steps),
            "paid": sum(s[2] for s in steps),
            "returned": sum(returned(v) for v in group),
            "registered": sum(v["registered_user_id"] is not None for v in group),
        }

    overall = summary(cohort)
    channels = {p: summary([v for v in cohort if v["platform"] == p]) for p in PLATFORMS}

    first_day = (now + WAT).date() - timedelta(days=days - 1)
    daily = {(first_day + timedelta(days=i)).isoformat(): {"telegram": 0, "whatsapp": 0} for i in range(days)}
    for v in cohort:
        day = (datetime.strptime(v["first_seen"], FMT) + WAT).date().isoformat()
        if day in daily:
            daily[day][v["platform"]] += 1

    hours = [0] * 24
    services = {}
    for vid, items in current.items():
        for e in items:
            if e["event"] not in SYSTEM_EVENTS:
                hours[(datetime.strptime(e["created_at"], FMT) + WAT).hour] += 1
            if e["event"] in SERVICES:
                s = services.setdefault(e["event"], {"requests": 0, "people": set()})
                s["requests"] += 1
                s["people"].add(vid)
    paid_ids = {vid for vid, items in current.items() if any(e["event"] == "payment_completed" for e in items)}
    service_rows = sorted(
        ({"service": k, "requests": s["requests"], "people": len(s["people"]), "paid_people": len(s["people"] & paid_ids)}
         for k, s in services.items()),
        key=lambda r: (-r["people"], -r["requests"]),
    )

    sources = {}
    for v in cohort:
        sources.setdefault(v["referral_source"] or "Direct / unknown", []).append(v)
    source_rows = sorted(
        ({"source": k, **summary(g)} for k, g in sources.items()), key=lambda r: -r["visitors"]
    )[:10]

    unfinished = sum(bool(v["unfinished_payment"]) for v in visitors)
    findings = []

    def say(title, detail, segment=None):
        findings.append({"title": title, "detail": detail, "segment": segment})

    if unfinished:
        say(f"{unfinished} {'person has' if unfinished == 1 else 'people have'} an unfinished payment",
            "They were sent a payment step and no confirmation has been recorded since. "
            "Check that they were not charged before contacting anyone who has agreed to hear from you.", "unfinished")
    if overall["visitors"] >= MIN_SAMPLE:
        labels = ("never asked about a service", "looked at a service but did not start paying",
                  "started paying but did not finish")
        counts = (overall["visitors"], overall["explored"], overall["started_payment"], overall["paid"])
        losses = [counts[i] - counts[i + 1] for i in range(3)]
        worst = losses.index(max(losses))
        if losses[worst]:
            say(f"Biggest drop: {losses[worst]} of {counts[0]} new visitors {labels[worst]}",
                ("Make the main services easier to pick from the first reply.",
                 "Look at price, fees and the number of steps before the payment link.",
                 "Check payment gateway failures and whether the confirmation reaches the chat.")[worst])
    else:
        say("Not enough data yet for firm conclusions",
            f"{overall['visitors']} new visitors in this period. Funnel and channel findings appear from {MIN_SAMPLE}.")
    tg, wa = channels["telegram"], channels["whatsapp"]
    if min(tg["visitors"], wa["visitors"]) >= MIN_SAMPLE:
        a, b = _pct(tg["paid"], tg["visitors"]), _pct(wa["paid"], wa["visitors"])
        if abs(a - b) >= 5:
            best = "Telegram" if a > b else "WhatsApp"
            say(f"{best} converts better", f"New visitors who paid: Telegram {a}%, WhatsApp {b}%.")
    popular = [r for r in service_rows if r["people"] >= MIN_SAMPLE]
    if popular:
        top = popular[0]
        say(f"Most wanted service: {top['service'].replace('_', ' ')}",
            f"{top['people']} people asked; {_pct(top['paid_people'], top['people'])}% of them made a payment in the period.")
    if sum(hours) >= 50:
        peak = max(range(24), key=lambda h: sum(hours[(h + i) % 24] for i in range(3)))
        say(f"Busiest time: {peak:02d}:00 to {(peak + 3) % 24:02d}:00 (Nigerian time)",
            "A good window for support cover, and a poor one for maintenance.")
    if overall["visitors"] >= MIN_SAMPLE:
        say(f"{_pct(overall['returned'], overall['visitors'])}% of new visitors came back on another day",
            f"{_pct(overall['registered'], overall['visitors'])}% have a linked Net365 account.", "unregistered")

    return {
        "days": days,
        "totals": totals(current, start, "9999"),
        "previous": totals(previous, before, start) if comparable else None,
        "funnel": overall,
        "channels": channels,
        "daily": [{"date": d, **c} for d, c in daily.items()],
        "hours": hours,
        "services": service_rows,
        "sources": source_rows,
        "findings": findings,
    }


def _money(visitors, active_ids, days, tz):
    """Revenue and contribution for bot sales, using the profit page's own definitions (net365_profit.py).
    Read-only. A sale is matched to a visitor through the chat's linked or guest account."""
    import net365_profit as PF

    conn = PF._conn()
    try:
        now = _now()
        history = max(days * 2, 70)  # same load window as the profit page, so wallet cost shares agree
        rows = PF._load(conn, now - timedelta(days=history + 1), tz)
        links = []
        if conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'whatsapp_links'").fetchone():
            links = [tuple(r) for r in conn.execute("SELECT wa_number, user_id FROM whatsapp_links WHERE active = 1")]
    finally:
        conn.close()
    assumptions = PF.assumptions()
    PF._econ(rows, assumptions)
    today = (now + timedelta(minutes=tz)).replace(hour=0, minute=0, second=0, microsecond=0)
    since = (today - timedelta(days=days - 1)).strftime("%Y-%m-%d")
    chat = [r for r in rows if r["ch"] in PLATFORMS]
    current = [r for r in chat if r["day"] >= since]

    by_chat = {(v["platform"], v["platform_user_id"]): v for v in visitors}
    owner = {}  # (platform, account id) -> visitor
    for number, user_id in links:
        number = str(number)
        platform, uid = ("telegram", number[3:]) if number.startswith("999") else ("whatsapp", number)
        if (platform, uid) in by_chat:
            owner[(platform, user_id)] = by_chat[(platform, uid)]

    def is_sale(r):
        return r["st"] == "fulfilled" and r["svc"] not in PF.NON_SALES and not r.get("bundle")

    def total(group):
        a = PF._agg(group, lambda r: "all").get("all") or {}
        return {k: a.get(k, 0) for k in ("sales", "revenue", "contribution", "fee")}

    channels = {}
    for p in PLATFORMS:
        rs = [r for r in current if r["ch"] == p]
        matched = [r for r in rs if (p, r["u"]) in owner]
        active = {v["id"] for v in visitors if v["platform"] == p and v["id"] in active_ids}
        buyers = {owner[(p, r["u"])]["id"] for r in matched if is_sale(r)}
        pending = [r for r in rs if r["st"] == "pending" and r["svc"] not in PF.NON_SALES
                   and r["ts"] < now - timedelta(hours=1)]
        undelivered = [r for r in rs if r["st"] == "fulfillment_failed"]
        m = total(matched)
        channels[p] = {
            **total(rs), "matched_sales": m["sales"], "active_visitors": len(active), "buyers": len(buyers),
            "revenue_per_visitor": round(m["revenue"] / len(active), 2) if active else None,
            "contribution_per_visitor": round(m["contribution"] / len(active), 2) if active else None,
            "pending_count": len(pending), "pending_value": round(sum(r["amt"] for r in pending), 2),
            "undelivered_count": len(undelivered), "undelivered_value": round(sum(r["amt"] for r in undelivered), 2),
        }

    per_visitor, per_source = {}, {}
    for r in current:
        v = owner.get((r["ch"], r["u"]))
        if v:
            per_visitor.setdefault(v["id"], (v, []))[1].append(r)
            per_source.setdefault(v["referral_source"] or "Direct / unknown", []).append(r)
    top = []
    for v, rs in per_visitor.values():
        t = total(rs)
        if t["sales"]:
            name = " ".join(x for x in (v["first_name"], v["last_name"]) if x) or v["username"] or "Unknown"
            top.append({"name": name, "platform": v["platform"], **t})
    top.sort(key=lambda x: (-x["contribution"], -x["revenue"]))
    sources = []
    for name, rs in per_source.items():
        t = total(rs)
        buyers = {owner[(r["ch"], r["u"])]["id"] for r in rs if is_sale(r)}
        if t["sales"]:
            sources.append({"source": name, "buyers": len(buyers), **t})
    sources.sort(key=lambda x: -x["contribution"])

    # Time to first purchase: visitors first seen in the period.
    start = now - timedelta(days=days)
    first_buy = {}
    for r in chat:
        v = owner.get((r["ch"], r["u"]))
        if v and is_sale(r):
            first_buy[v["id"]] = min(r["ts"], first_buy.get(v["id"], r["ts"]))
    waits = []
    for v in visitors:
        first = datetime.strptime(v["first_seen"], FMT)
        if first < start:
            continue
        bought = first_buy.get(v["id"])
        if bought and bought >= first:
            waits.append((bought - first).total_seconds() / 3600)

    return {
        "channels": channels, "sources": sources[:10], "top": top[:10],
        "hours_to_first_purchase": round(median(waits), 1) if waits else None, "first_purchase_sample": len(waits),
        "assumptions_customised": bool(assumptions.get("customised")),
    }


def init_bot_visitors(app, get_conn, admin_required, bot_secret=None):
    secret_of = bot_secret or (lambda: os.getenv("WHATSAPP_BOT_SECRET", ""))
    retention = int(os.getenv("BOT_VISITOR_EVENT_RETENTION_DAYS", "180") or 180)
    state = {"pruned": None}

    def query(sql, args=()):
        conn = get_conn()
        try:
            cur = conn.execute(sql, args)
            names = [d[0] for d in cur.description]
            return [dict(zip(names, row)) for row in cur.fetchall()]
        finally:
            conn.close()

    conn = get_conn()
    try:
        for statement in SCHEMA:
            conn.execute(statement)
        conn.commit()
    finally:
        conn.close()

    def registered_sql():
        """Linked Net365 account for a visitor. Telegram chats are stored as '999' + id in whatsapp_links."""
        if not query("SELECT 1 AS x FROM sqlite_master WHERE type='table' AND name='whatsapp_links'"):
            return "NULL"
        return """(SELECT l.user_id FROM whatsapp_links l
                   WHERE l.wa_number = CASE v.platform WHEN 'telegram' THEN '999' || v.platform_user_id
                                                       ELSE v.platform_user_id END
                     AND l.active = 1 AND COALESCE(l.is_guest, 0) = 0 LIMIT 1)"""

    def base_sql():
        return f"""SELECT v.*, {registered_sql()} AS registered_user_id,
            EXISTS (SELECT 1 FROM bot_visitor_events e WHERE e.visitor_id = v.id
                    AND e.event = 'payment_completed') AS has_paid,
            EXISTS (SELECT 1 FROM bot_visitor_events e WHERE e.visitor_id = v.id AND e.event = 'payment_initiated'
                    AND NOT EXISTS (SELECT 1 FROM bot_visitor_events c WHERE c.visitor_id = v.id
                        AND c.event = 'payment_completed' AND c.created_at >= e.created_at)) AS unfinished_payment
            FROM bot_visitors v"""

    def track():
        expected = secret_of() or ""
        given = request.headers.get("X-Bot-Secret", "")
        if not expected or not secrets.compare_digest(given.encode(), expected.encode()):
            return jsonify({"success": False, "error": "Forbidden"}), 403
        body = request.get_json(silent=True)
        events = body.get("events") if isinstance(body, dict) else None
        if not isinstance(events, list) or len(events) > 100:
            return jsonify({"success": False, "error": "events must be a list of up to 100 items"}), 400
        conn = get_conn()
        try:
            conn.execute("BEGIN IMMEDIATE")
            saved = sum(_record(conn, item) for item in events)
            today = _now().date()
            if retention > 0 and state["pruned"] != today:
                cutoff = (_now() - timedelta(days=retention)).strftime(FMT)
                conn.execute("DELETE FROM bot_visitor_events WHERE created_at < ?", (cutoff,))
                state["pruned"] = today
            conn.commit()
        except Exception:
            conn.rollback()
            logger.exception("bot visitor tracking failed")
            return jsonify({"success": False, "error": "Could not save"}), 500
        finally:
            conn.close()
        return jsonify({"success": True, "saved": saved})

    @admin_required
    def listing():
        a = request.args
        limit = max(1, min(a.get("limit", 50, type=int), 500))
        offset = max(0, a.get("offset", 0, type=int))
        where, args = [], []
        if a.get("platform") in PLATFORMS:
            where.append("platform = ?")
            args.append(a["platform"])
        q = (a.get("q") or "").strip().lstrip("@+")[:60]
        if q:
            like = "%" + q.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"
            fields = ("username", "first_name || ' ' || COALESCE(last_name, '')", "phone_number", "platform_user_id")
            where.append("(" + " OR ".join(f"{f} LIKE ? ESCAPE '\\'" for f in fields) + ")")
            args += [like] * len(fields)
        if a.get("start_date"):
            where.append("last_seen >= ?")
            args.append(a["start_date"][:10])
        if a.get("end_date"):
            where.append("first_seen <= ?")
            args.append(a["end_date"][:10] + " 23:59:59")
        segment = {"unregistered": "registered_user_id IS NULL", "registered": "registered_user_id IS NOT NULL",
                   "unfinished": "unfinished_payment = 1", "paid": "has_paid = 1"}.get(a.get("segment"))
        if segment:
            where.append(segment)
        clause = (" WHERE " + " AND ".join(where)) if where else ""
        inner = f"SELECT * FROM ({base_sql()}){clause}"
        total = query(f"SELECT COUNT(*) AS n FROM ({inner})", args)[0]["n"]
        rows = query(inner + " ORDER BY last_seen DESC, id DESC LIMIT ? OFFSET ?", args + [limit, offset])
        return jsonify({"success": True, "visitors": rows, "total": total})

    @admin_required
    def stats():
        # "Today" follows Nigerian time (UTC+1).
        local = _now() + timedelta(hours=1)
        day_start = (local.replace(hour=0, minute=0, second=0, microsecond=0) - timedelta(hours=1)).strftime(FMT)
        week_ago = (_now() - timedelta(days=7)).strftime(FMT)
        row = query(
            f"""SELECT COUNT(*) AS total,
                  SUM(platform = 'telegram') AS telegram, SUM(platform = 'whatsapp') AS whatsapp,
                  SUM(first_seen >= ?) AS new_today, SUM(last_seen >= ?) AS active_7d,
                  SUM(total_interactions > 1) AS returning_visitors,
                  SUM(registered_user_id IS NOT NULL) AS registered,
                  SUM(has_paid) AS paid, SUM(unfinished_payment) AS unfinished
                FROM ({base_sql()})""",
            (day_start, week_ago),
        )[0]
        return jsonify({"success": True, "stats": {k: v or 0 for k, v in row.items()}})

    @admin_required
    def insights():
        days = max(1, min(request.args.get("days", 30, type=int), 90))
        now = _now()
        visitors = query(base_sql())
        rows = query("SELECT visitor_id, event, created_at FROM bot_visitor_events WHERE created_at >= ?",
                     ((now - timedelta(days=2 * days)).strftime(FMT),))
        report = _report(visitors, rows, days, now)
        # History older than the retention window has been pruned, so it cannot be compared.
        if retention > 0 and 2 * days > retention:
            report["previous"] = None
        return jsonify({"success": True, **report})

    @admin_required
    def money():
        days = max(7, min(90, request.args.get("days", 30, type=int)))
        tz = max(-840, min(840, request.args.get("tz", 60, type=int)))
        visitors = query(base_sql())
        active = {r["visitor_id"] for r in query(
            "SELECT DISTINCT visitor_id FROM bot_visitor_events WHERE created_at >= ? AND event != 'payment_completed'",
            ((_now() - timedelta(days=days)).strftime(FMT),))}
        try:
            report = _money(visitors, active, days, tz)
        except Exception:
            logger.exception("bot revenue report failed")
            return jsonify({"success": False, "error": "Could not calculate. Check that net365_profit.py is loaded."}), 500
        return jsonify({"success": True, "days": days, **report})

    @admin_required
    def events(visitor_id):
        rows = query(
            "SELECT event, created_at FROM bot_visitor_events WHERE visitor_id = ? ORDER BY created_at DESC, id DESC LIMIT 200",
            (visitor_id,),
        )
        return jsonify({"success": True, "events": rows})

    @admin_required
    def delete(visitor_id):
        """For a person who asks for their data to be erased."""
        conn = get_conn()
        try:
            conn.execute("DELETE FROM bot_visitor_events WHERE visitor_id = ?", (visitor_id,))
            conn.execute("DELETE FROM bot_visitors WHERE id = ?", (visitor_id,))
            conn.commit()
        finally:
            conn.close()
        return jsonify({"success": True})

    app.add_url_rule("/api/whatsapp/visitors/track", "bot_visitor_track", track, methods=["POST"])
    app.add_url_rule("/api/admin/bot-visitors", "bot_visitor_list", listing, methods=["GET"])
    app.add_url_rule("/api/admin/bot-visitors/stats", "bot_visitor_stats", stats, methods=["GET"])
    app.add_url_rule("/api/admin/bot-visitors/insights", "bot_visitor_insights", insights, methods=["GET"])
    app.add_url_rule("/api/admin/bot-visitors/money", "bot_visitor_money", money, methods=["GET"])
    app.add_url_rule("/api/admin/bot-visitors/<int:visitor_id>/events", "bot_visitor_events", events, methods=["GET"])
    app.add_url_rule("/api/admin/bot-visitors/<int:visitor_id>", "bot_visitor_delete", delete, methods=["DELETE"])
