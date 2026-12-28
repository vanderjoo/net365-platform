"""Net365 Pages: time-boxed pages for events, crusades, trade fairs, fundraisers and flash sales.

One engine, three templates:
  event      RSVP / free tickets with QR check-in, capacity + waitlist, schedule, countdown
  fundraiser pledges toward a goal with deadline, progress bar, supporter wall
  sale       limited stock items with a closing time and WhatsApp-style orders

Public (no login)
  GET  /p/<slug>                       the page (live countdown, auto-closes at the end time)
  GET  /api/pages/public/<slug>        live numbers for the page (polled)
  POST /api/pages/public/<slug>/join   RSVP / pledge / order  -> ticket code
  GET  /p/<slug>/t/<code>              the person's ticket (QR) ;  /qr.svg for the QR ;  /p/<slug>.ics calendar file
  GET  /p/<slug>/stop?c=<code>         stop receiving messages
Signed in (organizer)
  GET /pages   (organizer app)    GET/POST /api/pages/mine    GET/PUT /api/pages/<id>    POST .../status
  GET .../entries   POST .../entries/<eid>/status   POST .../checkin   POST .../update   GET .../insights   POST .../broadcast   GET .../entries.csv
Admin
  GET /api/admin/pages/summary|list   POST /api/admin/pages/<id>/status   GET/POST /api/admin/pages/settings   GET /admin_pages.js

Money: v1 does NOT hold money. Fundraiser pledges and sale orders show the organizer's own bank details and the organizer confirms
receipt (status pending -> confirmed). Paid-ticket checkout through Paystack is the next step.
Messages: SMS goes only to people who ticked the consent box, every message carries a one-tap stop link, and SMS is off until an admin enables it.
"""
import csv
import hashlib
import html
import io
import json
import logging
import math
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta, timezone

from flask import Response, g, jsonify, request

log = logging.getLogger("net365.pages")
_d = {}
HERE = os.path.dirname(os.path.abspath(__file__))
KINDS = ("event", "fundraiser", "sale")
THEMES = {"aurora": ("#0f172a", "#6366f1", "#22d3ee"), "emerald": ("#022c22", "#10b981", "#bef264"), "sunset": ("#431407", "#f97316", "#fde047"),
          "royal": ("#2e1065", "#a855f7", "#f0abfc"), "ocean": ("#082f49", "#0ea5e9", "#a5f3fc"), "gold": ("#1c1917", "#d97706", "#fde68a"),
          "rose": ("#4c0519", "#f43f5e", "#fecdd3")}
DEFAULTS = {"enabled": "1", "sms_enabled": "0", "max_pages": "30", "daily_broadcasts": "3", "base_url": ""}
RESERVED = {"admin", "api", "new", "mine", "scan", "stop", "t", "qr", "pages", "p"}
_rl = {}


# ------------------------------------------------------------------ helpers
def _conn():
    c = _d["db"].get_db_connection()
    try:
        c.row_factory = sqlite3.Row
    except Exception:
        pass
    return c


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _ts(s):
    """UTC 'YYYY-MM-DD HH:MM:SS' -> epoch seconds (None if empty)."""
    if not s:
        return None
    try:
        return datetime.strptime(s[:19], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc).timestamp()
    except Exception:
        return None


def _to_utc(local, tz_min):
    """Browser local 'YYYY-MM-DDTHH:MM' + minutes east of UTC -> UTC string."""
    if not local:
        return None
    try:
        dt = datetime.strptime(str(local)[:16].replace(" ", "T"), "%Y-%m-%dT%H:%M")
        return (dt - timedelta(minutes=int(tz_min))).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return None


def _schema():
    c = _conn()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS pg_pages (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, kind TEXT NOT NULL, slug TEXT NOT NULL UNIQUE,
        title TEXT NOT NULL, subtitle TEXT, description TEXT, theme TEXT DEFAULT 'aurora', cover_url TEXT,
        starts_at TEXT, ends_at TEXT, venue TEXT, address TEXT, city TEXT, online_url TEXT, capacity INTEGER DEFAULT 0,
        goal_amount REAL DEFAULT 0, min_amount REAL DEFAULT 0, contact_name TEXT, contact_phone TEXT,
        bank_name TEXT, bank_account TEXT, bank_holder TEXT, schedule TEXT DEFAULT '[]', faq TEXT DEFAULT '[]',
        status TEXT DEFAULT 'draft', admin_hold INTEGER DEFAULT 0, views INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_pg_user ON pg_pages(user_id);
    CREATE TABLE IF NOT EXISTS pg_items (id INTEGER PRIMARY KEY AUTOINCREMENT, page_id INTEGER NOT NULL, name TEXT NOT NULL, price REAL NOT NULL, stock INTEGER DEFAULT 0, sold INTEGER DEFAULT 0, position INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS pg_entries (
        id INTEGER PRIMARY KEY AUTOINCREMENT, page_id INTEGER NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, phone TEXT, email TEXT,
        qty INTEGER DEFAULT 1, amount REAL DEFAULT 0, items TEXT, note TEXT, anonymous INTEGER DEFAULT 0, status TEXT DEFAULT 'pending',
        code TEXT NOT NULL UNIQUE, ref TEXT, consent INTEGER DEFAULT 0, created_at TEXT, checked_in_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_pg_entries ON pg_entries(page_id, status);
    CREATE TABLE IF NOT EXISTS pg_events (id INTEGER PRIMARY KEY AUTOINCREMENT, page_id INTEGER NOT NULL, kind TEXT, src TEXT, created_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_pg_events ON pg_events(page_id, kind, created_at);
    CREATE TABLE IF NOT EXISTS pg_updates (id INTEGER PRIMARY KEY AUTOINCREMENT, page_id INTEGER NOT NULL, message TEXT NOT NULL, created_at TEXT);
    CREATE TABLE IF NOT EXISTS pg_broadcasts (id INTEGER PRIMARY KEY AUTOINCREMENT, page_id INTEGER NOT NULL, audience TEXT, message TEXT, sent INTEGER, failed INTEGER, created_at TEXT);
    CREATE TABLE IF NOT EXISTS pg_reports (id INTEGER PRIMARY KEY AUTOINCREMENT, page_id INTEGER NOT NULL, reason TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS pg_settings (k TEXT PRIMARY KEY, v TEXT);
    """)
    c.close()


def _setting(k):
    c = _conn()
    try:
        r = c.execute("SELECT v FROM pg_settings WHERE k=?", (k,)).fetchone()
        return r[0] if r else DEFAULTS[k]
    finally:
        c.close()


def _enabled():
    return _setting("enabled") == "1"


def _base():
    b = (_setting("base_url") or os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    return b or request.host_url.rstrip("/")


def _ip():
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
    return hashlib.sha256((ip + datetime.utcnow().strftime("%Y-%m-%d") + str(_d.get("salt"))).encode()).hexdigest()[:16]


def _limit(key, n, secs):
    now = time.time()
    hits = [t for t in _rl.get(key, []) if now - t < secs]
    if len(hits) >= n:
        _rl[key] = hits
        return False
    hits.append(now)
    _rl[key] = hits
    if len(_rl) > 5000:
        for k in list(_rl)[:2500]:
            _rl.pop(k, None)
    return True


def _clean(v, n):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(v or "")).strip()[:n]


def _text(v, n):
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(v or "")).strip()[:n]


def _phone(v):
    s = re.sub(r"[^\d+]", "", str(v or ""))
    if not s:
        return ""
    if s.startswith("+"):
        d = s[1:]
    elif s.startswith("00"):
        d = s[2:]
    elif s.startswith("234"):
        d = s
    elif s.startswith("0") and len(s) == 11:
        d = "234" + s[1:]
    elif len(s) == 10:
        d = "234" + s
    else:
        d = s
    return "+" + d if 8 <= len(d) <= 15 else ""


def _email(v):
    v = _clean(v, 120).lower()
    return v if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v) else ""


def _url(v):
    v = _clean(v, 300)
    if not v:
        return ""
    if not re.match(r"^https?://", v, re.I):
        v = "https://" + v
    return v if re.match(r"^https?://[^\s<>\"']+\.[^\s<>\"']+$", v, re.I) else ""


def _slugify(s):
    return re.sub(r"[^a-z0-9]+", "-", str(s or "").lower()).strip("-")[:40]


def _free_slug(c, base):
    base = _slugify(base) or "page"
    if len(base) < 3:
        base += "-page"
    cand, i = base, 1
    while cand in RESERVED or c.execute("SELECT 1 FROM pg_pages WHERE slug=?", (cand,)).fetchone():
        i += 1
        cand = (f"{base}-{i}" if i < 40 else f"{base}-{secrets.token_hex(2)}")[:48]
    return cand


def _code(c):
    alpha = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
    while True:
        code = "".join(secrets.choice(alpha) for _ in range(8))
        if not c.execute("SELECT 1 FROM pg_entries WHERE code=?", (code,)).fetchone():
            return code


def _uid():
    return getattr(g, "current_user_id", None)


def _jl(v, default):
    try:
        x = json.loads(v or "")
        return x if isinstance(x, type(default)) else default
    except Exception:
        return default


def _page_row(r):
    d = dict(r)
    d["schedule"] = _jl(d.get("schedule"), [])
    d["faq"] = _jl(d.get("faq"), [])
    return d


def _items(c, pid):
    return [dict(r) for r in c.execute("SELECT id,name,price,stock,sold FROM pg_items WHERE page_id=? ORDER BY position,id", (pid,))]


def _phase(p, now=None):
    """upcoming | live | ended | draft | held"""
    now = now or time.time()
    if p["admin_hold"]:
        return "held"
    if p["status"] == "draft":
        return "draft"
    if p["status"] == "closed":
        return "ended"
    s, e = _ts(p["starts_at"]), _ts(p["ends_at"])
    if e and now > e:
        return "ended"
    if s and now < s:
        return "upcoming"
    return "live"


def _mask(name):
    parts = str(name).split()
    if not parts:
        return "Someone"
    return parts[0] + (" " + parts[1][0] + "." if len(parts) > 1 else "")


def _counts(c, p):
    pid = p["id"]
    r = c.execute("SELECT COALESCE(SUM(CASE WHEN status IN ('pending','confirmed','checked_in') AND kind<>'waitlist' THEN qty ELSE 0 END),0) taken, "
                  "COALESCE(SUM(CASE WHEN status IN ('confirmed','checked_in') THEN amount ELSE 0 END),0) raised, "
                  "COALESCE(SUM(CASE WHEN status='pending' THEN amount ELSE 0 END),0) pledged_pending, "
                  "COALESCE(SUM(CASE WHEN status='checked_in' THEN qty ELSE 0 END),0) checked, "
                  "COUNT(CASE WHEN status<>'cancelled' AND kind<>'waitlist' THEN 1 END) people, "
                  "COUNT(CASE WHEN kind='waitlist' AND status<>'cancelled' THEN 1 END) waitlist FROM pg_entries WHERE page_id=?", (pid,)).fetchone()
    return dict(r)


def _public_page(c, p):
    cnt = _counts(c, p)
    ph = _phase(p)
    out = {"slug": p["slug"], "kind": p["kind"], "title": p["title"], "subtitle": p["subtitle"], "description": p["description"], "theme": p["theme"], "cover_url": p["cover_url"],
           "starts_at": _ts(p["starts_at"]), "ends_at": _ts(p["ends_at"]), "venue": p["venue"], "address": p["address"], "city": p["city"], "online_url": p["online_url"],
           "capacity": p["capacity"], "goal": p["goal_amount"], "min_amount": p["min_amount"], "contact_name": p["contact_name"], "contact_phone": p["contact_phone"],
           "schedule": p["schedule"], "faq": p["faq"], "phase": ph, "now": time.time(), "colors": THEMES.get(p["theme"], THEMES["aurora"]),
           "people": cnt["people"], "taken": cnt["taken"], "spots_left": max(0, p["capacity"] - cnt["taken"]) if p["capacity"] else None, "waitlist": cnt["waitlist"],
           "raised": cnt["raised"] + cnt["pledged_pending"], "confirmed_raised": cnt["raised"], "items": [], "updates": [], "wall": [], "leaders": []}
    if p["kind"] == "fundraiser" or p["kind"] == "sale":
        out["bank"] = {"bank": p["bank_name"], "account": p["bank_account"], "holder": p["bank_holder"]} if p["bank_account"] else None
    if p["kind"] == "sale":
        out["items"] = [dict(i, left=max(0, i["stock"] - i["sold"]) if i["stock"] else None) for i in _items(c, p["id"])]
    out["updates"] = [dict(r) for r in c.execute("SELECT message, created_at FROM pg_updates WHERE page_id=? ORDER BY id DESC LIMIT 5", (p["id"],))]
    if p["kind"] == "fundraiser":
        out["wall"] = [{"name": "Anonymous" if r["anonymous"] else _mask(r["name"]), "amount": r["amount"], "at": r["created_at"]} for r in
                       c.execute("SELECT name, amount, anonymous, created_at FROM pg_entries WHERE page_id=? AND status IN ('pending','confirmed') ORDER BY id DESC LIMIT 12", (p["id"],))]
    lead = c.execute("SELECT e.code, e.name, (SELECT COUNT(*) FROM pg_entries x WHERE x.page_id=e.page_id AND x.ref=e.code AND x.status<>'cancelled') n FROM pg_entries e WHERE e.page_id=? AND e.status<>'cancelled' ORDER BY n DESC LIMIT 3", (p["id"],)).fetchall()
    out["leaders"] = [{"name": _mask(r["name"]), "n": r["n"]} for r in lead if r["n"]]
    return out


def _qr(url, color, fmt="svg"):
    try:
        import segno
    except Exception:
        return None
    buf = io.BytesIO()
    q = segno.make(url, error="h")
    if fmt == "svg":
        q.save(buf, kind="svg", scale=8, border=2, dark=color, light="#ffffff", xmldecl=False, svgns=True)
    else:
        q.save(buf, kind="png", scale=12, border=3, dark=color, light="#ffffff")
    return buf.getvalue()


def _inject(tpl, cfg, title):
    j = json.dumps(cfg, ensure_ascii=False).replace("</", "<\\/").replace("<!--", "<\\!--")
    return tpl.replace("__CFG__", j).replace("__TITLE__", html.escape(title, quote=True))


def _read(name):
    p = os.path.join(HERE, name)
    if not os.path.exists(p):
        return None
    with open(p, encoding="utf-8") as fh:
        return fh.read()


def _ics(p, url):
    def f(ts):
        return datetime.utcfromtimestamp(ts).strftime("%Y%m%dT%H%M%SZ")
    s, e = _ts(p["starts_at"]), _ts(p["ends_at"])
    if not s:
        return None
    e = e or s + 7200
    esc = lambda t: str(t or "").replace("\\", "\\\\").replace(",", "\\,").replace(";", "\\;").replace("\n", "\\n")
    return "\r\n".join(["BEGIN:VCALENDAR", "VERSION:2.0", "PRODID:-//Net365//Pages//EN", "BEGIN:VEVENT", f"UID:{p['slug']}@net365", f"DTSTAMP:{f(time.time())}", f"DTSTART:{f(s)}", f"DTEND:{f(e)}",
                        f"SUMMARY:{esc(p['title'])}", f"LOCATION:{esc(' '.join(x for x in [p['venue'], p['address'], p['city']] if x))}", f"DESCRIPTION:{esc((p['subtitle'] or '') + ' ' + url)}", f"URL:{url}", "END:VEVENT", "END:VCALENDAR"]) + "\r\n"


# ------------------------------------------------------------------ insights
def _insights(c, p):
    cnt = _counts(c, p)
    ph = _phase(p)
    now = time.time()
    s, e = _ts(p["starts_at"]), _ts(p["ends_at"])
    v = c.execute("SELECT COUNT(*) FROM pg_events WHERE page_id=? AND kind='view'", (p["id"],)).fetchone()[0]
    ent = cnt["people"]
    out = []
    conv = (ent / v * 100) if v else None
    if v >= 30 and conv is not None:
        out.append({"sev": "good" if conv >= 8 else "warn", "t": f"{conv:.0f}% of visitors sign up", "b": ("That is healthy." if conv >= 8 else "Below 8%. Shorten the form, make the main benefit the first line, and add a clear date and place.")})
    if p["kind"] == "event":
        if p["capacity"]:
            fill = cnt["taken"] / p["capacity"] * 100
            if s and s > now:
                days = max(1, (s - now) / 86400)
                rate = cnt["taken"] / max(1, (now - (_ts(p["created_at"]) or now - 86400)) / 86400)
                proj = cnt["taken"] + rate * days
                out.append({"sev": "info", "t": f"{cnt['taken']} of {p['capacity']} places taken ({fill:.0f}%)", "b": f"At the current pace you will reach about {min(int(proj), p['capacity'] * 2)} sign-ups by the start" + (". You may fill up, so open a waitlist or raise capacity." if proj > p["capacity"] else ". Share the link in your groups twice a week to lift it.")})
            if cnt["waitlist"]:
                out.append({"sev": "good", "t": f"{cnt['waitlist']} on the waitlist", "b": "Demand is higher than capacity. Raise the capacity or open a second session."})
        if cnt["taken"]:
            out.append({"sev": "info", "t": f"Expect about {int(cnt['taken'] * 0.65)} to {int(cnt['taken'] * 0.8)} to actually show up", "b": "Free events usually see 65% to 80% turnout. A reminder message the day before and the morning of lifts it."})
        if s and 0 < s - now < 2 * 86400 and cnt["people"]:
            out.append({"sev": "warn", "t": "Send a reminder now", "b": "The event starts within 48 hours. Use Broadcast to send the venue, time and ticket link."})
        if cnt["checked"]:
            out.append({"sev": "good", "t": f"{cnt['checked']} checked in so far", "b": f"{cnt['checked'] / max(1, cnt['taken']) * 100:.0f}% of sign-ups have arrived."})
    if p["kind"] == "fundraiser":
        goal = p["goal_amount"] or 0
        raised = cnt["raised"] + cnt["pledged_pending"]
        if goal:
            out.append({"sev": "info", "t": f"₦{raised:,.0f} of ₦{goal:,.0f} ({raised / goal * 100:.0f}%)", "b": f"₦{cnt['pledged_pending']:,.0f} of that is promised but not yet confirmed. Confirm payments as they arrive so supporters see them counted."})
            if e and e > now and raised < goal:
                days = max(1, math.ceil((e - now) / 86400))
                out.append({"sev": "warn" if (goal - raised) / days > raised / max(1, (now - (_ts(p['created_at']) or now - 86400)) / 86400) * 1.5 else "info", "t": f"You need about ₦{(goal - raised) / days:,.0f} a day to reach the goal", "b": f"{days} day(s) left. Post an update with a photo or a story. Updates are the biggest driver of late donations."})
        top = c.execute("SELECT name, amount FROM pg_entries WHERE page_id=? AND status<>'cancelled' ORDER BY amount DESC LIMIT 1", (p["id"],)).fetchone()
        if top and top["amount"]:
            out.append({"sev": "info", "t": f"Largest gift: ₦{top['amount']:,.0f}", "b": "Thank big givers personally. They often bring in others."})
    if p["kind"] == "sale":
        its = _items(c, p["id"])
        for i in its:
            if i["stock"] and i["stock"] - i["sold"] <= max(2, i["stock"] * 0.15):
                out.append({"sev": "warn", "t": f"{i['name']} is almost sold out", "b": f"{max(0, i['stock'] - i['sold'])} left. Post it as 'last few' to create urgency."})
        if e and e > now and 0 < e - now < 6 * 3600:
            out.append({"sev": "warn", "t": "The sale ends in under 6 hours", "b": "Send one last reminder to everyone who looked but did not order."})
        out.append({"sev": "info", "t": f"₦{cnt['raised'] + cnt['pledged_pending']:,.0f} ordered, ₦{cnt['raised']:,.0f} confirmed", "b": "Confirm each order when the transfer arrives so stock and totals stay right."})
    refs = c.execute("SELECT e.name, COUNT(x.id) n FROM pg_entries e JOIN pg_entries x ON x.ref=e.code AND x.page_id=e.page_id WHERE e.page_id=? GROUP BY e.id ORDER BY n DESC LIMIT 1", (p["id"],)).fetchone()
    if refs and refs["n"]:
        out.append({"sev": "good", "t": f"{refs['name']} brought in {refs['n']} people", "b": "Your best promoter. Thank them publicly and give them something to share."})
    if ph == "draft":
        out.insert(0, {"sev": "warn", "t": "This page is a draft", "b": "Nobody can see it yet. Press Publish when you are ready."})
    if ph == "ended" and cnt["people"]:
        out.insert(0, {"sev": "info", "t": "This page has closed", "b": "Download the list and send a thank-you message to keep these contacts warm."})
    return out


# ------------------------------------------------------------------ init
def init_pages(app, db, login_required, admin_required, sms_sender=None, viewer=None):
    """viewer() -> user id of whoever is browsing (or None); lets owners preview their own draft pages."""
    _d["db"] = db
    _d["sms"] = sms_sender
    _d["viewer"] = viewer
    _d["salt"] = os.getenv("PAGES_SALT") or os.getenv("CARDS_SALT") or secrets.token_hex(8)
    _schema()

    def off():
        return jsonify({"success": False, "error": "Pages are switched off right now."}), 503

    def own(c, pid):
        r = c.execute("SELECT * FROM pg_pages WHERE id=? AND user_id=?", (pid, _uid())).fetchone()
        return _page_row(r) if r else None

    # ---------------- public
    @app.route("/p/<slug>", methods=["GET"], endpoint="pg_view")
    def pg_view(slug):
        if slug.endswith(".ics"):
            return pg_ics(slug[:-4])
        if not _enabled():
            return Response("Pages are switched off right now.", 503)
        tpl = _read("net365_pages_view.html")
        if not tpl:
            return Response("net365_pages_view.html not found", 500)
        c = _conn()
        try:
            r = c.execute("SELECT * FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            if not r:
                return Response("<h2 style='font-family:system-ui;text-align:center;margin-top:20vh'>This page does not exist.</h2>", 404, mimetype="text/html")
            p = _page_row(r)
            if p["admin_hold"] or (p["status"] == "draft" and not (request.args.get("preview") and _preview_ok(p))):
                return Response("<h2 style='font-family:system-ui;text-align:center;margin-top:20vh'>This page is not available.</h2>", 404, mimetype="text/html")
            if _limit(("v", _ip(), p["id"]), 1, 900):
                c.execute("UPDATE pg_pages SET views=views+1 WHERE id=?", (p["id"],))
                c.execute("INSERT INTO pg_events(page_id,kind,src,created_at) VALUES(?,?,?,?)", (p["id"], "view", (request.args.get("src") or "link")[:12], _now()))
            cfg = {"page": _public_page(c, p), "url": f"{_base()}/p/{p['slug']}", "ref": _clean(request.args.get("r"), 12), "mode": "page"}
            resp = Response(_inject(tpl, cfg, p["title"]), mimetype="text/html")
            resp.headers["Cache-Control"] = "no-store"
            return resp
        finally:
            c.close()

    def _preview_ok(p):
        # the page owner can preview a draft while signed in
        try:
            return bool(_d.get("viewer")) and _d["viewer"]() == p["user_id"]
        except Exception:
            return False

    @app.route("/p/<slug>.ics", methods=["GET"], endpoint="pg_ics_route")
    def pg_ics(slug):
        c = _conn()
        try:
            r = c.execute("SELECT * FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            if not r or r["admin_hold"] or r["status"] == "draft":
                return Response("Not found", 404)
            data = _ics(dict(r), f"{_base()}/p/{r['slug']}")
            if not data:
                return Response("This page has no start time.", 404)
            out = Response(data, mimetype="text/calendar")
            out.headers["Content-Disposition"] = f'attachment; filename="{r["slug"]}.ics"'
            return out
        finally:
            c.close()

    @app.route("/api/pages/public/<slug>", methods=["GET"], endpoint="pg_public")
    def pg_public(slug):
        if not _enabled():
            return off()
        c = _conn()
        try:
            r = c.execute("SELECT * FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            if not r or r["admin_hold"] or r["status"] == "draft":
                return jsonify({"success": False, "error": "Not found"}), 404
            return jsonify({"success": True, "page": _public_page(c, _page_row(r))})
        finally:
            c.close()

    @app.route("/p/<slug>/qr.svg", methods=["GET"], endpoint="pg_qr")
    def pg_qr(slug):
        c = _conn()
        try:
            r = c.execute("SELECT theme FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
        finally:
            c.close()
        if not r:
            return Response("Not found", 404)
        d = _qr(f"{_base()}/p/{slug.lower()}?src=qr", THEMES.get(r["theme"], THEMES["aurora"])[0])
        return Response(d, mimetype="image/svg+xml", headers={"Cache-Control": "public, max-age=3600"}) if d else Response("QR needs: pip install segno", 501)

    @app.route("/p/<slug>/t/<code>", methods=["GET"], endpoint="pg_ticket")
    def pg_ticket(slug, code):
        tpl = _read("net365_pages_view.html")
        c = _conn()
        try:
            r = c.execute("SELECT * FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            e = c.execute("SELECT * FROM pg_entries WHERE code=? AND page_id=?", (code.upper()[:8], r["id"])).fetchone() if r else None
            if not r or not e or not tpl:
                return Response("<h2 style='font-family:system-ui;text-align:center;margin-top:20vh'>Ticket not found.</h2>", 404, mimetype="text/html")
            p = _page_row(r)
            cfg = {"page": _public_page(c, p), "url": f"{_base()}/p/{p['slug']}", "mode": "ticket",
                   "ticket": {"code": e["code"], "name": e["name"], "qty": e["qty"], "kind": e["kind"], "status": e["status"], "amount": e["amount"], "items": _jl(e["items"], []),
                              "qr": f"/p/{p['slug']}/t/{e['code']}/qr.svg", "share": f"{_base()}/p/{p['slug']}?r={e['code']}"}}
            resp = Response(_inject(tpl, cfg, p["title"]), mimetype="text/html")
            resp.headers["Cache-Control"] = "no-store"
            return resp
        finally:
            c.close()

    @app.route("/p/<slug>/t/<code>/qr.svg", methods=["GET"], endpoint="pg_ticket_qr")
    def pg_ticket_qr(slug, code):
        c = _conn()
        try:
            r = c.execute("SELECT id, theme FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            e = c.execute("SELECT code FROM pg_entries WHERE code=? AND page_id=?", (code.upper()[:8], r["id"])).fetchone() if r else None
        finally:
            c.close()
        if not r or not e:
            return Response("Not found", 404)
        d = _qr(f"{_base()}/p/{slug.lower()}/t/{e['code']}", THEMES.get(r["theme"], THEMES["aurora"])[0])
        return Response(d, mimetype="image/svg+xml", headers={"Cache-Control": "private, max-age=3600"}) if d else Response("QR needs: pip install segno", 501)

    @app.route("/p/<slug>/t/<code>/qr.png", methods=["GET"], endpoint="pg_ticket_qr_png")
    def pg_ticket_qr_png(slug, code):
        """PNG copy of the ticket QR, because WhatsApp and Telegram cannot show SVG."""
        c = _conn()
        try:
            r = c.execute("SELECT id FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            e = c.execute("SELECT code FROM pg_entries WHERE code=? AND page_id=?", (code.upper()[:8], r["id"])).fetchone() if r else None
        finally:
            c.close()
        if not r or not e:
            return Response("Not found", 404)
        try:
            import io, segno
            buf = io.BytesIO()
            segno.make(f"{_base()}/p/{slug.lower()}/t/{e['code']}", error="m").save(buf, kind="png", scale=10, border=3)
            return Response(buf.getvalue(), mimetype="image/png", headers={"Cache-Control": "private, max-age=3600"})
        except Exception:
            return Response("QR needs: pip install segno", 501)

    @app.route("/p/<slug>/stop", methods=["GET"], endpoint="pg_stop")
    def pg_stop(slug):
        code = _clean(request.args.get("c"), 8).upper()
        c = _conn()
        try:
            r = c.execute("SELECT id FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            if r and code:
                c.execute("UPDATE pg_entries SET consent=0 WHERE page_id=? AND code=?", (r["id"], code))
        finally:
            c.close()
        return Response("<body style='font-family:system-ui;text-align:center;margin-top:20vh'><h2>Done</h2><p>You will not get more messages about this page.</p></body>", mimetype="text/html")

    @app.route("/api/pages/public/<slug>/join", methods=["POST"], endpoint="pg_join")
    def pg_join(slug):
        if not _enabled():
            return off()
        if not request.is_json:
            return jsonify({"success": False, "error": "Bad request"}), 400
        b = request.get_json(silent=True) or {}
        if _clean(b.get("website"), 4):
            return jsonify({"success": True})
        if not _limit(("join", _ip()), 10, 3600):
            return jsonify({"success": False, "error": "Too many attempts. Try again in a while."}), 429
        c = _conn()
        try:
            r = c.execute("SELECT * FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            if not r:
                return jsonify({"success": False, "error": "Page not found"}), 404
            p = _page_row(r)
            ph = _phase(p)
            if ph != "live" and not (ph == "upcoming" and p["kind"] != "sale"):
                msg = {"ended": "This page has closed.", "upcoming": "This sale has not opened yet.", "draft": "Not available.", "held": "Not available."}.get(ph, "Closed.")
                return jsonify({"success": False, "error": msg}), 409
            name, phone = _clean(b.get("name"), 80), _phone(b.get("phone"))
            if not name or not phone:
                return jsonify({"success": False, "error": "Please add your name and a valid phone number."}), 400
            if c.execute("SELECT COUNT(*) FROM pg_entries WHERE page_id=?", (p["id"],)).fetchone()[0] >= 20000:
                return jsonify({"success": False, "error": "This page is full."}), 409
            dup = c.execute("SELECT code FROM pg_entries WHERE page_id=? AND phone=? AND kind<>'waitlist_x' AND status<>'cancelled' ORDER BY id DESC LIMIT 1", (p["id"], phone)).fetchone()
            if dup and p["kind"] == "event":
                return jsonify({"success": True, "code": dup["code"], "ticket": f"/p/{p['slug']}/t/{dup['code']}", "again": True})
            qty, amount, items_json, kind = 1, 0.0, None, "rsvp"
            if p["kind"] == "event":
                qty = max(1, min(10, int(float(b.get("qty") or 1))))
                if p["capacity"]:
                    taken = _counts(c, p)["taken"]
                    if taken + qty > p["capacity"]:
                        kind = "waitlist"
            elif p["kind"] == "fundraiser":
                kind = "pledge"
                try:
                    amount = round(float(b.get("amount") or 0), 2)
                except Exception:
                    amount = 0
                if amount <= 0 or amount > 500000000 or amount < (p["min_amount"] or 0):
                    return jsonify({"success": False, "error": "Enter an amount" + (f" of at least ₦{p['min_amount']:,.0f}" if p["min_amount"] else "") + "."}), 400
            else:
                kind = "order"
                its = {i["id"]: i for i in _items(c, p["id"])}
                chosen = []
                for x in (b.get("items") or [])[:20]:
                    try:
                        iid, q = int(x.get("id")), max(0, min(50, int(x.get("qty") or 0)))
                    except Exception:
                        continue
                    if iid in its and q:
                        chosen.append((its[iid], q))
                if not chosen:
                    return jsonify({"success": False, "error": "Pick at least one item."}), 400
                c.execute("BEGIN IMMEDIATE") if c.in_transaction is False else None
                for it, q in chosen:
                    cur = c.execute("UPDATE pg_items SET sold=sold+? WHERE id=? AND (stock=0 OR sold+?<=stock)", (q, it["id"], q))
                    if cur.rowcount == 0:
                        try:
                            c.execute("ROLLBACK")
                        except Exception:
                            pass
                        return jsonify({"success": False, "error": f"Sorry, {it['name']} just ran out or has fewer left."}), 409
                amount = round(sum(it["price"] * q for it, q in chosen), 2)
                qty = sum(q for _, q in chosen)
                items_json = json.dumps([{"id": it["id"], "name": it["name"], "price": it["price"], "qty": q} for it, q in chosen])
                try:
                    c.execute("COMMIT")
                except Exception:
                    pass
            code = _code(c)
            ref = _clean(b.get("ref"), 12).upper()
            if ref and not c.execute("SELECT 1 FROM pg_entries WHERE code=? AND page_id=?", (ref, p["id"])).fetchone():
                ref = ""
            c.execute("INSERT INTO pg_entries(page_id,kind,name,phone,email,qty,amount,items,note,anonymous,status,code,ref,consent,created_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                      (p["id"], kind, name, phone, _email(b.get("email")), qty, amount, items_json, _text(b.get("note"), 300), 1 if b.get("anonymous") else 0, "pending" if p["kind"] != "event" or kind == "waitlist" else "confirmed", code, ref, 1 if b.get("consent") else 0, _now()))
            c.execute("INSERT INTO pg_events(page_id,kind,src,created_at) VALUES(?,?,?,?)", (p["id"], "join", kind, _now()))
            return jsonify({"success": True, "code": code, "kind": kind, "ticket": f"/p/{p['slug']}/t/{code}"})
        finally:
            c.close()

    @app.route("/api/pages/public/<slug>/report", methods=["POST"], endpoint="pg_report")
    def pg_report(slug):
        if not _limit(("prep", _ip()), 5, 3600):
            return jsonify({"success": False}), 429
        c = _conn()
        try:
            r = c.execute("SELECT id FROM pg_pages WHERE slug=?", (slug.lower(),)).fetchone()
            if r:
                c.execute("INSERT INTO pg_reports(page_id,reason,created_at) VALUES(?,?,?)", (r["id"], _clean((request.get_json(silent=True) or {}).get("reason"), 300), _now()))
            return jsonify({"success": True})
        finally:
            c.close()

    # ---------------- organizer
    @app.route("/pages", methods=["GET"], endpoint="pg_app")
    def pg_app():
        t = _read("net365_pages_app.html")
        return Response(t or "net365_pages_app.html not found", mimetype="text/html", headers={"Cache-Control": "no-cache"}) if t else Response("net365_pages_app.html not found", 404)

    def payload_from(b, c, existing=None):
        tz = int(float(b.get("tz") or 60))
        kind = existing["kind"] if existing else b.get("kind")
        if kind not in KINDS:
            return None, "Choose what you are creating."
        title = _clean(b.get("title"), 100)
        if len(title) < 3:
            return None, "Give it a title (at least 3 letters)."
        st, en = _to_utc(b.get("starts_local"), tz), _to_utc(b.get("ends_local"), tz)
        if kind == "event" and not st:
            return None, "Set the start date and time."
        if kind in ("fundraiser", "sale") and not en:
            return None, "Set the closing date and time."
        if st and en and _ts(en) <= _ts(st):
            return None, "The end must be after the start."
        sched = []
        for s in (b.get("schedule") or [])[:30]:
            if _clean((s or {}).get("title"), 80):
                sched.append({"time": _clean(s.get("time"), 20), "title": _clean(s.get("title"), 80), "who": _clean(s.get("who"), 60)})
        faq = [{"q": _clean(f.get("q"), 120), "a": _text(f.get("a"), 400)} for f in (b.get("faq") or [])[:10] if _clean((f or {}).get("q"), 120)]
        phone = _phone(b.get("contact_phone"))
        if _clean(b.get("contact_phone"), 30) and not phone:
            return None, "The contact number does not look right."
        def num(k, hi):
            try:
                return max(0.0, min(hi, float(b.get(k) or 0)))
            except Exception:
                return 0.0
        v = {"kind": kind, "title": title, "subtitle": _clean(b.get("subtitle"), 160), "description": _text(b.get("description"), 3000), "theme": b.get("theme") if b.get("theme") in THEMES else "aurora",
             "cover_url": _url(b.get("cover_url")), "starts_at": st, "ends_at": en, "venue": _clean(b.get("venue"), 100), "address": _clean(b.get("address"), 160), "city": _clean(b.get("city"), 60),
             "online_url": _url(b.get("online_url")), "capacity": int(num("capacity", 1000000)), "goal_amount": num("goal_amount", 1e11), "min_amount": num("min_amount", 1e9),
             "contact_name": _clean(b.get("contact_name"), 80), "contact_phone": phone, "bank_name": _clean(b.get("bank_name"), 60), "bank_account": re.sub(r"\D", "", str(b.get("bank_account") or ""))[:12],
             "bank_holder": _clean(b.get("bank_holder"), 80), "schedule": json.dumps(sched), "faq": json.dumps(faq)}
        if kind in ("fundraiser", "sale") and not (v["bank_account"] and v["bank_name"] and v["bank_holder"]):
            return None, "Add the bank name, account number and account name where supporters should pay."
        return v, None

    def save_items(c, pid, items):
        keep = set()
        for pos, it in enumerate((items or [])[:40]):
            name = _clean((it or {}).get("name"), 80)
            try:
                price, stock = max(0.0, float(it.get("price") or 0)), max(0, int(float(it.get("stock") or 0)))
            except Exception:
                continue
            if not name or price <= 0:
                continue
            iid = it.get("id")
            if iid and c.execute("SELECT 1 FROM pg_items WHERE id=? AND page_id=?", (iid, pid)).fetchone():
                c.execute("UPDATE pg_items SET name=?, price=?, stock=?, position=? WHERE id=?", (name, price, stock, pos, iid))
                keep.add(int(iid))
            else:
                cur = c.execute("INSERT INTO pg_items(page_id,name,price,stock,position) VALUES(?,?,?,?,?)", (pid, name, price, stock, pos))
                keep.add(cur.lastrowid)
        for r in c.execute("SELECT id, sold FROM pg_items WHERE page_id=?", (pid,)).fetchall():
            if r["id"] not in keep and not r["sold"]:
                c.execute("DELETE FROM pg_items WHERE id=?", (r["id"],))

    def card(c, p):
        cnt = _counts(c, p)
        d = {k: p[k] for k in ("id", "kind", "slug", "title", "subtitle", "theme", "status", "views", "starts_at", "ends_at")}
        d.update(phase=_phase(p), url=f"{_base()}/p/{p['slug']}", people=cnt["people"], taken=cnt["taken"], raised=cnt["raised"] + cnt["pledged_pending"], goal=p["goal_amount"], capacity=p["capacity"], checked=cnt["checked"])
        return d

    @app.route("/api/pages/mine", methods=["GET", "POST"], endpoint="pg_mine")
    @login_required
    def pg_mine():
        if not _enabled():
            return off()
        c = _conn()
        try:
            if request.method == "GET":
                rows = [_page_row(r) for r in c.execute("SELECT * FROM pg_pages WHERE user_id=? ORDER BY id DESC", (_uid(),))]
                return jsonify({"success": True, "items": [card(c, p) for p in rows], "themes": list(THEMES), "sms": _setting("sms_enabled") == "1" and bool(_d.get("sms"))})
            if not request.is_json:
                return jsonify({"success": False, "error": "Bad request"}), 400
            if c.execute("SELECT COUNT(*) FROM pg_pages WHERE user_id=?", (_uid(),)).fetchone()[0] >= int(_setting("max_pages")):
                return jsonify({"success": False, "error": "You have reached the page limit."}), 409
            b = request.get_json(silent=True) or {}
            v, err = payload_from(b, c)
            if err:
                return jsonify({"success": False, "error": err}), 400
            want = _slugify(b.get("slug"))
            slug = want if want and len(want) >= 3 and want not in RESERVED and not c.execute("SELECT 1 FROM pg_pages WHERE slug=?", (want,)).fetchone() else _free_slug(c, want or v["title"])
            cols = list(v)
            cur = c.execute(f"INSERT INTO pg_pages(user_id,slug,status,created_at,updated_at,{','.join(cols)}) VALUES(?,?,?,?,?,{','.join('?' * len(cols))})", (_uid(), slug, "draft", _now(), _now()) + tuple(v[k] for k in cols))
            if v["kind"] == "sale":
                save_items(c, cur.lastrowid, b.get("items"))
            return jsonify({"success": True, "id": cur.lastrowid, "slug": slug})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>", methods=["GET", "PUT"], endpoint="pg_one")
    @login_required
    def pg_one(pid):
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return jsonify({"success": False, "error": "Not found"}), 404
            if request.method == "GET":
                d = dict(p)
                d["items"] = _items(c, pid)
                d["url"] = f"{_base()}/p/{p['slug']}"
                d["phase"] = _phase(p)
                for k in ("starts_at", "ends_at"):
                    d[k + "_epoch"] = _ts(p[k])
                return jsonify({"success": True, "page": d})
            b = request.get_json(silent=True) or {}
            v, err = payload_from(b, c, p)
            if err:
                return jsonify({"success": False, "error": err}), 400
            sets = ",".join(f"{k}=?" for k in v)
            c.execute(f"UPDATE pg_pages SET {sets}, updated_at=? WHERE id=?", tuple(v.values()) + (_now(), pid))
            if p["kind"] == "sale":
                save_items(c, pid, b.get("items"))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/status", methods=["POST"], endpoint="pg_status")
    @login_required
    def pg_status(pid):
        st = (request.get_json(silent=True) or {}).get("status")
        if st not in ("draft", "live", "closed"):
            return jsonify({"success": False, "error": "Bad status"}), 400
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return jsonify({"success": False, "error": "Not found"}), 404
            if p["admin_hold"]:
                return jsonify({"success": False, "error": "This page is on hold. Contact support."}), 403
            c.execute("UPDATE pg_pages SET status=?, updated_at=? WHERE id=?", (st, _now(), pid))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/entries", methods=["GET"], endpoint="pg_entries")
    @login_required
    def pg_entries(pid):
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return jsonify({"success": False, "error": "Not found"}), 404
            q = "%" + _clean(request.args.get("q"), 40).lower() + "%"
            st = request.args.get("status")
            sql = "SELECT * FROM pg_entries WHERE page_id=? AND (lower(name) LIKE ? OR phone LIKE ? OR code LIKE ?)" + (" AND status=?" if st else "") + " ORDER BY id DESC LIMIT 500"
            args = [pid, q, q, q.upper()] + ([st] if st else [])
            rows = []
            for r in c.execute(sql, args):
                d = dict(r)
                d["items"] = _jl(d.get("items"), [])
                rows.append(d)
            return jsonify({"success": True, "items": rows, "counts": _counts(c, p)})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/entries/<int:eid>/status", methods=["POST"], endpoint="pg_entry_status")
    @login_required
    def pg_entry_status(pid, eid):
        st = (request.get_json(silent=True) or {}).get("status")
        if st not in ("pending", "confirmed", "cancelled", "checked_in"):
            return jsonify({"success": False, "error": "Bad status"}), 400
        c = _conn()
        try:
            p = own(c, pid)
            e = c.execute("SELECT * FROM pg_entries WHERE id=? AND page_id=?", (eid, pid)).fetchone() if p else None
            if not e:
                return jsonify({"success": False, "error": "Not found"}), 404
            if st == "cancelled" and e["status"] != "cancelled" and p["kind"] == "sale":
                for it in _jl(e["items"], []):
                    c.execute("UPDATE pg_items SET sold=MAX(0, sold-?) WHERE id=? AND page_id=?", (it.get("qty", 0), it.get("id"), pid))
            if st != "cancelled" and e["status"] == "cancelled" and p["kind"] == "sale":
                for it in _jl(e["items"], []):
                    c.execute("UPDATE pg_items SET sold=sold+? WHERE id=? AND page_id=?", (it.get("qty", 0), it.get("id"), pid))
            kind = "rsvp" if (e["kind"] == "waitlist" and st == "confirmed") else e["kind"]
            c.execute("UPDATE pg_entries SET status=?, kind=?, checked_in_at=CASE WHEN ?='checked_in' THEN ? ELSE checked_in_at END WHERE id=?", (st, kind, st, _now(), eid))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/checkin", methods=["POST"], endpoint="pg_checkin")
    @login_required
    def pg_checkin(pid):
        raw = _clean((request.get_json(silent=True) or {}).get("code"), 200).upper()
        m = re.findall(r"[A-Z2-9]{8}", raw)
        code = m[-1] if m else ""
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return jsonify({"success": False, "error": "Not found"}), 404
            e = c.execute("SELECT * FROM pg_entries WHERE page_id=? AND code=?", (pid, code)).fetchone() if code else None
            if not e:
                return jsonify({"success": False, "result": "unknown", "error": "No ticket with that code on this page."})
            base = {"name": e["name"], "qty": e["qty"], "code": e["code"]}
            if e["status"] == "cancelled" or e["kind"] == "waitlist":
                return jsonify({"success": False, "result": "invalid", "error": "This ticket is not valid" + (" (waitlist)" if e["kind"] == "waitlist" else " (cancelled)") + ".", **base})
            if e["status"] == "checked_in":
                return jsonify({"success": False, "result": "used", "error": "Already checked in at " + str(e["checked_in_at"])[11:16] + " UTC.", **base})
            c.execute("UPDATE pg_entries SET status='checked_in', checked_in_at=? WHERE id=?", (_now(), e["id"]))
            return jsonify({"success": True, "result": "ok", **base, "counts": _counts(c, p)})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/update", methods=["POST"], endpoint="pg_update")
    @login_required
    def pg_update(pid):
        msg = _text((request.get_json(silent=True) or {}).get("message"), 400)
        c = _conn()
        try:
            if not own(c, pid):
                return jsonify({"success": False, "error": "Not found"}), 404
            if not msg:
                return jsonify({"success": False, "error": "Write something first."}), 400
            c.execute("INSERT INTO pg_updates(page_id,message,created_at) VALUES(?,?,?)", (pid, msg, _now()))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/insights", methods=["GET"], endpoint="pg_insights")
    @login_required
    def pg_insights(pid):
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return jsonify({"success": False, "error": "Not found"}), 404
            since = (datetime.utcnow() - timedelta(days=13)).strftime("%Y-%m-%d")
            ser = {r["d"]: r["n"] for r in c.execute("SELECT substr(created_at,1,10) d, COUNT(*) n FROM pg_events WHERE page_id=? AND kind='join' AND created_at>=? GROUP BY d", (pid, since))}
            vw = {r["d"]: r["n"] for r in c.execute("SELECT substr(created_at,1,10) d, COUNT(*) n FROM pg_events WHERE page_id=? AND kind='view' AND created_at>=? GROUP BY d", (pid, since))}
            days = [(datetime.utcnow() - timedelta(days=13 - i)).strftime("%Y-%m-%d") for i in range(14)]
            src = {r["src"]: r["n"] for r in c.execute("SELECT src, COUNT(*) n FROM pg_events WHERE page_id=? AND kind='view' GROUP BY src", (pid,))}
            return jsonify({"success": True, "insights": _insights(c, p), "counts": _counts(c, p), "views": p["views"], "series": [{"d": d, "joins": ser.get(d, 0), "views": vw.get(d, 0)} for d in days], "sources": src,
                            "leaders": [dict(r) for r in c.execute("SELECT e.name, COUNT(x.id) n FROM pg_entries e JOIN pg_entries x ON x.ref=e.code AND x.page_id=e.page_id WHERE e.page_id=? GROUP BY e.id ORDER BY n DESC LIMIT 5", (pid,))]})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/broadcast", methods=["POST"], endpoint="pg_broadcast")
    @login_required
    def pg_broadcast(pid):
        b = request.get_json(silent=True) or {}
        msg, aud = _text(b.get("message"), 300), b.get("audience") if b.get("audience") in ("all", "confirmed", "not_checked_in") else "all"
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return jsonify({"success": False, "error": "Not found"}), 404
            if _setting("sms_enabled") != "1" or not _d.get("sms"):
                return jsonify({"success": False, "error": "SMS messaging is not switched on yet. Ask the Net365 team, or share the update on your WhatsApp group."}), 400
            if not msg:
                return jsonify({"success": False, "error": "Write the message first."}), 400
            today = datetime.utcnow().strftime("%Y-%m-%d")
            if c.execute("SELECT COUNT(*) FROM pg_broadcasts WHERE page_id=? AND created_at>=?", (pid, today)).fetchone()[0] >= int(_setting("daily_broadcasts")):
                return jsonify({"success": False, "error": "You have used today's message limit for this page."}), 429
            cond = {"all": "status<>'cancelled'", "confirmed": "status IN ('confirmed','checked_in')", "not_checked_in": "status IN ('pending','confirmed')"}[aud]
            rows = c.execute(f"SELECT code, phone FROM pg_entries WHERE page_id=? AND consent=1 AND phone<>'' AND kind<>'waitlist' AND {cond} LIMIT 500", (pid,)).fetchall()
            sent = failed = 0
            for r in rows:
                text = f"{msg} {_base()}/p/{p['slug']}/stop?c={r['code']} to stop"
                try:
                    ok = _d["sms"](r["phone"], text)
                except Exception:
                    ok = False
                sent += 1 if ok else 0
                failed += 0 if ok else 1
            c.execute("INSERT INTO pg_broadcasts(page_id,audience,message,sent,failed,created_at) VALUES(?,?,?,?,?,?)", (pid, aud, msg, sent, failed, _now()))
            return jsonify({"success": True, "sent": sent, "failed": failed, "skipped_no_consent": c.execute("SELECT COUNT(*) FROM pg_entries WHERE page_id=? AND consent=0", (pid,)).fetchone()[0]})
        finally:
            c.close()

    @app.route("/api/pages/<int:pid>/entries.csv", methods=["GET"], endpoint="pg_csv")
    @login_required
    def pg_csv(pid):
        c = _conn()
        try:
            p = own(c, pid)
            if not p:
                return Response("Not found", 404)
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Code", "Name", "Phone", "Email", "Type", "Qty", "Amount", "Status", "Items", "Note", "Referred by", "Messages OK", "Signed up", "Checked in"])
            for r in c.execute("SELECT * FROM pg_entries WHERE page_id=? ORDER BY id", (pid,)):
                items = "; ".join(f"{i['qty']}x {i['name']}" for i in _jl(r["items"], []))
                w.writerow([(("'" + str(v)) if v and str(v)[0] in "=+-@" and not re.match(r"^\+\d{8,15}$", str(v)) else v) for v in [r["code"], r["name"], r["phone"], r["email"], r["kind"], r["qty"], r["amount"], r["status"], items, r["note"], r["ref"], "yes" if r["consent"] else "no", r["created_at"], r["checked_in_at"]]])
            out = Response(buf.getvalue(), mimetype="text/csv")
            out.headers["Content-Disposition"] = f'attachment; filename="{p["slug"]}-list.csv"'
            return out
        finally:
            c.close()

    # ---------------- admin
    @app.route("/api/admin/pages/summary", methods=["GET"], endpoint="admin_pg_summary")
    @admin_required
    def admin_summary():
        c = _conn()
        try:
            one = lambda q, a=(): c.execute(q, a).fetchone()[0] or 0
            rows = [_page_row(r) for r in c.execute("SELECT * FROM pg_pages")]
            ph = {}
            for p in rows:
                ph[_phase(p)] = ph.get(_phase(p), 0) + 1
            kinds = {r["kind"]: r["n"] for r in c.execute("SELECT kind, COUNT(*) n FROM pg_pages GROUP BY kind")}
            since = (datetime.utcnow() - timedelta(days=29)).strftime("%Y-%m-%d")
            ser = {r["d"]: r["n"] for r in c.execute("SELECT substr(created_at,1,10) d, COUNT(*) n FROM pg_entries WHERE created_at>=? GROUP BY d", (since,))}
            days = [(datetime.utcnow() - timedelta(days=29 - i)).strftime("%Y-%m-%d") for i in range(30)]
            top = [dict(r) for r in c.execute("SELECT p.id, p.slug, p.title, p.kind, p.views, (SELECT COUNT(*) FROM pg_entries e WHERE e.page_id=p.id) n FROM pg_pages p ORDER BY n DESC LIMIT 8")]
            return jsonify({"success": True, "pages": len(rows), "phases": ph, "kinds": kinds, "entries": one("SELECT COUNT(*) FROM pg_entries"), "checked": one("SELECT COUNT(*) FROM pg_entries WHERE status='checked_in'"),
                            "reports": one("SELECT COUNT(*) FROM pg_reports"), "broadcasts": one("SELECT COUNT(*) FROM pg_broadcasts"), "series": [{"d": d, "n": ser.get(d, 0)} for d in days], "top": top,
                            "settings": {k: _setting(k) for k in DEFAULTS}})
        finally:
            c.close()

    @app.route("/api/admin/pages/list", methods=["GET"], endpoint="admin_pg_list")
    @admin_required
    def admin_list():
        q = "%" + _clean(request.args.get("q"), 40).lower() + "%"
        c = _conn()
        try:
            rows = [dict(r) for r in c.execute("SELECT p.id, p.user_id, p.slug, p.title, p.kind, p.status, p.admin_hold, p.views, p.created_at, (SELECT COUNT(*) FROM pg_entries e WHERE e.page_id=p.id) entries, "
                                               "(SELECT COUNT(*) FROM pg_reports r WHERE r.page_id=p.id) reports FROM pg_pages p WHERE lower(p.title) LIKE ? OR lower(p.slug) LIKE ? ORDER BY p.id DESC LIMIT 200", (q, q))]
            return jsonify({"success": True, "items": rows})
        finally:
            c.close()

    @app.route("/api/admin/pages/<int:pid>/status", methods=["POST"], endpoint="admin_pg_status")
    @admin_required
    def admin_status(pid):
        hold = 1 if (request.get_json(silent=True) or {}).get("hold") else 0
        c = _conn()
        try:
            c.execute("UPDATE pg_pages SET admin_hold=? WHERE id=?", (hold, pid))
            if not hold:
                c.execute("DELETE FROM pg_reports WHERE page_id=?", (pid,))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/admin/pages/settings", methods=["GET", "POST"], endpoint="admin_pg_settings")
    @admin_required
    def admin_settings():
        c = _conn()
        try:
            if request.method == "POST":
                b = request.get_json(silent=True) or {}
                for k in DEFAULTS:
                    if k in b:
                        v = str(b[k]).strip()
                        if k in ("enabled", "sms_enabled"):
                            v = "1" if b[k] in (True, 1, "1", "true") else "0"
                        elif k in ("max_pages", "daily_broadcasts"):
                            v = str(max(1, min(1000, int(float(v or 0)))))
                        elif k == "base_url":
                            v = v.rstrip("/") if re.match(r"^https?://\S+$", v) or v == "" else ""
                        c.execute("INSERT INTO pg_settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
            return jsonify({"success": True, "settings": {k: _setting(k) for k in DEFAULTS}, "sms_available": bool(_d.get("sms"))})
        finally:
            c.close()

    @app.route("/admin_pages.js", methods=["GET"], endpoint="pg_admin_js")
    def admin_js():
        t = _read("admin_pages.js")
        return Response(t, mimetype="application/javascript", headers={"Cache-Control": "no-cache"}) if t else Response("/* admin_pages.js not found */", 404, mimetype="application/javascript")

    return {}
