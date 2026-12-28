"""Net365 Digital Business Cards: create a card, share it by QR or link, exchange cards, keep contacts in a mini-CRM.

Public (no login):
  GET  /c/<slug>                  the card page (mobile first).  ?s=<token> marks a personal share link as opened
  GET  /c/<slug>.vcf              "Save contact" file (only the details the owner made public)
  GET  /c/<slug>/qr.svg|qr.png    QR code that opens the card
  POST /api/cards/public/<slug>/exchange   a visitor shares their own details back (rate limited)
  POST /api/cards/public/<slug>/report     report a card
Signed in (same session cookie as the rest of Net365):
  GET  /cards                                      "My Card & Contacts" page
  GET/POST /api/cards/me                           read / create / update my card
  GET  /api/cards/me/stats                         views, scans, saves, exchanges, 14-day trend
  GET/POST /api/cards/contacts   PATCH/DELETE /api/cards/contacts/<id>   GET /api/cards/contacts.csv
  POST /api/cards/contacts/save-card               save somebody's card into my contacts   {slug}
  POST /api/cards/exchange/<slug>                  swap cards: they get mine, I get theirs
  POST /api/cards/send                             make a personal share link, optionally SMS it  {phone, slug?, via}
Admin:
  GET  /api/admin/cards/summary | /list     POST /api/admin/cards/<id>/status     GET/POST /api/admin/cards/settings
  GET  /admin_cards.js                      the admin tab (installs itself)

Privacy: phone and email are shown only if the owner switches them on. Raw IP addresses are never stored.
SMS is OFF until an admin turns it on (each SMS costs money). WhatsApp sharing is a free wa.me link the sender taps.
"""
import csv
import hashlib
import html
import io
import json
import logging
import os
import re
import secrets
import sqlite3
import time
from datetime import datetime, timedelta

from flask import Response, g, jsonify, request

log = logging.getLogger("net365.cards")
_d = {}
HERE = os.path.dirname(os.path.abspath(__file__))
RESERVED = {"admin", "api", "app", "login", "signup", "register", "cards", "card", "net365", "support", "help", "static", "me", "new", "qr", "c", "www", "mail", "root"}
THEMES = {
    "indigo": ("#312e81", "#6366f1", "#22d3ee"),
    "emerald": ("#064e3b", "#10b981", "#a7f3d0"),
    "sunset": ("#7c2d12", "#f97316", "#fde68a"),
    "royal": ("#3b0764", "#a855f7", "#f0abfc"),
    "ocean": ("#0c4a6e", "#0ea5e9", "#bae6fd"),
    "slate": ("#0f172a", "#475569", "#e2e8f0"),
    "akwete": ("#1c1917", "#b45309", "#fbbf24"),
}
DEFAULTS = {"enabled": "1", "sms_enabled": "0", "daily_sends": "20", "max_contacts": "2000", "base_url": ""}
_views_seen = {}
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


def _schema():
    c = _conn()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS biz_cards (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL UNIQUE, slug TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL, title TEXT, business TEXT, tagline TEXT, about TEXT,
        phone TEXT, whatsapp TEXT, email TEXT, website TEXT, address TEXT, city TEXT,
        links TEXT DEFAULT '[]', theme TEXT DEFAULT 'indigo', logo_url TEXT,
        show_phone INTEGER DEFAULT 1, show_email INTEGER DEFAULT 0, visible INTEGER DEFAULT 1,
        status TEXT DEFAULT 'active', views INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS card_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT, card_id INTEGER NOT NULL, kind TEXT NOT NULL, src TEXT, who INTEGER, ip_hash TEXT, created_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_card_events ON card_events(card_id, kind, created_at);
    CREATE TABLE IF NOT EXISTS card_shares (
        id INTEGER PRIMARY KEY AUTOINCREMENT, card_id INTEGER NOT NULL, token TEXT NOT NULL UNIQUE, channel TEXT, recipient TEXT,
        sent_by INTEGER, created_at TEXT, opened_at TEXT, open_count INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS card_contacts (
        id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id INTEGER NOT NULL, card_id INTEGER, name TEXT NOT NULL, title TEXT, business TEXT,
        phone TEXT, email TEXT, notes TEXT, tags TEXT, source TEXT, follow_up TEXT, created_at TEXT, updated_at TEXT);
    CREATE UNIQUE INDEX IF NOT EXISTS uq_card_contact ON card_contacts(owner_id, card_id) WHERE card_id IS NOT NULL;
    CREATE INDEX IF NOT EXISTS idx_card_contacts_owner ON card_contacts(owner_id, created_at);
    CREATE TABLE IF NOT EXISTS card_reports (id INTEGER PRIMARY KEY AUTOINCREMENT, card_id INTEGER NOT NULL, reason TEXT, ip_hash TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS card_settings (k TEXT PRIMARY KEY, v TEXT);
    """)
    c.close()


def _setting(k):
    c = _conn()
    try:
        r = c.execute("SELECT v FROM card_settings WHERE k=?", (k,)).fetchone()
        return r[0] if r else DEFAULTS[k]
    finally:
        c.close()


def _enabled():
    return _setting("enabled") == "1"


def _ip():
    ip = (request.headers.get("X-Forwarded-For") or request.remote_addr or "").split(",")[0].strip()
    salt = datetime.utcnow().strftime("%Y-%m-%d") + str(_d.get("salt"))
    return hashlib.sha256((ip + salt).encode()).hexdigest()[:20]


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


def _base():
    b = (_setting("base_url") or os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    return b or request.host_url.rstrip("/")


def _phone(v):
    """Normalise Nigerian numbers to +234...; keep other international numbers as +digits."""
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


def _clean(v, n):
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(v or "")).strip()[:n]


def _url(v):
    v = _clean(v, 300)
    if not v:
        return ""
    if not re.match(r"^https?://", v, re.I):
        v = "https://" + v
    return v if re.match(r"^https?://[^\s<>\"']+\.[^\s<>\"']+$", v, re.I) else ""


def _email(v):
    v = _clean(v, 120).lower()
    return v if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", v) else ""


def _slugify(s):
    s = re.sub(r"[^a-z0-9]+", "-", str(s or "").lower()).strip("-")[:32]
    return s


def _free_slug(c, base, own_id=None):
    base = _slugify(base) or "card"
    if len(base) < 3:
        base += "-card"
    cand, i = base, 1
    while True:
        r = c.execute("SELECT id FROM biz_cards WHERE slug=?", (cand,)).fetchone()
        if cand not in RESERVED and (not r or r["id"] == own_id):
            return cand
        i += 1
        cand = f"{base}-{i}"[:40] if i < 50 else f"{base}-{secrets.token_hex(2)}"


def _row(r):
    d = dict(r)
    try:
        d["links"] = json.loads(d.get("links") or "[]")
    except Exception:
        d["links"] = []
    return d


def _card_by_slug(c, slug):
    r = c.execute("SELECT * FROM biz_cards WHERE slug=?", (str(slug).lower(),)).fetchone()
    return _row(r) if r else None


def _public(card):
    """What a stranger may see."""
    return {"slug": card["slug"], "display_name": card["display_name"], "title": card["title"], "business": card["business"], "tagline": card["tagline"],
            "about": card["about"], "phone": card["phone"] if card["show_phone"] else "", "whatsapp": card["whatsapp"] if card["show_phone"] else "",
            "email": card["email"] if card["show_email"] else "", "website": card["website"], "address": card["address"], "city": card["city"],
            "links": card["links"], "theme": card["theme"], "logo_url": card["logo_url"]}


def _event(c, card_id, kind, src=None, who=None):
    c.execute("INSERT INTO card_events(card_id,kind,src,who,ip_hash,created_at) VALUES(?,?,?,?,?,?)", (card_id, kind, (src or "")[:20], who, _ip(), _now()))


def _uid():
    return getattr(g, "current_user_id", None)


def _json_only():
    return request.is_json


# ------------------------------------------------------------------ vcard + qr
def _vesc(s):
    return str(s or "").replace("\\", "\\\\").replace("\n", "\\n").replace(",", "\\,").replace(";", "\\;")


def _vcard(card, url):
    p = _public(card)
    name = p["display_name"]
    parts = name.split(" ", 1)
    L = ["BEGIN:VCARD", "VERSION:3.0", f"N:{_vesc(parts[1] if len(parts) > 1 else '')};{_vesc(parts[0])};;;", f"FN:{_vesc(name)}"]
    if p["business"]:
        L.append(f"ORG:{_vesc(p['business'])}")
    if p["title"]:
        L.append(f"TITLE:{_vesc(p['title'])}")
    if p["phone"]:
        L.append(f"TEL;TYPE=CELL:{p['phone']}")
    if p["whatsapp"] and p["whatsapp"] != p["phone"]:
        L.append(f"TEL;TYPE=WORK:{p['whatsapp']}")
    if p["email"]:
        L.append(f"EMAIL;TYPE=INTERNET:{_vesc(p['email'])}")
    if p["website"]:
        L.append(f"URL:{p['website']}")
    if p["address"] or p["city"]:
        L.append(f"ADR;TYPE=WORK:;;{_vesc(p['address'])};{_vesc(p['city'])};;;Nigeria")
    L.append(f"NOTE:{_vesc('Net365 digital card ' + url)}")
    L.append("END:VCARD")
    return "\r\n".join(L) + "\r\n"


def _qr(url, theme, fmt):
    try:
        import segno
    except Exception:
        return None
    dark = THEMES.get(theme, THEMES["indigo"])[0]
    q = segno.make(url, error="h", micro=False)
    buf = io.BytesIO()
    if fmt == "svg":
        q.save(buf, kind="svg", scale=8, border=2, dark=dark, light="#ffffff", xmldecl=False, svgns=True)
    else:
        q.save(buf, kind="png", scale=12, border=3, dark=dark, light="#ffffff")
    return buf.getvalue()


# ------------------------------------------------------------------ public page
def _page(card, url, share_token, owner_ref):
    p = _public(card)
    c1, c2, c3 = THEMES.get(p["theme"], THEMES["indigo"])
    e = lambda s: html.escape(str(s or ""), quote=True)
    initials = "".join(w[0] for w in p["display_name"].split()[:2]).upper() or "N"
    avatar = f'<img src="{e(p["logo_url"])}" alt="" onerror="this.remove()">' if p["logo_url"] and re.match(r"^https?://", p["logo_url"]) else e(initials)
    wa = re.sub(r"\D", "", p["whatsapp"] or p["phone"] or "")
    btn = []
    if p["phone"]:
        btn.append(f'<a class="b" href="tel:{e(p["phone"])}">Call</a>')
    if wa:
        btn.append(f'<a class="b wa" href="https://wa.me/{wa}" rel="noopener">WhatsApp</a>')
    if p["email"]:
        btn.append(f'<a class="b" href="mailto:{e(p["email"])}">Email</a>')
    if p["website"]:
        btn.append(f'<a class="b" href="{e(p["website"])}" rel="noopener nofollow" target="_blank">Website</a>')
    maps = ""
    if p["address"] or p["city"]:
        q = (p["address"] + " " + p["city"]).strip()
        maps = f'<a class="row" href="https://www.google.com/maps/search/?api=1&query={html.escape(q.replace(" ", "+"))}" target="_blank" rel="noopener">📍 {e(q)}</a>'
    links = "".join(f'<a class="row" href="{e(l.get("url"))}" target="_blank" rel="noopener nofollow">🔗 {e(l.get("label") or l.get("url"))}</a>' for l in p["links"] if l.get("url"))
    cta = f'{_base()}/?ref={html.escape(owner_ref)}&card={e(p["slug"])}' if owner_ref else _base()
    sub = " · ".join(x for x in [p["title"], p["business"]] if x)
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="robots" content="noindex"><title>{e(p['display_name'])}{' - ' + e(p['business']) if p['business'] else ''}</title>
<meta property="og:title" content="{e(p['display_name'])}"><meta property="og:description" content="{e(p['tagline'] or sub or 'Digital business card on Net365')}">
<style>*{{box-sizing:border-box}}body{{margin:0;font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:#f1f5f9;color:#0f172a}}
.w{{max-width:440px;margin:0 auto;min-height:100vh;background:#fff;box-shadow:0 0 40px rgba(0,0,0,.08)}}
.h{{background:linear-gradient(140deg,{c1},{c2});color:#fff;padding:38px 24px 64px;text-align:center;position:relative;overflow:hidden}}
.h:after{{content:"";position:absolute;inset:0;background:radial-gradient(400px 160px at 100% 0,{c3}66,transparent 60%)}}
.av{{width:92px;height:92px;border-radius:50%;background:#ffffff26;border:3px solid #ffffff80;margin:0 auto 12px;display:flex;align-items:center;justify-content:center;font-size:34px;font-weight:800;overflow:hidden;position:relative;z-index:1}}.av img{{width:100%;height:100%;object-fit:cover}}
h1{{margin:0;font-size:24px;position:relative;z-index:1}}.s{{opacity:.85;margin-top:4px;position:relative;z-index:1}}.t{{margin-top:10px;font-style:italic;opacity:.9;position:relative;z-index:1}}
.c{{margin:-36px 16px 0;position:relative;z-index:2}}.bs{{display:grid;grid-template-columns:repeat(auto-fit,minmax(90px,1fr));gap:8px;margin-bottom:12px}}
.b{{display:block;text-align:center;padding:12px 8px;border-radius:12px;background:#fff;border:1px solid #e2e8f0;color:{c1};font-weight:700;text-decoration:none;box-shadow:0 4px 14px rgba(0,0,0,.08)}}.wa{{background:#16a34a;color:#fff;border-color:#16a34a}}
.save{{display:block;width:100%;text-align:center;padding:14px;border-radius:12px;background:{c1};color:#fff;font-weight:700;text-decoration:none;margin-bottom:10px;border:0;font-size:15px;cursor:pointer}}
.row{{display:block;padding:12px 14px;border:1px solid #e2e8f0;border-radius:12px;margin:8px 0;color:#0f172a;text-decoration:none;font-size:14px;word-break:break-word}}
.ab{{padding:6px 18px;color:#475569;font-size:14px;line-height:1.5;white-space:pre-line}}
.ex{{margin:14px 16px;padding:14px;border-radius:14px;background:#f8fafc;border:1px solid #e2e8f0}}.ex h3{{margin:0 0 4px;font-size:15px}}.ex p{{margin:0 0 10px;font-size:12.5px;color:#64748b}}
.ex input{{width:100%;padding:11px;border:1px solid #cbd5e1;border-radius:10px;margin:4px 0;font-size:14px}}.ex button{{width:100%;padding:12px;border:0;border-radius:10px;background:{c2};color:#fff;font-weight:700;font-size:14px;cursor:pointer;margin-top:6px}}
.ft{{text-align:center;padding:18px 16px 28px;font-size:12.5px;color:#64748b}}.ft a{{color:{c1};font-weight:700}}.ok{{color:#16a34a;font-weight:700;font-size:13px;margin-top:8px}}.rp{{color:#94a3b8;font-size:11px;background:none;border:0;cursor:pointer}}</style></head><body>
<div class="w"><div class="h"><div class="av">{avatar}</div><h1>{e(p['display_name'])}</h1><div class="s">{e(sub)}</div>{f'<div class="t">{e(p["tagline"])}</div>' if p['tagline'] else ''}</div>
<div class="c"><div class="bs">{''.join(btn)}</div><a class="save" href="/c/{e(p['slug'])}.vcf" data-ev="save">Save contact</a>{maps}{links}</div>
{f'<div class="ab">{e(p["about"])}</div>' if p['about'] else ''}
<div class="ex" id="nx" style="display:none"><h3>You are signed in to Net365</h3><p id="nxp">Swap cards and keep this contact in your Net365 contacts.</p><button id="nxb">Swap cards</button><div id="nxm"></div></div>
<div class="ex" id="ex"><h3>Send me your details</h3><p>Share your name and number with {e(p['display_name'].split()[0])}. They will have it saved on their phone.</p>
<input id="xn" placeholder="Your name" maxlength="80" autocomplete="name"><input id="xp" placeholder="Phone number" inputmode="tel" maxlength="20" autocomplete="tel"><input id="xb" placeholder="Business (optional)" maxlength="80">
<button id="xs">Send my details</button><div id="xm"></div></div>
<div class="ft">Want a card like this? <a href="{cta}">Create your free Net365 card</a><br><button class="rp" id="rp">Report this card</button><br><span style="opacity:.7">Powered by Net365</span></div></div>
<script>var S="{html.escape(p['slug'])}",T="{html.escape(share_token or '')}";
function j(u,b){{return fetch(u,{{method:'POST',headers:{{'Content-Type':'application/json'}},body:JSON.stringify(b)}}).then(function(r){{return r.json()}})}}
document.getElementById('xs').onclick=function(){{var n=xn.value.trim(),p=xp.value.trim();if(!n||!p){{xm.innerHTML='<div style="color:#dc2626;font-size:13px">Add your name and number.</div>';return}}
j('/api/cards/public/'+S+'/exchange',{{name:n,phone:p,business:xb.value.trim(),token:T}}).then(function(r){{xm.innerHTML=r.success?'<div class="ok">Sent. They now have your details.</div>':'<div style="color:#dc2626;font-size:13px">'+(r.error||'Could not send')+'</div>'}})}};
fetch('/api/cards/me',{{credentials:'same-origin'}}).then(function(r){{return r.ok?r.json():null}}).then(function(m){{if(!m||!m.success)return;if(m.card&&m.card.slug===S)return;var b=document.getElementById('nxb');document.getElementById('nx').style.display='block';
if(!m.card){{document.getElementById('nxp').textContent='Save this contact in Net365. Create your own card to swap details.';b.textContent='Save to my contacts'}}
b.onclick=function(){{j(m.card?'/api/cards/exchange/'+S:'/api/cards/contacts/save-card',{{slug:S}}).then(function(r){{document.getElementById('nxm').innerHTML=r.success?'<div class="ok">Done. '+(m.card?'Your card was sent and theirs is saved.':'Saved to your contacts.')+(m.card?'':' <a href="/cards">Create your card</a>')+'</div>':'<div style="color:#dc2626;font-size:13px">'+(r.error||'Failed')+'</div>'}})}}}}).catch(function(){{}});
document.getElementById('rp').onclick=function(){{var r=prompt('What is wrong with this card?');if(r)j('/api/cards/public/'+S+'/report',{{reason:r}}).then(function(){{alert('Thank you. We will review it.')}})}};
</script></body></html>"""


# ------------------------------------------------------------------ init
def init_cards(app, db, login_required, admin_required, sms_sender=None):
    """sms_sender(phone_e164, message) -> bool.  Optional; only used when an admin turns SMS on."""
    _d["db"] = db
    _d["sms"] = sms_sender
    _d["salt"] = os.getenv("CARDS_SALT") or secrets.token_hex(8)
    _schema()

    def off():
        return jsonify({"success": False, "error": "Business cards are switched off right now."}), 503

    # ---------------- public
    @app.route("/c/<slug>", methods=["GET"], endpoint="card_page")
    def card_page(slug):
        if slug.endswith(".vcf"):
            return card_vcf(slug[:-4])
        if not _enabled():
            return Response("Business cards are switched off right now.", 503)
        c = _conn()
        try:
            card = _card_by_slug(c, slug)
            if not card or card["status"] != "active" or not card["visible"]:
                return Response("<h2 style='font-family:system-ui;text-align:center;margin-top:20vh'>This card is not available.</h2>", 404, mimetype="text/html")
            tok = request.args.get("s", "")[:40]
            src = "share" if tok else (request.args.get("src") or "link")[:12]
            key = (card["id"], _ip())
            if time.time() - _views_seen.get(key, 0) > 1800:
                _views_seen[key] = time.time()
                if len(_views_seen) > 20000:
                    _views_seen.clear()
                c.execute("UPDATE biz_cards SET views=views+1 WHERE id=?", (card["id"],))
                _event(c, card["id"], "scan" if src == "qr" else "view", src)
            if tok:
                c.execute("UPDATE card_shares SET open_count=open_count+1, opened_at=COALESCE(opened_at,?) WHERE token=? AND card_id=?", (_now(), tok, card["id"]))
            ref = c.execute("SELECT referral_code FROM users WHERE id=?", (card["user_id"],)).fetchone()
            resp = Response(_page(card, f"{_base()}/c/{card['slug']}", tok, (ref[0] if ref and ref[0] else "")), mimetype="text/html")
            resp.headers["Cache-Control"] = "no-store"
            return resp
        finally:
            c.close()

    @app.route("/c/<slug>.vcf", methods=["GET"], endpoint="card_vcf_route")
    def card_vcf(slug):
        if not _enabled():
            return off()
        c = _conn()
        try:
            card = _card_by_slug(c, slug)
            if not card or card["status"] != "active" or not card["visible"]:
                return Response("Not found", 404)
            _event(c, card["id"], "save", "vcf")
            r = Response(_vcard(card, f"{_base()}/c/{card['slug']}"), mimetype="text/vcard")
            r.headers["Content-Disposition"] = f'attachment; filename="{card["slug"]}.vcf"'
            return r
        finally:
            c.close()

    @app.route("/c/<slug>/qr.<fmt>", methods=["GET"], endpoint="card_qr")
    def card_qr(slug, fmt):
        if fmt not in ("svg", "png"):
            return Response("Not found", 404)
        c = _conn()
        try:
            card = _card_by_slug(c, slug)
        finally:
            c.close()
        if not card or card["status"] != "active":
            return Response("Not found", 404)
        data = _qr(f"{_base()}/c/{card['slug']}?src=qr", card["theme"], fmt)
        if data is None:
            return Response("QR needs the 'segno' package: pip install segno", 501)
        r = Response(data, mimetype="image/svg+xml" if fmt == "svg" else "image/png")
        r.headers["Cache-Control"] = "public, max-age=3600"
        if request.args.get("dl"):
            r.headers["Content-Disposition"] = f'attachment; filename="{card["slug"]}-qr.{fmt}"'
        return r

    @app.route("/api/cards/public/<slug>/exchange", methods=["POST"], endpoint="card_pub_exchange")
    def pub_exchange(slug):
        if not _enabled():
            return off()
        if not _json_only():
            return jsonify({"success": False, "error": "Bad request"}), 400
        b = request.get_json(silent=True) or {}
        if _clean(b.get("website"), 5):  # honeypot field, never shown to people
            return jsonify({"success": True})
        if not _limit(("ex", _ip()), 5, 3600):
            return jsonify({"success": False, "error": "Too many sends. Try again later."}), 429
        name, phone = _clean(b.get("name"), 80), _phone(b.get("phone"))
        if not name or not phone:
            return jsonify({"success": False, "error": "Add your name and a valid phone number."}), 400
        c = _conn()
        try:
            card = _card_by_slug(c, slug)
            if not card or card["status"] != "active":
                return jsonify({"success": False, "error": "Card not found"}), 404
            n = c.execute("SELECT COUNT(*) FROM card_contacts WHERE owner_id=?", (card["user_id"],)).fetchone()[0]
            if n >= int(_setting("max_contacts")):
                return jsonify({"success": False, "error": "This inbox is full."}), 409
            if c.execute("SELECT 1 FROM card_contacts WHERE owner_id=? AND phone=? AND source='exchange'", (card["user_id"], phone)).fetchone():
                return jsonify({"success": True})
            c.execute("INSERT INTO card_contacts(owner_id,name,business,phone,notes,source,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?)",
                      (card["user_id"], name, _clean(b.get("business"), 80), phone, "Shared their details from your card page", "exchange", _now(), _now()))
            _event(c, card["id"], "exchange", "web")
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/cards/public/<slug>/report", methods=["POST"], endpoint="card_pub_report")
    def pub_report(slug):
        if not _limit(("rp", _ip()), 5, 3600):
            return jsonify({"success": False, "error": "Too many reports"}), 429
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            card = _card_by_slug(c, slug)
            if card:
                c.execute("INSERT INTO card_reports(card_id,reason,ip_hash,created_at) VALUES(?,?,?,?)", (card["id"], _clean(b.get("reason"), 300), _ip(), _now()))
            return jsonify({"success": True})
        finally:
            c.close()

    # ---------------- signed in
    @app.route("/cards", methods=["GET"], endpoint="cards_home")
    def cards_home():
        p = os.path.join(HERE, "net365_cards_page.html")
        if not os.path.exists(p):
            return Response("net365_cards_page.html not found next to net365_cards.py", 404)
        with open(p, "rb") as fh:
            r = Response(fh.read(), mimetype="text/html")
        r.headers["Cache-Control"] = "no-cache"
        return r

    def mine(c):
        r = c.execute("SELECT * FROM biz_cards WHERE user_id=?", (_uid(),)).fetchone()
        return _row(r) if r else None

    def card_payload(card):
        d = dict(card)
        u = f"{_base()}/c/{card['slug']}"
        d["url"] = u
        d["qr_svg"] = f"/c/{card['slug']}/qr.svg"
        d["qr_png"] = f"/c/{card['slug']}/qr.png?dl=1"
        d["wa_share"] = "https://wa.me/?text=" + __import__("urllib.parse").parse.quote(f"{card['display_name']}{' - ' + card['business'] if card['business'] else ''}\nMy digital business card: {u}", safe="")
        return d

    @app.route("/api/cards/me", methods=["GET", "POST"], endpoint="cards_me")
    @login_required
    def cards_me():
        if not _enabled():
            return off()
        c = _conn()
        try:
            card = mine(c)
            if request.method == "GET":
                u = c.execute("SELECT full_name, phone, email FROM users WHERE id=?", (_uid(),)).fetchone()
                return jsonify({"success": True, "card": card_payload(card) if card else None, "themes": list(THEMES),
                                "defaults": {"display_name": u["full_name"] if u else "", "phone": (u["phone"] if u else "") or "", "email": (u["email"] if u else "") or ""}})
            if not _json_only():
                return jsonify({"success": False, "error": "Bad request"}), 400
            b = request.get_json(silent=True) or {}
            name = _clean(b.get("display_name"), 80)
            if not name:
                return jsonify({"success": False, "error": "Your name is required."}), 400
            phone, wa = _phone(b.get("phone")), _phone(b.get("whatsapp"))
            if _clean(b.get("phone"), 30) and not phone:
                return jsonify({"success": False, "error": "That phone number does not look right."}), 400
            if _clean(b.get("email"), 120) and not _email(b.get("email")):
                return jsonify({"success": False, "error": "That email does not look right."}), 400
            links = []
            for l in (b.get("links") or [])[:6]:
                u_ = _url((l or {}).get("url"))
                if u_:
                    links.append({"label": _clean((l or {}).get("label"), 40), "url": u_})
            theme = b.get("theme") if b.get("theme") in THEMES else "indigo"
            logo = _clean(b.get("logo_url"), 300)
            logo = logo if re.match(r"^https?://", logo or "") else ""
            vals = (name, _clean(b.get("title"), 80), _clean(b.get("business"), 80), _clean(b.get("tagline"), 120), _clean(b.get("about"), 500), phone, wa or phone,
                    _email(b.get("email")), _url(b.get("website")), _clean(b.get("address"), 150), _clean(b.get("city"), 60), json.dumps(links), theme, logo,
                    1 if b.get("show_phone", True) else 0, 1 if b.get("show_email") else 0, 1 if b.get("visible", True) else 0)
            if card:
                slug = card["slug"]
                want = _slugify(b.get("slug") or "")
                if want and want != slug:
                    if len(want) < 3 or want in RESERVED or c.execute("SELECT 1 FROM biz_cards WHERE slug=? AND id<>?", (want, card["id"])).fetchone():
                        return jsonify({"success": False, "error": "That link name is taken or not allowed."}), 409
                    slug = want
                c.execute("UPDATE biz_cards SET slug=?, display_name=?, title=?, business=?, tagline=?, about=?, phone=?, whatsapp=?, email=?, website=?, address=?, city=?, links=?, theme=?, logo_url=?, show_phone=?, show_email=?, visible=?, updated_at=? WHERE id=?",
                          (slug,) + vals + (_now(), card["id"]))
            else:
                want = _slugify(b.get("slug") or "")
                if want and (len(want) < 3 or want in RESERVED or c.execute("SELECT 1 FROM biz_cards WHERE slug=?", (want,)).fetchone()):
                    return jsonify({"success": False, "error": "That link name is taken or not allowed."}), 409
                slug = want or _free_slug(c, vals[2] or name)
                c.execute("INSERT INTO biz_cards(user_id,slug,display_name,title,business,tagline,about,phone,whatsapp,email,website,address,city,links,theme,logo_url,show_phone,show_email,visible,created_at,updated_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (_uid(), slug) + vals + (_now(), _now()))
            return jsonify({"success": True, "card": card_payload(mine(c))})
        finally:
            c.close()

    @app.route("/api/cards/me/stats", methods=["GET"], endpoint="cards_stats")
    @login_required
    def cards_stats():
        c = _conn()
        try:
            card = mine(c)
            if not card:
                return jsonify({"success": True, "stats": None})
            k = {r["kind"]: r["n"] for r in c.execute("SELECT kind, COUNT(*) n FROM card_events WHERE card_id=? GROUP BY kind", (card["id"],))}
            since = (datetime.utcnow() - timedelta(days=13)).strftime("%Y-%m-%d")
            ser = {r["d"]: r["n"] for r in c.execute("SELECT substr(created_at,1,10) d, COUNT(*) n FROM card_events WHERE card_id=? AND kind IN ('view','scan') AND created_at>=? GROUP BY d", (card["id"], since))}
            days = [(datetime.utcnow() - timedelta(days=13 - i)).strftime("%Y-%m-%d") for i in range(14)]
            sh = c.execute("SELECT COUNT(*) n, SUM(CASE WHEN open_count>0 THEN 1 ELSE 0 END) o FROM card_shares WHERE card_id=?", (card["id"],)).fetchone()
            return jsonify({"success": True, "stats": {"views": k.get("view", 0) + k.get("scan", 0), "scans": k.get("scan", 0), "saves": k.get("save", 0), "exchanges": k.get("exchange", 0),
                                                        "sent": sh["n"] or 0, "opened": sh["o"] or 0, "series": [{"d": d, "n": ser.get(d, 0)} for d in days]}})
        finally:
            c.close()

    def contact_json(r):
        d = dict(r)
        d["tags"] = [t for t in (d.get("tags") or "").split(",") if t]
        return d

    @app.route("/api/cards/contacts", methods=["GET", "POST"], endpoint="cards_contacts")
    @login_required
    def cards_contacts():
        c = _conn()
        try:
            if request.method == "GET":
                q = _clean(request.args.get("q"), 60).lower()
                rows = [contact_json(r) for r in c.execute("SELECT * FROM card_contacts WHERE owner_id=? ORDER BY created_at DESC, id DESC LIMIT 1000", (_uid(),))]
                if q:
                    rows = [r for r in rows if q in " ".join(str(r.get(k) or "") for k in ("name", "business", "title", "phone", "email", "notes", "tags")).lower()]
                return jsonify({"success": True, "items": rows})
            if not _json_only():
                return jsonify({"success": False, "error": "Bad request"}), 400
            b = request.get_json(silent=True) or {}
            name = _clean(b.get("name"), 80)
            if not name:
                return jsonify({"success": False, "error": "Name is required"}), 400
            if c.execute("SELECT COUNT(*) FROM card_contacts WHERE owner_id=?", (_uid(),)).fetchone()[0] >= int(_setting("max_contacts")):
                return jsonify({"success": False, "error": "Contact limit reached."}), 409
            cur = c.execute("INSERT INTO card_contacts(owner_id,name,title,business,phone,email,notes,tags,source,follow_up,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                            (_uid(), name, _clean(b.get("title"), 80), _clean(b.get("business"), 80), _phone(b.get("phone")), _email(b.get("email")), _clean(b.get("notes"), 500),
                             ",".join(_clean(t, 20) for t in (b.get("tags") or [])[:6] if _clean(t, 20)), "manual", _clean(b.get("follow_up"), 10), _now(), _now()))
            return jsonify({"success": True, "id": cur.lastrowid})
        finally:
            c.close()

    @app.route("/api/cards/contacts/<int:cid>", methods=["PATCH", "DELETE"], endpoint="cards_contact_item")
    @login_required
    def cards_contact_item(cid):
        c = _conn()
        try:
            r = c.execute("SELECT id FROM card_contacts WHERE id=? AND owner_id=?", (cid, _uid())).fetchone()
            if not r:
                return jsonify({"success": False, "error": "Not found"}), 404
            if request.method == "DELETE":
                c.execute("DELETE FROM card_contacts WHERE id=?", (cid,))
                return jsonify({"success": True})
            b = request.get_json(silent=True) or {}
            sets, vals = [], []
            for k, f in (("name", lambda v: _clean(v, 80)), ("title", lambda v: _clean(v, 80)), ("business", lambda v: _clean(v, 80)), ("phone", _phone), ("email", _email),
                         ("notes", lambda v: _clean(v, 500)), ("follow_up", lambda v: _clean(v, 10))):
                if k in b:
                    sets.append(f"{k}=?"); vals.append(f(b[k]))
            if "tags" in b:
                sets.append("tags=?"); vals.append(",".join(_clean(t, 20) for t in (b["tags"] or [])[:6] if _clean(t, 20)))
            if sets:
                c.execute(f"UPDATE card_contacts SET {','.join(sets)}, updated_at=? WHERE id=?", vals + [_now(), cid])
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/cards/contacts.csv", methods=["GET"], endpoint="cards_contacts_csv")
    @login_required
    def cards_contacts_csv():
        c = _conn()
        try:
            buf = io.StringIO()
            w = csv.writer(buf)
            w.writerow(["Name", "Business", "Title", "Phone", "Email", "Tags", "Notes", "Follow up", "Source", "Added"])
            for r in c.execute("SELECT * FROM card_contacts WHERE owner_id=? ORDER BY created_at DESC", (_uid(),)):
                w.writerow([(("'" + str(v)) if v and str(v)[0] in "=+-@" and not re.match(r"^\+\d{8,15}$", str(v)) else v) for v in [r["name"], r["business"], r["title"], r["phone"], r["email"], r["tags"], r["notes"], r["follow_up"], r["source"], r["created_at"]]])
            out = Response(buf.getvalue(), mimetype="text/csv")
            out.headers["Content-Disposition"] = 'attachment; filename="net365_contacts.csv"'
            return out
        finally:
            c.close()

    def save_card_for(c, owner, card, source):
        if card["user_id"] == owner:
            return False
        if c.execute("SELECT 1 FROM card_contacts WHERE owner_id=? AND card_id=?", (owner, card["id"])).fetchone():
            return False
        p = _public(card)
        c.execute("INSERT INTO card_contacts(owner_id,card_id,name,title,business,phone,email,source,created_at,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                  (owner, card["id"], p["display_name"], p["title"], p["business"], p["phone"], p["email"], source, _now(), _now()))
        _event(c, card["id"], "save", "net365", owner)
        return True

    @app.route("/api/cards/contacts/save-card", methods=["POST"], endpoint="cards_save_card")
    @login_required
    def cards_save_card():
        if not _enabled():
            return off()
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            card = _card_by_slug(c, _clean(b.get("slug"), 40))
            if not card or card["status"] != "active":
                return jsonify({"success": False, "error": "Card not found"}), 404
            added = save_card_for(c, _uid(), card, "card")
            return jsonify({"success": True, "added": added})
        finally:
            c.close()

    @app.route("/api/cards/exchange/<slug>", methods=["POST"], endpoint="cards_exchange")
    @login_required
    def cards_exchange(slug):
        if not _enabled():
            return off()
        if not _limit(("xu", _uid()), 40, 3600):
            return jsonify({"success": False, "error": "Slow down a little."}), 429
        c = _conn()
        try:
            theirs, my = _card_by_slug(c, slug), mine(c)
            if not theirs or theirs["status"] != "active":
                return jsonify({"success": False, "error": "Card not found"}), 404
            a = save_card_for(c, _uid(), theirs, "exchange")
            b = save_card_for(c, theirs["user_id"], my, "exchange") if my and my["status"] == "active" else False
            if b:
                _event(c, theirs["id"], "exchange", "net365", _uid())
            return jsonify({"success": True, "saved_theirs": a, "sent_mine": b, "have_card": bool(my)})
        finally:
            c.close()

    @app.route("/api/cards/send", methods=["POST"], endpoint="cards_send")
    @login_required
    def cards_send():
        if not _enabled():
            return off()
        b = request.get_json(silent=True) or {}
        via = b.get("via") if b.get("via") in ("link", "whatsapp", "sms") else "link"
        phone = _phone(b.get("phone"))
        c = _conn()
        try:
            card = mine(c)
            if not card:
                return jsonify({"success": False, "error": "Create your card first."}), 400
            sent_today = c.execute("SELECT COUNT(*) FROM card_shares WHERE sent_by=? AND created_at>=?", (_uid(), datetime.utcnow().strftime("%Y-%m-%d"))).fetchone()[0]
            if sent_today >= int(_setting("daily_sends")):
                return jsonify({"success": False, "error": "You have reached today's sending limit. Try tomorrow."}), 429
            if via in ("sms", "whatsapp") and not phone:
                return jsonify({"success": False, "error": "Enter a valid phone number."}), 400
            tok = secrets.token_urlsafe(8)
            link = f"{_base()}/c/{card['slug']}?s={tok}"
            msg = f"{card['display_name']}{' of ' + card['business'] if card['business'] else ''} shared a digital business card with you: {link}"
            out = {"success": True, "link": link}
            if via == "sms":
                if _setting("sms_enabled") != "1" or not _d.get("sms"):
                    return jsonify({"success": False, "error": "Sending by SMS is not switched on. Use WhatsApp or copy the link."}), 400
                if not _limit(("sms", phone), 2, 86400):
                    return jsonify({"success": False, "error": "That number already received your card today."}), 429
                if not _d["sms"](phone, msg):
                    return jsonify({"success": False, "error": "The SMS could not be sent."}), 502
            if via == "whatsapp":
                out["wa_url"] = f"https://wa.me/{phone.lstrip('+')}?text=" + __import__("urllib.parse").parse.quote(msg, safe="")
            c.execute("INSERT INTO card_shares(card_id,token,channel,recipient,sent_by,created_at) VALUES(?,?,?,?,?,?)", (card["id"], tok, via, phone, _uid(), _now()))
            _event(c, card["id"], "share", via, _uid())
            return jsonify(out)
        finally:
            c.close()

    # ---------------- admin
    @app.route("/api/admin/cards/summary", methods=["GET"], endpoint="admin_cards_summary")
    @admin_required
    def admin_summary():
        c = _conn()
        try:
            one = lambda q, a=(): c.execute(q, a).fetchone()[0] or 0
            w = (datetime.utcnow() - timedelta(days=7)).strftime("%Y-%m-%d")
            ev = {r["kind"]: r["n"] for r in c.execute("SELECT kind, COUNT(*) n FROM card_events WHERE created_at>=? GROUP BY kind", (w,))}
            top = [dict(r) for r in c.execute("SELECT c.id, c.slug, c.display_name, c.business, c.views, (SELECT COUNT(*) FROM card_events e WHERE e.card_id=c.id AND e.kind='exchange') ex FROM biz_cards c ORDER BY c.views DESC LIMIT 8")]
            since = (datetime.utcnow() - timedelta(days=29)).strftime("%Y-%m-%d")
            ser = {r["d"]: r["n"] for r in c.execute("SELECT substr(created_at,1,10) d, COUNT(*) n FROM biz_cards WHERE created_at>=? GROUP BY d", (since,))}
            days = [(datetime.utcnow() - timedelta(days=29 - i)).strftime("%Y-%m-%d") for i in range(30)]
            # signups that came through a card: users referred by a card owner within a day of a card visit is not tracked reliably; report owners' referrals instead
            ref = one("SELECT COUNT(*) FROM users WHERE referred_by IN (SELECT user_id FROM biz_cards)")
            return jsonify({"success": True, "cards": one("SELECT COUNT(*) FROM biz_cards"), "active": one("SELECT COUNT(*) FROM biz_cards WHERE status='active' AND visible=1"),
                            "suspended": one("SELECT COUNT(*) FROM biz_cards WHERE status<>'active'"), "contacts": one("SELECT COUNT(*) FROM card_contacts"),
                            "reports_open": one("SELECT COUNT(*) FROM card_reports"), "week": ev, "shares": one("SELECT COUNT(*) FROM card_shares"),
                            "shares_opened": one("SELECT COUNT(*) FROM card_shares WHERE open_count>0"), "referred_signups": ref, "top": top,
                            "new_cards": [{"d": d, "n": ser.get(d, 0)} for d in days], "settings": {k: _setting(k) for k in DEFAULTS}})
        finally:
            c.close()

    @app.route("/api/admin/cards/list", methods=["GET"], endpoint="admin_cards_list")
    @admin_required
    def admin_list():
        q = "%" + _clean(request.args.get("q"), 40).lower() + "%"
        only = request.args.get("reported")
        c = _conn()
        try:
            sql = ("SELECT c.id, c.user_id, c.slug, c.display_name, c.business, c.phone, c.status, c.visible, c.views, c.created_at, "
                   "(SELECT COUNT(*) FROM card_reports r WHERE r.card_id=c.id) reports FROM biz_cards c WHERE (lower(c.slug) LIKE ? OR lower(c.display_name) LIKE ? OR lower(COALESCE(c.business,'')) LIKE ? OR c.phone LIKE ?) ")
            if only:
                sql += "AND EXISTS (SELECT 1 FROM card_reports r WHERE r.card_id=c.id) "
            sql += "ORDER BY c.id DESC LIMIT 200"
            rows = [dict(r) for r in c.execute(sql, (q, q, q, q))]
            reasons = {}
            for r in c.execute("SELECT card_id, reason FROM card_reports ORDER BY id DESC LIMIT 300"):
                reasons.setdefault(r["card_id"], []).append(r["reason"])
            for r in rows:
                r["reasons"] = reasons.get(r["id"], [])[:3]
            return jsonify({"success": True, "items": rows})
        finally:
            c.close()

    @app.route("/api/admin/cards/<int:cid>/status", methods=["POST"], endpoint="admin_cards_status")
    @admin_required
    def admin_status(cid):
        st = (request.get_json(silent=True) or {}).get("status")
        if st not in ("active", "suspended"):
            return jsonify({"success": False, "error": "Bad status"}), 400
        c = _conn()
        try:
            c.execute("UPDATE biz_cards SET status=? WHERE id=?", (st, cid))
            if st == "active":
                c.execute("DELETE FROM card_reports WHERE card_id=?", (cid,))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/admin/cards/settings", methods=["GET", "POST"], endpoint="admin_cards_settings")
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
                        elif k in ("daily_sends", "max_contacts"):
                            v = str(max(1, min(100000, int(float(v or 0)))))
                        elif k == "base_url":
                            v = v.rstrip("/") if re.match(r"^https?://[^\s]+$", v) or v == "" else ""
                        c.execute("INSERT INTO card_settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
            return jsonify({"success": True, "settings": {k: _setting(k) for k in DEFAULTS}, "sms_available": bool(_d.get("sms"))})
        finally:
            c.close()

    @app.route("/admin_cards.js", methods=["GET"], endpoint="cards_admin_js")
    def admin_js():
        p = os.path.join(HERE, "admin_cards.js")
        if os.path.exists(p):
            with open(p, "rb") as fh:
                r = Response(fh.read(), mimetype="application/javascript")
            r.headers["Cache-Control"] = "no-cache"
            return r
        return Response("/* admin_cards.js not found */", 404, mimetype="application/javascript")

    return {"vcard": _vcard}
