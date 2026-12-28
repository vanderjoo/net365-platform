"""Net365 campaign scoreboard: did this campaign make money?

Switched OFF unless NET365_GROWTH_ENABLED=true. It never posts, sends, spends or touches wallets. It only reads
your users, payments and wallet records, and writes to its own growth_* tables.

How a customer is linked to a campaign (the first campaign wins, and only NEW accounts count):
  web     they open https://your-site/c/<code>, a cookie is kept for 30 days, then they register or sign in
  bot     your bot calls POST /api/growth/bot-start {"wa": "<chat id>", "code": "<code>"} with header X-Bot-Secret
  manual  an admin adds their email or phone (for agents, flyers and shop sign-ups)

Figures are ESTIMATES: contribution uses the Profitability page's assumptions (net365_profit), less referral and
welcome bonuses, cashback and WhatsApp message cost. It is not net profit and it does not prove the campaign
caused the purchases.

Routes
  GET  /c/<code>                                   tracked link (public)
  POST /api/growth/bot-start                       bot only
  GET  /admin_growth.js
  GET  /api/admin/growth                           campaigns with results
  POST /api/admin/growth/campaigns                 create
  POST /api/admin/growth/campaigns/<id>            {status: active|ended}
  POST /api/admin/growth/campaigns/<id>/spend      {amount, kind, spent_on, note}
  GET  /api/admin/growth/campaigns/<id>/spend
  POST /api/admin/growth/spend/<id>/void           keeps the row, stops counting it
  POST /api/admin/growth/campaigns/<id>/customers  {contacts: "a@b.com, 0803..."}
"""
import hmac
import logging
import os
import re
import secrets
import threading
import time
from datetime import date, datetime, timedelta, timezone

from flask import jsonify, redirect, request, send_from_directory

log = logging.getLogger("net365.growth")

COOKIE = "net365_gc"
COOKIE_DAYS = 30
SPEND_KINDS = ("ads", "printing", "agents", "giveaway", "other")
CHANNELS = ("flyer", "facebook", "instagram", "whatsapp", "telegram", "google", "agent", "event", "sms", "email", "other")
NOT_PURCHASES = ("wallet_funding", "wallet_deposit", "transfer", "referral")
BOT_UA = re.compile(r"bot|crawl|spider|preview|facebookexternalhit|whatsapp|telegram|slack|curl|wget|python-requests|headless", re.I)
CODE_RE = re.compile(r"^[a-z0-9-]{3,32}$")
VISITOR_RE = re.compile(r"^[A-Za-z0-9_-]{16,40}$")

_d = {}
_hits = {}
_lock = threading.Lock()


def enabled():
    return os.getenv("NET365_GROWTH_ENABLED", "false").strip().lower() in ("1", "true", "yes", "on")


def _conn():
    return _d["db"].get_db_connection()


def _query(sql, args=()):
    c = _conn()
    try:
        return [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()


def _write(sql, args=()):
    c = _conn()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur
    finally:
        c.close()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _schema():
    c = _conn()
    try:
        for ddl in (
            "CREATE TABLE IF NOT EXISTS growth_campaigns (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT UNIQUE NOT NULL, name TEXT NOT NULL, "
            "segment TEXT, channel TEXT, landing_path TEXT NOT NULL DEFAULT '/', status TEXT NOT NULL DEFAULT 'active', created_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS growth_spend (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER NOT NULL, kind TEXT NOT NULL, "
            "amount REAL NOT NULL, spent_on TEXT NOT NULL, note TEXT, voided INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL)",
            # one row per visitor per campaign per day; no IP address is stored
            "CREATE TABLE IF NOT EXISTS growth_clicks (campaign_id INTEGER NOT NULL, visitor TEXT NOT NULL, day TEXT NOT NULL, "
            "created_at TEXT NOT NULL, PRIMARY KEY (campaign_id, visitor, day))",
            "CREATE TABLE IF NOT EXISTS growth_attrib (user_id INTEGER PRIMARY KEY, campaign_id INTEGER NOT NULL, source TEXT NOT NULL, attributed_at TEXT NOT NULL)",
            "CREATE TABLE IF NOT EXISTS growth_bot_touch (wa TEXT PRIMARY KEY, campaign_id INTEGER NOT NULL, created_at TEXT NOT NULL)",
        ):
            c.execute(ddl)
        c.commit()
    finally:
        c.close()


def _limited(key, n, per):
    now = time.time()
    with _lock:
        arr = [t for t in _hits.get(key, []) if now - t < per]
        if len(arr) >= n:
            _hits[key] = arr
            return True
        arr.append(now)
        _hits[key] = arr
        if len(_hits) > 20000:
            _hits.clear()
    return False


def safe_path(p):
    """Only pages on this site: a tracked link must never send people elsewhere."""
    p = str(p or "/").strip() or "/"
    if not re.match(r"^/(?!/)[A-Za-z0-9/_.\-?=&%#]{0,200}$", p) or "\\" in p:
        return None
    return p


def _campaign_by_code(code):
    code = str(code or "").strip().lower()
    if not CODE_RE.match(code):
        return None
    rows = _query("SELECT * FROM growth_campaigns WHERE code = ?", (code,))
    return rows[0] if rows else None


def _attribute(user_id, campaign_id, source, since=None):
    """Link a NEW account to a campaign. since = when we first saw them; older accounts are existing customers."""
    u = _query("SELECT created_at FROM users WHERE id = ?", (user_id,))
    if not u:
        return False
    if since and str(u[0]["created_at"] or "").replace("T", " ")[:19] < since:
        return False
    cur = _write("INSERT OR IGNORE INTO growth_attrib (user_id, campaign_id, source, attributed_at) VALUES (?,?,?,?)",
                 (user_id, campaign_id, source, _now()))
    return cur.rowcount > 0


def _resolve_bot_touches():
    """Bot visitors get an account later; link them once whatsapp_links knows who they are."""
    try:
        rows = _query("SELECT t.wa, t.campaign_id, t.created_at, l.user_id FROM growth_bot_touch t "
                      "JOIN whatsapp_links l ON l.wa_number = t.wa WHERE l.user_id IS NOT NULL "
                      "AND l.user_id NOT IN (SELECT user_id FROM growth_attrib)")
    except Exception:
        return   # WhatsApp/Telegram linking not installed
    for r in rows:
        # 10 minutes of slack: the bot may create the account just before it reports the start code
        since = (datetime.strptime(r["created_at"], "%Y-%m-%d %H:%M:%S") - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        _attribute(r["user_id"], r["campaign_id"], "bot", since)


# ------------------------------------------------------------------ results
def _chunks(items, n=400):
    items = list(items)
    for i in range(0, len(items), n):
        yield items[i:i + n]


def _payment_rows():
    """Payments of attributed customers, priced exactly as the Profitability page prices them."""
    import net365_profit as P
    P._d.setdefault("db", _d["db"])
    first = _query("SELECT MIN(u.created_at) AS d FROM growth_attrib a JOIN users u ON u.id = a.user_id")[0]["d"]
    if not first:
        return [], True
    A = P.assumptions()
    since = datetime.strptime(str(first).replace("T", " ")[:19], "%Y-%m-%d %H:%M:%S") - timedelta(days=1)
    c = P._conn()
    try:
        rows = P._load(c, since, 0)
    finally:
        c.close()
    P._econ(rows, A)
    users = {r["user_id"] for r in _query("SELECT user_id FROM growth_attrib")}
    return [r for r in rows if r["u"] in users], bool(A.get("customised"))


def _message_cost_each():
    try:
        import net365_wacost as W
        W_conn = W._conn_factory or _d["db"].get_db_connection
        values = dict(W.DEFAULTS)
        c = W_conn()
        try:
            for r in c.execute("SELECT key, value FROM wa_cost_settings").fetchall():
                if r["key"] in values:
                    values[r["key"]] = float(r["value"])
        except Exception:
            pass   # settings never saved: use the module's defaults
        finally:
            c.close()
        return float(values["msg_cost_ngn"]) * float(values["msgs_per_purchase"])
    except Exception:
        return 0.0


def _bonus_cost(users, tx_refs_by_user):
    """NGN paid out because of these customers: referral and welcome bonuses, plus cashback."""
    cost = {u: 0.0 for u in users}
    owner = {}   # wallet reference -> the attributed customer who caused it
    for part in _chunks(users):
        marks = ",".join("?" * len(part))
        for r in _query("SELECT id, referred_id FROM referrals WHERE referred_id IN (%s)" % marks, part):
            owner["REFBONUS-%s" % r["id"]] = r["referred_id"]
            owner["WELCOME-%s" % r["id"]] = r["referred_id"]
    for u, refs in tx_refs_by_user.items():
        for ref in refs:
            owner["REFBONUS-%s" % ref] = u
    cols = {r["name"] for r in _query("PRAGMA table_info(wallet_transactions)")}
    key = "COALESCE(base_reference, reference)" if "base_reference" in cols else "reference"
    for part in _chunks(owner):
        marks = ",".join("?" * len(part))
        for r in _query("SELECT %s AS ref, amount FROM wallet_transactions WHERE type = 'credit' AND currency = 'NGN' "
                        "AND %s IN (%s)" % (key, key, marks), part):
            cost[owner[r["ref"]]] += float(r["amount"] or 0)
    try:
        for part in _chunks(users):
            marks = ",".join("?" * len(part))
            for r in _query("SELECT user_id, SUM(amount) AS a FROM reward_ledger WHERE currency = 'NGN' AND user_id IN (%s) GROUP BY user_id" % marks, part):
                cost[r["user_id"]] += float(r["a"] or 0)
    except Exception:
        log.debug("no reward ledger", exc_info=True)
    return cost


def results():
    _resolve_bot_touches()
    campaigns = _query("SELECT * FROM growth_campaigns ORDER BY status = 'ended', id DESC LIMIT 200")
    attrib = _query("SELECT user_id, campaign_id FROM growth_attrib")
    rows, customised = _payment_rows()

    foreign = set()
    refs = [r["ref"] for r in rows]
    for part in _chunks(refs):
        marks = ",".join("?" * len(part))
        foreign |= {x["reference"] for x in _query(
            "SELECT reference FROM transactions WHERE reference IN (%s) AND UPPER(COALESCE(currency,'NGN')) != 'NGN'" % marks, part)}

    per_message = _message_cost_each()
    who = {}
    tx_refs = {}
    for r in rows:
        u = who.setdefault(r["u"], {"purchases": 0, "value": 0.0, "con": 0.0, "msg": 0.0, "foreign": 0})
        tx_refs.setdefault(r["u"], []).append(r["ref"])
        if r["st"] != "fulfilled" or r["svc"] in NOT_PURCHASES:
            continue
        if r["ref"] in foreign:
            u["foreign"] += 1
            continue
        u["con"] += r["con"]
        if r.get("bundle"):      # a cart or bulk payment row carries only the gateway cost; its items are counted themselves
            continue
        u["purchases"] += 1
        u["value"] += r["amt"]
        if r["ch"] == "whatsapp":
            u["msg"] += per_message
    bonus = _bonus_cost([a["user_id"] for a in attrib], tx_refs)

    spend = {r["campaign_id"]: float(r["a"] or 0) for r in _query(
        "SELECT campaign_id, SUM(amount) AS a FROM growth_spend WHERE voided = 0 GROUP BY campaign_id")}
    clicks = {r["campaign_id"]: r["n"] for r in _query("SELECT campaign_id, COUNT(DISTINCT visitor) AS n FROM growth_clicks GROUP BY campaign_id")}
    cohort = {}
    for a in attrib:
        cohort.setdefault(a["campaign_id"], []).append(a["user_id"])

    out = []
    for k in campaigns:
        users = cohort.get(k["id"], [])
        stats = [who.get(u, {"purchases": 0, "value": 0.0, "con": 0.0, "msg": 0.0, "foreign": 0}) for u in users]
        paying = sum(1 for s in stats if s["purchases"])
        con = sum(s["con"] for s in stats)
        msg = sum(s["msg"] for s in stats)
        bon = sum(bonus.get(u, 0.0) for u in users)
        sp = spend.get(k["id"], 0.0)
        earned = con - bon - msg
        result = earned - sp
        if not users:
            verdict = "no_signups"
        elif sp <= 0:
            verdict = "no_spend"
        elif result >= 0:
            verdict = "paid_back"
        else:
            verdict = "not_yet"
        out.append({
            "id": k["id"], "code": k["code"], "name": k["name"], "segment": k["segment"], "channel": k["channel"],
            "landing_path": k["landing_path"], "status": k["status"], "created_at": k["created_at"],
            "clicks": clicks.get(k["id"], 0), "signups": len(users), "paying": paying,
            "repeat": sum(1 for s in stats if s["purchases"] >= 2), "purchases": sum(s["purchases"] for s in stats),
            "value": round(sum(s["value"] for s in stats), 2), "contribution": round(con, 2), "bonuses": round(bon, 2),
            "messages": round(msg, 2), "spend": round(sp, 2), "result": round(result, 2),
            "cost_per_paying": round(sp / paying, 2) if paying else None,
            "recovered_pct": round(100 * max(0.0, earned) / sp, 1) if sp > 0 else None,
            "other_currency_purchases": sum(s["foreign"] for s in stats), "verdict": verdict,
        })
    return out, customised


# ------------------------------------------------------------------ routes
def init_growth(app, db, admin_required, get_user=None, get_client_ip=None):
    _d["db"] = db
    _schema()
    here = os.path.dirname(os.path.abspath(__file__))

    def ip():
        try:
            return (get_client_ip() if get_client_ip else request.remote_addr) or "?"
        except Exception:
            return request.remote_addr or "?"

    def body():
        b = request.get_json(silent=True)
        return b if isinstance(b, dict) else {}

    def err(message, status=400):
        return jsonify({"success": False, "error": message}), status

    def on():
        if not enabled():
            return err("The scoreboard is switched off. Set NET365_GROWTH_ENABLED=true and restart.", 409)
        return None

    def link_base():
        for name in ("PUBLIC_URL", "NET365_PUBLIC_URL", "PUBLIC_BASE_URL"):
            v = os.getenv(name, "").strip().rstrip("/")
            if v.startswith("https://"):
                return v
        return request.host_url.rstrip("/")

    # -------------------------------------------------- public
    @app.route("/c/<code>", methods=["GET"], endpoint="growth_link")
    def growth_link(code):
        target, camp, visitor = "/", None, ""
        try:
            camp = _campaign_by_code(code) if enabled() else None
            if camp:
                target = safe_path(camp["landing_path"]) or "/"
        except Exception:
            log.warning("tracked link failed", exc_info=True)
        resp = redirect(target, code=302)
        resp.headers["Cache-Control"] = "no-store"
        resp.headers["X-Robots-Tag"] = "noindex, nofollow"
        if not camp or camp["status"] != "active" or BOT_UA.search(request.headers.get("User-Agent", "") or "bot"):
            return resp
        try:
            if _limited("click:" + ip(), 30, 60):
                return resp
            old = (request.cookies.get(COOKIE) or "").split("|")
            if len(old) >= 2 and VISITOR_RE.match(old[1]):
                visitor = old[1]
            visitor = visitor or secrets.token_urlsafe(16)
            now = _now()
            _write("INSERT OR IGNORE INTO growth_clicks (campaign_id, visitor, day, created_at) VALUES (?,?,?,?)",
                   (camp["id"], visitor, now[:10], now))
            if not (len(old) >= 2 and _campaign_by_code(old[0])):   # first campaign wins
                resp.set_cookie(COOKIE, "%s|%s" % (camp["code"], visitor),
                                max_age=COOKIE_DAYS * 86400, httponly=True, samesite="Lax", secure=request.is_secure)
        except Exception:
            log.warning("click not recorded", exc_info=True)
        return resp

    @app.after_request
    def growth_attribute(response):
        """Runs only for visitors who carry a campaign cookie. It never changes what the request returns."""
        try:
            raw = request.cookies.get(COOKIE)
            if not raw or not enabled() or request.path.startswith(("/c/", "/api/admin/")) or response.status_code >= 400:
                return response
            code, visitor = raw.split("|")[:2]
            camp = _campaign_by_code(code)
            if not camp:
                response.delete_cookie(COOKIE)
                return response
            user = None
            if request.path == "/api/auth/register" and request.method == "POST":
                answer = response.get_json(silent=True) or {}
                if answer.get("success"):
                    user = db.get_user_by_email(str(body().get("email") or "").strip())
                    user = user or db.get_user_by_email(str(body().get("email") or "").strip().lower())
            elif get_user:
                user = get_user()
            if user and user.get("id"):
                # the click time comes from our own record, never from the cookie, which the visitor can edit
                seen = _query("SELECT MIN(created_at) AS t FROM growth_clicks WHERE campaign_id = ? AND visitor = ?", (camp["id"], visitor))[0]["t"]
                if seen:
                    _attribute(user["id"], camp["id"], "web", seen)
                response.delete_cookie(COOKIE)
        except Exception:
            log.debug("attribution skipped", exc_info=True)
        return response

    @app.route("/api/growth/bot-start", methods=["POST"], endpoint="growth_bot_start")
    def growth_bot_start():
        want = os.getenv("WHATSAPP_BOT_SECRET", "").strip()
        if not want or not hmac.compare_digest(request.headers.get("X-Bot-Secret", "").encode(), want.encode()):
            return err("forbidden", 403)
        if not enabled():
            return jsonify({"success": True, "recorded": False})
        b = body()
        wa = re.sub(r"\D", "", str(b.get("wa") or ""))
        camp = _campaign_by_code(b.get("code"))
        if not 5 <= len(wa) <= 20 or not camp or camp["status"] != "active":
            return jsonify({"success": True, "recorded": False})
        _write("INSERT OR IGNORE INTO growth_bot_touch (wa, campaign_id, created_at) VALUES (?,?,?)", (wa, camp["id"], _now()))
        return jsonify({"success": True, "recorded": True})

    @app.route("/admin_growth.js", methods=["GET"], endpoint="growth_js")
    def growth_js():
        # public like admin.html: no data in it; every API call it makes needs the admin secret
        resp = send_from_directory(here, "admin_growth.js", mimetype="application/javascript")
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    # -------------------------------------------------- admin
    @app.route("/api/admin/growth", methods=["GET"], endpoint="growth_list")
    @admin_required
    def growth_list():
        if not enabled():
            return jsonify({"success": True, "enabled": False})
        try:
            items, customised = results()
        except Exception as e:
            log.exception("scoreboard failed")
            return err("The results could not be worked out: %s" % type(e).__name__, 500)
        return jsonify({"success": True, "enabled": True, "campaigns": items, "channels": CHANNELS,
                        "spend_kinds": SPEND_KINDS, "assumptions_customised": customised, "link_base": link_base()})

    @app.route("/api/admin/growth/campaigns", methods=["POST"], endpoint="growth_create")
    @admin_required
    def growth_create():
        if on():
            return on()
        b = body()
        name = str(b.get("name") or "").strip()[:80]
        if not name:
            return err("Give the campaign a name.")
        path = safe_path(b.get("landing_path"))
        if not path:
            return err("The landing page must be a page on your own site, such as / or /airtime.")
        code = str(b.get("code") or "").strip().lower() or (re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:24] + "-" + secrets.token_hex(2)).strip("-")
        if not CODE_RE.match(code):
            return err("The code needs 3 to 32 letters, numbers or dashes.")
        if _campaign_by_code(code):
            return err("That code is already used.")
        channel = b.get("channel") if b.get("channel") in CHANNELS else "other"
        cur = _write("INSERT INTO growth_campaigns (code, name, segment, channel, landing_path, created_at) VALUES (?,?,?,?,?,?)",
                     (code, name, str(b.get("segment") or "").strip()[:80], channel, path, _now()))
        log.warning("GROWTH: campaign %s created (%s) from %s", cur.lastrowid, code, ip())
        return jsonify({"success": True, "id": cur.lastrowid, "code": code})

    def campaign_or_404(cid):
        return _query("SELECT * FROM growth_campaigns WHERE id = ?", (cid,))

    @app.route("/api/admin/growth/campaigns/<int:cid>", methods=["POST"], endpoint="growth_update")
    @admin_required
    def growth_update(cid):
        if on():
            return on()
        status = body().get("status")
        if status not in ("active", "ended"):
            return err("Unknown status.")
        if not _write("UPDATE growth_campaigns SET status = ? WHERE id = ?", (status, cid)).rowcount:
            return err("Campaign not found.", 404)
        return jsonify({"success": True})

    @app.route("/api/admin/growth/campaigns/<int:cid>/spend", methods=["GET", "POST"], endpoint="growth_spend")
    @admin_required
    def growth_spend(cid):
        if on():
            return on()
        if not campaign_or_404(cid):
            return err("Campaign not found.", 404)
        if request.method == "GET":
            return jsonify({"success": True, "spend": _query(
                "SELECT id, kind, amount, spent_on, note, voided FROM growth_spend WHERE campaign_id = ? ORDER BY spent_on DESC, id DESC", (cid,))})
        b = body()
        try:
            amount = round(float(b.get("amount")), 2)
            spent_on = date.fromisoformat(str(b.get("spent_on") or date.today().isoformat())).isoformat()
        except (TypeError, ValueError):
            return err("Enter an amount in naira and a date.")
        if not 0 < amount <= 1e9:
            return err("The amount must be above zero.")
        kind = b.get("kind") if b.get("kind") in SPEND_KINDS else "other"
        _write("INSERT INTO growth_spend (campaign_id, kind, amount, spent_on, note, created_at) VALUES (?,?,?,?,?,?)",
               (cid, kind, amount, spent_on, str(b.get("note") or "").strip()[:200], _now()))
        log.warning("GROWTH: spend N%.2f recorded on campaign %s from %s", amount, cid, ip())
        return jsonify({"success": True})

    @app.route("/api/admin/growth/spend/<int:sid>/void", methods=["POST"], endpoint="growth_void")
    @admin_required
    def growth_void(sid):
        if on():
            return on()
        if not _write("UPDATE growth_spend SET voided = 1 WHERE id = ?", (sid,)).rowcount:
            return err("Entry not found.", 404)
        log.warning("GROWTH: spend entry %s voided from %s", sid, ip())
        return jsonify({"success": True})

    @app.route("/api/admin/growth/campaigns/<int:cid>/customers", methods=["POST"], endpoint="growth_customers")
    @admin_required
    def growth_customers(cid):
        """For sign-ups that never touched a link. Only accounts created since the campaign began are accepted."""
        if on():
            return on()
        found = campaign_or_404(cid)
        if not found:
            return err("Campaign not found.", 404)
        contacts = [x.strip() for x in re.split(r"[,;\n]+", str(body().get("contacts") or "")) if x.strip()][:200]
        if not contacts:
            return err("Enter emails or phone numbers.")
        since = found[0]["created_at"]
        added, skipped = 0, []
        for x in contacts:
            user = db.get_user_by_email(x.lower()) if "@" in x else db.get_user_by_phone(x)
            if user and _attribute(user["id"], cid, "manual", since):
                added += 1
            else:
                skipped.append(x)
        return jsonify({"success": True, "added": added, "skipped": skipped})
