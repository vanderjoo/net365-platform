"""
Net365 CrowdFund: donation / community fundraising. DONATIONS ONLY. OFF until the admin switches it on.

Design rules (so it stays on the right side of the regulator and of the payment partner)
  * Donations and gifts only. No shares, no debt, no interest, no profit-sharing, no returns. The rules on campaign text and an
    acknowledgement box enforce this. Investment crowdfunding needs an SEC-registered intermediary and is NOT part of this module.
  * Net365 never holds the money. Each live campaign has its own Paystack SUBACCOUNT in the beneficiary's name; Paystack settles
    the donation straight to that bank account and keeps Net365's fee as a split. Nothing is pooled in a Net365 wallet.
  * Every campaign is reviewed by an admin before it can take a kobo. Admin can pause or end any campaign at any time.
  * Donors never see each other's email; the campaign owner never sees a donor's email.
  * Failures here can never touch airtime/data/bill payments: the only hooks in app.py are one `elif tx_type == "crowdfund"`
    and one notification call.

Public:  /funds  /fund/<slug>  /fund/me      API: /api/crowdfund/*      Admin: /api/admin/crowdfund*
"""
import csv
import html
import io
import json
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime, timedelta

import requests
from flask import Response, g, jsonify, request

logger = logging.getLogger(__name__)
PAYSTACK = "https://api.paystack.co"
_DB = {"db": None, "init_paystack": None, "return_url_for": None}

CATEGORIES = [
    ("medical", "Medical", "🏥"), ("education", "Education", "🎓"), ("community", "Community project", "🏘️"),
    ("emergency", "Emergency relief", "🆘"), ("sme", "Small business support", "🛍️"), ("social", "Charity / social cause", "🤝"),
    ("faith", "Faith & religious", "🕊️"), ("other", "Other", "✨"),
]
CAT = {c[0]: c for c in CATEGORIES}
BENEFICIARY_TYPES = [("self", "Myself"), ("family", "A family member or friend"), ("community", "My community"), ("organisation", "A registered organisation or school")]

DEFAULTS = {
    "enabled": "0",
    "fee_pct": "3",              # Net365's fee, kept by Paystack split. Shown to donors on every page.
    "min_donation": "500", "max_donation": "2000000", "max_target": "50000000",
    "max_days": "90", "min_days": "7", "owner_max": "3",
    "require_review": "1",
    "dev_mode": "0",             # staging only: honoured ONLY with a Paystack TEST key. Skips the split so test cards work.
    "label": "CrowdFund",
    "disclaimer": "Net365 CrowdFund is a technology platform for voluntary gifts. A donation is not an investment: you receive no shares, interest, profit or return. Net365 does not guarantee how a campaign uses the money. Give only to people and causes you trust.",
}

# Words that mean "investment / returns". Blocked in campaign text so nobody can run an unregistered investment offer here.
_BANNED = re.compile(r"\b(invest(?:ment|ments|or|ors|ing|ed)?|roi|returns?\s+on|dividends?|profit[\s-]*shar\w*|equity|shareholders?|guaranteed\s+(?:returns?|profits?|income)|double\s+your|forex|crypto(?:currency)?|bitcoin|ponzi|interest\s+rates?|with\s+interest|repay(?:ment|ments)?\s+with|pay[\s-]*back\s+with)\b", re.I)

_cache = {"s": None, "at": 0.0, "banks": None, "banks_at": 0.0}
_hits = {}
_lock = threading.Lock()


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _conn():
    import sqlite3
    c = _DB["db"].get_db_connection()
    try:
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA busy_timeout=8000")
    except Exception:
        pass
    return c


def _ensure_tables():
    c = _conn()
    try:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS cf_settings (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS cf_campaigns (
            id INTEGER PRIMARY KEY AUTOINCREMENT, slug TEXT UNIQUE, owner_id INTEGER, title TEXT, story TEXT, category TEXT,
            target_amount REAL, raised_amount REAL DEFAULT 0, donors_count INTEGER DEFAULT 0, currency TEXT DEFAULT 'NGN',
            city TEXT, phone TEXT, beneficiary_type TEXT, beneficiary_name TEXT,
            bank_code TEXT, bank_name TEXT, account_number TEXT, account_name TEXT, resolved INTEGER DEFAULT 0,
            subaccount_code TEXT, status TEXT DEFAULT 'pending', reject_reason TEXT, admin_note TEXT,
            verified INTEGER DEFAULT 0, featured INTEGER DEFAULT 0, days INTEGER DEFAULT 30, ends_at TEXT,
            created_at TEXT, approved_at TEXT, updated_at TEXT);
        CREATE INDEX IF NOT EXISTS ix_cf_c_status ON cf_campaigns(status, featured);
        CREATE INDEX IF NOT EXISTS ix_cf_c_owner ON cf_campaigns(owner_id);
        CREATE TABLE IF NOT EXISTS cf_donations (
            id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, reference TEXT UNIQUE, amount REAL, fee REAL, net REAL,
            donor_name TEXT, donor_email TEXT, anonymous INTEGER DEFAULT 0, message TEXT, status TEXT DEFAULT 'pending',
            user_id INTEGER, created_at TEXT, paid_at TEXT, refunded_at TEXT);
        CREATE INDEX IF NOT EXISTS ix_cf_d_c ON cf_donations(campaign_id, status);
        CREATE TABLE IF NOT EXISTS cf_updates (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, kind TEXT, body TEXT, amount REAL, created_at TEXT);
        CREATE TABLE IF NOT EXISTS cf_reports (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, reason TEXT, contact TEXT, ip TEXT, handled INTEGER DEFAULT 0, created_at TEXT);
        CREATE TABLE IF NOT EXISTS cf_log (id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER, actor TEXT, action TEXT, note TEXT, created_at TEXT);
        """)
        for k, v in DEFAULTS.items():
            c.execute("INSERT OR IGNORE INTO cf_settings(k, v) VALUES(?,?)", (k, v))
        c.commit()
    finally:
        c.close()


def settings(fresh=False):
    if not fresh and _cache["s"] is not None and time.time() - _cache["at"] < 15:
        return _cache["s"]
    out = dict(DEFAULTS)
    try:
        c = _conn()
        try:
            for r in c.execute("SELECT k, v FROM cf_settings"):
                out[r["k"]] = r["v"] if r["v"] is not None else ""
        finally:
            c.close()
    except Exception:
        logger.warning("CrowdFund settings unreadable; treating the module as OFF", exc_info=True)
        out["enabled"] = "0"
    _cache["s"], _cache["at"] = out, time.time()
    return out


def _num(s, k, lo, hi):
    try:
        return max(lo, min(hi, float(s.get(k, DEFAULTS[k]))))
    except (TypeError, ValueError):
        return float(DEFAULTS[k])


def is_on():
    return settings().get("enabled") == "1"


def _log(cid, actor, action, note=""):
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO cf_log(campaign_id, actor, action, note, created_at) VALUES(?,?,?,?,?)", (cid, str(actor)[:40], action, str(note or "")[:400], _now()))
            c.commit()
        finally:
            c.close()
    except Exception:
        pass


def _throttle(key, limit, window):
    now = time.time()
    with _lock:
        arr = [t for t in _hits.get(key, []) if now - t < window]
        if len(arr) >= limit:
            _hits[key] = arr
            return False
        arr.append(now)
        _hits[key] = arr
        if len(_hits) > 3000:
            for k in list(_hits)[:1500]:
                _hits.pop(k, None)
    return True


def _ip():
    return (request.headers.get("X-Forwarded-For", request.remote_addr or "") or "").split(",")[0].strip()[:64]


def _naira(n):
    return "₦{:,.0f}".format(float(n or 0))


def _slugify(t):
    s = re.sub(r"[^a-z0-9]+", "-", str(t).lower()).strip("-")[:48] or "fundraiser"
    return "%s-%s" % (s, uuid.uuid4().hex[:5])


def _secret():
    return os.getenv("PAYSTACK_SECRET_KEY") or ""


def _test_key():
    return _secret().startswith("sk_test")


def _ps(method, path, **kw):
    k = _secret()
    if not k:
        return None, "PAYSTACK_SECRET_KEY is not set on this server"
    try:
        r = requests.request(method, PAYSTACK + path, headers={"Authorization": "Bearer " + k, "Content-Type": "application/json"}, timeout=25, **kw)
        j = r.json() if r.content else {}
        if r.status_code in (200, 201) and j.get("status"):
            return j.get("data"), None
        return None, j.get("message") or ("Paystack error %s" % r.status_code)
    except Exception as e:
        return None, "Could not reach Paystack: %s" % e


def compliance_error(*texts):
    """Returns a friendly message if the text sounds like an investment offer, else None."""
    m = _BANNED.search(" ".join(t or "" for t in texts))
    if m:
        return ("Net365 CrowdFund is for donations only. Please remove words like \"%s\". "
                "Campaigns cannot offer shares, interest, profit, repayment or any return." % m.group(0))
    return None


def _campaign_dict(r, owner=False, admin=False):
    """Public-safe view of a campaign row."""
    now = _now()
    status = r["status"]
    if status == "active" and r["ends_at"] and r["ends_at"] < now:
        status = "ended"
    raised, target = float(r["raised_amount"] or 0), float(r["target_amount"] or 0)
    left = None
    if r["ends_at"]:
        try:
            left = max(0, (datetime.strptime(r["ends_at"], "%Y-%m-%d %H:%M:%S") - datetime.utcnow()).days)
        except Exception:
            left = None
    d = {"id": r["id"], "slug": r["slug"], "title": r["title"], "story": r["story"], "category": r["category"],
         "category_label": CAT.get(r["category"], CAT["other"])[1], "icon": CAT.get(r["category"], CAT["other"])[2],
         "target": target, "raised": raised, "pct": int(min(100, round(raised / target * 100))) if target else 0,
         "donors": int(r["donors_count"] or 0), "city": r["city"], "status": status, "verified": bool(r["verified"]),
         "featured": bool(r["featured"]), "days_left": left, "ends_at": r["ends_at"], "beneficiary_type": r["beneficiary_type"],
         "beneficiary_name": r["beneficiary_name"], "created_at": r["created_at"], "goal_reached": bool(target and raised >= target)}
    acct = str(r["account_number"] or "")
    d["account_hint"] = ("••••" + acct[-4:]) if acct else ""
    d["bank_name"] = r["bank_name"]
    if owner or admin:
        d["reject_reason"] = r["reject_reason"]
        d["account_name"] = r["account_name"]
    if admin:
        d.update({"owner_id": r["owner_id"], "phone": r["phone"], "account_number": acct, "resolved": bool(r["resolved"]),
                  "subaccount_code": r["subaccount_code"], "admin_note": r["admin_note"], "bank_code": r["bank_code"], "raw_status": r["status"]})
    return d


def _recompute(c, cid):
    row = c.execute("SELECT COALESCE(SUM(amount),0) a, COUNT(*) n FROM cf_donations WHERE campaign_id=? AND status='paid'", (cid,)).fetchone()
    c.execute("UPDATE cf_campaigns SET raised_amount=?, donors_count=?, updated_at=? WHERE id=?", (row["a"], row["n"], _now(), cid))


def _notify(user_id, title, body, kind="success"):
    try:
        if user_id:
            _DB["db"].create_notification(user_id, title, body, kind)
    except Exception:
        pass


def fulfil_crowdfund(reference, payload, tx):
    """Called from _finalize_transaction once Paystack has confirmed the payment. Idempotent."""
    c = _conn()
    try:
        d = c.execute("SELECT * FROM cf_donations WHERE reference=?", (reference,)).fetchone()
        if not d:
            raise ValueError("Unknown donation reference")
        if d["status"] != "paid":
            c.execute("UPDATE cf_donations SET status='paid', paid_at=? WHERE reference=? AND status IN ('pending','failed')", (_now(), reference))
        _recompute(c, d["campaign_id"])
        c.commit()
        cp = c.execute("SELECT slug, title, owner_id FROM cf_campaigns WHERE id=?", (d["campaign_id"],)).fetchone()
    finally:
        c.close()
    return {"success": True, "message": "Thank you. Your gift to \"%s\" was received." % (cp["title"] if cp else "the campaign"),
            "campaign": cp["slug"] if cp else None, "amount": d["amount"]}


def notify_crowdfund_paid(reference):
    try:
        c = _conn()
        try:
            d = c.execute("SELECT d.amount, d.donor_name, d.anonymous, c.owner_id, c.title, c.raised_amount, c.target_amount FROM cf_donations d JOIN cf_campaigns c ON c.id=d.campaign_id WHERE d.reference=?", (reference,)).fetchone()
        finally:
            c.close()
        if d:
            who = "Someone" if d["anonymous"] or not d["donor_name"] else d["donor_name"]
            _notify(d["owner_id"], "New gift: %s" % _naira(d["amount"]), "%s gave %s to \"%s\". Raised so far: %s of %s." % (who, _naira(d["amount"]), d["title"], _naira(d["raised_amount"]), _naira(d["target_amount"])))
    except Exception:
        logger.warning("crowdfund notify failed", exc_info=True)


def _banks():
    if _cache["banks"] and time.time() - _cache["banks_at"] < 6 * 3600:
        return _cache["banks"]
    data, err = _ps("GET", "/bank?country=nigeria&perPage=200&use_cursor=false")
    if data:
        _cache["banks"] = sorted([{"name": b.get("name"), "code": b.get("code")} for b in data if b.get("code") and b.get("name")], key=lambda x: x["name"])
        _cache["banks_at"] = time.time()
        return _cache["banks"]
    return _cache["banks"] or []


def _owner_id():
    return getattr(g, "current_user_id", None)


def _json():
    d = request.get_json(silent=True)
    return d if isinstance(d, dict) else {}


def _clean(s, n):
    return re.sub(r"\s+", " ", str(s or "")).strip()[:n]


def _clean_multiline(s, n):
    s = str(s or "").replace("\r", "")
    s = re.sub(r"[ \t]+", " ", s)
    s = re.sub(r"\n{3,}", "\n\n", s).strip()
    return s[:n]


# ----------------------------------------------------------------------------- routes

def init_crowdfund(app, db, login_required, admin_required, init_paystack, return_url_for=None):
    _DB.update({"db": db, "init_paystack": init_paystack, "return_url_for": return_url_for})
    try:
        _ensure_tables()
    except Exception as e:
        logger.error("CrowdFund setup failed (payments are unaffected): %s", e, exc_info=True)

    def off():
        return jsonify({"success": False, "enabled": False, "error": "CrowdFund is not open yet"}), 404

    def page_off():
        return Response("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><body style='font-family:system-ui;padding:30px'><h2>Not available yet</h2><p>Net365 CrowdFund is not open yet.</p><p><a href='/'>Back to Net365</a></p>", status=404, mimetype="text/html")

    # ---------------- public config / list / detail
    @app.route("/api/crowdfund/config", methods=["GET"], endpoint="cf_config")
    def _config():
        s = settings()
        return jsonify({"success": True, "enabled": s["enabled"] == "1", "label": s.get("label") or "CrowdFund",
                        "categories": [[c[0], c[1], c[2]] for c in CATEGORIES], "beneficiary_types": BENEFICIARY_TYPES,
                        "min_donation": _num(s, "min_donation", 100, 1e7), "max_donation": _num(s, "max_donation", 100, 1e9),
                        "max_target": _num(s, "max_target", 1000, 1e10), "min_days": int(_num(s, "min_days", 1, 365)), "max_days": int(_num(s, "max_days", 1, 365)),
                        "fee_pct": _num(s, "fee_pct", 0, 20), "disclaimer": s.get("disclaimer") or ""})

    @app.route("/api/crowdfund/list", methods=["GET"], endpoint="cf_list")
    def _list():
        if not is_on():
            return off()
        cat = _clean(request.args.get("category"), 20)
        q = _clean(request.args.get("q"), 60)
        try:
            page = max(0, int(request.args.get("page", 0)))
        except ValueError:
            page = 0
        sql, args = "SELECT * FROM cf_campaigns WHERE status='active' AND (ends_at IS NULL OR ends_at>=?)", [_now()]
        if cat in CAT:
            sql += " AND category=?"
            args.append(cat)
        if q:
            sql += " AND (title LIKE ? OR city LIKE ?)"
            args += ["%" + q + "%", "%" + q + "%"]
        sql += " ORDER BY featured DESC, verified DESC, created_at DESC LIMIT 24 OFFSET ?"
        args.append(page * 24)
        c = _conn()
        try:
            rows = [_campaign_dict(r) for r in c.execute(sql, args)]
        finally:
            c.close()
        for r in rows:
            r["story"] = (r["story"] or "")[:160]
        return jsonify({"success": True, "items": rows, "page": page})

    def _get_by_slug(c, slug, visible_only=True):
        r = c.execute("SELECT * FROM cf_campaigns WHERE slug=?", (re.sub(r"[^a-z0-9\-]", "", str(slug).lower())[:80],)).fetchone()
        if not r:
            return None
        if visible_only and r["status"] not in ("active", "paused", "ended", "completed"):
            return None
        return r

    @app.route("/api/crowdfund/<slug>", methods=["GET"], endpoint="cf_detail")
    def _detail(slug):
        if not is_on():
            return off()
        c = _conn()
        try:
            r = _get_by_slug(c, slug)
            if not r:
                return jsonify({"success": False, "error": "not_found"}), 404
            ups = [{"kind": u["kind"], "body": u["body"], "amount": u["amount"], "at": u["created_at"]} for u in c.execute("SELECT * FROM cf_updates WHERE campaign_id=? ORDER BY id DESC LIMIT 30", (r["id"],))]
            dons = [{"name": ("Anonymous" if x["anonymous"] or not x["donor_name"] else x["donor_name"]), "amount": x["amount"], "message": x["message"], "at": x["paid_at"]}
                    for x in c.execute("SELECT * FROM cf_donations WHERE campaign_id=? AND status='paid' ORDER BY id DESC LIMIT 15", (r["id"],))]
            cd = _campaign_dict(r)
        finally:
            c.close()
        s = settings()
        return jsonify({"success": True, "campaign": cd, "updates": ups, "donors": dons, "fee_pct": _num(s, "fee_pct", 0, 20),
                        "min_donation": _num(s, "min_donation", 100, 1e7), "max_donation": _num(s, "max_donation", 100, 1e9), "disclaimer": s.get("disclaimer") or ""})

    # ---------------- donate
    @app.route("/api/crowdfund/<slug>/donate", methods=["POST"], endpoint="cf_donate")
    def _donate(slug):
        if not is_on():
            return off()
        if not _throttle("don:" + _ip(), 12, 60):
            return jsonify({"success": False, "error": "Too many attempts. Please wait a minute."}), 429
        d = _json()
        s = settings()
        c = _conn()
        try:
            r = _get_by_slug(c, slug)
            if not r or r["status"] != "active" or (r["ends_at"] and r["ends_at"] < _now()):
                return jsonify({"success": False, "error": "This fundraiser is not taking gifts right now."}), 400
            try:
                amount = round(float(d.get("amount")), 2)
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "Enter an amount."}), 400
            lo, hi = _num(s, "min_donation", 100, 1e7), _num(s, "max_donation", 100, 1e9)
            if amount < lo or amount > hi:
                return jsonify({"success": False, "error": "Gifts must be between %s and %s." % (_naira(lo), _naira(hi))}), 400
            dev = s.get("dev_mode") == "1" and _test_key()
            if not r["subaccount_code"] and not dev:
                return jsonify({"success": False, "error": "This fundraiser is not ready to take gifts yet."}), 400
            name = _clean(d.get("name"), 60)
            email = _clean(d.get("email"), 120)
            if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
                email = "donor@net365co.com"
            message = _clean(d.get("message"), 200)
            anonymous = 1 if (d.get("anonymous") or not name) else 0
            fee = round(amount * _num(s, "fee_pct", 0, 20) / 100.0, 2)
            extra = {"metadata": {"kind": "crowdfund", "campaign": r["slug"]}}
            if not dev:
                extra["subaccount"] = r["subaccount_code"]
                extra["bearer"] = "subaccount"          # beneficiary bears Paystack's fee, so Net365's fee is never eaten into
                if fee > 0:
                    extra["transaction_charge"] = int(round(fee * 100))
            ret = None
            try:
                cand = request.host_url.rstrip("/") + "/fund/%s?paid=1" % r["slug"]
                ret = _DB["return_url_for"](cand) if _DB["return_url_for"] else cand
            except Exception:
                ret = None
            url, ref, err = _DB["init_paystack"](email, amount, None, ret, extra)
            if not url or not ref:
                logger.error("CrowdFund init failed: %s", err)
                return jsonify({"success": False, "error": "We could not start the payment. Please try again."}), 502
            uid = None
            try:
                uid = _owner_id() or None
            except Exception:
                uid = None
            payload = {"campaign_id": r["id"], "slug": r["slug"], "donor_name": name, "anonymous": anonymous, "fee": fee, "net": round(amount - fee, 2), "email": email, "currency": "NGN", "payment_method": "paystack"}
            db.create_pending(reference=ref, tx_type="crowdfund", provider="paystack", amount=amount, currency="NGN", payload=payload, user_id=uid)
            c.execute("INSERT INTO cf_donations(campaign_id, reference, amount, fee, net, donor_name, donor_email, anonymous, message, status, user_id, created_at) VALUES(?,?,?,?,?,?,?,?,?,'pending',?,?)",
                      (r["id"], ref, amount, fee, round(amount - fee, 2), name, email, anonymous, message, uid, _now()))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True, "authorization_url": url, "reference": ref, "provider": "paystack"})

    @app.route("/api/crowdfund/donation/<ref>", methods=["GET"], endpoint="cf_donation_status")
    def _donation_status(ref):
        ref = re.sub(r"[^A-Za-z0-9_\-]", "", ref)[:80]
        c = _conn()
        try:
            d = c.execute("SELECT d.status, d.amount, c.slug, c.title FROM cf_donations d JOIN cf_campaigns c ON c.id=d.campaign_id WHERE d.reference=?", (ref,)).fetchone()
        finally:
            c.close()
        if not d:
            return jsonify({"success": False}), 404
        return jsonify({"success": True, "status": d["status"], "amount": d["amount"], "slug": d["slug"], "title": d["title"]})

    @app.route("/api/crowdfund/<slug>/report", methods=["POST"], endpoint="cf_report")
    def _report(slug):
        if not is_on():
            return off()
        if not _throttle("rep:" + _ip(), 5, 600):
            return jsonify({"success": False, "error": "Too many reports from this device."}), 429
        d = _json()
        reason = _clean(d.get("reason"), 400)
        if len(reason) < 8:
            return jsonify({"success": False, "error": "Please tell us what is wrong (a sentence is enough)."}), 400
        c = _conn()
        try:
            r = _get_by_slug(c, slug)
            if not r:
                return jsonify({"success": False, "error": "not_found"}), 404
            c.execute("INSERT INTO cf_reports(campaign_id, reason, contact, ip, created_at) VALUES(?,?,?,?,?)", (r["id"], reason, _clean(d.get("contact"), 120), _ip(), _now()))
            n = c.execute("SELECT COUNT(DISTINCT ip) FROM cf_reports WHERE campaign_id=? AND handled=0", (r["id"],)).fetchone()[0]
            paused = False
            if n >= 3 and r["status"] == "active":      # three different people flagged it: stop new gifts until an admin looks
                c.execute("UPDATE cf_campaigns SET status='paused', admin_note=COALESCE(admin_note,'') || ' [auto-paused after 3 reports]' WHERE id=?", (r["id"],))
                paused = True
            c.commit()
        finally:
            c.close()
        if paused:
            _log(r["id"], "system", "auto_pause", "3 distinct reports")
        return jsonify({"success": True, "message": "Thank you. Our team will review this."})

    # ---------------- banks / resolve (creator)
    @app.route("/api/crowdfund/banks", methods=["GET"], endpoint="cf_banks")
    def _banks_route():
        if not is_on():
            return off()
        return jsonify({"success": True, "banks": _banks()})

    def _resolve(code, number):
        if _test_key():
            return None, "test"        # Paystack test mode cannot resolve real accounts
        data, err = _ps("GET", "/bank/resolve?account_number=%s&bank_code=%s" % (number, code))
        if data and data.get("account_name"):
            return data["account_name"], None
        return None, err or "Could not verify this account"

    @app.route("/api/crowdfund/resolve", methods=["POST"], endpoint="cf_resolve")
    @login_required
    def _resolve_route():
        if not is_on():
            return off()
        if not _throttle("res:%s" % _owner_id(), 15, 600):
            return jsonify({"success": False, "error": "Too many checks. Try again later."}), 429
        d = _json()
        code, number = _clean(d.get("bank_code"), 10), re.sub(r"\D", "", str(d.get("account_number") or ""))
        if not re.match(r"^\d{10}$", number) or not code:
            return jsonify({"success": False, "error": "Enter the 10-digit account number and pick the bank."}), 400
        name, err = _resolve(code, number)
        if err == "test":
            return jsonify({"success": True, "account_name": "(test mode: name not checked)", "test": True})
        if not name:
            return jsonify({"success": False, "error": err})
        return jsonify({"success": True, "account_name": name})

    # ---------------- create / mine
    @app.route("/api/crowdfund/campaigns", methods=["POST"], endpoint="cf_create")
    @login_required
    def _create():
        if not is_on():
            return off()
        uid = _owner_id()
        s = settings()
        d = _json()
        title, story = _clean(d.get("title"), 90), _clean_multiline(d.get("story"), 4000)
        if len(title) < 8:
            return jsonify({"success": False, "error": "Give your fundraiser a clear title (at least 8 characters)."}), 400
        if len(story) < 80:
            return jsonify({"success": False, "error": "Tell the story in at least a few sentences (80+ characters): who it is for, why, and what the money will do."}), 400
        if not d.get("acknowledge"):
            return jsonify({"success": False, "error": "Please confirm that supporters are giving gifts and will not receive shares, interest, profit or any return."}), 400
        bad = compliance_error(title, story)
        if bad:
            return jsonify({"success": False, "error": bad}), 400
        category = d.get("category") if d.get("category") in CAT else "other"
        btype = d.get("beneficiary_type") if d.get("beneficiary_type") in [b[0] for b in BENEFICIARY_TYPES] else "self"
        try:
            target = round(float(d.get("target")), 2)
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Enter your target amount."}), 400
        mt = _num(s, "max_target", 1000, 1e10)
        if target < 10000 or target > mt:
            return jsonify({"success": False, "error": "The target must be between %s and %s." % (_naira(10000), _naira(mt))}), 400
        try:
            days = int(d.get("days") or 30)
        except (TypeError, ValueError):
            days = 30
        days = int(max(_num(s, "min_days", 1, 365), min(_num(s, "max_days", 1, 365), days)))
        bname = _clean(d.get("beneficiary_name"), 80)
        phone = re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:16]
        city = _clean(d.get("city"), 60)
        code, number = _clean(d.get("bank_code"), 10), re.sub(r"\D", "", str(d.get("account_number") or ""))
        if len(bname) < 3 or len(phone) < 7 or not city:
            return jsonify({"success": False, "error": "Please fill in the beneficiary name, your phone number and your city."}), 400
        if not re.match(r"^\d{10}$", number) or not code:
            return jsonify({"success": False, "error": "Enter the 10-digit bank account that will receive the money."}), 400
        bank_name = next((b["name"] for b in _banks() if b["code"] == code), _clean(d.get("bank_name"), 60))
        acct_name, err = _resolve(code, number)
        resolved = 1
        if err == "test":
            acct_name, resolved = "(test mode)", 0
        elif not acct_name:
            return jsonify({"success": False, "error": "We could not verify that bank account (%s). Check the number and bank." % err}), 400
        if not _throttle("new:%s" % uid, 6, 3600):      # counted only for well-formed submissions, so typos never burn the allowance
            return jsonify({"success": False, "error": "Too many new fundraisers. Please try later."}), 429
        c = _conn()
        try:
            n = c.execute("SELECT COUNT(*) FROM cf_campaigns WHERE owner_id=? AND status IN ('pending','active','paused')", (uid,)).fetchone()[0]
            if n >= int(_num(s, "owner_max", 1, 50)):
                return jsonify({"success": False, "error": "You already have the maximum number of open fundraisers."}), 400
            slug = _slugify(title)
            c.execute("""INSERT INTO cf_campaigns(slug, owner_id, title, story, category, target_amount, city, phone, beneficiary_type, beneficiary_name,
                         bank_code, bank_name, account_number, account_name, resolved, status, days, created_at, updated_at)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?)""",
                      (slug, uid, title, story, category, target, city, phone, btype, bname, code, bank_name, number, acct_name, resolved, days, _now(), _now()))
            cid = c.execute("SELECT id FROM cf_campaigns WHERE slug=?", (slug,)).fetchone()["id"]
            c.commit()
        finally:
            c.close()
        _log(cid, "user:%s" % uid, "created", title)
        return jsonify({"success": True, "slug": slug, "id": cid, "message": "Submitted. Our team reviews every fundraiser before it goes live. You will get a notification."})

    @app.route("/api/crowdfund/mine", methods=["GET"], endpoint="cf_mine")
    @login_required
    def _mine():
        if not is_on():
            return off()
        c = _conn()
        try:
            out = []
            for r in c.execute("SELECT * FROM cf_campaigns WHERE owner_id=? ORDER BY id DESC LIMIT 50", (_owner_id(),)):
                cd = _campaign_dict(r, owner=True)
                cd["updates"] = c.execute("SELECT COUNT(*) FROM cf_updates WHERE campaign_id=?", (r["id"],)).fetchone()[0]
                out.append(cd)
        finally:
            c.close()
        return jsonify({"success": True, "items": out})

    def _own(c, cid):
        return c.execute("SELECT * FROM cf_campaigns WHERE id=? AND owner_id=?", (cid, _owner_id())).fetchone()

    @app.route("/api/crowdfund/mine/<int:cid>/update", methods=["POST"], endpoint="cf_post_update")
    @login_required
    def _post_update(cid):
        if not is_on():
            return off()
        d = _json()
        body = _clean_multiline(d.get("body"), 1200)
        kind = "expense" if d.get("kind") == "expense" else "update"
        if len(body) < 5:
            return jsonify({"success": False, "error": "Write a short update."}), 400
        if compliance_error(body):
            return jsonify({"success": False, "error": compliance_error(body)}), 400
        amount = None
        if kind == "expense":
            try:
                amount = round(float(d.get("amount")), 2)
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "Enter the amount spent."}), 400
        c = _conn()
        try:
            r = _own(c, cid)
            if not r or r["status"] not in ("active", "paused", "ended", "completed"):
                return jsonify({"success": False, "error": "not_found"}), 404
            c.execute("INSERT INTO cf_updates(campaign_id, kind, body, amount, created_at) VALUES(?,?,?,?,?)", (cid, kind, body, amount, _now()))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True})

    @app.route("/api/crowdfund/mine/<int:cid>/close", methods=["POST"], endpoint="cf_close")
    @login_required
    def _close(cid):
        if not is_on():
            return off()
        c = _conn()
        try:
            r = _own(c, cid)
            if not r:
                return jsonify({"success": False, "error": "not_found"}), 404
            if r["status"] in ("active", "paused", "pending"):
                c.execute("UPDATE cf_campaigns SET status='ended', updated_at=? WHERE id=?", (_now(), cid))
                c.commit()
        finally:
            c.close()
        _log(cid, "user:%s" % _owner_id(), "closed", "")
        return jsonify({"success": True})

    @app.route("/api/crowdfund/mine/<int:cid>/donors.csv", methods=["GET"], endpoint="cf_donors_csv")
    @login_required
    def _donors_csv(cid):
        if not is_on():
            return off()
        c = _conn()
        try:
            r = _own(c, cid)
            if not r:
                return jsonify({"success": False, "error": "not_found"}), 404
            rows = c.execute("SELECT paid_at, donor_name, anonymous, amount, message, reference FROM cf_donations WHERE campaign_id=? AND status='paid' ORDER BY id", (cid,)).fetchall()
        finally:
            c.close()
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["Date (UTC)", "Name", "Amount (NGN)", "Message", "Reference"])
        for x in rows:
            w.writerow([x["paid_at"], "Anonymous" if x["anonymous"] or not x["donor_name"] else _csv_safe(x["donor_name"]), x["amount"], _csv_safe(x["message"] or ""), x["reference"]])
        return Response(buf.getvalue(), mimetype="text/csv", headers={"Content-Disposition": "attachment; filename=fundraiser-%s-gifts.csv" % cid})

    # ---------------- pages and scripts
    @app.route("/funds", methods=["GET"], endpoint="cf_page_list")
    def _p_list():
        if not is_on():
            return page_off()
        return Response(LIST_HTML.replace("__LABEL__", html.escape(settings().get("label") or "CrowdFund")), mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.route("/fund/me", methods=["GET"], endpoint="cf_page_me")
    def _p_me():
        if not is_on():
            return page_off()
        return Response(ME_HTML, mimetype="text/html", headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})

    @app.route("/fund/<slug>", methods=["GET"], endpoint="cf_page_detail")
    def _p_detail(slug):
        if not is_on():
            return page_off()
        c = _conn()
        try:
            r = _get_by_slug(c, slug)
            cd = _campaign_dict(r) if r else None
        finally:
            c.close()
        if not cd:
            return Response("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><body style='font-family:system-ui;padding:30px'><h2>Fundraiser not found</h2><p><a href='/funds'>See other fundraisers</a></p>", status=404, mimetype="text/html")
        desc = "%s raised of %s. %s" % (_naira(cd["raised"]), _naira(cd["target"]), (cd["story"] or "")[:140].replace("\n", " "))
        page = (DETAIL_HTML.replace("__TITLE__", html.escape(cd["title"])).replace("__DESC__", html.escape(desc, quote=True)).replace("__SLUG__", html.escape(cd["slug"], quote=True)))
        return Response(page, mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.route("/net365-crowdfund.js", methods=["GET"], endpoint="cf_mobile_js")
    def _mjs():
        return Response(MOBILE_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    @app.route("/admin_crowdfund.js", methods=["GET"], endpoint="cf_admin_js")
    def _ajs():
        return Response(ADMIN_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    # ---------------- admin
    @app.route("/api/admin/crowdfund", methods=["GET"], endpoint="cf_admin_get")
    @admin_required
    def _admin_get():
        c = _conn()
        try:
            def rows(status_sql, args=()):
                return [_campaign_dict(r, admin=True) for r in c.execute("SELECT * FROM cf_campaigns WHERE %s ORDER BY id DESC LIMIT 100" % status_sql, args)]
            pend = rows("status='pending'")
            live = rows("status IN ('active','paused')")
            done = rows("status IN ('ended','completed','rejected')")
            reports = [dict(x) for x in c.execute("SELECT r.id, r.campaign_id, r.reason, r.contact, r.created_at, c.title, c.slug FROM cf_reports r JOIN cf_campaigns c ON c.id=r.campaign_id WHERE r.handled=0 ORDER BY r.id DESC LIMIT 100")]
            st = c.execute("SELECT COUNT(*) n, COALESCE(SUM(amount),0) a, COALESCE(SUM(fee),0) f FROM cf_donations WHERE status='paid'").fetchone()
            recent = [dict(x) for x in c.execute("SELECT d.id, d.reference, d.amount, d.fee, d.status, d.donor_name, d.donor_email, d.created_at, c.title FROM cf_donations d JOIN cf_campaigns c ON c.id=d.campaign_id ORDER BY d.id DESC LIMIT 25")]
            log = [dict(x) for x in c.execute("SELECT * FROM cf_log ORDER BY id DESC LIMIT 25")]
        finally:
            c.close()
        return jsonify({"success": True, "settings": settings(True), "pending": pend, "live": live, "closed": done, "reports": reports, "recent": recent, "log": log,
                        "totals": {"gifts": st["n"], "amount": st["a"], "fees": st["f"]}, "has_key": bool(_secret()), "test_key": _test_key()})

    @app.route("/api/admin/crowdfund", methods=["POST"], endpoint="cf_admin_set")
    @admin_required
    def _admin_set():
        inc = (_json().get("settings") or {})
        clean = {}
        for k, v in inc.items():
            if k not in DEFAULTS:
                continue
            v = str(v if v is not None else "").strip()
            if k in ("enabled", "require_review", "dev_mode"):
                v = "1" if v in ("1", "true", "True", "on") else "0"
            elif k in ("fee_pct",):
                try:
                    v = str(max(0.0, min(20.0, float(v or 0))))
                except ValueError:
                    v = DEFAULTS["fee_pct"]
            elif k in ("min_donation", "max_donation", "max_target", "max_days", "min_days", "owner_max"):
                try:
                    v = str(max(1, float(v)))
                except ValueError:
                    v = DEFAULTS[k]
            elif k == "label":
                v = v[:30] or "CrowdFund"
            elif k == "disclaimer":
                v = v[:700]
            clean[k] = v
        c = _conn()
        try:
            for k, v in clean.items():
                c.execute("INSERT OR REPLACE INTO cf_settings(k, v) VALUES(?,?)", (k, v))
            c.commit()
        finally:
            c.close()
        settings(True)
        return jsonify({"success": True})

    @app.route("/api/admin/crowdfund/<int:cid>/action", methods=["POST"], endpoint="cf_admin_action")
    @admin_required
    def _admin_action(cid):
        d = _json()
        act = str(d.get("action") or "")
        note = _clean(d.get("note"), 300)
        s = settings()
        c = _conn()
        try:
            r = c.execute("SELECT * FROM cf_campaigns WHERE id=?", (cid,)).fetchone()
            if not r:
                return jsonify({"success": False, "error": "not_found"}), 404
            msg = "Done"
            if act == "approve":
                if r["status"] not in ("pending", "paused", "rejected"):
                    return jsonify({"success": False, "error": "Only pending, paused or rejected campaigns can be approved."}), 400
                code = r["subaccount_code"]
                dev = s.get("dev_mode") == "1" and _test_key()
                if not code and not dev:
                    data, err = _ps("POST", "/subaccount", json={"business_name": ("%s (CF%s)" % (r["title"], r["id"]))[:80], "settlement_bank": r["bank_code"], "account_number": r["account_number"],
                                                              "percentage_charge": float(_num(s, "fee_pct", 0, 20)), "description": "Net365 CrowdFund %s" % r["slug"]})
                    if not data or not data.get("subaccount_code"):
                        _log(cid, "admin", "approve_failed", err)
                        return jsonify({"success": False, "error": "Paystack could not set up the payout account: %s" % err}), 400
                    code = data["subaccount_code"]
                ends = (datetime.utcnow() + timedelta(days=int(r["days"] or 30))).strftime("%Y-%m-%d %H:%M:%S") if r["status"] != "paused" or not r["ends_at"] else r["ends_at"]
                c.execute("UPDATE cf_campaigns SET status='active', subaccount_code=?, ends_at=?, approved_at=COALESCE(approved_at,?), reject_reason=NULL, updated_at=? WHERE id=?", (code, ends, _now(), _now(), cid))
                _notify(r["owner_id"], "Your fundraiser is live", "\"%s\" was approved and can now receive gifts. Share your link!" % r["title"])
                msg = "Approved and live" + (" (test mode: no payout split)" if dev and not code else "")
            elif act == "reject":
                reason = note or "Does not meet our CrowdFund rules."
                c.execute("UPDATE cf_campaigns SET status='rejected', reject_reason=?, updated_at=? WHERE id=?", (reason, _now(), cid))
                _notify(r["owner_id"], "Fundraiser not approved", "\"%s\": %s" % (r["title"], reason), "warning")
            elif act in ("pause", "resume", "end"):
                new = {"pause": "paused", "resume": "active", "end": "ended"}[act]
                c.execute("UPDATE cf_campaigns SET status=?, updated_at=? WHERE id=?", (new, _now(), cid))
                if act != "resume":
                    _notify(r["owner_id"], "Fundraiser %s" % ("paused" if act == "pause" else "ended"), "\"%s\" was %s by Net365. %s" % (r["title"], "paused" if act == "pause" else "ended", note), "warning")
            elif act in ("feature", "unfeature"):
                c.execute("UPDATE cf_campaigns SET featured=? WHERE id=?", (1 if act == "feature" else 0, cid))
            elif act in ("verify", "unverify"):
                c.execute("UPDATE cf_campaigns SET verified=? WHERE id=?", (1 if act == "verify" else 0, cid))
            elif act == "note":
                c.execute("UPDATE cf_campaigns SET admin_note=? WHERE id=?", (note, cid))
            else:
                return jsonify({"success": False, "error": "Unknown action"}), 400
            c.commit()
        finally:
            c.close()
        _log(cid, "admin", act, note)
        return jsonify({"success": True, "message": msg})

    @app.route("/api/admin/crowdfund/report/<int:rid>/handle", methods=["POST"], endpoint="cf_admin_report")
    @admin_required
    def _admin_report(rid):
        c = _conn()
        try:
            c.execute("UPDATE cf_reports SET handled=1 WHERE id=?", (rid,))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True})

    @app.route("/api/admin/crowdfund/donation/<int:did>/refunded", methods=["POST"], endpoint="cf_admin_refunded")
    @admin_required
    def _admin_refunded(did):
        """Record-keeping only: refund the money in the Paystack dashboard first, then mark it here so the totals are right."""
        c = _conn()
        try:
            d = c.execute("SELECT * FROM cf_donations WHERE id=?", (did,)).fetchone()
            if not d:
                return jsonify({"success": False, "error": "not_found"}), 404
            c.execute("UPDATE cf_donations SET status='refunded', refunded_at=? WHERE id=?", (_now(), did))
            _recompute(c, d["campaign_id"])
            c.commit()
        finally:
            c.close()
        _log(d["campaign_id"], "admin", "refund_recorded", d["reference"])
        return jsonify({"success": True})

    logger.info("CrowdFund module loaded (OFF until enabled in the admin)")
    return {"fulfil": fulfil_crowdfund, "notify": notify_crowdfund_paid}


def _csv_safe(v):
    v = str(v or "")
    return ("'" + v) if v[:1] in ("=", "+", "-", "@") else v


# ============================================================================== pages

_BASE_CSS = r"""
:root{--bg:#f3f6fb;--card:#fff;--ink:#0f1630;--mut:#5b6685;--line:#e3e8f3;--brand:#1f6bff;--ok:#12a36b;--warn:#d97706;--bad:#d03a3a;--soft:#eef3ff}
@media (prefers-color-scheme:dark){:root{--bg:#0b1020;--card:#131b33;--ink:#eaf0ff;--mut:#9aa7cf;--line:#232f55;--soft:#172249}}
*{box-sizing:border-box}html,body{margin:0}body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;background:var(--bg);color:var(--ink);min-height:100vh;line-height:1.5}
.bar{position:sticky;top:0;z-index:20;display:flex;align-items:center;gap:8px;padding:10px 12px;background:rgba(243,246,251,.85);backdrop-filter:blur(10px);-webkit-backdrop-filter:blur(10px);border-bottom:1px solid var(--line)}
@media (prefers-color-scheme:dark){.bar{background:rgba(11,16,32,.85)}}
.bar a,.bar button{color:var(--ink);text-decoration:none;font-weight:700;font-size:14px;padding:7px 11px;border-radius:11px;border:1px solid var(--line);background:var(--card);cursor:pointer;font-family:inherit}
.bar .logo{border:0;background:none;font-weight:900;font-size:18px;padding:0 4px}.bar .logo b{color:var(--brand)}.sp{flex:1}
.wrap{max-width:720px;margin:0 auto;padding:14px 14px 60px}.card{background:var(--card);border:1px solid var(--line);border-radius:18px;padding:16px;margin:12px 0;box-shadow:0 6px 24px rgba(20,30,70,.06)}
h1{font-size:24px;line-height:1.2;margin:6px 0}h2{font-size:17px;margin:0 0 8px}.mut{color:var(--mut);font-size:13px}.pill{display:inline-block;font-size:12px;font-weight:800;padding:3px 10px;border-radius:20px;background:var(--soft);color:var(--brand);margin:0 6px 4px 0}
.pill.ok{background:rgba(18,163,107,.14);color:var(--ok)}.pill.w{background:rgba(217,119,6,.15);color:var(--warn)}.pill.b{background:rgba(208,58,58,.13);color:var(--bad)}
.prog{height:12px;border-radius:9px;background:var(--line);overflow:hidden;margin:8px 0 4px}.prog i{display:block;height:100%;background:linear-gradient(90deg,#35e0a1,#2fd7e6);border-radius:9px}
.go{width:100%;border:0;border-radius:14px;padding:14px;font-weight:900;font-size:16px;color:#fff;background:linear-gradient(135deg,#1f6bff,#6a3dff);cursor:pointer;font-family:inherit}.go:disabled{opacity:.55}
.go.alt{background:var(--soft);color:var(--brand)}input,select,textarea{width:100%;padding:11px 12px;border-radius:12px;border:1px solid var(--line);background:var(--bg);color:var(--ink);font:inherit;margin:4px 0 10px}
label{font-size:12.5px;color:var(--mut);font-weight:700;display:block}.chips{display:flex;flex-wrap:wrap;gap:8px;margin:6px 0 10px}.chip{padding:9px 14px;border-radius:30px;border:1.5px solid var(--line);background:var(--card);font-weight:800;cursor:pointer;color:var(--ink);font-family:inherit;font-size:14px}.chip.on{border-color:var(--brand);background:var(--soft);color:var(--brand)}
.err{color:var(--bad);font-size:13px;margin:4px 0}.disc{font-size:12px;color:var(--mut);line-height:1.5}.row{display:flex;gap:10px;align-items:center;justify-content:space-between}.big{font-size:26px;font-weight:900}
.empty{text-align:center;color:var(--mut);padding:30px 10px}.lk{color:var(--brand);font-weight:700;text-decoration:none}
"""

_BAR = r"""<div class="bar"><button id="bk" type="button" data-back aria-label="Back">← Back</button><a class="logo" href="/">Net<b>365</b></a><span class="sp"></span><a href="/funds">Fundraisers</a><a href="/" aria-label="Home">⌂</a></div>
<script>document.getElementById('bk').addEventListener('click',function(){try{if(document.referrer&&new URL(document.referrer).origin===location.origin&&history.length>1){history.back();return}}catch(e){}location.href='/funds'});</script>"""

_COMMON_JS = r"""
function $(i){return document.getElementById(i)}
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
function ngn(n){return '\u20A6'+Number(n||0).toLocaleString('en-NG',{maximumFractionDigits:0})}
function api(u,b){var o={credentials:'same-origin',headers:{'Content-Type':'application/json'}};if(b!==undefined){o.method='POST';o.body=JSON.stringify(b)}return fetch(u,o).then(function(r){return r.json().catch(function(){return{success:false,error:'Server error'}}).then(function(j){j._status=r.status;return j})})}
function card(c){var cat='<span class="pill">'+esc(c.icon)+' '+esc(c.category_label)+'</span>'+(c.verified?'<span class="pill ok">\u2714 Verified</span>':'');
 return '<a class="card" style="display:block;text-decoration:none;color:inherit" href="/fund/'+encodeURIComponent(c.slug)+'">'+cat+'<h2 style="margin:6px 0 4px">'+esc(c.title)+'</h2><div class="mut" style="margin-bottom:6px">'+esc(c.story)+(c.story&&c.story.length>=160?'\u2026':'')+'</div><div class="prog"><i style="width:'+c.pct+'%"></i></div><div class="row mut"><span><b style="color:var(--ink)">'+ngn(c.raised)+'</b> of '+ngn(c.target)+'</span><span>'+c.donors+' gift'+(c.donors==1?'':'s')+(c.days_left!=null?' \u00B7 '+c.days_left+'d left':'')+'</span></div></a>'}
"""

LIST_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>__LABEL__ - Net365</title>
<meta name="description" content="Support people and causes in your community. Verified fundraisers, secure payments, direct payout to the beneficiary."><style>""" + _BASE_CSS + r"""</style></head><body>""" + _BAR + r"""
<div class="wrap"><h1>Net365 __LABEL__</h1><div class="mut">Together, we can make things happen. Every fundraiser is reviewed, and gifts go straight to the beneficiary's bank account.</div>
<div style="display:flex;gap:8px;margin:12px 0"><a class="go" style="text-align:center;text-decoration:none;flex:1" href="/fund/me">Start a fundraiser</a></div>
<input id="q" placeholder="Search by title or city" maxlength="60"><div class="chips" id="cats"></div><div id="list"><div class="empty">Loading\u2026</div></div>
<div class="disc" id="disc"></div></div>
<script>""" + _COMMON_JS + r"""
var cat='',q='',timer;
api('/api/crowdfund/config').then(function(c){if(!c.success)return;$('disc').textContent=c.disclaimer||'';var h='<button class="chip on" data-c="">All</button>';c.categories.forEach(function(x){h+='<button class="chip" data-c="'+esc(x[0])+'">'+esc(x[2])+' '+esc(x[1])+'</button>'});$('cats').innerHTML=h});
$('cats').addEventListener('click',function(e){var b=e.target.closest('.chip');if(!b)return;cat=b.getAttribute('data-c');[].forEach.call($('cats').children,function(x){x.className='chip'+(x===b?' on':'')});load()});
$('q').addEventListener('input',function(){clearTimeout(timer);timer=setTimeout(function(){q=$('q').value;load()},300)});
function load(){api('/api/crowdfund/list?category='+encodeURIComponent(cat)+'&q='+encodeURIComponent(q)).then(function(r){var l=$('list');if(!r.success||!r.items.length){l.innerHTML='<div class="empty">No fundraisers here yet. Be the first to <a class="lk" href="/fund/me">start one</a>.</div>';return}l.innerHTML=r.items.map(card).join('')})}
load();
</script></body></html>"""

DETAIL_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><title>__TITLE__ - Net365</title>
<meta name="description" content="__DESC__"><meta property="og:title" content="__TITLE__"><meta property="og:description" content="__DESC__"><meta property="og:type" content="website"><meta name="twitter:card" content="summary">
<style>""" + _BASE_CSS + r"""
.upd{border-top:1px solid var(--line);padding:10px 0}.upd:first-child{border-top:0}.don{display:flex;justify-content:space-between;gap:8px;border-top:1px solid var(--line);padding:8px 0;font-size:14px}.don:first-child{border-top:0}
.shr{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.shr a,.shr button{flex:1;min-width:110px;text-align:center;text-decoration:none;font-weight:800;font-size:13px;padding:10px;border-radius:12px;border:1px solid var(--line);background:var(--card);color:var(--ink);cursor:pointer;font-family:inherit}
.thanks{background:rgba(18,163,107,.12);border:1px solid rgba(18,163,107,.4);border-radius:14px;padding:12px;margin:10px 0;font-weight:700}
</style></head><body>""" + _BAR + r"""
<div class="wrap" id="root"><div class="empty">Loading\u2026</div></div>
<script src="/net365-paychannel.js" defer></script>
<script>""" + _COMMON_JS + r"""
var SLUG='__SLUG__',D=null,amt=0;
function load(){api('/api/crowdfund/'+encodeURIComponent(SLUG)).then(function(r){if(!r.success){$('root').innerHTML='<div class="empty">This fundraiser is not available.</div>';return}D=r;render()})}
function render(){var c=D.campaign,open=c.status==='active';
 var h='<div class="card"><span class="pill">'+esc(c.icon)+' '+esc(c.category_label)+'</span>'+(c.verified?'<span class="pill ok">\u2714 Verified by Net365</span>':'')+(c.status==='paused'?'<span class="pill w">Paused for review</span>':'')+(c.status==='ended'||c.status==='completed'?'<span class="pill w">Ended</span>':'')+(c.goal_reached?'<span class="pill ok">Goal reached</span>':'')
 +'<h1>'+esc(c.title)+'</h1><div class="mut">'+(c.city?esc(c.city)+' \u00B7 ':'')+'For: '+esc(c.beneficiary_name)+'</div>'
 +'<div class="prog"><i style="width:'+c.pct+'%"></i></div><div class="row"><div><span class="big">'+ngn(c.raised)+'</span> <span class="mut">raised of '+ngn(c.target)+'</span></div><div class="mut" style="text-align:right">'+c.donors+' gift'+(c.donors==1?'':'s')+(c.days_left!=null&&open?'<br>'+c.days_left+' day'+(c.days_left==1?'':'s')+' left':'')+'</div></div></div>';
 if(/[?&]paid=1/.test(location.search))h+='<div class="thanks" id="thx">\uD83D\uDC9A Thank you! We are confirming your gift\u2026</div>';
 h+='<div class="card"><h2>The story</h2><div id="story" style="white-space:pre-wrap;word-break:break-word"></div><div class="mut" style="margin-top:10px">Money is paid directly to a bank account ending <b>'+esc(c.account_hint)+'</b> ('+esc(c.bank_name||'bank')+'). Net365 does not hold it.</div></div>';
 if(open){h+='<div class="card" id="give"><h2>Give</h2><div class="chips" id="chips">'+[1000,2000,5000,10000,20000].map(function(a){return '<button class="chip" data-a="'+a+'">'+ngn(a)+'</button>'}).join('')+'</div>'
  +'<label>Or enter an amount (\u20A6)</label><input id="amt" inputmode="numeric" placeholder="e.g. 3000"><label>Your name (optional)</label><input id="nm" maxlength="60" placeholder="Shown on the supporters list"><label>Email for your receipt (optional)</label><input id="em" type="email" maxlength="120">'
  +'<label>Message of support (optional)</label><textarea id="ms" rows="2" maxlength="200"></textarea><label style="display:flex;gap:8px;align-items:center;font-weight:600"><input id="an" type="checkbox" style="width:auto;margin:0"> Hide my name</label>'
  +'<div class="mut" style="margin:8px 0">A '+D.fee_pct+'% platform fee supports Net365 and is taken from the gift. Paystack\'s processing fee is taken by Paystack. The rest goes to the beneficiary.</div><div class="err" id="er"></div><button class="go" id="gv">Give now</button></div>'}
 else h+='<div class="card"><div class="mut">This fundraiser is not taking gifts right now.</div></div>';
 h+='<div class="card"><h2>Updates and spending</h2>'+(D.updates.length?D.updates.map(function(u){return '<div class="upd"><div class="mut">'+esc(String(u.at).slice(0,10))+(u.kind==='expense'?' \u00B7 <b>Spent '+ngn(u.amount)+'</b>':'')+'</div><div style="white-space:pre-wrap;word-break:break-word">'+esc(u.body)+'</div></div>'}).join(''):'<div class="mut">No updates yet. Owners are asked to post updates and show how the money is used.</div>')+'</div>';
 h+='<div class="card"><h2>Supporters</h2>'+(D.donors.length?D.donors.map(function(d){return '<div class="don"><span><b>'+esc(d.name)+'</b>'+(d.message?'<div class="mut">'+esc(d.message)+'</div>':'')+'</span><b>'+ngn(d.amount)+'</b></div>'}).join(''):'<div class="mut">Be the first to give.</div>')+'</div>';
 h+='<div class="card"><h2>Share</h2><div class="shr"><a id="sw" target="_blank" rel="noopener">WhatsApp</a><a id="st" target="_blank" rel="noopener">Telegram</a><button id="sc">Copy link</button></div></div>';
 h+='<div class="card"><div class="disc">'+esc(D.disclaimer)+'</div><div style="margin-top:8px"><button class="chip" id="rp" style="font-size:12px">Report this fundraiser</button></div><div id="rpbox"></div></div>';
 $('root').innerHTML=h;$('story').textContent=c.story;
 var url=location.origin+'/fund/'+c.slug,t=encodeURIComponent('Please support: '+c.title+' '+url);
 $('sw').href='https://wa.me/?text='+t;$('st').href='https://t.me/share/url?url='+encodeURIComponent(url)+'&text='+encodeURIComponent(c.title);
 $('sc').onclick=function(){var b=this;(navigator.clipboard?navigator.clipboard.writeText(url):Promise.reject()).then(function(){b.textContent='Copied'},function(){prompt('Copy this link',url)})};
 if(open){$('chips').addEventListener('click',function(e){var b=e.target.closest('.chip');if(!b)return;$('amt').value=b.getAttribute('data-a');mark()});$('amt').addEventListener('input',mark);$('gv').onclick=give}
 $('rp').onclick=function(){$('rpbox').innerHTML='<label style="margin-top:8px">What is wrong with this fundraiser?</label><textarea id="rr" rows="2" maxlength="400"></textarea><input id="rc" placeholder="Your phone or email (optional)" maxlength="120"><button class="go alt" id="rs">Send report</button><div class="mut" id="rm"></div>';$('rs').onclick=function(){api('/api/crowdfund/'+encodeURIComponent(SLUG)+'/report',{reason:$('rr').value,contact:$('rc').value}).then(function(r){$('rm').textContent=r.success?r.message:(r.error||'Could not send')})}};
 if($('thx'))confirmPaid()}
function mark(){var v=$('amt').value.replace(/\D/g,'');[].forEach.call($('chips').children,function(b){b.className='chip'+(b.getAttribute('data-a')===v?' on':'')})}
function give(){var a=Number($('amt').value.replace(/\D/g,''));$('er').textContent='';if(!a){$('er').textContent='Enter an amount.';return}var b=$('gv');b.disabled=true;
 var pick=window.N3Pay?window.N3Pay.choose():Promise.resolve('');
 pick.then(function(ch){if(ch===null){b.disabled=false;return}
  api('/api/crowdfund/'+encodeURIComponent(SLUG)+'/donate',{amount:a,name:$('nm').value,email:$('em').value,message:$('ms').value,anonymous:$('an').checked,pay_channel:ch||undefined}).then(function(r){
   if(r.success&&r.authorization_url){try{sessionStorage.setItem('cf_ref',r.reference)}catch(e){}location.href=r.authorization_url}else{b.disabled=false;$('er').textContent=r.error||'Could not start the payment.'}})})}
function confirmPaid(){var ref=null;try{ref=sessionStorage.getItem('cf_ref')}catch(e){}if(!ref){$('thx').textContent='\uD83D\uDC9A Thank you for your support!';return}var n=0;(function t(){api('/api/crowdfund/donation/'+encodeURIComponent(ref)).then(function(r){if(r.success&&r.status==='paid'){$('thx').textContent='\uD83D\uDC9A Thank you! Your gift of '+ngn(r.amount)+' was received.';load_quiet();return}if(++n<8)setTimeout(t,2500);else $('thx').textContent='\uD83D\uDC9A Thank you! Your payment is being confirmed and will show here shortly.'})})()}
function load_quiet(){api('/api/crowdfund/'+encodeURIComponent(SLUG)).then(function(r){if(r.success){D=r;var th=$('thx').textContent;render();$('thx')&&($('thx').textContent=th)}})}
load();
</script></body></html>"""

ME_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="robots" content="noindex"><title>My fundraisers - Net365</title>
<style>""" + _BASE_CSS + r"""</style></head><body>""" + _BAR + r"""
<div class="wrap"><h1>My fundraisers</h1><div id="login" class="card" style="display:none"><h2>Please log in first</h2><div class="mut">Open Net365, log in, then come back to this page.</div><p><a class="go" style="display:block;text-align:center;text-decoration:none" href="/">Go to Net365</a></p></div>
<div id="main" style="display:none"><div id="mine"></div><div class="card" id="newc"><h2>Start a fundraiser</h2>
<div class="mut" style="margin-bottom:8px">Our team reviews every fundraiser before it goes live. Gifts are paid straight to the bank account you give below.</div>
<label>Title</label><input id="t" maxlength="90" placeholder="e.g. Help Ada pay her final-year school fees"><label>Category</label><select id="cat"></select>
<label>Who is the money for?</label><select id="bt"></select><label>Beneficiary name (the person or organisation)</label><input id="bn" maxlength="80">
<label>The story: who, why, and what the money will do</label><textarea id="st" rows="6" maxlength="4000"></textarea>
<div class="row" style="gap:10px"><div style="flex:1"><label>Target (&#8358;)</label><input id="tg" inputmode="numeric"></div><div style="flex:1"><label>Days to run</label><input id="dy" inputmode="numeric" value="30"></div></div>
<label>City</label><input id="ci" maxlength="60"><label>Your phone number</label><input id="ph" inputmode="tel" maxlength="16">
<h2 style="margin-top:8px">Where the money goes</h2><div class="mut">Gifts are settled directly to this bank account by our payment partner. Net365 never holds the money.</div>
<label>Bank</label><select id="bk2"></select><label>Account number</label><input id="an" inputmode="numeric" maxlength="10"><button class="go alt" id="rs" type="button">Check account name</button><div id="rn" class="mut" style="margin:6px 0 10px"></div>
<label style="display:flex;gap:8px;align-items:flex-start;font-weight:600"><input id="ack" type="checkbox" style="width:auto;margin-top:4px"><span>I confirm supporters are giving gifts. They will not receive shares, interest, profit or any return, and I will use the money as I described.</span></label>
<div class="err" id="er"></div><button class="go" id="sub">Submit for review</button><div class="disc" id="disc" style="margin-top:10px"></div></div></div></div>
<script>""" + _COMMON_JS + r"""
var CFG=null;
function badge(s){var m={pending:['w','Waiting for review'],active:['ok','Live'],paused:['w','Paused'],ended:['b','Ended'],rejected:['b','Not approved'],completed:['ok','Completed']}[s]||['','' + s];return '<span class="pill '+m[0]+'">'+m[1]+'</span>'}
function mine(){api('/api/crowdfund/mine').then(function(r){if(r._status===401||r._status===403||(!r.success&&/login|auth|token|unauthor/i.test(r.error||''))){$('login').style.display='block';return}
 $('main').style.display='block';var l=$('mine');if(!r.success){l.innerHTML='<div class="err">'+esc(r.error||'Could not load')+'</div>';return}
 l.innerHTML=r.items.map(function(c){var live=c.status==='active'||c.status==='paused'||c.status==='ended';
  return '<div class="card">'+badge(c.status)+(c.verified?'<span class="pill ok">\u2714 Verified</span>':'')+'<h2>'+esc(c.title)+'</h2><div class="prog"><i style="width:'+c.pct+'%"></i></div><div class="row mut"><span><b style="color:var(--ink)">'+ngn(c.raised)+'</b> of '+ngn(c.target)+'</span><span>'+c.donors+' gift(s)</span></div>'
  +(c.reject_reason?'<div class="err">'+esc(c.reject_reason)+'</div>':'')
  +(live?'<div class="shr" style="display:flex;gap:8px;flex-wrap:wrap;margin-top:8px"><a class="chip" style="text-decoration:none" href="/fund/'+esc(c.slug)+'">Open page</a><button class="chip" data-u="'+c.id+'">Post update</button><button class="chip" data-x="'+c.id+'">Report spending</button><a class="chip" style="text-decoration:none" href="/api/crowdfund/mine/'+c.id+'/donors.csv">Download gifts (CSV)</a>'+(c.status==='active'?'<button class="chip" data-e="'+c.id+'">End fundraiser</button>':'')+'</div><div id="ub'+c.id+'"></div>':'')+'</div>'}).join('')||''}).catch(function(){$('login').style.display='block'})}
$('mine').addEventListener('click',function(e){var b=e.target.closest('button');if(!b)return;var u=b.getAttribute('data-u'),x=b.getAttribute('data-x'),en=b.getAttribute('data-e');
 if(en){if(confirm('End this fundraiser? It will stop taking gifts.'))api('/api/crowdfund/mine/'+en+'/close',{}).then(mine);return}
 var id=u||x;if(!id)return;var exp=!!x;$('ub'+id).innerHTML='<label style="margin-top:8px">'+(exp?'What was the money spent on?':'Update for your supporters')+'</label><textarea id="ubt'+id+'" rows="3" maxlength="1200"></textarea>'+(exp?'<label>Amount spent (\u20A6)</label><input id="uba'+id+'" inputmode="numeric">':'')+'<button class="go alt" data-s="'+id+'" data-k="'+(exp?'expense':'update')+'">Post</button>';});
document.addEventListener('click',function(e){var b=e.target.closest('button[data-s]');if(!b)return;var id=b.getAttribute('data-s');api('/api/crowdfund/mine/'+id+'/update',{kind:b.getAttribute('data-k'),body:$('ubt'+id).value,amount:$('uba'+id)?$('uba'+id).value:undefined}).then(function(r){if(r.success)mine();else alert(r.error||'Could not post')})});
api('/api/crowdfund/config').then(function(c){CFG=c;if(!c.enabled)return;$('disc').textContent=c.disclaimer;$('cat').innerHTML=c.categories.map(function(x){return '<option value="'+esc(x[0])+'">'+esc(x[2])+' '+esc(x[1])+'</option>'}).join('');$('bt').innerHTML=c.beneficiary_types.map(function(x){return '<option value="'+esc(x[0])+'">'+esc(x[1])+'</option>'}).join('')});
api('/api/crowdfund/banks').then(function(r){$('bk2').innerHTML='<option value="">Choose your bank</option>'+((r.banks||[]).map(function(b){return '<option value="'+esc(b.code)+'">'+esc(b.name)+'</option>'}).join(''))});
$('rs').onclick=function(){$('rn').textContent='Checking\u2026';api('/api/crowdfund/resolve',{bank_code:$('bk2').value,account_number:$('an').value}).then(function(r){$('rn').innerHTML=r.success?('Account name: <b>'+esc(r.account_name)+'</b>. It must be the beneficiary\'s account.'):'<span class="err">'+esc(r.error||'Could not check')+'</span>'})};
$('sub').onclick=function(){$('er').textContent='';var b=this;b.disabled=true;var bk=$('bk2');api('/api/crowdfund/campaigns',{title:$('t').value,category:$('cat').value,beneficiary_type:$('bt').value,beneficiary_name:$('bn').value,story:$('st').value,target:$('tg').value,days:$('dy').value,city:$('ci').value,phone:$('ph').value,bank_code:bk.value,bank_name:bk.options[bk.selectedIndex]?bk.options[bk.selectedIndex].text:'',account_number:$('an').value,acknowledge:$('ack').checked}).then(function(r){b.disabled=false;if(r.success){alert(r.message);location.reload()}else $('er').textContent=r.error||'Could not submit'})};
mine();
</script></body></html>"""

MOBILE_JS = r"""(function(){
  if (window.__n365Cf) return; window.__n365Cf = 1;
  function boot(){
    fetch('/api/crowdfund/config', {credentials:'same-origin'}).then(function(r){ return r.json(); }).then(function(c){
      if (!c || !c.success || !c.enabled) return;
      var n = 0;
      (function t(){
        var zone = document.getElementById('n3Discover');
        if (zone) {
          if (document.getElementById('n3cfCard')) return;
          var b = document.createElement('button'); b.type = 'button'; b.id = 'n3cfCard'; b.className = 'contact-btn';
          b.innerHTML = '<span style="width:38px;height:38px;border-radius:50%;flex:none;display:grid;place-items:center;color:#fff;font-size:18px;background:radial-gradient(circle at 35% 28%,#86efac,#16a34a)">♥</span><span style="flex:1;min-width:0"><b style="display:block;font-size:15px">' + String(c.label || 'CrowdFund').replace(/[<>&]/g, '') + '</b><span style="display:block;font-size:12.5px;opacity:.75">Support a cause or start a fundraiser</span></span><span aria-hidden="true" style="opacity:.6;font-size:20px">›</span>';
          b.onclick = function(){ location.href = '/funds'; };
          zone.appendChild(b); return;
        }
        if (++n < 20) setTimeout(t, 400);
      })();
    }).catch(function(){});
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
"""

ADMIN_JS = r"""(function(){
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function post(p, b){ return api(p, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(b || {})}); }
  function toast(m){ if (typeof showToast === 'function') showToast(m); else alert(m); }
  var ngn = function(n){ return '₦' + Number(n || 0).toLocaleString(undefined, {maximumFractionDigits: 0}); };
  var bd = 'border-top:1px solid var(--border-color,#e2e8f0);';
  var btn = function(l, fn, cls){ return '<button class="btn ' + (cls || 'btn-secondary') + '" style="padding:3px 9px;font-size:12px;margin:1px;" onclick="' + fn + '">' + l + '</button>'; };
  function campRow(c, kind){
    var acts = '';
    if (kind === 'pending') acts = btn('Approve', 'cfAct(' + c.id + ',\'approve\')', 'btn-primary') + btn('Reject', 'cfReject(' + c.id + ')');
    else if (c.raw_status === 'active') acts = btn('Pause', 'cfAct(' + c.id + ',\'pause\')') + btn('End', 'cfAct(' + c.id + ',\'end\')') + btn(c.verified ? 'Unverify' : 'Verify', 'cfAct(' + c.id + ',\'' + (c.verified ? 'unverify' : 'verify') + '\')') + btn(c.featured ? 'Unfeature' : 'Feature', 'cfAct(' + c.id + ',\'' + (c.featured ? 'unfeature' : 'feature') + '\')');
    else if (c.raw_status === 'paused') acts = btn('Resume', 'cfAct(' + c.id + ',\'resume\')', 'btn-primary') + btn('End', 'cfAct(' + c.id + ',\'end\')');
    else if (c.raw_status === 'rejected') acts = btn('Approve anyway', 'cfAct(' + c.id + ',\'approve\')');
    return '<div style="' + bd + 'padding:8px 0;font-size:13px;"><b>' + esc(c.title) + '</b> <span style="opacity:.7">#' + c.id + ' · ' + esc(c.raw_status) + ' · ' + esc(c.category_label) + '</span>'
      + '<div style="opacity:.85;">Target ' + ngn(c.target) + ' · raised ' + ngn(c.raised) + ' (' + c.donors + ' gifts) · owner user #' + esc(c.owner_id) + ' · ' + esc(c.phone) + ' · ' + esc(c.city) + '</div>'
      + '<div style="opacity:.85;">For: ' + esc(c.beneficiary_name) + ' (' + esc(c.beneficiary_type) + ') · Bank: ' + esc(c.bank_name) + ' ' + esc(c.account_number) + ' · name on account: <b>' + esc(c.account_name) + '</b>' + (c.resolved ? '' : ' <span style="color:#d97706">(not verified by bank)</span>') + '</div>'
      + (kind === 'pending' ? '<details style="margin:4px 0;"><summary>Read the story</summary><div style="white-space:pre-wrap;padding:6px;opacity:.9;">' + esc(c.story) + '</div></details>' : '')
      + (c.reject_reason ? '<div style="color:#c93434;">Rejected: ' + esc(c.reject_reason) + '</div>' : '') + (c.admin_note ? '<div style="opacity:.7;">Note: ' + esc(c.admin_note) + '</div>' : '')
      + '<div>' + acts + ' <a href="/fund/' + esc(c.slug) + '" target="_blank" rel="noopener" style="font-size:12px;">open page</a></div></div>';
  }
  window.loadCrowdFund = async function(){
    var host = document.getElementById('crowdfundPanel'); if (!host) return;
    var d = null; try { d = await api('/api/admin/crowdfund'); } catch (e) {}
    if (!d || !d.success) { host.innerHTML = '<span style="color:#c93434">Could not load CrowdFund. Make sure net365_crowdfund.py is on the server and the app was restarted.</span>'; return; }
    var s = d.settings;
    host.innerHTML = '<h3 style="margin:0 0 6px;">CrowdFund (donations only)</h3>'
      + '<div style="font-size:13px;opacity:.85;margin-bottom:8px;">Donation and community fundraising. Each approved campaign gets its own Paystack payout account in the beneficiary\'s name, so Net365 never holds the money. Do not offer shares, interest, profit or any return here: that is investment crowdfunding and needs an SEC-registered intermediary. Keep this OFF until you have your regulator\'s and Paystack\'s answers.</div>'
      + (d.has_key ? '' : '<div style="color:#c93434;font-size:13px;">PAYSTACK_SECRET_KEY is not set: payouts cannot be created.</div>')
      + (d.test_key ? '<div style="color:#d97706;font-size:13px;">Paystack TEST key detected. Dev mode (below) is allowed on this server.</div>' : '<div style="font-size:13px;opacity:.8;">Live Paystack key: Dev mode is ignored, every campaign needs a real payout account.</div>')
      + '<label style="font-size:14px;display:block;margin:6px 0;"><input type="checkbox" id="cf_enabled" ' + (s.enabled === '1' ? 'checked' : '') + '> <b>CrowdFund is open to the public</b></label>'
      + '<div style="display:flex;flex-wrap:wrap;gap:12px;">'
      + [['fee_pct', 'Net365 fee %'], ['min_donation', 'Min gift ₦'], ['max_donation', 'Max gift ₦'], ['max_target', 'Max target ₦'], ['min_days', 'Min days'], ['max_days', 'Max days'], ['owner_max', 'Open campaigns per person'], ['label', 'Menu name']].map(function(f){ return '<label style="font-size:12px;">' + f[1] + '<br><input class="pg-in" id="cf_' + f[0] + '" style="width:120px" value="' + esc(s[f[0]]) + '"></label>'; }).join('')
      + '</div><label style="font-size:13px;display:block;margin-top:6px;"><input type="checkbox" id="cf_dev_mode" ' + (s.dev_mode === '1' ? 'checked' : '') + '> Dev mode (staging with a Paystack TEST key only: skips the payout split so test cards work)</label>'
      + '<div style="margin-top:6px;"><label style="font-size:12px;">Disclaimer shown to donors and creators<br><textarea class="pg-in" id="cf_disclaimer" style="width:100%;height:70px;">' + esc(s.disclaimer) + '</textarea></label></div>'
      + '<div style="margin-top:6px;">' + btn('Save', 'cfSave()', 'btn-primary') + '</div>'
      + '<div style="margin:12px 0;padding:8px;border-radius:8px;background:rgba(128,128,150,.12);font-size:13px;">Gifts received: <b>' + d.totals.gifts + '</b> · Total: <b>' + ngn(d.totals.amount) + '</b> · Net365 fees: <b>' + ngn(d.totals.fees) + '</b></div>'
      + '<h4 style="margin:12px 0 4px;">Waiting for review (' + d.pending.length + ')</h4>' + (d.pending.map(function(c){ return campRow(c, 'pending'); }).join('') || '<div style="font-size:13px;opacity:.7;">Nothing waiting.</div>')
      + '<h4 style="margin:12px 0 4px;">Reports (' + d.reports.length + ')</h4>' + (d.reports.map(function(r){ return '<div style="' + bd + 'padding:6px 0;font-size:13px;"><b>' + esc(r.title) + '</b> · ' + esc(r.created_at) + '<div>' + esc(r.reason) + (r.contact ? ' · ' + esc(r.contact) : '') + '</div>' + btn('Mark handled', 'cfHandle(' + r.id + ')') + ' <a href="/fund/' + esc(r.slug) + '" target="_blank" rel="noopener" style="font-size:12px;">open page</a></div>'; }).join('') || '<div style="font-size:13px;opacity:.7;">No open reports. A campaign is paused automatically after reports from 3 different people.</div>')
      + '<h4 style="margin:12px 0 4px;">Live and paused (' + d.live.length + ')</h4>' + (d.live.map(function(c){ return campRow(c, 'live'); }).join('') || '<div style="font-size:13px;opacity:.7;">None.</div>')
      + '<h4 style="margin:12px 0 4px;">Recent gifts</h4>' + (d.recent.map(function(x){ return '<div style="' + bd + 'padding:4px 0;font-size:12.5px;">' + esc(x.created_at) + ' · ' + ngn(x.amount) + ' · ' + esc(x.status) + ' · ' + esc(x.title) + ' · ' + esc(x.donor_name || 'anonymous') + ' · ' + esc(x.donor_email) + (x.status === 'paid' ? ' ' + btn('Record refund', 'cfRefund(' + x.id + ')') : '') + '</div>'; }).join('') || '<div style="font-size:13px;opacity:.7;">None yet.</div>')
      + '<div style="font-size:12px;opacity:.7;margin-top:4px;">Refunds: do the refund in the Paystack dashboard first, then click Record refund so totals stay correct.</div>'
      + '<h4 style="margin:12px 0 4px;">Closed (' + d.closed.length + ')</h4>' + (d.closed.slice(0, 15).map(function(c){ return campRow(c, 'closed'); }).join('') || '<div style="font-size:13px;opacity:.7;">None.</div>')
      + '<h4 style="margin:12px 0 4px;">Audit trail</h4>' + (d.log.map(function(l){ return '<div style="font-size:12px;' + bd + 'padding:3px 0;">' + esc(l.created_at) + ' · #' + l.campaign_id + ' · ' + esc(l.actor) + ' · <b>' + esc(l.action) + '</b> ' + esc(l.note) + '</div>'; }).join(''));
  };
  window.cfSave = async function(){
    var s = {enabled: document.getElementById('cf_enabled').checked ? '1' : '0', dev_mode: document.getElementById('cf_dev_mode').checked ? '1' : '0', disclaimer: document.getElementById('cf_disclaimer').value};
    ['fee_pct', 'min_donation', 'max_donation', 'max_target', 'min_days', 'max_days', 'owner_max', 'label'].forEach(function(k){ s[k] = document.getElementById('cf_' + k).value; });
    var r = await post('/api/admin/crowdfund', {settings: s}); toast(r.success ? 'Saved' : (r.error || 'Failed')); loadCrowdFund();
  };
  window.cfAct = async function(id, act, note){ var r = await post('/api/admin/crowdfund/' + id + '/action', {action: act, note: note || ''}); toast(r.success ? (r.message || 'Done') : (r.error || 'Failed')); loadCrowdFund(); };
  window.cfReject = function(id){ var n = prompt('Reason shown to the owner:', 'We could not verify the details. Please add more information and apply again.'); if (n !== null) cfAct(id, 'reject', n); };
  window.cfHandle = async function(id){ await post('/api/admin/crowdfund/report/' + id + '/handle', {}); loadCrowdFund(); };
  window.cfRefund = async function(id){ if (!confirm('Only click this AFTER you refunded the donor in the Paystack dashboard. Continue?')) return; await post('/api/admin/crowdfund/donation/' + id + '/refunded', {}); loadCrowdFund(); };
})();
"""
