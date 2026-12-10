"""
net365_adidentity.py - Net365 Ad Identity: what a customer has told us they do and do not want to see.

One preference profile per Net365 ACCOUNT (not per Telegram id or phone), used by every channel: web, Telegram, WhatsApp, email.

A customer can choose, and each choice does exactly what it says (one choice never silently becomes a bigger one):
  hide this advert          -> only that advert
  hide this business        -> every advert from that business
  hide this kind (category) -> every advert in that category
  show me fewer like this   -> the category is shown at most once a week
  report                    -> sent to admin for review (and hidden for the reporter)
  pause all adverts         -> everything, on every channel, for N days or until switched back on
  channel switches          -> web / Telegram / WhatsApp / email on or off
Sensitive categories (faith, politics) are never shown unless the customer opts in. Net365 never guesses anyone's religion or other
personal traits: it only stores what the customer chose.

The admin sees totals (how many hid what), never who. The admin cannot switch a customer's choices off.

Every function that sits on a receipt path swallows its own errors and fails OPEN to "no preference found" only for non-sensitive
adverts, so a fault here can never block a receipt.
"""
from __future__ import annotations

import logging
import re
import sqlite3
import threading
from datetime import datetime, timedelta, timezone

from flask import g, jsonify, request

logger = logging.getLogger(__name__)

_db = None
_ready = False

CATEGORIES = [   # slug, name, sensitive
    ("finance", "Banks, loans and insurance", 0),
    ("energy", "Solar, inverters and power", 0),
    ("education", "Schools, tutorials and training", 0),
    ("technology", "Phones, computers and software", 0),
    ("telecom", "Internet, data and broadband", 0),
    ("electronics", "TVs and home appliances", 0),
    ("retail", "Fashion and shopping", 0),
    ("automotive", "Cars, parts and vehicle services", 0),
    ("travel", "Hotels, flights and tourism", 0),
    ("food", "Food and restaurants", 0),
    ("real_estate", "Property and construction", 0),
    ("health", "Health and wellness", 0),
    ("faith", "Faith and religion", 1),
    ("civic", "Politics and campaigns", 1),
    ("general", "Other", 0),
]
CHANNELS = ("web", "telegram", "whatsapp", "email")
SHOW_LESS_DAYS = 7


def _now():
    return datetime.now(timezone.utc)


def _iso(dt=None):
    return (dt or _now()).strftime("%Y-%m-%d %H:%M:%S")


def _c():
    c = _db.get_db_connection()
    try:
        c.row_factory = sqlite3.Row
    except Exception:
        pass
    return c


def _commit(c):
    c.commit()
    try:
        if c.in_transaction:
            c.execute("COMMIT")
    except Exception:
        pass


def _schema():
    c = _c()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS ad_categories (slug TEXT PRIMARY KEY, name TEXT NOT NULL, sensitive INTEGER NOT NULL DEFAULT 0, sort INTEGER NOT NULL DEFAULT 0)")
        c.execute("""CREATE TABLE IF NOT EXISTS user_ad_prefs (
            user_id INTEGER PRIMARY KEY, off_all INTEGER NOT NULL DEFAULT 0, off_until TEXT,
            ch_web INTEGER NOT NULL DEFAULT 1, ch_telegram INTEGER NOT NULL DEFAULT 1, ch_whatsapp INTEGER NOT NULL DEFAULT 1,
            ch_email INTEGER NOT NULL DEFAULT 1, updated_at TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS user_ad_blocks (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, scope TEXT NOT NULL, target TEXT NOT NULL,
            label TEXT, created_at TEXT NOT NULL, UNIQUE(user_id, scope, target))""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_uab_user ON user_ad_blocks(user_id)")
        c.execute("""CREATE TABLE IF NOT EXISTS ad_interactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, ad_ref TEXT, advertiser TEXT, category TEXT, label TEXT,
            action TEXT NOT NULL, channel TEXT, created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_adi_user ON ad_interactions(user_id, action, created_at)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_adi_act ON ad_interactions(action, created_at)")
        c.execute("""CREATE TABLE IF NOT EXISTS ad_reports (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, ad_ref TEXT NOT NULL, label TEXT, reason TEXT,
            status TEXT NOT NULL DEFAULT 'open', note TEXT, created_at TEXT NOT NULL)""")
        for i, (slug, name, sens) in enumerate(CATEGORIES):
            c.execute("INSERT OR IGNORE INTO ad_categories (slug, name, sensitive, sort) VALUES (?,?,?,?)", (slug, name, sens, i))
        for tbl in ("receipt_promos", "boost_ads", "success_page_ads"):
            try:
                c.execute(f"ALTER TABLE {tbl} ADD COLUMN category TEXT")
            except Exception:
                pass                          # already there, or that table does not exist in this install
        _commit(c)
    finally:
        c.close()


# ------------------------------------------------------------------ small lookups
def categories():
    c = _c()
    try:
        return [dict(r) for r in c.execute("SELECT slug, name, sensitive FROM ad_categories ORDER BY sort, name").fetchall()]
    finally:
        c.close()


def _valid_slug(slug):
    slug = str(slug or "").strip().lower()
    return slug if slug in {x[0] for x in CATEGORIES} or slug in {c["slug"] for c in categories()} else None


def _sensitive(slug):
    return slug in {c["slug"] for c in categories() if c["sensitive"]}


def resolve(ref):
    """'promo:12' / 'boost:7' / 'house:3' -> dict(kind, id, advertiser, category, label) from OUR records, never from the client."""
    try:
        kind, _, rid = str(ref or "").partition(":")
        rid = int(rid)
    except (ValueError, TypeError):
        return None
    c = _c()
    try:
        if kind == "promo":
            r = c.execute("SELECT advertiser_user_id AS a, category, title FROM receipt_promos WHERE id=?", (rid,)).fetchone()
            return r and {"kind": kind, "id": rid, "advertiser": f"u{r['a']}" if r["a"] else "net365", "category": r["category"], "label": (r["title"] or "")[:60]}
        if kind == "boost":
            r = c.execute("SELECT user_id AS a, category, title FROM boost_ads WHERE id=?", (rid,)).fetchone()
            return r and {"kind": kind, "id": rid, "advertiser": f"u{r['a']}", "category": r["category"], "label": (r["title"] or "")[:60]}
        if kind == "house":
            r = c.execute("SELECT * FROM success_page_ads WHERE id=?", (rid,)).fetchone()
            if not r:
                return None
            d = dict(r)
            name = str(d.get("advertiser_name") or "").strip().lower()
            return {"kind": kind, "id": rid, "advertiser": ("n:" + name[:40]) if name else "net365", "category": d.get("category"),
                    "label": str(d.get("headline") or d.get("title") or "")[:60]}
    except Exception:
        logger.warning("adidentity: could not resolve %s", ref, exc_info=True)
    finally:
        c.close()
    return None


def info_for(kind, ad_id, advertiser_user_id=None, category=None):
    """Fields a chat/web ad dict carries so the customer can act on it."""
    return {"ref": f"{kind}:{ad_id}", "adv": f"u{advertiser_user_id}" if advertiser_user_id else "net365", "cat": category or None}


# ------------------------------------------------------------------ the decision
def allowed(user_id, channel, ref=None, advertiser=None, category=None):
    """May this advert be shown to this customer on this channel? Never raises. Unknown customers get non-sensitive adverts only."""
    try:
        category = (category or "").strip().lower() or None
        if not user_id:
            return not (category and _sensitive(category))
        c = _c()
        try:
            p = c.execute("SELECT * FROM user_ad_prefs WHERE user_id=?", (user_id,)).fetchone()
            if p:
                if p["off_all"] and (not p["off_until"] or p["off_until"] > _iso()):
                    return False
                if channel in CHANNELS and not p["ch_" + channel]:
                    return False
            blocks = c.execute("SELECT scope, target FROM user_ad_blocks WHERE user_id=?", (user_id,)).fetchall()
            have = {(b["scope"], b["target"]) for b in blocks}
            if ref and ("ad", ref) in have:
                return False
            if advertiser and ("advertiser", advertiser) in have:
                return False
            if category:
                if ("category", category) in have:
                    return False
                if _sensitive(category) and ("category_allow", category) not in have:
                    return False
                if ("category_less", category) in have:
                    since = _iso(_now() - timedelta(days=SHOW_LESS_DAYS))
                    seen = c.execute("SELECT 1 FROM ad_interactions WHERE user_id=? AND action='shown' AND category=? AND created_at>=? LIMIT 1",
                                     (user_id, category, since)).fetchone()
                    if seen:
                        return False
            return True
        finally:
            c.close()
    except Exception:
        logger.warning("adidentity: allowed() failed; showing only non-sensitive adverts", exc_info=True)
        return not (category and category in ("faith", "civic"))


def channel_open(user_id, channel):
    """Is advertising on this channel switched on at all for this customer (global pause and channel switch only)?"""
    return allowed(user_id, channel, None, None, None)


def note_shown(user_id, channel, ref, advertiser=None, category=None, label=None):
    """Remember an advert was shown (feeds 'show me fewer' and the rejection rate). Fire and forget."""
    def _w():
        try:
            c = _c()
            try:
                c.execute("INSERT INTO ad_interactions (user_id, ad_ref, advertiser, category, label, action, channel, created_at) VALUES (?,?,?,?,?,?,?,?)",
                          (user_id, ref, advertiser, category, (label or "")[:60], "shown", channel, _iso()))
                _commit(c)
            finally:
                c.close()
        except Exception:
            logger.debug("adidentity: note_shown failed", exc_info=True)
    threading.Thread(target=_w, daemon=True).start()


# ------------------------------------------------------------------ customer actions
def _log(c, user_id, action, channel, ad=None, ref=None, reason=None):
    c.execute("INSERT INTO ad_interactions (user_id, ad_ref, advertiser, category, label, action, channel, created_at) VALUES (?,?,?,?,?,?,?,?)",
              (user_id, ref, (ad or {}).get("advertiser"), (ad or {}).get("category"), ((ad or {}).get("label") or reason or "")[:60], action, channel, _iso()))


def _block(c, user_id, scope, target, label):
    c.execute("INSERT OR IGNORE INTO user_ad_blocks (user_id, scope, target, label, created_at) VALUES (?,?,?,?,?)",
              (user_id, scope, target, (label or "")[:60], _iso()))


def apply_action(user_id, channel, action, ref=None, days=None, reason=None):
    """The one place a customer's choice is saved. Returns {success, message, ...}. Each action touches only what it names."""
    if not user_id:
        return {"success": False, "error": "no_account", "message": "Please sign in to Net365 to save ad choices."}
    action = str(action or "").strip().lower()
    ad = resolve(ref) if ref else None
    c = _c()
    try:
        if action in ("hide", "mute_advertiser", "mute_category", "less", "report"):
            if not ad:
                return {"success": False, "error": "unknown_ad", "message": "I could not find that advert any more."}
            label = ad["label"] or "this advert"
            if action == "hide":
                _block(c, user_id, "ad", ref, label)
                _log(c, user_id, "hide", channel, ad, ref)
                msg = "🙈 Done. That advert will not be shown to you again. Nothing else has changed."
            elif action == "mute_advertiser":
                _block(c, user_id, "advertiser", ad["advertiser"], label)
                _log(c, user_id, "mute_advertiser", channel, ad, ref)
                msg = "🚫 Done. You will not see adverts from this business again. Other businesses are not affected."
            elif action in ("mute_category", "less"):
                cat = _valid_slug(ad["category"])
                if not cat or cat == "general":
                    _block(c, user_id, "ad", ref, label)
                    _log(c, user_id, "hide", channel, ad, ref)
                    msg = "🙈 This advert has no category yet, so I only hid this one advert. Nothing else has changed."
                elif action == "mute_category":
                    _block(c, user_id, "category", cat, label)
                    _log(c, user_id, "mute_category", channel, ad, ref)
                    msg = "🚫 Done. You will not see this kind of advert any more. You can turn it back on any time in Ad preferences."
                else:
                    _block(c, user_id, "category_less", cat, label)
                    _log(c, user_id, "less", channel, ad, ref)
                    msg = f"👌 Done. You will see this kind of advert at most once a week."
            else:
                c.execute("INSERT INTO ad_reports (user_id, ad_ref, label, reason, created_at) VALUES (?,?,?,?,?)",
                          (user_id, ref, label, (str(reason or "Reported by a customer"))[:200], _iso()))
                _block(c, user_id, "ad", ref, label)
                _log(c, user_id, "report", channel, ad, ref, reason)
                msg = "🚩 Thank you. We will review this advert. It is hidden for you in the meantime."
            out = {"success": True, "message": msg, "undo": action != "report"}
            if action == "hide":
                n = c.execute("SELECT COUNT(*) FROM ad_interactions WHERE user_id=? AND action='hide' AND advertiser=? AND created_at>=?",
                              (user_id, ad["advertiser"], _iso(_now() - timedelta(days=30)))).fetchone()[0]
                have = c.execute("SELECT 1 FROM user_ad_blocks WHERE user_id=? AND scope='advertiser' AND target=?", (user_id, ad["advertiser"])).fetchone()
                if n >= 3 and not have:
                    out["suggest"] = {"action": "mute_advertiser", "ref": ref,
                                      "text": "You have hidden several adverts from this business. Would you like to hide all of them?"}
            _commit(c)
            return out
        if action == "pause_all":
            try:
                d = max(0, min(int(days or 0), 365))
            except (TypeError, ValueError):
                d = 0
            until = _iso(_now() + timedelta(days=d)) if d else None
            c.execute("INSERT INTO user_ad_prefs (user_id, off_all, off_until, updated_at) VALUES (?,?,?,?) "
                      "ON CONFLICT(user_id) DO UPDATE SET off_all=1, off_until=excluded.off_until, updated_at=excluded.updated_at", (user_id, 1, until, _iso()))
            _log(c, user_id, "pause_all", channel)
            _commit(c)
            return {"success": True, "undo": True, "message": f"🔕 Done. No adverts on any Net365 channel for {d} day{'s' if d != 1 else ''}." if d else
                    "🔕 Done. No adverts on any Net365 channel until you turn them back on in Ad preferences."}
        if action == "undo":
            row = c.execute("SELECT id, scope FROM user_ad_blocks WHERE user_id=? AND scope IN ('ad','advertiser','category','category_less') "
                            "AND created_at>=? ORDER BY id DESC LIMIT 1", (user_id, _iso(_now() - timedelta(minutes=30)))).fetchone()
            pa = c.execute("SELECT off_all, updated_at FROM user_ad_prefs WHERE user_id=?", (user_id,)).fetchone()
            if pa and pa["off_all"] and pa["updated_at"] and pa["updated_at"] >= _iso(_now() - timedelta(minutes=30)) and (not row):
                c.execute("UPDATE user_ad_prefs SET off_all=0, off_until=NULL, updated_at=? WHERE user_id=?", (_iso(), user_id))
                _commit(c)
                return {"success": True, "message": "↩️ Undone. Adverts are back on."}
            if not row:
                return {"success": False, "message": "There is nothing recent to undo. You can change everything in Ad preferences."}
            c.execute("DELETE FROM user_ad_blocks WHERE id=?", (row["id"],))
            _log(c, user_id, "undo", channel)
            _commit(c)
            return {"success": True, "message": "↩️ Undone."}
        return {"success": False, "error": "unknown_action", "message": "I did not understand that choice."}
    except Exception:
        logger.warning("adidentity: apply_action failed", exc_info=True)
        return {"success": False, "error": "failed", "message": "Sorry, I could not save that. Please try again."}
    finally:
        c.close()


def resume_from_chat(user_id, channel):
    """The customer sent "start ads": the account-level pause ends and adverts are switched back on for the channel they typed it in."""
    c = _c()
    try:
        c.execute("UPDATE user_ad_prefs SET off_all=0, off_until=NULL, updated_at=? WHERE user_id=?", (_iso(), user_id))
        if channel in CHANNELS:
            c.execute(f"UPDATE user_ad_prefs SET ch_{channel}=1 WHERE user_id=?", (user_id,))
        _log(c, user_id, "resume_all", channel)
        _commit(c)
    finally:
        c.close()


def admin_resume(user_q, reason):
    """Support tool for a customer who ASKED to have adverts back: ends their pauses. Logged. Their blocked businesses and kinds stay as they chose."""
    q = str(user_q or "").strip()
    c = _c()
    try:
        u = c.execute("SELECT id FROM users WHERE id = ? OR lower(email) = lower(?) LIMIT 1", (int(q) if q.isdigit() else -1, q)).fetchone()
        if not u:
            return False, "User not found."
        uid = int(u["id"])
        c.execute("UPDATE user_ad_prefs SET off_all=0, off_until=NULL, ch_web=1, ch_telegram=1, ch_whatsapp=1, ch_email=1, updated_at=? WHERE user_id=?", (_iso(), uid))
        try:
            c.execute("UPDATE whatsapp_links SET ads_opt_out=0, ads_mute_until=NULL WHERE user_id=?", (uid,))
            c.execute("UPDATE chat_ad_mutes SET ended_at=?, ended_by='support (customer asked)' WHERE user_id=? AND ended_at IS NULL", (_iso(), uid))
        except Exception:
            logger.debug("adidentity: chat mute tables not present", exc_info=True)
        c.execute("INSERT INTO ad_interactions (user_id, action, channel, label, created_at) VALUES (?,?,?,?,?)",
                  (uid, "admin_resume", "admin", (str(reason or "customer asked support"))[:60], _iso()))
        _commit(c)
        return True, None
    finally:
        c.close()


def my_preferences(user_id):
    c = _c()
    try:
        p = c.execute("SELECT * FROM user_ad_prefs WHERE user_id=?", (user_id,)).fetchone()
        off_all = bool(p and p["off_all"] and (not p["off_until"] or p["off_until"] > _iso()))
        prefs = {"off_all": off_all, "off_until": (p["off_until"] if p and off_all else None),
                 "channels": {ch: (bool(p["ch_" + ch]) if p else True) for ch in CHANNELS}}
        blocks = [dict(r) for r in c.execute("SELECT id, scope, target, label, created_at FROM user_ad_blocks WHERE user_id=? ORDER BY id DESC", (user_id,)).fetchall()]
        cats = []
        for cat in categories():
            state = "allow"
            for b in blocks:
                if b["target"] == cat["slug"]:
                    state = {"category": "block", "category_less": "less", "category_allow": "optin"}.get(b["scope"], state)
            if cat["sensitive"] and state == "allow":
                state = "off"            # sensitive kinds are off until the customer opts in
            cats.append({"slug": cat["slug"], "name": cat["name"], "sensitive": bool(cat["sensitive"]), "state": state})
        return {"prefs": prefs, "categories": cats,
                "advertisers": [b for b in blocks if b["scope"] == "advertiser"],
                "hidden_ads": sum(1 for b in blocks if b["scope"] == "ad")}
    finally:
        c.close()


def set_category_state(user_id, slug, state):
    slug = _valid_slug(slug)
    if not slug:
        return False, "Unknown category."
    sens = _sensitive(slug)
    c = _c()
    try:
        c.execute("DELETE FROM user_ad_blocks WHERE user_id=? AND scope IN ('category','category_less','category_allow') AND target=?", (user_id, slug))
        if state == "block":
            _block(c, user_id, "category", slug, slug)
        elif state == "less":
            _block(c, user_id, "category_less", slug, slug)
        elif state == "optin" and sens:
            _block(c, user_id, "category_allow", slug, slug)
        elif state not in ("allow", "off"):
            return False, "Unknown choice."
        _log(c, user_id, "category_" + str(state), "web", {"category": slug})
        _commit(c)
        return True, None
    finally:
        c.close()


def set_prefs(user_id, data):
    c = _c()
    try:
        c.execute("INSERT OR IGNORE INTO user_ad_prefs (user_id, updated_at) VALUES (?,?)", (user_id, _iso()))
        if "off_all" in data:
            off = bool(data.get("off_all"))
            until = None
            try:
                d = max(0, min(int(data.get("days") or 0), 365))
                until = _iso(_now() + timedelta(days=d)) if (off and d) else None
            except (TypeError, ValueError):
                pass
            c.execute("UPDATE user_ad_prefs SET off_all=?, off_until=?, updated_at=? WHERE user_id=?", (1 if off else 0, until, _iso(), user_id))
            _log(c, user_id, "pause_all" if off else "resume_all", "web")
        for ch, v in (data.get("channels") or {}).items():
            if ch in CHANNELS:
                c.execute(f"UPDATE user_ad_prefs SET ch_{ch}=?, updated_at=? WHERE user_id=?", (1 if v else 0, _iso(), user_id))
                _log(c, user_id, f"channel_{ch}_{'on' if v else 'off'}", "web")
        _commit(c)
    finally:
        c.close()


def unblock(user_id, block_id):
    c = _c()
    try:
        c.execute("DELETE FROM user_ad_blocks WHERE id=? AND user_id=?", (int(block_id), user_id))
        _commit(c)
    finally:
        c.close()


def restore_all(user_id):
    c = _c()
    try:
        c.execute("DELETE FROM user_ad_blocks WHERE user_id=?", (user_id,))
        c.execute("DELETE FROM user_ad_prefs WHERE user_id=?", (user_id,))
        _log(c, user_id, "restore", "web")
        _commit(c)
    finally:
        c.close()


def set_ad_category(kind, ad_id, slug, owner_id=None):
    """Set an advert's category. owner_id given = the advertiser doing it (must own the advert); None = admin."""
    slug = _valid_slug(slug)
    if not slug:
        return False, "Choose a category from the list."
    table, owner_col = {"promo": ("receipt_promos", "advertiser_user_id"), "boost": ("boost_ads", "user_id"), "house": ("success_page_ads", None)}.get(kind, (None, None))
    if not table or (owner_id is not None and not owner_col):
        return False, "That advert cannot be changed here."
    c = _c()
    try:
        sql = f"UPDATE {table} SET category=? WHERE id=?" + (f" AND {owner_col}=?" if owner_id is not None else "")
        cur = c.execute(sql, (slug, int(ad_id)) + ((owner_id,) if owner_id is not None else ()))
        _commit(c)
        return (cur.rowcount > 0), (None if cur.rowcount else "Advert not found.")
    finally:
        c.close()


# ------------------------------------------------------------------ admin analytics (totals only, never who)
def analytics(days=30):
    since = _iso(_now() - timedelta(days=days))
    c = _c()
    try:
        def n(q, a=()):
            return int(c.execute(q, a).fetchone()[0] or 0)
        act = {r["action"]: r["n"] for r in c.execute("SELECT action, COUNT(*) AS n FROM ad_interactions WHERE created_at>=? GROUP BY action", (since,)).fetchall()}
        shown = int(act.get("shown", 0))
        hides = sum(int(act.get(k, 0)) for k in ("hide", "mute_advertiser", "mute_category", "less", "report"))
        cats = []
        for r in c.execute("""SELECT COALESCE(category,'general') AS cat,
                SUM(action='shown') AS shown, SUM(action IN ('hide','mute_advertiser','mute_category','less','report')) AS hides
                FROM ad_interactions WHERE created_at>=? GROUP BY COALESCE(category,'general') ORDER BY hides DESC""", (since,)).fetchall():
            cats.append({"category": r["cat"], "shown": int(r["shown"] or 0), "hides": int(r["hides"] or 0),
                         "rate": round(100.0 * (r["hides"] or 0) / r["shown"], 1) if r["shown"] else None})
        advs = [dict(r) for r in c.execute("""SELECT advertiser, MAX(label) AS label, COUNT(*) AS hides, COUNT(DISTINCT user_id) AS customers
                FROM ad_interactions WHERE created_at>=? AND action IN ('hide','mute_advertiser','report') AND advertiser IS NOT NULL
                GROUP BY advertiser ORDER BY hides DESC LIMIT 10""", (since,)).fetchall()]
        reports = [dict(r) for r in c.execute("SELECT id, ad_ref, label, reason, status, created_at FROM ad_reports ORDER BY (status='open') DESC, id DESC LIMIT 30").fetchall()]
        unc = 0
        for tbl, cond in (("receipt_promos", "source='sponsored' AND status='approved'"), ("boost_ads", "status='approved'")):
            try:
                unc += n(f"SELECT COUNT(*) FROM {tbl} WHERE {cond} AND (category IS NULL OR category='' OR category='general')")
            except Exception:
                pass
        chan_off = {ch: n(f"SELECT COUNT(*) FROM user_ad_prefs WHERE ch_{ch}=0") for ch in CHANNELS}
        return {"days": days, "shown": shown, "hides": hides, "rejection_rate": round(100.0 * hides / shown, 1) if shown else None,
                "actions": {k: int(act.get(k, 0)) for k in ("hide", "mute_advertiser", "mute_category", "less", "report", "pause_all")},
                "paused_now": n("SELECT COUNT(*) FROM user_ad_prefs WHERE off_all=1 AND (off_until IS NULL OR off_until>?)", (_iso(),)),
                "channel_off": chan_off, "by_category": cats, "advertisers": advs, "reports": reports, "uncategorised_live": unc}
    finally:
        c.close()


# ------------------------------------------------------------------ routes
def init_adidentity(app, db, admin_required, login_required):
    global _db, _ready
    if _ready:
        return                                   # already started (app.py starts it; net365_adcredits tries too)
    _db = db
    try:
        _schema()
        _ready = True
    except Exception:
        logger.exception("adidentity: schema setup failed; ad choices are off")
        return

    @app.get("/api/adidentity/categories")
    def adidentity_categories():
        return jsonify(success=True, categories=categories())

    @app.get("/api/adidentity/me")
    @login_required
    def adidentity_me():
        return jsonify(success=True, **my_preferences(g.current_user_id))

    @app.post("/api/adidentity/prefs")
    @login_required
    def adidentity_prefs():
        set_prefs(g.current_user_id, request.get_json(silent=True) or {})
        return jsonify(success=True, **my_preferences(g.current_user_id))

    @app.post("/api/adidentity/category")
    @login_required
    def adidentity_category():
        d = request.get_json(silent=True) or {}
        ok, err = set_category_state(g.current_user_id, d.get("slug"), str(d.get("state") or ""))
        if not ok:
            return jsonify(success=False, error=err), 400
        return jsonify(success=True, **my_preferences(g.current_user_id))

    @app.post("/api/adidentity/unblock")
    @login_required
    def adidentity_unblock():
        unblock(g.current_user_id, (request.get_json(silent=True) or {}).get("id"))
        return jsonify(success=True, **my_preferences(g.current_user_id))

    @app.post("/api/adidentity/restore")
    @login_required
    def adidentity_restore():
        restore_all(g.current_user_id)
        return jsonify(success=True, **my_preferences(g.current_user_id))

    @app.post("/api/adidentity/set-category")
    @login_required
    def adidentity_set_category():
        d = request.get_json(silent=True) or {}
        ok, err = set_ad_category(str(d.get("kind") or ""), d.get("id") or 0, d.get("category"), owner_id=g.current_user_id)
        return (jsonify(success=True) if ok else (jsonify(success=False, error=err), 400))

    @app.get("/api/admin/adidentity/overview")
    @admin_required
    def adidentity_admin_overview():
        try:
            return jsonify(success=True, categories=categories(), **analytics(int(request.args.get("days") or 30)))
        except Exception as e:
            logger.exception("adidentity overview failed")
            return jsonify(success=False, error=str(e)), 500

    @app.post("/api/admin/adidentity/set-category")
    @admin_required
    def adidentity_admin_set_category():
        d = request.get_json(silent=True) or {}
        ok, err = set_ad_category(str(d.get("kind") or ""), d.get("id") or 0, d.get("category"))
        return (jsonify(success=True) if ok else (jsonify(success=False, error=err), 400))

    @app.post("/api/admin/adidentity/resume-user")
    @admin_required
    def adidentity_admin_resume():
        d = request.get_json(silent=True) or {}
        if len(str(d.get("reason") or "").strip()) < 5:
            return jsonify(success=False, error="Write why (for example: customer asked support on WhatsApp)."), 400
        ok, err = admin_resume(d.get("user"), d.get("reason"))
        if ok:
            logger.warning("ADIDENTITY: admin resumed adverts for %s (%s)", d.get("user"), d.get("reason"))
        return (jsonify(success=True) if ok else (jsonify(success=False, error=err), 400))

    @app.post("/api/admin/adidentity/report")
    @admin_required
    def adidentity_admin_report():
        d = request.get_json(silent=True) or {}
        status = str(d.get("status") or "")
        if status not in ("reviewed", "dismissed", "open"):
            return jsonify(success=False, error="Unknown status"), 400
        c = _c()
        try:
            c.execute("UPDATE ad_reports SET status=?, note=? WHERE id=?", (status, str(d.get("note") or "")[:200], int(d.get("id") or 0)))
            _commit(c)
        finally:
            c.close()
        return jsonify(success=True)

    logger.info("Ad identity module ready")
