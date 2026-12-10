"""
net365_adwallet.py - three ways to get ad credit, and AutoPilot ads that spend it by themselves.

It sits on top of net365_adcredits.py and uses the same ledger (ad_credit_ledger). Ad credit is counted in VIEWS and is kept
completely apart from the wallet: it cannot be withdrawn, refunded to a bank or turned back into wallet money.

  1. EARNED  (already in net365_adcredits): every fulfilled payment earns views, automatically.
  2. BOUGHT  : an advertiser pays from their wallet and gets views at a price the admin sets (default N1 = 1 view).
  3. GIFTED  : a customer sends some of their available views to another Net365 user.
  4. GRANTED : admin adds or removes views by hand (promotions, corrections).

AutoPilot: an advertiser saves ONE standing Boost ad. Whenever it is nearly out of views, the next chunk is taken from the
advertiser's available credit and the ad carries on, until the credit is finished. Nothing to do each time.

Everything here is OFF until the admin switches it on (Admin > Ad credits > Ad wallet). Nothing in this file can stop a
payment or a receipt: every hook swallows its own errors.

Wire-up: none. net365_adcredits.init_adcredits() starts this module when the file is present.
"""
from __future__ import annotations

import logging
import re
import threading
import time
from datetime import timedelta

from flask import g, jsonify, request

import net365_adcredits as AC

logger = logging.getLogger(__name__)

_db = None
_ready = False
_cache = {"t": 0.0, "s": None}
_started = False

DEFAULTS = {
    "buy_enabled": "0",            # advertisers may buy credit with wallet money
    "gift_enabled": "0",           # customers may send credit to each other
    "autopilot_enabled": "0",      # standing ads refill themselves from credit
    "price_per_view_ngn": "1",     # naira for one view when buying (N100,000 = 100,000 views at 1)
    "bonus_pct": "0",              # extra views on a purchase, in percent
    "min_buy_ngn": "100",
    "max_buy_ngn": "1000000",
    "bought_expiry_days": "365",   # bought views last longer than free earned ones
    "check_inventory": "1",        # refuse a purchase Net365 could not actually show (see explanation in the admin panel)
    "gift_min_views": "100",
    "gift_daily_max": "5000",      # most views one customer may send per day
    "gift_delay_hours": "24",      # a gift cannot be spent for this long
}
_FLAGS = ("buy_enabled", "gift_enabled", "autopilot_enabled", "check_inventory")
_RANGES = {"price_per_view_ngn": (0.01, 100000), "bonus_pct": (0, 100), "min_buy_ngn": (100, 100000000),
           "max_buy_ngn": (100, 1000000000), "bought_expiry_days": (30, 1095), "gift_min_views": (1, 1000000),
           "gift_daily_max": (0, 10000000), "gift_delay_hours": (0, 720)}


# ------------------------------------------------------------------ settings and schema
def _schema():
    c = AC._conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS adwallet_settings (key TEXT PRIMARY KEY, value TEXT NOT NULL)")
        c.execute("""CREATE TABLE IF NOT EXISTS adwallet_gifts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, from_user INTEGER NOT NULL, to_user INTEGER NOT NULL,
            views INTEGER NOT NULL, request_id TEXT, created_at TEXT NOT NULL)""")
        try:
            c.execute("ALTER TABLE boost_ads ADD COLUMN autopilot INTEGER NOT NULL DEFAULT 0")
        except Exception:
            pass                                   # column already there
        AC._commit(c)
    finally:
        c.close()


def settings(force=False):
    if not force and _cache["s"] is not None and time.time() - _cache["t"] < 5:
        return _cache["s"]
    s = dict(DEFAULTS)
    try:
        c = AC._conn()
        try:
            for r in c.execute("SELECT key, value FROM adwallet_settings").fetchall():
                if r["key"] in DEFAULTS:
                    s[r["key"]] = r["value"]
        finally:
            c.close()
    except Exception:
        logger.warning("adwallet: could not read settings; using defaults", exc_info=True)
    _cache.update(t=time.time(), s=s)
    return s


def _f(key):
    try:
        return float(settings().get(key, DEFAULTS[key]))
    except (TypeError, ValueError):
        return float(DEFAULTS[key])


def _on(key):
    return AC.enabled() and str(settings().get(key, "0")) == "1"


def save_settings(updates):
    clean = {}
    for k, v in (updates or {}).items():
        if k not in DEFAULTS:
            return False, f"Unknown setting: {k}", {}
        if k in _FLAGS:
            clean[k] = "1" if (v is True or str(v).strip().lower() in ("1", "true", "yes", "on")) else "0"
        else:
            try:
                n = float(v)
            except (TypeError, ValueError):
                return False, f"{k} must be a number", {}
            lo, hi = _RANGES[k]
            if not (lo <= n <= hi):
                return False, f"{k} must be between {lo} and {hi}", {}
            clean[k] = str(int(n)) if n.is_integer() else str(n)
    c = AC._conn()
    try:
        for k, v in clean.items():
            c.execute("INSERT INTO adwallet_settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
        AC._commit(c)
    finally:
        c.close()
    settings(force=True)
    return True, None, clean


def _rid(request_id):
    return re.sub(r"[^A-Za-z0-9_-]", "", str(request_id or ""))[:40]


# ------------------------------------------------------------------ 2. buy credit
def buy(uid, naira, request_id):
    """Pay from the wallet, get views. Safe to repeat with the same request_id (charged once). Returns (ok, error, info)."""
    if not AC.enabled():
        return False, "Ad credits are not switched on yet.", None
    if str(settings().get("buy_enabled")) != "1":
        return False, "Buying ad credit is not available yet.", None
    rid = _rid(request_id)
    if len(rid) < 8:
        return False, "Please refresh the page and try again.", None
    try:
        naira = round(float(naira), 2)
    except (TypeError, ValueError):
        return False, "Enter the amount in naira.", None
    lo, hi = _f("min_buy_ngn"), _f("max_buy_ngn")
    if not (lo <= naira <= hi):
        return False, f"You can buy between N{int(lo):,} and N{int(hi):,} at a time.", None
    views = int((naira // max(0.01, _f("price_per_view_ngn"))) * (1 + _f("bonus_pct") / 100.0))
    if views < 1:
        return False, "That amount is too small to buy any views.", None
    ref = f"adbuy:{uid}:{rid}"
    c = AC._conn()
    try:
        done = c.execute("SELECT views FROM ad_credit_ledger WHERE kind='buy' AND reference=?", (ref,)).fetchone()
    finally:
        c.close()
    if done:
        return True, None, {"views": int(done["views"]), "repeat": True, "balance": AC.balance(uid)}
    if str(settings().get("check_inventory")) == "1":
        m = AC.meter(force=True)
        room = int(m["capacity_views"]) - int(m["paid_backlog_views"]) - int(m["outstanding_views"])
        if views > room:
            return False, (f"Net365 shows about {int(m['daily_views_forecast'])} ad views a day, so it can only promise about "
                           f"{max(0, room):,} more views right now. Try a smaller amount."), None
    try:
        deb = _db.debit_wallet(user_id=uid, amount=naira, description="Ad credit purchase", reference=ref,
                               metadata={"type": "ad_credit_purchase", "views": views}, currency="NGN")
    except Exception:
        logger.exception("adwallet: wallet debit crashed for %s", ref)
        return False, "Payment could not be completed. You were not charged. Please try again.", None
    if not deb or not deb.get("success"):
        return False, (deb or {}).get("error") or "Your wallet balance is not enough.", None
    try:
        now = AC._now()
        c = AC._conn()
        try:
            c.execute("INSERT OR IGNORE INTO ad_credit_ledger (user_id, kind, views, reference, note, created_at, available_at, expires_at) "
                      "VALUES (?,?,?,?,?,?,?,?)",
                      (uid, "buy", views, ref, f"Bought with N{naira:,.0f}", AC._iso(now), AC._iso(now),
                       AC._iso(now + timedelta(days=int(_f("bought_expiry_days"))))))
            AC._commit(c)
        finally:
            c.close()
    except Exception:
        logger.critical("adwallet: WALLET CHARGED BUT CREDIT NOT ADDED ref=%s user=%s naira=%s views=%s", ref, uid, naira, views, exc_info=True)
        return False, "Your wallet was charged but the credit did not save. Tap Buy again with the same page open and it will complete without charging you twice.", None
    AC._cache["meter_t"] = 0.0
    kick(uid)
    return True, None, {"views": views, "repeat": False, "balance": AC.balance(uid)}


# ------------------------------------------------------------------ 3. gift credit
def gift(uid, to_email, views, request_id):
    """Move available views to another user's balance. Never touches wallet money. Returns (ok, error, info)."""
    if not AC.enabled() or str(settings().get("gift_enabled")) != "1":
        return False, "Gifting ad credit is not available yet.", None
    rid = _rid(request_id)
    if len(rid) < 8:
        return False, "Please refresh the page and try again.", None
    try:
        views = int(views)
    except (TypeError, ValueError):
        return False, "Enter how many views to send.", None
    lo = int(_f("gift_min_views"))
    if views < lo:
        return False, f"The smallest gift is {lo:,} views.", None
    email = str(to_email or "").strip().lower()
    if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", email):
        return False, "Enter the email address of the person you are sending to.", None
    outref, inref = f"gift:{uid}:{rid}:out", f"gift:{uid}:{rid}:in"
    c = AC._conn()
    try:
        rcv = c.execute("SELECT id FROM users WHERE lower(email) = ? LIMIT 1", (email,)).fetchone()
        if not rcv:
            return False, "No Net365 account uses that email address.", None
        to_id = int(rcv["id"])
        if to_id == uid:
            return False, "You cannot send credit to yourself.", None
        c.execute("BEGIN IMMEDIATE")
        if c.execute("SELECT 1 FROM ad_credit_ledger WHERE kind='gift_out' AND reference=?", (outref,)).fetchone():
            c.execute("ROLLBACK")
            return True, None, {"views": views, "repeat": True, "balance": AC.balance(uid)}
        today = AC._now().strftime("%Y-%m-%d")
        sent = c.execute("SELECT COALESCE(-SUM(views),0) FROM ad_credit_ledger WHERE user_id=? AND kind='gift_out' AND created_at >= ?",
                         (uid, today)).fetchone()[0]
        cap = int(_f("gift_daily_max"))
        if int(sent) + views > cap:
            c.execute("ROLLBACK")
            return False, f"You can send up to {cap:,} views a day. You have sent {int(sent):,} today.", None
        st = AC._state(uid)
        if st["available"] < views:
            c.execute("ROLLBACK")
            return False, f"You have {st['available']:,} views available to send.", None
        now = AC._now()
        expiry = st["next_expiry"] or AC._iso(now + timedelta(days=int(AC._f("expiry_days", 90))))
        c.execute("INSERT INTO ad_credit_ledger (user_id, kind, views, reference, note, created_at) VALUES (?,?,?,?,?,?)",
                  (uid, "gift_out", -views, outref, f"Gift to user {to_id}", AC._iso(now)))
        c.execute("INSERT INTO ad_credit_ledger (user_id, kind, views, reference, note, created_at, available_at, expires_at) VALUES (?,?,?,?,?,?,?,?)",
                  (to_id, "gift_in", views, inref, f"Gift from user {uid}", AC._iso(now),
                   AC._iso(now + timedelta(hours=int(_f("gift_delay_hours")))), expiry))
        c.execute("INSERT INTO adwallet_gifts (from_user, to_user, views, request_id, created_at) VALUES (?,?,?,?,?)",
                  (uid, to_id, views, rid, AC._iso(now)))
        AC._commit(c)
    except Exception:
        try:
            c.execute("ROLLBACK")
        except Exception:
            pass
        logger.warning("adwallet: gift failed", exc_info=True)
        return False, "The gift could not be sent. Nothing was taken from your balance.", None
    finally:
        try:
            c.close()
        except Exception:
            pass
    AC._cache["meter_t"] = 0.0
    return True, None, {"views": views, "repeat": False, "balance": AC.balance(uid), "usable_after_hours": int(_f("gift_delay_hours"))}


# ------------------------------------------------------------------ 1. AutoPilot
def autopilot_ad(uid):
    c = AC._conn()
    try:
        r = c.execute("SELECT * FROM boost_ads WHERE user_id=? AND autopilot=1 AND status IN ('pending','approved','paused','completed') "
                      "ORDER BY id DESC LIMIT 1", (uid,)).fetchone()
        return dict(r) if r else None
    finally:
        c.close()


def autopilot_create(uid, data):
    """Save the standing ad. It starts with the credit available now. Returns (ok, error, boost_id)."""
    if not _on("autopilot_enabled"):
        return False, "AutoPilot is not available yet.", None
    if autopilot_ad(uid):
        return False, "You already have an AutoPilot ad. Cancel it first to make a new one.", None
    avail = AC.balance(uid)["available"]
    lo, hi = AC._i("boost_min_views", 20), AC._i("boost_max_views", 2000)
    if avail < lo:
        return False, f"You need at least {lo} available views to start AutoPilot. You have {avail}.", None
    d = dict(data or {})
    d["views"] = min(avail, hi)
    ok, err, bid = AC.create_boost(uid, d)
    if not ok:
        return False, err, None
    c = AC._conn()
    try:
        c.execute("UPDATE boost_ads SET autopilot=1 WHERE id=?", (bid,))
        AC._commit(c)
    finally:
        c.close()
    return True, None, bid


def refill(uid):
    """Move the next chunk of credit into this user's AutoPilot ad when it is nearly out. Returns views added (0 = nothing)."""
    try:
        if not _on("autopilot_enabled"):
            return 0
        ad = autopilot_ad(uid)
        if not ad or ad["status"] not in ("approved", "completed"):
            return 0                                   # waiting for review, paused or cancelled by its owner: leave it alone
        lo, hi = AC._i("boost_min_views", 20), AC._i("boost_max_views", 2000)
        left = int(ad["views_total"]) - int(ad["views_used"])
        if left >= lo:
            return 0
        c = AC._conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            cur = c.execute("SELECT views_total, views_used, status FROM boost_ads WHERE id=?", (ad["id"],)).fetchone()
            left = int(cur["views_total"]) - int(cur["views_used"])
            if cur["status"] not in ("approved", "completed") or left >= lo:
                c.execute("ROLLBACK")
                return 0
            avail = AC._state(uid)["available"]
            n = min(avail, hi)
            if n < 1:
                c.execute("ROLLBACK")
                return 0
            now = AC._iso()
            c.execute("INSERT INTO ad_credit_ledger (user_id, kind, views, reference, note, created_at) VALUES (?,?,?,?,?,?)",
                      (uid, "spend", -n, f"boostfill:{ad['id']}:{time.time_ns()}", f"AutoPilot refill, ad #{ad['id']}", now))
            c.execute("UPDATE boost_ads SET views_total = views_total + ?, status='approved' WHERE id=?", (n, ad["id"]))
            AC._commit(c)
            AC._cache["meter_t"] = 0.0
            logger.info("adwallet: AutoPilot ad #%s refilled with %s views", ad["id"], n)
            return n
        except Exception:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            raise
        finally:
            c.close()
    except Exception:
        logger.warning("adwallet: refill failed for user %s", uid, exc_info=True)
        return 0


def kick(uid):
    """Refill in the background so a receipt is never delayed."""
    try:
        if _ready and uid:
            threading.Thread(target=refill, args=(int(uid),), daemon=True).start()
    except Exception:
        pass


def refill_all():
    try:
        if not _on("autopilot_enabled"):
            return
        c = AC._conn()
        try:
            uids = [r[0] for r in c.execute("SELECT DISTINCT user_id FROM boost_ads WHERE autopilot=1 AND status IN ('approved','completed')").fetchall()]
        finally:
            c.close()
        for u in uids:
            refill(int(u))
    except Exception:
        logger.warning("adwallet: refill_all failed", exc_info=True)


def _loop():
    # earned views are held for a while before they can be used, so a slow check also picks those up
    while True:
        time.sleep(300)
        refill_all()


# ------------------------------------------------------------------ admin helpers
def grant(user_q, views, note, request_id=None):
    """Admin: add (positive) or remove (negative) views. Returns (ok, error, info)."""
    try:
        views = int(views)
    except (TypeError, ValueError):
        return False, "Views must be a whole number.", None
    if views == 0 or abs(views) > 10_000_000:
        return False, "Enter a number of views other than 0.", None
    q = str(user_q or "").strip()
    c = AC._conn()
    try:
        u = c.execute("SELECT id, email FROM users WHERE id = ? OR lower(email) = lower(?) LIMIT 1",
                      (int(q) if q.isdigit() else -1, q)).fetchone()
        if not u:
            return False, "User not found.", None
        now = AC._now()
        rid = _rid(request_id) or f"{time.time_ns()}"
        kind = "promo" if views > 0 else "adjust"
        cur = c.execute("INSERT OR IGNORE INTO ad_credit_ledger (user_id, kind, views, reference, note, created_at, available_at, expires_at) VALUES (?,?,?,?,?,?,?,?)",
                        (u["id"], kind, views, f"grant:{rid}", (str(note or "Admin adjustment"))[:120], AC._iso(now), AC._iso(now),
                         AC._iso(now + timedelta(days=int(AC._f("expiry_days", 90)))) if views > 0 else None))
        AC._commit(c)
    finally:
        c.close()
    if not cur.rowcount:
        return False, "That adjustment was already applied.", None
    AC._cache["meter_t"] = 0.0
    kick(u["id"])
    return True, None, {"user": {"id": u["id"], "email": u["email"]}, "balance": AC.balance(u["id"])}


def _mask(email):
    try:
        n, d = str(email).split("@", 1)
        return n[:1] + "***@" + d
    except Exception:
        return ""


# ------------------------------------------------------------------ routes
def _public(s):
    return {"buy_enabled": s["buy_enabled"] == "1", "gift_enabled": s["gift_enabled"] == "1",
            "autopilot_enabled": s["autopilot_enabled"] == "1", "price_per_view_ngn": float(s["price_per_view_ngn"]),
            "bonus_pct": float(s["bonus_pct"]), "min_buy_ngn": float(s["min_buy_ngn"]), "max_buy_ngn": float(s["max_buy_ngn"]),
            "gift_min_views": int(float(s["gift_min_views"])), "gift_daily_max": int(float(s["gift_daily_max"])),
            "gift_delay_hours": int(float(s["gift_delay_hours"])), "bought_expiry_days": int(float(s["bought_expiry_days"]))}


def init_adwallet(app, db, admin_required, login_required):
    global _db, _ready, _started
    _db = db
    try:
        _schema()
        _ready = True
    except Exception:
        logger.exception("adwallet: schema setup failed; buying, gifting and AutoPilot are off")
        return
    if not _started:
        _started = True
        threading.Thread(target=_loop, daemon=True, name="adwallet-autopilot").start()

    @app.get("/api/adwallet/me")
    @login_required
    def adwallet_me():
        uid = g.current_user_id
        s = settings()
        c = AC._conn()
        try:
            led = [dict(r) for r in c.execute(
                "SELECT kind, views, note, created_at, available_at, expires_at FROM ad_credit_ledger WHERE user_id=? ORDER BY id DESC LIMIT 25", (uid,)).fetchall()]
        finally:
            c.close()
        ap = autopilot_ad(uid)
        if ap:
            ap = {k: ap[k] for k in ("id", "title", "body", "business_name", "cta_url", "city", "views_total", "views_used", "status", "reject_reason")}
        return jsonify(success=True, enabled=AC.enabled(), settings=_public(s), balance=AC.balance(uid), ledger=led, autopilot=ap)

    @app.post("/api/adwallet/buy")
    @login_required
    def adwallet_buy():
        d = request.get_json(silent=True) or {}
        ok, err, info = buy(g.current_user_id, d.get("naira"), d.get("request_id"))
        return (jsonify(success=True, **info) if ok else (jsonify(success=False, error=err), 400))

    @app.post("/api/adwallet/gift")
    @login_required
    def adwallet_gift():
        d = request.get_json(silent=True) or {}
        ok, err, info = gift(g.current_user_id, d.get("to_email"), d.get("views"), d.get("request_id"))
        return (jsonify(success=True, **info) if ok else (jsonify(success=False, error=err), 400))

    @app.post("/api/adwallet/autopilot")
    @login_required
    def adwallet_autopilot():
        ok, err, bid = autopilot_create(g.current_user_id, request.get_json(silent=True) or {})
        if not ok:
            return jsonify(success=False, error=err), 400
        return jsonify(success=True, boost_id=bid, balance=AC.balance(g.current_user_id),
                       message="Your AutoPilot ad was submitted for review." if AC.settings().get("boost_approval") == "admin" else "Your AutoPilot ad is live.")

    @app.get("/api/admin/adwallet/overview")
    @admin_required
    def adwallet_admin_overview():
        try:
            c = AC._conn()
            try:
                bought = c.execute("SELECT COALESCE(SUM(views),0), COUNT(*) FROM ad_credit_ledger WHERE kind='buy'").fetchone()
                gifted = c.execute("SELECT COALESCE(SUM(views),0), COUNT(*) FROM adwallet_gifts").fetchone()
                aps = [dict(r) for r in c.execute(
                    "SELECT b.id, b.user_id, b.title, b.status, b.views_total, b.views_used, u.email FROM boost_ads b "
                    "LEFT JOIN users u ON u.id=b.user_id WHERE b.autopilot=1 ORDER BY b.id DESC LIMIT 50").fetchall()]
                gifts = [dict(r) for r in c.execute(
                    "SELECT g.views, g.created_at, f.email AS from_email, t.email AS to_email FROM adwallet_gifts g "
                    "LEFT JOIN users f ON f.id=g.from_user LEFT JOIN users t ON t.id=g.to_user ORDER BY g.id DESC LIMIT 20").fetchall()]
            finally:
                c.close()
            for a in aps:
                a["email"] = _mask(a.pop("email"))
            for x in gifts:
                x["from_email"], x["to_email"] = _mask(x["from_email"]), _mask(x["to_email"])
            m = AC.meter(force=True)
            return jsonify(success=True, settings=dict(settings(force=True)), bought_views=int(bought[0]), bought_count=int(bought[1]),
                           gifted_views=int(gifted[0]), gifted_count=int(gifted[1]), autopilot=aps, gifts=gifts,
                           inventory={"daily_forecast": m["daily_views_forecast"], "capacity": m["capacity_views"],
                                      "outstanding": m["outstanding_views"], "paid_backlog": m["paid_backlog_views"]})
        except Exception as e:
            logger.exception("adwallet overview failed")
            return jsonify(success=False, error=str(e)), 500

    @app.post("/api/admin/adwallet/settings")
    @admin_required
    def adwallet_admin_settings():
        ok, err, saved = save_settings(request.get_json(silent=True) or {})
        if not ok:
            return jsonify(success=False, error=err), 400
        logger.warning("ADWALLET: settings changed %s", saved)
        return jsonify(success=True, saved=saved)

    @app.post("/api/admin/adwallet/grant")
    @admin_required
    def adwallet_admin_grant():
        d = request.get_json(silent=True) or {}
        ok, err, info = grant(d.get("user"), d.get("views"), d.get("note"), d.get("request_id"))
        if ok:
            logger.warning("ADWALLET: admin grant %s views to user %s", d.get("views"), info["user"]["id"])
        return (jsonify(success=True, **info) if ok else (jsonify(success=False, error=err), 400))

    logger.info("Ad wallet module ready (buy=%s gift=%s autopilot=%s)", settings().get("buy_enabled"), settings().get("gift_enabled"),
                settings().get("autopilot_enabled"))
