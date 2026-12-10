"""Picture adverts for chat receipts (Telegram first).

How it fits with what already exists:
  * Advertisers create a paid receipt campaign on the Ads page, as before (text, link, budget, targeting).
  * NEW: they can also upload one full-colour picture for that campaign. It waits in a review queue (admin).
  * Only after an admin approves the picture is it eligible. Nothing reaches customers while the master switch is off.
  * The Telegram bot sends the receipt first, then the picture as a second message with a tracked button.
  * Impressions use the existing campaign counters, so billing and "campaign completed" work unchanged.
A customer who muted adverts ("mute ads" / "stop ads") never gets one (that check already exists in the chat code). At most N picture ads a day per customer.
"""
import json
import logging
import os
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from io import BytesIO

from flask import jsonify, redirect, request, send_from_directory

log = logging.getLogger("net365.chatads")
_d = {}
FMT = "%Y-%m-%d %H:%M:%S"
LANGS = {"en": "English", "ig": "Igbo", "yo": "Yoruba", "ha": "Hausa", "pcm": "Pidgin"}
MAX_BYTES = 400 * 1024
DEFAULTS = {"telegram_images": "0", "daily_cap": "1", "picture_every_n": "1"}


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _s(dt=None):
    return (dt or _now()).strftime(FMT)


def _q(sql, args=(), write=False):
    conn = _d["db"].get_db_connection()
    try:
        cur = conn.execute(sql, args)
        if write:
            conn.commit()
            return cur.rowcount
        names = [x[0] for x in cur.description]
        return [dict(zip(names, tuple(r))) for r in cur.fetchall()]
    finally:
        conn.close()


def setting(key):
    r = _q("SELECT value FROM chatads_settings WHERE key = ?", (key,))
    return r[0]["value"] if r else DEFAULTS.get(key, "")


def set_setting(key, value):
    _q("INSERT INTO chatads_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value", (key, str(value)), write=True)


def base_url():
    b = os.getenv("NET365_PUBLIC_URL", "").rstrip("/")
    return b if b.startswith("https://") else ""


def creative_dir():
    d = os.getenv("AD_CREATIVE_DIR") or os.path.join(_d["app"].root_path, "static", "ad-creatives")
    os.makedirs(d, exist_ok=True)
    return d


def image_url(file):
    return f"{base_url()}/ad-creatives/{file}" if base_url() and file else None


# ------------------------------------------------------------------ picture checks
def check_image(data):
    """Returns (clean_bytes, ext, width, height) or raises ValueError with a message the advertiser can act on."""
    if len(data) > MAX_BYTES:
        raise ValueError("The picture is too large. Please keep it under 400 KB.")
    try:
        from PIL import Image
    except Exception:
        raise ValueError("Picture upload is not available on this server yet.")
    try:
        img = Image.open(BytesIO(data))
        img.verify()
        img = Image.open(BytesIO(data))
        fmt = (img.format or "").upper()
        w, h = img.size
    except Exception:
        raise ValueError("That file is not a valid picture. Please upload a PNG or JPG.")
    if fmt not in ("PNG", "JPEG", "WEBP"):
        raise ValueError("Please upload a PNG or JPG picture.")
    if w < 600 or h < 200 or w > 2400 or h > 2400:
        raise ValueError("The picture should be at least 600 x 200 pixels and no larger than 2400 pixels on any side.")
    if not 0.8 <= w / h <= 4.5:
        raise ValueError("The picture shape is too narrow or too tall. A wide banner (for example 3 to 1) or a square works best.")
    out = BytesIO()                      # re-encode: removes hidden data and anything that is not pixels
    if fmt == "PNG":
        img.convert("RGBA" if "A" in img.getbands() else "RGB").save(out, "PNG", optimize=True)
        ext = "png"
    else:
        img.convert("RGB").save(out, "JPEG", quality=88, optimize=True)
        ext = "jpg"
    clean = out.getvalue()
    if len(clean) > MAX_BYTES * 1.5:
        raise ValueError("The picture is too heavy. Please export it smaller (under 400 KB).")
    return clean, ext, w, h


# ------------------------------------------------------------------ choosing an advert
def _tier_rank(t):
    return {"dominant": 1, "performance": 2, "basic": 3}.get(t, 4)


def pick_paid_image_ad(kind, amount, reference, user_id, tx_type=None, channel="telegram"):
    """One paid campaign that has an approved picture and fits this purchase, or None. Counts the impression."""
    if not base_url() and channel != "web":
        return None
    if channel == "telegram" and setting("telegram_images") != "1":
        return None
    if channel == "web" and str(setting("web_pictures") or "1") != "1":
        return None
    again = None
    if channel == "web" and reference:   # the page was reloaded: show the same advert, do not count it twice
        again = _q("SELECT promo_id FROM chat_ad_log WHERE reference = ? AND channel = 'web' ORDER BY id DESC LIMIT 1", (reference,))
    try:
        cap = max(0, int(setting("daily_cap") or 1))
    except ValueError:
        cap = 1
    day = _now().strftime("%Y-%m-%d 00:00:00")
    if channel == "telegram" and (cap == 0 or _q("SELECT COUNT(*) AS n FROM chat_ad_log WHERE user_id = ? AND channel = 'telegram' AND created_at >= ?", (user_id, day))[0]["n"] >= cap):
        return None
    if channel == "telegram" and user_id and reference:
        try:   # admin choice: a picture on every Nth recharge of each customer (1 = every recharge)
            every = max(1, int(setting("picture_every_n") or 1))
        except ValueError:
            every = 1
        if every > 1:
            seq = _q("SELECT n, last_ref, last_show FROM chat_ad_seq WHERE user_id = ?", (user_id,))
            if seq and seq[0]["last_ref"] == reference:
                if not seq[0]["last_show"]:
                    return None                      # same receipt asked again: same answer
            else:
                n = (seq[0]["n"] if seq else 0) + 1
                show = 1 if (n - 1) % every == 0 else 0
                _q("INSERT INTO chat_ad_seq (user_id, n, last_ref, last_show) VALUES (?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET n=excluded.n, last_ref=excluded.last_ref, last_show=excluded.last_show",
                   (user_id, n, reference, show), write=True)
                if not show:
                    return None
    # each channel keeps its own memory: what the success page showed must not change what Telegram shows
    last = _q("SELECT promo_id FROM chat_ad_log WHERE user_id = ? AND COALESCE(channel,'telegram') = ? ORDER BY id DESC LIMIT 1", (user_id, channel)) if user_id else []
    last_id = last[0]["promo_id"] if last else None
    rows = _q("""SELECT p.*, c.file AS file
                 FROM receipt_promos p JOIN ad_creatives c ON c.promo_id = p.id AND c.status = 'approved'
                 WHERE p.source = 'sponsored' AND p.status = 'approved'
                   AND ((p.campaign_tier != 'performance' AND p.impressions_delivered < p.impressions_purchased)
                     OR (p.campaign_tier = 'performance' AND p.clicks_delivered < p.clicks_purchased))""")
    hour = (_now() + timedelta(hours=1)).hour          # Nigeria time
    best = None
    for r in rows:
        if r["target_customer_type"]:
            continue                                   # new/returning targeting is not evaluated for chat: stay safe and skip
        if r["target_tx_type"] and r["target_tx_type"] != (tx_type or ""):
            continue
        amt = float(amount or 0)
        if r["target_min_amount"] is not None and amt < float(r["target_min_amount"]):
            continue
        if r["target_max_amount"] is not None and amt > float(r["target_max_amount"]):
            continue
        a, b = r["target_hour_start"], r["target_hour_end"]
        if a is not None and b is not None:
            if not (a <= hour < b if a <= b else (hour >= a or hour < b)):
                continue
        if not str(r["cta_url"] or "").startswith("https://"):
            continue
        try:   # the customer's own choices (hidden advert, blocked business, muted category, paused adverts) always win
            import net365_adidentity as _idn
            if not _idn.allowed(user_id, channel, f"promo:{r['id']}", f"u{r.get('advertiser_user_id')}" if r.get("advertiser_user_id") else "net365", r.get("category")):
                continue
        except ImportError:
            pass
        if again and r["id"] == again[0]["promo_id"]:
            best = ((0,), r)
            break
        key = (_tier_rank(r["campaign_tier"]), 1 if r["id"] == last_id else 0, r["impressions_delivered"] or 0, r["id"])
        if best is None or key < best[0]:
            best = (key, r)
    if not best:
        return None
    r = best[1]
    if not (again and r["id"] == again[0]["promo_id"]):
        try:
            _d["db"].track_sponsored_impression(r["id"], reference)
        except Exception:
            log.exception("could not count the impression")
            return None
        _q("INSERT INTO chat_ad_log (promo_id, user_id, reference, channel, created_at) VALUES (?,?,?,?,?)", (r["id"], user_id, reference, channel, _s()), write=True)
    out = {"id": None, "title": r["title"], "body": r["body"], "cta": r["cta_text"] or "Learn more", "sponsored": True, "advertiser": None,
           "has_url": True, "paid": True,
           # the web page lives on this same server, so it uses short addresses that always work in the customer's browser
           "image_url": (f"/ad-creatives/{r['file']}" if channel == "web" else image_url(r["file"])),
           "click_url": (f"/go/pc/{r['id']}" if channel == "web" else f"{base_url()}/go/pc/{r['id']}")}
    try:
        import net365_adidentity as _idn
        out.update(_idn.info_for("promo", r["id"], r.get("advertiser_user_id"), r.get("category")))
        _idn.note_shown(user_id, channel, out["ref"], out["adv"], out["cat"], r["title"])
    except Exception:
        pass
    return out


# ------------------------------------------------------------------ telegram preview for admins
def _chat_ids():
    raw = os.getenv("PROVIDER_ALERT_CHAT_IDS", "") or os.getenv("ADMIN_ALERT_CHAT_IDS", "")
    return [x.strip() for x in raw.replace(";", ",").split(",") if x.strip()]


def send_preview(row):
    token, ids = os.getenv("TELEGRAM_BOT_TOKEN", "").strip(), _chat_ids()
    if not token or not ids:
        return False, "Set TELEGRAM_BOT_TOKEN and PROVIDER_ALERT_CHAT_IDS in the server environment to receive previews."
    url = image_url(row["file"])
    if not url:
        return False, "Set NET365_PUBLIC_URL (https) so Telegram can fetch the picture."
    import requests
    payload_base = {"photo": url, "caption": ("Sponsored\n" + (row.get("title") or "") + "\n" + (row.get("body") or ""))[:900] + "\n\n(Preview only)"}
    link = row.get("cta_url") or ""
    sent = 0
    for chat in ids:
        p = dict(payload_base, chat_id=chat)
        if link.startswith("https://"):
            p["reply_markup"] = {"inline_keyboard": [[{"text": (row.get("cta_text") or "Learn more")[:40], "url": link}]]}
        try:
            r = requests.post(f"https://api.telegram.org/bot{token}/sendPhoto", json=p, timeout=10)
            sent += 1 if r.ok else 0
        except Exception:
            pass
    return sent > 0, ("Sent" if sent else "Telegram did not accept the picture. Check that your server address is public and secure (https).")


# ------------------------------------------------------------------ setup and routes
def init_chatads(app, db, admin_required, login_required, email_verified_required):
    _d.update(app=app, db=db)
    for sql in ("""CREATE TABLE IF NOT EXISTS ad_creatives (id INTEGER PRIMARY KEY AUTOINCREMENT, promo_id INTEGER NOT NULL,
                   advertiser_user_id INTEGER, file TEXT NOT NULL, language TEXT DEFAULT 'en', status TEXT DEFAULT 'pending', reason TEXT,
                   width INTEGER, height INTEGER, bytes INTEGER, created_at TEXT, reviewed_by TEXT, reviewed_at TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_creatives_promo ON ad_creatives (promo_id, status)",
                "CREATE TABLE IF NOT EXISTS chatads_settings (key TEXT PRIMARY KEY, value TEXT)",
                """CREATE TABLE IF NOT EXISTS chat_ad_log (id INTEGER PRIMARY KEY AUTOINCREMENT, promo_id INTEGER, user_id INTEGER,
                   reference TEXT, channel TEXT, created_at TEXT)""",
                "CREATE INDEX IF NOT EXISTS idx_chatadlog ON chat_ad_log (user_id, created_at)",
                "CREATE TABLE IF NOT EXISTS campaign_edits (id INTEGER PRIMARY KEY AUTOINCREMENT, promo_id INTEGER NOT NULL, user_id INTEGER, old_json TEXT, new_json TEXT, "
                "status TEXT DEFAULT 'pending', reason TEXT, created_at TEXT, decided_at TEXT, decided_by TEXT)",
                "CREATE INDEX IF NOT EXISTS idx_campedits ON campaign_edits (promo_id, status)",
                "CREATE TABLE IF NOT EXISTS chat_ad_seq (user_id INTEGER PRIMARY KEY, n INTEGER DEFAULT 0, last_ref TEXT, last_show INTEGER DEFAULT 1)",
                """CREATE TABLE IF NOT EXISTS chat_ad_mutes (id INTEGER PRIMARY KEY AUTOINCREMENT, link_id INTEGER, user_id INTEGER,
                   channel TEXT, muted_at TEXT, days INTEGER, until TEXT, ended_at TEXT, ended_by TEXT)""",
                "CREATE TABLE IF NOT EXISTS chat_ad_clicks (id INTEGER PRIMARY KEY AUTOINCREMENT, promo_id INTEGER, reference TEXT, created_at TEXT, UNIQUE(promo_id, reference))"):
        _q(sql, write=True)

    def who():
        from flask import g
        u = getattr(g, "current_user", None) or {}
        return str(u.get("email") or getattr(g, "current_user_id", "") or "admin")[:80]

    # --- advertiser: upload / see status -------------------------------------------------
    @login_required
    @email_verified_required
    def upload(campaign_id):
        from flask import g
        mine = _q("SELECT id, status FROM receipt_promos WHERE id = ? AND advertiser_user_id = ?", (campaign_id, g.current_user_id))
        if not mine:
            return jsonify({"success": False, "error": "Campaign not found"}), 404
        if (request.content_length or 0) > 700 * 1024:
            return jsonify({"success": False, "error": "The picture is too large. Please keep it under 400 KB."}), 413
        f = request.files.get("picture")
        lang = (request.form.get("language") or "en").strip().lower()
        if lang not in LANGS:
            lang = "en"
        if not f:
            return jsonify({"success": False, "error": "Please choose a picture"}), 400
        if _q("SELECT COUNT(*) AS n FROM ad_creatives WHERE promo_id = ?", (campaign_id,))[0]["n"] >= 8:
            return jsonify({"success": False, "error": "Too many pictures were uploaded for this campaign. Please contact support."}), 429
        try:
            clean, ext, w, h = check_image(f.read(MAX_BYTES + 1))
        except ValueError as e:
            return jsonify({"success": False, "error": str(e)}), 400
        name = f"{campaign_id}-{secrets.token_hex(8)}.{ext}"
        with open(os.path.join(creative_dir(), name), "wb") as fh:
            fh.write(clean)
        _q("UPDATE ad_creatives SET status = 'replaced' WHERE promo_id = ? AND status IN ('pending', 'approved', 'rejected')", (campaign_id,), write=True)
        _q("INSERT INTO ad_creatives (promo_id, advertiser_user_id, file, language, status, width, height, bytes, created_at) VALUES (?,?,?,?,?,?,?,?,?)",
           (campaign_id, g.current_user_id, name, lang, "pending", w, h, len(clean), _s()), write=True)
        return jsonify({"success": True, "status": "pending", "message": "Picture received. It will be checked before it is used."})

    @login_required
    def my_creatives():
        from flask import g
        rows = _q("""SELECT c.promo_id, c.status, c.language, c.reason, c.file FROM ad_creatives c JOIN receipt_promos p ON p.id = c.promo_id
                     WHERE p.advertiser_user_id = ? AND c.status != 'replaced' ORDER BY c.id""", (g.current_user_id,))
        return jsonify({"success": True, "creatives": {str(r["promo_id"]): {"status": r["status"], "language": r["language"], "reason": r["reason"],
                                                                           "url": image_url(r["file"]) or f"/ad-creatives/{r['file']}"} for r in rows}})

    def serve(name):
        resp = send_from_directory(creative_dir(), os.path.basename(name), max_age=3600)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # --- click tracking ---------------------------------------------------------------------
    def go(promo_id):
        row = _q("SELECT cta_url, campaign_tier, status FROM receipt_promos WHERE id = ?", (promo_id,))
        url = (row[0]["cta_url"] if row else "") or ""
        if not row or not url.startswith("https://"):
            return redirect(base_url() or "/", code=302)
        ref = (request.args.get("r") or "")[:80]
        if request.method == "GET" and ref:
            try:
                if _q("INSERT OR IGNORE INTO chat_ad_clicks (promo_id, reference, created_at) VALUES (?,?,?)", (promo_id, ref, _s()), write=True):
                    if row[0]["campaign_tier"] == "performance":
                        _q("UPDATE receipt_promos SET clicks_delivered = clicks_delivered + 1 WHERE id = ? AND clicks_delivered < clicks_purchased", (promo_id,), write=True)
            except Exception:
                log.exception("click not counted")
        resp = redirect(url, code=302)
        resp.headers["Referrer-Policy"] = "no-referrer"
        return resp

    # --- admin ------------------------------------------------------------------------------
    @admin_required
    def overview():
        pend = _q("""SELECT c.id, c.promo_id, c.file, c.language, c.created_at, c.width, c.height, p.title, p.body, p.cta_text, p.cta_url, p.campaign_tier
                     FROM ad_creatives c LEFT JOIN receipt_promos p ON p.id = c.promo_id WHERE c.status = 'pending' ORDER BY c.id""")
        for r in pend:
            r["url"] = f"/ad-creatives/{r['file']}"
            r["language_name"] = LANGS.get(r["language"], r["language"])
        day = _now().strftime("%Y-%m-%d 00:00:00")
        return jsonify({"success": True, "settings": {k: setting(k) for k in DEFAULTS}, "pending": pend,
                        "ready": {"public_url": bool(base_url()), "pillow": _has_pil(), "telegram_token": bool(os.getenv("TELEGRAM_BOT_TOKEN", "").strip()),
                                  "preview_chats": len(_chat_ids())},
                        "approved": _q("SELECT COUNT(*) AS n FROM ad_creatives WHERE status = 'approved'")[0]["n"],
                        "sent_today": _q("SELECT COUNT(*) AS n FROM chat_ad_log WHERE created_at >= ?", (day,))[0]["n"],
                        "sent_total": _q("SELECT COUNT(*) AS n FROM chat_ad_log")[0]["n"],
                        "clicks_total": _q("SELECT COUNT(*) AS n FROM chat_ad_clicks")[0]["n"]})

    @admin_required
    def mutes():
        """Customers who have paused promotions in chat, for how long, and who came back. Names are shortened for privacy."""
        def mask(email):
            try:
                n, d = str(email).split("@", 1)
                return (n[:1] + "***@" + d)
            except Exception:
                return ""
        now = _s()
        try:
            rows = _q("""SELECT l.id AS link_id, l.user_id, l.wa_number, l.ads_muted_at, l.ads_mute_until, u.full_name, u.email
                         FROM whatsapp_links l LEFT JOIN users u ON u.id = l.user_id
                         WHERE l.ads_opt_out = 1 AND l.active = 1 ORDER BY l.ads_muted_at DESC""")
        except Exception as e:
            return jsonify({"success": False, "error": f"Could not read mutes: {e}"}), 500
        cur = []
        for r in rows:
            until = r["ads_mute_until"]
            if until and until <= now:
                continue                                  # ran out; it is switched back on at the customer's next message
            cur.append({"name": (str(r["full_name"] or "").split(" ")[0] or "Customer")[:20], "email": mask(r["email"]),
                        "channel": "telegram" if str(r["wa_number"]).startswith("999") else "whatsapp",
                        "muted_at": r["ads_muted_at"], "until": until})
        hist = _q("""SELECT m.channel, m.muted_at, m.days, m.until, m.ended_at, m.ended_by, u.full_name, u.email
                     FROM chat_ad_mutes m LEFT JOIN users u ON u.id = m.user_id WHERE m.ended_at IS NOT NULL ORDER BY m.id DESC LIMIT 25""")
        for h in hist:
            h["name"] = (str(h.pop("full_name") or "").split(" ")[0] or "Customer")[:20]
            h["email"] = mask(h.pop("email"))
        return jsonify({"success": True, "now": now, "current": cur, "history": hist,
                        "forever": sum(1 for c in cur if not c["until"]), "timed": sum(1 for c in cur if c["until"])})

    @admin_required
    def review():
        j = request.get_json(silent=True) or {}
        rows = _q("SELECT c.*, p.title, p.body, p.cta_text, p.cta_url FROM ad_creatives c LEFT JOIN receipt_promos p ON p.id = c.promo_id WHERE c.id = ?", (j.get("id"),))
        if not rows:
            return jsonify({"success": False, "error": "Picture not found"}), 404
        act = j.get("action")
        if act == "preview":
            ok, msg = send_preview(rows[0])
            return jsonify({"success": ok, "message": msg, "error": None if ok else msg}), (200 if ok else 400)
        if act not in ("approve", "reject"):
            return jsonify({"success": False, "error": "Choose approve or reject"}), 400
        reason = str(j.get("reason") or "")[:200]
        if act == "reject" and not reason:
            return jsonify({"success": False, "error": "Please give a reason so the advertiser can fix it"}), 400
        _q("UPDATE ad_creatives SET status = ?, reason = ?, reviewed_by = ?, reviewed_at = ? WHERE id = ?",
           ("approved" if act == "approve" else "rejected", reason, who(), _s(), j["id"]), write=True)
        log.warning("AD PICTURE %s #%s by %s", act, j["id"], who())
        return jsonify({"success": True})

    @admin_required
    def settings():
        j = request.get_json(silent=True) or {}
        if "telegram_images" in j:
            on = str(j["telegram_images"]) == "1"
            if on and (not base_url() or not _has_pil()):
                return jsonify({"success": False, "error": "Set NET365_PUBLIC_URL (https) and install Pillow first"}), 400
            set_setting("telegram_images", "1" if on else "0")
        if "picture_every_n" in j:
            try:
                n = int(j["picture_every_n"])
                assert 1 <= n <= 20
            except Exception:
                return jsonify({"success": False, "error": "Pictures per recharge must be 1 to 20 (1 = every recharge)"}), 400
            set_setting("picture_every_n", n)
        if "daily_cap" in j:
            try:
                n = int(j["daily_cap"])
                assert 0 <= n <= 1000000
            except Exception:
                return jsonify({"success": False, "error": "Daily limit must be 0 (pictures off) up to 1,000,000 (no practical limit)"}), 400
            set_setting("daily_cap", n)
        log.warning("CHAT ADS settings changed by %s: %s", who(), {k: setting(k) for k in DEFAULTS})
        return jsonify({"success": True})


    # --- admin: campaign prices ------------------------------------------------------------
    @admin_required
    def adprices():
        db = _d["db"]
        if request.method == "GET":
            cur = {"price_basic": price_override("price_basic", db.RECEIPT_AD_BASIC_PRICE), "impr_basic": price_override("impr_basic", db.RECEIPT_AD_BASIC_IMPRESSIONS),
                   "price_dominant": price_override("price_dominant", db.RECEIPT_AD_DOMINANT_PRICE), "impr_dominant": price_override("impr_dominant", db.RECEIPT_AD_DOMINANT_IMPRESSIONS)}
            built_in = {"price_basic": db.RECEIPT_AD_BASIC_PRICE, "impr_basic": db.RECEIPT_AD_BASIC_IMPRESSIONS,
                        "price_dominant": db.RECEIPT_AD_DOMINANT_PRICE, "impr_dominant": db.RECEIPT_AD_DOMINANT_IMPRESSIONS}
            return jsonify({"success": True, "current": cur, "built_in": built_in, "labels": PRICE_KEYS})
        j = request.get_json(silent=True) or {}
        for k, v in j.items():
            if k not in PRICE_KEYS:
                return jsonify({"success": False, "error": f"Unknown setting {k}"}), 400
            if v is None or str(v).strip() == "":
                _q("DELETE FROM chatads_settings WHERE key = ?", (k,), write=True)     # blank = back to the built-in number
                continue
            try:
                n = float(v)
                assert 1 <= n <= 1000000000
            except Exception:
                return jsonify({"success": False, "error": f"{PRICE_KEYS[k]} must be a number from 1 up"}), 400
            set_setting(k, int(n) if n.is_integer() else n)
        log.warning("AD PRICES changed by %s: %s", who(), j)
        return jsonify({"success": True})

    # --- owner / admin: pause and resume a paid campaign ------------------------------------
    def _set_campaign(campaign_id, new, owner_id=None):
        row = _q("SELECT status, advertiser_user_id, impressions_delivered, impressions_purchased, campaign_tier, clicks_delivered, clicks_purchased "
                 "FROM receipt_promos WHERE id = ? AND source = 'sponsored'", (campaign_id,))
        if not row:
            return False, "Campaign not found"
        r = row[0]
        if owner_id is not None and r["advertiser_user_id"] != owner_id:
            return False, "Campaign not found"
        if new == "approved":
            if r["status"] != "paused":
                return False, "Only a paused campaign can be resumed"
            left = (r["clicks_delivered"] or 0) < (r["clicks_purchased"] or 0) if r["campaign_tier"] == "performance" else (r["impressions_delivered"] or 0) < (r["impressions_purchased"] or 0)
            if not left:
                return False, "This campaign has used all it paid for. Start a new campaign to continue."
        elif new == "paused" and r["status"] != "approved":
            return False, "Only a live campaign can be paused"
        _q("UPDATE receipt_promos SET status = ? WHERE id = ?", (new, campaign_id), write=True)
        return True, None

    @login_required
    def owner_resume(campaign_id):
        from flask import g
        ok, err = _set_campaign(campaign_id, "approved", g.current_user_id)
        return (jsonify({"success": True}) if ok else (jsonify({"success": False, "error": err}), 400))

    @admin_required
    def admin_campaign_action(campaign_id, action):
        if action not in ("pause", "resume"):
            return jsonify({"success": False, "error": "Unknown action"}), 400
        ok, err = _set_campaign(campaign_id, "approved" if action == "resume" else "paused")
        if ok:
            log.warning("CAMPAIGN %s #%s by %s", action, campaign_id, who())
        return (jsonify({"success": True}) if ok else (jsonify({"success": False, "error": err}), 400))


    # --- editing a paused campaign: changes go to admin for approval before they replace what customers see ---
    EDIT_TEXT = {"title": 80, "body": 400, "cta_text": 40, "cta_url": 500}
    EDIT_TARGET = ("target_tx_type", "target_customer_type", "target_min_amount", "target_max_amount", "target_hour_start", "target_hour_end")

    def _editable(campaign_id, user_id):
        row = _q("SELECT * FROM receipt_promos WHERE id = ? AND source = 'sponsored' AND advertiser_user_id = ?", (campaign_id, user_id))
        return row[0] if row else None

    def _snapshot(row):
        keys = list(EDIT_TEXT) + list(EDIT_TARGET)
        return {k: row.get(k) for k in keys if k in row.keys()}

    @login_required
    def edit_get(campaign_id):
        from flask import g
        row = _editable(campaign_id, g.current_user_id)
        if not row:
            return jsonify({"success": False, "error": "Campaign not found"}), 404
        pend = _q("SELECT id, new_json, created_at FROM campaign_edits WHERE promo_id = ? AND status = 'pending' ORDER BY id DESC LIMIT 1", (campaign_id,))
        last = _q("SELECT status, reason, decided_at FROM campaign_edits WHERE promo_id = ? AND status IN ('rejected','approved') ORDER BY id DESC LIMIT 1", (campaign_id,))
        return jsonify({"success": True, "status": row["status"], "tier": row["campaign_tier"], "current": _snapshot(row),
                        "pending": (json.loads(pend[0]["new_json"]) if pend else None), "last_decision": (last[0] if last else None),
                        "can_edit": row["status"] == "paused"})

    @login_required
    def edit_submit(campaign_id):
        from flask import g
        row = _editable(campaign_id, g.current_user_id)
        if not row:
            return jsonify({"success": False, "error": "Campaign not found"}), 404
        if row["status"] != "paused":
            return jsonify({"success": False, "error": "Pause the campaign first, then edit it."}), 400
        j = request.get_json(silent=True) or {}
        new = _snapshot(row)
        for k, mx in EDIT_TEXT.items():
            if k in j:
                v = str(j[k] or "").strip()
                if k in ("title", "body") and not v:
                    return jsonify({"success": False, "error": f"The {k} cannot be empty"}), 400
                if len(v) > mx:
                    return jsonify({"success": False, "error": f"The {k} must be {mx} characters or fewer"}), 400
                if k == "cta_url" and v and not v.startswith("https://"):
                    return jsonify({"success": False, "error": "The link must start with https://"}), 400
                new[k] = v or None
        if row["campaign_tier"] in ("premium", "performance"):
            try:
                for k in EDIT_TARGET:
                    if k in j:
                        v = j[k]
                        if v in ("", None):
                            new[k] = None
                        elif k in ("target_tx_type", "target_customer_type"):
                            new[k] = str(v).strip().lower()
                        elif k.startswith("target_hour"):
                            n = int(v)
                            assert 0 <= n <= 23
                            new[k] = n
                        else:
                            n = float(v)
                            assert n >= 0
                            new[k] = n
            except Exception:
                return jsonify({"success": False, "error": "Check the targeting values (hours 0 to 23, amounts positive)"}), 400
        old = _snapshot(row)
        if new == old:
            return jsonify({"success": False, "error": "Nothing was changed"}), 400
        _q("UPDATE campaign_edits SET status = 'cancelled', decided_at = ? WHERE promo_id = ? AND status = 'pending'", (_s(), campaign_id), write=True)
        _q("INSERT INTO campaign_edits (promo_id, user_id, old_json, new_json, status, created_at) VALUES (?,?,?,?,'pending',?)",
           (campaign_id, g.current_user_id, json.dumps(old), json.dumps(new), _s()), write=True)
        return jsonify({"success": True, "message": "Your changes were sent for review. The campaign stays paused until they are approved."})

    @login_required
    def edit_cancel(campaign_id):
        from flask import g
        if not _editable(campaign_id, g.current_user_id):
            return jsonify({"success": False, "error": "Campaign not found"}), 404
        _q("UPDATE campaign_edits SET status = 'cancelled', decided_at = ? WHERE promo_id = ? AND status = 'pending'", (_s(), campaign_id), write=True)
        return jsonify({"success": True})

    @admin_required
    def edits_list():
        rows = _q("SELECT e.id, e.promo_id, e.old_json, e.new_json, e.created_at, p.advertiser_user_id, p.campaign_tier FROM campaign_edits e "
                  "LEFT JOIN receipt_promos p ON p.id = e.promo_id WHERE e.status = 'pending' ORDER BY e.id")
        out = []
        for r in rows:
            old, new = json.loads(r["old_json"] or "{}"), json.loads(r["new_json"] or "{}")
            out.append({"id": r["id"], "promo_id": r["promo_id"], "advertiser": r["advertiser_user_id"], "tier": r["campaign_tier"], "created_at": r["created_at"],
                        "changes": [{"field": k, "old": old.get(k), "new": new.get(k)} for k in new if new.get(k) != old.get(k)]})
        return jsonify({"success": True, "edits": out})

    @admin_required
    def edit_decide(edit_id):
        j = request.get_json(silent=True) or {}
        approve = bool(j.get("approve"))
        reason = str(j.get("reason") or "").strip()[:300]
        row = _q("SELECT * FROM campaign_edits WHERE id = ? AND status = 'pending'", (edit_id,))
        if not row:
            return jsonify({"success": False, "error": "This change was already decided or withdrawn"}), 404
        e = row[0]
        if not approve and len(reason) < 3:
            return jsonify({"success": False, "error": "Please give the advertiser a short reason"}), 400
        if approve:
            new = json.loads(e["new_json"] or "{}")
            cols = [k for k in new if k in list(EDIT_TEXT) + list(EDIT_TARGET)]
            if cols:
                _q("UPDATE receipt_promos SET " + ", ".join(f"{k} = ?" for k in cols) + " WHERE id = ?", [new[k] for k in cols] + [e["promo_id"]], write=True)
            ok, _err = _set_campaign(e["promo_id"], "approved")      # goes live again, unless it has nothing left to deliver
        _q("UPDATE campaign_edits SET status = ?, reason = ?, decided_at = ?, decided_by = ? WHERE id = ?",
           ("approved" if approve else "rejected", reason, _s(), who(), edit_id), write=True)
        log.warning("CAMPAIGN EDIT %s #%s (campaign %s) by %s", "approved" if approve else "rejected", edit_id, e["promo_id"], who())
        return jsonify({"success": True})

    app.add_url_rule("/api/receipt-ads/campaigns/<int:campaign_id>/creative", "chatads_upload", upload, methods=["POST"])
    app.add_url_rule("/api/receipt-ads/creatives", "chatads_mine", my_creatives, methods=["GET"])
    app.add_url_rule("/ad-creatives/<path:name>", "chatads_file", serve, methods=["GET"])
    app.add_url_rule("/go/pc/<int:promo_id>", "chatads_go", go, methods=["GET", "HEAD"])
    app.add_url_rule("/api/admin/chatads", "chatads_overview", overview, methods=["GET"])
    app.add_url_rule("/api/admin/chatads/mutes", "chatads_mutes", mutes, methods=["GET"])
    app.add_url_rule("/api/admin/chatads/review", "chatads_review", review, methods=["POST"])

    @admin_required
    def where_seen():
        """Where adverts were seen (Telegram chat or success page) and where purchases came from."""
        try:
            days = max(1, min(90, int(request.args.get("days") or 7)))
        except ValueError:
            days = 7
        since = (_now() - __import__("datetime").timedelta(days=days)).strftime("%Y-%m-%d 00:00:00")
        ads = _q("SELECT l.promo_id AS promo_id, COALESCE(p.title,'') AS title, COALESCE(l.channel,'telegram') AS channel, COUNT(*) AS n "
                 "FROM chat_ad_log l LEFT JOIN receipt_promos p ON p.id = l.promo_id WHERE l.created_at >= ? GROUP BY l.promo_id, channel ORDER BY l.promo_id DESC", (since,))
        src_sql = ("CASE WHEN json_valid(payload) THEN COALESCE(NULLIF(json_extract(payload,'$.source'),''), 'web') ELSE 'web' END")
        txs = _q(f"SELECT {src_sql} AS source, COUNT(*) AS n, COALESCE(SUM(amount),0) AS amount, "
                 "SUM(CASE WHEN status IN ('completed','success','successful','delivered') THEN 1 ELSE 0 END) AS ok "
                 f"FROM transactions WHERE created_at >= ? GROUP BY source ORDER BY n DESC", (since,))
        recent = _q(f"SELECT reference, tx_type, amount, status, {src_sql} AS source, created_at FROM transactions ORDER BY id DESC LIMIT 25")
        return jsonify({"success": True, "days": days, "ads": ads, "transactions": txs, "recent": recent})
    app.add_url_rule("/api/admin/chatads/where", "chatads_where_seen", where_seen)
    app.add_url_rule("/api/receipt-ads/campaigns/<int:campaign_id>/edit", "chatads_edit_get", edit_get, methods=["GET"])
    app.add_url_rule("/api/receipt-ads/campaigns/<int:campaign_id>/edit", "chatads_edit_submit", edit_submit, methods=["POST"])
    app.add_url_rule("/api/receipt-ads/campaigns/<int:campaign_id>/edit/cancel", "chatads_edit_cancel", edit_cancel, methods=["POST"])
    app.add_url_rule("/api/admin/campaign-edits", "chatads_edits_list", edits_list, methods=["GET"])
    app.add_url_rule("/api/admin/campaign-edits/<int:edit_id>/decide", "chatads_edit_decide", edit_decide, methods=["POST"])
    app.add_url_rule("/api/admin/adprices", "chatads_adprices", adprices, methods=["GET", "POST"])
    app.add_url_rule("/api/receipt-ads/campaigns/<int:campaign_id>/resume", "chatads_owner_resume", owner_resume, methods=["POST"])
    app.add_url_rule("/api/admin/receipt-ads/<int:campaign_id>/<action>", "chatads_admin_campaign", admin_campaign_action, methods=["POST"])
    app.add_url_rule("/api/admin/chatads/settings", "chatads_settings", settings, methods=["POST"])


# ---- admin-controlled campaign prices (override the built-in numbers) ---------------------------
PRICE_KEYS = {"price_basic": "Basic package price", "impr_basic": "Basic package impressions",
              "price_dominant": "Sponsored package price", "impr_dominant": "Sponsored package impressions"}


def price_override(key, default):
    """The admin's number if one is set, otherwise the built-in default."""
    try:
        r = _q("SELECT value FROM chatads_settings WHERE key = ?", (key,))
        if r and str(r[0]["value"]).strip() != "":
            v = float(r[0]["value"])
            return int(v) if v.is_integer() else v
    except Exception:
        pass
    return default


def _has_pil():
    try:
        import PIL  # noqa: F401
        return True
    except Exception:
        return False


# ---- the same approved picture on the web success page and in receipt emails ---------------------
def picture_for_promo(promo_id):
    """Public URL of the approved picture for a paid campaign, or None."""
    try:
        r = _q("SELECT file FROM ad_creatives WHERE promo_id = ? AND status = 'approved' ORDER BY id DESC LIMIT 1", (int(promo_id),))
        return image_url(r[0]["file"]) if r else None
    except Exception:
        return None


def attach_pictures(ads, user_id=None, ctx=None):
    """Success page: add ads['picture'], one full-colour paid advert chosen the same way as in chat (rotates, honours choices). Never raises."""
    ads = dict(ads or {})
    try:
        ctx = ctx or {}
        got = pick_paid_image_ad(ctx.get("tx_type") or "", ctx.get("amount"), ctx.get("reference"), user_id, ctx.get("tx_type"), channel="web")
        if got:
            ads["picture"] = got
    except Exception:
        log.exception("attach_pictures failed")
    return ads


def email_picture(promo, user_id=None):
    """Receipt email: add image_url to a paid campaign promo. Never raises."""
    try:
        if not promo or promo.get("image_url") or str(promo.get("source") or "") != "sponsored" or str(setting("email_pictures") or "1") != "1":
            return promo
        row = _q("SELECT advertiser_user_id, category FROM receipt_promos WHERE id = ?", (int(promo.get("id")),))
        url = picture_for_promo(promo.get("id"))
        if not row or not url:
            return promo
        try:
            import net365_adidentity as _idn
            adv = f"u{row[0]['advertiser_user_id']}" if row[0]["advertiser_user_id"] else "net365"
            if not _idn.allowed(user_id, "email", f"promo:{promo.get('id')}", adv, row[0]["category"]):
                return promo
        except ImportError:
            pass
        out = dict(promo)
        out["image_url"] = url
        return out
    except Exception:
        return promo
