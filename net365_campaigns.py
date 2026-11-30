"""Net365 messages: targeted offers and service notices sent to linked Telegram / WhatsApp chats, with sent / tapped / bought tracking.

Offers obey: opted-out chats are never messaged, guests are never messaged, quiet hours (Lagos 9am to 8pm by default), and a minimum
gap between offers per customer. Notices (for example "MTN data is delayed today") skip the cap and quiet hours because customers
need them. Everything goes through the bot's existing engage message, so the "stop updates" reply keeps working.
Renewal reminders live in net365_saved and share the same chat channel.
"""
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone

from flask import jsonify, request, redirect

import net365_whatsapp as W

log = logging.getLogger(__name__)
_d = {}
INTENTS = {"AIRTIME": "Buy airtime", "DATA": "Data bundles", "BILLS": "Bills", "UTILITY_ELECTRICITY": "Electricity",
           "UTILITY_CABLE": "Cable TV", "EDU": "Exams & education", "GIFTCARD": "Gift cards", "INVITE": "Invite friends",
           "OFFERS": "Offers", "SAVED": "Saved numbers", "MENU": "Menu"}
AUDIENCES = {
    "all": "Everyone with a linked account",
    "inactive": "Bought before, but nothing in the last N days (win-back)",
    "data_buyers": "Bought data 2+ times in the last 60 days",
    "network": "Bought a network's airtime or data in the last 90 days",
    "electricity": "Paid an electricity bill in the last 90 days",
    "renewal_due": "Has a saved renewal due in the next 7 days",
}


def _conn():
    return _d["db"].get_db_connection()


def _schema():
    c = _conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS msg_campaign (
            id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, kind TEXT NOT NULL DEFAULT 'offer',
            title TEXT NOT NULL, body TEXT NOT NULL, button_label TEXT, button_intent TEXT, url TEXT, audience TEXT NOT NULL,
            channel TEXT NOT NULL DEFAULT 'any', status TEXT NOT NULL DEFAULT 'draft', sent_count INTEGER NOT NULL DEFAULT 0,
            created_by INTEGER, created_at TEXT DEFAULT CURRENT_TIMESTAMP, started_at TEXT, finished_at TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS msg_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, campaign_id INTEGER NOT NULL, user_id INTEGER, wa_number TEXT NOT NULL,
            kind TEXT NOT NULL DEFAULT 'offer', sent_at TEXT DEFAULT CURRENT_TIMESTAMP, tapped_at TEXT,
            UNIQUE(campaign_id, wa_number))""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_msg_log_user ON msg_log(user_id, sent_at)")
        c.execute("CREATE TABLE IF NOT EXISTS msg_setting (k TEXT PRIMARY KEY, v TEXT)")
        for col, ddl in (("start_at", "TEXT"), ("expires_at", "TEXT"), ("tz_mode", "TEXT DEFAULT 'local'"), ("tz_fixed", "TEXT")):
            try:
                c.execute(f"ALTER TABLE msg_campaign ADD COLUMN {col} {ddl}")
            except Exception:
                pass
        c.commit()
    finally:
        c.close()


def _on(name, default="true"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


# Approximate UTC offsets by dialling prefix (daylight saving is ignored: an hour either way does not matter for a daytime window).
DIAL_OFFSETS = {
    "234": 1, "233": 0, "225": 0, "221": 0, "237": 1, "228": 0, "229": 1, "254": 3, "255": 3, "256": 3, "250": 2, "251": 3,
    "27": 2, "263": 2, "260": 2, "267": 2, "264": 2, "258": 2, "20": 2, "212": 1, "213": 1, "216": 1,
    "44": 0, "353": 0, "351": 0, "33": 1, "49": 1, "34": 1, "39": 1, "31": 1, "32": 1, "41": 1, "46": 1, "47": 1, "45": 1, "48": 1,
    "90": 3, "971": 4, "966": 3, "974": 3, "965": 3, "91": 5.5, "92": 5, "880": 6, "65": 8, "60": 8, "86": 8, "852": 8, "63": 8,
    "81": 9, "82": 9, "61": 10, "64": 12, "55": -3, "54": -3, "52": -6, "57": -5, "1": -5,
}
ZONE_CHOICES = [("Africa/Lagos", "Lagos, WAT (UTC+1)", 1), ("Africa/Accra", "Accra, GMT (UTC+0)", 0), ("Africa/Nairobi", "Nairobi, EAT (UTC+3)", 3),
                ("Africa/Johannesburg", "Johannesburg, SAST (UTC+2)", 2), ("Africa/Cairo", "Cairo (UTC+2)", 2), ("Europe/London", "London (UTC+0)", 0),
                ("Asia/Dubai", "Dubai (UTC+4)", 4), ("Asia/Kolkata", "India (UTC+5:30)", 5.5), ("Asia/Singapore", "Singapore (UTC+8)", 8),
                ("America/New_York", "New York (UTC-5)", -5), ("America/Chicago", "Chicago (UTC-6)", -6), ("America/Los_Angeles", "Los Angeles (UTC-8)", -8)]
ZONE_OFFSET = {z[0]: z[2] for z in ZONE_CHOICES}


def _setting(k, default):
    try:
        c = _conn()
        try:
            r = c.execute("SELECT v FROM msg_setting WHERE k = ?", (k,)).fetchone()
            return r[0] if r else default
        finally:
            c.close()
    except Exception:
        return default


def _set_setting(k, v):
    c = _conn()
    try:
        c.execute("INSERT INTO msg_setting (k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
        c.commit()
    finally:
        c.close()


def settings():
    return {"from_hour": int(_setting("from_hour", os.getenv("ENGAGE_FROM_HOUR", "9"))),
            "to_hour": int(_setting("to_hour", os.getenv("ENGAGE_TO_HOUR", "20"))),
            "min_days": int(_setting("min_days", os.getenv("CAMPAIGN_MIN_DAYS", "7"))),
            "default_zone": str(_setting("default_zone", os.getenv("DEFAULT_TIMEZONE", "Africa/Lagos"))),
            "window_hours": int(os.getenv("CAMPAIGN_WINDOW_HOURS", "36"))}


def _dial_offset(digits):
    digits = re.sub(r"\D", "", str(digits or ""))
    for n in (3, 2, 1):
        if len(digits) > n and digits[:n] in DIAL_OFFSETS:
            return DIAL_OFFSETS[digits[:n]]
    return None


def _offset_for(wa, user_id, camp, st):
    """Hours from UTC for this customer: a fixed zone if the campaign says so, else from their phone's country, else the default zone."""
    if camp and camp.get("tz_mode") == "fixed" and camp.get("tz_fixed") in ZONE_OFFSET:
        return ZONE_OFFSET[camp["tz_fixed"]]
    off = None
    if not str(wa).startswith("999"):          # a WhatsApp number carries the country code
        off = _dial_offset(wa)
    if off is None and user_id:                # a Telegram chat: use the phone on the Net365 account, when we have one
        try:
            import net365_identity as ident
            ep = ident.effective_phone(user_id) or {}
            for k in ("e164", "international", "intl", "full", "msisdn"):
                if ep.get(k):
                    off = _dial_offset(ep[k]); break
            if off is None and ep.get("country_code") and ep.get("national"):
                off = _dial_offset(f"{ep['country_code']}{ep['national']}")
        except Exception:
            pass
    return ZONE_OFFSET.get(st["default_zone"], 1) if off is None else off


def _local_hour(offset):
    from datetime import timedelta
    return (datetime.now(timezone.utc) + timedelta(hours=offset)).hour


def _in_window(offset, st):
    return st["from_hour"] <= _local_hour(offset) < st["to_hour"]


def _audience_sql(aud, kind):
    """(where-sql, params) over whatsapp_links l for an audience spec. Raises ValueError on a bad spec."""
    t = str(aud.get("type") or "all")
    if t not in AUDIENCES:
        raise ValueError("Unknown audience")
    where = ["l.active = 1", "COALESCE(l.ads_opt_out,0) = 0", "l.user_id IS NOT NULL"]
    params = []
    if kind == "offer":
        where.append("COALESCE(l.is_guest,0) = 0")
    ch = str(aud.get("channel") or "any")
    if ch == "telegram":
        where.append("l.wa_number LIKE '999%'")
    elif ch == "whatsapp":
        where.append("l.wa_number NOT LIKE '999%'")
    ful = "t.user_id = l.user_id AND t.status = 'fulfilled'"
    if t == "inactive":
        days = max(7, min(365, int(aud.get("days") or 30)))
        where.append(f"EXISTS (SELECT 1 FROM transactions t WHERE {ful})")
        where.append(f"NOT EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.created_at >= datetime('now', ?))")
        params.append(f"-{days} days")
    elif t == "data_buyers":
        where.append(f"(SELECT COUNT(*) FROM transactions t WHERE {ful} AND t.tx_type = 'data' AND t.created_at >= datetime('now','-60 days')) >= 2")
    elif t == "network":
        net = re.sub(r"[^a-z0-9]", "", str(aud.get("network") or "").lower())
        if net not in ("mtn", "airtel", "glo", "9mobile", "etisalat", "t2"):
            raise ValueError("Pick a network")
        where.append(f"EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.tx_type IN ('data','topup') "
                     f"AND t.created_at >= datetime('now','-90 days') AND LOWER(t.payload) LIKE ?)")
        params.append(f"%{net}%")
    elif t == "electricity":
        where.append(f"EXISTS (SELECT 1 FROM transactions t WHERE {ful} AND t.created_at >= datetime('now','-90 days') "
                     f"AND (t.tx_type = 'electricity' OR (t.tx_type = 'utility' AND LOWER(t.payload) LIKE '%electric%')))")
    elif t == "renewal_due":
        where.append("EXISTS (SELECT 1 FROM saved_beneficiaries b WHERE b.user_id = l.user_id AND b.renew_next IS NOT NULL "
                     "AND b.renew_next <= date('now','+7 days'))")
    return " AND ".join(where), params


def _recipients(aud, kind, limit=None, camp=None, only_in_window=False):
    """Chats matching the audience (after the one-offer-per-N-days limit). With only_in_window, offers keep just the chats whose
    own local time is inside the sending hours right now."""
    st = settings()
    where, params = _audience_sql(aud, kind)
    sql = f"SELECT l.wa_number, l.user_id FROM whatsapp_links l WHERE {where}"
    if kind == "offer":   # frequency cap: one offer per customer per N days
        sql += " AND NOT EXISTS (SELECT 1 FROM msg_log m WHERE m.user_id = l.user_id AND m.kind = 'offer' AND m.sent_at >= datetime('now', ?))"
        params.append(f"-{max(1, st['min_days'])} days")
    if camp and camp.get("id"):   # never twice for the same message
        sql += " AND NOT EXISTS (SELECT 1 FROM msg_log m2 WHERE m2.campaign_id = ? AND m2.wa_number = l.wa_number)"
        params.append(camp["id"])
    sql += " GROUP BY l.wa_number"
    c = _conn()
    try:
        rows = [dict(r) for r in c.execute(sql, params).fetchall()]
    finally:
        c.close()
    if kind == "offer" and only_in_window:
        rows = [r for r in rows if _in_window(_offset_for(r["wa_number"], r["user_id"], camp, st), st)]
    return rows[:limit] if limit else rows


def _public_base():
    for k in ("CAMPAIGN_LINK_BASE", "PUBLIC_URL", "NET365_PUBLIC_URL", "FRONTEND_URL"):
        v = os.getenv(k, "").strip().rstrip("/")
        if v.startswith("https://"):
            return v
    return ""


def _payload(camp, wa, log_id):
    btns = []
    if camp.get("button_intent") in INTENTS:
        btns.append({"id": f"CMPT_{log_id}_{camp['button_intent']}", "title": (camp.get("button_label") or INTENTS[camp["button_intent"]])[:20]})
    out = {"wa": wa, "kind": "engage", "title": camp["title"], "body": camp["body"], "buttons": btns,
           "tag": "🎁 Offer" if camp["kind"] == "offer" else "📢 Notice", "notice": camp["kind"] == "notice"}
    base = _public_base()
    if camp.get("url") and base:
        out["ad_url"], out["cta"] = f"{base}/go/msg/{log_id}", (camp.get("button_label") or "Learn more")[:20]
    return out


def _send_one(camp, wa, user_id):
    c = _conn()
    try:
        cur = c.execute("INSERT OR IGNORE INTO msg_log (campaign_id, user_id, wa_number, kind) VALUES (?,?,?,?)",
                        (camp["id"], user_id, wa, camp["kind"]))
        c.commit()
        if cur.rowcount == 0:
            return False   # already sent to this chat
        log_id = cur.lastrowid
    finally:
        c.close()
    ok = False
    try:
        ok = bool(W._post_to_bot(_payload(camp, wa, log_id)))
    except Exception:
        log.debug("campaign send failed", exc_info=True)
    if not ok:
        c = _conn()
        try:
            c.execute("DELETE FROM msg_log WHERE id = ?", (log_id,))
            c.commit()
        finally:
            c.close()
    return ok


def _dispatch(camp_id):
    """One pass for an active message: send to whoever is eligible right now. Returns True while more chats may still become eligible."""
    c = _conn()
    try:
        row = c.execute("SELECT * FROM msg_campaign WHERE id = ?", (camp_id,)).fetchone()
    finally:
        c.close()
    if not row:
        return False
    camp = dict(row)
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    if camp["status"] != "active" or (camp.get("start_at") and camp["start_at"] > now):
        return camp["status"] == "active"
    aud = json.loads(camp["audience"])
    aud["channel"] = camp.get("channel") or aud.get("channel") or "any"
    cap = int(os.getenv("CAMPAIGN_MAX_RECIPIENTS", "2000"))
    with_cap = lambda lst: lst[:max(0, cap - _stats_sent(camp_id))]
    for r in with_cap(_recipients(aud, camp["kind"], camp=camp, only_in_window=True)):
        _send_one(camp, r["wa_number"], r["user_id"])
        time.sleep(0.35)   # stays well inside Telegram's and the bot's send limits
    waiting = len(_recipients(aud, camp["kind"], camp=camp)) if camp["kind"] == "offer" else 0
    expired = bool(camp.get("expires_at")) and camp["expires_at"] <= now
    if waiting == 0 or expired or _stats_sent(camp_id) >= cap:
        c = _conn()
        try:
            c.execute("UPDATE msg_campaign SET status='sent', sent_count=?, finished_at=CURRENT_TIMESTAMP WHERE id=? AND status='active'",
                      (_stats_sent(camp_id), camp_id))
            c.commit()
        finally:
            c.close()
        log.info("Message %s finished: %s sent", camp_id, _stats_sent(camp_id))
        return False
    return True


def _stats_sent(cid):
    c = _conn()
    try:
        return c.execute("SELECT COUNT(*) FROM msg_log WHERE campaign_id=?", (cid,)).fetchone()[0]
    finally:
        c.close()


_dispatching = threading.Lock()


def dispatch_all():
    """Runs every few minutes: offers wait for each customer's daytime, scheduled messages wait for their start time."""
    if not _dispatching.acquire(blocking=False):
        return
    try:
        c = _conn()
        try:
            ids = [r[0] for r in c.execute("SELECT id FROM msg_campaign WHERE status='active'").fetchall()]
        finally:
            c.close()
        for i in ids:
            try:
                _dispatch(i)
            except Exception:
                log.exception("message dispatch failed")
    finally:
        _dispatching.release()


_loop_started = False


def _start_loop():
    global _loop_started
    if _loop_started:
        return
    _loop_started = True

    def loop():
        time.sleep(45)
        while True:
            try:
                dispatch_all()
            except Exception:
                log.exception("message loop")
            time.sleep(int(os.getenv("CAMPAIGN_POLL_MINUTES", "5")) * 60)

    threading.Thread(target=loop, daemon=True, name="messages").start()


def _stats(c, cid):
    sent = c.execute("SELECT COUNT(*) FROM msg_log WHERE campaign_id=?", (cid,)).fetchone()[0]
    tapped = c.execute("SELECT COUNT(*) FROM msg_log WHERE campaign_id=? AND tapped_at IS NOT NULL", (cid,)).fetchone()[0]
    bought = c.execute("SELECT COUNT(*) FROM msg_log m WHERE m.campaign_id=? AND EXISTS (SELECT 1 FROM transactions t "
                       "WHERE t.user_id=m.user_id AND t.status='fulfilled' AND t.created_at >= m.sent_at "
                       "AND t.created_at <= datetime(m.sent_at,'+3 days'))", (cid,)).fetchone()[0]
    return {"sent": sent, "tapped": tapped, "bought": bought}


def init_campaigns(app, db, admin_required, get_user_id=None):
    _d["db"] = db
    _schema()
    _start_loop()

    def spec(d):
        aud = d.get("audience") or {}
        if not isinstance(aud, dict):
            raise ValueError("Bad audience")
        return aud

    def fields(d):
        """Validated campaign fields from a request body. Raises ValueError with a message the admin can read."""
        kind = "notice" if d.get("kind") == "notice" else "offer"
        title, body = str(d.get("title") or "").strip()[:80], str(d.get("body") or "").strip()[:300]
        if not title or not body:
            raise ValueError("Add a title and a message.")
        url = str(d.get("url") or "").strip()
        if url and not re.match(r"^https://[^\s]+$", url):
            raise ValueError("The link must start with https://")
        intent = str(d.get("button_intent") or "")
        if intent and intent not in INTENTS:
            raise ValueError("Unknown button.")
        aud = spec(d)
        _audience_sql(aud, kind)
        tz_mode = "fixed" if d.get("tz_mode") == "fixed" else "local"
        tz_fixed = str(d.get("tz_fixed") or "")
        if tz_mode == "fixed" and tz_fixed not in ZONE_OFFSET:
            raise ValueError("Pick a time zone.")
        return {"name": str(d.get("name") or title)[:60], "kind": kind, "title": title, "body": body,
                "button_label": str(d.get("button_label") or "")[:20], "button_intent": intent or None, "url": url or None,
                "audience": json.dumps(aud), "channel": d.get("channel") if d.get("channel") in ("telegram", "whatsapp") else "any",
                "tz_mode": tz_mode, "tz_fixed": tz_fixed if tz_mode == "fixed" else None}

    def _load(cid):
        c = _conn()
        try:
            r = c.execute("SELECT * FROM msg_campaign WHERE id = ?", (cid,)).fetchone()
            return dict(r) if r else None
        finally:
            c.close()

    @app.route("/api/admin/campaigns", methods=["GET"])
    @admin_required
    def cmp_list():
        st = settings()
        c = _conn()
        try:
            rows = [dict(r) for r in c.execute("SELECT * FROM msg_campaign ORDER BY id DESC LIMIT 50").fetchall()]
            for r in rows:
                r["stats"] = _stats(c, r["id"])
        finally:
            c.close()
        return jsonify({"success": True, "campaigns": rows, "audiences": AUDIENCES, "intents": INTENTS, "settings": st,
                        "zones": [{"id": z[0], "label": z[1]} for z in ZONE_CHOICES], "now_utc": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")})

    @app.route("/api/admin/campaigns/settings", methods=["POST"])
    @admin_required
    def cmp_settings():
        d = request.get_json(silent=True) or {}
        try:
            fh, th, md = int(d.get("from_hour")), int(d.get("to_hour")), int(d.get("min_days"))
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Enter whole numbers."}), 400
        if not (0 <= fh <= 23 and 1 <= th <= 24 and fh < th) or not 1 <= md <= 60:
            return jsonify({"success": False, "error": "Hours must be 0 to 24 with the start before the end, and 1 to 60 days between offers."}), 400
        zone = str(d.get("default_zone") or "Africa/Lagos")
        if zone not in ZONE_OFFSET:
            return jsonify({"success": False, "error": "Pick a time zone."}), 400
        for k, v in (("from_hour", fh), ("to_hour", th), ("min_days", md), ("default_zone", zone)):
            _set_setting(k, v)
        return jsonify({"success": True})

    @app.route("/api/admin/campaigns/preview", methods=["POST"])
    @admin_required
    def cmp_preview():
        d = request.get_json(silent=True) or {}
        kind = "notice" if d.get("kind") == "notice" else "offer"
        try:
            aud = spec(d)
            aud["channel"] = d.get("channel") or "any"
            camp = {"tz_mode": "fixed" if d.get("tz_mode") == "fixed" else "local", "tz_fixed": d.get("tz_fixed")}
            total = _recipients(aud, kind)
            now_n = len(_recipients(aud, kind, camp=camp, only_in_window=True)) if kind == "offer" else len(total)
        except (ValueError, TypeError) as e:
            return jsonify({"success": False, "error": str(e)}), 400
        return jsonify({"success": True, "count": len(total), "in_window_now": now_n})

    @app.route("/api/admin/campaigns", methods=["POST"])
    @admin_required
    def cmp_create():
        try:
            f = fields(request.get_json(silent=True) or {})
        except (ValueError, TypeError) as e:
            return jsonify({"success": False, "error": str(e)}), 400
        c = _conn()
        try:
            cols = list(f)
            cur = c.execute(f"INSERT INTO msg_campaign ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})", [f[k] for k in cols])
            c.commit()
            return jsonify({"success": True, "id": cur.lastrowid})
        finally:
            c.close()

    @app.route("/api/admin/campaigns/<int:cid>", methods=["POST"])
    @admin_required
    def cmp_update(cid):
        """Edit a message that has not started yet, or one that is scheduled / still waiting. Anything already sent stays as it was."""
        camp = _load(cid)
        if not camp:
            return jsonify({"success": False, "error": "Not found"}), 404
        if camp["status"] not in ("draft", "active"):
            return jsonify({"success": False, "error": "This message has finished. Copy it into a new one instead."}), 400
        try:
            f = fields(request.get_json(silent=True) or {})
        except (ValueError, TypeError) as e:
            return jsonify({"success": False, "error": str(e)}), 400
        c = _conn()
        try:
            c.execute(f"UPDATE msg_campaign SET {', '.join(k + '=?' for k in f)} WHERE id=?", [*f.values(), cid])
            c.commit()
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/admin/campaigns/<int:cid>/test", methods=["POST"])
    @admin_required
    def cmp_test(cid):
        """Sends the message to ONE linked customer (normally the admin's own account), found by email."""
        camp = _load(cid)
        email = str((request.get_json(silent=True) or {}).get("email") or "").strip().lower()
        if not camp or not email:
            return jsonify({"success": False, "error": "Enter the email of a linked account to send the test to."}), 400
        try:
            user = db.get_user_by_email(email)
        except Exception:
            user = None
        link = W.chat_link_for_user(user["id"]) if user else None
        if not link:
            return jsonify({"success": False, "error": "No linked Telegram or WhatsApp chat for that email."}), 400
        ok = W._post_to_bot(_payload(camp, link["wa_number"], 0))
        return jsonify({"success": bool(ok), "error": None if ok else "The bot could not be reached."})

    @app.route("/api/admin/campaigns/<int:cid>/send", methods=["POST"])
    @admin_required
    def cmp_send(cid):
        """Start now (default) or at start_at (UTC). Offers then reach each customer inside THEIR own daytime, for up to 36 hours."""
        camp = _load(cid)
        if not camp:
            return jsonify({"success": False, "error": "Not found"}), 404
        if camp["status"] != "draft":
            return jsonify({"success": False, "error": "This message was already started."}), 400
        d = request.get_json(silent=True) or {}
        now = datetime.now(timezone.utc)
        start = now
        if d.get("start_at"):
            try:
                start = datetime.fromisoformat(str(d["start_at"]).replace("Z", "+00:00"))
                start = start.astimezone(timezone.utc) if start.tzinfo else start.replace(tzinfo=timezone.utc)
            except ValueError:
                return jsonify({"success": False, "error": "That date and time does not look right."}), 400
            if start < now:
                start = now
        from datetime import timedelta
        expires = start + timedelta(hours=settings()["window_hours"] if camp["kind"] == "offer" else 2)
        fmt = "%Y-%m-%d %H:%M:%S"
        c = _conn()
        try:
            cur = c.execute("UPDATE msg_campaign SET status='active', started_at=CURRENT_TIMESTAMP, start_at=?, expires_at=? WHERE id=? AND status='draft'",
                            (start.strftime(fmt), expires.strftime(fmt), cid))
            c.commit()
            if cur.rowcount == 0:
                return jsonify({"success": False, "error": "Already started."}), 400
        finally:
            c.close()
        if start <= now:
            threading.Thread(target=dispatch_all, daemon=True, name=f"message-{cid}").start()
        return jsonify({"success": True, "scheduled": start > now})

    @app.route("/api/admin/campaigns/<int:cid>/cancel", methods=["POST"])
    @admin_required
    def cmp_cancel(cid):
        c = _conn()
        try:
            cur = c.execute("UPDATE msg_campaign SET status='cancelled', finished_at=CURRENT_TIMESTAMP WHERE id=? AND status='active'", (cid,))
            c.commit()
            return jsonify({"success": cur.rowcount > 0})
        finally:
            c.close()

    @app.route("/api/admin/campaigns/<int:cid>", methods=["DELETE"])
    @admin_required
    def cmp_delete(cid):
        c = _conn()
        try:
            cur = c.execute("DELETE FROM msg_campaign WHERE id=? AND status IN ('draft','cancelled')", (cid,))
            c.commit()
            return jsonify({"success": cur.rowcount > 0})
        finally:
            c.close()

    # ---- the bot reports a button tap; the link redirect counts a click ----
    @app.route("/api/whatsapp/campaign/tap", methods=["POST"])
    @W.bot_required
    def cmp_tap():
        d = W._body()
        try:
            c = _conn()
            try:
                c.execute("UPDATE msg_log SET tapped_at = COALESCE(tapped_at, CURRENT_TIMESTAMP) WHERE id = ? AND wa_number = ?",
                          (int(d.get("log_id")), W._wa(d)))
                c.commit()
            finally:
                c.close()
        except Exception:
            pass
        return jsonify({"success": True})

    @app.route("/go/msg/<int:log_id>")
    def cmp_go(log_id):
        url = ""
        try:
            c = _conn()
            try:
                r = c.execute("SELECT c.url FROM msg_log m JOIN msg_campaign c ON c.id = m.campaign_id WHERE m.id = ?", (log_id,)).fetchone()
                url = (r[0] if r else "") or ""
                c.execute("UPDATE msg_log SET tapped_at = COALESCE(tapped_at, CURRENT_TIMESTAMP) WHERE id = ?", (log_id,))
                c.commit()
            finally:
                c.close()
        except Exception:
            pass
        return redirect(url if url.startswith("https://") else "/", code=302)
