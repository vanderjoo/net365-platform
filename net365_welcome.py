"""Welcome messages and feature introductions for website, WhatsApp and Telegram.

One message per customer per day across all channels, and each feature is introduced once.
Edit the words in OCCASIONS, START_TIPS and FEATURES below, then restart.
"""
import logging
from datetime import datetime, timedelta, timezone

from flask import jsonify, request

import database as db

logger = logging.getLogger(__name__)
LAGOS = timezone(timedelta(hours=1))

OCCASIONS = [  # (month, day) from, (month, day) to, greeting. Nigerian dates.
    ((12, 31), (12, 31), "Happy New Year"),
    ((1, 1), (1, 7), "Happy New Year"),
    ((12, 24), (12, 26), "Merry Christmas"),
    ((10, 1), (10, 1), "Happy Independence Day"),
]

# Each item: a permanent id (never reuse one), then the words per channel. Leave a channel out to skip it there.
START_TIPS = [  # customers with no completed purchase yet, one per visit, in this order
    {"id": "start-buy", "web": "New here? Start with airtime: enter a phone number and an amount, then pay.",
     "chat": "New here? Type *airtime* to make your first purchase."},
    {"id": "start-help", "web": "Need help with anything? Just ask Net365.",
     "chat": "Need help with anything? Type *menu* to see what you can do."},
]
FEATURES = [  # everyone else, one unseen item per visit. Add new features at the TOP.
    {"id": "repeat", "web": "To repeat a past purchase, press Repeat in Transactions or Utilities.",
     "chat": "Want the same again? Type *again* to repeat a recent purchase."},
    {"id": "autopilot", "web": "AutoPilot can schedule your top-ups and bills so you don't have to remember them."},
    {"id": "help", "web": "Need help with anything? Just ask Net365.",
     "chat": "Need help with anything? Type *menu* to see what you can do."},
]


def greeting_for(today):
    for start, end, words in OCCASIONS:
        if start <= (today.month, today.day) <= end:
            return words
    return ""


def first_name(user):
    parts = str(user.get("full_name") or user.get("name") or "").split()
    name = parts[0] if parts else ""
    return name.capitalize() if name.islower() or name.isupper() else name


def _claim(conn, user_id, item):
    """True only the first time this (user, item) is recorded, even if two devices ask at once."""
    cur = conn.execute("INSERT OR IGNORE INTO welcome_seen (user_id, item) VALUES (?, ?)", (user_id, item))
    return cur.rowcount == 1


def next_message(user, channel, today=None):
    """The message to show now, or None. Calling this marks it as shown."""
    today = today or datetime.now(LAGOS).date()
    uid = user.get("id")
    conn = db.get_db_connection()
    conn.execute("CREATE TABLE IF NOT EXISTS welcome_seen (user_id INTEGER NOT NULL, item TEXT NOT NULL,"
                 " seen_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (user_id, item))")
    if not _claim(conn, uid, f"day:{today.isoformat()}"):
        return None
    items = FEATURES if db.count_user_fulfilled_transactions(uid) else START_TIPS
    seen = {r[0] for r in conn.execute("SELECT item FROM welcome_seen WHERE user_id = ?", (uid,)).fetchall()}
    tip = next((i for i in items if channel in i and i["id"] not in seen), None)
    occasion = greeting_for(today)
    if tip:
        _claim(conn, uid, tip["id"])
    elif not occasion:
        return None
    return {"name": first_name(user), "occasion": occasion, "tips": [tip[channel]] if tip else []}


def _reply(message, status=200):
    resp = jsonify({"success": status == 200, "show": bool(message), **(message or {})})
    resp.status_code = status
    resp.headers["Cache-Control"] = "no-store"
    return resp


def init_welcome(app, get_user):
    def web_welcome():
        user = get_user()
        if not user:
            return _reply(None, 401)
        return _reply(next_message(user, "web"))

    app.add_url_rule("/api/welcome", "net365_welcome", web_welcome, methods=["GET"])

    try:
        import net365_whatsapp as chat

        @chat.bot_required
        def chat_welcome():
            wa = chat._wa(request.get_json(silent=True) or {})
            link = chat._get_link(wa) if wa else None
            if not link or link.get("is_guest"):
                return _reply(None)
            user = db.get_user(link["user_id"])
            if not user or chat._blocked_user(user):
                return _reply(None)
            return _reply(next_message(user, "chat"))

        app.add_url_rule("/api/whatsapp/welcome", "net365_chat_welcome", chat_welcome, methods=["POST"])
    except Exception:
        logger.warning("chat welcome not loaded", exc_info=True)
