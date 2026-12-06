"""
Net365 admin chat-link controls (Admin > Users > customer profile > Linked chats).

  GET  /api/admin/chatlinks/<user_id>        the customer's Telegram / WhatsApp chats (never the PIN)
  POST /api/admin/chatlinks/unlink           {user_id, wa_number, reason?, notify?}   disconnect one chat
  POST /api/admin/chatlinks/unlink-all       {user_id, reason?}                        disconnect every chat
  POST /api/admin/chatlinks/unlock           {user_id, wa_number}                      clear a PIN lock after wrong tries
  GET  /api/admin/chatlinks/audit?user_id=   who did what, and when

Linking a chat is deliberately NOT an admin action: a linked chat can spend the customer's money, so the customer links it
themselves in the chat (email code, then their own PIN). After an admin unlink the customer simply links again that way.
Every action is written to chatlink_audit. The customer is told in the chat (when notify is on) and by email.
"""
import logging
import threading
from flask import jsonify, request

log = logging.getLogger(__name__)


def _conn(db):
    return db.get_db_connection()


def _ensure(db):
    c = _conn(db)
    c.execute("""CREATE TABLE IF NOT EXISTS chatlink_audit (
        id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, wa_number TEXT, channel TEXT, action TEXT, reason TEXT,
        admin_ip TEXT, created_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
    c.commit()


def _channel(wa):
    return "telegram" if str(wa or "").startswith("999") else "whatsapp"


def _tell_chat(wa, text):
    try:
        import net365_whatsapp as W
        threading.Thread(target=lambda: W._deliver_to_bot({"wa": wa, "kind": "voice", "text": text}, attempts=1), daemon=True).start()
    except Exception:
        log.debug("chat notice not sent", exc_info=True)


def _email_user(db, send_email, uid, wa):
    try:
        u = db.get_user(uid) or {}
        if send_email and u.get("email"):
            send_email(u["email"], "Chat disconnected from your Net365 account",
                       f"The {_channel(wa).title()} chat ending {str(wa)[-4:]} was disconnected from your Net365 account by Net365 support. "
                       f"To use it again, open the chat and link it again with your email and PIN. If you did not expect this, contact info@net365co.com.")
    except Exception:
        log.debug("unlink email failed", exc_info=True)


def init_chatlinks(app, db, admin_required, send_email=None):
    try:
        _ensure(db)
    except Exception:
        log.exception("chatlink audit table could not be created")

    def audit(uid, wa, action, reason):
        try:
            c = _conn(db)
            c.execute("INSERT INTO chatlink_audit (user_id, wa_number, channel, action, reason, admin_ip) VALUES (?,?,?,?,?,?)",
                      (uid, wa, _channel(wa), action, str(reason or "")[:200], request.headers.get("X-Forwarded-For", request.remote_addr)))
            c.commit()
        except Exception:
            log.debug("chatlink audit failed", exc_info=True)

    @app.route("/api/admin/chatlinks/<int:uid>", methods=["GET"])
    @admin_required
    def chatlinks_list(uid):
        rows = _conn(db).execute(
            "SELECT wa_number, active, linked_at, last_used_at, locked_until, pin_failed FROM whatsapp_links WHERE user_id=? ORDER BY linked_at DESC", (uid,)).fetchall()
        return jsonify({"success": True, "chats": [{"id": r[0], "channel": _channel(r[0]), "active": bool(r[1]), "linked_at": r[2],
                                                    "last_used": r[3], "locked_until": r[4], "pin_failed": r[5]} for r in rows]})

    def _do_unlink(uid, wa, reason, notify):
        c = _conn(db)
        row = c.execute("SELECT id FROM whatsapp_links WHERE wa_number=? AND user_id=?", (wa, uid)).fetchone()
        if not row:
            return False
        c.execute("DELETE FROM whatsapp_links WHERE id=?", (row[0],))
        c.commit()
        audit(uid, wa, "unlink", reason)
        if notify:
            _tell_chat(wa, "🔌 This chat was disconnected from your Net365 account by Net365 support.\n\nTo use it again, send *link* and sign in with your email and PIN.")
        _email_user(db, send_email, uid, wa)
        return True

    @app.route("/api/admin/chatlinks/unlink", methods=["POST"])
    @admin_required
    def chatlinks_unlink():
        d = request.get_json(silent=True) or {}
        try:
            uid = int(d.get("user_id"))
        except Exception:
            return jsonify({"success": False, "error": "user_id required"}), 400
        wa = str(d.get("wa_number") or "").strip()
        if not wa or not _do_unlink(uid, wa, d.get("reason"), d.get("notify", True)):
            return jsonify({"success": False, "error": "That chat is not linked to this customer."}), 404
        return jsonify({"success": True})

    @app.route("/api/admin/chatlinks/unlink-all", methods=["POST"])
    @admin_required
    def chatlinks_unlink_all():
        d = request.get_json(silent=True) or {}
        try:
            uid = int(d.get("user_id"))
        except Exception:
            return jsonify({"success": False, "error": "user_id required"}), 400
        was = [r[0] for r in _conn(db).execute("SELECT wa_number FROM whatsapp_links WHERE user_id=?", (uid,)).fetchall()]
        n = sum(1 for wa in was if _do_unlink(uid, wa, d.get("reason"), d.get("notify", True)))
        return jsonify({"success": True, "unlinked": n})

    @app.route("/api/admin/chatlinks/unlock", methods=["POST"])
    @admin_required
    def chatlinks_unlock():
        d = request.get_json(silent=True) or {}
        wa = str(d.get("wa_number") or "").strip()
        try:
            uid = int(d.get("user_id"))
        except Exception:
            return jsonify({"success": False, "error": "user_id required"}), 400
        c = _conn(db)
        cur = c.execute("UPDATE whatsapp_links SET pin_failed=0, locked_until=NULL WHERE wa_number=? AND user_id=?", (wa, uid))
        c.commit()
        if not cur.rowcount:
            return jsonify({"success": False, "error": "That chat is not linked to this customer."}), 404
        audit(uid, wa, "unlock", d.get("reason"))
        return jsonify({"success": True})

    @app.route("/api/admin/chatlinks/audit", methods=["GET"])
    @admin_required
    def chatlinks_audit():
        uid = request.args.get("user_id")
        sql, args = "SELECT user_id, wa_number, channel, action, reason, created_at FROM chatlink_audit", []
        if uid:
            sql += " WHERE user_id=?"; args.append(uid)
        rows = _conn(db).execute(sql + " ORDER BY id DESC LIMIT 100", args).fetchall()
        return jsonify({"success": True, "items": [dict(zip(("user_id", "wa_number", "channel", "action", "reason", "created_at"), tuple(r))) for r in rows]})

    log.info("Admin chat-link controls ready (/api/admin/chatlinks)")
