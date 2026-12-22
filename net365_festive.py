"""Festive / recharge picture emails. Admin only, sent when the admin presses the button.

Each customer gets each message at most once per year. Verified, non-deleted accounts only, and everyone
can unsubscribe. Sends in batches (FESTIVE_BATCH, default 200) so your email provider limit is respected.
Pictures live in the festive/ folder next to this file."""
import hashlib
import hmac
import html
import logging
import os
import threading
import time
from datetime import datetime

from flask import abort, jsonify, request, send_from_directory

logger = logging.getLogger("net365.festive")
ART = os.path.join(os.path.dirname(os.path.abspath(__file__)), "festive")

MESSAGES = {
    "christmas": ("Merry Christmas from Net365",
                  "Merry Christmas! Keep your family connected this season: airtime, data, electricity and TV on Net365."),
    "newyear": ("Happy New Year from Net365",
                "Happy New Year! Start it topped up: airtime, data, electricity and TV on Net365."),
    "recharge": ("Running low? Top up on Net365",
                 "A quick reminder to top up your airtime, data, light or TV subscription."),
}


def init_festive(app, db, admin_required, send_email, base_url):
    base = base_url.rstrip("/")   # where the pictures and unsubscribe page are served
    site = os.getenv("APP_URL", "https://app.net365co.com").rstrip("/")   # where customers are sent
    busy = threading.Lock()

    def query(sql, params=()):
        conn = db.get_db_connection()
        try:
            cur = conn.execute(sql, params)
            rows = cur.fetchall() if sql.lstrip().upper().startswith("SELECT") else []
            conn.commit()
            return rows
        finally:
            conn.close()

    query("CREATE TABLE IF NOT EXISTS festive_sent (user_id INTEGER, campaign TEXT, ok INTEGER, "
          "sent_at TEXT DEFAULT CURRENT_TIMESTAMP, PRIMARY KEY (user_id, campaign))")
    query("CREATE TABLE IF NOT EXISTS festive_optout (user_id INTEGER PRIMARY KEY)")

    def sign(user_id):
        key = str(app.secret_key).encode()
        return hmac.new(key, f"festive:{user_id}".encode(), hashlib.sha256).hexdigest()[:32]

    def key_for(name):
        return f"{name}-{datetime.utcnow().year}" if name == "christmas" else name + "-2027" if name == "newyear" \
            else f"{name}-{datetime.utcnow():%Y-%m}"   # recharge reminder: at most once a month

    def pending(name, limit):
        return query(
            "SELECT id, email FROM users WHERE email LIKE '%@%' AND email_verified = 1 "
            "AND COALESCE(account_status,'active') = 'active' "
            "AND id NOT IN (SELECT user_id FROM festive_optout) "
            "AND id NOT IN (SELECT user_id FROM festive_sent WHERE campaign = ?) ORDER BY id LIMIT ?",
            (key_for(name), limit))

    def deliver(name, user_id, email):
        subject, body = MESSAGES[name]
        stop = f"{base}/festive/unsubscribe?u={user_id}&s={sign(user_id)}"
        page = (f'<div style="max-width:560px;margin:auto;font-family:Arial,sans-serif;">'
                f'<a href="{site}"><img src="{base}/festive/{name}.png" alt="{html.escape(body)}" width="560" '
                f'style="display:block;width:100%;height:auto;border:0;"></a>'
                f'<p style="font-size:15px;line-height:1.6;">{html.escape(body)}</p>'
                f'<p><a href="{site}">Open Net365</a></p>'
                f'<p style="font-size:11px;color:#777;"><a href="{stop}">Stop these emails</a></p></div>')
        ok, error = send_email(email, subject, page, f"{body}\n\n{site}\n\nStop these emails: {stop}")
        if not ok:
            logger.warning(f"Festive email to user {user_id} failed: {error}")
        return ok, error

    def run(name, rows):
        try:
            for row in rows:
                user_id, email = row[0], row[1]
                ok, _ = deliver(name, user_id, email)
                # Failed sends are not recorded, so the next press retries them.
                if ok:
                    query("INSERT OR IGNORE INTO festive_sent (user_id, campaign, ok) VALUES (?,?,1)",
                          (user_id, key_for(name)))
                time.sleep(0.5)
        except Exception:
            logger.exception("festive send stopped")
        finally:
            busy.release()

    @app.route("/festive/<any(christmas,newyear,recharge):name>.png")
    def festive_picture(name):
        return send_from_directory(ART, f"{name}.png", max_age=86400)

    @app.route("/festive/unsubscribe", methods=["GET", "POST"])
    def festive_unsubscribe():
        user_id, given = request.args.get("u", ""), request.args.get("s", "")
        if not user_id.isdigit() or not hmac.compare_digest(given.encode(), sign(user_id).encode()):
            abort(404)
        if request.method == "GET":   # mail scanners open links, so ask for a press
            return '<form method="post"><p>Stop Net365 festive and reminder emails?</p><button>Yes, stop them</button></form>'
        query("INSERT OR IGNORE INTO festive_optout (user_id) VALUES (?)", (int(user_id),))
        return "<p>Done. You will not get these emails again.</p>"

    @app.route("/api/admin/festive", methods=["POST"])
    @admin_required
    def festive_send():
        data = request.get_json(silent=True) or {}
        name = data.get("campaign")
        if name not in MESSAGES:
            return jsonify({"success": False, "error": "Unknown message"}), 400
        test = str(data.get("test_email") or "").strip()
        if test:
            ok, error = deliver(name, 0, test)
            return jsonify({"success": ok, "message": f"Test sent to {test}", "error": error})
        batch = max(1, int(os.getenv("FESTIVE_BATCH", "200")))
        if not busy.acquire(blocking=False):
            return jsonify({"success": False, "error": "A batch is still sending. Try again in a few minutes."}), 409
        try:
            rows = pending(name, batch)
        except Exception as e:
            busy.release()
            logger.exception("festive audience query failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500
        threading.Thread(target=run, args=(name, rows), daemon=True).start()
        return jsonify({"success": True, "message": f"Sending to {len(rows)} customers. Press again later for the next batch."
                        if rows else "Nobody left to send this to."})
