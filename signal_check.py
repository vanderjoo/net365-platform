"""Why are SafeSignal alerts not arriving? Run in the folder with app.py:  python signal_check.py
Read only: it changes and sends nothing. It prints no passwords or keys, and masks addresses."""
import os
import sqlite3
from datetime import datetime, timezone

try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

here = os.path.dirname(os.path.abspath(__file__))
path = os.path.abspath(os.path.expanduser(os.getenv("SQLITE_DATABASE_PATH") or os.getenv("NET365_SQLITE_PATH")
                                          or os.path.join(here, "reloadly.db")))
env = lambda n: (os.getenv(n) or "").strip()
problems = []


def mask(a):
    a = str(a or "")
    return a[:3] + "***" + a[-4:] if len(a) > 8 else "***"


print("== Settings ==")
if env("NET365_SIGNAL_ENABLED").lower() not in ("1", "true", "yes", "on"):
    problems.append("NET365_SIGNAL_ENABLED is not true in .env")
if env("SIGNAL_WORKER_ENABLED").lower() in ("0", "false", "no", "off"):
    problems.append("SIGNAL_WORKER_ENABLED is off, so nothing is ever sent")
email_ok = bool(env("RESEND_API_KEY") or (env("MAILGUN_API_KEY") and env("MAILGUN_DOMAIN")) or (env("SMTP_USER") and env("SMTP_PASSWORD")))
notify = env("CHAT_BOT_NOTIFY_URL")
print("email provider set:", email_ok)
print("CHAT_BOT_NOTIFY_URL:", "not set (your app then tries this computer)" if not notify else ("this computer" if "localhost" in notify or "127.0.0.1" in notify else "remote server"))
print("WHATSAPP_BOT_SECRET set:", bool(env("WHATSAPP_BOT_SECRET")))
print("database:", path, "" if os.path.exists(path) else "(NOT FOUND)")
if not os.path.exists(path):
    raise SystemExit("Run this in the same folder as app.py.")

db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
db.row_factory = sqlite3.Row


def q(sql, args=()):
    try:
        return db.execute(sql, args).fetchall()
    except sqlite3.OperationalError as e:
        print("  (could not read:", e, ")")
        return []


print("\n== Subscribers ==")
people = q("SELECT * FROM sig_profile")
if not people:
    problems.append("Nobody has subscribed. Sign in at /safesignal, add a place, tick a channel, agree and Save.")
for p in people:
    uid = p["user_id"]
    places = [r["state"] for r in q("SELECT state FROM sig_location WHERE user_id=?", (uid,))]
    chats = [r["wa_number"] for r in q("SELECT wa_number FROM whatsapp_links WHERE user_id=? AND active=1", (uid,))]
    agreed = bool(p["active"] and p["consent_at"])
    print(f"user {uid}: on={agreed} places={places} categories={p['categories']} channels={p['channels']} "
          f"telegram_linked={any(c.startswith('999') for c in chats)} whatsapp_linked={any(not c.startswith('999') for c in chats)}")
    if not agreed:
        problems.append(f"user {uid} has alerts off or has not pressed Save with the consent box ticked")
    if not places:
        problems.append(f"user {uid} has no place saved, so no alert can match them")

print("\n== Last alerts ==")
alerts = q("SELECT a.*, i.states, i.category FROM sig_alert a JOIN sig_incident i ON i.id=a.incident_id ORDER BY a.id DESC LIMIT 5")
if not alerts:
    problems.append("No alert has been written yet")
for a in alerts:
    print(f"alert {a['id']}: {a['status']}  {a['category']}  {a['states']}  | {a['title'][:60]}")
    sent = q("SELECT channel, address, state, error, send_after FROM sig_delivery WHERE alert_id=?", (a["id"],))
    if a["status"] == "pending":
        print("    waiting for you to press Approve and send")
    elif a["status"] == "cancelled" and not sent:
        print("    discarded, never sent")
    elif not sent:
        print("    NO MESSAGES: it matched no subscriber (check state, category and channel above)")
    for d in sent:
        print(f"    {d['channel']:9} {mask(d['address'])}: {d['state']} {d['error'] or ''}")

states = {(r["channel"], r["state"]) for r in q("SELECT channel, state FROM sig_delivery")}
if any(c == "email" and s == "failed" for c, s in states):
    problems.append("Email failed. " + ("Look in the app terminal for the email error." if email_ok else "No email provider is set in .env."))
if any(c in ("telegram", "whatsapp") and s == "failed" for c, s in states):
    problems.append("Telegram/WhatsApp failed. Your bot must be running, CHAT_BOT_NOTIFY_URL must point to its /internal/notify "
                    "address, and WHATSAPP_BOT_SECRET must be the same in both.")
if any(s == "queued" for _, s in states):
    old = q("SELECT COUNT(*) n FROM sig_delivery WHERE state='queued' AND send_after < datetime('now','-5 minutes')")
    if old and old[0]["n"]:
        problems.append("Messages are stuck in the queue: restart the app and keep it running")
    held = q("SELECT COUNT(*) n FROM sig_delivery WHERE state='queued' AND send_after > datetime('now','+5 minutes')")
    if held and held[0]["n"]:
        problems.append("Messages are held for the morning: replace net365_signal.py with the latest one and restart")

print("\n== What to fix ==")
print("\n".join("- " + p for p in dict.fromkeys(problems)) or "- Nothing obvious. Send me everything printed above.")
