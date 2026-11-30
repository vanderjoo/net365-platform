"""Net365 admin alerts: tells the admin on Telegram (and/or WhatsApp) and by email when something needs attention.

First use: payment gateway health. Every attempt to start a payment on a gateway is recorded (success or gateway fault).
When a gateway keeps failing, the admin gets ONE alert (and a reminder every few hours while it lasts), then a "recovered"
message. Nothing is switched off automatically: the admin decides, using the existing Payment gateways ON/OFF switch.

Other parts of the app can call alert_admin(key, severity, title, body) for any admin issue (supplier balance, stuck payments...).

Environment variables (secrets and addresses live in Render / Railway, never in code):
  ADMIN_TELEGRAM_CHAT_IDS   comma separated numeric Telegram chat ids of the admins
  ADMIN_WHATSAPP_NUMBERS    optional, comma separated WhatsApp numbers (digits, with country code)
  ADMIN_ALERT_EMAILS        comma separated emails (falls back to ADMIN_EMAIL)
  ADMIN_PANEL_URL           optional https:// link put on the Telegram alert button (your admin page)
"""
import logging
import os
import sys
import threading
import time
from datetime import datetime, timezone

from flask import jsonify, request

import net365_whatsapp as W

log = logging.getLogger(__name__)
_d = {}
_lock = threading.Lock()
SEV = {"info": 0, "warning": 1, "critical": 2}
GATEWAYS = ("paystack", "flutterwave", "stripe", "opay", "monnify")
DEFAULTS = {"enabled": "1", "telegram": "1", "email": "1", "window_min": "30", "min_attempts": "4",
            "fail_pct": "60", "streak": "3", "remind_hours": "3", "min_severity": "warning"}


def _conn():
    return _d["db"].get_db_connection()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _schema():
    c = _conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS gateway_attempt (id INTEGER PRIMARY KEY AUTOINCREMENT, gateway TEXT NOT NULL,
            ok INTEGER NOT NULL, err TEXT, at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS ix_gateway_attempt ON gateway_attempt (gateway, at)")
        c.execute("""CREATE TABLE IF NOT EXISTS admin_alert (id INTEGER PRIMARY KEY AUTOINCREMENT, key TEXT NOT NULL, severity TEXT,
            title TEXT, body TEXT, created_at TEXT, resolved_at TEXT, last_sent_at TEXT, sent_via TEXT)""")
        c.execute("CREATE TABLE IF NOT EXISTS alert_setting (k TEXT PRIMARY KEY, v TEXT)")
        c.commit()
    finally:
        c.close()


def settings():
    out = dict(DEFAULTS)
    c = _conn()
    try:
        for k, v in c.execute("SELECT k, v FROM alert_setting"):
            if k in out:
                out[k] = v
    finally:
        c.close()
    return out


def _int(v, lo, hi, default):
    try:
        return max(lo, min(hi, int(float(v))))
    except Exception:
        return default


def _split(v):
    return [x.strip() for x in str(v or "").replace(";", ",").split(",") if x.strip()]


def channels_configured():
    return {"telegram": bool(_split(os.getenv("ADMIN_TELEGRAM_CHAT_IDS"))), "whatsapp": bool(_split(os.getenv("ADMIN_WHATSAPP_NUMBERS"))),
            "email": bool(_split(os.getenv("ADMIN_ALERT_EMAILS") or os.getenv("ADMIN_EMAIL")))}


def _send_email(to, subject, text):
    for m in (sys.modules.get("app"), sys.modules.get("__main__")):
        fn = getattr(m, "send_branded_email", None) if m else None
        if fn:
            html = "<div style='font-family:sans-serif;font-size:15px'>" + text.replace("\n", "<br>") + "</div>"
            try:
                return bool(fn(to, subject, html, text))
            except Exception:
                log.exception("alert email failed")
                return False
    return False


def _icon(sev):
    return {"critical": "🚨", "warning": "⚠️", "info": "ℹ️"}.get(sev, "⚠️")


def _deliver(sev, title, body, st):
    via = []
    panel = os.getenv("ADMIN_PANEL_URL", "").strip()
    payload = {"kind": "engage", "title": f"{_icon(sev)} {title}"[:100], "body": body[:600], "buttons": [], "notice": True, "tag": "admin"}
    if panel.startswith("https://"):
        payload["ad_url"], payload["cta"] = panel, "Open admin"
    if st["telegram"] == "1":
        for cid in _split(os.getenv("ADMIN_TELEGRAM_CHAT_IDS")):
            try:
                if W._post_to_bot(dict(payload, wa="999" + cid.lstrip("+"))):
                    via.append("telegram")
            except Exception:
                log.exception("admin telegram alert failed")
        for num in _split(os.getenv("ADMIN_WHATSAPP_NUMBERS")):
            try:
                if W._post_to_bot(dict(payload, wa=num.lstrip("+"))):
                    via.append("whatsapp")
            except Exception:
                log.exception("admin whatsapp alert failed")
    if st["email"] == "1":
        for em in _split(os.getenv("ADMIN_ALERT_EMAILS") or os.getenv("ADMIN_EMAIL")):
            if _send_email(em, f"[Net365] {title}", f"{title}\n\n{body}" + (f"\n\nAdmin: {panel}" if panel else "")):
                via.append("email")
    return sorted(set(via))


def alert_admin(key, severity, title, body, remind_hours=None):
    """Public helper. One alert per incident `key`; repeats only after remind_hours. Never raises. Returns True when sent."""
    try:
        st = settings()
        if st["enabled"] != "1" or SEV.get(severity, 1) < SEV.get(st["min_severity"], 1):
            return False
        gap = float(remind_hours if remind_hours is not None else st["remind_hours"])
        with _lock:
            c = _conn()
            try:
                r = c.execute("SELECT id, last_sent_at FROM admin_alert WHERE key=? AND resolved_at IS NULL ORDER BY id DESC LIMIT 1", (key,)).fetchone()
                if r:
                    last = datetime.strptime(r[1], "%Y-%m-%d %H:%M:%S").replace(tzinfo=timezone.utc)
                    if gap <= 0 or (datetime.now(timezone.utc) - last).total_seconds() < gap * 3600:
                        return False
                via = _deliver(severity, title, body, st)
                if r:
                    c.execute("UPDATE admin_alert SET last_sent_at=?, body=?, sent_via=? WHERE id=?", (_now(), body, ",".join(via), r[0]))
                else:
                    c.execute("INSERT INTO admin_alert (key, severity, title, body, created_at, last_sent_at, sent_via) VALUES (?,?,?,?,?,?,?)",
                              (key, severity, title, body, _now(), _now(), ",".join(via)))
                c.commit()
                return bool(via)
            finally:
                c.close()
    except Exception:
        log.exception("alert_admin failed")
        return False


def resolve_alert(key, title, body):
    """Closes an open incident and sends one 'recovered' message. Does nothing if none is open."""
    try:
        st = settings()
        with _lock:
            c = _conn()
            try:
                r = c.execute("SELECT id FROM admin_alert WHERE key=? AND resolved_at IS NULL ORDER BY id DESC LIMIT 1", (key,)).fetchone()
                if not r:
                    return False
                c.execute("UPDATE admin_alert SET resolved_at=? WHERE id=?", (_now(), r[0]))
                c.commit()
            finally:
                c.close()
        if st["enabled"] == "1":
            _deliver("info", title, body, st)
        return True
    except Exception:
        log.exception("resolve_alert failed")
        return False


# ---------- gateway health ----------
_FAULT_SKIP = ("invalid amount", "not enabled", "not configured", "not been enabled")


def record_attempt(gateway, ok, err=None):
    """Called after every attempt to start a payment. Only genuine gateway faults count as failures."""
    try:
        if not ok and err and any(s in str(err).lower() for s in _FAULT_SKIP):
            return
        c = _conn()
        try:
            c.execute("INSERT INTO gateway_attempt (gateway, ok, err, at) VALUES (?,?,?,?)", (gateway, 1 if ok else 0, (str(err) if err else None) and str(err)[:200], _now()))
            c.execute("DELETE FROM gateway_attempt WHERE at < datetime('now','-7 days')")
            c.commit()
        finally:
            c.close()
        evaluate(gateway)
    except Exception:
        log.exception("record_attempt failed")


def health(gateway, st=None):
    st = st or settings()
    win = _int(st["window_min"], 5, 240, 30)
    c = _conn()
    try:
        rows = c.execute("SELECT ok, err, at FROM gateway_attempt WHERE gateway=? AND at >= datetime('now', ?) ORDER BY id DESC",
                         (gateway, f"-{win} minutes")).fetchall()
    finally:
        c.close()
    ok = sum(1 for r in rows if r[0])
    fail = len(rows) - ok
    streak = 0
    for r in rows:
        if r[0]:
            break
        streak += 1
    last_err = next((r[1] for r in rows if not r[0] and r[1]), "")
    pct = int(round(100 * fail / len(rows))) if rows else 0
    bad = (len(rows) >= _int(st["min_attempts"], 2, 50, 4) and pct >= _int(st["fail_pct"], 20, 100, 60)) or streak >= _int(st["streak"], 2, 20, 3)
    status = "red" if bad else ("amber" if fail and rows and pct >= 30 else ("green" if rows else "idle"))
    last3_ok = len(rows) >= 3 and all(r[0] for r in rows[:3])
    return {"gateway": gateway, "last3_ok": last3_ok, "ok": ok, "fail": fail, "pct": pct, "streak": streak, "last_error": last_err, "status": status,
            "last_at": rows[0][2] if rows else None}


def evaluate(gateway):
    st = settings()
    h = health(gateway, st)
    key = f"gateway:{gateway}"
    if h["status"] == "red":
        alert_admin(key, "critical", f"{gateway.title()} payments look down",
                    f"{h['fail']} of the last {h['ok'] + h['fail']} payment attempts on {gateway.title()} failed in the last {st['window_min']} minutes"
                    f"{' (' + str(h['streak']) + ' in a row)' if h['streak'] > 1 else ''}."
                    f"{' Last error: ' + h['last_error'] if h['last_error'] else ''}\n"
                    "You can switch it OFF in Admin > Payment gateways. Customers will then see the other methods only. Nothing was switched off automatically.")
    elif h["last3_ok"]:
        resolve_alert(key, f"{gateway.title()} is working again", f"Recent {gateway.title()} payment attempts are succeeding again ({h['ok']} ok, {h['fail']} failed in the last {st['window_min']} minutes).")


def _watch_loop():
    while True:
        time.sleep(120)
        try:
            for g in GATEWAYS:
                evaluate(g)
        except Exception:
            log.exception("gateway watch loop failed")


def _wrap(owner, name, gateway):
    fn = getattr(owner, name, None)
    if fn is None or getattr(fn, "_net365_watched", False):
        return

    def wrapper(*a, **k):
        try:
            res = fn(*a, **k)
        except Exception as e:
            record_attempt(gateway, False, f"{type(e).__name__}: {e}")
            raise
        try:
            if isinstance(res, tuple) and len(res) >= 3:
                record_attempt(gateway, res[2] is None and bool(res[0]), res[2])
            elif isinstance(res, dict) and "success" in res:
                record_attempt(gateway, bool(res.get("success")), res.get("error"))
        except Exception:
            pass
        return res
    wrapper._net365_watched = True
    wrapper.__name__ = getattr(fn, "__name__", name)
    setattr(owner, name, wrapper)


def watch_gateways(PaymentProcessor=None):
    """Hooks the existing payment-start functions so each attempt is recorded. Nothing about their behaviour changes."""
    try:
        if PaymentProcessor is not None:
            _wrap(PaymentProcessor, "init_paystack_payment", "paystack")
            _wrap(PaymentProcessor, "init_flutterwave_payment", "flutterwave")
            _wrap(PaymentProcessor, "init_stripe_payment", "stripe")
        for modname, fn, gw in (("net365_opay", "create_cashier", "opay"), ("net365_monnify", "create_checkout", "monnify")):
            try:
                _wrap(__import__(modname), fn, gw)
            except Exception:
                log.warning("could not watch %s", gw)
    except Exception:
        log.exception("watch_gateways failed")


def init_gwwatch(app, db, admin_required, PaymentProcessor=None):
    _d["db"] = db
    _schema()
    watch_gateways(PaymentProcessor)
    threading.Thread(target=_watch_loop, daemon=True, name="gateway-watch").start()

    @app.route("/api/admin/gwwatch", methods=["GET"])
    @admin_required
    def gwwatch_get():
        st = settings()
        c = _conn()
        try:
            recent = [dict(zip(("id", "key", "severity", "title", "body", "created_at", "resolved_at", "sent_via"), r)) for r in c.execute(
                "SELECT id, key, severity, title, body, created_at, resolved_at, sent_via FROM admin_alert ORDER BY id DESC LIMIT 15")]
        finally:
            c.close()
        return jsonify({"success": True, "settings": st, "channels": channels_configured(),
                        "gateways": [health(g, st) for g in GATEWAYS], "recent": recent})

    @app.route("/api/admin/gwwatch/settings", methods=["POST"])
    @admin_required
    def gwwatch_settings():
        d = request.get_json(silent=True) or {}
        clean = {"enabled": "1" if d.get("enabled") else "0", "telegram": "1" if d.get("telegram") else "0", "email": "1" if d.get("email") else "0",
                 "window_min": str(_int(d.get("window_min"), 5, 240, 30)), "min_attempts": str(_int(d.get("min_attempts"), 2, 50, 4)),
                 "fail_pct": str(_int(d.get("fail_pct"), 20, 100, 60)), "streak": str(_int(d.get("streak"), 2, 20, 3)),
                 "remind_hours": str(_int(d.get("remind_hours"), 0, 48, 3)),
                 "min_severity": d.get("min_severity") if d.get("min_severity") in SEV else "warning"}
        c = _conn()
        try:
            for k, v in clean.items():
                c.execute("INSERT INTO alert_setting (k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True})

    @app.route("/api/admin/gwwatch/test", methods=["POST"])
    @admin_required
    def gwwatch_test():
        st = settings()
        via = _deliver("info", "Net365 test alert", "If you can read this, admin alerts reach you. Nothing is wrong.", dict(st, telegram="1", email="1"))
        return jsonify({"success": bool(via), "via": via,
                        "error": None if via else "Nothing was delivered. Check ADMIN_TELEGRAM_CHAT_IDS / ADMIN_ALERT_EMAILS and that the bot can reach the backend."})
