"""Warns the admin by email when Reloadly stops accepting the Client ID and Secret.

OFF unless RELOADLY_WATCH_ENABLED=true.
  * Every few minutes it does a FRESH Reloadly login. A login token issued earlier can go on working
    for a while and hide a key change, so the cached token is deliberately not used.
  * Refused: email the admin, repeat while it lasts, and email again when it recovers.
  * New keys saved in .env are picked up without a restart, but only if the current pair is refused
    and Reloadly accepts the new one.
With RELOADLY_PAUSE_ENABLED=true it also stops new checkouts that only Reloadly can deliver, before money is taken,
for as long as the login is failing. Orders with a working backup supplier carry on.
The secret is never logged or emailed.
"""
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone

import requests
from flask import jsonify, request

log = logging.getLogger("net365.keywatch")


def _num(name, default):
    try:
        return max(1, int(os.getenv(name, default)))
    except (TypeError, ValueError):
        return default


def _now(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%d %H:%M:%S")


def login(creds, client_id, client_secret):
    """'ok', 'refused' (the keys are wrong) or 'unreachable' (Reloadly or the network is down)."""
    try:
        r = requests.post(creds.auth_url, timeout=30, json={
            "client_id": client_id, "client_secret": client_secret,
            "grant_type": "client_credentials", "audience": creds.audience})
    except requests.RequestException:
        return "unreachable"
    if r.status_code == 200:
        return "ok"
    return "refused" if r.status_code in (400, 401, 403) else "unreachable"


def saved_keys(env_file):
    try:
        from dotenv import dotenv_values
        v = dotenv_values(env_file)
    except Exception:
        return None
    cid, secret = (v.get("RELOADLY_CLIENT_ID") or "").strip(), (v.get("RELOADLY_CLIENT_SECRET") or "").strip()
    return (cid, secret) if cid and secret else None


PAUSED = "This service is temporarily unavailable. You have not been charged. Please try again later."
CHECKOUTS = ("/api/payment/init", "/api/public/payment/init", "/api/public/topup/init",
             "/api/utilities/pay", "/api/wallet/utility", "/api/bulk/recharge/init")


def backup_ready(service, data):
    """True when the app can deliver this Nigerian order without Reloadly (the same switches app.py uses)."""
    try:
        import net365_providers as providers
        if not providers.enabled():
            return False
        if service == "airtime":
            import net365_routing as routing
            return "vtpass" in routing.order("airtime")
        name = data.get("biller_name") or data.get("billerName") or ""
        return bool(providers.disco_for(name) and providers.active_supplier("electricity"))
    except Exception:
        return False


def needs_reloadly(path, data):
    """Would this checkout fail while Reloadly is refusing us?"""
    path = path.rstrip("/")
    if path not in CHECKOUTS:
        return False
    if path == "/api/bulk/recharge/init":          # bulk orders have no backup supplier
        return True
    if path in ("/api/utilities/pay", "/api/wallet/utility"):
        kind = "utility"
    else:
        kind = str(data.get("type") or "topup").lower()
    if kind == "giftcard":
        return True
    if kind == "topup":
        if str(data.get("country_code") or "NG").upper() != "NG":
            return True
        return not backup_ready("airtime", data)
    if kind == "utility":
        # wallet-paid bills go straight to Reloadly in app.py, with no backup supplier
        if path == "/api/wallet/utility" or str(data.get("provider") or "").lower() == "wallet":
            return True
        return not backup_ready("electricity", data)
    return False        # data, TV plans, exam pins, wallet funding and the rest do not use Reloadly


class KeyWatch:
    def __init__(self, web, db, send_email, env_file=".env"):
        self.web, self.db, self.send_email, self.env_file = web, db, send_email, env_file
        self.fails = {"refused": 0, "unreachable": 0}
        self._sql("CREATE TABLE IF NOT EXISTS reloadly_watch (id INTEGER PRIMARY KEY, state TEXT NOT NULL, "
                  "since TEXT, mailed_at TEXT, checked_at TEXT)")
        self._sql("INSERT OR IGNORE INTO reloadly_watch (id,state,since) VALUES (1,'ok',?)", (_now(),))

    def _sql(self, sql, args=()):
        c = self.db.get_db_connection()
        try:
            cur = c.execute(sql, args)
            rows = [dict(r) for r in cur.fetchall()] if cur.description else cur.rowcount
            c.commit()
            return rows
        finally:
            c.close()

    def status(self):
        return self._sql("SELECT state,since,mailed_at,checked_at FROM reloadly_watch WHERE id=1")[0]

    def admin_email(self):
        return (os.getenv("ADMIN_ALERT_EMAIL") or os.getenv("ADMIN_EMAIL") or "").strip()

    def pausing(self):
        return os.getenv("RELOADLY_PAUSE_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")

    def impact(self):
        if self.pausing():
            return ("Checkouts that only Reloadly can deliver are PAUSED before payment (international top-ups, gift cards, "
                    "bulk recharge, and other orders with no backup).")
        return ("International top-ups, gift cards, bulk recharge and any order with no backup supplier are likely to fail "
                "after payment until this is fixed.")

    def mail(self, subject, text):
        to = self.admin_email()
        if not to:
            log.error("Reloadly watch: set ADMIN_ALERT_EMAIL in .env, or nobody can be warned")
            return False
        try:
            return bool(self.send_email(to, subject, text, wait_seconds=20))
        except Exception:
            log.exception("Reloadly watch: could not send email")
            return False

    def use(self, client_id, client_secret):
        """Swap the keys inside the running app and drop the old login tokens."""
        self.web.credentials.client_id, self.web.credentials.client_secret = client_id, client_secret
        os.environ["RELOADLY_CLIENT_ID"], os.environ["RELOADLY_CLIENT_SECRET"] = client_id, client_secret
        platform = self.web.platform
        platform.api.token = platform.api.token_expiry = None
        if platform.utilities_api:
            platform.utilities_api.utilities_token = platform.utilities_api.utilities_token_expiry = None

    def check(self):
        creds = self.web.credentials
        result = login(creds, creds.client_id, creds.client_secret)
        if result == "refused":
            new = saved_keys(self.env_file)
            if new and new != (creds.client_id, creds.client_secret) and login(creds, *new) == "ok":
                self.use(*new)
                log.warning("Reloadly watch: new keys from .env accepted and now in use")
                result = "ok"
        for kind in self.fails:
            self.fails[kind] = self.fails[kind] + 1 if result == kind else 0
        self._sql("UPDATE reloadly_watch SET checked_at=? WHERE id=1", (_now(),))
        # one refusal or one timeout can be a blip
        if result == "ok":
            self.recovered()
        elif result == "refused" and self.fails["refused"] >= 2:
            self.alarm("refused")
        elif result == "unreachable" and self.fails["unreachable"] >= 3:
            self.alarm("unreachable")
        return result

    def alarm(self, state):
        repeat = _num("RELOADLY_ALERT_REPEAT_MINUTES", 60)
        old = self.status()
        self._sql("UPDATE reloadly_watch SET state=?, since=CASE WHEN state='ok' THEN ? ELSE since END, "
                  "mailed_at=CASE WHEN state=? THEN mailed_at ELSE NULL END WHERE id=1", (state, _now(), state))
        # claim the email first, so that several server processes do not all send it
        if not self._sql("UPDATE reloadly_watch SET mailed_at=? WHERE id=1 AND (mailed_at IS NULL OR mailed_at<?)",
                         (_now(), _now(minutes=-repeat))):
            return
        since = self.status()["since"]
        mode = os.getenv("RELOADLY_ENVIRONMENT", "sandbox")
        if state == "refused":
            subject = "ACTION NEEDED: Reloadly is refusing your Client ID and Secret"
            text = (f"Reloadly ({mode}) is refusing Net365's Client ID and Secret since {since} UTC.\n"
                    f"{self.impact()}\n\n"
                    "1. Reloadly dashboard > API settings: copy the current Client ID and Secret.\n"
                    "2. Put them in the server's .env file (or your host's environment variables).\n"
                    "3. With .env, Net365 picks them up within a few minutes. With host variables, restart.\n"
                    "4. Check orders that were paid while this was happening.\n"
                    "You will get another email when Reloadly accepts the keys again.")
        else:
            subject = "WARNING: Net365 cannot reach Reloadly"
            text = (f"Net365 has not been able to log in to Reloadly ({mode}) since about {since} UTC.\n{self.impact()}\n"
                    "This looks like a Reloadly or network outage, not a change of keys. Do not replace your keys yet.")
        if not self.mail(subject, text):
            self._sql("UPDATE reloadly_watch SET mailed_at=? WHERE id=1", (old["mailed_at"] if old["state"] == state else None,))

    def recovered(self):
        old = self.status()
        if old["state"] == "ok":
            return
        if self._sql("UPDATE reloadly_watch SET state='ok', since=?, mailed_at=NULL WHERE id=1 AND state!='ok'", (_now(),)):
            self.mail("Resolved: Reloadly is accepting Net365 again",
                      f"Reloadly login works again. The problem began {old['since']} UTC.\n"
                      "Please check orders paid during that time.")

    def run(self):
        while True:
            try:
                result = self.check()
            except Exception:
                log.exception("Reloadly watch")
                result = "ok"
            # look again sooner while something is wrong
            time.sleep(60 if result != "ok" else 60 * _num("RELOADLY_WATCH_MINUTES", 5))


def init_keywatch(web, db, send_email, admin_required):
    if os.getenv("RELOADLY_WATCH_ENABLED", "").strip().lower() not in ("1", "true", "yes", "on"):
        return None
    watch = KeyWatch(web, db, send_email)

    def status():
        return jsonify({"success": True, "admin_email_set": bool(watch.admin_email()), "pause_enabled": watch.pausing(), **watch.status()})

    def test():
        sent = watch.mail("Test: Net365 Reloadly alarm", "This is a test. If you can read it, the Reloadly alarm can reach you.")
        return jsonify({"success": sent})

    def hold():
        if request.method != "POST" or not watch.pausing():
            return None
        try:
            if watch.status()["state"] == "ok":
                return None
            if needs_reloadly(request.path, request.get_json(silent=True) or {}):
                log.warning("Reloadly watch: paused a checkout on %s", request.path)
                return jsonify({"success": False, "code": "SERVICE_PAUSED", "error": PAUSED, "message": PAUSED}), 503
        except Exception:
            log.exception("Reloadly watch: pause check failed, checkout allowed")
        return None

    web.app.before_request(hold)
    web.app.add_url_rule("/api/admin/reloadly-watch", "keywatch_status", admin_required(status))
    web.app.add_url_rule("/api/admin/reloadly-watch/test", "keywatch_test", admin_required(test), methods=["POST"])
    threading.Thread(target=watch.run, daemon=True, name="reloadly-watch").start()
    print("Reloadly key watch is on" + ("" if watch.admin_email() else " - but ADMIN_ALERT_EMAIL is not set!"))
    return watch
