"""
Net365 account tiers.

1) DAILY LIMITS
   * unverified (email and/or phone not both verified): UNVERIFIED_DAILY_NGN per rolling 24 h   (default 20,000)
   * fully verified (email AND phone):                  VERIFIED_DAILY_NGN / VERIFIED_PER_TX_NGN (defaults 5,000,000 / 2,000,000; 0 = no cap)
   * guests keep the caps they already have (LIMIT_PER_TX_NGN / LIMIT_DAILY_NGN, and GUEST_* elsewhere).
   This only changes the AMOUNT limits. The "add and verify your mobile number before paying" gate is unchanged.

2) FIRST-100 / FIRST-1000 VIP WELCOME
   When a NEW account becomes fully verified (email + phone) it gets the next VIP rank. Ranks 1-100 get the First-100 email,
   101-1000 the First-1000 email, later ones nothing. Only accounts created after VIP_FROM (default: the first start-up
   of this module) are ranked, so nobody who already exists is emailed by surprise.
"""
import logging
import os
import threading
import time
from datetime import datetime, timezone

from flask import jsonify, request

logger = logging.getLogger("net365.tiers")
_db = None
_send_email = None


def _iso():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _env_f(name, default):
    try:
        return float(os.getenv(name, default))
    except (TypeError, ValueError):
        return float(default)


def _v(row, key, idx=0, default=None):
    if row is None:
        return default
    try:
        return row[key]
    except Exception:
        try:
            return row[idx]
        except Exception:
            return default


# ------------------------------------------------------------------ verification state
def is_guest(uid):
    try:
        from net365_whatsapp import is_guest_user
        return bool(is_guest_user(uid))
    except Exception:
        return False


def fully_verified(uid):
    """email verified AND a verified phone (master table user_phones, falling back to users.phone_verified)."""
    c = _db.get_db_connection()
    try:
        u = c.execute("SELECT email_verified, phone, phone_verified FROM users WHERE id = ?", (uid,)).fetchone()
        if u is None or not int(_v(u, "email_verified", 0, 0) or 0):
            return False
        try:
            p = c.execute("SELECT verified FROM user_phones WHERE user_id = ?", (uid,)).fetchone()
            if p is not None:
                return bool(_v(p, "verified", 0, 0))
        except Exception:
            pass
        return bool(int(_v(u, "phone_verified", 2, 0) or 0)) and bool(str(_v(u, "phone", 1, "") or "").strip())
    finally:
        try:
            c.close()
        except Exception:
            pass


def caps_for(uid, base_per_tx, base_daily):
    """-> (per_tx_cap, daily_cap, tier). 0 means 'no cap'."""
    if is_guest(uid):
        return base_per_tx, base_daily, "guest"
    if fully_verified(uid):
        return _env_f("VERIFIED_PER_TX_NGN", 2000000), _env_f("VERIFIED_DAILY_NGN", 5000000), "verified"
    d = _env_f("UNVERIFIED_DAILY_NGN", 20000)
    per = min(base_per_tx, d) if base_per_tx > 0 else d
    return per, d, "unverified"


def limit_message(tier, kind, cap, left=None):
    if kind == "per_tx":
        if tier == "unverified":
            return (f"Accounts with an unverified email or phone can pay up to ₦{cap:,.0f} per transaction. "
                    "Verify both your email and phone number in your profile to remove this limit.")
        return f"The maximum per transaction is ₦{cap:,.0f}."
    if tier == "unverified":
        return (f"Daily limit reached. Accounts with an unverified email or phone can spend up to ₦{cap:,.0f} per 24 hours "
                f"(₦{(left or 0):,.0f} left). Verify both your email and phone number to remove this limit.")
    return f"Daily limit reached. You can spend up to ₦{cap:,.0f} per 24 hours (₦{(left or 0):,.0f} left)."


# ------------------------------------------------------------------ VIP
FIRST100_SUBJECT = "Welcome to Net365 - you are one of our first 100 VIP pioneers"
FIRST100 = """Dear {name},

Welcome to Net365!

You are one of our First 100 VIP Users, a small group of pioneers helping us redefine how people access, manage and pay for everyday digital services.

As a pioneer VIP member you have:
- Lifetime VIP Status: your recognition stays with your account as part of our founding community.
- Priority Access: be among the first to try new products, features and services.
- Exclusive Privileges: promotions and rewards reserved for our earliest users.
- A Voice in Our Growth: your feedback and ideas help shape Net365.
{credit}
Great platforms are not built for people alone. They are built with people. You are now part of that story.

Thank you for trusting us this early. You are not just an early user. You are one of our pioneers.

Warm regards,
The Net365 Team
Simplifying access to everyday digital services, globally."""

FIRST1000_SUBJECT = "Welcome to Net365 - you are one of our first 1,000 VIP users"
FIRST1000 = """Dear {name},

Congratulations, and welcome to Net365!

You are one of our First 1,000 VIP Users, an exclusive community of early adopters who are helping us connect people, businesses and everyday digital services across the world.

As an Early Access VIP you have:
- Lifetime VIP Recognition: your status stays with your membership.
- Early Access Privileges: priority access to selected new features, services and launches.
- Exclusive Rewards & Offers: incentives reserved for our early community.
- Priority Engagement: your feedback helps shape what Net365 becomes.
{credit}
Whether you joined as an individual, entrepreneur, SME or corporate organisation, we are glad you are here at the very beginning.

Welcome to Net365 Early Access VIP. The journey starts with you.

Warm regards,
The Net365 Team
Simplifying access to everyday digital services, globally."""


def _credit_line():
    t = os.getenv("VIP_CREDIT_TEXT", "").strip()      # only mention a welcome credit when you really grant one
    return f"- Net365 Welcome Credits: {t}\n" if t else ""


def render(tier, name):
    tpl, sub = (FIRST100, FIRST100_SUBJECT) if tier == "first100" else (FIRST1000, FIRST1000_SUBJECT)
    return sub, tpl.format(name=name or "there", credit=_credit_line())


def _ensure():
    c = _db.get_db_connection()
    c.execute("""CREATE TABLE IF NOT EXISTS vip_members (
        user_id INTEGER PRIMARY KEY, vip_rank INTEGER NOT NULL, tier TEXT NOT NULL,
        assigned_at TEXT NOT NULL, email_sent_at TEXT, email_attempts INTEGER NOT NULL DEFAULT 0)""")
    c.execute("CREATE TABLE IF NOT EXISTS vip_meta (k TEXT PRIMARY KEY, v TEXT)")
    if not c.execute("SELECT 1 FROM vip_meta WHERE k='start_at'").fetchone():
        c.execute("INSERT INTO vip_meta (k, v) VALUES ('start_at', ?)", (os.getenv("VIP_FROM") or _iso().replace("T", " ").replace("+00:00", ""),))
    c.commit()


def _start_at():
    c = _db.get_db_connection()
    r = c.execute("SELECT v FROM vip_meta WHERE k='start_at'").fetchone()
    return str(_v(r, "v", 0, "") or "")


def _tier_for(rank):
    return "first100" if rank <= 100 else ("first1000" if rank <= 1000 else "none")


def sweep(limit=50):
    """Rank newly fully-verified accounts and send their welcome email. Safe to run any time, any number of times."""
    done = 0
    c = _db.get_db_connection()
    # 1) new fully verified accounts, in the order they completed verification
    rows = c.execute(
        "SELECT u.id AS id, u.email AS email, u.full_name AS full_name, "
        "       MAX(COALESCE(u.verified_at, u.created_at), COALESCE(p.verified_at, u.created_at)) AS done_at "
        "FROM users u JOIN user_phones p ON p.user_id = u.id AND p.verified = 1 "
        "WHERE COALESCE(u.email_verified,0) = 1 AND u.created_at >= ? "
        "AND NOT EXISTS (SELECT 1 FROM vip_members v WHERE v.user_id = u.id) "
        "ORDER BY done_at ASC, u.id ASC LIMIT ?", (_start_at(), limit)).fetchall()
    for r in rows:
        uid = int(_v(r, "id", 0))
        if is_guest(uid):
            continue
        nxt = int(_v(c.execute("SELECT COALESCE(MAX(vip_rank),0) + 1 AS n FROM vip_members").fetchone(), "n", 0, 1))
        try:
            c.execute("INSERT INTO vip_members (user_id, vip_rank, tier, assigned_at) VALUES (?,?,?,?)", (uid, nxt, _tier_for(nxt), _iso()))
            c.commit()
        except Exception:
            try:
                c.rollback()
            except Exception:
                pass
            continue
        done += 1
    # 2) send / retry emails
    pend = c.execute("SELECT v.user_id AS uid, v.tier AS tier, u.email AS email, u.full_name AS full_name FROM vip_members v "
                     "JOIN users u ON u.id = v.user_id WHERE v.tier IN ('first100','first1000') AND v.email_sent_at IS NULL "
                     "AND v.email_attempts < 5 LIMIT ?", (limit,)).fetchall()
    for r in pend:
        uid, tier, email, name = _v(r, "uid", 0), _v(r, "tier", 1), _v(r, "email", 2, ""), str(_v(r, "full_name", 3, "") or "")
        c.execute("UPDATE vip_members SET email_attempts = email_attempts + 1 WHERE user_id = ?", (uid,))
        c.commit()
        if not email or not _send_email:
            continue
        sub, body = render(tier, (name.split() or [""])[0].title())
        try:
            ok = _send_email(email, sub, body)
        except Exception:
            logger.warning("VIP email failed for user %s", uid, exc_info=True)
            ok = False
        if ok:
            c.execute("UPDATE vip_members SET email_sent_at = ? WHERE user_id = ?", (_iso(), uid))
            c.commit()
    return done


def _loop(every):
    while True:
        time.sleep(every)
        try:
            sweep()
        except Exception:
            logger.warning("VIP sweep failed", exc_info=True)


def init_tiers(app, db, admin_required, send_email):
    global _db, _send_email
    _db, _send_email = db, send_email
    _ensure()
    if os.getenv("VIP_ENABLED", "on").strip().lower() not in ("off", "0", "false"):
        t = threading.Thread(target=_loop, args=(max(30, int(_env_f("VIP_SWEEP_SECONDS", 60))),), daemon=True, name="vip-sweep")
        t.start()

    @app.get("/api/admin/vip")
    @admin_required
    def admin_vip_list():
        c = _db.get_db_connection()
        rows = c.execute("SELECT v.user_id AS uid, v.vip_rank AS r, v.tier AS t, v.assigned_at AS a, v.email_sent_at AS s, v.email_attempts AS n, "
                         "u.email AS email, u.full_name AS name FROM vip_members v JOIN users u ON u.id = v.user_id "
                         "ORDER BY v.vip_rank ASC LIMIT 1200").fetchall()
        out = [{"user_id": _v(r, "uid", 0), "rank": _v(r, "r", 1), "tier": _v(r, "t", 2), "assigned_at": _v(r, "a", 3),
                "email_sent_at": _v(r, "s", 4), "attempts": _v(r, "n", 5), "email": _v(r, "email", 6), "name": _v(r, "name", 7)} for r in rows]
        return jsonify(success=True, start_at=_start_at(), count=len(out), members=out,
                       limits={"unverified_daily": _env_f("UNVERIFIED_DAILY_NGN", 20000), "verified_daily": _env_f("VERIFIED_DAILY_NGN", 5000000),
                               "verified_per_tx": _env_f("VERIFIED_PER_TX_NGN", 2000000)})

    @app.get("/api/admin/vip/preview")
    @admin_required
    def admin_vip_preview():
        sub, body = render("first100" if request.args.get("tier") == "first100" else "first1000", request.args.get("name") or "Chijioke")
        return jsonify(success=True, subject=sub, body=body)

    @app.post("/api/admin/vip/sweep")
    @admin_required
    def admin_vip_sweep():
        return jsonify(success=True, ranked=sweep())

    @app.post("/api/admin/vip/<int:uid>/resend")
    @admin_required
    def admin_vip_resend(uid):
        c = _db.get_db_connection()
        c.execute("UPDATE vip_members SET email_sent_at = NULL, email_attempts = 0 WHERE user_id = ?", (uid,))
        c.commit()
        sweep()
        return jsonify(success=True)

    logger.info("Tiers ready: unverified %s/day, verified %s/day; VIP welcome active from %s", _env_f("UNVERIFIED_DAILY_NGN", 20000),
                _env_f("VERIFIED_DAILY_NGN", 5000000), _start_at())
    return True
