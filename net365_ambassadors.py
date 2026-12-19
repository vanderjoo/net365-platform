"""
Net365 Ambassadors (TalentOS phase 1): influencers, affiliates, SME agents and campus ambassadors who bring customers.

What it does
  * Application (mobile sheet / API) -> admin approval -> referral code + tier + 30-day probation.
  * Tiers with targets and per-customer rates. Pay is ALWAYS capped at a share of the net contribution the
    ambassador's customers generated (default 35%), so a month can never lose money.
  * Reviews (manual button, or automatic if switched on): nudge, caution, improvement plan, promotion proposal,
    pause proposal. Anything that ends or pauses an ambassador is a PROPOSAL the admin approves.
  * Scorecard + coaching tips for the ambassador, unit-economics view for the admin.
  * Never touches the person's own Net365 customer account or wallet: only ambassador status/earnings.

Counts only real activity: a referred customer is ACTIVE only with a delivered, paid order (not wallet funding),
so fake registrations earn nothing.

Switched OFF by default (Settings -> "Programme enabled").  Needs the usual tables: users(id, referred_by, created_at),
transactions(reference, user_id, tx_type, amount, currency, status, payload, created_at).
"""
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta

from flask import g, jsonify, request, Response

logger = logging.getLogger(__name__)

NOT_ORDERS = ("wallet_funding", "reward", "referral", "transfer", "withdrawal", "payout", "crowdfund")
TYPES = [("influencer", "Influencer"), ("affiliate", "Affiliate / referrer"), ("sme_agent", "SME agent"), ("campus", "Campus ambassador")]
CATS = [("airtime", "Airtime"), ("data", "Data"), ("cable", "Cable TV"), ("electricity", "Electricity"), ("pins", "Exam pins"), ("other", "Other")]

DEFAULTS = {
    "enabled": "0", "auto_review": "0", "auto_promote": "0",
    "period_days": "30", "probation_days": "30", "scorecard_days": "7",
    "cap_pct": "35", "first_purchase_bounty": "50", "sme_min_gmv": "30000", "min_order": "500",
    "nudge_below": "0.8", "caution_below": "0.6", "improve_after_cautions": "2", "pause_after_cautions": "3",
    "promote_attain": "1.0", "promote_streak": "2", "min_retention": "0.5",
    "flag_min_signups": "20", "flag_min_activation": "0.05",
    "margin_airtime": "1.0", "margin_data": "1.5", "margin_cable": "0.8", "margin_electricity": "0.6", "margin_pins": "1.0", "margin_other": "0.5",
    "terms": ("I join as an independent ambassador, not an employee. I will promote Net365 honestly, will not create fake or duplicate accounts, "
              "and understand I earn only from genuine customer purchases. Net365 may pause my ambassador status for poor performance or misuse; "
              "this never affects my own customer account."),
}
# name, order, target active customers / month, target SME customers, rate per active customer, rate per SME customer
DEFAULT_TIERS = [("Bronze", 1, 20, 0, 25, 150), ("Silver", 2, 75, 2, 30, 180), ("Gold", 3, 250, 8, 35, 200), ("Platinum", 4, 750, 25, 38, 220), ("Diamond", 5, 2500, 80, 40, 240)]


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _f(x, d=0.0):
    try:
        return float(x)
    except (TypeError, ValueError):
        return d


def _category(tx_type, p):
    blob = " ".join(str(p.get(k) or "") for k in ("product", "service", "biller_name", "network", "variation_code", "plan", "category")).lower()
    t = str(tx_type or "").lower()
    if re.search(r"waec|jamb|neco|nabteb|utme|result.?checker|exam", blob) or t in ("education", "pins"):
        return "pins"
    if re.search(r"dstv|gotv|startimes|showmax|\btv\b|cable", blob) or t in ("tv", "cable"):
        return "cable"
    if re.search(r"electric|disco|ikeja|eko|ibadan|abuja|kano|enugu|phed|aedc|ikedc|ekedc|kaedco|jos|yola|prepaid meter|postpaid meter", blob) or t == "electricity":
        return "electricity"
    if re.search(r"data|bundle|gb\b|mb\b", blob) or t == "data":
        return "data"
    if t in ("topup", "airtime", "bulk_recharge") or "airtime" in blob:
        return "airtime"
    return "other"


def init_ambassadors(app, db, admin_required, login_required, decrypt_payload=None, notify=None):
    """notify(user_id, title, message) -> optional in-app notification."""

    def conn():
        c = db.get_db_connection()
        try:
            c.row_factory = __import__("sqlite3").Row
            c.execute("PRAGMA busy_timeout=8000")
        except Exception:
            pass
        return c

    def _setup():
        c = conn()
        try:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS amb_settings (k TEXT PRIMARY KEY, v TEXT);
            CREATE TABLE IF NOT EXISTS amb_tiers (name TEXT PRIMARY KEY, ord INTEGER, target_active INTEGER DEFAULT 0, target_sme INTEGER DEFAULT 0,
                rate_active REAL DEFAULT 0, rate_sme REAL DEFAULT 0);
            CREATE TABLE IF NOT EXISTS ambassadors (
                user_id TEXT PRIMARY KEY, type TEXT, status TEXT DEFAULT 'applied', tier TEXT, handle TEXT, platform TEXT, followers INTEGER DEFAULT 0,
                city TEXT, phone TEXT, about TEXT, applied_at TEXT, approved_at TEXT, probation_until TEXT, warnings INTEGER DEFAULT 0,
                last_review_at TEXT, last_scorecard_at TEXT, note TEXT, updated_at TEXT);
            CREATE TABLE IF NOT EXISTS amb_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, kind TEXT, message TEXT, by TEXT, created_at TEXT);
            CREATE INDEX IF NOT EXISTS ix_amb_log_u ON amb_log(user_id, id);
            CREATE TABLE IF NOT EXISTS amb_actions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, action TEXT, detail TEXT, reason TEXT,
                status TEXT DEFAULT 'pending', created_at TEXT, decided_at TEXT, decided_by TEXT);
            CREATE TABLE IF NOT EXISTS amb_snapshots (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, period_end TEXT, signups INTEGER, active INTEGER,
                new_active INTEGER, sme INTEGER, gmv REAL, net REAL, attain REAL, retention REAL, tier TEXT, created_at TEXT);
            CREATE INDEX IF NOT EXISTS ix_amb_snap_u ON amb_snapshots(user_id, id);
            CREATE TABLE IF NOT EXISTS amb_earnings (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT, period_end TEXT, raw REAL, capped REAL, net REAL,
                status TEXT DEFAULT 'accrued', created_at TEXT);
            CREATE TABLE IF NOT EXISTS amb_meta (k TEXT PRIMARY KEY, v TEXT);
            """)
            for k, v in DEFAULTS.items():
                c.execute("INSERT OR IGNORE INTO amb_settings(k, v) VALUES(?,?)", (k, v))
            if c.execute("SELECT COUNT(*) FROM amb_tiers").fetchone()[0] == 0:
                c.executemany("INSERT INTO amb_tiers(name, ord, target_active, target_sme, rate_active, rate_sme) VALUES(?,?,?,?,?,?)", DEFAULT_TIERS)
            c.commit()
        except Exception as e:
            logger.error(f"Ambassadors setup failed: {e}", exc_info=True)
        finally:
            try:
                c.close()
            except Exception:
                pass

    _setup()

    # ---------------- helpers ----------------
    def S(c, k):
        r = c.execute("SELECT v FROM amb_settings WHERE k=?", (k,)).fetchone()
        return r[0] if r and r[0] is not None else DEFAULTS.get(k, "")

    def SF(c, k):
        return _f(S(c, k), _f(DEFAULTS.get(k)))

    def settings_all(c):
        out = {k: S(c, k) for k in DEFAULTS}
        return out

    def tiers(c):
        return [dict(zip(("name", "ord", "target_active", "target_sme", "rate_active", "rate_sme"), r)) for r in
                c.execute("SELECT name, ord, target_active, target_sme, rate_active, rate_sme FROM amb_tiers ORDER BY ord").fetchall()]

    def tier_of(c, name):
        for t in tiers(c):
            if t["name"] == name:
                return t
        ts = tiers(c)
        return ts[0] if ts else {"name": "Bronze", "ord": 1, "target_active": 20, "target_sme": 0, "rate_active": 25, "rate_sme": 150}

    def note_user(uid, title, msg):
        if notify:
            try:
                notify(uid, title, msg)
            except Exception:
                pass

    def log(c, uid, kind, msg, by="system"):
        c.execute("INSERT INTO amb_log(user_id, kind, message, by, created_at) VALUES(?,?,?,?,?)", (str(uid), kind, msg[:500], by, _now()))

    def base_url():
        for k in ("INVITE_BASE_URL", "FRONTEND_URL"):
            v = (os.getenv(k) or "").strip().rstrip("/")
            if v.startswith("http"):
                return v
        try:
            return request.host_url.rstrip("/")
        except Exception:
            return ""

    def ref_code(uid):
        try:
            code = db.get_referral_code_by_user_id(uid)
            if not code:
                code = db.create_referral_code(uid)
            return code
        except Exception:
            return None

    def users_cols(c):
        try:
            return {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
        except Exception:
            return set()

    def _payload(raw):
        try:
            if raw and decrypt_payload:
                return decrypt_payload(raw) or {}
            if raw:
                return json.loads(raw)
        except Exception:
            pass
        return {}

    def order_rows(c, where, args, since):
        """Delivered, paid orders (not wallet funding etc.)."""
        ph = ",".join("?" * len(NOT_ORDERS))
        return c.execute(
            "SELECT t.reference, t.tx_type, t.amount, t.payload, CAST(t.user_id AS TEXT) AS uid, t.created_at FROM transactions t "
            "JOIN users u ON CAST(u.id AS TEXT) = CAST(t.user_id AS TEXT) "
            f"WHERE {where} AND LOWER(t.status) IN ('fulfilled','completed') AND LOWER(COALESCE(t.tx_type,'')) NOT IN ({ph}) "
            "AND UPPER(COALESCE(t.currency,'NGN'))='NGN' AND t.created_at >= ? ORDER BY t.created_at",
            (*args, *NOT_ORDERS, since)).fetchall()

    def tx_money(r, margins):
        p = _payload(r["payload"])
        base = _f(p.get("service_amount")) or max(0.0, _f(r["amount"]) - _f(p.get("fee_amount")))
        cat = _category(r["tx_type"], p)
        net = base * margins.get(cat, 0.5) / 100.0 + _f(p.get("fee_amount"))
        return base, cat, net

    def margins(c):
        return {k: SF(c, "margin_" + k) for k, _ in CATS}

    def metrics(c, uid, days=None, end=None):
        """Live numbers for one ambassador over the last `days` days (default period)."""
        uid = str(uid)
        days = int(days or SF(c, "period_days") or 30)
        cols = users_cols(c)
        out = {"signups": 0, "active": 0, "new_active": 0, "sme": 0, "gmv": 0.0, "net": 0.0, "orders": 0, "retention": None,
               "by_cat": {}, "visitors_note": None, "tracking": "referred_by" in cols, "days": days}
        if "referred_by" not in cols:
            return out
        since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
        prev_since = (datetime.utcnow() - timedelta(days=days * 2)).strftime("%Y-%m-%d %H:%M:%S")
        if "created_at" in cols:
            out["signups"] = c.execute("SELECT COUNT(*) FROM users WHERE CAST(referred_by AS TEXT)=? AND created_at >= ?", (uid, since)).fetchone()[0]
        out["total_referred"] = c.execute("SELECT COUNT(*) FROM users WHERE CAST(referred_by AS TEXT)=?", (uid,)).fetchone()[0]
        mg = margins(c)
        min_order = SF(c, "min_order")
        rows = order_rows(c, "CAST(u.referred_by AS TEXT)=?", (uid,), prev_since)
        cur, prev = {}, set()
        for r in rows:
            base, cat, net = tx_money(r, mg)
            if base < min_order:
                continue
            if r["created_at"] >= since:
                d = cur.setdefault(r["uid"], {"gmv": 0.0})
                d["gmv"] += base
                out["gmv"] += base
                out["net"] += net
                out["orders"] += 1
                bc = out["by_cat"].setdefault(cat, {"orders": 0, "gmv": 0.0, "net": 0.0})
                bc["orders"] += 1
                bc["gmv"] += base
                bc["net"] += net
            else:
                prev.add(r["uid"])
        out["active"] = len(cur)
        if prev:
            out["retention"] = round(len(prev & set(cur)) / len(prev), 3)
        # first order ever inside the period = a new activation
        if cur:
            ph = ",".join("?" * len(cur))
            firsts = c.execute(f"SELECT CAST(user_id AS TEXT), MIN(created_at) FROM transactions WHERE CAST(user_id AS TEXT) IN ({ph}) "
                               "AND LOWER(status) IN ('fulfilled','completed') GROUP BY CAST(user_id AS TEXT)", tuple(cur)).fetchall()
            out["new_active"] = sum(1 for f in firsts if f[1] and f[1] >= since)
            sme_min = SF(c, "sme_min_gmv")
            owners = set()
            try:
                owners = {str(r[0]) for r in c.execute(f"SELECT owner_id FROM places WHERE status='approved' AND CAST(owner_id AS TEXT) IN ({ph})", tuple(cur)).fetchall()}
            except Exception:
                pass
            out["sme"] = sum(1 for u, d in cur.items() if d["gmv"] >= sme_min or u in owners)
        out["gmv"] = round(out["gmv"], 2)
        out["net"] = round(out["net"], 2)
        return out

    def pay(c, m, tier):
        raw = m["active"] * tier["rate_active"] + m["sme"] * tier["rate_sme"] + m["new_active"] * SF(c, "first_purchase_bounty")
        cap = SF(c, "cap_pct") / 100.0 * m["net"]
        return {"raw": round(raw, 2), "cap": round(cap, 2), "pay": round(min(raw, cap), 2), "capped": raw > cap}

    def attain(m, tier):
        return round(m["active"] / tier["target_active"], 3) if tier["target_active"] else 1.0

    def flags(c, m):
        out = []
        if m["signups"] >= SF(c, "flag_min_signups") and (m["new_active"] / max(1, m["signups"])) < SF(c, "flag_min_activation"):
            out.append("Many sign-ups but almost none bought anything. Check for fake or duplicate accounts.")
        return out

    def tips(c, m, tier, amb):
        t = []
        if not m["tracking"]:
            return ["Referral tracking is not available yet."]
        if m["signups"] == 0:
            t.append("No new sign-ups in this period. Share your link where people already trust you, in a WhatsApp status, a Telegram channel or a short video showing a real airtime purchase.")
        elif m["new_active"] / max(1, m["signups"]) < 0.3:
            t.append("People sign up but do not buy. Tell them to make a first small purchase straight away, for example ₦500 airtime, and show how quick it is.")
        if m["sme"] < tier["target_sme"]:
            t.append("Talk to shops and small businesses. One business customer spends several times more than an ordinary user. Show them electricity, data and the Around me listing.")
        cats = m["by_cat"]
        if m["active"] and set(cats) <= {"airtime"}:
            t.append("Your customers only buy airtime. Promote data, electricity and cable TV: more products means more repeat visits.")
        if m["retention"] is not None and m["retention"] < 0.5:
            t.append("Many of last period's buyers did not come back. Remind them about saved numbers and scheduled top-ups.")
        if m["active"] and m["active"] < tier["target_active"]:
            t.append("You need %d more active customers to hit this period's target." % (tier["target_active"] - m["active"]))
        if not t:
            t.append("Great work. Keep your posting rhythm and ask happy customers to share your link.")
        return t

    def snapshot(c, uid, m, a, tier):
        c.execute("INSERT INTO amb_snapshots(user_id, period_end, signups, active, new_active, sme, gmv, net, attain, retention, tier, created_at) "
                  "VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", (str(uid), _now()[:10], m["signups"], m["active"], m["new_active"], m["sme"], m["gmv"], m["net"], a, m["retention"], tier["name"], _now()))

    def propose(c, uid, action, detail, reason):
        if c.execute("SELECT 1 FROM amb_actions WHERE user_id=? AND action=? AND status='pending'", (str(uid), action)).fetchone():
            return False
        c.execute("INSERT INTO amb_actions(user_id, action, detail, reason, created_at) VALUES(?,?,?,?,?)", (str(uid), action, detail, reason[:400], _now()))
        return True

    def review(c, uid, force=False):
        """One performance review. Friendly first, strict only after repeated shortfalls; hard actions are proposals."""
        r = c.execute("SELECT * FROM ambassadors WHERE user_id=? AND status='active'", (str(uid),)).fetchone()
        if not r:
            return {"skipped": "not active"}
        if not force and r["last_review_at"] and r["last_review_at"] >= (datetime.utcnow() - timedelta(days=SF(c, "period_days"))).strftime("%Y-%m-%d %H:%M:%S"):
            return {"skipped": "reviewed recently"}
        tier = tier_of(c, r["tier"])
        m = metrics(c, uid)
        a = attain(m, tier)
        p = pay(c, m, tier)
        snapshot(c, uid, m, a, tier)
        c.execute("UPDATE ambassadors SET last_review_at=?, updated_at=? WHERE user_id=?", (_now(), _now(), str(uid)))
        if p["pay"] > 0:
            c.execute("INSERT INTO amb_earnings(user_id, period_end, raw, capped, net, created_at) VALUES(?,?,?,?,?,?)", (str(uid), _now()[:10], p["raw"], p["pay"], m["net"], _now()))
        result = {"attain": a, "action": "none"}
        prev = [x[0] for x in c.execute("SELECT attain FROM amb_snapshots WHERE user_id=? ORDER BY id DESC LIMIT 4", (str(uid),)).fetchall()][1:]
        for fl in flags(c, m):
            if propose(c, uid, "investigate", "", fl):
                log(c, uid, "flag", fl)
        in_probation = bool(r["probation_until"] and r["probation_until"] > _now())
        if in_probation:
            result["action"] = "probation"
            return result
        ts = tiers(c)
        nxt = next((t for t in ts if t["ord"] == tier["ord"] + 1), None)
        retention_ok = m["retention"] is None or m["retention"] >= SF(c, "min_retention")
        streak = 1 + sum(1 for _ in __import__("itertools").takewhile(lambda x: x >= SF(c, "promote_attain"), prev)) if a >= SF(c, "promote_attain") else 0
        if a >= SF(c, "promote_attain"):
            if nxt and retention_ok and streak >= int(SF(c, "promote_streak")):
                if S(c, "auto_promote") == "1":
                    c.execute("UPDATE ambassadors SET tier=? WHERE user_id=?", (nxt["name"], str(uid)))
                    log(c, uid, "promotion", f"Promoted to {nxt['name']}")
                    note_user(uid, "🎉 You moved up", f"Congratulations! You are now {nxt['name']}: higher target and a higher rate.")
                    result["action"] = "promoted"
                else:
                    propose(c, uid, "promote", nxt["name"], f"Met target {streak} periods in a row (attainment {a:.0%}).")
                    result["action"] = "promotion proposed"
            return result
        if a >= SF(c, "nudge_below"):
            result["action"] = "on track"
            return result
        low = SF(c, "caution_below")
        if a >= low:
            msg = f"You are at {a:.0%} of your target ({m['active']} of {tier['target_active']} active customers). A little push this week gets you there."
            log(c, uid, "nudge", msg)
            note_user(uid, "Net365 ambassador: keep going", msg)
            result["action"] = "nudge"
            return result
        # below the caution line: caution only after two periods in a row
        if prev and prev[0] < low:
            w = (r["warnings"] or 0) + 1
            c.execute("UPDATE ambassadors SET warnings=? WHERE user_id=?", (w, str(uid)))
            msg = f"You were under {low:.0%} of your target two periods in a row (now {a:.0%}). This is caution {w}. Open your scorecard for tips."
            if w >= int(SF(c, "pause_after_cautions")):
                log(c, uid, "caution", msg)
                propose(c, uid, "pause", "", f"{w} cautions, attainment {a:.0%}. Suggest pausing ambassador status (their customer account is not affected).")
                result["action"] = "pause proposed"
            elif w >= int(SF(c, "improve_after_cautions")):
                log(c, uid, "improvement", "Improvement plan: " + msg)
                msg = "Improvement plan. " + msg
                result["action"] = "improvement plan"
            else:
                log(c, uid, "caution", msg)
                result["action"] = "caution"
            note_user(uid, "Net365 ambassador: caution", msg)
        else:
            msg = f"Your numbers are low this period ({a:.0%} of target). Open your scorecard for tips to turn it around."
            log(c, uid, "nudge", msg)
            note_user(uid, "Net365 ambassador: let's turn this around", msg)
            result["action"] = "nudge"
        return result

    def review_all(force=False):
        c = conn()
        done = []
        try:
            for r in c.execute("SELECT user_id FROM ambassadors WHERE status='active'").fetchall():
                try:
                    done.append({"user_id": r[0], **review(c, r[0], force)})
                except Exception as e:
                    logger.warning(f"Ambassador review failed for {r[0]}: {e}")
            c.commit()
        finally:
            c.close()
        return done

    def scorecards():
        c = conn()
        n = 0
        try:
            days = int(SF(c, "scorecard_days") or 7)
            cutoff = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
            for r in c.execute("SELECT user_id, tier FROM ambassadors WHERE status='active' AND (last_scorecard_at IS NULL OR last_scorecard_at < ?)", (cutoff,)).fetchall():
                tier = tier_of(c, r[1])
                m = metrics(c, r[0])
                note_user(r[0], "Your Net365 scorecard", f"This period: {m['signups']} sign-ups, {m['active']} active customers ({attain(m, tier):.0%} of your {tier['target_active']} target).")
                c.execute("UPDATE ambassadors SET last_scorecard_at=? WHERE user_id=?", (_now(), r[0]))
                n += 1
            c.commit()
        finally:
            c.close()
        return n

    def _loop():
        time.sleep(90)
        while True:
            try:
                c = conn()
                try:
                    on = S(c, "enabled") == "1" and S(c, "auto_review") == "1"
                finally:
                    c.close()
                if on:
                    review_all(False)
                    scorecards()
            except Exception as e:
                logger.warning(f"Ambassador loop: {e}")
            time.sleep(6 * 3600)

    if os.getenv("AMBASSADOR_LOOP", "1") != "0":
        threading.Thread(target=_loop, daemon=True, name="ambassador-loop").start()

    def _uid():
        return str(getattr(g, "current_user_id", "") or "")

    def _json():
        return request.get_json(silent=True) or {}

    def me_payload(c, uid):
        r = c.execute("SELECT * FROM ambassadors WHERE user_id=?", (uid,)).fetchone()
        if not r:
            return {"applied": False}
        out = {"applied": True, "status": r["status"], "type": r["type"], "tier": r["tier"], "handle": r["handle"], "warnings": r["warnings"] or 0,
               "probation_until": r["probation_until"]}
        if r["status"] in ("active", "paused"):
            tier = tier_of(c, r["tier"])
            m = metrics(c, uid)
            code = ref_code(uid)
            ts = tiers(c)
            nxt = next((t for t in ts if t["ord"] == tier["ord"] + 1), None)
            out.update({"metrics": m, "target": tier, "attain": attain(m, tier), "pay": pay(c, m, tier), "tips": tips(c, m, tier, r), "next_tier": nxt,
                        "code": code, "link": f"{base_url()}/?ref={code}" if code else None,
                        "log": [dict(x) for x in c.execute("SELECT kind, message, created_at FROM amb_log WHERE user_id=? ORDER BY id DESC LIMIT 8", (uid,)).fetchall()]})
        return out

    # ---------------- ambassador routes ----------------
    @app.route("/api/ambassador/config", methods=["GET"], endpoint="amb_config")
    def amb_config():
        c = conn()
        try:
            return jsonify({"success": True, "enabled": S(c, "enabled") == "1", "types": TYPES, "terms": S(c, "terms"),
                            "tiers": [{"name": t["name"], "target_active": t["target_active"], "rate_active": t["rate_active"]} for t in tiers(c)]})
        finally:
            c.close()

    @app.route("/api/ambassador/me", methods=["GET"], endpoint="amb_me")
    @login_required
    def amb_me():
        c = conn()
        try:
            return jsonify({"success": True, "enabled": S(c, "enabled") == "1", **me_payload(c, _uid())})
        finally:
            c.close()

    @app.route("/api/ambassador/apply", methods=["POST"], endpoint="amb_apply")
    @login_required
    def amb_apply():
        d = _json()
        c = conn()
        try:
            if S(c, "enabled") != "1":
                return jsonify({"success": False, "error": "The ambassador programme is not open yet."}), 403
            uid = _uid()
            if c.execute("SELECT 1 FROM ambassadors WHERE user_id=?", (uid,)).fetchone():
                return jsonify({"success": False, "error": "You have already applied."}), 400
            typ = str(d.get("type") or "")
            if typ not in {t[0] for t in TYPES}:
                return jsonify({"success": False, "error": "Choose what kind of ambassador you are."}), 400
            if not d.get("accept_terms"):
                return jsonify({"success": False, "error": "Please accept the ambassador terms."}), 400
            handle = re.sub(r"[^\w@.\- ]", "", str(d.get("handle") or ""))[:60]
            phone = re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:20]
            if typ == "influencer" and not handle:
                return jsonify({"success": False, "error": "Add your social media handle."}), 400
            if len(phone) < 10:
                return jsonify({"success": False, "error": "Enter a phone number we can reach you on."}), 400
            try:
                fol = max(0, min(int(float(d.get("followers") or 0)), 1000000000))
            except (TypeError, ValueError):
                fol = 0
            c.execute("INSERT INTO ambassadors(user_id, type, status, handle, platform, followers, city, phone, about, applied_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
                      (uid, typ, "applied", handle, str(d.get("platform") or "")[:30], fol, str(d.get("city") or "")[:60], phone, str(d.get("about") or "")[:600], _now(), _now()))
            log(c, uid, "applied", f"Applied as {typ}")
            c.commit()
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/ambassador/materials", methods=["GET"], endpoint="amb_materials")
    @login_required
    def amb_materials():
        code = ref_code(_uid())
        link = f"{base_url()}/?ref={code}" if code else base_url()
        return jsonify({"success": True, "link": link, "captions": [
            f"Stop queueing for airtime. I buy airtime, data and electricity on Net365 in seconds. Join with my link: {link}",
            f"Paying light bill, DStv or data should not be stress. Net365 does it fast, and you earn rewards. Sign up here: {link}",
            f"Own a shop? List your business free on Net365 so people nearby can find you, and sell airtime and data too. Start here: {link}",
        ]})

    # ---------------- admin routes ----------------
    @app.route("/api/admin/ambassadors", methods=["GET"], endpoint="admin_amb_list")
    @admin_required
    def admin_amb_list():
        status = str(request.args.get("status") or "")
        q = str(request.args.get("q") or "").strip()
        c = conn()
        try:
            c.row_factory = __import__("sqlite3").Row
            sql, args = "SELECT * FROM ambassadors WHERE 1=1", []
            if status:
                sql += " AND status=?"
                args.append(status)
            if q:
                sql += " AND (user_id LIKE ? OR handle LIKE ? OR city LIKE ? OR phone LIKE ?)"
                args += [f"%{q}%"] * 4
            rows = c.execute(sql + " ORDER BY applied_at DESC LIMIT 200", args).fetchall()
            out = []
            for r in rows:
                it = dict(r)
                if r["status"] == "active":
                    tier = tier_of(c, r["tier"])
                    m = metrics(c, r["user_id"])
                    it.update({"active_customers": m["active"], "signups": m["signups"], "gmv": m["gmv"], "net": m["net"], "attain": attain(m, tier),
                               "target": tier["target_active"], "pay": pay(c, m, tier)["pay"]})
                out.append(it)
            counts = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM ambassadors GROUP BY status").fetchall()}
            acts = [dict(x) for x in c.execute("SELECT * FROM amb_actions WHERE status='pending' ORDER BY id DESC LIMIT 100").fetchall()]
            return jsonify({"success": True, "ambassadors": out, "counts": counts, "actions": acts, "enabled": S(c, "enabled") == "1"})
        finally:
            c.close()

    @app.route("/api/admin/ambassadors/<uid>", methods=["GET"], endpoint="admin_amb_detail")
    @admin_required
    def admin_amb_detail(uid):
        c = conn()
        try:
            c.row_factory = __import__("sqlite3").Row
            r = c.execute("SELECT * FROM ambassadors WHERE user_id=?", (str(uid),)).fetchone()
            if not r:
                return jsonify({"success": False, "error": "Not found"}), 404
            tier = tier_of(c, r["tier"])
            m = metrics(c, uid)
            return jsonify({"success": True, "ambassador": dict(r), "metrics": m, "target": tier, "attain": attain(m, tier), "pay": pay(c, m, tier),
                            "tips": tips(c, m, tier, r), "flags": flags(c, m),
                            "log": [dict(x) for x in c.execute("SELECT kind, message, by, created_at FROM amb_log WHERE user_id=? ORDER BY id DESC LIMIT 30", (str(uid),)).fetchall()],
                            "snapshots": [dict(x) for x in c.execute("SELECT * FROM amb_snapshots WHERE user_id=? ORDER BY id DESC LIMIT 12", (str(uid),)).fetchall()],
                            "earnings": [dict(x) for x in c.execute("SELECT * FROM amb_earnings WHERE user_id=? ORDER BY id DESC LIMIT 12", (str(uid),)).fetchall()]})
        finally:
            c.close()

    def _apply_action(c, uid, action, d, by="admin"):
        r = c.execute("SELECT * FROM ambassadors WHERE user_id=?", (str(uid),)).fetchone()
        if not r:
            return {"success": False, "error": "Not found"}, 404
        reason = str(d.get("reason") or "")[:300]
        if action == "approve":
            first = tiers(c)[0]["name"]
            c.execute("UPDATE ambassadors SET status='active', tier=COALESCE(NULLIF(tier,''), ?), approved_at=?, probation_until=?, updated_at=? WHERE user_id=?",
                      (first, _now(), (datetime.utcnow() + timedelta(days=int(SF(c, "probation_days")))).strftime("%Y-%m-%d %H:%M:%S"), _now(), str(uid)))
            ref_code(uid)
            log(c, uid, "approved", "Approved as " + first, by)
            note_user(uid, "🎉 You are a Net365 ambassador", f"Welcome! Open Ambassador in the app to get your link and your target. Your first {int(SF(c, 'probation_days'))} days are a friendly warm-up.")
        elif action == "reject":
            c.execute("UPDATE ambassadors SET status='rejected', updated_at=? WHERE user_id=?", (_now(), str(uid)))
            log(c, uid, "rejected", reason or "Not accepted", by)
            note_user(uid, "Net365 ambassador application", "Thank you for applying. We are not able to take your application forward right now.")
        elif action == "pause":
            c.execute("UPDATE ambassadors SET status='paused', updated_at=? WHERE user_id=?", (_now(), str(uid)))
            log(c, uid, "paused", reason or "Paused", by)
            note_user(uid, "Net365 ambassador paused", "Your ambassador status is paused. Your normal Net365 account and wallet are not affected. Contact support if you want to discuss it.")
        elif action == "resume":
            c.execute("UPDATE ambassadors SET status='active', updated_at=? WHERE user_id=?", (_now(), str(uid)))
            log(c, uid, "resumed", reason or "Resumed", by)
        elif action == "end":
            c.execute("UPDATE ambassadors SET status='ended', updated_at=? WHERE user_id=?", (_now(), str(uid)))
            log(c, uid, "ended", reason or "Ended", by)
        elif action == "set_tier":
            t = str(d.get("tier") or "")
            if t not in {x["name"] for x in tiers(c)}:
                return {"success": False, "error": "Unknown tier"}, 400
            c.execute("UPDATE ambassadors SET tier=?, updated_at=? WHERE user_id=?", (t, _now(), str(uid)))
            log(c, uid, "tier", f"Tier set to {t}", by)
        elif action == "note":
            log(c, uid, "note", reason, by)
        elif action == "reset_warnings":
            c.execute("UPDATE ambassadors SET warnings=0 WHERE user_id=?", (str(uid),))
            log(c, uid, "note", "Warnings cleared", by)
        else:
            return {"success": False, "error": "Unknown action"}, 400
        c.commit()
        return {"success": True}, 200

    @app.route("/api/admin/ambassadors/<uid>/action", methods=["POST"], endpoint="admin_amb_action")
    @admin_required
    def admin_amb_action(uid):
        d = _json()
        c = conn()
        try:
            res, code = _apply_action(c, uid, str(d.get("action") or ""), d)
            return jsonify(res), code
        finally:
            c.close()

    @app.route("/api/admin/ambassadors/actions/<int:aid>", methods=["POST"], endpoint="admin_amb_decide")
    @admin_required
    def admin_amb_decide(aid):
        d = _json()
        c = conn()
        try:
            a = c.execute("SELECT * FROM amb_actions WHERE id=? AND status='pending'", (aid,)).fetchone()
            if not a:
                return jsonify({"success": False, "error": "Already decided"}), 404
            ok = str(d.get("decision")) == "approve"
            if ok:
                if a[2] == "promote":
                    res, code = _apply_action(c, a[1], "set_tier", {"tier": a[3]})
                    if code == 200:
                        note_user(a[1], "🎉 You moved up", f"Congratulations! You are now {a[3]}: higher target and a higher rate.")
                elif a[2] == "pause":
                    res, code = _apply_action(c, a[1], "pause", {"reason": a[4]})
                else:
                    res, code = {"success": True}, 200
                if code != 200:
                    return jsonify(res), code
            c.execute("UPDATE amb_actions SET status=?, decided_at=?, decided_by='admin' WHERE id=?", ("approved" if ok else "rejected", _now(), aid))
            c.commit()
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/admin/ambassadors/review", methods=["POST"], endpoint="admin_amb_review")
    @admin_required
    def admin_amb_review():
        d = _json()
        if d.get("scorecards"):
            return jsonify({"success": True, "sent": scorecards()})
        if d.get("user_id"):
            c = conn()
            try:
                res = review(c, d["user_id"], force=True)
                c.commit()
                return jsonify({"success": True, "results": [{"user_id": d["user_id"], **res}]})
            finally:
                c.close()
        return jsonify({"success": True, "results": review_all(force=bool(d.get("force")))})

    @app.route("/api/admin/ambassadors/earnings/<int:eid>", methods=["POST"], endpoint="admin_amb_earning")
    @admin_required
    def admin_amb_earning(eid):
        st = str(_json().get("status") or "")
        if st not in ("accrued", "approved", "paid", "void"):
            return jsonify({"success": False, "error": "Bad status"}), 400
        c = conn()
        try:
            c.execute("UPDATE amb_earnings SET status=? WHERE id=?", (st, eid))
            c.commit()
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/admin/ambassadors/settings", methods=["GET", "POST"], endpoint="admin_amb_settings")
    @admin_required
    def admin_amb_settings():
        c = conn()
        try:
            if request.method == "POST":
                d = _json()
                for k, v in (d.get("settings") or {}).items():
                    if k in DEFAULTS:
                        v = str(v)[:1200]
                        if k != "terms" and not re.fullmatch(r"-?\d+(\.\d+)?", v):
                            continue
                        c.execute("INSERT INTO amb_settings(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
                for t in d.get("tiers") or []:
                    name = re.sub(r"[^\w \-]", "", str(t.get("name") or ""))[:30].strip()
                    if not name:
                        continue
                    c.execute("INSERT INTO amb_tiers(name, ord, target_active, target_sme, rate_active, rate_sme) VALUES(?,?,?,?,?,?) "
                              "ON CONFLICT(name) DO UPDATE SET ord=excluded.ord, target_active=excluded.target_active, target_sme=excluded.target_sme, "
                              "rate_active=excluded.rate_active, rate_sme=excluded.rate_sme",
                              (name, int(_f(t.get("ord"), 1)), int(_f(t.get("target_active"))), int(_f(t.get("target_sme"))), max(0.0, _f(t.get("rate_active"))), max(0.0, _f(t.get("rate_sme")))))
                c.commit()
            return jsonify({"success": True, "settings": settings_all(c), "tiers": tiers(c), "types": TYPES, "cats": CATS})
        finally:
            c.close()

    @app.route("/api/admin/ambassadors/economics", methods=["GET"], endpoint="admin_amb_economics")
    @admin_required
    def admin_amb_economics():
        """Unit economics from real orders: what each product earns and what a customer is worth, so pay can be set safely."""
        days = max(7, min(int(_f(request.args.get("days"), 30)), 365))
        c = conn()
        try:
            c.row_factory = __import__("sqlite3").Row
            since = (datetime.utcnow() - timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S")
            mg = margins(c)
            ph = ",".join("?" * len(NOT_ORDERS))
            rows = c.execute(
                "SELECT t.reference, t.tx_type, t.amount, t.payload, CAST(t.user_id AS TEXT) AS uid FROM transactions t "
                f"WHERE LOWER(t.status) IN ('fulfilled','completed') AND LOWER(COALESCE(t.tx_type,'')) NOT IN ({ph}) "
                "AND UPPER(COALESCE(t.currency,'NGN'))='NGN' AND t.created_at >= ?", (*NOT_ORDERS, since)).fetchall()
            cats, users, gmv, net, n = {}, {}, 0.0, 0.0, 0
            for r in rows:
                base, cat, nt = tx_money(r, mg)
                b = cats.setdefault(cat, {"orders": 0, "gmv": 0.0, "net": 0.0})
                b["orders"] += 1
                b["gmv"] += base
                b["net"] += nt
                u = users.setdefault(r["uid"], [0.0, 0.0])
                u[0] += base
                u[1] += nt
                gmv += base
                net += nt
                n += 1
            cu = max(1, len(users))
            months = days / 30.0
            net_pc = net / cu / months
            rows_out = [{"category": k, "label": dict(CATS).get(k, k), "orders": v["orders"], "gmv": round(v["gmv"], 2), "net": round(v["net"], 2),
                         "avg_order": round(v["gmv"] / max(1, v["orders"]), 2), "net_per_order": round(v["net"] / max(1, v["orders"]), 2),
                         "margin_pct": mg.get(k)} for k, v in sorted(cats.items(), key=lambda x: -x[1]["gmv"])]
            cap = SF(c, "cap_pct")
            return jsonify({"success": True, "days": days, "orders": n, "customers": len(users), "gmv": round(gmv, 2), "net": round(net, 2),
                            "net_per_customer_month": round(net_pc, 2), "gmv_per_customer_month": round(gmv / cu / months, 2),
                            "cap_pct": cap, "safe_rate_per_customer": round(net_pc * cap / 100.0, 2), "categories": rows_out,
                            "note": "Net is an estimate: order value x the margin % set for each product (Settings) plus any fee charged on the order. Replace the margins with your real net figures after provider and gateway costs."})
        finally:
            c.close()

    @app.route("/admin_ambassadors.js", methods=["GET"], endpoint="amb_admin_js")
    def _admin_js():
        return Response(ADMIN_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    @app.route("/net365-ambassador.js", methods=["GET"], endpoint="amb_mobile_js")
    def _mobile_js():
        return Response(MOBILE_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    logger.info("Ambassadors module loaded (programme is OFF until enabled in the admin)")
    return {"review_all": review_all, "scorecards": scorecards}


ADMIN_JS = r"""(function(){
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function post(p, b){ return api(p, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(b || {})}); }
  function toast(m){ if (typeof showToast === 'function') showToast(m); else alert(m); }
  var ngn = function(n){ return '₦' + Number(n || 0).toLocaleString(undefined, {maximumFractionDigits: 0}); };
  var bd = 'border-top:1px solid var(--border-color,#e2e8f0);';
  var btn = function(label, fn, cls){ return '<button class="btn ' + (cls || 'btn-secondary') + '" style="padding:3px 8px;font-size:12px;margin:1px;" onclick="' + fn + '">' + label + '</button>'; };
  var COL = {applied:'#d97706', active:'#16a34a', paused:'#c93434', rejected:'#94a3b8', ended:'#94a3b8'};
  var S = {status:'', q:''};
  window.loadAmbassadors = async function(){
    var host = document.getElementById('ambassadorsPanel'); if (!host) return;
    var d = null, st = null, ec = null;
    try { d = await api('/api/admin/ambassadors?status=' + encodeURIComponent(S.status) + '&q=' + encodeURIComponent(S.q)); st = await api('/api/admin/ambassadors/settings'); ec = await api('/api/admin/ambassadors/economics?days=30'); } catch (e) {}
    if (!d || !d.success || !st || !st.success) { host.innerHTML = '<span style="color:#c93434">Could not load Ambassadors. Make sure net365_ambassadors.py is on the server and the app was restarted.</span>'; return; }
    var c = d.counts || {}, se = st.settings;
    var chips = [['', 'All'], ['applied', 'Applicants (' + (c.applied || 0) + ')'], ['active', 'Active (' + (c.active || 0) + ')'], ['paused', 'Paused (' + (c.paused || 0) + ')'], ['ended', 'Ended']].map(function(x){
      return '<button class="btn ' + (S.status === x[0] ? 'btn-primary' : 'btn-secondary') + '" style="padding:4px 10px;font-size:12px;" onclick="ambFilter(\'' + x[0] + '\')">' + x[1] + '</button>'; }).join(' ');
    var acts = (d.actions || []).map(function(a){
      var label = {promote:'Promote to ' + esc(a.detail), pause:'Pause ambassador status', investigate:'Investigate'}[a.action] || esc(a.action);
      return '<div style="' + bd + 'padding:6px 0;font-size:13px;"><b>' + esc(a.user_id) + '</b> · ' + label + '<div style="opacity:.75;font-size:12px;">' + esc(a.reason) + '</div>' + btn('Approve', 'ambDecide(' + a.id + ',\'approve\')', 'btn-primary') + btn('Dismiss', 'ambDecide(' + a.id + ',\'reject\')') + btn('Open', 'ambOpen(\'' + esc(a.user_id) + '\')') + '</div>'; }).join('') || '<div style="opacity:.7;font-size:13px;">Nothing waiting.</div>';
    var rows = d.ambassadors.map(function(a){
      var perf = a.status === 'active' ? (a.active_customers + ' / ' + a.target + ' customers (' + Math.round((a.attain || 0) * 100) + '%)<div style="font-size:11px;opacity:.7;">' + a.signups + ' sign-ups · ' + ngn(a.gmv) + ' · est. pay ' + ngn(a.pay) + '</div>') : '';
      var b = '';
      if (a.status === 'applied') b += btn('Approve', 'ambAct(\'' + esc(a.user_id) + '\',\'approve\')', 'btn-primary') + btn('Reject', 'ambAct(\'' + esc(a.user_id) + '\',\'reject\',1)');
      if (a.status === 'active') b += btn('Pause', 'ambAct(\'' + esc(a.user_id) + '\',\'pause\',1)');
      if (a.status === 'paused') b += btn('Resume', 'ambAct(\'' + esc(a.user_id) + '\',\'resume\')');
      b += btn('Details', 'ambOpen(\'' + esc(a.user_id) + '\')');
      return '<tr style="' + bd + 'vertical-align:top;"><td style="padding:6px 4px;"><b>' + esc(a.handle || ('user ' + a.user_id)) + '</b><div style="font-size:11px;opacity:.7;">id ' + esc(a.user_id) + ' · ' + esc(a.type) + (a.followers ? ' · ' + Number(a.followers).toLocaleString() + ' followers' : '') + '</div></td><td style="font-size:12px;">' + esc(a.phone) + '<div style="opacity:.7;">' + esc(a.city) + '</div></td><td><span style="color:' + (COL[a.status] || '#444') + ';font-weight:700;">' + esc(a.status) + '</span><div style="font-size:11px;">' + esc(a.tier || '') + (a.warnings ? ' · ⚠ ' + a.warnings : '') + '</div></td><td style="font-size:12px;">' + perf + '</td><td>' + b + '</td></tr>'; }).join('') || '<tr><td colspan="5" style="padding:14px;opacity:.7;">No ambassadors yet.</td></tr>';
    var eco = '';
    if (ec && ec.success) {
      eco = '<div style="font-size:13px;margin-bottom:6px;">Last ' + ec.days + ' days: <b>' + ec.orders + '</b> orders, <b>' + ec.customers + '</b> customers, value <b>' + ngn(ec.gmv) + '</b>, estimated net <b>' + ngn(ec.net) + '</b>. A customer is worth about <b>' + ngn(ec.net_per_customer_month) + '</b> net a month, so the safe commission per active customer is about <b>' + ngn(ec.safe_rate_per_customer) + '</b> (' + ec.cap_pct + '% cap).</div>'
        + '<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;"><th>Product</th><th>Orders</th><th>Value</th><th>Avg order</th><th>Margin %</th><th>Est. net</th><th>Net / order</th></tr></thead><tbody>'
        + ec.categories.map(function(k){ return '<tr style="' + bd + '"><td style="padding:4px;">' + esc(k.label) + '</td><td>' + k.orders + '</td><td>' + ngn(k.gmv) + '</td><td>' + ngn(k.avg_order) + '</td><td>' + k.margin_pct + '</td><td>' + ngn(k.net) + '</td><td>₦' + k.net_per_order + '</td></tr>'; }).join('') + '</tbody></table></div><div style="font-size:11px;opacity:.7;margin-top:4px;">' + esc(ec.note) + '</div>';
    }
    var tr = st.tiers.map(function(t, i){ var f = function(k, w){ return '<td><input class="pg-in" style="width:' + (w || 70) + 'px" id="amt_' + i + '_' + k + '" value="' + esc(t[k]) + '"></td>'; };
      return '<tr style="' + bd + '"><td style="padding:3px;"><input class="pg-in" style="width:100px" id="amt_' + i + '_name" value="' + esc(t.name) + '"></td>' + f('ord', 44) + f('target_active') + f('target_sme') + f('rate_active') + f('rate_sme') + '</tr>'; }).join('');
    var fld = function(k, label, w){ return '<label style="font-size:12px;">' + label + '<br><input id="ams_' + k + '" class="pg-in" style="width:' + (w || 90) + 'px" value="' + esc(se[k]) + '"></label> '; };
    var tog = function(k, label){ return '<label style="font-size:13px;margin-right:12px;"><input type="checkbox" id="ams_' + k + '" ' + (se[k] === '1' ? 'checked' : '') + '> ' + label + '</label>'; };
    host.innerHTML = '<h3 style="margin:0 0 6px;">Ambassadors (TalentOS)</h3>'
      + '<div style="margin-bottom:8px;">' + tog('enabled', '<b>Programme enabled</b> (people can apply)') + tog('auto_review', 'Automatic reviews') + tog('auto_promote', 'Promote automatically') + btn('Save', 'ambSaveFlags()', 'btn-primary') + '</div>'
      + '<h4 style="margin:12px 0 4px;">Waiting for your decision</h4>' + acts
      + '<h4 style="margin:16px 0 6px;">People</h4><div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px;">' + chips + '<input id="amQ" class="pg-in" placeholder="Search" style="width:170px" value="' + esc(S.q) + '" onkeydown="if(event.key===\'Enter\')ambSearch()">' + btn('Run reviews now', 'ambReview()') + btn('Send scorecards', 'ambScore()') + '</div>'
      + '<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;"><th>Ambassador</th><th>Contact</th><th>Status</th><th>This period</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
      + '<div id="ambDetail" style="margin-top:10px;"></div>'
      + '<h4 style="margin:18px 0 6px;">Unit economics (real orders)</h4>' + eco
      + '<h4 style="margin:18px 0 6px;">Tiers, targets and rates</h4><div style="font-size:12px;opacity:.75;margin-bottom:4px;">Target = active customers a month. Rates are per active customer and per business customer. Pay is always capped by the safe-pay % below.</div>'
      + '<div style="overflow-x:auto;"><table style="border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;"><th>Tier</th><th>Order</th><th>Active customers</th><th>Business customers</th><th>₦ / active</th><th>₦ / business</th></tr></thead><tbody>' + tr + '</tbody></table></div>'
      + '<h4 style="margin:18px 0 6px;">Rules</h4><div style="display:flex;flex-wrap:wrap;gap:8px;">' + fld('cap_pct', 'Safe-pay cap % of net') + fld('first_purchase_bounty', 'First-purchase bonus ₦') + fld('sme_min_gmv', 'Business customer = spends ₦/mo') + fld('min_order', 'Min order that counts ₦') + fld('period_days', 'Review period (days)') + fld('probation_days', 'Warm-up days') + fld('nudge_below', 'Nudge below (0-1)') + fld('caution_below', 'Caution below (0-1)') + fld('improve_after_cautions', 'Improvement plan after cautions') + fld('pause_after_cautions', 'Propose pause after cautions') + fld('promote_attain', 'Promote at (0-1)') + fld('promote_streak', 'Periods in a row') + fld('min_retention', 'Min retention (0-1)') + '</div>'
      + '<h4 style="margin:14px 0 6px;">Estimated net margin by product (% of order value, after provider and gateway cost)</h4><div style="display:flex;flex-wrap:wrap;gap:8px;">' + st.cats.map(function(k){ return fld('margin_' + k[0], k[1], 80); }).join('') + '</div>'
      + '<div style="margin-top:8px;"><label style="font-size:12px;">Ambassador terms shown to applicants<br><textarea id="ams_terms" class="pg-in" style="width:100%;height:70px;">' + esc(se.terms) + '</textarea></label></div>'
      + '<div style="margin-top:8px;">' + btn('Save tiers and rules', 'ambSaveAll()', 'btn-primary') + '</div>';
  };
  window.ambFilter = function(s){ S.status = s; loadAmbassadors(); };
  window.ambSearch = function(){ var e = document.getElementById('amQ'); S.q = e ? e.value.trim() : ''; loadAmbassadors(); };
  window.ambAct = async function(uid, action, ask){ var reason = ''; if (ask) { reason = prompt('Reason (optional, kept in the log):') || ''; } var r = await post('/api/admin/ambassadors/' + encodeURIComponent(uid) + '/action', {action: action, reason: reason}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAmbassadors(); };
  window.ambDecide = async function(id, decision){ var r = await post('/api/admin/ambassadors/actions/' + id, {decision: decision}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAmbassadors(); };
  window.ambReview = async function(){ var r = await post('/api/admin/ambassadors/review', {force: true}); toast(r.success ? ('Reviewed ' + (r.results || []).length + ' ambassador(s)') : 'Failed'); loadAmbassadors(); };
  window.ambScore = async function(){ var r = await post('/api/admin/ambassadors/review', {scorecards: true}); toast(r.success ? ('Scorecards sent: ' + r.sent) : 'Failed'); };
  window.ambSaveFlags = async function(){ var s = {}; ['enabled','auto_review','auto_promote'].forEach(function(k){ var e = document.getElementById('ams_' + k); if (e) s[k] = e.checked ? '1' : '0'; }); var r = await post('/api/admin/ambassadors/settings', {settings: s}); toast(r.success ? 'Saved' : 'Failed'); loadAmbassadors(); };
  window.ambSaveAll = async function(){
    var s = {}; document.querySelectorAll('[id^=ams_]').forEach(function(e){ var k = e.id.slice(4); s[k] = e.type === 'checkbox' ? (e.checked ? '1' : '0') : e.value; });
    var tiers = [], i = 0; while (document.getElementById('amt_' + i + '_name')) { var g = function(k){ return document.getElementById('amt_' + i + '_' + k).value; }; tiers.push({name: g('name'), ord: g('ord'), target_active: g('target_active'), target_sme: g('target_sme'), rate_active: g('rate_active'), rate_sme: g('rate_sme')}); i++; }
    var r = await post('/api/admin/ambassadors/settings', {settings: s, tiers: tiers}); toast(r.success ? 'Saved' : 'Failed'); loadAmbassadors(); };
  window.ambOpen = async function(uid){
    var el = document.getElementById('ambDetail'); if (!el) return; el.innerHTML = 'Loading…';
    var d = await api('/api/admin/ambassadors/' + encodeURIComponent(uid)); if (!d.success) { el.innerHTML = 'Not found'; return; }
    var a = d.ambassador, m = d.metrics, p = d.pay;
    el.innerHTML = '<div style="border:1px solid var(--border-color,#e2e8f0);border-radius:10px;padding:10px;"><b>' + esc(a.handle || a.user_id) + '</b> · ' + esc(a.type) + ' · ' + esc(a.status) + ' · ' + esc(a.tier || '') + '<div style="font-size:12px;opacity:.8;margin:4px 0;">' + esc(a.about) + '</div>'
      + '<div style="font-size:13px;">Sign-ups ' + m.signups + ' · active customers ' + m.active + ' (target ' + d.target.target_active + ') · business customers ' + m.sme + ' · value ' + ngn(m.gmv) + ' · est. net ' + ngn(m.net) + ' · retention ' + (m.retention == null ? 'n/a' : Math.round(m.retention * 100) + '%') + '</div>'
      + '<div style="font-size:13px;">Pay this period: ' + ngn(p.pay) + ' (uncapped ' + ngn(p.raw) + ', cap ' + ngn(p.cap) + ')' + (p.capped ? ' <b>capped</b>' : '') + '</div>'
      + (d.flags.length ? '<div style="color:#c93434;font-size:13px;">⚠ ' + d.flags.map(esc).join(' ') + '</div>' : '')
      + '<div style="margin-top:6px;font-size:13px;"><b>Tips:</b><ul style="margin:2px 0 0 18px;">' + d.tips.map(function(t){ return '<li>' + esc(t) + '</li>'; }).join('') + '</ul></div>'
      + '<div style="margin-top:6px;font-size:12px;"><b>History</b>' + d.log.map(function(l){ return '<div>' + esc(String(l.created_at).slice(0, 10)) + ' · ' + esc(l.kind) + ' · ' + esc(l.message) + '</div>'; }).join('') + '</div>'
      + '<div style="margin-top:6px;font-size:12px;"><b>Earnings records</b>' + d.earnings.map(function(e){ return '<div>' + esc(e.period_end) + ' · ' + ngn(e.capped) + ' · ' + esc(e.status) + ' ' + btn('Approve', 'ambEarn(' + e.id + ',\'approved\',\'' + esc(uid) + '\')') + btn('Mark paid', 'ambEarn(' + e.id + ',\'paid\',\'' + esc(uid) + '\')') + '</div>'; }).join('') + '</div>'
      + '<div style="margin-top:6px;">' + btn('Run review', 'ambReviewOne(\'' + esc(uid) + '\')') + btn('Add note', 'ambAct(\'' + esc(uid) + '\',\'note\',1)') + btn('Clear warnings', 'ambAct(\'' + esc(uid) + '\',\'reset_warnings\')') + btn('End', 'ambAct(\'' + esc(uid) + '\',\'end\',1)', 'btn-danger') + '</div></div>';
  };
  window.ambReviewOne = async function(uid){ var r = await post('/api/admin/ambassadors/review', {user_id: uid}); toast(r.success ? JSON.stringify(r.results[0]) : 'Failed'); ambOpen(uid); };
  window.ambEarn = async function(id, st, uid){ await post('/api/admin/ambassadors/earnings/' + id, {status: st}); ambOpen(uid); };
})();
"""

MOBILE_JS = r"""(function(){
  if (window.__n365Amb) return; window.__n365Amb = 1;
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  var ngn = function(n){ return '₦' + Number(n || 0).toLocaleString(undefined, {maximumFractionDigits: 0}); };
  function j(url, body){ var o = {credentials:'include', headers:{'Content-Type':'application/json'}}; if (body !== undefined) { o.method = 'POST'; o.body = JSON.stringify(body); } return fetch(url, o).then(function(r){ return r.json().catch(function(){ return {success:false, error:'Server error'}; }); }); }
  function toast(m){ if (typeof window.toast === 'function') window.toast(m); else alert(m); }
  var sheet, CFG = null;
  function ensure(){
    if (sheet) return sheet;
    var st = document.createElement('style');
    st.textContent = '#n3am{position:fixed;inset:0;z-index:99990;display:none;background:rgba(0,0,0,.5);align-items:flex-end;justify-content:center}#n3am.on{display:flex}#n3am .box{background:#fff;color:#111;width:100%;max-width:520px;max-height:92vh;overflow:auto;border-radius:20px 20px 0 0;padding:18px 16px 26px;position:relative}body.pg-dark #n3am .box{background:#10172b;color:#e8ecff}#n3am .x{position:absolute;right:10px;top:8px;border:0;background:none;font-size:26px;color:inherit;cursor:pointer}#n3am input,#n3am select,#n3am textarea{width:100%;padding:10px;border-radius:10px;border:1px solid rgba(128,128,150,.4);background:transparent;color:inherit;font:inherit;margin:3px 0 8px}#n3am .go{width:100%;padding:12px;border:0;border-radius:12px;font-weight:800;color:#fff;background:linear-gradient(135deg,#f59e0b,#ea580c);cursor:pointer;font-size:15px}#n3am .bar{height:10px;border-radius:9px;background:rgba(128,128,150,.25);overflow:hidden}#n3am .bar i{display:block;height:100%;background:linear-gradient(90deg,#35e0a1,#2fd7e6)}#n3am .card{border:1px solid rgba(128,128,150,.3);border-radius:12px;padding:10px;margin:8px 0;font-size:13.5px}';
    document.head.appendChild(st);
    sheet = document.createElement('div'); sheet.id = 'n3am';
    sheet.innerHTML = '<div class="box" role="dialog" aria-label="Ambassador"><button class="x" aria-label="Close">×</button><div id="n3amBody">Loading…</div></div>';
    sheet.addEventListener('click', function(e){ if (e.target === sheet || e.target.classList.contains('x')) sheet.classList.remove('on'); });
    document.body.appendChild(sheet); return sheet;
  }
  function body(h){ document.getElementById('n3amBody').innerHTML = h; }
  function applyForm(){
    body('<h3 style="margin:0 0 4px;">Become a Net365 ambassador</h3><div style="font-size:13px;opacity:.8;margin-bottom:10px;">Bring customers, earn from their real purchases. No fee to join.</div>'
      + '<label style="font-size:12px;">I am a</label><select id="amType">' + CFG.types.map(function(t){ return '<option value="' + t[0] + '">' + esc(t[1]) + '</option>'; }).join('') + '</select>'
      + '<label style="font-size:12px;">Social handle (if any)</label><input id="amHandle" placeholder="@yourname" maxlength="60">'
      + '<label style="font-size:12px;">Main platform</label><select id="amPlat"><option>Instagram</option><option>TikTok</option><option>YouTube</option><option>Facebook</option><option>X</option><option>WhatsApp</option><option>Telegram</option><option>Other</option></select>'
      + '<label style="font-size:12px;">Followers / audience size</label><input id="amFol" inputmode="numeric" placeholder="e.g. 5000">'
      + '<label style="font-size:12px;">City</label><input id="amCity" maxlength="60"><label style="font-size:12px;">Phone</label><input id="amPhone" inputmode="tel" placeholder="080..."><label style="font-size:12px;">Tell us about your audience</label><textarea id="amAbout" rows="3" maxlength="600"></textarea>'
      + '<label style="font-size:12px;display:flex;gap:8px;align-items:flex-start;"><input id="amTerms" type="checkbox" style="width:auto;margin-top:3px;"><span>' + esc(CFG.terms) + '</span></label><button class="go" id="amGo">Send application</button>');
    document.getElementById('amGo').onclick = function(){
      var b = this; b.disabled = true;
      j('/api/ambassador/apply', {type: v('amType'), handle: v('amHandle'), platform: v('amPlat'), followers: v('amFol'), city: v('amCity'), phone: v('amPhone'), about: v('amAbout'), accept_terms: document.getElementById('amTerms').checked}).then(function(r){ b.disabled = false; if (r.success) { toast('Application sent'); load(); } else toast(r.error || 'Could not send'); });
    };
  }
  function v(id){ var e = document.getElementById(id); return e ? e.value : ''; }
  function home(d){
    if (d.status === 'applied') return body('<h3>Application received</h3><div class="card">We are reviewing it. You will get a notification when you are approved.</div>');
    if (d.status === 'rejected' || d.status === 'ended') return body('<h3>Ambassador programme</h3><div class="card">Your ambassador status is not active. Your normal Net365 account is not affected.</div>');
    var m = d.metrics, t = d.target, pct = Math.min(100, Math.round((d.attain || 0) * 100));
    body('<h3 style="margin:0 0 2px;">Ambassador · ' + esc(d.tier) + '</h3>' + (d.status === 'paused' ? '<div class="card" style="color:#c93434;">Your ambassador status is paused. Your normal account and wallet are not affected.</div>' : '')
      + (d.probation_until && d.probation_until > new Date().toISOString().replace('T', ' ').slice(0, 19) ? '<div class="card">Warm-up period until ' + esc(String(d.probation_until).slice(0, 10)) + ': no penalties, just learn what works.</div>' : '')
      + '<div style="margin:8px 0 4px;font-size:13px;">Active customers: <b>' + m.active + '</b> of ' + t.target_active + ' (' + pct + '%)</div><div class="bar"><i style="width:' + pct + '%"></i></div>'
      + '<div class="card">Sign-ups: <b>' + m.signups + '</b> · Business customers: <b>' + m.sme + '</b> · Customer spend: <b>' + ngn(m.gmv) + '</b> · Estimated earnings this period: <b>' + ngn(d.pay.pay) + '</b></div>'
      + (d.link ? '<div class="card"><b>Your link</b><div style="word-break:break-all;margin:4px 0;">' + esc(d.link) + '</div><button class="go" id="amCopy">Copy link</button> <button class="go" id="amCap" style="margin-top:6px;background:#2563eb;">Get ready-made captions</button><div id="amCaps"></div></div>' : '')
      + '<div class="card"><b>How to do better</b><ul style="margin:4px 0 0 18px;padding:0;">' + d.tips.map(function(x){ return '<li>' + esc(x) + '</li>'; }).join('') + '</ul></div>'
      + (d.next_tier ? '<div class="card">Next tier: <b>' + esc(d.next_tier.name) + '</b>, target ' + d.next_tier.target_active + ' active customers.</div>' : '')
      + (d.log && d.log.length ? '<div class="card"><b>Messages</b>' + d.log.map(function(l){ return '<div style="margin-top:4px;">' + esc(String(l.created_at).slice(0, 10)) + ': ' + esc(l.message) + '</div>'; }).join('') + '</div>' : ''));
    var cp = document.getElementById('amCopy'); if (cp) cp.onclick = function(){ try { navigator.clipboard.writeText(d.link); toast('Link copied'); } catch (e) { toast(d.link); } };
    var cb = document.getElementById('amCap'); if (cb) cb.onclick = function(){ j('/api/ambassador/materials').then(function(r){ if (!r.success) return; document.getElementById('amCaps').innerHTML = r.captions.map(function(c, i){ return '<div class="card" style="margin-top:6px;">' + esc(c) + '<br><a href="https://wa.me/?text=' + encodeURIComponent(c) + '" target="_blank" rel="noopener">Share on WhatsApp</a></div>'; }).join(''); }); };
  }
  function load(){ j('/api/ambassador/me').then(function(d){ if (!d.success) return body('<h3>Ambassador</h3><div class="card">Please sign in first.</div>'); if (!d.enabled && !d.applied) return body('<h3>Ambassador</h3><div class="card">The programme is not open yet.</div>'); if (!d.applied) return applyForm(); home(d); }); }
  function open(){ ensure().classList.add('on'); body('Loading…'); load(); }
  function card(){
    var zone = document.getElementById('n3Discover'); if (!zone) return false; if (document.getElementById('n3amCard')) return true;
    var b = document.createElement('button'); b.type = 'button'; b.id = 'n3amCard'; b.className = 'contact-btn';
    b.innerHTML = '<span style="width:38px;height:38px;border-radius:50%;flex:none;display:grid;place-items:center;color:#fff;font-size:18px;background:radial-gradient(circle at 35% 28%,#f9a8d4,#db2777)">★</span><span style="flex:1;min-width:0"><b style="display:block;font-size:15px">Earn as an ambassador</b><span style="display:block;font-size:12.5px;opacity:.75">Bring customers and earn from their purchases</span></span><span aria-hidden="true" style="opacity:.6;font-size:20px">›</span>';
    b.onclick = open; zone.appendChild(b); return true;
  }
  function boot(){ j('/api/ambassador/config').then(function(c){ if (!c || !c.success || !c.enabled) return; CFG = c; window.Net365Ambassador = {open: open}; var n = 0; (function t(){ if (card() || ++n > 20) return; setTimeout(t, 400); })(); try { if (/[?&]ambassador=1\b/.test(location.search)) setTimeout(open, 900); } catch (e) {} }); }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
"""
