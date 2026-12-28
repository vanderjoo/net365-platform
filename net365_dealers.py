"""
Net365 Dealers (Phase 1): sign-up, approval, commission rates, commission ledger, spend-only commission.

Scope (what is built, and what is deliberately NOT)
---------------------------------------------------
Built:   dealer sign-up (web, mobile, bots via the same API) -> admin approval; tiers; commission rates
         set in admin (per tier and service, or per dealer); a ledger fed only by orders that were
         actually delivered; commission reversed if the order is refunded; commission can be spent
         (moved into the dealer's Net365 wallet to pay for the next purchase, all or part);
         a customer book; one optional referral bonus level; admin adjustments with an audit trail.
NOT built on purpose: cash withdrawal of commission, multi-level overrides, stored-value outside Net365.
         Those need a licensed partner / legal sign-off first.

Money safety
------------
* Commission is created by a background sweep from the transactions table, never from inside the
  payment code, so it cannot slow or break a payment. UNIQUE(kind, reference) makes it idempotent.
* A commission only exists for a delivered order. A refunded order removes it.
* Spending commission writes the ledger row first, then credits the wallet, and rolls the row back
  if the wallet credit fails.
"""
import json
import logging
import os
import re
import threading
import time
import uuid
from datetime import datetime, timedelta

from flask import Response, g, jsonify, request

logger = logging.getLogger("net365.dealers")

NOT_ORDERS = ("wallet_funding", "reward", "referral", "transfer", "withdrawal", "payout", "crowdfund")
CATEGORIES = [
    ("airtime", "Airtime"), ("data", "Data"), ("cable", "Cable TV"), ("electricity", "Electricity"),
    ("pins", "WAEC / JAMB pins"), ("other", "Other services"),
]
CAT_KEYS = [c[0] for c in CATEGORIES]
DEFAULT_RATES = {"airtime": 2.0, "data": 2.0, "cable": 1.0, "electricity": 0.5, "pins": 1.0, "other": 0.5}
DEFAULT_TIERS = [("Standard", 0), ("Silver", 500000), ("Gold", 2000000)]
DEFAULT_SETTINGS = {
    "enabled": "1",             # dealer programme on/off (sign-up and new commission)
    "hold_hours": "6",          # commission is "pending" this long after delivery (refund window)
    "min_use": "100",           # smallest amount that can be moved to the wallet
    "daily_use_cap": "200000",  # most commission that can be moved to the wallet per dealer per day (0 = no cap)
    "max_per_tx": "0",          # cap on commission from one order (0 = no cap)
    "auto_tier": "0",           # 1 = tier follows the last 30 days of sales unless admin locked it
    "referral_bonus": "0",      # naira bonus for the referring dealer (0 = off)
    "referral_min_order": "1000",
}
FINAL_BAD = ("refunded", "reversed")


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _money(x):
    try:
        return round(float(x or 0), 2)
    except (TypeError, ValueError):
        return 0.0


def dealer_code(uid):
    try:
        return "N365-D%06d" % int(uid)
    except (TypeError, ValueError):
        return "N365-D" + re.sub(r"\W", "", str(uid))[:8].upper()


def categorize(tx_type, payload):
    p = payload if isinstance(payload, dict) else {}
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


def init_dealers(app, db, admin_required, login_required, decrypt_payload=None, encrypt=None, decrypt=None,
                 notify=None, bot_required=None, **_ignored):
    """notify(user_id, title, message) -> optional in-app notification."""
    enc = encrypt or (lambda s: s)
    dec = decrypt or (lambda s: s)

    def conn():
        c = db.get_db_connection()
        try:
            c.execute("PRAGMA busy_timeout=8000")
        except Exception:
            pass
        return c

    # ---------------- tables ----------------
    def _setup():
        c = conn()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS dealers (
            user_id TEXT PRIMARY KEY, status TEXT DEFAULT 'pending', tier TEXT DEFAULT 'Standard',
            tier_locked INTEGER DEFAULT 0, business_name TEXT, address TEXT, state TEXT, phone TEXT,
            kyc_level INTEGER DEFAULT 1, source TEXT, referred_by TEXT, rate_override TEXT,
            note TEXT, applied_at TEXT, approved_at TEXT, decided_by TEXT, updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS dealer_rates (
            tier TEXT, category TEXT, rate_type TEXT DEFAULT 'percent', value REAL DEFAULT 0,
            PRIMARY KEY (tier, category)
        );
        CREATE TABLE IF NOT EXISTS dealer_tiers (name TEXT PRIMARY KEY, min_sales_30d REAL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS dealer_settings (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS dealer_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT, dealer_id TEXT NOT NULL, kind TEXT NOT NULL,
            reference TEXT NOT NULL, category TEXT, base_amount REAL, rate_desc TEXT,
            amount REAL NOT NULL, status TEXT DEFAULT 'ok', available_at TEXT, note TEXT, created_at TEXT,
            UNIQUE(kind, reference)
        );
        CREATE INDEX IF NOT EXISTS ix_dledger_dealer ON dealer_ledger(dealer_id, created_at);
        CREATE TABLE IF NOT EXISTS dealer_customers (
            id INTEGER PRIMARY KEY AUTOINCREMENT, dealer_id TEXT NOT NULL, name TEXT, phone TEXT,
            network TEXT, disco TEXT, meter TEXT, notes TEXT, created_at TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_dcust_dealer ON dealer_customers(dealer_id);
        CREATE TABLE IF NOT EXISTS dealer_audit (
            id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor TEXT, dealer_id TEXT, action TEXT, detail TEXT
        );
        CREATE TABLE IF NOT EXISTS dealer_meta (k TEXT PRIMARY KEY, v TEXT);
        """)
        for t, m in DEFAULT_TIERS:
            c.execute("INSERT OR IGNORE INTO dealer_tiers(name, min_sales_30d) VALUES(?,?)", (t, m))
            for cat in CAT_KEYS:
                c.execute("INSERT OR IGNORE INTO dealer_rates(tier, category, rate_type, value) VALUES(?,?,?,?)",
                          (t, cat, "percent", DEFAULT_RATES[cat]))
        for k, v in DEFAULT_SETTINGS.items():
            c.execute("INSERT OR IGNORE INTO dealer_settings(k, v) VALUES(?,?)", (k, v))
        c.commit()

    try:
        _setup()
    except Exception as e:
        logger.error(f"Dealer tables could not be created: {e}")

    def setting(k, c=None):
        c = c or conn()
        r = c.execute("SELECT v FROM dealer_settings WHERE k=?", (k,)).fetchone()
        return r[0] if r else DEFAULT_SETTINGS.get(k, "")

    def fsetting(k, c=None):
        try:
            return float(setting(k, c))
        except (TypeError, ValueError):
            return float(DEFAULT_SETTINGS.get(k) or 0)

    def audit(c, actor, dealer_id, action, detail=""):
        c.execute("INSERT INTO dealer_audit(at, actor, dealer_id, action, detail) VALUES(?,?,?,?,?)",
                  (_now(), actor, str(dealer_id), action, str(detail)[:500]))

    # ---------------- rates ----------------
    def rate_for(c, dealer_row, category):
        """-> (type, value). Dealer override > tier+category > Standard+category."""
        try:
            ov = json.loads(dealer_row["rate_override"] or "{}") if dealer_row["rate_override"] else {}
        except Exception:
            ov = {}
        o = ov.get(category)
        if isinstance(o, dict) and "value" in o:
            return (o.get("type") or "percent"), _money(o.get("value"))
        for tier in (dealer_row["tier"], "Standard"):
            r = c.execute("SELECT rate_type, value FROM dealer_rates WHERE tier=? AND category=?", (tier, category)).fetchone()
            if r:
                return r[0], _money(r[1])
        return "percent", 0.0

    def commission_for(c, dealer_row, category, base):
        rtype, val = rate_for(c, dealer_row, category)
        amt = round(base * val / 100.0, 2) if rtype == "percent" else val
        cap = fsetting("max_per_tx", c)
        if cap > 0:
            amt = min(amt, cap)
        desc = f"{val:g}%" if rtype == "percent" else f"₦{val:g} flat"
        return max(0.0, amt), desc

    # ---------------- balances ----------------
    def balances(c, uid):
        now = _now()
        uid = str(uid)
        pos_av = c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND amount>0 AND status='ok' AND available_at<=?", (uid, now)).fetchone()[0]
        pend = c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND amount>0 AND status='ok' AND available_at>?", (uid, now)).fetchone()[0]
        neg = c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND amount<0 AND status='ok'", (uid,)).fetchone()[0]
        earned = c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND amount>0 AND status='ok'", (uid,)).fetchone()[0]
        used = -c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND kind='use' AND status='ok'", (uid,)).fetchone()[0]
        return {"available": round(pos_av + neg, 2), "pending": round(pend, 2),
                "lifetime_earned": round(earned, 2), "spent": round(used, 2)}

    def dealer_row(c, uid):
        c.row_factory = __import__("sqlite3").Row
        return c.execute("SELECT * FROM dealers WHERE user_id=?", (str(uid),)).fetchone()

    # ---------------- background accrual ----------------
    def _take_lock(c, seconds):
        c.execute("INSERT OR IGNORE INTO dealer_meta(k, v) VALUES('lock','0')")
        cur = c.execute("UPDATE dealer_meta SET v=? WHERE k='lock' AND CAST(v AS REAL) < ?", (str(time.time()), time.time() - seconds))
        c.commit()
        return cur.rowcount == 1

    def accrue(limit=200):
        """Create commission for delivered orders, reverse it for refunded ones, update tiers."""
        c = conn()
        c.row_factory = __import__("sqlite3").Row
        made = rev = 0
        if setting("enabled", c) == "1":
            ph = ",".join("?" * len(NOT_ORDERS))
            rows = c.execute(
                "SELECT t.reference, t.tx_type, t.amount, t.currency, t.payload, t.user_id, "
                "d.user_id AS did, d.tier, d.rate_override, d.referred_by FROM transactions t "
                "JOIN dealers d ON CAST(d.user_id AS TEXT) = CAST(t.user_id AS TEXT) "
                "WHERE d.status='approved' AND t.created_at >= d.approved_at "
                "AND LOWER(t.status) IN ('fulfilled','completed') "
                f"AND LOWER(COALESCE(t.tx_type,'')) NOT IN ({ph}) AND UPPER(COALESCE(t.currency,'NGN'))='NGN' "
                "AND t.created_at >= datetime('now','-30 days') "
                "AND NOT EXISTS (SELECT 1 FROM dealer_ledger l WHERE l.kind='commission' AND l.reference = t.reference) "
                "ORDER BY t.created_at LIMIT ?", (*NOT_ORDERS, limit)).fetchall()
            hold = fsetting("hold_hours", c)
            for r in rows:
                payload = {}
                try:
                    p = r["payload"]
                    if p and decrypt_payload:
                        payload = decrypt_payload(p) or {}
                    elif p:
                        payload = json.loads(p)
                except Exception:
                    payload = {}
                base = _money(payload.get("service_amount")) or max(0.0, _money(r["amount"]) - _money(payload.get("fee_amount")))
                cat = categorize(r["tx_type"], payload)
                amt, desc = commission_for(c, r, cat, base)
                avail = (datetime.utcnow() + timedelta(hours=hold)).strftime("%Y-%m-%d %H:%M:%S")
                try:
                    c.execute("INSERT INTO dealer_ledger(dealer_id, kind, reference, category, base_amount, rate_desc, amount, status, available_at, created_at) "
                              "VALUES(?,?,?,?,?,?,?,?,?,?)", (str(r["did"]), "commission", r["reference"], cat, base, desc, amt, "ok", avail, _now()))
                    made += 1
                    _maybe_referral(c, r, base)
                except Exception as e:
                    if "UNIQUE" not in str(e):
                        logger.warning(f"Commission insert failed for {r['reference']}: {e}")
            c.commit()
        # refunded orders take their commission back
        for l in c.execute(
                "SELECT l.id FROM dealer_ledger l JOIN transactions t ON t.reference = l.reference "
                "WHERE l.kind='commission' AND l.status='ok' AND l.amount>0 AND LOWER(t.status) IN ('refunded','reversed') LIMIT 100").fetchall():
            c.execute("UPDATE dealer_ledger SET status='reversed', note='Order refunded' WHERE id=?", (l[0],))
            rev += 1
        c.commit()
        if setting("auto_tier", c) == "1":
            _auto_tiers(c)
        return {"created": made, "reversed": rev}

    def _maybe_referral(c, r, base):
        bonus = fsetting("referral_bonus", c)
        ref_code = str(r["referred_by"] or "").strip()
        if bonus <= 0 or not ref_code or base < fsetting("referral_min_order", c):
            return
        m = re.fullmatch(r"N365-D0*(\d+)", ref_code.upper())
        if not m:
            return
        ref_uid = m.group(1)
        if ref_uid == str(r["did"]):
            return
        parent = c.execute("SELECT status FROM dealers WHERE user_id=?", (ref_uid,)).fetchone()
        if not parent or parent[0] != "approved":
            return
        hold = fsetting("hold_hours", c)
        avail = (datetime.utcnow() + timedelta(hours=hold)).strftime("%Y-%m-%d %H:%M:%S")
        try:   # reference is the referred dealer, so the bonus can only ever be paid once per recruited dealer
            c.execute("INSERT INTO dealer_ledger(dealer_id, kind, reference, category, base_amount, rate_desc, amount, status, available_at, note, created_at) "
                      "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (ref_uid, "referral", f"REF-{r['did']}", "referral", base, "bonus", bonus, "ok", avail,
                                                        f"First sale of recruited dealer {dealer_code(r['did'])}", _now()))
        except Exception:
            pass

    def _auto_tiers(c):
        tiers = c.execute("SELECT name, min_sales_30d FROM dealer_tiers ORDER BY min_sales_30d DESC").fetchall()
        ph = ",".join("?" * len(NOT_ORDERS))
        for d in c.execute("SELECT user_id, tier FROM dealers WHERE status='approved' AND tier_locked=0").fetchall():
            tot = c.execute(f"SELECT COALESCE(SUM(amount),0) FROM transactions WHERE CAST(user_id AS TEXT)=? AND LOWER(status) IN ('fulfilled','completed') "
                            f"AND LOWER(COALESCE(tx_type,'')) NOT IN ({ph}) AND created_at >= datetime('now','-30 days')", (str(d[0]), *NOT_ORDERS)).fetchone()[0]
            new = next((t[0] for t in tiers if tot >= (t[1] or 0)), "Standard")
            if new != d[1]:
                c.execute("UPDATE dealers SET tier=?, updated_at=? WHERE user_id=?", (new, _now(), d[0]))
        c.commit()

    def _loop():
        time.sleep(60)
        every = max(60, int(os.getenv("DEALERS_SWEEP_SEC", "120")))
        while True:
            try:
                c = conn()
                if _take_lock(c, every - 10):
                    accrue()
            except Exception as e:
                logger.warning(f"Dealer commission sweep error: {e}")
            time.sleep(every)

    if os.getenv("DEALERS_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on"):
        threading.Thread(target=_loop, daemon=True, name="dealer-commission").start()
        logger.info("Dealer commission sweep started")

    # ---------------- helpers for routes ----------------
    def _uid():
        return str(g.current_user_id)

    def _json():
        return request.get_json(silent=True) or {}

    def _approved(c, uid):
        r = dealer_row(c, uid)
        return r if r and r["status"] == "approved" and setting("enabled", c) == "1" else None

    def _public(r, c, with_rates=True):
        uid = r["user_id"]
        out = {
            "dealer_id": dealer_code(uid), "status": r["status"], "tier": r["tier"], "business_name": r["business_name"],
            "address": r["address"], "state": r["state"], "kyc_level": r["kyc_level"], "applied_at": r["applied_at"],
            "approved_at": r["approved_at"], "note": r["note"] if r["status"] in ("rejected", "suspended") else None,
        }
        if r["status"] == "approved":
            out["balances"] = balances(c, uid)
            if with_rates:
                out["rates"] = {cat: dict(zip(("type", "value"), rate_for(c, r, cat))) for cat in CAT_KEYS}
        return out

    # ---------------- dealer routes (web, mobile and the bots use the same ones) ----------------
    @app.route("/api/dealer/me", methods=["GET"], endpoint="dealer_me")
    @login_required
    def dealer_me():
        c = conn()
        r = dealer_row(c, _uid())
        prog = setting("enabled", c) == "1"
        if not r:
            return jsonify({"success": True, "is_dealer": False, "programme_open": prog,
                            "rates_preview": {cat: dict(zip(("type", "value"), rate_for(c, {"rate_override": None, "tier": "Standard"}, cat))) for cat in CAT_KEYS},
                            "categories": CATEGORIES})
        return jsonify({"success": True, "is_dealer": True, "programme_open": prog, "dealer": _public(r, c), "categories": CATEGORIES,
                        "min_use": fsetting("min_use", c)})

    @app.route("/api/dealer/apply", methods=["POST"], endpoint="dealer_apply")
    @login_required
    def dealer_apply():
        c = conn()
        if setting("enabled", c) != "1":
            return jsonify({"success": False, "error": "Dealer sign-up is closed right now."}), 403
        d = _json()
        uid = _uid()
        name = re.sub(r"\s+", " ", str(d.get("business_name") or "")).strip()[:100]
        if len(name) < 2:
            return jsonify({"success": False, "error": "Enter your business or trading name."}), 400
        addr = str(d.get("address") or "").strip()[:200]
        state = str(d.get("state") or "").strip()[:40]
        phone = re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:20]
        src = str(d.get("source") or "web").lower()
        src = src if src in ("web", "mobile", "telegram", "whatsapp", "index") else "web"
        ref = str(d.get("referral_code") or "").strip().upper()
        ref = ref if re.fullmatch(r"N365-D\d{1,10}", ref) and ref != dealer_code(uid) else None
        existing = dealer_row(c, uid)
        if existing and existing["status"] in ("approved", "pending", "suspended"):
            return jsonify({"success": True, "already": True, "dealer": _public(existing, c, False)})
        try:
            if existing:   # a rejected applicant may apply again
                c.execute("UPDATE dealers SET status='pending', business_name=?, address=?, state=?, phone=?, source=?, referred_by=COALESCE(?, referred_by), "
                          "applied_at=?, updated_at=?, note=NULL WHERE user_id=?", (name, addr, state, phone, src, ref, _now(), _now(), uid))
            else:
                c.execute("INSERT INTO dealers(user_id, status, tier, business_name, address, state, phone, source, referred_by, applied_at, updated_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?)", (uid, "pending", "Standard", name, addr, state, phone, src, ref, _now(), _now()))
            audit(c, "user", uid, "apply", f"{name} via {src}")
            c.commit()
        except Exception as e:
            logger.exception("Dealer apply failed")
            return jsonify({"success": False, "error": "Could not save your application. Try again."}), 500
        return jsonify({"success": True, "dealer": _public(dealer_row(c, uid), c, False)})

    @app.route("/api/dealer/ledger", methods=["GET"], endpoint="dealer_ledger")
    @login_required
    def dealer_ledger_route():
        c = conn()
        if not _approved(c, _uid()):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        lim = max(1, min(int(request.args.get("limit", 50) or 50), 200))
        off = max(0, int(request.args.get("offset", 0) or 0))
        rows = c.execute("SELECT kind, reference, category, base_amount, rate_desc, amount, status, available_at, note, created_at FROM dealer_ledger "
                         "WHERE dealer_id=? AND status != 'failed' ORDER BY id DESC LIMIT ? OFFSET ?", (_uid(), lim, off)).fetchall()
        keys = ["kind", "reference", "category", "base_amount", "rate", "amount", "status", "available_at", "note", "created_at"]
        now = _now()
        out = []
        for r in rows:
            x = dict(zip(keys, r))
            x["state"] = ("reversed" if x["status"] == "reversed" else "pending" if (x["amount"] > 0 and (x["available_at"] or "") > now) else "available" if x["amount"] > 0 else "spent")
            out.append(x)
        return jsonify({"success": True, "entries": out})

    @app.route("/api/dealer/performance", methods=["GET"], endpoint="dealer_performance")
    @login_required
    def dealer_performance():
        c = conn()
        r = _approved(c, _uid())
        if not r:
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        uid = _uid()
        ph = ",".join("?" * len(NOT_ORDERS))
        out = {"success": True, "periods": {}}
        for label, days in (("today", 1), ("week", 7), ("month", 30)):
            cutoff = f"datetime('now','-{days} days')" if days > 1 else "date('now')"
            s = c.execute(f"SELECT COUNT(*), COALESCE(SUM(amount),0) FROM transactions WHERE CAST(user_id AS TEXT)=? AND LOWER(status) IN ('fulfilled','completed') "
                          f"AND LOWER(COALESCE(tx_type,'')) NOT IN ({ph}) AND created_at >= {cutoff}", (uid, *NOT_ORDERS)).fetchone()
            f = c.execute(f"SELECT COUNT(*) FROM transactions WHERE CAST(user_id AS TEXT)=? AND LOWER(status) IN ('failed','fulfillment_failed','refunded') "
                          f"AND LOWER(COALESCE(tx_type,'')) NOT IN ({ph}) AND created_at >= {cutoff}", (uid, *NOT_ORDERS)).fetchone()[0]
            cm = c.execute(f"SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND amount>0 AND status='ok' AND created_at >= {cutoff}", (uid,)).fetchone()[0]
            out["periods"][label] = {"orders": s[0], "sales": round(s[1], 2), "failed": f, "commission": round(cm, 2)}
        by = c.execute("SELECT category, COALESCE(SUM(amount),0), COUNT(*) FROM dealer_ledger WHERE dealer_id=? AND kind='commission' AND status='ok' AND amount>0 "
                       "GROUP BY category ORDER BY 2 DESC", (uid,)).fetchall()
        out["by_category"] = [{"category": b[0], "commission": round(b[1], 2), "orders": b[2]} for b in by]
        out["customers"] = c.execute("SELECT COUNT(*) FROM dealer_customers WHERE dealer_id=?", (uid,)).fetchone()[0]
        out["balances"] = balances(c, uid)
        out["tier"] = r["tier"]
        return jsonify(out)

    @app.route("/api/dealer/rate-preview", methods=["GET"], endpoint="dealer_rate_preview")
    @login_required
    def dealer_rate_preview():
        """For the bot's order summary: 'Your commission: N150'."""
        c = conn()
        r = _approved(c, _uid())
        if not r:
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        cat = request.args.get("category", "other")
        cat = cat if cat in CAT_KEYS else "other"
        amt, desc = commission_for(c, r, cat, _money(request.args.get("amount")))
        return jsonify({"success": True, "category": cat, "commission": amt, "rate": desc})

    @app.route("/api/dealer/use-commission", methods=["POST"], endpoint="dealer_use_commission")
    @login_required
    def dealer_use_commission():
        """Move commission into the dealer's Net365 wallet to pay for the next purchase (all or part)."""
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        d = _json()
        if d.get("all") is True:
            amt = balances(c, uid)["available"]
        else:
            try:
                amt = round(float(d.get("amount")), 2)
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "Enter an amount"}), 400
        mn = fsetting("min_use", c)
        if amt < max(mn, 0.01):
            return jsonify({"success": False, "error": f"The smallest amount you can use is ₦{mn:g}"}), 400
        ref = "DUSE-" + uuid.uuid4().hex[:16].upper()
        try:
            c.execute("BEGIN IMMEDIATE")
            bal = balances(c, uid)["available"]
            if amt > bal + 0.001:
                c.execute("ROLLBACK")
                return jsonify({"success": False, "error": f"You only have ₦{bal:,.2f} available"}), 400
            cap = fsetting("daily_use_cap", c)
            if cap > 0:
                today = -c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE dealer_id=? AND kind='use' AND status='ok' AND created_at >= date('now')", (uid,)).fetchone()[0]
                if today + amt > cap + 0.001:
                    c.execute("ROLLBACK")
                    return jsonify({"success": False, "error": f"Daily limit is ₦{cap:,.0f}. You can still use ₦{max(0, cap - today):,.0f} today."}), 400
            c.execute("INSERT INTO dealer_ledger(dealer_id, kind, reference, category, amount, status, note, created_at, available_at) VALUES(?,?,?,?,?,?,?,?,?)",
                      (uid, "use", ref, "wallet", -amt, "ok", "Moved to wallet", _now(), _now()))
            c.execute("COMMIT")
        except Exception as e:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            logger.exception("Dealer use-commission ledger step failed")
            return jsonify({"success": False, "error": "Could not complete this. Nothing was taken."}), 500
        ok = False
        try:
            db.ensure_wallet(uid, "NGN")
            res = db.credit_wallet(user_id=uid, amount=amt, currency="NGN", description="Dealer commission moved to wallet",
                                   reference=ref, metadata={"source": "dealer_commission"})
            ok = bool(res and res.get("success"))
        except Exception:
            logger.exception("Dealer wallet credit failed")
        if not ok:
            c.execute("UPDATE dealer_ledger SET status='failed', note='Wallet credit failed, rolled back' WHERE reference=? AND kind='use'", (ref,))
            c.commit()
            return jsonify({"success": False, "error": "Could not add it to your wallet. Your commission is unchanged."}), 502
        audit(c, "dealer", uid, "use_commission", f"{amt} -> wallet {ref}")
        c.commit()
        wal = None
        try:
            w = db.get_wallet(uid, "NGN") or {}
            wal = w.get("balance")
        except Exception:
            pass
        return jsonify({"success": True, "moved": amt, "wallet_balance": wal, "balances": balances(c, uid), "reference": ref})

    # ---- customer book ----
    def _cust_out(r):
        return {"id": r[0], "name": r[1], "phone": dec(r[2]) if r[2] else "", "network": r[3], "disco": r[4],
                "meter": dec(r[5]) if r[5] else "", "notes": r[6], "created_at": r[7]}

    @app.route("/api/dealer/customers", methods=["GET"], endpoint="dealer_customers")
    @login_required
    def dealer_customers():
        c = conn()
        if not _approved(c, _uid()):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        q = str(request.args.get("q") or "").strip().lower()
        rows = c.execute("SELECT id, name, phone, network, disco, meter, notes, created_at FROM dealer_customers WHERE dealer_id=? ORDER BY id DESC LIMIT 500", (_uid(),)).fetchall()
        out = [_cust_out(r) for r in rows]
        if q:
            out = [x for x in out if q in (x["name"] or "").lower() or q in x["phone"]]
        return jsonify({"success": True, "customers": out[:200]})

    @app.route("/api/dealer/customers", methods=["POST"], endpoint="dealer_customer_add")
    @login_required
    def dealer_customer_add():
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        d = _json()
        name = re.sub(r"\s+", " ", str(d.get("name") or "")).strip()[:80]
        phone = re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:16]
        if not name or not (len(phone) >= 10 or d.get("meter")):
            return jsonify({"success": False, "error": "Enter a name and a phone number or meter number"}), 400
        if c.execute("SELECT COUNT(*) FROM dealer_customers WHERE dealer_id=?", (uid,)).fetchone()[0] >= 2000:
            return jsonify({"success": False, "error": "Customer book is full"}), 400
        meter = re.sub(r"\D", "", str(d.get("meter") or ""))[:20]
        cur = c.execute("INSERT INTO dealer_customers(dealer_id, name, phone, network, disco, meter, notes, created_at) VALUES(?,?,?,?,?,?,?,?)",
                        (uid, name, enc(phone) if phone else "", str(d.get("network") or "")[:20], str(d.get("disco") or "")[:40],
                         enc(meter) if meter else "", str(d.get("notes") or "")[:200], _now()))
        c.commit()
        return jsonify({"success": True, "id": cur.lastrowid})

    @app.route("/api/dealer/customers/<int:cid>", methods=["DELETE"], endpoint="dealer_customer_del")
    @login_required
    def dealer_customer_del(cid):
        c = conn()
        c.execute("DELETE FROM dealer_customers WHERE id=? AND dealer_id=?", (cid, _uid()))
        c.commit()
        return jsonify({"success": True})

    # ---------------- admin routes ----------------
    @app.route("/api/admin/dealers", methods=["GET"], endpoint="admin_dealers")
    @admin_required
    def admin_dealers():
        c = conn()
        c.row_factory = __import__("sqlite3").Row
        status = request.args.get("status") or ""
        q = str(request.args.get("q") or "").strip().lower()
        where, args = [], []
        if status:
            where.append("d.status=?")
            args.append(status)
        rows = c.execute("SELECT d.*, u.email AS u_email, u.full_name AS u_name FROM dealers d LEFT JOIN users u ON CAST(u.id AS TEXT)=d.user_id "
                         + ("WHERE " + " AND ".join(where) if where else "") + " ORDER BY CASE d.status WHEN 'pending' THEN 0 ELSE 1 END, d.applied_at DESC LIMIT 300", args).fetchall() \
            if _has_cols(c, "users", ("email", "full_name")) else \
            c.execute("SELECT d.* FROM dealers d " + ("WHERE " + " AND ".join(where) if where else "") + " ORDER BY CASE d.status WHEN 'pending' THEN 0 ELSE 1 END, d.applied_at DESC LIMIT 300", args).fetchall()
        out = []
        for r in rows:
            k = r.keys()
            email = r["u_email"] if "u_email" in k else ""
            try:
                email = dec(email) if email and str(email).startswith("gAAAAA") else email
            except Exception:
                pass
            x = {"user_id": r["user_id"], "dealer_id": dealer_code(r["user_id"]), "status": r["status"], "tier": r["tier"], "tier_locked": r["tier_locked"],
                 "business_name": r["business_name"], "address": r["address"], "state": r["state"], "phone": r["phone"], "kyc_level": r["kyc_level"],
                 "source": r["source"], "referred_by": r["referred_by"], "applied_at": r["applied_at"], "approved_at": r["approved_at"], "note": r["note"],
                 "name": (r["u_name"] if "u_name" in k else "") or "", "email": email or "", "has_override": bool(r["rate_override"] and r["rate_override"] != "{}")}
            if r["status"] == "approved":
                x["balances"] = balances(c, r["user_id"])
            out.append(x)
        if q:
            out = [x for x in out if q in json.dumps(x, default=str).lower()]
        counts = dict(c.execute("SELECT status, COUNT(*) FROM dealers GROUP BY status").fetchall())
        owed = c.execute("SELECT COALESCE(SUM(amount),0) FROM dealer_ledger WHERE status='ok'").fetchone()[0]
        return jsonify({"success": True, "dealers": out, "counts": counts, "commission_owed": round(owed, 2)})

    def _has_cols(c, table, cols):
        try:
            have = {r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()}
            return all(x in have for x in cols)
        except Exception:
            return False

    @app.route("/api/admin/dealers/<uid>/action", methods=["POST"], endpoint="admin_dealer_action")
    @admin_required
    def admin_dealer_action(uid):
        c = conn()
        r = dealer_row(c, uid)
        if not r:
            return jsonify({"success": False, "error": "Dealer not found"}), 404
        d = _json()
        act = str(d.get("action") or "")
        note = str(d.get("note") or "")[:300]
        if act == "approve":
            c.execute("UPDATE dealers SET status='approved', approved_at=COALESCE(approved_at, ?), updated_at=?, note=NULL WHERE user_id=?", (_now(), _now(), uid))
        elif act == "reject":
            c.execute("UPDATE dealers SET status='rejected', note=?, updated_at=? WHERE user_id=?", (note or "Not approved", _now(), uid))
        elif act == "suspend":
            c.execute("UPDATE dealers SET status='suspended', note=?, updated_at=? WHERE user_id=?", (note or "Suspended", _now(), uid))
        elif act == "reinstate":
            c.execute("UPDATE dealers SET status='approved', note=NULL, updated_at=? WHERE user_id=?", (_now(), uid))
        elif act == "set":
            tier = str(d.get("tier") or r["tier"])
            if not c.execute("SELECT 1 FROM dealer_tiers WHERE name=?", (tier,)).fetchone():
                return jsonify({"success": False, "error": "Unknown tier"}), 400
            try:
                kyc = max(1, min(int(d.get("kyc_level") or r["kyc_level"]), 3))
            except (TypeError, ValueError):
                kyc = r["kyc_level"]
            locked = 1 if (tier != r["tier"] or d.get("tier_locked")) else r["tier_locked"]
            if "tier_locked" in d:
                locked = 1 if d.get("tier_locked") else 0
            ov = d.get("rate_override")
            ov_json = r["rate_override"]
            if isinstance(ov, dict):
                clean = {}
                for k, v in ov.items():
                    if k in CAT_KEYS and isinstance(v, dict) and str(v.get("value", "")) != "":
                        try:
                            val = float(v["value"])
                        except (TypeError, ValueError):
                            continue
                        if 0 <= val <= (100 if v.get("type", "percent") == "percent" else 100000):
                            clean[k] = {"type": "flat" if v.get("type") == "flat" else "percent", "value": val}
                ov_json = json.dumps(clean) if clean else None
            c.execute("UPDATE dealers SET tier=?, tier_locked=?, kyc_level=?, rate_override=?, updated_at=? WHERE user_id=?", (tier, locked, kyc, ov_json, _now(), uid))
        else:
            return jsonify({"success": False, "error": "Unknown action"}), 400
        audit(c, "admin", uid, act, note or json.dumps({k: d.get(k) for k in ("tier", "kyc_level") if k in d}))
        c.commit()
        if notify and act in ("approve", "reject", "suspend", "reinstate"):
            try:
                msg = {"approve": "Your Net365 dealer account is approved. Open the dealer area to start earning commission.",
                       "reject": "Your dealer application was not approved. " + (note or ""),
                       "suspend": "Your dealer account has been suspended. Contact support.", "reinstate": "Your dealer account is active again."}[act]
                notify(uid, "Dealer account", msg)
            except Exception:
                pass
        return jsonify({"success": True})

    @app.route("/api/admin/dealers/<uid>/ledger", methods=["GET"], endpoint="admin_dealer_ledger")
    @admin_required
    def admin_dealer_ledger(uid):
        c = conn()
        rows = c.execute("SELECT kind, reference, category, base_amount, rate_desc, amount, status, available_at, note, created_at FROM dealer_ledger WHERE dealer_id=? ORDER BY id DESC LIMIT 200", (str(uid),)).fetchall()
        keys = ["kind", "reference", "category", "base_amount", "rate", "amount", "status", "available_at", "note", "created_at"]
        return jsonify({"success": True, "balances": balances(c, uid), "entries": [dict(zip(keys, r)) for r in rows]})

    @app.route("/api/admin/dealers/<uid>/adjust", methods=["POST"], endpoint="admin_dealer_adjust")
    @admin_required
    def admin_dealer_adjust(uid):
        c = conn()
        if not dealer_row(c, uid):
            return jsonify({"success": False, "error": "Dealer not found"}), 404
        d = _json()
        try:
            amt = round(float(d.get("amount")), 2)
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Enter an amount"}), 400
        note = str(d.get("note") or "").strip()[:200]
        if amt == 0 or abs(amt) > 1_000_000 or len(note) < 5:
            return jsonify({"success": False, "error": "Enter a non-zero amount (up to 1,000,000) and a reason of at least 5 characters"}), 400
        ref = "ADJ-" + uuid.uuid4().hex[:12].upper()
        c.execute("INSERT INTO dealer_ledger(dealer_id, kind, reference, category, amount, status, available_at, note, created_at) VALUES(?,?,?,?,?,?,?,?,?)",
                  (str(uid), "adjust", ref, "adjust", amt, "ok", _now(), note, _now()))
        audit(c, "admin", uid, "adjust", f"{amt}: {note}")
        c.commit()
        return jsonify({"success": True, "balances": balances(c, uid)})

    @app.route("/api/admin/dealers/rates", methods=["GET"], endpoint="admin_dealer_rates")
    @admin_required
    def admin_dealer_rates():
        c = conn()
        tiers = [{"name": t[0], "min_sales_30d": t[1]} for t in c.execute("SELECT name, min_sales_30d FROM dealer_tiers ORDER BY min_sales_30d").fetchall()]
        rates = {}
        for t, cat, ty, v in c.execute("SELECT tier, category, rate_type, value FROM dealer_rates").fetchall():
            rates.setdefault(t, {})[cat] = {"type": ty, "value": v}
        st = {k: setting(k, c) for k in DEFAULT_SETTINGS}
        return jsonify({"success": True, "tiers": tiers, "rates": rates, "categories": CATEGORIES, "settings": st})

    @app.route("/api/admin/dealers/rates", methods=["POST"], endpoint="admin_dealer_rates_save")
    @admin_required
    def admin_dealer_rates_save():
        c = conn()
        d = _json()
        names = {t[0] for t in c.execute("SELECT name FROM dealer_tiers").fetchall()}
        for tier, cats in (d.get("rates") or {}).items():
            if tier not in names or not isinstance(cats, dict):
                continue
            for cat, v in cats.items():
                if cat not in CAT_KEYS or not isinstance(v, dict):
                    continue
                try:
                    val = float(v.get("value"))
                except (TypeError, ValueError):
                    return jsonify({"success": False, "error": f"Invalid rate for {tier} / {cat}"}), 400
                ty = "flat" if v.get("type") == "flat" else "percent"
                if val < 0 or (ty == "percent" and val > 20) or (ty == "flat" and val > 5000):
                    return jsonify({"success": False, "error": f"{tier} / {cat}: a percentage must be 0 to 20, a flat amount 0 to 5000"}), 400
                c.execute("INSERT INTO dealer_rates(tier, category, rate_type, value) VALUES(?,?,?,?) ON CONFLICT(tier, category) DO UPDATE SET rate_type=excluded.rate_type, value=excluded.value", (tier, cat, ty, val))
        for tr in (d.get("tiers") or []):
            try:
                nm = re.sub(r"[^A-Za-z0-9 _-]", "", str(tr.get("name") or "")).strip()[:20]
                ms = max(0.0, float(tr.get("min_sales_30d") or 0))
            except (TypeError, ValueError, AttributeError):
                continue
            if nm and nm != "Standard":
                c.execute("INSERT INTO dealer_tiers(name, min_sales_30d) VALUES(?,?) ON CONFLICT(name) DO UPDATE SET min_sales_30d=excluded.min_sales_30d", (nm, ms))
                for cat in CAT_KEYS:
                    c.execute("INSERT OR IGNORE INTO dealer_rates(tier, category, rate_type, value) SELECT ?, ?, rate_type, value FROM dealer_rates WHERE tier='Standard' AND category=?", (nm, cat, cat))
        st = d.get("settings") or {}
        lim = {"hold_hours": (0, 720), "min_use": (1, 100000), "daily_use_cap": (0, 10_000_000), "max_per_tx": (0, 100000),
               "referral_bonus": (0, 10000), "referral_min_order": (0, 1_000_000)}
        for k, v in st.items():
            if k not in DEFAULT_SETTINGS:
                continue
            if k in ("enabled", "auto_tier"):
                v = "1" if str(v) in ("1", "true", "True", "on") else "0"
            else:
                try:
                    f = float(v)
                except (TypeError, ValueError):
                    return jsonify({"success": False, "error": f"Invalid value for {k}"}), 400
                lo, hi = lim.get(k, (0, 1e9))
                if f < lo or f > hi:
                    return jsonify({"success": False, "error": f"{k} must be between {lo:g} and {hi:g}"}), 400
                v = str(f)
            c.execute("UPDATE dealer_settings SET v=? WHERE k=?", (v, k))
        audit(c, "admin", "-", "rates_saved", "")
        c.commit()
        return jsonify({"success": True})

    @app.route("/api/admin/dealers/sweep", methods=["POST"], endpoint="admin_dealer_sweep")
    @admin_required
    def admin_dealer_sweep():
        try:
            return jsonify({"success": True, **accrue(400)})
        except Exception as e:
            logger.exception("Manual dealer sweep failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500

    @app.route("/admin_dealers.js", methods=["GET"], endpoint="dealers_admin_js")
    def _admin_js():
        return Response(ADMIN_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    @app.route("/net365-dealer.js", methods=["GET"], endpoint="dealers_mobile_js")
    def _mobile_js():
        return Response(MOBILE_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    return {"accrue": accrue, "balances": lambda uid: balances(conn(), uid)}


ADMIN_JS = r"""
(function(){
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function toast(m, t){ if (typeof showToast === 'function') showToast(m, t); else alert(m); }
  var ngn = function(n){ return '₦' + Number(n || 0).toLocaleString(undefined, {maximumFractionDigits: 2}); };
  var STAT = {pending:'#d97706', approved:'#16a34a', rejected:'#94a3b8', suspended:'#c93434'};
  var S = {status:'', q:'', rates:null};
  function post(p, b){ return api(p, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(b || {})}); }
  window.loadDealers = async function(){
    var host = document.getElementById('dealersPanel'); if (!host) return;
    var d = null, r = null;
    try { d = await api('/api/admin/dealers?status=' + encodeURIComponent(S.status) + '&q=' + encodeURIComponent(S.q)); r = await api('/api/admin/dealers/rates'); } catch(e) {}
    if (!d || !d.success || !r || !r.success) { host.innerHTML = '<span style="color:#c93434">Could not load dealers. Make sure net365_dealers.py is on the server.</span>'; return; }
    S.rates = r;
    var c = d.counts || {};
    var chips = [['', 'All'], ['pending', 'Waiting (' + (c.pending || 0) + ')'], ['approved', 'Approved (' + (c.approved || 0) + ')'], ['suspended', 'Suspended'], ['rejected', 'Rejected']].map(function(x){
      return '<button class="btn ' + (S.status === x[0] ? 'btn-primary' : 'btn-secondary') + '" style="padding:4px 10px;font-size:12px;" onclick="dealersFilter(\'' + x[0] + '\')">' + x[1] + '</button>'; }).join(' ');
    var rows = d.dealers.map(function(x){
      var b = x.balances;
      var acts = '';
      if (x.status === 'pending') acts = '<button class="btn btn-primary" style="padding:3px 8px;font-size:12px;" onclick="dealerAct(\'' + x.user_id + '\',\'approve\')">Approve</button> <button class="btn btn-secondary" style="padding:3px 8px;font-size:12px;" onclick="dealerAct(\'' + x.user_id + '\',\'reject\')">Reject</button>';
      else if (x.status === 'approved') acts = '<button class="btn btn-secondary" style="padding:3px 8px;font-size:12px;" onclick="dealerEdit(\'' + x.user_id + '\')">Edit</button> <button class="btn btn-secondary" style="padding:3px 8px;font-size:12px;" onclick="dealerLedger(\'' + x.user_id + '\')">Ledger</button> <button class="btn btn-danger" style="padding:3px 8px;font-size:12px;" onclick="dealerAct(\'' + x.user_id + '\',\'suspend\')">Suspend</button>';
      else if (x.status === 'suspended') acts = '<button class="btn btn-primary" style="padding:3px 8px;font-size:12px;" onclick="dealerAct(\'' + x.user_id + '\',\'reinstate\')">Reinstate</button>';
      else acts = '<button class="btn btn-secondary" style="padding:3px 8px;font-size:12px;" onclick="dealerAct(\'' + x.user_id + '\',\'approve\')">Approve</button>';
      return '<tr style="border-top:1px solid var(--border-color,#e2e8f0);vertical-align:top;"><td style="padding:6px 4px;"><b>' + esc(x.business_name) + '</b><div style="font-size:11px;opacity:.7;">' + esc(x.dealer_id) + ' · ' + esc(x.name || x.email || ('user ' + x.user_id)) + '</div><div style="font-size:11px;opacity:.7;">' + esc(x.phone) + ' ' + esc(x.state) + ' · via ' + esc(x.source) + (x.referred_by ? ' · referred by ' + esc(x.referred_by) : '') + '</div></td>'
        + '<td style="padding:6px 4px;"><span style="color:#fff;background:' + (STAT[x.status] || '#64748b') + ';border-radius:999px;padding:2px 8px;font-size:11px;font-weight:700;">' + esc(x.status) + '</span><div style="font-size:11px;margin-top:3px;">' + esc(x.tier) + (x.tier_locked ? ' 🔒' : '') + ' · KYC L' + x.kyc_level + (x.has_override ? ' · custom rates' : '') + '</div>' + (x.note ? '<div style="font-size:11px;opacity:.7;">' + esc(x.note) + '</div>' : '') + '</td>'
        + '<td style="padding:6px 4px;font-size:12px;">' + (b ? 'Available <b>' + ngn(b.available) + '</b><br>Pending ' + ngn(b.pending) + '<br>Spent ' + ngn(b.spent) : '-') + '</td><td style="padding:6px 4px;white-space:nowrap;">' + acts + '</td></tr>'; }).join('');
    var tiers = r.tiers.map(function(t){ return t.name; });
    var head = '<tr><th style="text-align:left;">Service</th>' + tiers.map(function(t){ return '<th>' + esc(t) + '</th>'; }).join('') + '</tr>';
    var grid = r.categories.map(function(cat){
      return '<tr><td style="padding:4px 6px 4px 0;">' + esc(cat[1]) + '</td>' + tiers.map(function(t){
        var v = (r.rates[t] || {})[cat[0]] || {type:'percent', value:0};
        return '<td style="padding:2px;"><input type="number" step="0.01" min="0" id="dr_' + t + '_' + cat[0] + '" value="' + v.value + '" style="width:64px"><select id="dt_' + t + '_' + cat[0] + '"><option value="percent"' + (v.type === 'percent' ? ' selected' : '') + '>%</option><option value="flat"' + (v.type === 'flat' ? ' selected' : '') + '>₦</option></select></td>'; }).join('') + '</tr>'; }).join('');
    var st = r.settings;
    var num = function(k, w){ return '<input type="number" id="ds_' + k + '" value="' + esc(st[k]) + '" style="width:' + (w || 80) + 'px">'; };
    var chk = function(k, label){ return '<label style="font-size:13px;"><input type="checkbox" id="ds_' + k + '" ' + (st[k] === '1' ? 'checked' : '') + '> ' + label + '</label>'; };
    var tierrows = r.tiers.map(function(t){ return t.name + (t.name === 'Standard' ? '' : ' from ' + ngn(t.min_sales_30d)); }).join(' · ');
    host.innerHTML = '<h3>🤝 Dealers</h3>'
      + '<p style="color:var(--text-secondary);font-size:13px;margin-bottom:8px;">Dealers sign up on the mobile page, the website or the bots, and wait here for approval. A dealer pays by card for each sale; commission is added only after the order is <b>delivered</b>, removed if it is refunded, and can only be <b>spent</b> on Net365 (moved to the dealer\'s wallet). There is no cash withdrawal. Commission owed to dealers right now: <b>' + ngn(d.commission_owed) + '</b>.</p>'
      + '<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px;">' + chips + '<input id="dealerSearch" placeholder="Search name, phone, ID" value="' + esc(S.q) + '" style="flex:1;min-width:140px" onkeydown="if(event.key===\'Enter\')dealersSearch()"><button class="btn btn-secondary" onclick="dealersSearch()">Search</button><button class="btn btn-secondary" onclick="dealersSweep()" title="Normally runs every 2 minutes">Calculate now</button></div>'
      + (rows ? '<div style="overflow-x:auto"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;font-size:12px;opacity:.7;"><th>Dealer</th><th>Status</th><th>Commission</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div style="font-size:13px;opacity:.7;padding:8px 0;">No dealers yet.</div>')
      + '<div style="border-top:1px solid var(--border-color,#e2e8f0);margin-top:14px;padding-top:12px;"><b>Commission rates</b> <span style="font-size:12px;opacity:.7;">(% of the order value, or a flat ₦ per order). Tiers: ' + esc(tierrows) + '</span>'
      + '<div style="overflow-x:auto;margin:8px 0;"><table style="font-size:13px;border-collapse:collapse;">' + head + grid + '</table></div>'
      + '<div style="display:grid;gap:8px;font-size:13px;">'
      + '<div style="display:flex;gap:14px;flex-wrap:wrap;">' + chk('enabled', 'Dealer programme open') + chk('auto_tier', 'Move dealers between tiers by their last 30 days of sales') + '</div>'
      + '<div>Commission becomes usable ' + num('hold_hours', 55) + ' hours after delivery (the refund window). Smallest amount a dealer can use: ₦' + num('min_use', 70) + ' · Daily limit: ₦' + num('daily_use_cap', 90) + ' (0 = none) · Cap per order: ₦' + num('max_per_tx', 70) + ' (0 = none)</div>'
      + '<div>Referral bonus for a dealer who recruits another: ₦' + num('referral_bonus', 70) + ' (0 = off), paid once, when the recruit\'s first delivered order is at least ₦' + num('referral_min_order', 80) + '. One level only.</div>'
      + '<div><button class="btn btn-primary" onclick="dealersSaveRates()">Save rates and rules</button></div></div></div>'
      + '<div id="dealerDetail" style="margin-top:12px;"></div>';
  };
  window.dealersFilter = function(s){ S.status = s; loadDealers(); };
  window.dealersSearch = function(){ S.q = (document.getElementById('dealerSearch') || {}).value || ''; loadDealers(); };
  window.dealersSweep = async function(){ try { var d = await post('/api/admin/dealers/sweep'); toast(d.success ? ('New commission lines: ' + d.created + ', reversed: ' + d.reversed) : (d.error || 'Failed'), d.success ? 'success' : 'error'); } catch(e) { toast(e.message || 'Failed', 'error'); } loadDealers(); };
  window.dealerAct = async function(uid, act){
    var note = '';
    if (act === 'reject' || act === 'suspend') { note = prompt('Reason (the dealer will see this):', '') || ''; if (act === 'suspend' && !confirm('Suspend this dealer? They stop earning and cannot use commission until reinstated.')) return; }
    try { var d = await post('/api/admin/dealers/' + encodeURIComponent(uid) + '/action', {action: act, note: note}); toast(d.success ? 'Done' : (d.error || 'Failed'), d.success ? 'success' : 'error'); } catch(e) { toast(e.message || 'Failed', 'error'); }
    loadDealers();
  };
  window.dealersSaveRates = async function(){
    var r = S.rates, rates = {}, settings = {};
    r.tiers.forEach(function(t){ rates[t.name] = {}; r.categories.forEach(function(cat){ rates[t.name][cat[0]] = {value: document.getElementById('dr_' + t.name + '_' + cat[0]).value, type: document.getElementById('dt_' + t.name + '_' + cat[0]).value}; }); });
    Object.keys(r.settings).forEach(function(k){ var el = document.getElementById('ds_' + k); if (!el) return; settings[k] = el.type === 'checkbox' ? (el.checked ? '1' : '0') : el.value; });
    try { var d = await post('/api/admin/dealers/rates', {rates: rates, settings: settings}); toast(d.success ? 'Saved. Applies to the next orders.' : (d.error || 'Could not save'), d.success ? 'success' : 'error'); } catch(e) { toast(e.message || 'Could not save', 'error'); }
    loadDealers();
  };
  window.dealerEdit = async function(uid){
    var d = await api('/api/admin/dealers?status=approved'); var x = (d.dealers || []).filter(function(y){ return String(y.user_id) === String(uid); })[0]; if (!x) return;
    var r = S.rates, tierOpts = r.tiers.map(function(t){ return '<option' + (t.name === x.tier ? ' selected' : '') + '>' + esc(t.name) + '</option>'; }).join('');
    var ov = r.categories.map(function(cat){ return '<label style="font-size:12px;display:inline-flex;gap:4px;align-items:center;margin-right:8px;">' + esc(cat[1]) + ' <input type="number" step="0.01" id="do_' + cat[0] + '" placeholder="default" style="width:70px"></label>'; }).join('');
    document.getElementById('dealerDetail').innerHTML = '<div class="panel" style="border:1px solid var(--border-color,#e2e8f0);padding:12px;border-radius:8px;"><b>' + esc(x.business_name) + ' (' + esc(x.dealer_id) + ')</b>'
      + '<div style="margin:8px 0;font-size:13px;">Tier <select id="de_tier">' + tierOpts + '</select> <label><input type="checkbox" id="de_lock" ' + (x.tier_locked ? 'checked' : '') + '> keep this tier (no automatic change)</label> · Verification level <select id="de_kyc"><option value="1">1 Phone</option><option value="2">2 Verified</option><option value="3">3 Business</option></select></div>'
      + '<div style="font-size:12px;margin-bottom:6px;">Custom % for this dealer only (leave empty to use the tier rate):</div><div>' + ov + '</div>'
      + '<div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap;"><button class="btn btn-primary" onclick="dealerSaveEdit(\'' + uid + '\')">Save</button><button class="btn btn-secondary" onclick="dealerAdjust(\'' + uid + '\')">Adjust balance…</button></div></div>';
    document.getElementById('de_kyc').value = String(x.kyc_level);
  };
  window.dealerSaveEdit = async function(uid){
    var ov = {}; S.rates.categories.forEach(function(cat){ var v = document.getElementById('do_' + cat[0]).value; if (v !== '') ov[cat[0]] = {type: 'percent', value: v}; });
    try { var d = await post('/api/admin/dealers/' + encodeURIComponent(uid) + '/action', {action: 'set', tier: document.getElementById('de_tier').value, tier_locked: document.getElementById('de_lock').checked, kyc_level: document.getElementById('de_kyc').value, rate_override: ov}); toast(d.success ? 'Saved' : (d.error || 'Failed'), d.success ? 'success' : 'error'); } catch(e) { toast(e.message || 'Failed', 'error'); }
    loadDealers();
  };
  window.dealerAdjust = async function(uid){
    var a = prompt('Amount to add (use a minus sign to remove), in naira:'); if (a === null || a === '') return;
    var n = prompt('Reason (kept in the audit trail, at least 5 characters):'); if (!n) return;
    try { var d = await post('/api/admin/dealers/' + encodeURIComponent(uid) + '/adjust', {amount: a, note: n}); toast(d.success ? 'Adjusted' : (d.error || 'Failed'), d.success ? 'success' : 'error'); } catch(e) { toast(e.message || 'Failed', 'error'); }
    loadDealers();
  };
  window.dealerLedger = async function(uid){
    var d = await api('/api/admin/dealers/' + encodeURIComponent(uid) + '/ledger'); if (!d.success) return;
    var b = d.balances;
    document.getElementById('dealerDetail').innerHTML = '<div class="panel" style="border:1px solid var(--border-color,#e2e8f0);padding:12px;border-radius:8px;"><b>Ledger</b> · available ' + ngn(b.available) + ' · pending ' + ngn(b.pending) + ' · earned ever ' + ngn(b.lifetime_earned) + ' · spent ' + ngn(b.spent)
      + '<div style="max-height:300px;overflow:auto;margin-top:8px;"><table style="width:100%;font-size:12px;border-collapse:collapse;">' + d.entries.map(function(e){
        return '<tr style="border-top:1px solid var(--border-color,#e2e8f0);"><td style="padding:3px;">' + esc(e.created_at) + '</td><td>' + esc(e.kind) + (e.category ? ' · ' + esc(e.category) : '') + '</td><td style="font-family:monospace;">' + esc(e.reference) + '</td><td>' + (e.base_amount ? ngn(e.base_amount) + ' @ ' + esc(e.rate) : esc(e.note || '')) + '</td><td style="text-align:right;color:' + (e.amount < 0 ? '#c93434' : '#16a34a') + ';">' + ngn(e.amount) + '</td><td>' + esc(e.status) + '</td></tr>'; }).join('') + '</table></div></div>';
  };
})();
"""

MOBILE_JS = r"""
(function(){
  if (window.__n365Dealer) return; window.__n365Dealer = 1;
  var ngn = function(n){ return '₦' + Number(n || 0).toLocaleString(undefined, {maximumFractionDigits: 2}); };
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function j(url, body, method){
    var o = {credentials:'include', headers:{'Content-Type':'application/json'}};
    if (body !== undefined) { o.method = method || 'POST'; o.body = JSON.stringify(body); } else if (method) o.method = method;
    return fetch(url, o).then(function(r){ return r.json().catch(function(){ return {success:false, error:'Server error'}; }); });
  }
  function toast(m){ if (typeof window.toast === 'function') window.toast(m); else alert(m); }
  var sheet;
  function ensure(){
    if (sheet) return sheet;
    var st = document.createElement('style');
    st.textContent = '#n3dl{position:fixed;inset:0;z-index:99990;display:none;background:rgba(0,0,0,.5);align-items:flex-end;justify-content:center}#n3dl.on{display:flex}#n3dl .box{background:var(--pg-panel,#fff);color:var(--ink,#111);width:100%;max-width:520px;max-height:92vh;overflow:auto;border-radius:20px 20px 0 0;padding:18px 16px 28px;font:15px/1.4 system-ui,sans-serif}#n3dl h3{margin:0 0 4px;font-size:18px}#n3dl .sub{font-size:13px;opacity:.7;margin-bottom:12px}#n3dl input,#n3dl select{width:100%;box-sizing:border-box;padding:11px;margin:5px 0;border:1px solid var(--line-strong,#ccd);border-radius:10px;background:transparent;color:inherit;font:inherit}#n3dl button.p{width:100%;padding:12px;border:0;border-radius:12px;background:#0b6bff;color:#fff;font-weight:700;font:inherit;font-weight:700;margin-top:8px}#n3dl button.s{padding:9px 12px;border:1px solid var(--line-strong,#ccd);border-radius:10px;background:transparent;color:inherit;font:inherit}#n3dl .card{border:1px solid var(--line,#dde);border-radius:14px;padding:12px;margin:8px 0}#n3dl .big{font-size:26px;font-weight:800}#n3dl .row{display:flex;justify-content:space-between;gap:8px;padding:5px 0;font-size:14px}#n3dl .x{float:right;font-size:22px;background:none;border:0;color:inherit}#n3dl .tabs{display:flex;gap:6px;margin:10px 0;overflow:auto}#n3dl .tabs button{white-space:nowrap}#n3dl .tabs .on{background:#0b6bff;color:#fff;border-color:#0b6bff}body:has(#n3dl.on) #n3AskFab,body:has(#n3dl.on) #n365s-b{display:none!important}';
    document.head.appendChild(st);
    sheet = document.createElement('div'); sheet.id = 'n3dl';
    sheet.innerHTML = '<div class="box" role="dialog" aria-label="Dealer"><button class="x" aria-label="Close">×</button><div id="n3dlBody">Loading…</div></div>';
    sheet.addEventListener('click', function(e){ if (e.target === sheet || e.target.classList.contains('x')) sheet.classList.remove('on'); });
    document.body.appendChild(sheet);
    return sheet;
  }
  var tab = 'home';
  function body(h){ document.getElementById('n3dlBody').innerHTML = h; }
  async function open(t){
    ensure().classList.add('on'); if (t) tab = t; body('Loading…');
    var me = await j('/api/dealer/me');
    if (me.error && !me.success) { body('<h3>Dealer</h3><div class="sub">Please sign in to continue.</div><button class="p" onclick="location.href=\'/login\'">Sign in</button>'); return; }
    if (!me.is_dealer) return apply(me);
    var d = me.dealer;
    if (d.status === 'pending') return body('<h3>Application received</h3><div class="sub">' + esc(d.business_name) + '</div><div class="card">We are reviewing your application. You will get a notification as soon as it is approved.</div>');
    if (d.status === 'rejected') return apply(me, d.note);
    if (d.status === 'suspended') return body('<h3>Dealer account suspended</h3><div class="card">' + esc(d.note || 'Please contact support.') + '</div>');
    home(me);
  }
  function apply(me, note){
    var rates = me.rates_preview || {}, cats = me.categories || [];
    body('<h3>Become a Net365 dealer</h3><div class="sub">Sell airtime, data, cable TV, electricity and exam pins to your customers and earn commission on every delivered order.</div>'
      + (note ? '<div class="card" style="border-color:#c93434;">Not approved last time: ' + esc(note) + '</div>' : '')
      + (me.programme_open === false ? '<div class="card">Dealer sign-up is closed right now.</div>' : '')
      + '<div class="card">' + cats.map(function(c){ var r = rates[c[0]]; return r ? '<div class="row"><span>' + esc(c[1]) + '</span><b>' + (r.type === 'flat' ? ngn(r.value) : r.value + '%') + '</b></div>' : ''; }).join('') + '<div style="font-size:12px;opacity:.7;margin-top:4px;">Starting rates. Your rate can improve as your sales grow.</div></div>'
      + '<input id="dlName" placeholder="Business or trading name" maxlength="100"><input id="dlPhone" type="tel" placeholder="Business phone number" maxlength="20"><input id="dlState" placeholder="State" maxlength="40"><input id="dlAddr" placeholder="Shop or business address" maxlength="200"><input id="dlRef" placeholder="Referral code (optional, e.g. N365-D000123)" maxlength="20">'
      + '<button class="p" id="dlGo">Apply</button><div style="font-size:12px;opacity:.7;margin-top:8px;">You pay for each order with your own card; commission is credited to your account once the order is delivered and can be used to pay for your next purchases.</div>');
    document.getElementById('dlGo').onclick = async function(){
      var b = this; b.disabled = true;
      var r = await j('/api/dealer/apply', {business_name: dlName.value, phone: dlPhone.value, state: dlState.value, address: dlAddr.value, referral_code: dlRef.value, source: 'mobile'});
      b.disabled = false;
      if (r.success) { toast('Application sent'); open(); } else toast(r.error || 'Could not apply');
    };
  }
  async function home(me){
    var d = me.dealer, b = d.balances;
    var tabs = [['home','Home'],['ledger','Earnings'],['customers','Customers'],['perf','Performance']];
    var h = '<h3>' + esc(d.business_name) + '</h3><div class="sub">' + esc(d.dealer_id) + ' · ' + esc(d.tier) + ' dealer</div><div class="tabs">' + tabs.map(function(t){ return '<button class="s ' + (tab === t[0] ? 'on' : '') + '" data-t="' + t[0] + '">' + t[1] + '</button>'; }).join('') + '</div><div id="n3dlTab"></div>';
    body(h);
    Array.prototype.forEach.call(document.querySelectorAll('#n3dlBody .tabs button'), function(el){ el.onclick = function(){ tab = el.getAttribute('data-t'); home(me); }; });
    var t = document.getElementById('n3dlTab');
    if (tab === 'home') {
      t.innerHTML = '<div class="card"><div class="sub" style="margin:0">Commission you can use</div><div class="big">' + ngn(b.available) + '</div><div class="row"><span>Pending (clears after the refund window)</span><b>' + ngn(b.pending) + '</b></div><div class="row"><span>Earned so far</span><b>' + ngn(b.lifetime_earned) + '</b></div><div class="row"><span>Already used</span><b>' + ngn(b.spent) + '</b></div>'
        + '<input id="dlUse" type="number" inputmode="decimal" placeholder="Amount to use (min ' + ngn(me.min_use) + ')"><div style="display:flex;gap:8px;"><button class="p" id="dlUseBtn" style="flex:1">Add to my wallet</button><button class="s" id="dlUseAll" style="margin-top:8px">All</button></div><div style="font-size:12px;opacity:.7;margin-top:6px;">Commission can be spent on Net365 purchases. Choose Wallet when you pay for your next order. It cannot be withdrawn as cash.</div></div>'
        + '<div class="card"><b>Your rates</b>' + (me.categories || []).map(function(c){ var r = (d.rates || {})[c[0]]; return r ? '<div class="row"><span>' + esc(c[1]) + '</span><b>' + (r.type === 'flat' ? ngn(r.value) : r.value + '%') + '</b></div>' : ''; }).join('') + '</div>'
        + '<div class="card"><b>Refer a dealer</b><div class="sub" style="margin:4px 0 0">Share your code <b>' + esc(d.dealer_id) + '</b> when they apply.</div></div>';
      document.getElementById('dlUseAll').onclick = function(){ dlUse.value = b.available; };
      document.getElementById('dlUseBtn').onclick = async function(){
        var x = this; x.disabled = true; var r = await j('/api/dealer/use-commission', {amount: dlUse.value}); x.disabled = false;
        if (r.success) { toast(ngn(r.moved) + ' added to your wallet'); open('home'); } else toast(r.error || 'Could not do that');
      };
    } else if (tab === 'ledger') {
      var l = await j('/api/dealer/ledger?limit=60', undefined, 'GET');
      t.innerHTML = (l.entries || []).length ? l.entries.map(function(e){
        var lbl = e.kind === 'commission' ? (e.category || 'Sale') + ' commission' : e.kind === 'use' ? 'Moved to wallet' : e.kind === 'referral' ? 'Referral bonus' : 'Adjustment';
        var tag = e.state === 'pending' ? ' <span style="color:#d97706">pending</span>' : e.state === 'reversed' ? ' <span style="color:#c93434">reversed (refund)</span>' : '';
        return '<div class="card" style="padding:9px 12px"><div class="row" style="padding:0"><span>' + esc(lbl) + tag + '</span><b style="color:' + (e.amount < 0 ? '#c93434' : '#16a34a') + '">' + (e.amount < 0 ? '-' : '+') + ngn(Math.abs(e.amount)) + '</b></div><div style="font-size:11px;opacity:.6">' + esc(e.created_at) + (e.base_amount ? ' · on ' + ngn(e.base_amount) + ' @ ' + esc(e.rate) : '') + '</div></div>'; }).join('') : '<div class="card">No earnings yet. Commission appears here after an order is delivered.</div>';
    } else if (tab === 'customers') {
      var cu = await j('/api/dealer/customers', undefined, 'GET');
      t.innerHTML = '<div class="card"><input id="cuName" placeholder="Customer name"><input id="cuPhone" type="tel" placeholder="Phone number"><input id="cuMeter" placeholder="Meter number (optional)"><button class="p" id="cuAdd">Save customer</button></div>'
        + ((cu.customers || []).map(function(c){ return '<div class="card" style="padding:9px 12px"><div class="row" style="padding:0"><b>' + esc(c.name) + '</b><button class="s" data-del="' + c.id + '">Remove</button></div><div style="font-size:13px;opacity:.8">' + esc(c.phone) + (c.meter ? ' · meter ' + esc(c.meter) : '') + '</div></div>'; }).join('') || '<div class="sub">Your saved customers will show here.</div>');
      document.getElementById('cuAdd').onclick = async function(){ var r = await j('/api/dealer/customers', {name: cuName.value, phone: cuPhone.value, meter: cuMeter.value}); if (r.success) { toast('Saved'); home(me); } else toast(r.error || 'Could not save'); };
      Array.prototype.forEach.call(t.querySelectorAll('[data-del]'), function(el){ el.onclick = async function(){ await j('/api/dealer/customers/' + el.getAttribute('data-del'), undefined, 'DELETE'); home(me); }; });
    } else {
      var p = await j('/api/dealer/performance', undefined, 'GET');
      var P = p.periods || {};
      t.innerHTML = ['today','week','month'].map(function(k){ var x = P[k] || {}; return '<div class="card"><b>' + ({today:'Today',week:'Last 7 days',month:'Last 30 days'})[k] + '</b><div class="row"><span>Orders delivered</span><b>' + (x.orders || 0) + '</b></div><div class="row"><span>Sales</span><b>' + ngn(x.sales) + '</b></div><div class="row"><span>Commission</span><b>' + ngn(x.commission) + '</b></div><div class="row"><span>Failed or refunded</span><b>' + (x.failed || 0) + '</b></div></div>'; }).join('')
        + '<div class="card"><b>Best earners</b>' + ((p.by_category || []).map(function(c){ return '<div class="row"><span>' + esc(c.category) + ' (' + c.orders + ')</span><b>' + ngn(c.commission) + '</b></div>'; }).join('') || '<div class="sub">Nothing yet</div>') + '</div>';
    }
  }
  window.Net365Dealer = {open: open};
})();
"""
