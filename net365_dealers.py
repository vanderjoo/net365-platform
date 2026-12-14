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

NOT_ORDERS = ("wallet_funding", "reward", "referral", "transfer", "withdrawal", "payout")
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
                 notify=None, bot_required=None):
    """notify(user_id, title, message) -> optional in-app notification.
    bot_required -> the bots' X-Bot-Secret decorator; when given, a fallback /api/whatsapp/profile is registered
    (it is added after the original, so the original wins if it exists; this only answers when it does not)."""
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
        CREATE TABLE IF NOT EXISTS dealer_cust_accounts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, dealer_id TEXT NOT NULL, customer_id INTEGER NOT NULL,
            kind TEXT NOT NULL, product TEXT, target TEXT, meter_type TEXT, label TEXT, created_at TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_dcacc_cust ON dealer_cust_accounts(dealer_id, customer_id);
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
                        "min_use": fsetting("min_use", c), "hold_hours": fsetting("hold_hours", c)})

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
                pend = balances(c, uid)["pending"]
                nxt = c.execute("SELECT MIN(available_at) FROM dealer_ledger WHERE dealer_id=? AND amount>0 AND status='ok' AND available_at>?", (uid, _now())).fetchone()[0]
                c.execute("ROLLBACK")
                msg = f"You have ₦{bal:,.2f} available to use right now."
                if pend > 0:
                    msg += f" Another ₦{pend:,.2f} is still pending" + (f" and clears from {str(nxt)[:16].replace('T', ' ')} (UTC)" if nxt else "") + ". New commission is held for a few hours in case an order is refunded."
                return jsonify({"success": False, "error": msg, "available": bal, "pending": pend}), 400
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

    def _customers_with_accounts(c, uid):
        rows = c.execute("SELECT id, name, phone, network, disco, meter, notes, created_at FROM dealer_customers WHERE dealer_id=? ORDER BY id DESC LIMIT 500", (uid,)).fetchall()
        out = [_cust_out(r) for r in rows]
        accs = {}
        for a in c.execute("SELECT id, customer_id, kind, product, target, meter_type, label FROM dealer_cust_accounts WHERE dealer_id=? ORDER BY id", (uid,)).fetchall():
            try:
                tgt = dec(a[4]) if a[4] else ""
            except Exception:
                tgt = ""
            accs.setdefault(a[1], []).append({"id": a[0], "kind": a[2], "product": a[3] or "", "target": tgt, "meter_type": a[5] or "", "label": a[6] or ""})
        for x in out:
            lst = accs.get(x["id"], [])
            if x["phone"]:
                lst.insert(0, {"id": 0, "legacy": "phone", "kind": "phone", "product": x.get("network") or "", "target": x["phone"], "meter_type": "", "label": "Phone"})
            if x["meter"]:
                lst.append({"id": 0, "legacy": "meter", "kind": "electricity", "product": "", "target": x["meter"], "meter_type": "prepaid", "label": "Meter"})
            x["accounts"] = lst
        return out

    @app.route("/api/dealer/customers", methods=["GET"], endpoint="dealer_customers")
    @login_required
    def dealer_customers():
        c = conn()
        if not _approved(c, _uid()):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        q = str(request.args.get("q") or "").strip().lower()
        out = _customers_with_accounts(c, _uid())
        if q:
            out = [x for x in out if q in (x["name"] or "").lower() or q in x["phone"]]
        return jsonify({"success": True, "customers": out[:200]})

    @app.route("/api/dealer/customers/<int:cid>", methods=["PATCH"], endpoint="dealer_customer_edit")
    @login_required
    def dealer_customer_edit(cid):
        """Fix a wrong name, phone number or meter. Only the fields sent are changed; an empty phone/meter removes it."""
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        if not c.execute("SELECT 1 FROM dealer_customers WHERE id=? AND dealer_id=?", (cid, uid)).fetchone():
            return jsonify({"success": False, "error": "Customer not found"}), 404
        d = _json()
        sets, args = [], []
        if "name" in d:
            name = re.sub(r"\s+", " ", str(d.get("name") or "")).strip()[:80]
            if len(name) < 2:
                return jsonify({"success": False, "error": "Enter the customer's name"}), 400
            sets.append("name=?"); args.append(name)
        if "phone" in d:
            phone = re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:16]
            if phone and len(phone) < 10:
                return jsonify({"success": False, "error": "That phone number looks too short"}), 400
            sets.append("phone=?"); args.append(enc(phone) if phone else "")
        if "meter" in d:
            meter = re.sub(r"\D", "", str(d.get("meter") or ""))[:20]
            if meter and len(meter) < 6:
                return jsonify({"success": False, "error": "That meter number looks too short"}), 400
            sets.append("meter=?"); args.append(enc(meter) if meter else "")
        if "network" in d:
            sets.append("network=?"); args.append(str(d.get("network") or "")[:20])
        if not sets:
            return jsonify({"success": False, "error": "Nothing to change"}), 400
        c.execute("UPDATE dealer_customers SET " + ", ".join(sets) + " WHERE id=? AND dealer_id=?", (*args, cid, uid))
        c.commit()
        return jsonify({"success": True})

    @app.route("/api/dealer/customers/<int:cid>/accounts/<int:aid>", methods=["PATCH"], endpoint="dealer_cust_acc_edit")
    @login_required
    def dealer_cust_acc_edit(cid, aid):
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        if not c.execute("SELECT 1 FROM dealer_cust_accounts WHERE id=? AND customer_id=? AND dealer_id=?", (aid, cid, uid)).fetchone():
            return jsonify({"success": False, "error": "Account not found"}), 404
        d = _json()
        sets, args = [], []
        if "target" in d:
            target = re.sub(r"[^\w\-]", "", str(d.get("target") or ""))[:24]
            if len(target) < 6:
                return jsonify({"success": False, "error": "That number looks too short"}), 400
            sets.append("target=?"); args.append(enc(target))
        if "meter_type" in d:
            sets.append("meter_type=?"); args.append("postpaid" if str(d.get("meter_type")).lower() == "postpaid" else "prepaid")
        if "product" in d:
            sets.append("product=?"); args.append(str(d.get("product") or "")[:30])
        if not sets:
            return jsonify({"success": False, "error": "Nothing to change"}), 400
        c.execute("UPDATE dealer_cust_accounts SET " + ", ".join(sets) + " WHERE id=? AND dealer_id=?", (*args, aid, uid))
        c.commit()
        return jsonify({"success": True})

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
        if not name or not (len(phone) >= 10 or d.get("meter") or d.get("allow_empty")):
            return jsonify({"success": False, "error": "Enter a name and a phone number or meter number"}), 400
        if c.execute("SELECT COUNT(*) FROM dealer_customers WHERE dealer_id=?", (uid,)).fetchone()[0] >= 2000:
            return jsonify({"success": False, "error": "Customer book is full"}), 400
        meter = re.sub(r"\D", "", str(d.get("meter") or ""))[:20]
        cur = c.execute("INSERT INTO dealer_customers(dealer_id, name, phone, network, disco, meter, notes, created_at) VALUES(?,?,?,?,?,?,?,?)",
                        (uid, name, enc(phone) if phone else "", str(d.get("network") or "")[:20], str(d.get("disco") or "")[:40],
                         enc(meter) if meter else "", str(d.get("notes") or "")[:200], _now()))
        c.commit()
        return jsonify({"success": True, "id": cur.lastrowid})

    def _digits(v):
        return re.sub(r"\D", "", str(v or ""))[-10:]

    def _history(c, uid):
        """Delivered orders of this dealer grouped by target number, newest first."""
        ph = ",".join("?" * len(NOT_ORDERS))
        rows = c.execute("SELECT reference, tx_type, amount, payload, created_at FROM transactions WHERE CAST(user_id AS TEXT)=? "
                         "AND LOWER(status) IN ('fulfilled','completed') AND LOWER(COALESCE(tx_type,'')) NOT IN (" + ph + ") "
                         "ORDER BY created_at DESC LIMIT 600", (uid, *NOT_ORDERS)).fetchall()
        out = {}
        for r in rows:
            try:
                p = r[3]
                payload = (decrypt_payload(p) if (p and decrypt_payload) else (json.loads(p) if p else {})) or {}
            except Exception:
                payload = {}
            tgt = raw = ""
            for k in ("phone", "recipient", "billers_code", "meter", "meter_number", "smartcard", "customer_id", "profile_code"):
                if payload.get(k):
                    raw = re.sub(r"\D", "", str(payload.get(k)))[:20]
                    tgt = _digits(payload.get(k))
                    break
            if len(tgt) < 6:
                continue
            out.setdefault(tgt, []).append({"raw": raw, "category": categorize(r[1], payload), "amount": _money(payload.get("service_amount")) or _money(r[2]),
                                            "plan": str(payload.get("plan") or payload.get("variation_name") or payload.get("variation_code") or "")[:60],
                                            "product": str(payload.get("product") or payload.get("network") or "")[:30], "when": str(r[4] or "")[:10]})
        return out

    @app.route("/api/dealer/last-orders", methods=["GET"], endpoint="dealer_last_orders")
    @login_required
    def dealer_last_orders():
        """Most recent delivered order per target number (phone, meter, smartcard) for this dealer, so a customer can be topped up again in one tap."""
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        return jsonify({"success": True, "last": {k: v[0] for k, v in _history(c, uid).items()}})

    @app.route("/api/dealer/recent-targets", methods=["GET"], endpoint="dealer_recent_targets")
    @login_required
    def dealer_recent_targets():
        """Numbers the dealer served recently that are NOT in the customer book (quick sales), so they can be repeated or saved."""
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        saved = set()
        for cu in _customers_with_accounts(c, uid):
            for a in cu["accounts"]:
                saved.add(_digits(a["target"]))
        items = []
        for tgt, h in sorted(_history(c, uid).items(), key=lambda kv: kv[1][0]["when"], reverse=True):
            if tgt in saved or h[0]["category"] in ("pins", "other"):
                continue
            x = h[0]
            items.append({"target": x["raw"] or tgt, "category": x["category"], "amount": x["amount"], "product": x["product"], "when": x["when"], "times": len(h)})
            if len(items) >= 8:
                break
        return jsonify({"success": True, "items": items})

    DEFAULT_GAP = {"cable": 28, "electricity": 25, "data": 28, "airtime": 14, "pins": 365, "other": 30}

    @app.route("/api/dealer/reminders", methods=["GET"], endpoint="dealer_reminders")
    @login_required
    def dealer_reminders():
        """Customers who are due for their usual top-up, worked out from how often they bought before."""
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        hist = _history(c, uid)
        today = datetime.utcnow().date()
        items = []
        for cu in _customers_with_accounts(c, uid):
            for a in cu["accounts"]:
                h = hist.get(_digits(a["target"]))
                if not h:
                    continue
                last = h[0]
                if last["category"] in ("pins", "other"):
                    continue
                try:
                    days = (today - datetime.strptime(last["when"], "%Y-%m-%d").date()).days
                except Exception:
                    continue
                gaps = []
                for i in range(min(len(h) - 1, 4)):
                    try:
                        g = (datetime.strptime(h[i]["when"], "%Y-%m-%d") - datetime.strptime(h[i + 1]["when"], "%Y-%m-%d")).days
                        if g > 0:
                            gaps.append(g)
                    except Exception:
                        pass
                interval = int(round(sum(gaps) / len(gaps))) if gaps else DEFAULT_GAP.get(last["category"], 30)
                interval = max(5, min(60, interval))
                if days < interval - 5:
                    continue
                state = "overdue" if days > interval + 2 else ("due" if days >= interval - 2 else "soon")
                items.append({"customer_id": cu["id"], "name": cu["name"], "account": a, "category": last["category"], "amount": last["amount"],
                              "plan": last["plan"], "days_since": days, "usual_every_days": interval, "state": state})
        order = {"overdue": 0, "due": 1, "soon": 2}
        items.sort(key=lambda x: (order[x["state"]], -x["days_since"]))
        return jsonify({"success": True, "count": len(items), "items": items[:30]})

    ACC_KINDS = ("phone", "electricity", "tv", "jamb", "other")

    @app.route("/api/dealer/customers/<int:cid>/accounts", methods=["POST"], endpoint="dealer_cust_acc_add")
    @login_required
    def dealer_cust_acc_add(cid):
        c = conn()
        uid = _uid()
        if not _approved(c, uid):
            return jsonify({"success": False, "error": "Dealer account is not active"}), 403
        if not c.execute("SELECT 1 FROM dealer_customers WHERE id=? AND dealer_id=?", (cid, uid)).fetchone():
            return jsonify({"success": False, "error": "Customer not found"}), 404
        d = _json()
        kind = str(d.get("kind") or "").lower()
        target = re.sub(r"[^\w\-]", "", str(d.get("target") or ""))[:24]
        if kind not in ACC_KINDS or len(target) < 6:
            return jsonify({"success": False, "error": "Choose a type and enter a valid number"}), 400
        if c.execute("SELECT COUNT(*) FROM dealer_cust_accounts WHERE dealer_id=? AND customer_id=?", (uid, cid)).fetchone()[0] >= 20:
            return jsonify({"success": False, "error": "Too many saved accounts for this customer"}), 400
        mt = "postpaid" if str(d.get("meter_type") or "").lower() == "postpaid" else "prepaid"
        cur = c.execute("INSERT INTO dealer_cust_accounts(dealer_id, customer_id, kind, product, target, meter_type, label, created_at) VALUES(?,?,?,?,?,?,?,?)",
                        (uid, cid, kind, str(d.get("product") or "")[:30], enc(target), mt, str(d.get("label") or "")[:40], _now()))
        c.commit()
        return jsonify({"success": True, "id": cur.lastrowid})

    @app.route("/api/dealer/customers/<int:cid>/accounts/<int:aid>", methods=["DELETE"], endpoint="dealer_cust_acc_del")
    @login_required
    def dealer_cust_acc_del(cid, aid):
        c = conn()
        c.execute("DELETE FROM dealer_cust_accounts WHERE id=? AND customer_id=? AND dealer_id=?", (aid, cid, _uid()))
        c.commit()
        return jsonify({"success": True})

    @app.route("/api/dealer/customers/<int:cid>", methods=["DELETE"], endpoint="dealer_customer_del")
    @login_required
    def dealer_customer_del(cid):
        c = conn()
        c.execute("DELETE FROM dealer_cust_accounts WHERE customer_id=? AND dealer_id=?", (cid, _uid()))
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

    if bot_required:
        @app.route("/api/whatsapp/profile", methods=["POST"], endpoint="dealer_bot_profile_fallback")
        @bot_required
        def _bot_profile_fallback():
            """'My profile' in the Telegram / WhatsApp bot. Same answer shape the bot already expects."""
            wa = re.sub(r"\D", "", str((request.get_json(silent=True) or {}).get("wa") or ""))
            if not wa:
                return jsonify({"success": False, "error": "missing_chat"}), 400
            c = conn()
            try:
                row = c.execute("SELECT user_id, is_guest, active FROM whatsapp_links WHERE wa_number=?", (wa,)).fetchone()
            except Exception:
                logger.exception("Profile lookup failed")
                return jsonify({"success": False, "error": "lookup_failed"}), 500
            if not row or (row[2] is not None and str(row[2]) in ("0", "False", "false")):
                return jsonify({"success": False, "error": "not_linked"}), 404
            uid, is_guest = row[0], bool(row[1])
            u = {}
            try:
                u = db.get_user(uid) or {}
            except Exception:
                pass
            def _plain(v):
                v = str(v or "")
                try:
                    return dec(v) if v.startswith("gAAAAA") else v
                except Exception:
                    return ""
            email = _plain(u.get("email"))
            masked = ""
            if "@" in email:
                a, b = email.split("@", 1)
                masked = (a[:2] + "***@" + b) if len(a) > 2 else (a[:1] + "***@" + b)
            phone = _plain(u.get("phone") or u.get("phone_number"))
            return jsonify({
                "success": True, "guest": is_guest,
                "name": ("" if is_guest else (u.get("full_name") or u.get("first_name") or "")),
                "email_masked": masked, "phone": phone,
                "phone_verified": bool(u.get("phone_verified")),
                "channel": "telegram" if wa.startswith("999") else "whatsapp",
                "joined": str(u.get("created_at") or "")[:10] or None,
                "level": None, "points": None, "streak": 0, "last_payment": None, "frozen": False,
            })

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
      var list = cu.customers || [];
      var lo = (await j('/api/dealer/last-orders', undefined, 'GET')).last || {};
      function dg(v){ return String(v || '').replace(/\D/g, '').slice(-10); }
      function lastFor(c){ var best = null; (c.accounts || []).forEach(function(a){ var l = lo[dg(a.target)]; if (l && (!best || l.when > best.l.when)) best = {a: a, l: l}; }); return best; }
      t.innerHTML = '<div id="cuRem"></div><input id="cuQ" placeholder="Search customers" style="margin-bottom:8px">'
        + '<button class="p" id="cuNew">+ New customer</button><div id="cuList" style="margin-top:10px"></div>';
      function icon(k){ return {phone:'📱', electricity:'💡', tv:'📺', jamb:'🎓', other:'🧾'}[k] || '🧾'; }
      function draw(){
        var q = (cuQ.value || '').toLowerCase();
        var h = list.filter(function(c){ return !q || (c.name || '').toLowerCase().indexOf(q) >= 0 || (c.phone || '').indexOf(q) >= 0; }).map(function(c){
          return '<div class="card cust" data-id="' + c.id + '" style="padding:11px 12px;cursor:pointer"><div class="row" style="padding:0"><b>' + esc(c.name) + '</b><span style="font-size:13px;opacity:.7">Top up ›</span></div>'
            + '<div style="font-size:13px;opacity:.8">' + (c.accounts || []).map(function(a){ return icon(a.kind) + ' ' + esc(a.target); }).join(' · ') + '</div>' + (lastFor(c) ? '<div style="font-size:12px;opacity:.7;margin-top:3px">Last: ' + esc(lastFor(c).l.category) + ' ' + ngn(lastFor(c).l.amount) + ' · ' + esc(lastFor(c).l.when) + '</div>' : '') + '</div>';
        }).join('');
        document.getElementById('cuList').innerHTML = h || '<div class="sub">Your saved customers will show here. Tap one to top up in one step.</div>';
        Array.prototype.forEach.call(document.querySelectorAll('#cuList .cust'), function(el){ el.onclick = function(){ cust(list.filter(function(c){ return String(c.id) === el.getAttribute('data-id'); })[0]); }; });
      }
      cuQ.oninput = draw; draw();
      (async function(){
        var rm = await j('/api/dealer/reminders', undefined, 'GET'); var items = rm.items || [];
        if (!items.length || !document.getElementById('cuRem')) return;
        var lab = {overdue: 'overdue', due: 'due now', soon: 'due soon'};
        cuRem.innerHTML = '<div class="card" style="border-color:#e0a000"><b>🔔 Due for a top-up (' + items.length + ')</b>' + items.slice(0, 6).map(function(x, i){
          return '<div class="row" style="padding:6px 0"><span><b>' + esc(x.name) + '</b><br><span style="font-size:12px;opacity:.75">' + esc(x.category) + ' ' + ngn(x.amount) + ' · ' + esc(x.account.target) + ' · ' + lab[x.state] + ' (' + x.days_since + 'd, usually every ' + x.usual_every_days + 'd)</span></span><button class="s" data-r="' + i + '">Top up</button></div>';
        }).join('') + '</div>';
        Array.prototype.forEach.call(cuRem.querySelectorAll('[data-r]'), function(b){ b.onclick = function(){
          var x = items[Number(b.getAttribute('data-r'))]; var m = {airtime: 'airtime', data: 'data', cable: 'tv', electricity: 'electricity'}[x.category] || 'airtime';
          launch({name: x.name, network: x.account.product}, m, x.account, x.amount); }; });
      })();
      cuNew.onclick = function(){ addCust(); };
      function launch(c, svc, a, amt){
        sheet.classList.remove('on');
        if (svc === 'airtime') { if (window.n3AirtimeFor) window.n3AirtimeFor(a.target, amt); return; }
        var pre = {kind: svc, amount: amt || 0, target: a.target, meter_type: a.meter_type, network: a.product || c.network || '', name: c.name};
        if (window.Net365Hub) window.Net365Hub.open(svc === 'jamb' ? 'education' : svc, pre);
      }
      function cust(c){
        var accs = c.accounts || [];
        var ph = accs.filter(function(a){ return a.kind === 'phone'; });
        var btns = '';
        var lf = lastFor(c);
        if (lf) btns += '<button class="p" style="background:#0a8f4d" data-rep="1">🔁 Repeat: ' + esc(lf.l.category) + ' ' + ngn(lf.l.amount) + ' · ' + esc(lf.a.target) + '</button><div style="font-size:12px;opacity:.7;margin:-2px 0 8px">' + esc(lf.l.plan || lf.l.product || '') + ' · ' + esc(lf.l.when) + '</div>';
        ph.forEach(function(a){
          btns += '<button class="p" data-s="airtime" data-a="' + accs.indexOf(a) + '">📱 Airtime · ' + esc(a.target) + '</button><button class="s" style="width:100%;margin:6px 0" data-s="data" data-a="' + accs.indexOf(a) + '">📶 Data · ' + esc(a.target) + '</button>';
        });
        accs.forEach(function(a, i){
          if (a.kind === 'electricity') btns += '<button class="p" data-s="electricity" data-a="' + i + '">💡 Electricity · ' + esc(a.target) + '</button>';
          if (a.kind === 'tv') btns += '<button class="p" data-s="tv" data-a="' + i + '">📺 Cable TV · ' + esc(a.target) + '</button>';
          if (a.kind === 'jamb') btns += '<button class="p" data-s="jamb" data-a="' + i + '">🎓 JAMB · ' + esc(a.target) + '</button>';
        });
        body('<h3>' + esc(c.name) + '</h3><div class="sub">Tap what you want to buy. The number is already filled in.</div><div id="cuAct">' + (btns || '<div class="sub">Nothing saved yet. Add a phone number, meter, smartcard or exam profile below.</div>')
          + '</div><div class="card" style="margin-top:12px"><b>Add another account</b><select id="acK"><option value="phone">📱 Phone number</option><option value="electricity">💡 Electricity meter</option><option value="tv">📺 Cable TV smartcard / IUC</option><option value="jamb">🎓 JAMB profile code</option></select>'
          + '<select id="acP" style="display:none"><option value="dstv">DStv</option><option value="gotv">GOtv</option><option value="startimes">StarTimes</option></select>'
          + '<input id="acT" placeholder="Number" inputmode="numeric"><select id="acM" style="display:none"><option value="prepaid">Prepaid</option><option value="postpaid">Postpaid</option></select><button class="s" id="acAdd">Save account</button>'
          + '<div style="font-size:12px;opacity:.7;margin-top:6px">WAEC pins need no saved number. Open Education from the home screen.</div></div>'
          + '<div class="card" id="cuMng"><b>Fix or remove</b>' + (accs.map(function(a, i){ return '<div class="row" data-mr="' + i + '" style="padding:6px 0"><span>' + icon(a.kind) + ' ' + esc(a.target) + '</span><span><button class="s" data-e="' + i + '">Edit</button> <button class="s" data-d="' + i + '">Delete</button></span></div>'; }).join('') || '<div class="sub">No accounts to edit.</div>')
          + '<div class="row" style="padding:6px 0"><span>👤 ' + esc(c.name) + '</span><span><button class="s" id="cuRen">Rename</button> <button class="s" id="cuDelC">Delete customer</button></span></div></div>'
          + '<button class="s" id="cuBack" style="margin-top:8px">‹ Back to customers</button>');
        function reload(msg){ if (msg) toast(msg); tab = 'customers'; j('/api/dealer/me').then(function(m){ home(m); }); }
        Array.prototype.forEach.call(document.querySelectorAll('#cuMng [data-e]'), function(b){ b.onclick = function(){
          var a = accs[Number(b.getAttribute('data-e'))], row = b.closest('.row');
          row.innerHTML = '<input value="' + esc(a.target) + '" inputmode="numeric" style="margin:0 6px 0 0;flex:1"><button class="p" style="width:auto;margin:0 4px">Save</button><button class="s">Cancel</button>';
          var inp = row.querySelector('input'), bs = row.querySelectorAll('button');
          bs[1].onclick = function(){ cust(c); };
          bs[0].onclick = async function(){
            var r = a.legacy === 'phone' ? await j('/api/dealer/customers/' + c.id, {phone: inp.value}, 'PATCH')
              : a.legacy === 'meter' ? await j('/api/dealer/customers/' + c.id, {meter: inp.value}, 'PATCH')
              : await j('/api/dealer/customers/' + c.id + '/accounts/' + a.id, {target: inp.value}, 'PATCH');
            if (r.success) reload('Updated'); else toast(r.error || 'Could not update');
          };
        }; });
        Array.prototype.forEach.call(document.querySelectorAll('#cuMng [data-d]'), function(b){ b.onclick = async function(){
          var a = accs[Number(b.getAttribute('data-d'))];
          if (!confirm('Remove ' + a.target + ' from ' + c.name + '?')) return;
          var r = a.legacy ? await j('/api/dealer/customers/' + c.id, a.legacy === 'phone' ? {phone: ''} : {meter: ''}, 'PATCH') : await j('/api/dealer/customers/' + c.id + '/accounts/' + a.id, undefined, 'DELETE');
          if (r.success) reload('Removed'); else toast(r.error || 'Could not remove');
        }; });
        cuRen.onclick = function(){ var row = cuRen.closest('.row'); row.innerHTML = '<input value="' + esc(c.name) + '" style="margin:0 6px 0 0;flex:1"><button class="p" style="width:auto;margin:0 4px">Save</button><button class="s">Cancel</button>';
          var inp = row.querySelector('input'), bs = row.querySelectorAll('button'); bs[1].onclick = function(){ cust(c); };
          bs[0].onclick = async function(){ var r = await j('/api/dealer/customers/' + c.id, {name: inp.value}, 'PATCH'); if (r.success) reload('Renamed'); else toast(r.error || 'Could not rename'); }; };
        cuDelC.onclick = async function(){ if (!confirm('Delete ' + c.name + ' and all their saved numbers?')) return; var r = await j('/api/dealer/customers/' + c.id, undefined, 'DELETE'); if (r.success) reload('Customer deleted'); else toast(r.error || 'Could not delete'); };
        acK.onchange = function(){ acM.style.display = acK.value === 'electricity' ? '' : 'none'; acP.style.display = acK.value === 'tv' ? '' : 'none'; };
        acAdd.onclick = async function(){ var r = await j('/api/dealer/customers/' + c.id + '/accounts', {kind: acK.value, target: acT.value, meter_type: acM.value, product: acK.value === 'tv' ? acP.value : ''}); if (r.success) { toast('Saved'); tab = 'customers'; var me2 = await j('/api/dealer/me'); home(me2); } else toast(r.error || 'Could not save'); };
        cuBack.onclick = async function(){ tab = 'customers'; var me2 = await j('/api/dealer/me'); home(me2); };
        Array.prototype.forEach.call(document.querySelectorAll('#cuAct button[data-rep]'), function(b){ b.onclick = function(){ var m = {airtime: 'airtime', data: 'data', cable: 'tv', electricity: 'electricity', pins: 'jamb'}[lf.l.category] || (lf.a.kind === 'phone' ? 'airtime' : lf.a.kind); launch(c, m, lf.a, lf.l.amount); }; });
        Array.prototype.forEach.call(document.querySelectorAll('#cuAct button[data-s]'), function(b){ b.onclick = function(){ launch(c, b.getAttribute('data-s'), accs[Number(b.getAttribute('data-a'))]); }; });
      }
      function addCust(){
        body('<h3>New customer</h3><input id="cuName" placeholder="Customer name"><input id="cuPhone" type="tel" placeholder="Phone number (optional)"><input id="cuMeter" placeholder="Electricity meter (optional)"><button class="p" id="cuAdd">Save customer</button><button class="s" id="cuBack2" style="margin-top:8px">‹ Back</button>');
        cuBack2.onclick = async function(){ tab = 'customers'; var me2 = await j('/api/dealer/me'); home(me2); };
        cuAdd.onclick = async function(){ var r = await j('/api/dealer/customers', {name: cuName.value, phone: cuPhone.value, meter: cuMeter.value}); if (r.success) { toast('Saved'); tab = 'customers'; var me2 = await j('/api/dealer/me'); home(me2); } else toast(r.error || 'Could not save'); };
      }
      Array.prototype.forEach.call(t.querySelectorAll('[data-del]'), function(el){ el.onclick = async function(){ await j('/api/dealer/customers/' + el.getAttribute('data-del'), undefined, 'DELETE'); home(me); }; });
    } else {
      var p = await j('/api/dealer/performance', undefined, 'GET');
      var P = p.periods || {};
      t.innerHTML = ['today','week','month'].map(function(k){ var x = P[k] || {}; return '<div class="card"><b>' + ({today:'Today',week:'Last 7 days',month:'Last 30 days'})[k] + '</b><div class="row"><span>Orders delivered</span><b>' + (x.orders || 0) + '</b></div><div class="row"><span>Sales</span><b>' + ngn(x.sales) + '</b></div><div class="row"><span>Commission</span><b>' + ngn(x.commission) + '</b></div><div class="row"><span>Failed or refunded</span><b>' + (x.failed || 0) + '</b></div></div>'; }).join('')
        + '<div class="card"><b>Best earners</b>' + ((p.by_category || []).map(function(c){ return '<div class="row"><span>' + esc(c.category) + ' (' + c.orders + ')</span><b>' + ngn(c.commission) + '</b></div>'; }).join('') || '<div class="sub">Nothing yet</div>') + '</div>';
    }
  }
  function launchSvc(svc, target, o){
    o = o || {};
    if (sheet) sheet.classList.remove('on');
    if (svc === 'airtime') { if (window.n3AirtimeFor) window.n3AirtimeFor(target || '', o.amount); return; }
    if (!window.Net365Hub) return;
    var pre = target ? {kind: svc, amount: o.amount || 0, target: target, meter_type: o.meter_type || '', network: o.product || '', name: o.name || ''} : null;
    window.Net365Hub.open(svc === 'jamb' ? 'education' : svc, pre);
  }
  function phoneFor(t){ var d = String(t || '').replace(/\D/g, ''); return d.length >= 10 ? '0' + d.slice(-10) : d; }
  async function newSale(){
    ensure().classList.add('on'); body('Loading…');
    var rt = await j('/api/dealer/recent-targets', undefined, 'GET'); var items = rt.items || [];
    var tiles = [['airtime','📱','Airtime'],['data','📶','Data'],['electricity','💡','Electricity'],['tv','📺','Cable TV'],['education','🎓','WAEC / JAMB']];
    body('<h3>⚡ New sale</h3><div class="sub">Sell to anyone. Nothing is saved unless you choose to save it.</div>'
      + '<div style="display:grid;grid-template-columns:1fr 1fr;gap:8px">' + tiles.map(function(t){ return '<button class="p" data-n="' + t[0] + '" style="margin:0">' + t[1] + ' ' + t[2] + '</button>'; }).join('') + '</div>'
      + (items.length ? '<div class="card" style="margin-top:12px"><b>Recent numbers (not saved)</b>' + items.map(function(x, i){
          var cat = {airtime:'Airtime', data:'Data', cable:'Cable TV', electricity:'Electricity'}[x.category] || x.category;
          var shown = (x.category === 'airtime' || x.category === 'data') ? phoneFor(x.target) : x.target;
          return '<div class="row" style="padding:6px 0"><span><b>' + esc(shown) + '</b><br><span style="font-size:12px;opacity:.75">' + esc(cat) + ' ' + ngn(x.amount) + ' · ' + esc(x.when) + '</span></span><span><button class="s" data-rp="' + i + '">Repeat</button> <button class="s" data-sv="' + i + '">Save</button></span></div>'; }).join('') + '</div>' : '')
      + '<button class="s" id="nsBack" style="margin-top:8px">‹ Dealer area</button>');
    Array.prototype.forEach.call(document.querySelectorAll('#n3dlBody [data-n]'), function(b){ b.onclick = function(){ launchSvc(b.getAttribute('data-n'), ''); }; });
    nsBack.onclick = function(){ open('home'); };
    function svcOf(x){ return {airtime:'airtime', data:'data', cable:'tv', electricity:'electricity'}[x.category] || 'airtime'; }
    Array.prototype.forEach.call(document.querySelectorAll('#n3dlBody [data-rp]'), function(b){ b.onclick = function(){ var x = items[Number(b.getAttribute('data-rp'))]; launchSvc(svcOf(x), (x.category === 'airtime' || x.category === 'data') ? phoneFor(x.target) : x.target, {amount: x.amount, product: x.product}); }; });
    Array.prototype.forEach.call(document.querySelectorAll('#n3dlBody [data-sv]'), async function(b){ b.onclick = async function(){
      var x = items[Number(b.getAttribute('data-sv'))]; var name = (window.prompt('Name for this customer') || '').trim(); if (name.length < 2) return;
      var r;
      if (x.category === 'airtime' || x.category === 'data') r = await j('/api/dealer/customers', {name: name, phone: phoneFor(x.target)});
      else if (x.category === 'electricity') r = await j('/api/dealer/customers', {name: name, meter: x.target});
      else { r = await j('/api/dealer/customers', {name: name, allow_empty: true}); if (r.success) await j('/api/dealer/customers/' + r.id + '/accounts', {kind: 'tv', target: x.target, product: x.product}); }
      if (r && r.success) { toast('Saved ' + name); newSale(); } else toast((r && r.error) || 'Could not save');
    }; });
  }

  /* Approved dealers get a dealer strip at the top of the home screen and a Dealer tab in place of History (History stays one tap away). */
  var dlUid = null, dlNavOrig = null, dlLast = 0;
  function unmountHome(){
    var st = document.getElementById('n3DlStrip'); if (st) st.remove();
    var pb = document.getElementById('n3DealerBtn'); if (pb) pb.style.display = '';
    var nav = document.querySelector('.bottom-nav .nav-item[data-dl="1"]');
    if (nav && dlNavOrig) { nav.setAttribute('onclick', dlNavOrig.onclick); nav.setAttribute('data-view', 'transactions'); nav.removeAttribute('data-dl'); nav.querySelector('.nav-label').textContent = dlNavOrig.label; nav.querySelector('.nav-icon').innerHTML = dlNavOrig.icon; }
    dlUid = null;
  }
  async function mountHome(){
    var cu = null; try { cu = (typeof currentUser !== 'undefined') ? currentUser : null; } catch (e) {}
    var uid = cu && (cu.id || cu.email || 'u');
    if (!uid) { if (dlUid) unmountHome(); return; }
    var fresh = Date.now() - dlLast > 60000;
    if (uid === dlUid && !fresh) return;
    if (uid !== dlUid && dlUid) unmountHome();
    dlLast = Date.now();
    var me = await j('/api/dealer/me'); 
    if (!me || !me.success || !me.is_dealer || !me.dealer || me.dealer.status !== 'approved') { dlUid = uid; return; }
    var rm = await j('/api/dealer/reminders', undefined, 'GET'); var due = (rm && rm.count) || 0;
    var b = me.dealer.balances || {};
    var home = document.getElementById('view-home'), greet = home && home.querySelector('.greet'); if (!greet) return;
    if (!document.getElementById('n3DlCss')) { var st = document.createElement('style'); st.id = 'n3DlCss';
      st.textContent = '#n3DlStrip{margin:12px 0;padding:14px;border-radius:20px;background:linear-gradient(135deg,#5b3df5,#7c5cff);color:#fff;box-shadow:0 8px 24px rgba(91,61,245,.35)}#n3DlStrip .t{display:flex;justify-content:space-between;align-items:flex-end;gap:8px}#n3DlStrip small{opacity:.85;font-size:12px}#n3DlStrip b.big{font-size:22px;display:block}#n3DlStrip .g{display:grid;grid-template-columns:repeat(4,1fr);gap:8px;margin-top:12px}#n3DlStrip button{border:0;border-radius:14px;padding:10px 4px;background:rgba(255,255,255,.18);color:#fff;font:inherit;font-size:12px;font-weight:700;position:relative}#n3DlStrip button.main{background:#fff;color:#5b3df5}#n3DlStrip .bd{position:absolute;top:-6px;right:-4px;background:#ff4d4f;color:#fff;border-radius:10px;font-size:11px;padding:1px 6px}';
      document.head.appendChild(st); }
    var strip = document.getElementById('n3DlStrip');
    if (!strip) { strip = document.createElement('div'); strip.id = 'n3DlStrip'; greet.insertAdjacentElement('afterend', strip); }
    strip.innerHTML = '<div class="t"><div><small>Net365 Dealer · ' + esc(me.dealer.dealer_id) + '</small><b class="big">' + ngn(b.available) + '</b><small>commission available' + (b.pending ? ' · ' + ngn(b.pending) + ' pending' : '') + '</small></div><button type="button" id="n3DlArea" style="padding:8px 12px">Dealer area ›</button></div>'
      + '<div class="g"><button type="button" class="main" id="n3DlSale">⚡<br>New sale</button><button type="button" id="n3DlCust">👥<br>Customers</button><button type="button" id="n3DlDue">🔔<br>Due' + (due ? '<span class="bd">' + due + '</span>' : '') + '</button><button type="button" id="n3DlHist">🧾<br>History</button></div>';
    document.getElementById('n3DlArea').onclick = function(){ open('home'); };
    document.getElementById('n3DlSale').onclick = newSale;
    document.getElementById('n3DlCust').onclick = function(){ open('customers'); };
    document.getElementById('n3DlDue').onclick = function(){ open('customers'); };
    document.getElementById('n3DlHist').onclick = function(){ if (typeof showView === 'function') showView('transactions'); };
    var pb = document.getElementById('n3DealerBtn'); if (pb) pb.style.display = 'none';
    var nav = document.querySelector('.bottom-nav .nav-item[data-view="transactions"]');
    if (nav) {
      dlNavOrig = {onclick: nav.getAttribute('onclick'), label: nav.querySelector('.nav-label').textContent, icon: nav.querySelector('.nav-icon').innerHTML};
      nav.setAttribute('data-dl', '1'); nav.removeAttribute('data-view'); nav.setAttribute('onclick', 'Net365Dealer.open()');
      nav.querySelector('.nav-label').textContent = 'Dealer'; nav.querySelector('.nav-icon').innerHTML = '<i class="fas fa-handshake"></i>';
    }
    dlUid = uid;
  }
  setInterval(function(){ try { mountHome(); } catch (e) {} }, 3000);
  setTimeout(function(){ try { mountHome(); } catch (e) {} }, 800);
  window.Net365Dealer = {open: open, newSale: newSale};
})();
"""
