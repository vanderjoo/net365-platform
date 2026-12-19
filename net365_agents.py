"""
Net365 Agent Network (Phase 1): independent agents who bring customers and earn a share of Net365's EARNED MARGIN.

What it does
  * Agent sign-up (web / mobile / bots) -> admin approval -> Agent ID, referral code, public page /agents/<slug>.
  * Attribution: a NEW customer who arrives through the agent's link (?agent=CODE, /a/CODE, t.me/<bot>?start=agent_CODE,
    wa.me/<number>?text=agent CODE) or the agent's own bot is tied to that agent permanently. Only admin can change it.
  * Commission is a % share of the DISTRIBUTABLE MARGIN of each delivered order:
        distributable = provider margin - payment fee - failure/refund reserve - message cost      (never below 0)
        commission    = distributable x agent share%      (30% starting, rising to 40% by 30-day volume tier)
    It never comes from money an agent deposited. Agents hold no float and Net365 holds no agent money.
  * Commission is SPEND-ONLY (moved to the agent's own Net365 wallet to pay for purchases). No cash withdrawal is built:
    a bank payout needs legal advice first.
  * Dashboard (/agent): links, customers, orders, commission statement, leaderboard rank, profile, optional own bot.
  * Bot registry: an agent's own Telegram bot (token from BotFather) is stored encrypted and served to server.js, which runs
    ALL bots in the single existing process. Nothing here creates another server.

Money safety
  * Commission is created by a background sweep that reads the transactions table; it is never called from payment code,
    so it cannot slow or break a payment. UNIQUE(kind, reference) makes it idempotent.
  * Only delivered, paid orders earn. A refunded order reverses its commission. Wallet top-ups, rewards, transfers,
    donations are never orders.
  * An agent's own purchases never earn anyone commission and an agent cannot be somebody else's customer.
  * Spending commission writes the ledger first, credits the wallet, and rolls the ledger row back if the credit fails.

Switched OFF by default (Admin -> Agents -> "Agent network is open"). Tables are created on start, nothing else changes.
"""
import hmac
import html as _html
import json
import logging
import os
import re
import secrets
import threading
import time
import uuid
from datetime import datetime, timedelta

from flask import Response, g, jsonify, redirect, request

logger = logging.getLogger("net365.agents")

NOT_ORDERS = ("wallet_funding", "reward", "referral", "transfer", "withdrawal", "payout", "crowdfund")
CATEGORIES = [("airtime", "Airtime"), ("data", "Data"), ("cable", "Cable TV"), ("electricity", "Electricity"),
              ("pins", "Exam pins"), ("other", "Other services")]
CAT_KEYS = [c[0] for c in CATEGORIES]
DEFAULTS = {
    "enabled": "0",             # the whole network on/off (sign-up, attribution, new commission)
    "open_signup": "1",         # accept new applications while enabled
    "new_only": "1",            # only customers with no earlier paid order can be attached
    "hold_hours": "24",         # commission is "pending" this long after delivery (refund window)
    "min_use": "100", "daily_use_cap": "200000", "max_per_tx": "0",
    "pay_fee_pct": "1.6",       # estimated payment-gateway cost, % of what the customer paid
    "pay_fee_flat": "0",        # plus this many naira per order
    "reserve_pct": "0.5",       # failure / refund reserve, % of the service amount
    "msg_cost": "0",            # estimated bot message cost per order (naira)
    "margin_airtime": "2.0", "margin_data": "3.0", "margin_cable": "1.0", "margin_electricity": "0.7",
    "margin_pins": "2.0", "margin_other": "0.5",    # provider margin, % of the service amount. SET THESE TO YOUR REAL FIGURES.
    "auto_tier": "1",
    "leaderboard": "1",         # public top-agents list
    "own_bots": "0",            # agents may submit their own Telegram bot (admin still approves each one)
    "bot_username": "Net365_Bot", "wa_number": "", "label": "Agent",
    "terms": ("I join as an independent agent, not an employee. I will promote Net365 honestly, will not create fake or duplicate "
              "accounts or buy through my own links to earn commission, and understand I earn only a share of Net365's earned margin on "
              "genuine delivered orders. Commission is spent on Net365 purchases. Net365 may suspend my agent status for misuse; "
              "this never affects my own customer account."),
}
DEFAULT_TIERS = [("Starter", 0, 30.0), ("Silver", 200000, 33.0), ("Gold", 1000000, 36.0), ("Platinum", 5000000, 40.0)]
_AMBIG = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _money(x):
    try:
        return round(float(x or 0), 2)
    except (TypeError, ValueError):
        return 0.0


def _naira(x):
    return "\u20A6{:,.0f}".format(_money(x))


def agent_id_for(n):
    return "AG-%06d" % int(n)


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


def slugify(s):
    s = re.sub(r"[^a-z0-9]+", "-", str(s or "").lower()).strip("-")[:40]
    return s or "agent"


_RL = {}


def _rl(key, n, secs):
    now = time.time()
    arr = [t for t in _RL.get(key, []) if now - t < secs]
    if len(arr) >= n:
        _RL[key] = arr
        return False
    arr.append(now)
    _RL[key] = arr
    if len(_RL) > 5000:
        for k in list(_RL)[:2500]:
            _RL.pop(k, None)
    return True


def init_agents(app, db, admin_required, login_required, decrypt_payload=None, encrypt=None, decrypt=None, notify=None):
    """notify(user_id, title, message) -> optional in-app notification."""
    enc = encrypt or (lambda s: s)
    dec = decrypt or (lambda s: s)
    sqlite3 = __import__("sqlite3")

    def conn():
        c = db.get_db_connection()
        try:
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA busy_timeout=8000")
        except Exception:
            pass
        return c

    # ---------------- tables ----------------
    def _setup():
        c = conn()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS agents (
            user_id TEXT PRIMARY KEY, agent_no INTEGER, agent_id TEXT UNIQUE, code TEXT UNIQUE, slug TEXT UNIQUE,
            status TEXT DEFAULT 'pending', tier TEXT DEFAULT 'Starter', tier_locked INTEGER DEFAULT 0, share_override REAL,
            display_name TEXT, tagline TEXT, city TEXT, state TEXT, phone TEXT, about TEXT, source TEXT,
            page_on INTEGER DEFAULT 1, terms_at TEXT, note TEXT, applied_at TEXT, approved_at TEXT, decided_by TEXT, updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS ag_settings (k TEXT PRIMARY KEY, v TEXT);
        CREATE TABLE IF NOT EXISTS ag_tiers (name TEXT PRIMARY KEY, min_gmv_30d REAL DEFAULT 0, share_pct REAL DEFAULT 30);
        CREATE TABLE IF NOT EXISTS ag_customers (
            customer_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, source TEXT, bot_id TEXT, attached_at TEXT, note TEXT
        );
        CREATE INDEX IF NOT EXISTS ix_agc_agent ON ag_customers(agent_id);
        CREATE TABLE IF NOT EXISTS ag_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, kind TEXT NOT NULL, reference TEXT NOT NULL,
            customer_id TEXT, category TEXT, base_amount REAL, margin REAL, distributable REAL, share_pct REAL,
            amount REAL NOT NULL, status TEXT DEFAULT 'ok', available_at TEXT, note TEXT, created_at TEXT,
            UNIQUE(kind, reference)
        );
        CREATE INDEX IF NOT EXISTS ix_agl_agent ON ag_ledger(agent_id, created_at);
        CREATE TABLE IF NOT EXISTS ag_clicks (agent_id TEXT, day TEXT, kind TEXT, n INTEGER DEFAULT 0, PRIMARY KEY(agent_id, day, kind));
        CREATE TABLE IF NOT EXISTS ag_bots (
            id INTEGER PRIMARY KEY AUTOINCREMENT, agent_id TEXT NOT NULL, platform TEXT DEFAULT 'telegram', username TEXT,
            token_enc TEXT, token_hash TEXT UNIQUE, status TEXT DEFAULT 'pending', by_agent INTEGER DEFAULT 0, note TEXT, created_at TEXT, updated_at TEXT
        );
        CREATE TABLE IF NOT EXISTS ag_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor TEXT, agent_id TEXT, action TEXT, detail TEXT);
        CREATE TABLE IF NOT EXISTS ag_meta (k TEXT PRIMARY KEY, v TEXT);
        """)
        for k, v in DEFAULTS.items():
            c.execute("INSERT OR IGNORE INTO ag_settings(k, v) VALUES(?,?)", (k, v))
        for t, m, s in DEFAULT_TIERS:
            c.execute("INSERT OR IGNORE INTO ag_tiers(name, min_gmv_30d, share_pct) VALUES(?,?,?)", (t, m, s))
        c.commit()

    try:
        _setup()
    except Exception as e:
        logger.error(f"Agent tables could not be created: {e}")

    def S(k, c=None):
        c = c or conn()
        r = c.execute("SELECT v FROM ag_settings WHERE k=?", (k,)).fetchone()
        return r[0] if r and r[0] is not None else DEFAULTS.get(k, "")

    def SF(k, c=None):
        try:
            return float(S(k, c))
        except (TypeError, ValueError):
            return float(DEFAULTS.get(k) or 0)

    def audit(c, actor, agent_id, action, detail=""):
        c.execute("INSERT INTO ag_audit(at, actor, agent_id, action, detail) VALUES(?,?,?,?,?)", (_now(), actor, str(agent_id), action, str(detail)[:500]))

    def enabled(c=None):
        return S("enabled", c) == "1"

    def agent_row(c, uid):
        return c.execute("SELECT * FROM agents WHERE user_id=?", (str(uid),)).fetchone()

    def agent_by_code(c, code):
        code = re.sub(r"[^A-Za-z0-9]", "", str(code or "")).upper()
        if not (4 <= len(code) <= 12):
            return None
        return c.execute("SELECT * FROM agents WHERE code=?", (code,)).fetchone()

    def share_for(c, a):
        try:
            if a["share_override"] is not None and float(a["share_override"]) > 0:
                return min(float(a["share_override"]), 90.0)
        except Exception:
            pass
        r = c.execute("SELECT share_pct FROM ag_tiers WHERE name=?", (a["tier"],)).fetchone()
        return float(r[0]) if r else 30.0

    def uname(c, uid):
        """First name only, for privacy."""
        try:
            have = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
            col = "full_name" if "full_name" in have else ("first_name" if "first_name" in have else ("name" if "name" in have else None))
            if col:
                r = c.execute(f"SELECT {col} FROM users WHERE CAST(id AS TEXT)=?", (str(uid),)).fetchone()
                if r and r[0]:
                    v = str(r[0])
                    if v.startswith("gAAAAA"):
                        try:
                            v = dec(v)
                        except Exception:
                            return "Customer"
                    return (v.split() or ["Customer"])[0][:20]
        except Exception:
            pass
        return "Customer"

    def balances(c, uid):
        now = _now()
        uid = str(uid)
        q = lambda sql, *a: c.execute(sql, a).fetchone()[0]
        pos_av = q("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND amount>0 AND status='ok' AND available_at<=?", uid, now)
        pend = q("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND amount>0 AND status='ok' AND available_at>?", uid, now)
        neg = q("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND amount<0 AND status='ok'", uid)
        earned = q("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND amount>0 AND status='ok'", uid)
        used = -q("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND kind='use' AND status='ok'", uid)
        return {"available": round(pos_av + neg, 2), "pending": round(pend, 2), "lifetime_earned": round(earned, 2), "spent": round(used, 2)}

    # ---------------- commission maths (pure, tested) ----------------
    def split(c, a, category, base, paid):
        margin_pct = SF("margin_" + category, c)
        margin = base * margin_pct / 100.0
        fee = paid * SF("pay_fee_pct", c) / 100.0 + SF("pay_fee_flat", c)
        reserve = base * SF("reserve_pct", c) / 100.0
        msg = SF("msg_cost", c)
        dist = max(0.0, margin - fee - reserve - msg)
        share = share_for(c, a)
        amt = round(dist * share / 100.0, 2)
        cap = SF("max_per_tx", c)
        if cap > 0:
            amt = min(amt, cap)
        return {"margin": round(margin, 2), "distributable": round(dist, 2), "share": share, "amount": max(0.0, amt)}

    # ---------------- background accrual ----------------
    def _take_lock(c, seconds):
        c.execute("INSERT OR IGNORE INTO ag_meta(k, v) VALUES('lock','0')")
        cur = c.execute("UPDATE ag_meta SET v=? WHERE k='lock' AND CAST(v AS REAL) < ?", (str(time.time()), time.time() - seconds))
        c.commit()
        return cur.rowcount == 1

    def _paid_orders_sql():
        ph = ",".join("?" * len(NOT_ORDERS))
        return ("LOWER(t.status) IN ('fulfilled','completed') AND LOWER(COALESCE(t.tx_type,'')) NOT IN (%s) "
                "AND UPPER(COALESCE(t.currency,'NGN'))='NGN'" % ph)

    def accrue(limit=200):
        c = conn()
        made = rev = 0
        if enabled(c):
            rows = c.execute(
                "SELECT t.reference, t.tx_type, t.amount, t.payload, t.user_id, a.user_id AS aid FROM transactions t "
                "JOIN ag_customers k ON CAST(k.customer_id AS TEXT)=CAST(t.user_id AS TEXT) "
                "JOIN agents a ON a.user_id=k.agent_id "
                "WHERE a.status='approved' AND t.created_at >= k.attached_at AND " + _paid_orders_sql() +
                " AND t.created_at >= datetime('now','-30 days') "
                "AND NOT EXISTS (SELECT 1 FROM agents x WHERE x.user_id=CAST(t.user_id AS TEXT) AND x.status IN ('approved','pending','suspended')) "
                "AND NOT EXISTS (SELECT 1 FROM ag_ledger l WHERE l.kind='commission' AND l.reference=t.reference) "
                "ORDER BY t.created_at LIMIT ?", (*NOT_ORDERS, limit)).fetchall()
            hold = SF("hold_hours", c)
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
                paid = _money(r["amount"])
                base = _money(payload.get("service_amount")) or max(0.0, paid - _money(payload.get("fee_amount")))
                cat = categorize(r["tx_type"], payload)
                a = agent_row(c, r["aid"])
                sp = split(c, a, cat, base, paid)
                avail = (datetime.utcnow() + timedelta(hours=hold)).strftime("%Y-%m-%d %H:%M:%S")
                try:
                    c.execute("INSERT INTO ag_ledger(agent_id, kind, reference, customer_id, category, base_amount, margin, distributable, share_pct, amount, status, available_at, created_at) "
                              "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)",
                              (str(r["aid"]), "commission", r["reference"], str(r["user_id"]), cat, base, sp["margin"], sp["distributable"], sp["share"], sp["amount"], "ok", avail, _now()))
                    made += 1
                except Exception as e:
                    if "UNIQUE" not in str(e):
                        logger.warning(f"Agent commission insert failed for {r['reference']}: {e}")
            c.commit()
        for l in c.execute(
                "SELECT l.id FROM ag_ledger l JOIN transactions t ON t.reference=l.reference "
                "WHERE l.kind='commission' AND l.status='ok' AND LOWER(t.status) IN ('refunded','reversed') LIMIT 100").fetchall():
            c.execute("UPDATE ag_ledger SET status='reversed', note='Order refunded' WHERE id=?", (l[0],))
            rev += 1
        c.commit()
        if S("auto_tier", c) == "1":
            _auto_tiers(c)
        return {"created": made, "reversed": rev}

    def gmv_30d(c, uid):
        return c.execute("SELECT COALESCE(SUM(base_amount),0) FROM ag_ledger WHERE agent_id=? AND kind='commission' AND status='ok' AND created_at >= datetime('now','-30 days')", (str(uid),)).fetchone()[0]

    def _auto_tiers(c):
        tiers = c.execute("SELECT name, min_gmv_30d FROM ag_tiers ORDER BY min_gmv_30d DESC").fetchall()
        for d in c.execute("SELECT user_id, tier FROM agents WHERE status='approved' AND tier_locked=0").fetchall():
            tot = gmv_30d(c, d[0])
            new = next((t[0] for t in tiers if tot >= (t[1] or 0)), "Starter")
            if new != d[1]:
                c.execute("UPDATE agents SET tier=?, updated_at=? WHERE user_id=?", (new, _now(), d[0]))
        c.commit()

    def _loop():
        time.sleep(75)
        every = max(60, int(os.getenv("AGENTS_SWEEP_SEC", "120")))
        while True:
            try:
                c = conn()
                if _take_lock(c, every - 10):
                    accrue()
            except Exception as e:
                logger.warning(f"Agent commission sweep error: {e}")
            time.sleep(every)

    if os.getenv("AGENTS_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on"):
        threading.Thread(target=_loop, daemon=True, name="agent-commission").start()

    # ---------------- helpers ----------------
    def _uid():
        return str(g.current_user_id)

    def _json():
        return request.get_json(silent=True) or {}

    def _links(c, a):
        code = a["code"]
        base = (os.getenv("NET365_PUBLIC_URL") or os.getenv("INVITE_BASE_URL") or request.host_url).rstrip("/")
        bot = re.sub(r"[^A-Za-z0-9_]", "", S("bot_username", c))
        wa = re.sub(r"\D", "", S("wa_number", c))
        own = c.execute("SELECT username FROM ag_bots WHERE agent_id=? AND status='active' AND platform='telegram' LIMIT 1", (a["user_id"],)).fetchone()
        out = {"web": "%s/a/%s" % (base, code), "page": "%s/agents/%s" % (base, a["slug"]),
               "telegram": ("https://t.me/%s?start=agent_%s" % (bot, code)) if bot else "",
               "whatsapp": ("https://wa.me/%s?text=agent%%20%s" % (wa, code)) if wa else "",
               "own_bot": ("https://t.me/%s" % own[0]) if own and own[0] else ""}
        return out

    def _stats(c, uid):
        uid = str(uid)
        d30 = "created_at >= datetime('now','-30 days')"
        cust = c.execute("SELECT COUNT(*) FROM ag_customers WHERE agent_id=?", (uid,)).fetchone()[0]
        cust30 = c.execute(f"SELECT COUNT(*) FROM ag_customers WHERE agent_id=? AND attached_at >= datetime('now','-30 days')", (uid,)).fetchone()[0]
        row = c.execute(f"SELECT COUNT(*), COUNT(DISTINCT customer_id), COALESCE(SUM(base_amount),0), COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND kind='commission' AND status='ok' AND {d30}", (uid,)).fetchone()
        clicks = c.execute("SELECT COALESCE(SUM(n),0) FROM ag_clicks WHERE agent_id=? AND day >= date('now','-30 days')", (uid,)).fetchone()[0]
        rank = None
        try:
            rows = c.execute(f"SELECT agent_id FROM ag_ledger WHERE kind='commission' AND status='ok' AND {d30} GROUP BY agent_id ORDER BY SUM(base_amount) DESC").fetchall()
            for i, r in enumerate(rows):
                if r[0] == uid:
                    rank = i + 1
        except Exception:
            pass
        return {"customers": cust, "new_customers_30d": cust30, "orders_30d": row[0], "active_customers_30d": row[1], "sales_30d": round(row[2], 2),
                "commission_30d": round(row[3], 2), "link_visits_30d": clicks, "rank": rank}

    def _tier_progress(c, a):
        tiers = c.execute("SELECT name, min_gmv_30d, share_pct FROM ag_tiers ORDER BY min_gmv_30d").fetchall()
        cur = gmv_30d(c, a["user_id"])
        nxt = next((t for t in tiers if (t[1] or 0) > cur and t[0] != a["tier"]), None)
        return {"gmv_30d": round(cur, 2), "next_tier": nxt[0] if nxt else None, "next_min": nxt[1] if nxt else None, "next_share": nxt[2] if nxt else None,
                "tiers": [{"name": t[0], "min_gmv_30d": t[1], "share_pct": t[2]} for t in tiers]}

    def _public(c, a, full=False):
        out = {"agent_id": a["agent_id"], "code": a["code"], "slug": a["slug"], "status": a["status"], "tier": a["tier"],
               "display_name": a["display_name"], "tagline": a["tagline"], "city": a["city"], "state": a["state"], "about": a["about"],
               "page_on": bool(a["page_on"]), "applied_at": a["applied_at"], "approved_at": a["approved_at"],
               "note": a["note"] if a["status"] in ("rejected", "suspended") else None}
        if a["status"] == "approved":
            out["share_pct"] = share_for(c, a)
            out["balances"] = balances(c, a["user_id"])
            out["links"] = _links(c, a)
        return out

    def _notify(uid, title, msg):
        try:
            if notify:
                notify(uid, title, msg)
        except Exception:
            pass

    def _new_code(c):
        for _ in range(30):
            code = "AG" + "".join(secrets.choice(_AMBIG) for _ in range(6))
            if not c.execute("SELECT 1 FROM agents WHERE code=?", (code,)).fetchone():
                return code
        raise RuntimeError("no free code")

    def _new_slug(c, name):
        base = slugify(name)
        slug = base
        n = 1
        while c.execute("SELECT 1 FROM agents WHERE slug=?", (slug,)).fetchone() or slug in ("me", "apply", "new", "agents", "api"):
            n += 1
            slug = "%s-%d" % (base, n) if n < 30 else "%s-%s" % (base, secrets.token_hex(2))
        return slug

    def _click(c, agent_uid, kind):
        try:
            c.execute("INSERT INTO ag_clicks(agent_id, day, kind, n) VALUES(?,?,?,1) ON CONFLICT(agent_id, day, kind) DO UPDATE SET n=n+1",
                      (str(agent_uid), datetime.utcnow().strftime("%Y-%m-%d"), kind))
            c.commit()
        except Exception:
            pass

    # ---------------- public API ----------------
    @app.route("/api/agents/config", methods=["GET"], endpoint="ag_config")
    def ag_config():
        c = conn()
        on = enabled(c)
        tiers = [{"name": t[0], "min_gmv_30d": t[1], "share_pct": t[2]} for t in c.execute("SELECT name, min_gmv_30d, share_pct FROM ag_tiers ORDER BY min_gmv_30d")]
        return jsonify({"success": True, "enabled": on, "open_signup": on and S("open_signup", c) == "1", "label": S("label", c) or "Agent",
                        "terms": S("terms", c), "tiers": tiers, "leaderboard": S("leaderboard", c) == "1",
                        "bot_username": S("bot_username", c), "own_bots": S("own_bots", c) == "1"})

    @app.route("/api/agents/public/<code>", methods=["GET"], endpoint="ag_public")
    def ag_public(code):
        c = conn()
        a = agent_by_code(c, code) if enabled(c) else None
        if not a or a["status"] != "approved":
            return jsonify({"success": False, "error": "unknown"}), 404
        return jsonify({"success": True, "display_name": a["display_name"], "tier": a["tier"], "city": a["city"], "code": a["code"]})

    @app.route("/api/agents/leaderboard", methods=["GET"], endpoint="ag_leaderboard")
    def ag_leaderboard():
        c = conn()
        if not enabled(c) or S("leaderboard", c) != "1":
            return jsonify({"success": True, "items": []})
        rows = c.execute("SELECT l.agent_id, SUM(l.base_amount) s, COUNT(*) o, COUNT(DISTINCT l.customer_id) cu FROM ag_ledger l JOIN agents a ON a.user_id=l.agent_id "
                         "WHERE l.kind='commission' AND l.status='ok' AND a.status='approved' AND l.created_at >= datetime('now','-30 days') "
                         "GROUP BY l.agent_id ORDER BY s DESC LIMIT 10").fetchall()
        items = []
        for i, r in enumerate(rows):
            a = agent_row(c, r[0])
            items.append({"rank": i + 1, "name": a["display_name"], "tier": a["tier"], "city": a["city"], "orders": r[2], "customers": r[3],
                          "slug": a["slug"] if a["page_on"] else None})
        return jsonify({"success": True, "items": items})

    # ---------------- agent API ----------------
    @app.route("/api/agents/me", methods=["GET"], endpoint="ag_me")
    @login_required
    def ag_me():
        c = conn()
        a = agent_row(c, _uid())
        on = enabled(c)
        mine = c.execute("SELECT agent_id, source, attached_at FROM ag_customers WHERE customer_id=?", (_uid(),)).fetchone()
        base = {"success": True, "network_open": on, "signup_open": on and S("open_signup", c) == "1", "terms": S("terms", c), "label": S("label", c),
                "categories": CATEGORIES, "min_use": SF("min_use", c), "own_bots": S("own_bots", c) == "1", "tiers": _tier_progress(c, {"user_id": "-", "tier": "Starter"})["tiers"],
                "attributed": bool(mine)}
        if not a:
            base["is_agent"] = False
            return jsonify(base)
        base["is_agent"] = True
        base["agent"] = _public(c, a)
        if a["status"] == "approved":
            base["stats"] = _stats(c, a["user_id"])
            base["progress"] = _tier_progress(c, a)
            bots = c.execute("SELECT id, username, status, platform, created_at FROM ag_bots WHERE agent_id=? ORDER BY id DESC", (a["user_id"],)).fetchall()
            base["bots"] = [dict(b) for b in bots]
            base["bot_username"] = S("bot_username", c)
        return jsonify(base)

    @app.route("/api/agents/apply", methods=["POST"], endpoint="ag_apply")
    @login_required
    def ag_apply():
        c = conn()
        if not enabled(c) or S("open_signup", c) != "1":
            return jsonify({"success": False, "error": "Agent sign-up is closed right now."}), 403
        d = _json()
        uid = _uid()
        name = re.sub(r"\s+", " ", str(d.get("display_name") or "")).strip()[:60]
        if len(name) < 2:
            return jsonify({"success": False, "error": "Enter the name customers will see (your business or trading name)."}), 400
        if not d.get("accept_terms"):
            return jsonify({"success": False, "error": "Please accept the agent terms."}), 400
        phone = re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:20]
        if len(re.sub(r"\D", "", phone)) < 10:
            return jsonify({"success": False, "error": "Enter a phone number we can reach you on."}), 400
        city = str(d.get("city") or "").strip()[:60]
        state = str(d.get("state") or "").strip()[:40]
        about = str(d.get("about") or "").strip()[:400]
        src = str(d.get("source") or "web").lower()
        src = src if src in ("web", "mobile", "telegram", "whatsapp", "index") else "web"
        existing = agent_row(c, uid)
        if existing and existing["status"] in ("approved", "pending", "suspended"):
            return jsonify({"success": True, "already": True, "agent": _public(c, existing)})
        if not _rl("apply:" + uid, 5, 3600):
            return jsonify({"success": False, "error": "Too many attempts. Try again later."}), 429
        try:
            if existing:
                c.execute("UPDATE agents SET status='pending', display_name=?, phone=?, city=?, state=?, about=?, source=?, terms_at=?, applied_at=?, updated_at=?, note=NULL WHERE user_id=?",
                          (name, phone, city, state, about, src, _now(), _now(), _now(), uid))
            else:
                n = (c.execute("SELECT COALESCE(MAX(agent_no),0) FROM agents").fetchone()[0] or 0) + 1
                c.execute("INSERT INTO agents(user_id, agent_no, agent_id, code, slug, status, tier, display_name, phone, city, state, about, source, terms_at, applied_at, updated_at) "
                          "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                          (uid, n, agent_id_for(n), _new_code(c), _new_slug(c, name), "pending", "Starter", name, phone, city, state, about, src, _now(), _now(), _now()))
            audit(c, "user", uid, "apply", f"{name} via {src}")
            c.commit()
        except Exception:
            logger.exception("Agent apply failed")
            return jsonify({"success": False, "error": "Could not save your application. Try again."}), 500
        return jsonify({"success": True, "agent": _public(c, agent_row(c, uid))})

    @app.route("/api/agents/profile", methods=["POST"], endpoint="ag_profile")
    @login_required
    def ag_profile():
        c = conn()
        a = agent_row(c, _uid())
        if not a or a["status"] != "approved":
            return jsonify({"success": False, "error": "Agent account is not active"}), 403
        d = _json()
        name = re.sub(r"\s+", " ", str(d.get("display_name") or a["display_name"])).strip()[:60]
        if len(name) < 2:
            return jsonify({"success": False, "error": "Enter a name"}), 400
        c.execute("UPDATE agents SET display_name=?, tagline=?, city=?, about=?, page_on=?, updated_at=? WHERE user_id=?",
                  (name, str(d.get("tagline") or "").strip()[:90], str(d.get("city") or "").strip()[:60], str(d.get("about") or "").strip()[:400],
                   1 if d.get("page_on", True) else 0, _now(), a["user_id"]))
        c.commit()
        return jsonify({"success": True, "agent": _public(c, agent_row(c, a["user_id"]))})

    @app.route("/api/agents/attach", methods=["POST"], endpoint="ag_attach")
    @login_required
    def ag_attach():
        """Tie the signed-in customer to an agent. Safe to call repeatedly: the first valid attachment wins and is permanent."""
        c = conn()
        if not enabled(c):
            return jsonify({"success": True, "result": "closed"})
        if not _rl("attach:" + (request.remote_addr or "?"), 60, 3600):
            return jsonify({"success": False, "error": "slow down"}), 429
        d = _json()
        uid = _uid()
        a = agent_by_code(c, d.get("code"))
        if not a or a["status"] != "approved":
            return jsonify({"success": True, "result": "invalid"})
        mine = c.execute("SELECT agent_id FROM ag_customers WHERE customer_id=?", (uid,)).fetchone()
        if mine:
            return jsonify({"success": True, "result": "already"})
        if str(a["user_id"]) == uid or agent_row(c, uid) is not None and agent_row(c, uid)["status"] in ("approved", "pending", "suspended"):
            return jsonify({"success": True, "result": "own"})
        # the same phone as the agent is treated as the agent buying through their own link
        try:
            have = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
            if "phone" in have and a["phone"]:
                r = c.execute("SELECT phone FROM users WHERE CAST(id AS TEXT)=?", (uid,)).fetchone()
                pv = str(r[0] or "") if r else ""
                if pv.startswith("gAAAAA"):
                    try:
                        pv = dec(pv)
                    except Exception:
                        pv = ""
                if pv and re.sub(r"\D", "", pv)[-10:] == re.sub(r"\D", "", a["phone"])[-10:]:
                    return jsonify({"success": True, "result": "own"})
        except Exception:
            pass
        if S("new_only", c) == "1":
            ph = ",".join("?" * len(NOT_ORDERS))
            n = c.execute("SELECT COUNT(*) FROM transactions t WHERE CAST(t.user_id AS TEXT)=? AND LOWER(t.status) IN ('fulfilled','completed') "
                          f"AND LOWER(COALESCE(t.tx_type,'')) NOT IN ({ph})", (uid, *NOT_ORDERS)).fetchone()[0]
            if n:
                return jsonify({"success": True, "result": "not_new"})
        src = str(d.get("source") or "web").lower()
        src = src if src in ("web", "mobile", "telegram", "whatsapp", "index", "bot") else "web"
        bot_id = str(d.get("bot_id") or "")[:40] or None
        try:
            c.execute("INSERT INTO ag_customers(customer_id, agent_id, source, bot_id, attached_at) VALUES(?,?,?,?,?)", (uid, a["user_id"], src, bot_id, _now()))
            c.commit()
        except Exception:
            return jsonify({"success": True, "result": "already"})
        _click(c, a["user_id"], "signup")
        return jsonify({"success": True, "result": "ok", "agent_name": a["display_name"]})

    @app.route("/api/agents/ledger", methods=["GET"], endpoint="ag_ledger")
    @login_required
    def ag_ledger():
        c = conn()
        a = agent_row(c, _uid())
        if not a or a["status"] != "approved":
            return jsonify({"success": False, "error": "Agent account is not active"}), 403
        rows = c.execute("SELECT kind, reference, category, base_amount, margin, distributable, share_pct, amount, status, available_at, note, created_at "
                         "FROM ag_ledger WHERE agent_id=? ORDER BY id DESC LIMIT 100", (a["user_id"],)).fetchall()
        return jsonify({"success": True, "items": [dict(r) for r in rows], "balances": balances(c, a["user_id"])})

    @app.route("/api/agents/customers", methods=["GET"], endpoint="ag_customers")
    @login_required
    def ag_customers():
        c = conn()
        a = agent_row(c, _uid())
        if not a or a["status"] != "approved":
            return jsonify({"success": False, "error": "Agent account is not active"}), 403
        rows = c.execute("SELECT k.customer_id, k.source, k.attached_at, "
                         "(SELECT COUNT(*) FROM ag_ledger l WHERE l.agent_id=k.agent_id AND l.customer_id=k.customer_id AND l.kind='commission' AND l.status='ok') o, "
                         "(SELECT COALESCE(SUM(base_amount),0) FROM ag_ledger l WHERE l.agent_id=k.agent_id AND l.customer_id=k.customer_id AND l.kind='commission' AND l.status='ok') s, "
                         "(SELECT COALESCE(SUM(amount),0) FROM ag_ledger l WHERE l.agent_id=k.agent_id AND l.customer_id=k.customer_id AND l.kind='commission' AND l.status='ok') cm, "
                         "(SELECT MAX(created_at) FROM ag_ledger l WHERE l.agent_id=k.agent_id AND l.customer_id=k.customer_id AND l.kind='commission') last "
                         "FROM ag_customers k WHERE k.agent_id=? ORDER BY k.attached_at DESC LIMIT 200", (a["user_id"],)).fetchall()
        items = [{"name": uname(c, r["customer_id"]), "source": r["source"], "joined": r["attached_at"], "orders": r["o"], "sales": round(r["s"], 2),
                  "commission": round(r["cm"], 2), "last_order": r["last"]} for r in rows]
        return jsonify({"success": True, "items": items})

    @app.route("/api/agents/use-commission", methods=["POST"], endpoint="ag_use")
    @login_required
    def ag_use():
        c = conn()
        uid = _uid()
        a = agent_row(c, uid)
        if not a or a["status"] != "approved" or not enabled(c):
            return jsonify({"success": False, "error": "Agent account is not active"}), 403
        d = _json()
        if d.get("all") is True:
            amt = balances(c, uid)["available"]
        else:
            try:
                amt = round(float(d.get("amount")), 2)
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "Enter an amount"}), 400
        mn = SF("min_use", c)
        if amt < max(mn, 0.01):
            return jsonify({"success": False, "error": f"The smallest amount you can use is \u20A6{mn:g}"}), 400
        ref = "AUSE-" + uuid.uuid4().hex[:16].upper()
        try:
            c.execute("BEGIN IMMEDIATE")
            bal = balances(c, uid)["available"]
            if amt > bal + 0.001:
                c.execute("ROLLBACK")
                return jsonify({"success": False, "error": f"You only have \u20A6{bal:,.2f} available"}), 400
            cap = SF("daily_use_cap", c)
            if cap > 0:
                today = -c.execute("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE agent_id=? AND kind='use' AND status='ok' AND created_at >= date('now')", (uid,)).fetchone()[0]
                if today + amt > cap + 0.001:
                    c.execute("ROLLBACK")
                    return jsonify({"success": False, "error": f"Daily limit is \u20A6{cap:,.0f}. You can still use \u20A6{max(0, cap - today):,.0f} today."}), 400
            c.execute("INSERT INTO ag_ledger(agent_id, kind, reference, category, amount, status, note, created_at, available_at) VALUES(?,?,?,?,?,?,?,?,?)",
                      (uid, "use", ref, "wallet", -amt, "ok", "Moved to wallet", _now(), _now()))
            c.execute("COMMIT")
        except Exception:
            try:
                c.execute("ROLLBACK")
            except Exception:
                pass
            logger.exception("Agent use-commission ledger step failed")
            return jsonify({"success": False, "error": "Could not complete this. Nothing was taken."}), 500
        ok = False
        try:
            db.ensure_wallet(uid, "NGN")
            res = db.credit_wallet(user_id=uid, amount=amt, currency="NGN", description="Agent commission moved to wallet",
                                   reference=ref, metadata={"source": "agent_commission"})
            ok = bool(res and res.get("success"))
        except Exception:
            logger.exception("Agent wallet credit failed")
        if not ok:
            c.execute("UPDATE ag_ledger SET status='failed', note='Wallet credit failed, rolled back' WHERE reference=? AND kind='use'", (ref,))
            c.commit()
            return jsonify({"success": False, "error": "Could not add it to your wallet. Your commission is unchanged."}), 502
        audit(c, "agent", uid, "use_commission", f"{amt} -> wallet {ref}")
        c.commit()
        return jsonify({"success": True, "moved": amt, "balances": balances(c, uid), "reference": ref})

    # ---------------- agent's own bot (token pasted from BotFather) ----------------
    def _tg_getme(token):
        import urllib.request
        base = os.getenv("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")
        req = urllib.request.Request(f"{base}/bot{token}/getMe")
        with urllib.request.urlopen(req, timeout=8) as r:
            j = json.loads(r.read().decode("utf-8"))
        if not j.get("ok"):
            raise ValueError("rejected")
        return j["result"]

    def _add_bot(c, agent_uid, token, status, by_agent):
        token = str(token or "").strip()
        if not re.fullmatch(r"\d{6,12}:[A-Za-z0-9_-]{30,50}", token):
            return None, "That does not look like a bot token. Copy it exactly from BotFather."
        if token == os.getenv("TELEGRAM_BOT_TOKEN"):
            return None, "That is Net365's own bot."
        import hashlib
        th = hashlib.sha256(token.encode()).hexdigest()
        if c.execute("SELECT 1 FROM ag_bots WHERE token_hash=?", (th,)).fetchone():
            return None, "This bot is already registered."
        try:
            me = _tg_getme(token)
        except Exception:
            return None, "Telegram did not accept this token. Check it, or try again in a minute."
        cur = c.execute("INSERT INTO ag_bots(agent_id, platform, username, token_enc, token_hash, status, by_agent, created_at, updated_at) VALUES(?,?,?,?,?,?,?,?,?)",
                        (str(agent_uid), "telegram", me.get("username"), enc(token), th, status, 1 if by_agent else 0, _now(), _now()))
        c.commit()
        return {"id": cur.lastrowid, "username": me.get("username")}, None

    @app.route("/api/agents/bot", methods=["POST"], endpoint="ag_bot_submit")
    @login_required
    def ag_bot_submit():
        c = conn()
        a = agent_row(c, _uid())
        if not a or a["status"] != "approved" or not enabled(c) or S("own_bots", c) != "1":
            return jsonify({"success": False, "error": "Own bots are not open yet."}), 403
        if c.execute("SELECT COUNT(*) FROM ag_bots WHERE agent_id=? AND status IN ('pending','active')", (a["user_id"],)).fetchone()[0] >= 1:
            return jsonify({"success": False, "error": "You already have a bot. Ask support to change it."}), 400
        if not _rl("bot:" + _uid(), 5, 3600):
            return jsonify({"success": False, "error": "Too many attempts. Try later."}), 429
        res, err = _add_bot(c, a["user_id"], _json().get("token"), "pending", True)
        if err:
            return jsonify({"success": False, "error": err}), 400
        audit(c, "agent", a["user_id"], "bot_submit", "@" + str(res["username"]))
        c.commit()
        return jsonify({"success": True, "username": res["username"], "message": "Received. Net365 will switch your bot on after a quick check."})

    @app.route("/api/agents/bot/registry", methods=["GET"], endpoint="ag_bot_registry")
    def ag_bot_registry():
        """Read by server.js only (shared bot secret). Returns every active agent bot so one process can run them all."""
        secret = os.getenv("WHATSAPP_BOT_SECRET") or ""
        got = request.headers.get("X-Bot-Secret") or ""
        if not secret or not hmac.compare_digest(secret, got):
            return jsonify({"success": False, "error": "forbidden"}), 403
        c = conn()
        if not enabled(c):
            return jsonify({"success": True, "bots": []})
        out = []
        for b in c.execute("SELECT b.id, b.username, b.token_enc, a.code, a.display_name FROM ag_bots b JOIN agents a ON a.user_id=b.agent_id "
                           "WHERE b.status='active' AND b.platform='telegram' AND a.status='approved'").fetchall():
            try:
                tok = dec(b["token_enc"])
            except Exception:
                continue
            out.append({"id": str(b["id"]), "username": b["username"], "token": tok, "agent_code": b["code"], "agent_name": b["display_name"]})
        return jsonify({"success": True, "bots": out})

    # ---------------- public pages ----------------
    @app.route("/a/<code>", methods=["GET"], endpoint="ag_short")
    def ag_short(code):
        c = conn()
        a = agent_by_code(c, code) if enabled(c) else None
        code_clean = re.sub(r"[^A-Za-z0-9]", "", code).upper()[:12]
        if a and a["status"] == "approved":
            _click(c, a["user_id"], "visit")
        page = SHORT_HTML.replace("__CODE__", _html.escape(code_clean if a and a["status"] == "approved" else "", quote=True))
        return Response(page, mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.route("/agents", methods=["GET"], endpoint="ag_directory")
    def ag_directory():
        return Response(DIRECTORY_HTML, mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.route("/api/agents/directory", methods=["GET"], endpoint="ag_directory_api")
    def ag_directory_api():
        c = conn()
        if not enabled(c):
            return jsonify({"success": True, "items": []})
        rows = c.execute("SELECT display_name, tagline, city, tier, slug FROM agents WHERE status='approved' AND page_on=1 ORDER BY approved_at DESC LIMIT 60").fetchall()
        return jsonify({"success": True, "items": [dict(r) for r in rows]})

    @app.route("/agents/<slug>", methods=["GET"], endpoint="ag_page")
    def ag_page(slug):
        c = conn()
        a = c.execute("SELECT * FROM agents WHERE slug=?", (slug,)).fetchone() if enabled(c) else None
        if not a or a["status"] != "approved" or not a["page_on"]:
            return Response("<!doctype html><meta name=viewport content='width=device-width,initial-scale=1'><body style='font-family:system-ui;padding:30px'>"
                            "<h2>Agent not found</h2><p><a href='/agents'>See Net365 agents</a></p>", status=404, mimetype="text/html")
        _click(c, a["user_id"], "page")
        ln = _links(c, a)
        e = lambda v: _html.escape(str(v or ""), quote=True)
        btns = []
        if ln["own_bot"]:
            btns.append(("Chat on Telegram", ln["own_bot"], "tg"))
        elif ln["telegram"]:
            btns.append(("Chat on Telegram", ln["telegram"], "tg"))
        if ln["whatsapp"]:
            btns.append(("Chat on WhatsApp", ln["whatsapp"], "wa"))
        btns.append(("Open Net365 on the web", ln["web"], "web"))
        page = (AGENT_HTML.replace("__NAME__", e(a["display_name"])).replace("__TAG__", e(a["tagline"] or "Airtime, data, electricity, TV and exam pins")).replace("__CITY__", e(a["city"]))
                .replace("__TIER__", e(a["tier"])).replace("__ABOUT__", e(a["about"])).replace("__ID__", e(a["agent_id"]))
                .replace("__INITIAL__", e((a["display_name"] or "A")[:1].upper()))
                .replace("__BTNS__", "".join('<a class="b %s" href="%s" rel="noopener">%s</a>' % (k, e(u), e(t)) for t, u, k in btns)))
        return Response(page, mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.route("/agent", methods=["GET"], endpoint="ag_dashboard_page")
    def ag_dashboard_page():
        return Response(DASH_HTML, mimetype="text/html", headers={"Cache-Control": "no-store"})

    @app.route("/net365-agents.js", methods=["GET"], endpoint="ag_mobile_js")
    def _mjs():
        return Response(MOBILE_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    @app.route("/admin_agents.js", methods=["GET"], endpoint="ag_admin_js")
    def _ajs():
        return Response(ADMIN_JS, mimetype="application/javascript", headers={"Cache-Control": "no-store"})

    # ---------------- admin ----------------
    def _email_for(c, uid):
        try:
            have = {r[1] for r in c.execute("PRAGMA table_info(users)").fetchall()}
            if "email" in have:
                r = c.execute("SELECT email FROM users WHERE CAST(id AS TEXT)=?", (str(uid),)).fetchone()
                v = r[0] if r else ""
                if v and str(v).startswith("gAAAAA"):
                    try:
                        v = dec(v)
                    except Exception:
                        v = ""
                return v or ""
        except Exception:
            pass
        return ""

    @app.route("/api/admin/agents", methods=["GET"], endpoint="ag_admin_get")
    @admin_required
    def ag_admin_get():
        c = conn()
        settings = {k: S(k, c) for k in DEFAULTS}
        tiers = [dict(r) for r in c.execute("SELECT name, min_gmv_30d, share_pct FROM ag_tiers ORDER BY min_gmv_30d")]
        out = []
        for a in c.execute("SELECT * FROM agents ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, applied_at DESC LIMIT 300").fetchall():
            x = {"user_id": a["user_id"], "agent_id": a["agent_id"], "code": a["code"], "slug": a["slug"], "status": a["status"], "tier": a["tier"], "tier_locked": a["tier_locked"],
                 "share_override": a["share_override"], "display_name": a["display_name"], "phone": a["phone"], "city": a["city"], "state": a["state"], "about": a["about"],
                 "source": a["source"], "applied_at": a["applied_at"], "approved_at": a["approved_at"], "note": a["note"], "email": _email_for(c, a["user_id"])}
            if a["status"] == "approved":
                x["balances"] = balances(c, a["user_id"])
                x["stats"] = _stats(c, a["user_id"])
                x["share_pct"] = share_for(c, a)
            out.append(x)
        counts = dict(c.execute("SELECT status, COUNT(*) FROM agents GROUP BY status").fetchall())
        owed = c.execute("SELECT COALESCE(SUM(amount),0) FROM ag_ledger WHERE status='ok'").fetchone()[0]
        bots = [dict(r) for r in c.execute("SELECT b.id, b.agent_id, b.username, b.status, b.by_agent, b.created_at, a.display_name, a.code FROM ag_bots b LEFT JOIN agents a ON a.user_id=b.agent_id ORDER BY b.id DESC LIMIT 100")]
        attached = c.execute("SELECT COUNT(*) FROM ag_customers").fetchone()[0]
        return jsonify({"success": True, "settings": settings, "tiers": tiers, "agents": out, "counts": counts, "commission_owed": round(owed, 2),
                        "bots": bots, "customers_attached": attached, "categories": CATEGORIES})

    @app.route("/api/admin/agents/settings", methods=["POST"], endpoint="ag_admin_settings")
    @admin_required
    def ag_admin_settings():
        c = conn()
        d = _json()
        sets = d.get("settings") or {}
        numeric = {"hold_hours", "min_use", "daily_use_cap", "max_per_tx", "pay_fee_pct", "pay_fee_flat", "reserve_pct", "msg_cost"} | {"margin_" + k for k in CAT_KEYS}
        for k, v in sets.items():
            if k not in DEFAULTS:
                continue
            v = str(v).strip()
            if k in numeric:
                try:
                    f = float(v)
                    if f < 0 or f > 1000000:
                        continue
                except ValueError:
                    continue
                v = ("%g" % f)
            elif k in ("enabled", "open_signup", "new_only", "auto_tier", "leaderboard", "own_bots"):
                v = "1" if v in ("1", "true", "True") else "0"
            elif k == "bot_username":
                v = re.sub(r"[^A-Za-z0-9_]", "", v)[:40]
            elif k == "wa_number":
                v = re.sub(r"\D", "", v)[:16]
            elif k == "label":
                v = re.sub(r"[<>&]", "", v)[:20] or "Agent"
            else:
                v = v[:2000]
            c.execute("INSERT INTO ag_settings(k, v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
        for t in d.get("tiers") or []:
            try:
                sp = float(t.get("share_pct"))
                mg = float(t.get("min_gmv_30d"))
            except (TypeError, ValueError):
                continue
            if 0 <= sp <= 90 and mg >= 0:
                c.execute("UPDATE ag_tiers SET share_pct=?, min_gmv_30d=? WHERE name=?", (sp, mg, str(t.get("name"))))
        audit(c, "admin", "-", "settings", ",".join(sorted(sets.keys()))[:300])
        c.commit()
        return jsonify({"success": True})

    @app.route("/api/admin/agents/<uid>/action", methods=["POST"], endpoint="ag_admin_action")
    @admin_required
    def ag_admin_action(uid):
        c = conn()
        a = agent_row(c, uid)
        if not a:
            return jsonify({"success": False, "error": "Not found"}), 404
        d = _json()
        act = str(d.get("action") or "")
        note = str(d.get("note") or "").strip()[:300]
        if act == "approve":
            c.execute("UPDATE agents SET status='approved', approved_at=COALESCE(approved_at, ?), decided_by='admin', note=NULL, updated_at=? WHERE user_id=?", (_now(), _now(), uid))
        elif act == "reject":
            c.execute("UPDATE agents SET status='rejected', note=?, decided_by='admin', updated_at=? WHERE user_id=?", (note or "Not approved", _now(), uid))
        elif act == "suspend":
            c.execute("UPDATE agents SET status='suspended', note=?, updated_at=? WHERE user_id=?", (note or "Suspended", _now(), uid))
        elif act == "reinstate":
            c.execute("UPDATE agents SET status='approved', note=NULL, updated_at=? WHERE user_id=?", (_now(), uid))
        elif act == "tier":
            t = str(d.get("tier") or "")
            if not c.execute("SELECT 1 FROM ag_tiers WHERE name=?", (t,)).fetchone():
                return jsonify({"success": False, "error": "Unknown tier"}), 400
            c.execute("UPDATE agents SET tier=?, tier_locked=?, updated_at=? WHERE user_id=?", (t, 1 if d.get("lock", True) else 0, _now(), uid))
        elif act == "unlock_tier":
            c.execute("UPDATE agents SET tier_locked=0, updated_at=? WHERE user_id=?", (_now(), uid))
        elif act == "share":
            try:
                v = d.get("share_pct")
                v = None if v in (None, "", 0, "0") else float(v)
            except (TypeError, ValueError):
                return jsonify({"success": False, "error": "Enter a number"}), 400
            if v is not None and not (0 < v <= 90):
                return jsonify({"success": False, "error": "Share must be between 1 and 90"}), 400
            c.execute("UPDATE agents SET share_override=?, updated_at=? WHERE user_id=?", (v, _now(), uid))
        else:
            return jsonify({"success": False, "error": "Unknown action"}), 400
        audit(c, "admin", uid, act, note or str(d.get("tier") or d.get("share_pct") or ""))
        c.commit()
        msgs = {"approve": "You are now a Net365 agent. Open the Agent page to get your links.", "reject": "Your agent application was not approved. " + (note or ""),
                "suspend": "Your agent account has been suspended. Contact support.", "reinstate": "Your agent account is active again."}
        if act in msgs:
            _notify(uid, "Net365 agent", msgs[act])
        return jsonify({"success": True, "agent": _public(c, agent_row(c, uid))})

    @app.route("/api/admin/agents/<uid>/ledger", methods=["GET"], endpoint="ag_admin_ledger")
    @admin_required
    def ag_admin_ledger(uid):
        c = conn()
        rows = c.execute("SELECT * FROM ag_ledger WHERE agent_id=? ORDER BY id DESC LIMIT 150", (str(uid),)).fetchall()
        custs = c.execute("SELECT customer_id, source, bot_id, attached_at FROM ag_customers WHERE agent_id=? ORDER BY attached_at DESC LIMIT 150", (str(uid),)).fetchall()
        return jsonify({"success": True, "items": [dict(r) for r in rows], "customers": [dict(r) for r in custs], "balances": balances(c, uid)})

    @app.route("/api/admin/agents/<uid>/adjust", methods=["POST"], endpoint="ag_admin_adjust")
    @admin_required
    def ag_admin_adjust(uid):
        c = conn()
        if not agent_row(c, uid):
            return jsonify({"success": False, "error": "Not found"}), 404
        d = _json()
        try:
            amt = round(float(d.get("amount")), 2)
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Enter an amount"}), 400
        note = str(d.get("note") or "").strip()[:200]
        if not amt or not note:
            return jsonify({"success": False, "error": "Amount and a reason are required"}), 400
        ref = "AADJ-" + uuid.uuid4().hex[:12].upper()
        c.execute("INSERT INTO ag_ledger(agent_id, kind, reference, category, amount, status, note, created_at, available_at) VALUES(?,?,?,?,?,?,?,?,?)",
                  (str(uid), "adjust", ref, "adjust", amt, "ok", note, _now(), _now()))
        audit(c, "admin", uid, "adjust", f"{amt} {note}")
        c.commit()
        return jsonify({"success": True, "balances": balances(c, uid)})

    @app.route("/api/admin/agents/reassign", methods=["POST"], endpoint="ag_admin_reassign")
    @admin_required
    def ag_admin_reassign():
        """Attribution is permanent for everyone except admin. Future orders follow the new agent; paid commission is untouched."""
        c = conn()
        d = _json()
        cust = str(d.get("customer_id") or "")
        to = d.get("agent_user_id")
        if not cust:
            return jsonify({"success": False, "error": "customer_id required"}), 400
        if not to:
            c.execute("DELETE FROM ag_customers WHERE customer_id=?", (cust,))
        else:
            if not agent_row(c, to) or str(to) == cust:
                return jsonify({"success": False, "error": "Choose an existing agent"}), 400
            c.execute("INSERT INTO ag_customers(customer_id, agent_id, source, attached_at, note) VALUES(?,?,?,?,?) "
                      "ON CONFLICT(customer_id) DO UPDATE SET agent_id=excluded.agent_id, attached_at=excluded.attached_at, note=excluded.note", (cust, str(to), "admin", _now(), "Reassigned by admin"))
        audit(c, "admin", to or "-", "reassign", f"customer {cust}")
        c.commit()
        return jsonify({"success": True})

    @app.route("/api/admin/agents/sweep", methods=["POST"], endpoint="ag_admin_sweep")
    @admin_required
    def ag_admin_sweep():
        try:
            return jsonify({"success": True, **accrue()})
        except Exception as e:
            return jsonify({"success": False, "error": str(e)[:200]}), 500

    @app.route("/api/admin/agents/bots", methods=["POST"], endpoint="ag_admin_bot_add")
    @admin_required
    def ag_admin_bot_add():
        c = conn()
        d = _json()
        a = agent_by_code(c, d.get("agent_code")) or agent_row(c, d.get("agent_user_id") or "")
        if not a:
            return jsonify({"success": False, "error": "Agent not found (use the agent code)"}), 400
        res, err = _add_bot(c, a["user_id"], d.get("token"), "active", False)
        if err:
            return jsonify({"success": False, "error": err}), 400
        audit(c, "admin", a["user_id"], "bot_add", "@" + str(res["username"]))
        c.commit()
        return jsonify({"success": True, "username": res["username"]})

    @app.route("/api/admin/agents/bots/<int:bid>/action", methods=["POST"], endpoint="ag_admin_bot_action")
    @admin_required
    def ag_admin_bot_action(bid):
        c = conn()
        act = str(_json().get("action") or "")
        b = c.execute("SELECT * FROM ag_bots WHERE id=?", (bid,)).fetchone()
        if not b:
            return jsonify({"success": False, "error": "Not found"}), 404
        if act == "activate":
            c.execute("UPDATE ag_bots SET status='active', updated_at=? WHERE id=?", (_now(), bid))
        elif act == "disable":
            c.execute("UPDATE ag_bots SET status='disabled', updated_at=? WHERE id=?", (_now(), bid))
        elif act == "delete":
            c.execute("DELETE FROM ag_bots WHERE id=?", (bid,))
        else:
            return jsonify({"success": False, "error": "Unknown action"}), 400
        audit(c, "admin", b["agent_id"], "bot_" + act, "@" + str(b["username"]))
        c.commit()
        return jsonify({"success": True})

    return {"accrue": accrue, "split": lambda a, cat, base, paid: split(conn(), a, cat, base, paid), "balances": lambda uid: balances(conn(), uid)}


# =====================================================================================================
# Pages and scripts
# =====================================================================================================
_BASE_CSS = r"""
:root{--bg:#f6f8fb;--card:#fff;--ink:#0f172a;--mut:#64748b;--line:#e2e8f0;--pri:#0d9488;--pri2:#0f766e;--warn:#d97706;--bad:#c93434;--ok:#16a34a}
@media(prefers-color-scheme:dark){:root{--bg:#0b1220;--card:#111a2e;--ink:#e6edf7;--mut:#94a3b8;--line:#1f2a44;--pri:#2dd4bf;--pri2:#14b8a6}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:680px;margin:0 auto;padding:16px}.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:14px;margin:12px 0}
h1{font-size:22px;margin:6px 0}h2{font-size:17px;margin:0 0 8px}.mut{color:var(--mut);font-size:13px}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center;justify-content:space-between}
a{color:var(--pri2)}label{display:block;font-weight:600;margin:10px 0 4px;font-size:13px}input,select,textarea{width:100%;padding:10px;border-radius:10px;border:1px solid var(--line);background:var(--bg);color:var(--ink);font:inherit}
.go{display:inline-block;border:0;border-radius:12px;background:var(--pri);color:#04201d;font-weight:700;padding:11px 16px;cursor:pointer;text-decoration:none;font:inherit;font-weight:700}
.go.alt{background:transparent;color:var(--ink);border:1px solid var(--line)}.pill{display:inline-block;border-radius:99px;padding:2px 10px;font-size:12px;font-weight:700;background:var(--line);color:var(--ink)}
.pill.ok{background:rgba(22,163,74,.18);color:var(--ok)}.pill.w{background:rgba(217,119,6,.18);color:var(--warn)}.err{color:var(--bad);font-size:13px;margin:6px 0}
.grid{display:grid;grid-template-columns:repeat(2,1fr);gap:10px}.stat{background:var(--bg);border-radius:12px;padding:10px}.stat b{display:block;font-size:19px}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:6px 4px;border-top:1px solid var(--line);text-align:left}
.lnk{display:flex;gap:8px;align-items:center;margin:6px 0}.lnk input{flex:1;font-size:12px}
"""

SHORT_HTML = r"""<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Net365</title>
<meta name="robots" content="noindex"></head><body style="font-family:system-ui;padding:30px;text-align:center"><p>Opening Net365&hellip;</p>
<script>(function(){var c="__CODE__";try{if(c){localStorage.setItem('n365_agent',c);document.cookie='n365_agent='+c+';path=/;max-age=2592000;SameSite=Lax'}}catch(e){}
location.replace('/'+(c?'?agent='+encodeURIComponent(c):''));})();</script><noscript><a href="/">Continue to Net365</a></noscript></body></html>"""

AGENT_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>__NAME__ - Net365 agent</title><meta name="description" content="__NAME__ sells airtime, data, electricity, TV and exam pins with Net365."><style>""" + _BASE_CSS + r"""
.hero{text-align:center;padding:18px 6px}.av{width:78px;height:78px;border-radius:50%;display:grid;place-items:center;margin:0 auto 10px;font-size:34px;font-weight:800;color:#04201d;background:radial-gradient(circle at 35% 28%,#99f6e4,#0d9488)}
.b{display:block;text-align:center;padding:14px;border-radius:14px;margin:10px 0;font-weight:700;text-decoration:none;background:var(--pri);color:#04201d}.b.tg{background:#229ed9;color:#fff}.b.wa{background:#25d366;color:#04201d}.b.web{background:transparent;color:var(--ink);border:1px solid var(--line)}
.chips span{display:inline-block;margin:3px;padding:5px 11px;border-radius:99px;background:var(--bg);border:1px solid var(--line);font-size:13px}
</style></head><body><div class="wrap"><div class="hero"><div class="av">__INITIAL__</div><h1>__NAME__</h1><div class="mut">__TAG__</div>
<div style="margin-top:8px"><span class="pill ok">Net365 agent</span> <span class="pill">__TIER__</span> <span class="mut">__CITY__</span></div></div>
<div class="card">__BTNS__</div>
<div class="card"><h2>What you can buy</h2><div class="chips"><span>Airtime</span><span>Data</span><span>Electricity</span><span>Cable TV</span><span>WAEC / JAMB pins</span></div>
<p class="mut" style="margin-top:10px">__ABOUT__</p></div>
<div class="card mut">Payments are handled by Net365 and its payment partner. __NAME__ never sees your card, PIN or bank details. Agent ID __ID__. Independent Net365 agent.</div>
<p class="mut" style="text-align:center">Powered by Net365 &middot; <a href="/agents">All agents</a></p></div></body></html>"""

DIRECTORY_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Net365 agents</title><style>""" + _BASE_CSS + r"""
a.item{display:block;text-decoration:none;color:var(--ink)}</style></head><body><div class="wrap"><h1>Net365 agents</h1>
<div class="mut">Independent agents who sell airtime, data, electricity, TV and exam pins with Net365.</div>
<div class="card"><div class="row"><div><b>Want to earn with Net365?</b><div class="mut">Share your link, earn a share of Net365's margin on your customers' orders.</div></div><a class="go" href="/agent">Become an agent</a></div></div>
<div id="lb"></div><div id="list"></div></div><script>
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
fetch('/api/agents/leaderboard').then(function(r){return r.json()}).then(function(r){if(!r.items||!r.items.length)return;
 document.getElementById('lb').innerHTML='<div class="card"><h2>Top agents this month</h2><table>'+r.items.map(function(x){return '<tr><td>#'+x.rank+'</td><td>'+(x.slug?'<a href="/agents/'+esc(x.slug)+'">'+esc(x.name)+'</a>':esc(x.name))+'</td><td>'+esc(x.tier)+'</td><td>'+x.orders+' orders</td></tr>'}).join('')+'</table></div>'}).catch(function(){});
fetch('/api/agents/directory').then(function(r){return r.json()}).then(function(r){var l=document.getElementById('list');if(!r.items||!r.items.length){l.innerHTML='<div class="card mut">No agents are listed yet.</div>';return}
 l.innerHTML=r.items.map(function(x){return '<a class="card item" href="/agents/'+esc(x.slug)+'"><b>'+esc(x.display_name)+'</b> <span class="pill">'+esc(x.tier)+'</span><div class="mut">'+esc(x.tagline||'')+(x.city?' &middot; '+esc(x.city):'')+'</div></a>'}).join('')}).catch(function(){});
</script></body></html>"""

DASH_HTML = r"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Net365 agent</title><style>""" + _BASE_CSS + r"""
</style></head><body><div class="wrap"><div class="row"><h1 id="ttl">Net365 agent</h1><a href="/" class="mut">&larr; Net365</a></div><div id="root"><div class="card mut">Loading&hellip;</div></div></div>
<script>
var $=function(i){return document.getElementById(i)};
function esc(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]})}
var ngn=function(n){return '\u20A6'+Number(n||0).toLocaleString(undefined,{maximumFractionDigits:0})};
function api(p,b){var o={credentials:'same-origin'};if(b!==undefined){o.method='POST';o.headers={'Content-Type':'application/json'};o.body=JSON.stringify(b)}
 return fetch(p,o).then(function(r){return r.json().catch(function(){return{}}).then(function(j){j._status=r.status;return j})})}
function copy(id){var el=$(id);el.select();try{document.execCommand('copy')}catch(e){}if(navigator.clipboard)navigator.clipboard.writeText(el.value).catch(function(){});}
function share(u,t){if(navigator.share)navigator.share({title:'Net365',text:t,url:u}).catch(function(){});else copy('lk_'+btoa(u).slice(0,6))}
var ME=null;
function load(){api('/api/agents/me').then(function(r){ME=r;if(r._status===401||r._status===403||(!r.success&&/login|auth|token|unauthor/i.test(r.error||''))){$('root').innerHTML='<div class="card"><h2>Sign in first</h2><div class="mut">Open Net365, sign in, then come back to this page.</div><p><a class="go" href="/">Open Net365</a></p></div>';return}
 if(!r.success){$('root').innerHTML='<div class="card err">'+esc(r.error||'Could not load')+'</div>';return}
 if(!r.is_agent)return apply(r);var a=r.agent;
 if(a.status==='pending'){$('root').innerHTML='<div class="card"><span class="pill w">Waiting for approval</span><h2 style="margin-top:8px">Application received</h2><div class="mut">Our team reviews every application. You will get a notification when you are approved. Your Agent ID will be '+esc(a.agent_id)+'.</div></div>';return}
 if(a.status==='rejected'||a.status==='suspended'){$('root').innerHTML='<div class="card"><span class="pill w">'+esc(a.status)+'</span><p>'+esc(a.note||'Please contact support.')+'</p></div>';return}
 dash(r)}).catch(function(){$('root').innerHTML='<div class="card err">Could not load. Check your connection.</div>'})}
function apply(r){if(!r.network_open){$('root').innerHTML='<div class="card"><h2>Agent network</h2><div class="mut">The agent network is not open yet. Check back soon.</div></div>';return}
 var tiers=(r.tiers||[]).map(function(t){return '<tr><td>'+esc(t.name)+'</td><td>'+(t.min_gmv_30d?ngn(t.min_gmv_30d)+' sales / month':'Start here')+'</td><td><b>'+t.share_pct+'%</b></td></tr>'}).join('');
 $('root').innerHTML='<div class="card"><h2>Become a Net365 agent</h2><div class="mut">Bring customers to Net365 and earn a share of what Net365 earns on their orders. You hold no stock and deposit nothing.</div>'
 +'<table style="margin-top:8px"><tr><th>Tier</th><th>Needs</th><th>Your share of margin</th></tr>'+tiers+'</table><div class="mut" style="margin-top:6px">Share applies to Net365\'s margin after payment fees and costs, on delivered orders only. Commission is spent on Net365 purchases.</div></div>'
 +(r.signup_open?'<div class="card"><label>Name customers will see</label><input id="f_n" maxlength="60" placeholder="e.g. Chinedu Digital"><label>Phone number</label><input id="f_p" inputmode="tel" maxlength="16"><label>City</label><input id="f_c" maxlength="60"><label>About you (optional)</label><textarea id="f_a" rows="3" maxlength="400"></textarea>'
 +'<label style="display:flex;gap:8px;align-items:flex-start;font-weight:500"><input id="f_t" type="checkbox" style="width:auto;margin-top:3px"><span class="mut">'+esc(r.terms)+'</span></label><div class="err" id="f_e"></div><button class="go" id="f_s">Apply</button></div>':'<div class="card mut">New applications are closed right now.</div>');
 if($('f_s'))$('f_s').onclick=function(){var b=this;b.disabled=true;$('f_e').textContent='';api('/api/agents/apply',{display_name:$('f_n').value,phone:$('f_p').value,city:$('f_c').value,about:$('f_a').value,accept_terms:$('f_t').checked,source:'web'}).then(function(x){b.disabled=false;if(x.success)load();else $('f_e').textContent=x.error||'Could not apply'})}}
function lk(id,label,u){if(!u)return '';return '<div><div class="mut">'+label+'</div><div class="lnk"><input readonly id="'+id+'" value="'+esc(u)+'"><button class="go alt" onclick="copy(\''+id+'\')">Copy</button><button class="go alt" onclick="share(\''+esc(u)+'\',\'Buy airtime, data and bills on Net365\')">Share</button></div></div>'}
function dash(r){var a=r.agent,s=r.stats,b=a.balances,p=r.progress,L=a.links||{};$('ttl').textContent=a.display_name;
 var nx=p.next_tier?'<div class="mut" style="margin-top:6px">'+ngn(Math.max(0,p.next_min-p.gmv_30d))+' more sales this month to reach <b>'+esc(p.next_tier)+'</b> ('+p.next_share+'% share).</div>':'<div class="mut" style="margin-top:6px">You are on the top tier.</div>';
 $('root').innerHTML='<div class="card"><div class="row"><div><span class="pill ok">'+esc(a.tier)+'</span> <span class="pill">'+a.share_pct+'% share</span></div><div class="mut">'+esc(a.agent_id)+' &middot; code <b>'+esc(a.code)+'</b></div></div>'+nx+'</div>'
 +'<div class="card"><h2>Commission</h2><div class="grid"><div class="stat"><span class="mut">Available</span><b>'+ngn(b.available)+'</b></div><div class="stat"><span class="mut">Pending</span><b>'+ngn(b.pending)+'</b></div><div class="stat"><span class="mut">Earned so far</span><b>'+ngn(b.lifetime_earned)+'</b></div><div class="stat"><span class="mut">Spent on purchases</span><b>'+ngn(b.spent)+'</b></div></div>'
 +'<div class="mut" style="margin:8px 0">Commission is a share of Net365\'s margin on delivered orders. It is added to your Net365 wallet to pay for your own purchases. Pending commission becomes available after the refund window.</div>'
 +'<div class="row"><button class="go" id="u_all"'+(b.available<r.min_use?' disabled':'')+'>Use '+ngn(b.available)+' in my wallet</button><span class="err" id="u_e"></span></div></div>'
 +'<div class="card"><h2>Your links</h2>'+lk('lk_web','Web / app',L.web)+lk('lk_tg','Telegram',L.own_bot||L.telegram)+lk('lk_wa','WhatsApp',L.whatsapp)+lk('lk_pg','Your public page',L.page)+'<div class="mut">New customers who join through your links are yours for good.</div></div>'
 +'<div class="card"><h2>Last 30 days</h2><div class="grid"><div class="stat"><span class="mut">Link visits</span><b>'+s.link_visits_30d+'</b></div><div class="stat"><span class="mut">New customers</span><b>'+s.new_customers_30d+'</b></div><div class="stat"><span class="mut">Orders</span><b>'+s.orders_30d+'</b></div><div class="stat"><span class="mut">Customer sales</span><b>'+ngn(s.sales_30d)+'</b></div><div class="stat"><span class="mut">Commission</span><b>'+ngn(s.commission_30d)+'</b></div><div class="stat"><span class="mut">Your rank</span><b>'+(s.rank?'#'+s.rank:'-')+'</b></div></div></div>'
 +'<div class="card"><h2>Customers ('+s.customers+')</h2><div id="cu" class="mut">Loading&hellip;</div></div><div class="card"><h2>Statement</h2><div id="lg" class="mut">Loading&hellip;</div></div>'
 +'<div class="card"><h2>Your page</h2><label>Name</label><input id="p_n" maxlength="60" value="'+esc(a.display_name)+'"><label>Tagline</label><input id="p_t" maxlength="90" value="'+esc(a.tagline||'')+'"><label>City</label><input id="p_c" maxlength="60" value="'+esc(a.city||'')+'"><label>About</label><textarea id="p_a" rows="3" maxlength="400">'+esc(a.about||'')+'</textarea>'
 +'<label style="display:flex;gap:8px;align-items:center;font-weight:500"><input id="p_o" type="checkbox" style="width:auto" '+(a.page_on?'checked':'')+'> Show my public page and list me in the agent directory</label><button class="go alt" id="p_s" style="margin-top:8px">Save</button> <span id="p_m" class="mut"></span></div>'
 +(r.own_bots?botCard(r):'')+'<p class="mut" style="text-align:center"><a href="/agents">Agent directory and leaderboard</a></p>';
 $('u_all').onclick=function(){this.disabled=true;api('/api/agents/use-commission',{all:true}).then(function(x){if(x.success){load()}else{$('u_e').textContent=x.error||'Failed';$('u_all').disabled=false}})};
 $('p_s').onclick=function(){api('/api/agents/profile',{display_name:$('p_n').value,tagline:$('p_t').value,city:$('p_c').value,about:$('p_a').value,page_on:$('p_o').checked}).then(function(x){$('p_m').textContent=x.success?'Saved':(x.error||'Failed')})};
 if($('bt_s'))$('bt_s').onclick=function(){$('bt_m').textContent='Checking\u2026';api('/api/agents/bot',{token:$('bt_t').value}).then(function(x){$('bt_m').textContent=x.success?x.message:(x.error||'Failed');if(x.success)setTimeout(load,1500)})};
 api('/api/agents/customers').then(function(x){$('cu').innerHTML=(x.items&&x.items.length)?'<table><tr><th>Customer</th><th>Joined</th><th>Orders</th><th>Commission</th></tr>'+x.items.map(function(c){return '<tr><td>'+esc(c.name)+'</td><td>'+esc((c.joined||'').slice(0,10))+'</td><td>'+c.orders+'</td><td>'+ngn(c.commission)+'</td></tr>'}).join('')+'</table>':'No customers yet. Share your link.'});
 api('/api/agents/ledger').then(function(x){$('lg').innerHTML=(x.items&&x.items.length)?'<table><tr><th>Date</th><th>What</th><th>Net365 margin</th><th>You</th></tr>'+x.items.map(function(l){var u=l.kind==='use';return '<tr><td>'+esc((l.created_at||'').slice(0,10))+'</td><td>'+(u?'Moved to wallet':l.kind==='adjust'?esc(l.note||'Adjustment'):esc(l.category||'order')+' '+ngn(l.base_amount))+(l.status!=='ok'?' <span class="pill w">'+esc(l.status)+'</span>':'')+'</td><td>'+(l.kind==='commission'?ngn(l.distributable):'')+'</td><td>'+(l.amount<0?'-':'')+ngn(Math.abs(l.amount))+'</td></tr>'}).join('')+'</table>':'Nothing yet.'})}
function botCard(r){var bots=r.bots||[];var cur=bots.filter(function(b){return b.status!=='disabled'})[0];
 return '<div class="card"><h2>Your own Telegram bot</h2>'+(cur?'<div>@'+esc(cur.username)+' <span class="pill '+(cur.status==='active'?'ok':'w')+'">'+(cur.status==='active'?'Live':'Waiting for Net365 to switch it on')+'</span></div><div class="mut" style="margin-top:6px">Customers who chat with your bot are yours. Net365 runs it for you.</div>'
 :'<div class="mut">Create a bot in Telegram: open <b>@BotFather</b>, send /newbot, pick a name, then paste the token it gives you. Keep the token private. Net365 stores it encrypted and runs the bot for you.</div><label>Bot token</label><input id="bt_t" autocomplete="off" placeholder="123456:ABC..."><button class="go alt" id="bt_s" style="margin-top:8px">Submit bot</button> <span id="bt_m" class="mut"></span>')+'</div>'}
load();
</script></body></html>"""

MOBILE_JS = r"""(function(){
  if (window.__n365Ag) return; window.__n365Ag = 1;
  var KEY = 'n365_agent';
  function get(k){ try { return localStorage.getItem(k); } catch(e) { return null; } }
  function set(k, v){ try { localStorage.setItem(k, v); } catch(e) {} }
  function del(k){ try { localStorage.removeItem(k); } catch(e) {} }
  function cookieCode(){ var m = /(?:^|; )n365_agent=([A-Za-z0-9]{4,12})/.exec(document.cookie || ''); return m ? m[1] : null; }
  // 1) remember the agent code from ?agent=CODE (or the /a/CODE short link)
  try { var q = /[?&]agent=([A-Za-z0-9]{4,12})/.exec(location.search || ''); if (q) set(KEY, q[1].toUpperCase()); } catch(e) {}
  if (!get(KEY) && cookieCode()) set(KEY, cookieCode().toUpperCase());
  // 2) once signed in (or a guest session exists), attach. A 401 simply means "not signed in yet": try again later.
  var tries = 0;
  function attach(){
    var code = get(KEY); if (!code) return;
    fetch('/api/agents/attach', {method:'POST', credentials:'same-origin', headers:{'Content-Type':'application/json'}, body: JSON.stringify({code: code, source: /mobile/i.test(document.title + location.pathname) ? 'mobile' : 'web'})})
      .then(function(r){ if (r.status === 401 || r.status === 403) return null; return r.json(); })
      .then(function(j){ if (j && j.success && j.result && j.result !== 'closed') del(KEY); })
      .catch(function(){});
  }
  if (get(KEY)) { [3000, 12000, 40000, 120000].forEach(function(ms){ setTimeout(function(){ if (get(KEY)) attach(); }, ms); }); document.addEventListener('visibilitychange', function(){ if (!document.hidden && get(KEY) && ++tries < 6) attach(); }); }
  // 3) Discover card (mobile app) when the network is open
  function card(){
    fetch('/api/agents/config', {credentials:'same-origin'}).then(function(r){ return r.json(); }).then(function(c){
      if (!c || !c.success || !c.enabled) return;
      var n = 0;
      (function t(){
        var zone = document.getElementById('n3Discover');
        if (zone) {
          if (document.getElementById('n3agCard')) return;
          var b = document.createElement('button'); b.type = 'button'; b.id = 'n3agCard'; b.className = 'contact-btn';
          b.innerHTML = '<span style="width:38px;height:38px;border-radius:50%;flex:none;display:grid;place-items:center;color:#fff;font-size:18px;background:radial-gradient(circle at 35% 28%,#99f6e4,#0d9488)">&#9733;</span><span style="flex:1;min-width:0"><b style="display:block;font-size:15px">Earn as a Net365 ' + String(c.label || 'Agent').replace(/[<>&]/g, '') + '</b><span style="display:block;font-size:12.5px;opacity:.75">Share your link, earn on every order</span></span><span aria-hidden="true" style="opacity:.6;font-size:20px">\u203A</span>';
          b.onclick = function(){ location.href = '/agent'; };
          zone.appendChild(b); return;
        }
        if (++n < 20) setTimeout(t, 400);
      })();
    }).catch(function(){});
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', card); else card();
})();
"""

ADMIN_JS = r"""(function(){
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function post(p, b){ return api(p, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(b || {})}); }
  function toast(m){ if (typeof showToast === 'function') showToast(m); else alert(m); }
  var ngn = function(n){ return '\u20A6' + Number(n || 0).toLocaleString(undefined, {maximumFractionDigits: 0}); };
  var bd = 'border-top:1px solid var(--border-color,#e2e8f0);';
  var btn = function(l, fn, cls){ return '<button class="btn ' + (cls || 'btn-secondary') + '" style="padding:3px 9px;font-size:12px;margin:1px;" onclick="' + fn + '">' + l + '</button>'; };
  function fld(id, label, val, w){ return '<label style="font-size:12px;">' + label + '<br><input class="pg-in" id="ag_' + id + '" style="width:' + (w || 90) + 'px" value="' + esc(val) + '"></label>'; }
  function row(a){
    var acts = '';
    if (a.status === 'pending') acts = btn('Approve', 'agAct(\'' + a.user_id + '\',\'approve\')', 'btn-primary') + btn('Reject', 'agAct(\'' + a.user_id + '\',\'reject\')');
    else if (a.status === 'approved') acts = btn('Tier', 'agTier(\'' + a.user_id + '\')') + btn('Share %', 'agShare(\'' + a.user_id + '\')') + btn('Ledger', 'agLedger(\'' + a.user_id + '\')') + btn('Adjust', 'agAdjust(\'' + a.user_id + '\')') + btn('Suspend', 'agAct(\'' + a.user_id + '\',\'suspend\')', 'btn-danger');
    else if (a.status === 'suspended' || a.status === 'rejected') acts = btn('Reinstate', 'agAct(\'' + a.user_id + '\',\'' + (a.status === 'rejected' ? 'approve' : 'reinstate') + '\')', 'btn-primary');
    var st = a.stats ? ' · ' + a.stats.customers + ' customers · ' + a.stats.orders_30d + ' orders/30d · sales ' + ngn(a.stats.sales_30d) : '';
    var bal = a.balances ? ' · available ' + ngn(a.balances.available) + ' · pending ' + ngn(a.balances.pending) : '';
    return '<div style="' + bd + 'padding:8px 0;font-size:13px;"><b>' + esc(a.display_name) + '</b> <span style="opacity:.7">' + esc(a.agent_id) + ' · code <b>' + esc(a.code) + '</b> · ' + esc(a.status) + ' · ' + esc(a.tier) + (a.tier_locked ? ' (locked)' : '') + (a.share_pct ? ' · ' + a.share_pct + '% share' + (a.share_override ? ' (custom)' : '') : '') + '</span>'
      + '<div style="opacity:.85;">' + esc(a.phone) + ' · ' + esc(a.email) + ' · ' + esc(a.city) + ' · via ' + esc(a.source) + ' · applied ' + esc((a.applied_at || '').slice(0, 10)) + st + bal + '</div>'
      + (a.about ? '<div style="opacity:.7;">' + esc(a.about) + '</div>' : '') + (a.note ? '<div style="color:#c93434;">' + esc(a.note) + '</div>' : '') + '<div>' + acts + '</div></div>';
  }
  window.loadAgents = async function(){
    var host = document.getElementById('agentsPanel'); if (!host) return;
    var d = null; try { d = await api('/api/admin/agents'); } catch (e) {}
    if (!d || !d.success) { host.innerHTML = '<span style="color:#c93434">Could not load Agents. Make sure net365_agents.py is on the server and the app was restarted.</span>'; return; }
    var s = d.settings, chk = function(k, t){ return '<label style="font-size:13px;display:block;margin:3px 0;"><input type="checkbox" id="ag_' + k + '" ' + (s[k] === '1' ? 'checked' : '') + '> ' + t + '</label>'; };
    host.innerHTML = '<h3 style="margin:0 0 6px;">Agent network</h3>'
      + '<div style="font-size:13px;opacity:.85;margin-bottom:8px;">Independent agents earn a % of Net365\'s <b>distributable margin</b> (provider margin − payment fee − refund reserve − message cost) on their customers\' delivered orders. Commission is spend-only (moved to the agent\'s wallet). No agent deposits and no cash withdrawal. Set the margin figures below to your real provider discounts BEFORE you switch it on.</div>'
      + chk('enabled', '<b>Agent network is open</b> (sign-up, attribution and new commission)') + chk('open_signup', 'Accept new applications') + chk('new_only', 'Only brand-new customers can be attached (recommended)') + chk('auto_tier', 'Move agents up tiers automatically by 30-day sales') + chk('leaderboard', 'Show the public top-agents list') + chk('own_bots', 'Agents may submit their own Telegram bot (you still approve each)')
      + '<h4 style="margin:10px 0 4px;">Margin used for the split (% of service amount)</h4><div style="display:flex;flex-wrap:wrap;gap:10px;">' + d.categories.map(function(c){ return fld('margin_' + c[0], c[1], s['margin_' + c[0]], 80); }).join('') + '</div>'
      + '<h4 style="margin:10px 0 4px;">Deductions before the split</h4><div style="display:flex;flex-wrap:wrap;gap:10px;">' + fld('pay_fee_pct', 'Payment fee % of paid', s.pay_fee_pct) + fld('pay_fee_flat', 'Payment fee flat ₦', s.pay_fee_flat) + fld('reserve_pct', 'Refund reserve %', s.reserve_pct) + fld('msg_cost', 'Message cost ₦/order', s.msg_cost) + '</div>'
      + '<h4 style="margin:10px 0 4px;">Tiers (share of distributable margin)</h4><div style="display:flex;flex-wrap:wrap;gap:10px;">' + d.tiers.map(function(t, i){ return '<div style="font-size:12px;"><b>' + esc(t.name) + '</b><br><input class="pg-in" id="agt_s' + i + '" style="width:60px" value="' + t.share_pct + '"> % · from <input class="pg-in" id="agt_m' + i + '" style="width:100px" value="' + t.min_gmv_30d + '"> ₦/30d</div>'; }).join('') + '</div>'
      + '<h4 style="margin:10px 0 4px;">Limits and links</h4><div style="display:flex;flex-wrap:wrap;gap:10px;">' + fld('hold_hours', 'Hold hours', s.hold_hours) + fld('min_use', 'Min use ₦', s.min_use) + fld('daily_use_cap', 'Daily use cap ₦', s.daily_use_cap) + fld('max_per_tx', 'Max per order ₦ (0 none)', s.max_per_tx) + fld('bot_username', 'Shared bot username', s.bot_username, 140) + fld('wa_number', 'WhatsApp number (digits)', s.wa_number, 140) + fld('label', 'Menu word', s.label, 90) + '</div>'
      + '<div style="margin-top:6px;"><label style="font-size:12px;">Agent terms<br><textarea class="pg-in" id="ag_terms" style="width:100%;height:70px;">' + esc(s.terms) + '</textarea></label></div>'
      + '<div style="margin-top:6px;">' + btn('Save', 'agSave()', 'btn-primary') + btn('Run commission sweep now', 'agSweep()') + '</div>'
      + '<div style="margin:12px 0;padding:8px;border-radius:8px;background:rgba(128,128,150,.12);font-size:13px;">Agents: ' + Object.keys(d.counts).map(function(k){ return k + ' ' + d.counts[k]; }).join(' · ') + ' · Customers attached: <b>' + d.customers_attached + '</b> · Commission owed (net of spent): <b>' + ngn(d.commission_owed) + '</b></div>'
      + '<h4 style="margin:12px 0 4px;">Agents</h4>' + (d.agents.map(row).join('') || '<div style="font-size:13px;opacity:.7;">No agents yet.</div>')
      + '<h4 style="margin:12px 0 4px;">Agent bots (all run by the one bot service)</h4><div style="font-size:12px;opacity:.75;margin-bottom:4px;">Paste a BotFather token for an agent. It is checked with Telegram, stored encrypted and picked up by the bot service within a minute.</div>'
      + '<div style="display:flex;flex-wrap:wrap;gap:8px;align-items:flex-end;"><label style="font-size:12px;">Agent code<br><input class="pg-in" id="ag_bot_code" style="width:110px"></label><label style="font-size:12px;">Bot token<br><input class="pg-in" id="ag_bot_tok" style="width:300px" autocomplete="off"></label>' + btn('Add and activate', 'agBotAdd()', 'btn-primary') + '</div>'
      + (d.bots.map(function(b){ return '<div style="' + bd + 'padding:5px 0;font-size:13px;">@' + esc(b.username) + ' · ' + esc(b.display_name) + ' (' + esc(b.code) + ') · <b>' + esc(b.status) + '</b>' + (b.by_agent ? ' · submitted by agent' : '') + ' ' + (b.status !== 'active' ? btn('Activate', 'agBot(' + b.id + ',\'activate\')', 'btn-primary') : btn('Disable', 'agBot(' + b.id + ',\'disable\')')) + btn('Delete', 'agBot(' + b.id + ',\'delete\')', 'btn-danger') + '</div>'; }).join('') || '<div style="font-size:13px;opacity:.7;">No agent bots.</div>');
  };
  window.agSave = async function(){
    var keys = ['enabled', 'open_signup', 'new_only', 'auto_tier', 'leaderboard', 'own_bots'], num = ['hold_hours', 'min_use', 'daily_use_cap', 'max_per_tx', 'pay_fee_pct', 'pay_fee_flat', 'reserve_pct', 'msg_cost', 'bot_username', 'wa_number', 'label', 'terms', 'margin_airtime', 'margin_data', 'margin_cable', 'margin_electricity', 'margin_pins', 'margin_other'];
    var s = {}; keys.forEach(function(k){ s[k] = document.getElementById('ag_' + k).checked ? '1' : '0'; }); num.forEach(function(k){ var e = document.getElementById('ag_' + k); if (e) s[k] = e.value; });
    var names = ['Starter', 'Silver', 'Gold', 'Platinum'], tiers = []; 
    for (var i = 0; document.getElementById('agt_s' + i); i++) tiers.push({name: null, idx: i, share_pct: document.getElementById('agt_s' + i).value, min_gmv_30d: document.getElementById('agt_m' + i).value});
    var cur = await api('/api/admin/agents'); (cur.tiers || []).forEach(function(t, i){ if (tiers[i]) tiers[i].name = t.name; });
    var r = await post('/api/admin/agents/settings', {settings: s, tiers: tiers}); toast(r.success ? 'Saved' : (r.error || 'Failed')); loadAgents();
  };
  window.agSweep = async function(){ var r = await post('/api/admin/agents/sweep'); toast(r.success ? ('Created ' + r.created + ', reversed ' + r.reversed) : (r.error || 'Failed')); loadAgents(); };
  window.agAct = async function(uid, act){ var note = ''; if (act === 'reject' || act === 'suspend') { note = prompt('Reason (the agent will see this):', '') || ''; if (act === 'suspend' && !confirm('Suspend this agent? They stop earning until reinstated.')) return; }
    var r = await post('/api/admin/agents/' + uid + '/action', {action: act, note: note}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAgents(); };
  window.agTier = async function(uid){ var t = prompt('Tier name (Starter, Silver, Gold, Platinum). It will be locked until you unlock it:', 'Silver'); if (!t) return; var r = await post('/api/admin/agents/' + uid + '/action', {action: 'tier', tier: t}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAgents(); };
  window.agShare = async function(uid){ var v = prompt('Custom share % of distributable margin (blank or 0 = use the tier):', ''); if (v === null) return; var r = await post('/api/admin/agents/' + uid + '/action', {action: 'share', share_pct: v}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAgents(); };
  window.agAdjust = async function(uid){ var a = prompt('Adjustment in naira (negative to take back):'); if (!a) return; var n = prompt('Reason (required):'); if (!n) return; var r = await post('/api/admin/agents/' + uid + '/adjust', {amount: a, note: n}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAgents(); };
  window.agLedger = async function(uid){ var r = await api('/api/admin/agents/' + uid + '/ledger'); if (!r.success) return toast('Failed');
    var h = '<div style="max-height:60vh;overflow:auto;font-size:12px;">' + r.items.map(function(l){ return '<div style="' + bd + 'padding:3px 0;">' + esc(l.created_at) + ' · ' + esc(l.kind) + ' · ' + esc(l.category || '') + ' · base ' + ngn(l.base_amount) + ' · margin ' + ngn(l.margin) + ' · dist ' + ngn(l.distributable) + ' · ' + (l.share_pct || '') + '% · <b>' + ngn(l.amount) + '</b> · ' + esc(l.status) + ' · ' + esc(l.reference) + '</div>'; }).join('') + '<h4>Customers</h4>' + r.customers.map(function(c){ return '<div style="' + bd + 'padding:3px 0;">customer #' + esc(c.customer_id) + ' · ' + esc(c.source) + ' · ' + esc(c.attached_at) + '</div>'; }).join('') + '</div>';
    var w = window.open('', '_blank', 'width=720,height=640'); if (w) { w.document.write('<body style="font-family:system-ui;padding:12px">' + h + '</body>'); } else toast('Allow pop-ups to see the ledger'); };
  window.agBotAdd = async function(){ var r = await post('/api/admin/agents/bots', {agent_code: document.getElementById('ag_bot_code').value, token: document.getElementById('ag_bot_tok').value}); toast(r.success ? ('Added @' + r.username) : (r.error || 'Failed')); loadAgents(); };
  window.agBot = async function(id, act){ if (act === 'delete' && !confirm('Delete this bot?')) return; var r = await post('/api/admin/agents/bots/' + id + '/action', {action: act}); toast(r.success ? 'Done' : (r.error || 'Failed')); loadAgents(); };
})();
"""
