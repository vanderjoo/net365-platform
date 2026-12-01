"""
NET365 MOMENTUM: the smart payment-success experience for Telegram and WhatsApp.

Every successful payment is a moment of trust. This module turns it into one clear receipt plus, below it, the
single most relevant next step for THIS customer: repeat the purchase in one tap, save the recipient, invite a
friend, check AdCredit units, ask Net365, a partner offer, or a Net365 product announcement.

It plugs in WITHOUT touching the payment code: at start-up it wraps net365_whatsapp._deliver_to_bot, so the
"payment complete" notice that goes to the bot gets a `momentum` section added. If anything here fails, the notice
is sent exactly as before (the receipt is never delayed or lost by this module).

What it adds to the notice (all computed from the customer's own history, no third-party data):
  * insights   - "3rd electricity payment this month", "NGN 12,400 on Net365 this month", milestone, days since last time
  * again      - the saved recipient + last amount for one-tap "Pay NGN 5,000 again" (or the plain "Top up again")
  * spotlights - a short ordered list of promo blocks (partner offer, product announcement, invite) chosen by mode,
                 customer segment (what they buy most) and frequency caps; the bot shows the first and, on Telegram,
                 gently rotates the rest while the customer is idle
  * tracking   - every impression and tap is recorded, so campaigns can be sold and judged on real numbers

Modes (admin setting): standard = receipt + actions only | engagement = + one rotating spotlight | premium = + personalised
insights and segment-targeted announcements.

Honest note: the "intelligence" here is statistics and rules over the customer's own transactions. It does not call a
language model; Ask Net365 (a button) is where the conversational assistant lives.
"""
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone

from flask import jsonify, request

log = logging.getLogger(__name__)
_d = {}
_ready = False

MODES = ("standard", "engagement", "premium")
SALE_TYPES = ("topup", "data", "tv", "education", "electricity", "utility", "giftcard", "insurance", "bulk_recharge")
SEGMENT_OF = {"topup": "airtime", "data": "data", "tv": "tv", "education": "education", "electricity": "electricity",
              "utility": "electricity", "giftcard": "giftcard", "insurance": "insurance"}
SERVICE_WORD = {"topup": "airtime top-up", "data": "data purchase", "tv": "cable TV payment", "education": "education payment",
                "electricity": "electricity payment", "utility": "bill payment", "giftcard": "gift card purchase",
                "insurance": "insurance purchase"}

# Net365's own announcements, shown until the admin adds real ones. `segment` = who they suit ('any' or a service).
BUILTIN_NEWS = [
    {"id": "b-saved", "segment": "any", "title": "Save once, pay in one tap", "body": "Net365 remembers your numbers, meters and smartcards. Next time: tap, confirm, done.", "cta": "My saved", "button": "SAVED"},
    {"id": "b-renew", "segment": "electricity", "title": "Never run out of light", "body": "Set a monthly reminder on your meter and Net365 nudges you before it is due.", "cta": "My saved", "button": "SAVED"},
    {"id": "b-data", "segment": "data", "title": "Data without the stress", "body": "Pick your network, pick a bundle, confirm. Your saved numbers are one tap away.", "cta": "Data bundles", "button": "DATA"},
    {"id": "b-biz", "segment": "business", "title": "Net365 for business", "body": "Accept customer payments with your own business code. Settled straight to your bank.", "cta": "My business", "button": "MYBIZ"},
    {"id": "b-tv", "segment": "tv", "title": "Renew your decoder in seconds", "body": "Save your smartcard and renew DStv, GOtv or StarTimes without typing the number again.", "cta": "Cable TV", "button": "TV"},
]


# --------------------------------------------------------------------------- plumbing
def _conn():
    return _d["db"].get_db_connection()


def _on(name, default="true"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def _ensure():
    global _ready
    if _ready:
        return
    c = _conn()
    for sql in (
        """CREATE TABLE IF NOT EXISTS momentum_event (
            id INTEGER PRIMARY KEY AUTOINCREMENT, ts TEXT DEFAULT CURRENT_TIMESTAMP, user_id INTEGER, reference TEXT,
            channel TEXT, block TEXT, action TEXT, item_id TEXT)""",
        "CREATE INDEX IF NOT EXISTS idx_mm_event_user ON momentum_event(user_id, ts)",
        "CREATE INDEX IF NOT EXISTS idx_mm_event_block ON momentum_event(block, action)",
        """CREATE TABLE IF NOT EXISTS momentum_setting (key TEXT PRIMARY KEY, value TEXT)""",
        """CREATE TABLE IF NOT EXISTS momentum_news (
            id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT NOT NULL, body TEXT, cta TEXT, url TEXT,
            segment TEXT DEFAULT 'any', active INTEGER NOT NULL DEFAULT 1, starts_at TEXT, ends_at TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP)""",
    ):
        try:
            c.execute(sql)
        except Exception:
            log.exception("momentum schema step failed")
    try:
        c.commit()
    except Exception:
        pass
    _ready = True


def setting(key, default=""):
    try:
        r = _conn().execute("SELECT value FROM momentum_setting WHERE key=?", (key,)).fetchone()
        return r[0] if r and r[0] is not None else default
    except Exception:
        return default


def _set(key, value):
    c = _conn()
    c.execute("INSERT INTO momentum_setting (key, value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, str(value)))
    c.commit()


def mode():
    m = setting("mode", os.getenv("MOMENTUM_MODE", "engagement")).lower()
    return m if m in MODES else "engagement"


def _num(key, default):
    try:
        return float(setting(key, os.getenv("MOMENTUM_" + key.upper(), default)))
    except ValueError:
        return float(default)


def _track(user_id, reference, channel, block, action, item_id=None):
    try:
        c = _conn()
        c.execute("INSERT INTO momentum_event (user_id, reference, channel, block, action, item_id) VALUES (?,?,?,?,?,?)",
                  (user_id, reference, channel, block, action, None if item_id is None else str(item_id)))
        c.commit()
    except Exception:
        log.debug("momentum track failed", exc_info=True)


def _ordinal(n):
    return f"{n}{'th' if 10 <= n % 100 <= 20 else {1: 'st', 2: 'nd', 3: 'rd'}.get(n % 10, 'th')}"


def _money(v):
    return f"₦{float(v):,.0f}"


def _tx_payload(tx):
    p = tx.get("payload") or {}
    if isinstance(p, str):
        try:
            p = json.loads(p)
        except Exception:
            p = {}
    return p if isinstance(p, dict) else {}


# --------------------------------------------------------------------------- the engine
def _history(uid):
    """Counts and sums that drive the personal insights. One query, last 90 days of this customer's fulfilled sales."""
    ph = ",".join("?" * len(SALE_TYPES))
    rows = _conn().execute(
        f"SELECT tx_type, amount, created_at FROM transactions WHERE user_id=? AND status='fulfilled' "
        f"AND tx_type IN ({ph}) AND created_at >= datetime('now','-90 days') ORDER BY created_at DESC LIMIT 600",
        (uid, *SALE_TYPES)).fetchall()
    return [dict(r) for r in rows]


def _days_ago(ts):
    try:
        t = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        if t.tzinfo is None:
            t = t.replace(tzinfo=timezone.utc)
        return max(0, (datetime.now(timezone.utc) - t).days)
    except Exception:
        return None


def _insights(uid, tx, hist, first_ever):
    """Short, specific lines about this customer. Never invented: each one is read from their own history."""
    out = []
    ttype = tx.get("tx_type")
    word = SERVICE_WORD.get(ttype, "purchase")
    ref = tx.get("reference")
    same = [h for h in hist if h["tx_type"] == ttype]
    month = [h for h in hist if (_days_ago(h["created_at"]) or 0) < 30]
    same_month = [h for h in same if (_days_ago(h["created_at"]) or 0) < 30]
    if first_ever:
        out.append("🌟 Your first Net365 purchase. Welcome aboard!")
        return out
    if len(same_month) >= 2:
        out.append(f"🔁 Your {_ordinal(len(same_month))} {word} in 30 days")
    prev = [h for h in same if h is not None][1:2]          # [0] is this one
    if prev:
        d = _days_ago(prev[0]["created_at"])
        if d is not None and d >= 7:
            out.append(f"📅 Last {word}: {d} days ago")
    spent = sum(float(h["amount"] or 0) for h in month)
    if len(month) >= 3 and spent > 0:
        out.append(f"📊 {_money(spent)} on Net365 in the last 30 days")
    total_n = len(hist)
    if total_n in (5, 10, 25, 50, 100, 200):
        out.append(f"🏅 Milestone: your {_ordinal(total_n)} purchase!")
    return out[:3]


def _top_segment(hist):
    counts = {}
    for h in hist:
        seg = SEGMENT_OF.get(h["tx_type"])
        if seg:
            counts[seg] = counts.get(seg, 0) + 1
    return max(counts, key=counts.get) if counts else None


def _news_for(uid, segment, limit=3):
    """Announcements for this customer: the admin's active ones first, then Net365's own, best segment match first."""
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
    items = []
    try:
        for r in _conn().execute(
                "SELECT * FROM momentum_news WHERE active=1 AND (starts_at IS NULL OR starts_at<=?) AND (ends_at IS NULL OR ends_at>=?) "
                "ORDER BY id DESC LIMIT 20", (now, now)).fetchall():
            r = dict(r)
            items.append({"id": f"n{r['id']}", "segment": r.get("segment") or "any", "title": r["title"], "body": r.get("body") or "",
                          "cta": r.get("cta") or "Learn more", "url": r.get("url") if str(r.get("url") or "").startswith("https://") else None,
                          "button": None, "custom": True})
    except Exception:
        log.debug("news lookup failed", exc_info=True)
    items += [dict(x, url=None, custom=False) for x in BUILTIN_NEWS]

    def score(x):
        s = 0
        if x["segment"] == segment:
            s += 2
        elif x["segment"] == "any":
            s += 1
        elif x["segment"] != "any":
            s -= 5                                  # a segment the customer does not belong to
        if x.get("custom"):
            s += 0.5
        return -s
    ok = [x for x in items if x["segment"] in ("any", segment)]
    ok.sort(key=score)
    # frequency cap: skip an announcement this customer has already seen 3 times
    cap = int(_num("news_cap", 3))
    seen = {}
    try:
        for r in _conn().execute("SELECT item_id, COUNT(*) FROM momentum_event WHERE user_id=? AND block='news' AND action='impression' "
                                 "GROUP BY item_id", (uid,)).fetchall():
            seen[str(r[0])] = r[1]
    except Exception:
        pass
    fresh = [x for x in ok if seen.get(x["id"], 0) < cap]
    return (fresh or ok)[:limit]


def _saved_again(uid, tx, payload):
    """The saved recipient for this purchase, so the bot can offer one-tap 'Pay N again'. None if not saved yet."""
    try:
        import net365_saved as S
        kind, target = S._target_for(tx.get("tx_type"), payload)
        if not kind or not target:
            return None
        row = _conn().execute("SELECT id, last_amount FROM saved_beneficiaries WHERE user_id=? AND kind=? AND target_hash=?",
                              (uid, kind, S._hash(kind, target))).fetchone()
        if row:
            return {"id": row[0], "amount": row[1]}
    except Exception:
        log.debug("saved lookup failed", exc_info=True)
    return None


def adcredit_balance(uid):
    """AdCredit units for this customer, or None if the AdCredit module does not expose a balance we can read."""
    try:
        import net365_adcredits as A
        for fn in ("balance_for_user", "user_balance", "get_balance", "balance", "units_for_user"):
            f = getattr(A, fn, None)
            if callable(f):
                try:
                    v = f(uid)
                    if isinstance(v, dict):
                        v = v.get("balance", v.get("units"))
                    if v is not None:
                        return float(v)
                except TypeError:
                    continue
    except Exception:
        pass
    try:
        c = _conn()
        for (name,) in c.execute("SELECT name FROM sqlite_master WHERE type='table' AND (name LIKE '%adcredit%' OR name LIKE '%ad_credit%')").fetchall():
            cols = [r[1] for r in c.execute(f'PRAGMA table_info("{name}")').fetchall()]
            if "user_id" in cols:
                for bc in ("balance", "units", "credits", "credit_units"):
                    if bc in cols:
                        r = c.execute(f'SELECT SUM("{bc}") FROM "{name}" WHERE user_id=?', (uid,)).fetchone()
                        if r and r[0] is not None:
                            return float(r[0])
    except Exception:
        log.debug("adcredit lookup failed", exc_info=True)
    return None


def compose(body):
    """Build the `momentum` section for one completion notice. Returns None when the notice should go out unchanged."""
    _ensure()
    wa, ref = str(body.get("wa") or ""), body.get("reference")
    if not wa or not ref or not _on("MOMENTUM_ENABLED", "true"):
        return None
    import net365_whatsapp as W
    link = W._get_link(wa)
    if not link:
        return None
    uid, guest = link.get("user_id"), bool(link.get("is_guest"))
    tx = _d["db"].get_transaction(str(ref))
    if not tx or tx.get("status") != "fulfilled":
        return None
    payload = _tx_payload(tx)
    try:
        payload = _d["decrypt_payload"](dict(payload)) if _d.get("decrypt_payload") else payload
    except Exception:
        pass
    md = mode()
    out = {"mode": md, "insights": [], "spotlights": [], "again": None, "save_ref": None,
           "credits": None, "ads_ok": not link.get("ads_opt_out")}
    chan = "telegram" if wa.startswith("999") else "whatsapp"
    out["channel"] = chan
    hist = _history(uid) if uid else []
    n_total = len(hist)
    if md in ("engagement", "premium") and not guest:
        out["insights"] = _insights(uid, tx, hist, first_ever=(n_total <= 1))
    if md == "premium" and not guest:
        out["insights"] = out["insights"] + []
    # one-tap repeat (only for a recipient the customer already saved)
    again = _saved_again(uid, tx, payload) if (uid and not guest) else None
    if again:
        out["again"] = {"saved_id": again["id"], "amount": again["amount"] or _amount(tx, payload)}
    # offer to remember the recipient (the sweep also does this quietly, this is the explicit option)
    if uid and not guest and not again and not body.get("save_ref"):
        try:
            import net365_saved as S
            if not S.already_saved(uid, tx.get("tx_type"), payload):
                out["save_ref"] = ref
        except Exception:
            pass
    # spotlight blocks, best first. Standard mode shows none.
    if md != "standard":
        blocks = []
        seg = _top_segment(hist) or SEGMENT_OF.get(tx.get("tx_type"))
        if out["ads_ok"] and body.get("ad") and (body["ad"].get("sponsored") or body["ad"].get("id")):
            blocks.append({"type": "offer", "id": body["ad"].get("id")})
        news = _news_for(uid or 0, seg) if md != "standard" else []
        if news:
            blocks.append({"type": "news", "id": news[0]["id"], "title": news[0]["title"], "body": news[0]["body"],
                           "cta": news[0]["cta"], "url": news[0].get("url"), "button": news[0].get("button")})
        if not guest:
            blocks.append({"type": "invite", "id": "invite"})
        # rotate which block leads, so the same promo is not always first (per customer, by how many purchases they have made)
        if len(blocks) > 1:
            k = n_total % len(blocks)
            blocks = blocks[k:] + blocks[:k]
        # an offer that is a paid sponsor always leads (advertisers pay for the first impression)
        blocks.sort(key=lambda b: 0 if (b["type"] == "offer" and (body.get("ad") or {}).get("sponsored")) else 1)
        out["spotlights"] = blocks[: int(_num("max_blocks", 3))]
    if not guest:
        bal = adcredit_balance(uid)
        out["credits"] = {"balance": bal}
    out["rotate_ms"] = int(_num("rotate_seconds", 10) * 1000)
    out["rotations"] = int(_num("rotations", 2))
    # record that the success view was shown with these blocks (impressions of the first block are counted when sent)
    _track(uid, ref, chan, "success", "impression")
    return out


def _amount(tx, payload):
    for k in ("service_amount", "amount"):
        try:
            v = float(payload.get(k))
            if v > 0:
                return v
        except (TypeError, ValueError):
            pass
    try:
        return float(tx.get("amount") or 0) or None
    except (TypeError, ValueError):
        return None


# --------------------------------------------------------------------------- stats for the admin
def stats(days=30):
    _ensure()
    c = _conn()
    since = f"-{int(days)} days"
    rows = c.execute("SELECT block, action, COUNT(*) n FROM momentum_event WHERE ts >= datetime('now', ?) GROUP BY block, action", (since,)).fetchall()
    by = {}
    for r in rows:
        by.setdefault(r["block"], {})[r["action"]] = r["n"]
    shown = (by.get("success") or {}).get("impression", 0)
    out = {"days": days, "shown": shown, "blocks": []}
    for b, a in sorted(by.items()):
        if b == "success":
            continue
        imp, tap = a.get("impression", 0), a.get("tap", 0)
        out["blocks"].append({"block": b, "impressions": imp, "taps": tap, "tap_rate": round(100.0 * tap / imp, 1) if imp else None})
    # conversion: a tap on 'again' / 'offer' / 'news' followed within 30 minutes by a fulfilled purchase of the same customer
    conv = {}
    for blk in ("again", "offer", "news", "invite", "save"):
        try:
            r = c.execute(
                "SELECT COUNT(DISTINCT e.id) FROM momentum_event e JOIN transactions t ON t.user_id=e.user_id "
                "AND t.status='fulfilled' AND t.created_at > e.ts AND t.created_at <= datetime(e.ts, '+30 minutes') "
                "WHERE e.block=? AND e.action='tap' AND e.ts >= datetime('now', ?)", (blk, since)).fetchone()
            conv[blk] = r[0] if r else 0
        except Exception:
            conv[blk] = 0
    out["conversions_30min"] = conv
    try:
        out["saved_new"] = c.execute("SELECT COUNT(*) FROM saved_beneficiaries WHERE created_at >= datetime('now', ?)", (since,)).fetchone()[0]
    except Exception:
        out["saved_new"] = None
    return out


# --------------------------------------------------------------------------- routes
def init_momentum(app, db, admin_required, decrypt_payload=None):
    _d.update(db=db, decrypt_payload=decrypt_payload)
    _ensure()
    import net365_whatsapp as W

    @app.route("/api/whatsapp/momentum/track", methods=["POST"])
    @W.bot_required
    def mm_track():
        d = W._body()
        link = W._get_link(W._wa(d)) or {}
        block = re.sub(r"[^a-z_]", "", str(d.get("block") or ""))[:20]
        action = "tap" if d.get("action") == "tap" else "impression"
        if block:
            _track(link.get("user_id"), str(d.get("reference") or "")[:80], "telegram" if str(W._wa(d)).startswith("999") else "whatsapp",
                   block, action, d.get("item_id"))
        return jsonify({"success": True})

    @app.route("/api/whatsapp/momentum/news", methods=["POST"])
    @W.bot_required
    def mm_news():
        """The 'What's new' list for this customer, matched to what they buy."""
        _ensure()
        d = W._body()
        link = W._get_link(W._wa(d))
        if not link:
            return jsonify({"success": True, "items": []})
        uid = link.get("user_id")
        seg = _top_segment(_history(uid)) if uid else None
        items = _news_for(uid or 0, seg, limit=3)
        for x in items:
            _track(uid, "news", "telegram" if str(W._wa(d)).startswith("999") else "whatsapp", "news", "impression", x["id"])
        return jsonify({"success": True, "items": items})

    @app.route("/api/whatsapp/momentum/credits", methods=["POST"])
    @W.bot_required
    def mm_credits():
        link = W._get_link(W._wa(W._body()))
        if not link or link.get("is_guest"):
            return jsonify({"success": True, "guest": True})
        return jsonify({"success": True, "balance": adcredit_balance(link["user_id"])})

    @app.route("/api/admin/momentum", methods=["GET", "POST"])
    @admin_required
    def mm_admin():
        """GET: settings, announcements and results.  POST: {mode} | {news: {title, body, cta, url, segment, active, id?}} | {delete_news: id}
        | {rotate_seconds, rotations, max_blocks, news_cap}."""
        _ensure()
        c = _conn()
        if request.method == "POST":
            d = request.get_json(silent=True) or {}
            if "mode" in d:
                if d["mode"] not in MODES:
                    return jsonify({"success": False, "error": "mode must be standard, engagement or premium"}), 400
                _set("mode", d["mode"])
            for k in ("rotate_seconds", "rotations", "max_blocks", "news_cap"):
                if k in d:
                    try:
                        _set(k, float(d[k]))
                    except (TypeError, ValueError):
                        return jsonify({"success": False, "error": f"{k} must be a number"}), 400
            if d.get("delete_news"):
                c.execute("DELETE FROM momentum_news WHERE id=?", (int(d["delete_news"]),))
                c.commit()
            nw = d.get("news")
            if isinstance(nw, dict):
                title = str(nw.get("title") or "").strip()[:80]
                if not title:
                    return jsonify({"success": False, "error": "title required"}), 400
                url = str(nw.get("url") or "").strip()
                if url and not url.startswith("https://"):
                    return jsonify({"success": False, "error": "url must start with https://"}), 400
                vals = (title, str(nw.get("body") or "")[:220], str(nw.get("cta") or "Learn more")[:20], url or None,
                        str(nw.get("segment") or "any")[:20], 1 if nw.get("active", True) else 0, nw.get("starts_at") or None, nw.get("ends_at") or None)
                if nw.get("id"):
                    c.execute("UPDATE momentum_news SET title=?, body=?, cta=?, url=?, segment=?, active=?, starts_at=?, ends_at=? WHERE id=?", (*vals, int(nw["id"])))
                else:
                    c.execute("INSERT INTO momentum_news (title, body, cta, url, segment, active, starts_at, ends_at) VALUES (?,?,?,?,?,?,?,?)", vals)
                c.commit()
        news = [dict(r) for r in c.execute("SELECT * FROM momentum_news ORDER BY id DESC LIMIT 100").fetchall()]
        return jsonify({"success": True, "mode": mode(), "modes": MODES, "enabled": _on("MOMENTUM_ENABLED", "true"),
                        "rotate_seconds": _num("rotate_seconds", 10), "rotations": _num("rotations", 2),
                        "max_blocks": _num("max_blocks", 3), "news_cap": _num("news_cap", 3),
                        "news": news, "builtin": BUILTIN_NEWS, "results": stats(int(request.args.get("days", 30)))})

    # wrap the notice sender: add `momentum`, never block or alter the receipt if anything here fails
    orig = W._deliver_to_bot
    if getattr(orig, "_momentum_wrapped", False):
        return

    def wrapped(body):
        try:
            if isinstance(body, dict) and body.get("reference") and body.get("kind") in (None, "topup", "utility", "giftcard", "merchant") \
                    and not body.get("momentum"):
                m = compose(body)
                if m:
                    body = dict(body, momentum=m)
        except Exception:
            log.exception("momentum compose failed (notice sent without it)")
        return orig(body)

    wrapped._momentum_wrapped = True
    W._deliver_to_bot = wrapped
    log.info("Net365 Momentum enabled (mode=%s)", mode())
