"""Net365 Connect: introduces people who sell something to people who need it.

OFF unless NET365_CONNECT_ENABLED=true.
  Member page  /connect          Public business page  /connect/b/<slug>
  Member API   /api/connect/...  Admin API             /api/admin/connect/...

Promises the code keeps
  * Names, phone numbers and emails are shared only after BOTH sides say yes.
  * Matches are explained ("why you were matched") and capped per member per week.
  * Nothing is paid for, and nothing can buy a higher place in the matching.
"""
import json
import logging
import math
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone
from functools import wraps

from flask import jsonify, request, send_from_directory

from net365_signal import STATES, redact

log = logging.getLogger("net365.connect")
HERE = os.path.dirname(os.path.abspath(__file__))
_d = {}
KINDS = ("individual", "sme", "corporate")

TRADES = {
    "Clothing and textiles": ["Fabric", "Tailoring services", "Ready-made clothing", "Shoes and leather", "Bags and accessories", "Sewing machines and supplies"],
    "Wood and furniture": ["Timber and boards", "Wood processing", "Furniture making", "Furniture (finished)", "Upholstery materials"],
    "Food and farming": ["Farm produce", "Food processing", "Catering", "Packaged food and drinks", "Poultry, fish and livestock", "Farm inputs"],
    "Building": ["Blocks and cement", "Iron, steel and roofing", "Building and masonry", "Plumbing", "Electrical work", "Painting and finishing"],
    "Services": ["Printing and branding", "Transport and delivery", "Repairs and maintenance", "Cleaning", "Accounting and business support", "Design and photography", "ICT and phone services"],
    "Trade goods": ["Packaging materials", "Beauty and cosmetics", "Household goods", "Auto parts", "Machinery and tools", "Stationery and school supplies"],
}


def flag(name):
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


def num(name, default):
    try:
        return int(os.getenv(name, default))
    except (TypeError, ValueError):
        return default


def now(**delta):
    return (datetime.now(timezone.utc) + timedelta(**delta)).strftime("%Y-%m-%d %H:%M:%S")


def query(sql, args=()):
    c = _d["db"].get_db_connection()
    try:
        return [dict(r) for r in c.execute(sql, args).fetchall()]
    finally:
        c.close()


def one(sql, args=()):
    r = query(sql, args)
    return r[0] if r else None


def write(sql, args=()):
    c = _d["db"].get_db_connection()
    try:
        cur = c.execute(sql, args)
        c.commit()
        return cur
    finally:
        c.close()


def audit(actor, action, ref="", detail=""):
    write("INSERT INTO nc_audit (at,actor,action,ref,detail) VALUES (?,?,?,?,?)", (now(), actor, action, str(ref), str(detail)[:400]))


TABLES = (
    "nc_trade (id INTEGER PRIMARY KEY AUTOINCREMENT, sector TEXT NOT NULL, name TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 1)",
    "nc_member (user_id INTEGER PRIMARY KEY, slug TEXT UNIQUE NOT NULL, kind TEXT NOT NULL, name TEXT NOT NULL, about TEXT, town TEXT, state TEXT NOT NULL, lat REAL, lng REAL, phone TEXT, share_email INTEGER NOT NULL DEFAULT 0, channels TEXT NOT NULL DEFAULT '[]', public_page INTEGER NOT NULL DEFAULT 0, active INTEGER NOT NULL DEFAULT 1, verified INTEGER NOT NULL DEFAULT 0, suspended INTEGER NOT NULL DEFAULT 0, consent_at TEXT NOT NULL, created_at TEXT NOT NULL)",
    "nc_item (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, side TEXT NOT NULL, trade_id INTEGER NOT NULL, note TEXT, qty INTEGER, min_qty INTEGER, max_qty INTEGER, price REAL, nationwide INTEGER NOT NULL DEFAULT 0, open INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL, expires_at TEXT)",
    "nc_intro (id INTEGER PRIMARY KEY AUTOINCREMENT, sell_item INTEGER NOT NULL, need_item INTEGER NOT NULL, seller INTEGER NOT NULL, buyer INTEGER NOT NULL, score INTEGER NOT NULL, reasons TEXT NOT NULL, seller_answer TEXT, buyer_answer TEXT, status TEXT NOT NULL DEFAULT 'proposed', seller_deal TEXT, buyer_deal TEXT, created_at TEXT NOT NULL, connected_at TEXT, UNIQUE(sell_item, need_item))",
    "nc_report (id INTEGER PRIMARY KEY AUTOINCREMENT, by_user INTEGER NOT NULL, about_user INTEGER NOT NULL, intro_id INTEGER NOT NULL, text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', created_at TEXT NOT NULL)",
    "nc_suggest (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, text TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'new', created_at TEXT NOT NULL)",
    "nc_chat (wa TEXT PRIMARY KEY, user_id INTEGER, step TEXT NOT NULL DEFAULT '', data TEXT NOT NULL DEFAULT '{}', updated TEXT)",
    "nc_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, actor TEXT, action TEXT, ref TEXT, detail TEXT)",
)


def schema():
    for t in TABLES:
        write("CREATE TABLE IF NOT EXISTS " + t)
    if not one("SELECT 1 x FROM nc_trade LIMIT 1"):
        for sector, names in TRADES.items():
            for n in names:
                write("INSERT OR IGNORE INTO nc_trade (sector,name) VALUES (?,?)", (sector, n))


def clean(v, n):
    return re.sub(r"\s+", " ", re.sub(r"[<>\x00-\x1f]", " ", str(v or ""))).strip()[:n]


def public_text(v, n):
    """Free text other members see before both agree: no phone numbers, emails or links."""
    return re.sub(r"(https?://|www\.|wa\.me/|t\.me/)\S+", "[link removed]", redact(clean(v, n)))


# ---------------------------------------------------------------- matching

def km(a, b):
    """(distance, is it approximate)."""
    def point(m):
        if m["lat"] is not None and m["lng"] is not None:
            return (m["lat"], m["lng"]), False
        return STATES[m["state"]][:2], True
    (la1, lo1), x = point(a)
    (la2, lo2), y = point(b)
    p1, p2 = math.radians(la1), math.radians(la2)
    h = math.sin((p2 - p1) / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(math.radians(lo2 - lo1) / 2) ** 2
    return 12742 * math.asin(math.sqrt(h)), x or y


def reply_rate(uid):
    r = one("SELECT COUNT(*) n, SUM(CASE WHEN (seller=? AND seller_answer IS NOT NULL) OR (buyer=? AND buyer_answer IS NOT NULL) THEN 1 ELSE 0 END) a "
            "FROM nc_intro WHERE (seller=? OR buyer=?) AND created_at<?", (uid, uid, uid, uid, now(days=-2)))
    return (r["a"] or 0) / r["n"] if r["n"] >= 3 else None


def score(sell, need, seller, buyer):
    """(points out of 100, reasons), or None if they do not fit."""
    q = need["qty"]
    if q and ((sell["min_qty"] and q < sell["min_qty"]) or (sell["max_qty"] and q > sell["max_qty"])):
        return None
    if sell["price"] and need["price"] and sell["price"] > need["price"] * 1.2:
        return None
    same_state = seller["state"] == buyer["state"]
    same_town = same_state and seller["town"] and seller["town"].lower() == (buyer["town"] or "").lower()
    dist, rough = km(seller, buyer)
    if not (same_state or sell["nationwide"] or dist <= num("NC_MAX_KM", 150)):
        return None
    reasons = []
    if same_town:
        points = 40
        reasons.append(f"Both in {seller['town']}")
    elif not rough:
        points = max(5, int(40 - dist / 5))
        reasons.append(f"About {max(1, round(dist))} km apart")
    else:
        points = 25 if same_state else max(5, int(20 - dist / 40))
        reasons.append(f"Both in {seller['state']} State" if same_state else f"{seller['state']} to {buyer['state']}")
    if q and (sell["min_qty"] or sell["max_qty"]):
        points += 20
        reasons.append("Can handle the quantity")
    else:
        points += 8
    if sell["price"] and need["price"]:
        points += 10
        reasons.append("Price is close to the budget")
    for m, who in ((seller, "Seller"), (buyer, "Buyer")):
        if m["verified"]:
            points += 8
            reasons.append(who + " verified by Net365")
        rate = reply_rate(m["user_id"])
        points += int(5 * rate) if rate is not None else 2
        points -= 10 * one("SELECT COUNT(*) n FROM nc_report WHERE about_user=? AND status='upheld'", (m["user_id"],))["n"]
    if need["created_at"] >= now(days=-3):
        points += 4
        reasons.append("Posted recently")
    return max(0, min(points, 100)), reasons


def intros_this_week(uid):
    return one("SELECT COUNT(*) n FROM nc_intro WHERE (seller=? OR buyer=?) AND created_at>=?", (uid, uid, now(days=-7)))["n"]


ELIGIBLE = ("SELECT i.* FROM nc_item i JOIN nc_member m ON m.user_id=i.user_id JOIN users u ON u.id=i.user_id JOIN nc_trade t ON t.id=i.trade_id "
            "WHERE i.open=1 AND t.active=1 AND m.active=1 AND m.suspended=0 AND COALESCE(u.account_status,'active') NOT IN ('blocked','deleted','suspended') "
            "AND (i.expires_at IS NULL OR i.expires_at>?) ")


def match(item_id=None):
    """Create introductions. For one new item, or for every open request. Returns {user_id: how many new}."""
    with _d["lock"]:
        if item_id:
            item = one(ELIGIBLE + "AND i.id=?", (now(), item_id))
            if not item:
                return {}
            other = "need" if item["side"] == "sell" else "sell"
            others = query(ELIGIBLE + "AND i.side=? AND i.trade_id=? AND i.user_id!=?", (now(), other, item["trade_id"], item["user_id"]))
            pairs = [(item, o) if item["side"] == "sell" else (o, item) for o in others]
        else:
            pairs = [(s, n) for n in query(ELIGIBLE + "AND i.side='need' ORDER BY i.id DESC LIMIT 1000", (now(),))
                     for s in query(ELIGIBLE + "AND i.side='sell' AND i.trade_id=? AND i.user_id!=? LIMIT 200", (now(), n["trade_id"], n["user_id"]))]
        members, ranked = {}, []
        for sell, need in pairs:
            for i in (sell, need):
                if i["user_id"] not in members:
                    members[i["user_id"]] = one("SELECT * FROM nc_member WHERE user_id=?", (i["user_id"],))
            got = score(sell, need, members[sell["user_id"]], members[need["user_id"]])
            if got:
                ranked.append((got[0], sell, need, got[1]))
        ranked.sort(key=lambda x: -x[0])
        cap, per_need, new = num("NC_WEEKLY_LIMIT", 10), num("NC_PER_REQUEST", 5), {}
        for points, sell, need, reasons in ranked:
            s, b = sell["user_id"], need["user_id"]
            if intros_this_week(s) >= cap or intros_this_week(b) >= cap:
                continue
            if one("SELECT COUNT(*) n FROM nc_intro WHERE need_item=? AND status IN ('proposed','connected')", (need["id"],))["n"] >= per_need:
                continue
            # the same two people are not introduced twice for the same trade
            if one("SELECT 1 x FROM nc_intro n JOIN nc_item i ON i.id=n.need_item WHERE n.seller=? AND n.buyer=? AND i.trade_id=? AND n.status!='expired'",
                   (s, b, need["trade_id"])):
                continue
            if write("INSERT OR IGNORE INTO nc_intro (sell_item,need_item,seller,buyer,score,reasons,created_at) VALUES (?,?,?,?,?,?,?)",
                     (sell["id"], need["id"], s, b, points, json.dumps(reasons), now())).rowcount:
                new[s] = new.get(s, 0) + 1
                new[b] = new.get(b, 0) + 1
    for uid, n in new.items():
        tell(uid, "You have a new match" if n == 1 else f"You have {n} new matches",
             "Open Net365 Connect to see why you were matched and say Yes or No. Contacts are shared only if you both say yes.")
    return new


# ---------------------------------------------------------------- messages

def chats(uid, telegram):
    try:
        return [r["wa_number"] for r in query(f"SELECT wa_number FROM whatsapp_links WHERE user_id=? AND active=1 AND wa_number {'' if telegram else 'NOT '}LIKE '999%'", (uid,))]
    except Exception:
        return []


def tell(uid, title, body):
    """Sent in the background so the page never waits for a mail server or the bot."""
    m = one("SELECT channels FROM nc_member WHERE user_id=? AND active=1 AND suspended=0", (uid,))
    if not m:
        return
    base = (os.getenv("NC_PUBLIC_URL") or _d.get("site_url") or "").rstrip("/")
    text = body + (f"\n{base}/connect" if base else "")
    chat_text = body.replace("Open Net365 Connect", "Reply *connect*")

    def send():
        for ch in json.loads(m["channels"]):
            try:
                if ch == "email":
                    u = one("SELECT email FROM users WHERE id=?", (uid,))
                    if u and u["email"]:
                        _d["send_email"](u["email"], "Net365 Connect: " + title, text, wait_seconds=15)
                else:
                    import net365_whatsapp as W
                    for wa in chats(uid, ch == "telegram")[:1]:
                        W._post_to_bot({"wa": wa, "kind": "engage", "title": title, "body": chat_text,
                                        "buttons": [{"id": "NC:open", "title": "See my matches"}], "tag": "🤝 Net365 Connect", "notice": True})
            except Exception:
                log.warning("Connect message by %s failed", ch, exc_info=True)

    if flag("NC_SEND_INLINE"):
        send()
    else:
        threading.Thread(target=send, daemon=True).start()


# ---------------------------------------------------------------- views

def item_view(i):
    return {k: i[k] for k in ("id", "side", "trade_id", "trade", "note", "qty", "min_qty", "max_qty", "price", "nationwide", "open", "created_at")}


def items_of(uid):
    return [item_view(i) for i in query("SELECT i.*, t.name trade FROM nc_item i JOIN nc_trade t ON t.id=i.trade_id WHERE i.user_id=? AND i.open=1 ORDER BY i.id DESC", (uid,))]


def intro_view(n, uid):
    mine = "seller" if n["seller"] == uid else "buyer"
    theirs = "buyer" if mine == "seller" else "seller"
    other = one("SELECT * FROM nc_member WHERE user_id=?", (n[theirs],))
    item = one("SELECT i.*, t.name trade FROM nc_item i JOIN nc_trade t ON t.id=i.trade_id WHERE i.id=?", (n["need_item" if mine == "seller" else "sell_item"],))
    out = {"id": n["id"], "you_are": mine, "score": n["score"], "reasons": json.loads(n["reasons"]), "status": n["status"],
           "your_answer": n[mine + "_answer"], "your_deal": n[mine + "_deal"], "created_at": n["created_at"],
           "trade": item["trade"], "they_say": item["note"], "qty": item["qty"], "price": item["price"],
           "them": {"kind": other["kind"], "town": other["town"], "state": other["state"], "verified": bool(other["verified"])}}
    if n["status"] == "connected" and not other["suspended"]:
        u = one("SELECT email, phone, phone_verified FROM users WHERE id=?", (n[theirs],)) or {}
        digits = lambda s: re.sub(r"\D", "", str(s or ""))[-10:]
        on_chat = any(digits(w) == digits(other["phone"]) for w in chats(n[theirs], False))
        out["them"].update(name=other["name"], phone=other["phone"], email=u.get("email") if other["share_email"] else None,
                           phone_checked=on_chat or bool(u.get("phone_verified") and digits(u.get("phone")) == digits(other["phone"])))
    return out


def listing_of(uid):
    """Pre-fill from an existing 'Around me' business listing, if there is one."""
    try:
        return one("SELECT name, city town, state, lat, lng, phone, description about FROM places WHERE owner_id=? AND COALESCE(demo,0)=0 ORDER BY id DESC", (str(uid),))
    except Exception:
        return None


# ---------------------------------------------------------------- actions (website and chat both use these)

def member_of(uid):
    m = one("SELECT * FROM nc_member WHERE user_id=?", (uid,))
    if not m:
        raise ValueError("Create your profile first.")
    if m["suspended"]:
        raise ValueError("Your profile is suspended. Contact Net365 support.")
    return m


def whole(v):
    if v in (None, ""):
        return None
    n = float(v)
    if not 0 < n <= 1e9:
        raise ValueError("Check the numbers.")
    return n


def store_profile(me_, d):
    old = one("SELECT * FROM nc_member WHERE user_id=?", (me_,))
    if d.get("active") is False and old:
        write("UPDATE nc_member SET active=0 WHERE user_id=?", (me_,))
        return {"active": False}
    if d.get("consent") is not True:
        raise ValueError("Tick the box to agree to receive introductions.")
    name, phone = clean(d.get("name"), 80), re.sub(r"[^\d+]", "", str(d.get("phone") or ""))[:16]
    if d.get("kind") not in KINDS or len(name) < 2 or d.get("state") not in STATES:
        raise ValueError("Fill in who you are, your name and your state.")
    if len(phone) < 10:
        raise ValueError("Give a phone number your matches can call.")
    lat = lng = None
    if d.get("lat") not in (None, "") and d.get("lng") not in (None, ""):
        lat, lng = round(float(d["lat"]), 2), round(float(d["lng"]), 2)   # about 1 km: never an exact address
        if not (3 < lat < 15 and 2 < lng < 16):
            lat = lng = None
    chans = [c for c in d.get("channels") or [] if c in ("email", "telegram", "whatsapp")] or ["email"]
    vals = [d["kind"], name, public_text(d.get("about"), 300), clean(d.get("town"), 60), d["state"], lat, lng, phone,
            1 if d.get("share_email") else 0, json.dumps(chans), 1 if d.get("public_page") else 0]
    if old:
        # a changed name or number must be checked again
        keep = old["verified"] if (old["name"], old["phone"]) == (name, phone) else 0
        write("UPDATE nc_member SET kind=?,name=?,about=?,town=?,state=?,lat=?,lng=?,phone=?,share_email=?,channels=?,public_page=?,active=1,verified=? WHERE user_id=?",
              (*vals, keep, me_))
    else:
        slug = (re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:30] or "member") + "-" + secrets.token_hex(3)
        write("INSERT INTO nc_member (kind,name,about,town,state,lat,lng,phone,share_email,channels,public_page,user_id,slug,consent_at,created_at) "
              "VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", (*vals, me_, slug, now(), now()))
    return {"active": True}


def store_item(me_, d):
    m = member_of(me_)
    side = d.get("side")
    t = one("SELECT * FROM nc_trade WHERE id=? AND active=1", (d.get("trade_id"),))
    if side not in ("sell", "need") or not t:
        raise ValueError("Choose what you sell or need.")
    if one("SELECT COUNT(*) n FROM nc_item WHERE user_id=? AND open=1", (m["user_id"],))["n"] >= num("NC_MAX_ITEMS", 15):
        raise ValueError("Close an old item before adding another.")
    if one("SELECT 1 x FROM nc_item WHERE user_id=? AND open=1 AND side=? AND trade_id=?", (m["user_id"], side, t["id"])):
        raise ValueError("You already have that on your list. Remove it to change it.")
    cur = write("INSERT INTO nc_item (user_id,side,trade_id,note,qty,min_qty,max_qty,price,nationwide,created_at,expires_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                (m["user_id"], side, t["id"], public_text(d.get("note"), 200), whole(d.get("qty")) if side == "need" else None,
                 whole(d.get("min_qty")) if side == "sell" else None, whole(d.get("max_qty")) if side == "sell" else None,
                 whole(d.get("price")), 1 if side == "sell" and d.get("nationwide") else 0, now(),
                 now(days=30) if side == "need" else None))
    new = match(cur.lastrowid)
    return {"new_matches": new.get(m["user_id"], 0)}


def remove_item(me_, iid):
    if write("UPDATE nc_item SET open=0 WHERE id=? AND user_id=?", (iid, me_)).rowcount:
        write("UPDATE nc_intro SET status='expired' WHERE status='proposed' AND (sell_item=? OR need_item=?)", (iid, iid))


def my_intro(me_, nid):
    n = one("SELECT * FROM nc_intro WHERE id=? AND (seller=? OR buyer=?)", (nid, me_, me_))
    if not n:
        raise ValueError("No such introduction.")
    return n, "seller" if n["seller"] == me_ else "buyer"


def answer_intro(me_, nid, d):
    member_of(me_)
    n, side = my_intro(me_, nid)
    act = d.get("answer")
    if act in ("yes", "no"):
        if not write(f"UPDATE nc_intro SET {side}_answer=? WHERE id=? AND status='proposed' AND {side}_answer IS NULL", (act, nid)).rowcount:
            raise ValueError("This one is already answered or closed.")
        if act == "no":
            write("UPDATE nc_intro SET status='declined' WHERE id=?", (nid,))
        elif write("UPDATE nc_intro SET status='connected', connected_at=? WHERE id=? AND status='proposed' AND seller_answer='yes' AND buyer_answer='yes'",
                   (now(), nid)).rowcount:
            for who in (n["seller"], n["buyer"]):
                tell(who, "You are connected", "You both said yes. Open Net365 Connect to see the contact details.")
    elif d.get("deal") in ("yes", "talking", "no") and n["status"] == "connected":
        write(f"UPDATE nc_intro SET {side}_deal=? WHERE id=?", (d["deal"], nid))
    else:
        raise ValueError("Unknown answer.")
    return {"intro": intro_view(one("SELECT * FROM nc_intro WHERE id=?", (nid,)), me_)}


def report_intro(me_, nid, text):
    n, side = my_intro(me_, nid)
    text = clean(text, 500)
    if len(text) < 10:
        raise ValueError("Tell us what was wrong.")
    if one("SELECT 1 x FROM nc_report WHERE by_user=? AND intro_id=?", (me_, nid)):
        raise ValueError("You have already reported this one.")
    write("INSERT INTO nc_report (by_user,about_user,intro_id,text,created_at) VALUES (?,?,?,?,?)",
          (me_, n["buyer" if side == "seller" else "seller"], nid, text, now()))
    if n["status"] == "proposed":
        write("UPDATE nc_intro SET status='declined' WHERE id=?", (nid,))


def adopt_chats():
    """A chat that joined without an account and has now linked one keeps its profile, list and matches."""
    try:
        moved = query("SELECT c.wa, c.user_id old, l.user_id new FROM nc_chat c JOIN whatsapp_links l ON l.wa_number=c.wa AND l.active=1 "
                      "JOIN users u ON u.id=c.user_id WHERE c.user_id IS NOT NULL AND l.user_id!=c.user_id AND COALESCE(u.is_guest,0)=1")
    except Exception:
        return   # no chat tables on this server
    for r in moved:
        old, new = r["old"], r["new"]
        if one("SELECT 1 x FROM nc_member WHERE user_id=?", (new,)):
            write("UPDATE nc_member SET active=0 WHERE user_id=?", (old,))   # the account's own profile wins
        else:
            write("UPDATE nc_member SET user_id=? WHERE user_id=?", (new, old))
        for table, col in (("nc_item", "user_id"), ("nc_intro", "seller"), ("nc_intro", "buyer"),
                           ("nc_report", "by_user"), ("nc_report", "about_user"), ("nc_suggest", "user_id")):
            write(f"UPDATE {table} SET {col}=? WHERE {col}=?", (new, old))
        write("UPDATE nc_chat SET user_id=? WHERE wa=?", (new, r["wa"]))
        audit("system", "chat moved to account", new, old)


# ---------------------------------------------------------------- routes

def init_connect(app, db, admin_required, get_user=None, send_email=None, site_url=""):
    if not flag("NET365_CONNECT_ENABLED"):
        log.info("Net365 Connect is off (set NET365_CONNECT_ENABLED=true to switch it on)")
        return False
    _d.update(db=db, send_email=send_email, site_url=site_url, lock=threading.RLock())
    schema()

    def route(rule, method="GET", guard=None):
        def deco(fn):
            @wraps(fn)
            def run(*a, **kw):
                try:
                    return jsonify({"success": True, **(fn(*a, **kw) or {})})
                except ValueError as e:
                    return jsonify({"success": False, "error": str(e)}), 400
                except Exception:
                    log.exception("Connect %s", rule)
                    return jsonify({"success": False, "error": "Something went wrong."}), 500
            app.add_url_rule(rule, "connect_" + fn.__name__, guard(run) if guard else run, methods=[method])
            return fn
        return deco

    def signed_in(view):
        @wraps(view)
        def w(*a, **kw):
            u = get_user()
            if not u or (u.get("account_status") or "active") in ("blocked", "deleted", "suspended"):
                return jsonify({"success": False, "error": "Please sign in."}), 401
            if request.method != "GET" and request.headers.get("X-Requested-With") != "connect":
                return jsonify({"success": False, "error": "Bad request."}), 403
            return view(*a, **kw)
        return w

    body = lambda: request.get_json(silent=True) or {}
    uid = lambda: get_user()["id"]

    for rule, name, folder_file, mime in (("/connect", "connect_page", "connect.html", None), ("/connect/b/<slug>", "connect_business_page", "connect.html", None),
                                          ("/admin_connect.js", "connect_js", "admin_connect.js", "application/javascript")):
        app.add_url_rule(rule, name, lambda f=folder_file, m=mime, **kw: send_from_directory(HERE, f, mimetype=m))

    @route("/api/connect/options")
    def options():
        return {"states": list(STATES), "trades": query("SELECT id,sector,name FROM nc_trade WHERE active=1 ORDER BY sector,name"),
                "members": one("SELECT COUNT(*) n FROM nc_member WHERE active=1 AND suspended=0")["n"]}

    @route("/api/connect/me", guard=signed_in)
    def me():
        adopt_chats()
        m = one("SELECT * FROM nc_member WHERE user_id=?", (uid(),))
        linked = ["email"] + [c for c in ("telegram", "whatsapp") if chats(uid(), c == "telegram")]
        if not m:
            return {"profile": None, "linked": linked, "suggested": listing_of(uid())}
        intros = query("SELECT * FROM nc_intro WHERE (seller=? OR buyer=?) AND status!='expired' ORDER BY (status='proposed') DESC, score DESC, id DESC LIMIT 60", (uid(), uid()))
        demand = query("SELECT t.name trade, COUNT(*) n FROM nc_item i JOIN nc_trade t ON t.id=i.trade_id JOIN nc_member x ON x.user_id=i.user_id "
                       "WHERE i.side='need' AND i.open=1 AND x.state=? AND x.user_id!=? AND x.active=1 AND x.suspended=0 GROUP BY t.id ORDER BY n DESC LIMIT 6", (m["state"], uid()))
        profile = {k: m[k] for k in ("slug", "kind", "name", "about", "town", "state", "lat", "lng", "phone", "share_email", "public_page", "active", "verified", "suspended")}
        profile["channels"] = json.loads(m["channels"])
        return {"profile": profile, "linked": linked, "items": items_of(uid()), "intros": [intro_view(n, uid()) for n in intros], "demand": demand}

    @route("/api/connect/profile", "POST", signed_in)
    def save_profile():
        return store_profile(uid(), body())

    @route("/api/connect/items", "POST", signed_in)
    def add_item():
        return store_item(uid(), body())

    @route("/api/connect/items/<int:iid>/close", "POST", signed_in)
    def close_item(iid):
        remove_item(uid(), iid)

    @route("/api/connect/intros/<int:nid>", "POST", signed_in)
    def answer(nid):
        return answer_intro(uid(), nid, body())

    @route("/api/connect/intros/<int:nid>/report", "POST", signed_in)
    def report(nid):
        report_intro(uid(), nid, body().get("text"))

    @route("/api/connect/suggest", "POST", signed_in)
    def suggest():
        text = clean(body().get("text"), 60)
        if len(text) < 3 or one("SELECT COUNT(*) n FROM nc_suggest WHERE user_id=? AND created_at>=?", (uid(), now(days=-1)))["n"] >= 5:
            raise ValueError("Type the product or service (up to five suggestions a day).")
        write("INSERT INTO nc_suggest (user_id,text,created_at) VALUES (?,?,?)", (uid(), text, now()))

    @route("/api/connect/public/<slug>")
    def public(slug):
        m = one("SELECT * FROM nc_member WHERE slug=? AND public_page=1 AND active=1 AND suspended=0", (slug,))
        if not m:
            raise ValueError("This page is not available.")
        return {"business": {k: m[k] for k in ("name", "kind", "about", "town", "state", "verified")},
                "items": [{k: i[k] for k in ("side", "trade", "note")} for i in items_of(m["user_id"])]}

    # ------------------------------------------------ admin
    A = "/api/admin/connect"

    @route(A, guard=admin_required)
    def overview():
        count = lambda sql, *a: one(sql, a)["n"]
        return {
            "stats": {"members": count("SELECT COUNT(*) n FROM nc_member WHERE active=1"), "requests": count("SELECT COUNT(*) n FROM nc_item WHERE open=1 AND side='need'"),
                      "offers": count("SELECT COUNT(*) n FROM nc_item WHERE open=1 AND side='sell'"), "introductions": count("SELECT COUNT(*) n FROM nc_intro"),
                      "connected": count("SELECT COUNT(*) n FROM nc_intro WHERE status='connected'"),
                      "deals": count("SELECT COUNT(*) n FROM nc_intro WHERE seller_deal='yes' OR buyer_deal='yes'")},
            "gaps": query("SELECT t.name trade, m.state, COUNT(*) n FROM nc_item i JOIN nc_trade t ON t.id=i.trade_id JOIN nc_member m ON m.user_id=i.user_id "
                          "WHERE i.open=1 AND i.side='need' AND NOT EXISTS (SELECT 1 FROM nc_intro x WHERE x.need_item=i.id) GROUP BY t.id, m.state ORDER BY n DESC LIMIT 30"),
            "members": query("SELECT m.user_id,m.name,m.kind,m.town,m.state,m.phone,m.verified,m.suspended,m.active,u.email,"
                             "(SELECT group_concat(side||': '||t.name, ', ') FROM nc_item i JOIN nc_trade t ON t.id=i.trade_id WHERE i.user_id=m.user_id AND i.open=1) items "
                             "FROM nc_member m JOIN users u ON u.id=m.user_id ORDER BY m.verified, m.created_at DESC LIMIT 200"),
            "reports": query("SELECT r.*, m.name about_name FROM nc_report r LEFT JOIN nc_member m ON m.user_id=r.about_user WHERE r.status='new' ORDER BY r.id DESC"),
            "suggestions": query("SELECT * FROM nc_suggest WHERE status='new' ORDER BY id DESC LIMIT 50"),
            "trades": query("SELECT * FROM nc_trade ORDER BY sector,name"),
        }

    @route(A + "/members/<int:mid>", "POST", admin_required)
    def set_member(mid):
        d = body()
        for field in ("verified", "suspended"):
            if field in d:
                write(f"UPDATE nc_member SET {field}=? WHERE user_id=?", (1 if d[field] else 0, mid))
                audit("admin", field, mid, bool(d[field]))
        if d.get("suspended"):
            write("UPDATE nc_intro SET status='expired' WHERE status='proposed' AND (seller=? OR buyer=?)", (mid, mid))

    @route(A + "/reports/<int:rid>", "POST", admin_required)
    def set_report(rid):
        write("UPDATE nc_report SET status=? WHERE id=?", ("upheld" if body().get("uphold") else "dismissed", rid))
        audit("admin", "report decided", rid, bool(body().get("uphold")))

    @route(A + "/trades", "POST", admin_required)
    def set_trade():
        d = body()
        if d.get("id"):
            write("UPDATE nc_trade SET active=? WHERE id=?", (1 if d.get("active") else 0, d["id"]))
        else:
            sector, name = clean(d.get("sector"), 60), clean(d.get("name"), 60)
            if len(sector) < 3 or len(name) < 3:
                raise ValueError("Give a sector and a name.")
            write("INSERT OR IGNORE INTO nc_trade (sector,name) VALUES (?,?)", (sector, name))
        if d.get("suggestion"):
            write("UPDATE nc_suggest SET status='done' WHERE id=?", (d["suggestion"],))
        audit("admin", "trade saved", d.get("id") or d.get("name"))

    @route(A + "/match", "POST", admin_required)
    def run_match():
        return {"new": sum(match().values()) // 2}

    def sweep():
        while True:
            time.sleep(3600)
            try:
                adopt_chats()
                write("UPDATE nc_intro SET status='expired' WHERE status='proposed' AND created_at<?", (now(days=-14),))
                match()
            except Exception:
                log.exception("Connect sweep")

    try:
        import sys
        from net365_connect_chat import init_chat
        init_chat(app, sys.modules[__name__])
    except Exception:
        log.exception("Connect chat (Telegram/WhatsApp) did not load; the website still works")
    threading.Thread(target=sweep, daemon=True, name="net365-connect").start()
    log.info("Net365 Connect loaded")
    return True
