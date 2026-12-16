"""
Net365 "Around me": local business profiles, a radius search, optional paid boosts, reports and admin review.

What it gives you
  Customers   GET /api/places/nearby?lat=&lng=&radius_km=&category=&open_now=1&offers=1&net365=1&dealer=1&q=&sort=
              Sponsored businesses (paid boosts, always labelled) first, then everything else nearest first.
              The customer's position is used for that one query and never stored or logged.
  Businesses  create / edit / remove their own listing (a signed-in Net365 user), request a boost.
              A listing is public only after an admin approves it (or after auto-approve if the admin turns that on).
  Admin       /api/admin/places...  review, verify, suspend, boosts, reports, settings, sample data.
  Scripts     /net365-places.js (mobile page)   /admin_places.js (admin page, tab "Businesses")

Design rules
  * Location is opt-in on the client; the server keeps no customer location at all.
  * Every sponsored result carries sponsored=true; the page always shows the label.
  * Approved dealers can mark their listing "Net365 dealer" (checked against the dealers table when it exists).
  * Everything fails soft: a problem here never touches the rest of the app.
"""
import base64
import html as _html
import json
import logging
import math
import os
import random
import re
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import Response, g, jsonify, request

logger = logging.getLogger("net365.places")

DEFAULT_CATEGORIES = [
    ["food", "Food & drinks", "🍽"], ["shops", "Shops", "🛒"], ["pharmacy", "Pharmacy", "💊"], ["health", "Health", "🩺"],
    ["salon", "Beauty & salon", "💈"], ["services", "Services", "🛠"], ["auto", "Auto", "🚗"], ["education", "Education", "🎓"],
    ["hotel", "Hotels & stay", "🏨"], ["tech", "Phones & tech", "📱"], ["agent", "Net365 agent", "🤝"], ["other", "Other", "📍"],
]
DEFAULTS = {
    "enabled": "1", "auto_approve": "0", "default_radius_km": "5", "max_radius_km": "50", "max_per_user": "3",
    "sponsored_max": "2", "min_results": "3", "boost_price_per_km_day": "200", "label": "Around me",
}
DAYS = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"]
LAGOS = timezone(timedelta(hours=1))
MAX_PHOTO = 260_000   # characters of the stored data URI (the page shrinks pictures to about 60 KB first)


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _clean(s, n):
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(s or "")).strip()
    return s[:n]


def haversine(lat1, lng1, lat2, lng2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(min(1.0, math.sqrt(a)))


def jsafe(x):
    """JSON that is safe inside an HTML <script> block (no raw <, > or & so a name can never close the tag)."""
    return json.dumps(x).replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def slugify(name):
    s = re.sub(r"[^a-z0-9]+", "-", str(name or "").lower().encode("ascii", "ignore").decode()).strip("-")
    return (s[:42].strip("-")) or "business"


def intl_phone(raw):
    d = re.sub(r"\D", "", str(raw or ""))
    if not d:
        return ""
    if d.startswith("234") and len(d) >= 12:
        return d[:13]
    if d.startswith("0") and len(d) == 11:
        return "234" + d[1:]
    if len(d) == 10 and d[0] in "789":
        return "234" + d
    return d[:15]


def local_phone(intl):
    return ("0" + intl[3:]) if intl.startswith("234") and len(intl) == 13 else intl


def is_open_now(row, now=None):
    """None when the business gave no hours. Uses Nigerian time (UTC+1)."""
    if row["always_open"]:
        return True
    ot, ct, days = (row["open_time"] or ""), (row["close_time"] or ""), (row["days"] or "")
    if not ot or not ct:
        return None
    now = now or datetime.now(LAGOS)
    try:
        oh, om = [int(x) for x in ot.split(":")[:2]]
        ch, cm = [int(x) for x in ct.split(":")[:2]]
    except Exception:
        return None
    t = now.hour * 60 + now.minute
    o, c = oh * 60 + om, ch * 60 + cm
    today = DAYS[now.weekday()]
    yest = DAYS[(now.weekday() - 1) % 7]
    ds = [d for d in days.split(",") if d] or DAYS
    if o <= c:
        return today in ds and o <= t < c
    return (today in ds and t >= o) or (yest in ds and t < c)   # closes after midnight


def init_places(app, db, admin_required, login_required, notify=None, rate_limit=None):
    """notify(user_id, title, message) -> optional in-app notification to the business owner."""

    def conn():
        c = db.get_db_connection()
        try:
            c.execute("PRAGMA busy_timeout=8000")
        except Exception:
            pass
        return c

    def _setup():
        c = conn()
        try:
            c.executescript("""
            CREATE TABLE IF NOT EXISTS places (
                id INTEGER PRIMARY KEY AUTOINCREMENT, owner_id TEXT, name TEXT, category TEXT, description TEXT,
                phone TEXT, whatsapp TEXT, address TEXT, city TEXT, state TEXT, lat REAL, lng REAL,
                days TEXT, open_time TEXT, close_time TEXT, always_open INTEGER DEFAULT 0,
                offer_title TEXT, offer_text TEXT, offer_until TEXT, photo TEXT,
                accepts_net365 INTEGER DEFAULT 0, is_dealer INTEGER DEFAULT 0, verified INTEGER DEFAULT 0,
                status TEXT DEFAULT 'pending', note TEXT, demo INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT
            );
            CREATE INDEX IF NOT EXISTS ix_places_geo ON places(status, lat, lng);
            CREATE INDEX IF NOT EXISTS ix_places_owner ON places(owner_id);
            CREATE TABLE IF NOT EXISTS place_boosts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, place_id INTEGER, radius_km REAL, starts_at TEXT, ends_at TEXT,
                price REAL DEFAULT 0, status TEXT DEFAULT 'active', note TEXT, impressions INTEGER DEFAULT 0,
                clicks INTEGER DEFAULT 0, created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS place_boost_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT, place_id INTEGER, owner_id TEXT, radius_km REAL, days INTEGER,
                message TEXT, status TEXT DEFAULT 'open', created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS place_reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT, place_id INTEGER, reporter TEXT, reason TEXT, detail TEXT,
                status TEXT DEFAULT 'open', created_at TEXT
            );
            CREATE TABLE IF NOT EXISTS place_stats (
                place_id INTEGER, day TEXT, kind TEXT, n INTEGER DEFAULT 0, PRIMARY KEY (place_id, day, kind)
            );
            CREATE TABLE IF NOT EXISTS place_settings (k TEXT PRIMARY KEY, v TEXT);
            """)
            try:
                c.execute("ALTER TABLE places ADD COLUMN slug TEXT")
            except Exception:
                pass          # column already there
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_places_slug ON places(slug)")
            for r in c.execute("SELECT id, name FROM places WHERE slug IS NULL OR slug=''").fetchall():
                _give_slug(c, r["id"], r["name"])
            c.commit()
        finally:
            c.close()

    def _give_slug(c, pid, name):
        base = slugify(name)
        slug = base
        if c.execute("SELECT 1 FROM places WHERE slug=? AND id!=?", (slug, pid)).fetchone():
            slug = f"{base}-{pid}"
        c.execute("UPDATE places SET slug=? WHERE id=?", (slug, pid))
        return slug

    try:
        _setup()
    except Exception:
        logger.exception("places: schema setup failed")
        return

    # ---------------- small helpers ----------------
    def setting(k, c=None):
        own = c is None
        c = c or conn()
        try:
            r = c.execute("SELECT v FROM place_settings WHERE k=?", (k,)).fetchone()
            return str(r[0]) if r and r[0] is not None else DEFAULTS.get(k, "")
        finally:
            if own:
                c.close()

    def fset(k, default=0.0, c=None):
        try:
            return float(setting(k, c))
        except (TypeError, ValueError):
            return float(default)

    def categories(c=None):
        raw = setting("categories", c)
        if raw:
            try:
                v = json.loads(raw)
                if isinstance(v, list) and v:
                    return v
            except Exception:
                pass
        return DEFAULT_CATEGORIES

    def cat_ids(c=None):
        return {x[0] for x in categories(c)}

    def row_dict(r):
        return {k: r[k] for k in r.keys()}

    _hits = {}
    _hit_lock = threading.Lock()

    def throttle(bucket, limit, per):
        ip = (request.headers.get("X-Forwarded-For", request.remote_addr or "") or "").split(",")[0].strip()
        key, now = (bucket, ip), time.time()
        with _hit_lock:
            q = [t for t in _hits.get(key, []) if now - t < per]
            if len(q) >= limit:
                _hits[key] = q
                return False
            q.append(now)
            _hits[key] = q
            if len(_hits) > 5000:
                for k in list(_hits)[:1000]:
                    _hits.pop(k, None)
        return True

    def bump(c, pid, kind, n=1):
        day = datetime.now(LAGOS).strftime("%Y-%m-%d")
        c.execute("INSERT INTO place_stats(place_id, day, kind, n) VALUES (?,?,?,?) "
                  "ON CONFLICT(place_id, day, kind) DO UPDATE SET n = n + excluded.n", (pid, day, kind, n))

    def base_url():
        for k in ("BUSINESS_BASE_URL", "INVITE_BASE_URL", "FRONTEND_URL"):
            v = (os.getenv(k) or "").strip().rstrip("/")
            if v:
                return v
        return request.host_url.rstrip("/")

    def offer_live(r):
        if not (r["offer_title"] or r["offer_text"]):
            return False
        u = (r["offer_until"] or "").strip()
        if not u:
            return True
        try:
            return datetime.strptime(u[:10], "%Y-%m-%d").date() >= datetime.now(LAGOS).date()
        except Exception:
            return True

    def public(r, dist=None, sponsored=False, detail=False):
        o = {
            "id": r["id"], "name": r["name"], "slug": r["slug"], "url": (f"{base_url()}/business/{r['slug']}" if r["slug"] else ""), "category": r["category"], "lat": r["lat"], "lng": r["lng"],
            "distance_km": None if dist is None else round(dist, 2), "sponsored": bool(sponsored),
            "verified": bool(r["verified"]), "dealer": bool(r["is_dealer"]), "accepts_net365": bool(r["accepts_net365"]),
            "open_now": is_open_now(r), "city": r["city"], "address": r["address"],
            "has_photo": bool(r["photo"]), "phone": local_phone(r["phone"] or ""), "whatsapp": r["whatsapp"] or "",
            "offer": ({"title": r["offer_title"], "text": r["offer_text"], "until": r["offer_until"]} if offer_live(r) else None),
        }
        if detail:
            o.update({"description": r["description"], "phone": local_phone(r["phone"] or ""), "whatsapp": r["whatsapp"] or "",
                      "state": r["state"], "days": r["days"], "open_time": r["open_time"], "close_time": r["close_time"],
                      "always_open": bool(r["always_open"])})
        return o

    def mine(r):
        o = public(r, detail=True)
        o.update({"status": r["status"], "note": r["note"], "phone_raw": r["phone"], "offer_until": r["offer_until"]})
        return o

    def _uid():
        return str(g.current_user_id)

    def _json():
        return request.get_json(silent=True) or {}

    def _is_approved_dealer(c, uid):
        try:
            r = c.execute("SELECT status FROM dealers WHERE user_id=?", (uid,)).fetchone()
            return bool(r and r[0] == "approved")
        except Exception:
            return False

    # ---------------- public API ----------------
    @app.get("/api/places/config")
    def places_config():
        c = conn()
        try:
            return jsonify(success=True, enabled=setting("enabled", c) == "1", categories=categories(c),
                           default_radius_km=fset("default_radius_km", 5, c), max_radius_km=fset("max_radius_km", 50, c),
                           auto_approve=setting("auto_approve", c) == "1", label=setting("label", c) or "Around me")
        finally:
            c.close()

    def _query(c, lat, lng, radius, f):
        dlat = radius / 111.0
        dlng = radius / max(0.01, 111.0 * math.cos(math.radians(lat)))
        sql = ("SELECT * FROM places WHERE status='approved' AND lat BETWEEN ? AND ? AND lng BETWEEN ? AND ?")
        args = [lat - dlat, lat + dlat, lng - dlng, lng + dlng]
        if f.get("category"):
            sql += " AND category=?"
            args.append(f["category"])
        if f.get("net365"):
            sql += " AND accepts_net365=1"
        if f.get("dealer"):
            sql += " AND is_dealer=1"
        out = []
        for r in c.execute(sql, args).fetchall():
            d = haversine(lat, lng, r["lat"], r["lng"])
            if d > radius:
                continue
            if f.get("q"):
                hay = " ".join([r["name"] or "", r["description"] or "", r["offer_title"] or "", r["address"] or ""]).lower()
                if f["q"] not in hay:
                    continue
            if f.get("open_now") and is_open_now(r) is not True:
                continue
            if f.get("offers") and not offer_live(r):
                continue
            out.append((d, r))
        return out

    @app.get("/api/places/nearby")
    def places_nearby():
        if not throttle("nearby", 60, 60):
            return jsonify(success=False, error="Too many requests. Please wait a moment."), 429
        try:
            lat, lng = float(request.args.get("lat", "")), float(request.args.get("lng", ""))
        except ValueError:
            return jsonify(success=False, error="Location is needed to look around you."), 400
        if not (-90 <= lat <= 90 and -180 <= lng <= 180):
            return jsonify(success=False, error="That location is not valid."), 400
        c = conn()
        try:
            if setting("enabled", c) != "1":
                return jsonify(success=True, enabled=False, items=[], sponsored=[], total=0)
            mx = fset("max_radius_km", 50, c)
            try:
                radius = float(request.args.get("radius_km") or fset("default_radius_km", 5, c))
            except ValueError:
                radius = fset("default_radius_km", 5, c)
            radius = max(0.3, min(radius, mx))
            cat = _clean(request.args.get("category"), 30)
            f = {"category": cat if cat in cat_ids(c) else "", "q": _clean(request.args.get("q"), 40).lower(),
                 "open_now": request.args.get("open_now") == "1", "offers": request.args.get("offers") == "1",
                 "net365": request.args.get("net365") == "1", "dealer": request.args.get("dealer") == "1"}
            minr = int(fset("min_results", 3, c))
            used, widened = radius, False
            res = _query(c, lat, lng, used, f)
            while len(res) < minr and used < mx:      # nothing close by: widen, and say so
                used = min(mx, used * 2 if used >= 1 else 2)
                res = _query(c, lat, lng, used, f)
                widened = True
                if used >= mx:
                    break
            sort = request.args.get("sort", "distance")
            if sort == "open":
                res.sort(key=lambda x: (0 if is_open_now(x[1]) else 1, x[0]))
            elif sort == "offers":
                res.sort(key=lambda x: (0 if offer_live(x[1]) else 1, x[0]))
            else:
                res.sort(key=lambda x: x[0])
            # sponsored: active boosts whose radius covers this customer, least-shown first
            now = _now()
            ids = {r["id"]: d for d, r in res}
            spons = []
            try:
                bq = c.execute("SELECT b.id AS bid, b.radius_km, b.impressions, p.* FROM place_boosts b JOIN places p ON p.id=b.place_id "
                               "WHERE b.status='active' AND b.starts_at<=? AND b.ends_at>=? AND p.status='approved'", (now, now)).fetchall()
                cand = []
                for r in bq:
                    d = haversine(lat, lng, r["lat"], r["lng"])
                    if d <= min(float(r["radius_km"] or 0), mx) and (not f["category"] or r["category"] == f["category"]) \
                            and (not f["q"] or f["q"] in (r["name"] or "").lower()):
                        cand.append((r["impressions"] or 0, random.random(), d, r))
                cand.sort(key=lambda x: (x[0], x[1]))
                seen = set()
                for imp, _, d, r in cand:
                    if r["id"] in seen or len(spons) >= int(fset("sponsored_max", 2, c)):
                        continue
                    seen.add(r["id"])
                    spons.append((d, r))
                    c.execute("UPDATE place_boosts SET impressions=impressions+1 WHERE id=?", (r["bid"],))
                    bump(c, r["id"], "sponsored_view")
                c.commit()
            except Exception:
                logger.debug("places: boosts skipped", exc_info=True)
            sp_ids = {r["id"] for _, r in spons}
            try:
                limit = max(1, min(int(request.args.get("limit", 40)), 80))
                offset = max(0, int(request.args.get("offset", 0)))
            except ValueError:
                limit, offset = 40, 0
            rest = [(d, r) for d, r in res if r["id"] not in sp_ids]
            for d, r in rest[offset:offset + limit]:
                bump(c, r["id"], "listed")
            c.commit()
            return jsonify(success=True, enabled=True, radius_km=round(used, 1), asked_km=round(radius, 1), widened=widened,
                           total=len(rest), sponsored=[public(r, d, True) for d, r in spons],
                           items=[public(r, d) for d, r in rest[offset:offset + limit]], categories=categories(c))
        finally:
            c.close()

    def _get_place(c, pid, owner=None):
        r = c.execute("SELECT * FROM places WHERE id=?", (pid,)).fetchone()
        if not r:
            return None
        if owner is not None and str(r["owner_id"]) != owner:
            return None
        return r

    @app.get("/api/places/<int:pid>")
    def places_detail(pid):
        c = conn()
        try:
            r = _get_place(c, pid)
            if not r or r["status"] != "approved":
                return jsonify(success=False, error="That business is not available."), 404
            bump(c, pid, "view")
            c.commit()
            try:
                lat, lng = float(request.args.get("lat")), float(request.args.get("lng"))
                d = haversine(lat, lng, r["lat"], r["lng"])
            except (TypeError, ValueError):
                d = None
            return jsonify(success=True, place=public(r, d, detail=True))
        finally:
            c.close()

    @app.get("/api/places/<int:pid>/photo")
    def places_photo(pid):
        c = conn()
        try:
            r = c.execute("SELECT photo, status FROM places WHERE id=?", (pid,)).fetchone()
        finally:
            c.close()
        if not r or not r["photo"] or r["status"] != "approved":
            return Response(status=404)
        m = re.match(r"^data:(image/(?:jpeg|png|webp));base64,(.+)$", r["photo"], re.S)
        if not m:
            return Response(status=404)
        try:
            raw = base64.b64decode(m.group(2))
        except Exception:
            return Response(status=404)
        return Response(raw, mimetype=m.group(1), headers={"Cache-Control": "public, max-age=3600"})

    @app.post("/api/places/<int:pid>/event")
    def places_event(pid):
        if not throttle("event", 200, 60):
            return jsonify(success=False), 429
        kind = _clean((_json()).get("kind"), 20)
        if kind not in ("call", "whatsapp", "directions", "share", "offer"):
            return jsonify(success=False, error="Unknown event"), 400
        c = conn()
        try:
            if not _get_place(c, pid):
                return jsonify(success=False), 404
            bump(c, pid, kind)
            if (_json()).get("sponsored"):
                c.execute("UPDATE place_boosts SET clicks=clicks+1 WHERE place_id=? AND status='active'", (pid,))
            c.commit()
            return jsonify(success=True)
        finally:
            c.close()

    @app.post("/api/places/<int:pid>/report")
    def places_report(pid):
        if not throttle("report", 6, 3600):
            return jsonify(success=False, error="You have sent several reports already. Thank you; we are looking at them."), 429
        d = _json()
        reason = _clean(d.get("reason"), 40) or "other"
        c = conn()
        try:
            if not _get_place(c, pid):
                return jsonify(success=False, error="Business not found"), 404
            who = ""
            try:
                who = str(g.current_user_id)
            except Exception:
                pass
            c.execute("INSERT INTO place_reports(place_id, reporter, reason, detail, created_at) VALUES (?,?,?,?,?)",
                      (pid, who, reason, _clean(d.get("detail"), 400), _now()))
            c.commit()
            return jsonify(success=True, message="Thank you. We will review this listing.")
        finally:
            c.close()

    # ---------------- business owner API ----------------
    def _validate(d, c, existing=None):
        out, err = {}, None

        def has(k):
            return k in d

        name = _clean(d.get("name"), 80) if has("name") else (existing["name"] if existing else "")
        if len(name) < 2:
            return None, "Please enter the business name."
        out["name"] = name
        cat = _clean(d.get("category"), 30) if has("category") else (existing["category"] if existing else "")
        if cat not in cat_ids(c):
            return None, "Please choose a category."
        out["category"] = cat
        try:
            lat = float(d["lat"]) if has("lat") else float(existing["lat"])
            lng = float(d["lng"]) if has("lng") else float(existing["lng"])
        except (KeyError, TypeError, ValueError):
            return None, "Please set your business location on the map."
        if not (-90 <= lat <= 90 and -180 <= lng <= 180) or (lat == 0 and lng == 0):
            return None, "That location is not valid."
        out["lat"], out["lng"] = round(lat, 6), round(lng, 6)
        for k, n in (("description", 600), ("address", 200), ("city", 60), ("state", 40), ("offer_title", 80), ("offer_text", 240)):
            if has(k):
                out[k] = _clean(d.get(k), n)
        if has("phone"):
            out["phone"] = intl_phone(d.get("phone"))
            if d.get("phone") and len(out["phone"]) < 10:
                return None, "That phone number does not look right."
        if has("whatsapp"):
            out["whatsapp"] = intl_phone(d.get("whatsapp"))
        if has("offer_until"):
            u = _clean(d.get("offer_until"), 10)
            if u and not re.match(r"^\d{4}-\d{2}-\d{2}$", u):
                return None, "The offer end date is not valid."
            out["offer_until"] = u
        if has("days"):
            ds = [x for x in str(d.get("days") or "").lower().split(",") if x in DAYS]
            out["days"] = ",".join(ds)
        for k in ("open_time", "close_time"):
            if has(k):
                v = _clean(d.get(k), 5)
                if v and not re.match(r"^\d{1,2}:\d{2}$", v):
                    return None, "Opening hours must look like 08:00."
                out[k] = v
        for k in ("always_open", "accepts_net365"):
            if has(k):
                out[k] = 1 if d.get(k) else 0
        if has("photo"):
            p = str(d.get("photo") or "")
            if p and (len(p) > MAX_PHOTO or not re.match(r"^data:image/(jpeg|png|webp);base64,[A-Za-z0-9+/=\s]+$", p)):
                return None, "That picture is too large or not supported. Use a JPG or PNG under 200 KB."
            out["photo"] = p
        return out, err

    @app.get("/api/places/mine")
    @login_required
    def places_mine():
        c = conn()
        try:
            rows = c.execute("SELECT * FROM places WHERE owner_id=? AND status!='deleted' ORDER BY id DESC", (_uid(),)).fetchall()
            return jsonify(success=True, places=[mine(r) for r in rows], dealer=_is_approved_dealer(c, _uid()),
                           auto_approve=setting("auto_approve", c) == "1", categories=categories(c))
        finally:
            c.close()

    @app.post("/api/places")
    @login_required
    def places_create():
        d = _json()
        c = conn()
        try:
            if setting("enabled", c) != "1":
                return jsonify(success=False, error="Business listings are not open right now."), 403
            n = c.execute("SELECT COUNT(*) FROM places WHERE owner_id=? AND status NOT IN ('deleted','rejected')", (_uid(),)).fetchone()[0]
            if n >= int(fset("max_per_user", 3, c)):
                return jsonify(success=False, error="You have reached the number of businesses one account can list."), 400
            out, err = _validate(d, c)
            if err:
                return jsonify(success=False, error=err), 400
            status = "approved" if setting("auto_approve", c) == "1" else "pending"
            dealer = 1 if d.get("is_dealer") and _is_approved_dealer(c, _uid()) else 0
            keys = ["owner_id", "status", "is_dealer", "created_at", "updated_at"] + list(out.keys())
            vals = [_uid(), status, dealer, _now(), _now()] + list(out.values())
            cur = c.execute(f"INSERT INTO places ({','.join(keys)}) VALUES ({','.join('?' * len(keys))})", vals)
            _give_slug(c, cur.lastrowid, out["name"])
            c.commit()
            return jsonify(success=True, id=cur.lastrowid, status=status,
                           message="Your business is live." if status == "approved" else "Thank you. Your business will appear as soon as we have checked it.")
        finally:
            c.close()

    @app.route("/api/places/<int:pid>", methods=["PATCH"])
    @login_required
    def places_update(pid):
        d = _json()
        c = conn()
        try:
            r = _get_place(c, pid, _uid())
            if not r or r["status"] == "deleted":
                return jsonify(success=False, error="Business not found"), 404
            out, err = _validate(d, c, r)
            if err:
                return jsonify(success=False, error=err), 400
            status = r["status"]
            review_fields = ("name", "description", "photo", "offer_title", "offer_text", "address")
            if setting("auto_approve", c) != "1" and status == "approved" and any(k in out and (out[k] or "") != (r[k] or "") for k in review_fields):
                status = "pending"           # changed words or picture: check again before it is shown
            if status == "rejected":
                status = "pending"
            dealer = r["is_dealer"]
            if "is_dealer" in d:
                dealer = 1 if d.get("is_dealer") and _is_approved_dealer(c, _uid()) else 0
            sets = ", ".join(f"{k}=?" for k in out) + (", " if out else "") + "status=?, is_dealer=?, updated_at=?"
            c.execute(f"UPDATE places SET {sets} WHERE id=?", list(out.values()) + [status, dealer, _now(), pid])
            c.commit()
            return jsonify(success=True, status=status,
                           message="Saved." if status == r["status"] else "Saved. It will show again once we have checked the changes.")
        finally:
            c.close()

    @app.route("/api/places/<int:pid>", methods=["DELETE"])
    @login_required
    def places_delete(pid):
        c = conn()
        try:
            r = _get_place(c, pid, _uid())
            if not r:
                return jsonify(success=False, error="Business not found"), 404
            c.execute("UPDATE places SET status='deleted', updated_at=? WHERE id=?", (_now(), pid))
            c.execute("UPDATE place_boosts SET status='ended' WHERE place_id=? AND status='active'", (pid,))
            c.commit()
            return jsonify(success=True)
        finally:
            c.close()

    @app.get("/api/places/<int:pid>/stats")
    @login_required
    def places_stats(pid):
        c = conn()
        try:
            if not _get_place(c, pid, _uid()):
                return jsonify(success=False, error="Business not found"), 404
            rows = c.execute("SELECT kind, SUM(n) FROM place_stats WHERE place_id=? AND day >= date('now','-30 day') GROUP BY kind", (pid,)).fetchall()
            return jsonify(success=True, days=30, stats={r[0]: r[1] for r in rows})
        finally:
            c.close()

    @app.post("/api/places/<int:pid>/boost-request")
    @login_required
    def places_boost_request(pid):
        d = _json()
        c = conn()
        try:
            r = _get_place(c, pid, _uid())
            if not r or r["status"] != "approved":
                return jsonify(success=False, error="Only live businesses can be boosted."), 400
            km = max(1.0, min(float(d.get("radius_km") or 5), fset("max_radius_km", 50, c)))
            days = max(1, min(int(d.get("days") or 7), 90))
            c.execute("INSERT INTO place_boost_requests(place_id, owner_id, radius_km, days, message, created_at) VALUES (?,?,?,?,?,?)",
                      (pid, _uid(), km, days, _clean(d.get("message"), 300), _now()))
            c.commit()
            est = round(km * days * fset("boost_price_per_km_day", 200, c))
            return jsonify(success=True, estimate_ngn=est, message="Thank you. We will contact you to confirm the price and start your boost.")
        finally:
            c.close()

    # ---------------- admin API ----------------
    @app.get("/api/admin/places")
    @admin_required
    def adm_places():
        status = _clean(request.args.get("status"), 20)
        q = _clean(request.args.get("q"), 60).lower()
        c = conn()
        try:
            sql, args = "SELECT * FROM places WHERE status!='deleted'", []
            if status:
                sql += " AND status=?"
                args.append(status)
            if q:
                sql += " AND (LOWER(name) LIKE ? OR LOWER(city) LIKE ? OR phone LIKE ?)"
                args += [f"%{q}%"] * 3
            rows = c.execute(sql + " ORDER BY CASE status WHEN 'pending' THEN 0 ELSE 1 END, id DESC LIMIT 300", args).fetchall()
            counts = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM places WHERE status!='deleted' GROUP BY status").fetchall()}
            stats = {r[0]: r[1] for r in c.execute("SELECT place_id, SUM(n) FROM place_stats WHERE kind IN ('call','whatsapp','directions') AND day >= date('now','-30 day') GROUP BY place_id").fetchall()}
            out = []
            for r in rows:
                o = mine(r)
                o.update({"owner_id": r["owner_id"], "demo": bool(r["demo"]), "taps_30d": stats.get(r["id"], 0), "created_at": r["created_at"]})
                out.append(o)
            return jsonify(success=True, counts=counts, places=out, open_reports=c.execute("SELECT COUNT(*) FROM place_reports WHERE status='open'").fetchone()[0],
                           boost_requests=c.execute("SELECT COUNT(*) FROM place_boost_requests WHERE status='open'").fetchone()[0])
        finally:
            c.close()

    @app.post("/api/admin/places/<int:pid>/action")
    @admin_required
    def adm_place_action(pid):
        d = _json()
        act = _clean(d.get("action"), 20)
        note = _clean(d.get("note"), 200)
        c = conn()
        try:
            r = _get_place(c, pid)
            if not r:
                return jsonify(success=False, error="Not found"), 404
            msg = None
            if act == "approve":
                c.execute("UPDATE places SET status='approved', note=NULL, updated_at=? WHERE id=?", (_now(), pid))
                msg = ("Your business is live", f"{r['name']} now shows in Around me.")
            elif act == "reject":
                c.execute("UPDATE places SET status='rejected', note=?, updated_at=? WHERE id=?", (note or "Does not meet our listing rules", _now(), pid))
                c.execute("UPDATE place_boosts SET status='ended' WHERE place_id=? AND status='active'", (pid,))
                msg = ("Business not approved", f"{r['name']}: {note or 'it does not meet our listing rules'}.")
            elif act == "suspend":
                c.execute("UPDATE places SET status='suspended', note=?, updated_at=? WHERE id=?", (note, _now(), pid))
                c.execute("UPDATE place_boosts SET status='ended' WHERE place_id=? AND status='active'", (pid,))
                msg = ("Business hidden", f"{r['name']} is hidden for now. {note}".strip())
            elif act == "verify":
                c.execute("UPDATE places SET verified=1, updated_at=? WHERE id=?", (_now(), pid))
            elif act == "unverify":
                c.execute("UPDATE places SET verified=0, updated_at=? WHERE id=?", (_now(), pid))
            elif act == "delete":
                c.execute("UPDATE places SET status='deleted', updated_at=? WHERE id=?", (_now(), pid))
                c.execute("UPDATE place_boosts SET status='ended' WHERE place_id=? AND status='active'", (pid,))
            else:
                return jsonify(success=False, error="Unknown action"), 400
            c.commit()
            if msg and notify and r["owner_id"] and not r["demo"]:
                try:
                    notify(r["owner_id"], msg[0], msg[1])
                except Exception:
                    pass
            return jsonify(success=True)
        finally:
            c.close()

    @app.get("/api/admin/places/settings")
    @admin_required
    def adm_settings_get():
        c = conn()
        try:
            return jsonify(success=True, settings={k: setting(k, c) for k in DEFAULTS}, categories=categories(c))
        finally:
            c.close()

    @app.post("/api/admin/places/settings")
    @admin_required
    def adm_settings_set():
        d = _json()
        c = conn()
        try:
            for k in DEFAULTS:
                if k in d:
                    v = str(d[k]).strip()
                    if k == "label":
                        v = _clean(d[k], 20) or "Around me"
                    elif k in ("enabled", "auto_approve"):
                        v = "1" if d[k] in (True, 1, "1", "true", "on", "yes") else "0"
                    else:
                        try:
                            float(v)
                        except ValueError:
                            return jsonify(success=False, error=f"{k} must be a number"), 400
                    c.execute("INSERT INTO place_settings(k, v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, v))
            if isinstance(d.get("categories"), list) and d["categories"]:
                cats = []
                for x in d["categories"][:24]:
                    if isinstance(x, (list, tuple)) and len(x) >= 2 and re.match(r"^[a-z0-9_]{2,20}$", str(x[0])):
                        cats.append([str(x[0]), _clean(x[1], 30), _clean(x[2] if len(x) > 2 else "📍", 4)])
                if cats:
                    c.execute("INSERT INTO place_settings(k, v) VALUES ('categories', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (json.dumps(cats),))
            c.commit()
            return jsonify(success=True)
        finally:
            c.close()

    @app.get("/api/admin/places/reports")
    @admin_required
    def adm_reports():
        c = conn()
        try:
            rows = c.execute("SELECT r.*, p.name AS place_name, p.status AS place_status FROM place_reports r LEFT JOIN places p ON p.id=r.place_id "
                             "ORDER BY CASE r.status WHEN 'open' THEN 0 ELSE 1 END, r.id DESC LIMIT 200").fetchall()
            reqs = c.execute("SELECT q.*, p.name AS place_name FROM place_boost_requests q LEFT JOIN places p ON p.id=q.place_id "
                             "WHERE q.status='open' ORDER BY q.id DESC LIMIT 100").fetchall()
            return jsonify(success=True, reports=[row_dict(r) for r in rows], boost_requests=[row_dict(r) for r in reqs])
        finally:
            c.close()

    @app.post("/api/admin/places/reports/<int:rid>/resolve")
    @admin_required
    def adm_report_resolve(rid):
        c = conn()
        try:
            c.execute("UPDATE place_reports SET status='resolved' WHERE id=?", (rid,))
            c.commit()
            return jsonify(success=True)
        finally:
            c.close()

    @app.get("/api/admin/places/boosts")
    @admin_required
    def adm_boosts():
        c = conn()
        try:
            rows = c.execute("SELECT b.*, p.name AS place_name FROM place_boosts b LEFT JOIN places p ON p.id=b.place_id ORDER BY b.id DESC LIMIT 200").fetchall()
            return jsonify(success=True, boosts=[row_dict(r) for r in rows], now=_now())
        finally:
            c.close()

    @app.post("/api/admin/places/boosts")
    @admin_required
    def adm_boost_create():
        d = _json()
        c = conn()
        try:
            pid = int(d.get("place_id") or 0)
            r = _get_place(c, pid)
            if not r or r["status"] != "approved":
                return jsonify(success=False, error="Only approved businesses can be boosted."), 400
            km = max(0.5, min(float(d.get("radius_km") or 5), fset("max_radius_km", 50, c)))
            days = max(1, min(int(d.get("days") or 7), 365))
            start = datetime.now(timezone.utc)
            c.execute("INSERT INTO place_boosts(place_id, radius_km, starts_at, ends_at, price, note, created_at) VALUES (?,?,?,?,?,?,?)",
                      (pid, km, start.strftime("%Y-%m-%d %H:%M:%S"), (start + timedelta(days=days)).strftime("%Y-%m-%d %H:%M:%S"),
                       float(d.get("price") or 0), _clean(d.get("note"), 200), _now()))
            if d.get("request_id"):
                c.execute("UPDATE place_boost_requests SET status='done' WHERE id=?", (int(d["request_id"]),))
            c.commit()
            return jsonify(success=True)
        except (TypeError, ValueError):
            return jsonify(success=False, error="Check the numbers you entered."), 400
        finally:
            c.close()

    @app.post("/api/admin/places/boosts/<int:bid>/end")
    @admin_required
    def adm_boost_end(bid):
        c = conn()
        try:
            c.execute("UPDATE place_boosts SET status='ended' WHERE id=?", (bid,))
            c.commit()
            return jsonify(success=True)
        finally:
            c.close()

    SAMPLES = [
        ("Mama Put Kitchen", "food", "Home-style rice, stew and pepper soup.", "Open daily", 1, 0, 0, "10% off lunch today", "08:00", "21:00"),
        ("GreenLeaf Pharmacy", "pharmacy", "Prescription and over-the-counter medicines. Free blood-pressure checks.", "", 1, 0, 0, "", "07:30", "22:00"),
        ("Tola Data Hub", "agent", "Airtime, data, electricity tokens and cable TV. Pay with Net365.", "", 1, 1, 1, "", "08:00", "20:00"),
        ("Sharp Cuts Barbing Salon", "salon", "Haircuts, beards and kids' cuts. Walk-ins welcome.", "", 0, 0, 0, "Kids cut ₦1,000", "09:00", "19:00"),
        ("Ada's Fashion Corner", "shops", "Ankara, lace and ready-to-wear.", "", 0, 0, 0, "", "09:00", "18:00"),
        ("QuickFix Phone Repair", "tech", "Screens, batteries and unlocking while you wait.", "", 1, 0, 1, "", "09:00", "19:00"),
        ("Bright Minds Lessons", "education", "JAMB and WAEC lessons, evening classes.", "", 0, 0, 0, "", "15:00", "20:00"),
        ("Emeka Auto Care", "auto", "Mechanic, tyres and battery. Mobile service available.", "", 0, 0, 0, "", "08:00", "18:00"),
        ("Lakeside Guest House", "hotel", "Clean rooms, power and Wi-Fi.", "", 1, 0, 0, "", "00:00", "23:59"),
        ("Joy Bakery", "food", "Fresh bread, cakes and small chops.", "", 0, 0, 0, "Free delivery over ₦5,000", "07:00", "18:00"),
        ("City Care Clinic", "health", "General consultation and lab tests.", "", 1, 0, 0, "", "08:00", "17:00"),
        ("Chuks Mini Mart", "shops", "Groceries, drinks and gas refill.", "", 0, 0, 1, "", "07:00", "22:00"),
    ]

    @app.post("/api/admin/places/demo")
    @admin_required
    def adm_demo():
        d = _json()
        c = conn()
        try:
            if d.get("action") == "remove":
                ids = [r[0] for r in c.execute("SELECT id FROM places WHERE demo=1").fetchall()]
                for i in ids:
                    c.execute("DELETE FROM place_boosts WHERE place_id=?", (i,))
                    c.execute("DELETE FROM place_stats WHERE place_id=?", (i,))
                c.execute("DELETE FROM places WHERE demo=1")
                c.commit()
                return jsonify(success=True, removed=len(ids))
            try:
                lat, lng = float(d.get("lat")), float(d.get("lng"))
            except (TypeError, ValueError):
                return jsonify(success=False, error="Give a latitude and longitude to place the sample businesses around."), 400
            rnd = random.Random(7)
            n = 0
            for i, (name, cat, desc, _x, ver, dealer, net, offer, ot, ct) in enumerate(SAMPLES):
                ang, dist = rnd.uniform(0, 2 * math.pi), rnd.uniform(0.2, 4.0)
                la = lat + (dist * math.cos(ang)) / 111.0
                ln = lng + (dist * math.sin(ang)) / (111.0 * max(0.01, math.cos(math.radians(lat))))
                cur = c.execute("INSERT INTO places(owner_id, name, category, description, phone, whatsapp, address, city, lat, lng, days, open_time, close_time, "
                                "always_open, offer_title, offer_text, accepts_net365, is_dealer, verified, status, demo, created_at, updated_at) "
                                "VALUES ('demo',?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?, 'approved',1,?,?)",
                                (name, cat, desc, "2348030000%03d" % i, "2348030000%03d" % i, "Sample address", "Sample city", round(la, 6), round(ln, 6),
                                 ",".join(DAYS), ot, ct, 1 if (ot, ct) == ("00:00", "23:59") else 0, offer, offer, net, dealer, ver, _now(), _now()))
                _give_slug(c, cur.lastrowid, name)
                n += 1
                if i == 0:    # one sponsored sample so the label can be checked
                    c.execute("INSERT INTO place_boosts(place_id, radius_km, starts_at, ends_at, price, note, created_at) VALUES (?,?,?,?,?,?,?)",
                              (cur.lastrowid, 10, "2000-01-01 00:00:00", "2099-01-01 00:00:00", 0, "sample", _now()))
            c.commit()
            return jsonify(success=True, added=n)
        finally:
            c.close()


    # ---------------- public business page: /business/<slug> ----------------
    def _owner_ref(c, owner):
        try:
            r = c.execute("SELECT referral_code FROM users WHERE id=?", (owner,)).fetchone()
            return (r[0] or "") if r else ""
        except Exception:
            return ""

    @app.get("/business/<slug>")
    def places_page(slug):
        e = _html.escape
        c = conn()
        try:
            r = c.execute("SELECT * FROM places WHERE slug=?", (_clean(slug, 60).lower(),)).fetchone()
            if not r or r["status"] != "approved":
                body = ("<!doctype html><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'><title>Business not found</title>"
                        "<body style='font:16px system-ui;text-align:center;padding:60px 20px'><h2>This business page is not available</h2>"
                        f"<p><a href='{e(base_url())}/'>Open Net365</a></p>")
                return Response(body, status=404, mimetype="text/html")
            if throttle("page", 120, 60):
                bump(c, r["id"], "page_view")
                c.commit()
            ref = _owner_ref(c, r["owner_id"])
            cats = {x[0]: x for x in categories(c)}
            cat = cats.get(r["category"], [r["category"], r["category"], "📍"])
            app_url = base_url() + "/" + (f"?ref={e(ref)}" if ref else "")
            around = base_url() + "/?around=1" + (f"&ref={e(ref)}" if ref else "")
            url = f"{base_url()}/business/{r['slug']}"
            phone = local_phone(r["phone"] or "")
            wa = re.sub(r"\D", "", r["whatsapp"] or r["phone"] or "")
            hrs = "Open 24 hours" if r["always_open"] else (f"{r['open_time']}–{r['close_time']}" if r["open_time"] and r["close_time"] else "")
            op = is_open_now(r)
            desc = (r["description"] or f"{cat[1]} on Net365").strip()
            img = f"{base_url()}/api/places/{r['id']}/photo" if r["photo"] else ""
            offer = (f"<div class=of>🎁 <b>{e(r['offer_title'] or 'Offer')}</b>" + (f"<br>{e(r['offer_text'])}" if r["offer_text"] and r["offer_text"] != r["offer_title"] else "")
                     + (f"<br><small>Until {e(r['offer_until'])}</small>" if r["offer_until"] else "") + "</div>") if offer_live(r) else ""
            ld = {"@context": "https://schema.org", "@type": "LocalBusiness", "name": r["name"], "description": desc, "url": url,
                  "telephone": phone or None, "image": img or None,
                  "address": {"@type": "PostalAddress", "streetAddress": r["address"] or "", "addressLocality": r["city"] or "", "addressCountry": "NG"},
                  "geo": {"@type": "GeoCoordinates", "latitude": r["lat"], "longitude": r["lng"]}}
            ld = {k: v for k, v in ld.items() if v}
            btn = lambda href, label, cls="": f"<a class='b {cls}' href='{e(href)}' rel='noopener' target='_blank'>{label}</a>"
            html = f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(r['name'])} · Net365</title><meta name="description" content="{e(desc[:155])}">
<meta property="og:title" content="{e(r['name'])} on Net365"><meta property="og:description" content="{e(desc[:155])}"><meta property="og:url" content="{e(url)}"><meta property="og:type" content="website">{f'<meta property="og:image" content="{e(img)}">' if img else ''}
<meta name="twitter:card" content="summary_large_image"><link rel="canonical" href="{e(url)}">
<script type="application/ld+json">{jsafe(ld)}</script>
<style>:root{{--b:#fff;--ink:#0e1a33;--sub:#5f6e86;--line:#e3e9f3;--card:#f6f8fc;--acc:#e8470f;--ok:#12805c}}@media(prefers-color-scheme:dark){{:root{{--b:#0a0f1f;--ink:#f3f6fc;--sub:#9aa7c1;--line:#233052;--card:#121a33;--acc:#ff6b4a;--ok:#34e39a}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--b);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}}.w{{max-width:560px;margin:0 auto;padding:0 16px 40px}}
.top{{display:flex;align-items:center;gap:8px;padding:14px 0;font-weight:800;font-size:20px;position:sticky;top:0;z-index:5;background:var(--b)}}.top b{{color:var(--acc)}}.top a{{color:inherit;text-decoration:none}}.top .sp{{flex:1}}.top .nv{{font-size:13px;font-weight:700;border:1px solid var(--line);border-radius:99px;padding:7px 12px;background:var(--card)}}.top .nv.h{{background:var(--acc);border-color:var(--acc);color:#fff}}.top .lg{{margin-left:4px}}.hero{{height:210px;border-radius:20px;background:var(--card);display:grid;place-items:center;font-size:64px;overflow:hidden;border:1px solid var(--line)}}.hero img{{width:100%;height:100%;object-fit:cover}}
h1{{margin:14px 0 2px;font-size:26px;letter-spacing:-.02em}}.m{{color:var(--sub);font-size:14px}}.tag{{display:inline-block;font-size:12px;font-weight:800;border:1px solid var(--line);border-radius:999px;padding:2px 9px;margin:6px 6px 0 0}}.tag.v{{color:var(--ok);border-color:var(--ok)}}
.of{{margin:14px 0;padding:12px 14px;border:1px dashed var(--acc);border-radius:14px;background:var(--card)}}.row{{display:flex;gap:8px;flex-wrap:wrap;margin:14px 0}}.b{{flex:1;min-width:120px;text-align:center;text-decoration:none;border-radius:14px;padding:13px 12px;font-weight:700;background:var(--card);color:var(--ink);border:1px solid var(--line);cursor:pointer;font:inherit}}.b.p{{background:var(--acc);border-color:var(--acc);color:#fff}}
.cta{{margin-top:26px;padding:18px;border-radius:20px;background:linear-gradient(135deg,#ff6a1a,#e8470f);color:#fff}}.cta h3{{margin:0 0 4px}}.cta p{{margin:0 0 12px;opacity:.95;font-size:14px}}.cta a{{display:inline-block;background:#fff;color:#c2370a;text-decoration:none;font-weight:800;border-radius:12px;padding:10px 14px;margin:0 8px 6px 0}}
.ft{{text-align:center;color:var(--sub);font-size:12px;margin-top:22px}}</style></head><body><div class="w">
<div class="top"><a class="nv" id="nvb" href="{e(base_url())}/?around=1" aria-label="Back">←</a><a class="lg" href="{e(base_url())}/">Net<b>365</b></a><span class="sp"></span><a class="nv" href="{e(base_url())}/?around=1">📍 Around me</a><a class="nv h" href="{e(base_url())}/">⌂ Home</a></div>
<div class="hero">{f'<img alt="" src="{e(img)}">' if img else e(cat[2])}</div>
<h1>{e(r['name'])}</h1><div class="m">{e(cat[2])} {e(cat[1])}{(' · ' + e(r['city'])) if r['city'] else ''}</div>
<div>{'<span class="tag v">✓ Verified</span>' if r['verified'] else ''}{'<span class="tag">🤝 Net365 dealer</span>' if r['is_dealer'] else ''}{'<span class="tag">💳 Pay with Net365</span>' if r['accepts_net365'] else ''}</div>
{f'<p>{e(desc)}</p>' if r['description'] else ''}{offer}
<p class="m">{('<b style="color:var(--ok)">Open now</b> · ' if op is True else ('<b style="color:#c0392b">Closed now</b> · ' if op is False else ''))}{e(hrs)}{('<br>📍 ' + e(', '.join(x for x in [r['address'], r['city']] if x))) if (r['address'] or r['city']) else ''}</p>
<div class="row">{btn('tel:' + phone, '📞 Call', 'p') if phone else ''}{btn('https://wa.me/' + wa, '💬 WhatsApp') if wa else ''}{btn(f"https://www.google.com/maps/dir/?api=1&destination={r['lat']},{r['lng']}", '🧭 Directions')}<button class="b" id="sh">Share</button></div>
<div class="cta"><h3>Airtime, data, electricity and TV in seconds</h3><p>Pay bills and top up any network with Net365. Find more trusted businesses around you.</p><a href="{e(app_url)}">Open Net365</a><a href="{e(around)}">Businesses near me</a></div>
<div class="ft">Business page by Net365 · <a style="color:inherit" href="{e(base_url())}/">net365</a></div></div>
<script>(function(){{var id={int(r['id'])};function ev(k){{try{{fetch('/api/places/'+id+'/event',{{method:'POST',keepalive:true,headers:{{'Content-Type':'application/json'}},body:JSON.stringify({{kind:k}})}})}}catch(e){{}}}}
document.querySelectorAll('a.b').forEach(function(a){{a.addEventListener('click',function(){{var h=a.getAttribute('href')||'';ev(h.indexOf('tel:')===0?'call':h.indexOf('wa.me')>0?'whatsapp':'directions')}})}});
document.getElementById('nvb').onclick=function(x){{try{{if(history.length>1&&document.referrer&&new URL(document.referrer).host===location.host){{x.preventDefault();history.back()}}}}catch(e){{}}}};document.getElementById('sh').onclick=function(){{ev('share');var u=location.href,t={jsafe(r['name'])};if(navigator.share)navigator.share({{title:t,url:u}}).catch(function(){{}});else{{try{{navigator.clipboard.writeText(u);this.textContent='Link copied'}}catch(e){{prompt('Copy this link',u)}}}}}}}})();</script></body></html>"""
            return Response(html, mimetype="text/html", headers={"Cache-Control": "public, max-age=300"})
        finally:
            c.close()

    # ---------------- scripts ----------------
    @app.get("/net365-places.js")
    def places_js():
        return Response(MOBILE_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    @app.get("/admin_places.js")
    def places_admin_js():
        return Response(ADMIN_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    logger.info("Around me (places) module loaded")
    return {"haversine": haversine}


MOBILE_JS = r"""(function () {
  if (window.__n365Places) return; window.__n365Places = 1;
  var CFG = null, S = { lat: null, lng: null, label: '', radius: 5, cat: '', open: false, offers: false, net: false, dealer: false, q: '', sort: 'distance', items: [], spons: [], total: 0, widened: false, used: 5, loading: false, showMap: true, view: 'list', cur: null, mine: null };
  var map = null, markers = [], youMark = null, ring = null, leafletState = 0, leafletQ = [];

  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function j(url, body, method) {
    var o = { credentials: 'include', headers: { 'Content-Type': 'application/json' } };
    if (body !== undefined) { o.method = method || 'POST'; o.body = JSON.stringify(body); } else if (method) o.method = method;
    return fetch(url, o).then(function (r) { return r.json().catch(function () { return { success: false, error: 'Server error' }; }); }).catch(function () { return { success: false, error: 'No connection. Check your network and try again.' }; });
  }
  function toast(m) { try { if (typeof window.toast === 'function') return window.toast(m); } catch (e) { } alert(m); }
  function ls(k, v) { try { if (v === undefined) return localStorage.getItem(k); if (v === null) localStorage.removeItem(k); else localStorage.setItem(k, v); } catch (e) { } return null; }
  function dist(km) { return km == null ? '' : (km < 1 ? Math.max(50, Math.round(km * 10) * 100) + ' m' : (km < 10 ? km.toFixed(1) : Math.round(km)) + ' km'); }
  function ev(id, kind, sp) { try { fetch('/api/places/' + id + '/event', { method: 'POST', credentials: 'include', keepalive: true, headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ kind: kind, sponsored: !!sp }) }); } catch (e) { } }
  function LBL() { return (CFG && CFG.label) || 'Around me'; }
  function catOf(id) { var c = (CFG && CFG.categories || []).filter(function (x) { return x[0] === id; })[0]; return c || [id, id, '📍']; }
  var CITIES = [['Lagos', 6.5244, 3.3792], ['Abuja', 9.0765, 7.3986], ['Port Harcourt', 4.8156, 7.0498], ['Ibadan', 7.3775, 3.9470], ['Kano', 12.0022, 8.5920], ['Benin City', 6.3350, 5.6037], ['Enugu', 6.4584, 7.5464], ['Kaduna', 10.5105, 7.4165], ['Abeokuta', 7.1475, 3.3619], ['Warri', 5.5160, 5.7500], ['Owerri', 5.4836, 7.0333], ['Ilorin', 8.4966, 4.5421], ['Jos', 9.8965, 8.8583], ['Uyo', 5.0377, 7.9128], ['Calabar', 4.9757, 8.3417], ['Asaba', 6.1985, 6.7337], ['Onitsha', 6.1498, 6.7857], ['Aba', 5.1066, 7.3667], ['Akure', 7.2526, 5.1931], ['Abakaliki', 6.3249, 8.1137], ['Yola', 9.2035, 12.4954], ['Maiduguri', 11.8311, 13.1510], ['Sokoto', 13.0059, 5.2476], ['Osogbo', 7.7827, 4.5418]];

  /* ---------- styles ---------- */
  var css = '#n3pl{--b:#fff;--ink:#0e1a33;--sub:#5f6e86;--line:#e3e9f3;--card:#f6f8fc;--acc:#dc2626;--ok:#12805c;--bad:#c0392b;--sp:#fff7e6}body.pg-dark #n3pl,body.dark-mode #n3pl{--b:#0e1426;--ink:#f3f6fc;--sub:#9aa7c1;--line:rgba(140,160,210,.2);--card:#151d36;--acc:#ff6b4a;--ok:#34e39a;--bad:#ff6b61;--sp:#2a2110}'
    + '#n3pl{position:fixed;inset:0;z-index:99991;display:none;background:rgba(5,10,25,.55);align-items:flex-end;justify-content:center}#n3pl.on{display:flex}'
    + '#n3pl .bx{background:var(--b);color:var(--ink);width:100%;max-width:560px;height:94vh;border-radius:22px 22px 0 0;display:flex;flex-direction:column;font:15px/1.4 system-ui,-apple-system,Segoe UI,sans-serif;overflow:hidden;animation:n3plUp .28s ease-out}@keyframes n3plUp{from{transform:translateY(40px);opacity:0}}'
    + '#n3pl .hd{display:flex;align-items:center;gap:10px;padding:14px 16px 8px}#n3pl .hd h3{margin:0;font-size:19px;flex:1;letter-spacing:-.02em}#n3pl .x,#n3pl .bk{border:0;background:var(--card);color:var(--ink);width:36px;height:36px;border-radius:50%;font-size:20px;cursor:pointer}'
    + '#n3pl .bd{flex:1;overflow:auto;padding:0 16px 24px;-webkit-overflow-scrolling:touch}'
    + '#n3pl .loc{display:flex;gap:8px;align-items:center;margin:2px 0 10px;font-size:13px;color:var(--sub)}#n3pl .loc b{color:var(--ink)}#n3pl .loc button{margin-left:auto}'
    + '#n3pl select,#n3pl input,#n3pl textarea{font:inherit;color:var(--ink);background:var(--card);border:1px solid var(--line);border-radius:12px;padding:10px 12px;width:100%;box-sizing:border-box;margin:4px 0}#n3pl textarea{min-height:72px;resize:vertical}#n3pl select.sm{width:auto;padding:6px 10px;margin:0}'
    + '#n3pl .chips{display:flex;gap:7px;overflow-x:auto;padding:2px 0 8px;scrollbar-width:none}#n3pl .chips::-webkit-scrollbar{display:none}'
    + '#n3pl .chip{flex:none;border:1px solid var(--line);background:var(--card);color:var(--ink);border-radius:999px;padding:7px 12px;font:inherit;font-size:13.5px;cursor:pointer;white-space:nowrap}#n3pl .chip.on{background:var(--acc);border-color:var(--acc);color:#fff;font-weight:700}'
    + '#n3pl .btn{border:0;border-radius:12px;background:var(--acc);color:#fff;font:inherit;font-weight:700;padding:12px 14px;cursor:pointer}#n3pl .btn.g{background:var(--card);color:var(--ink);border:1px solid var(--line);font-weight:600}#n3pl .btn.w{width:100%;margin-top:8px}#n3pl .btn.s{padding:8px 11px;font-size:13.5px}#n3pl .btn:disabled{opacity:.55}#n3pl a.btn{text-decoration:none;display:inline-block}'
    + '#n3pl #plMap{height:190px;border-radius:16px;margin:2px 0 12px;border:1px solid var(--line);overflow:hidden;background:var(--card)}#n3pl .leaflet-container{font:inherit}'
    + '#n3pl .cd{display:flex;gap:12px;border:1px solid var(--line);background:var(--card);border-radius:16px;padding:11px;margin:9px 0;cursor:pointer;position:relative}#n3pl .cd.hi{outline:2px solid var(--acc)}#n3pl .cd.sp{background:var(--sp);border-color:#f0b429}'
    + '#n3pl .th{flex:none;width:68px;height:68px;border-radius:14px;background:var(--b);display:grid;place-items:center;font-size:30px;overflow:hidden;border:1px solid var(--line)}#n3pl .th img{width:100%;height:100%;object-fit:cover}'
    + '#n3pl .nm{font-weight:800;font-size:16px;letter-spacing:-.01em;display:flex;gap:6px;align-items:center;flex-wrap:wrap}#n3pl .mt{font-size:13px;color:var(--sub);margin-top:2px}#n3pl .ok{color:var(--ok);font-weight:700}#n3pl .no{color:var(--bad);font-weight:700}'
    + '#n3pl .tag{font-size:11px;font-weight:800;border-radius:999px;padding:2px 8px;background:var(--b);border:1px solid var(--line);color:var(--ink);white-space:nowrap}#n3pl .tag.v{color:var(--ok);border-color:var(--ok)}#n3pl .tag.sp{background:#f0b429;color:#2b1d00;border-color:#f0b429}'
    + '#n3pl .of{margin-top:6px;font-size:13px;background:var(--b);border:1px dashed var(--acc);border-radius:10px;padding:5px 9px}#n3pl .ac{display:flex;gap:7px;margin-top:8px;flex-wrap:wrap}'
    + '#n3pl .em{text-align:center;color:var(--sub);padding:26px 10px}#n3pl .em b{display:block;color:var(--ink);font-size:17px;margin-bottom:4px}#n3pl .note{font-size:12.5px;color:var(--sub);margin:4px 0 8px}'
    + '#n3pl .hero{height:170px;border-radius:16px;background:var(--card);display:grid;place-items:center;font-size:54px;overflow:hidden;margin:4px 0 10px;border:1px solid var(--line)}#n3pl .hero img{width:100%;height:100%;object-fit:cover}'
    + '#n3pl .row{display:flex;gap:8px}#n3pl .row>*{flex:1}#n3pl label.k{display:flex;align-items:center;gap:8px;margin:8px 0;font-size:14px}#n3pl label.k input{width:auto;margin:0}#n3pl h4{margin:14px 0 4px;font-size:14px}'
    + '#n3pl .pin{background:var(--acc);color:#fff;border:2px solid #fff;border-radius:50%;width:30px;height:30px;display:grid;place-items:center;font-size:15px;box-shadow:0 2px 8px rgba(0,0,0,.35)}#n3pl .pin.sp{background:#f0b429}.n3you{width:16px;height:16px;border-radius:50%;background:#2563eb;border:3px solid #fff;box-shadow:0 0 0 6px rgba(37,99,235,.25)}'
    + '#n3pl .st{display:inline-block;border-radius:999px;padding:2px 9px;font-size:12px;font-weight:800;background:var(--b);border:1px solid var(--line)}'
    + 'body:has(#n3pl.on) #n3AskFab,body:has(#n3pl.on) #n365s-b{display:none!important}'
    + '.orb.o-near{--c1:#fbbf24;--c2:#ea580c;--sh:rgba(234,88,12,.55)}';

  /* ---------- Leaflet (map) is loaded only when the sheet is first opened ---------- */
  function loadLeaflet(cb) {
    if (window.L && window.L.map) return cb(true);
    leafletQ.push(cb); if (leafletState === 1) return; leafletState = 1;
    var l = document.createElement('link'); l.rel = 'stylesheet'; l.href = 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css'; document.head.appendChild(l);
    var s = document.createElement('script'); s.src = 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js';
    s.onload = function () { leafletState = 2; leafletQ.splice(0).forEach(function (f) { f(true); }); };
    s.onerror = function () { leafletState = 3; leafletQ.splice(0).forEach(function (f) { f(false); }); };
    document.head.appendChild(s);
  }
  function tiles() { return L.tileLayer('https://tile.openstreetmap.org/{z}/{x}/{y}.png', { maxZoom: 19, attribution: '© OpenStreetMap' }); }

  /* ---------- the sheet ---------- */
  var sheet, bodyEl, titleEl, backEl;
  function ensure() {
    if (sheet) return;
    var st = document.createElement('style'); st.textContent = css; document.head.appendChild(st);
    sheet = document.createElement('div'); sheet.id = 'n3pl';
    sheet.innerHTML = '<div class="bx" role="dialog" aria-label="Nearby businesses"><div class="hd"><button class="bk" id="plBack" aria-label="Back" style="display:none">‹</button><h3 id="plTitle">Nearby</h3><button class="x" aria-label="Close">×</button></div><div class="bd" id="plBody"></div></div>';
    document.body.appendChild(sheet);
    bodyEl = sheet.querySelector('#plBody'); titleEl = sheet.querySelector('#plTitle'); backEl = sheet.querySelector('#plBack');
    sheet.addEventListener('click', function (e) { if (e.target === sheet || e.target.classList.contains('x')) close(); });
    backEl.onclick = function () { if (S.view === 'detail' || S.view === 'mine' || S.view === 'place') { go(S.view === 'place' ? 'mine' : 'list'); } else go('list'); };
    document.addEventListener('keydown', function (e) { if (e.key === 'Escape' && sheet.classList.contains('on')) close(); });
  }
  function close() { sheet.classList.remove('on'); killMap(); }
  function killMap() { try { if (map) { map.remove(); } } catch (e) { } map = null; markers = []; youMark = null; ring = null; }
  function setHead(t, back) { titleEl.textContent = t; backEl.style.display = back ? '' : 'none'; }
  function go(v) { S.view = v; killMap(); ({ list: viewList, detail: viewDetail, mine: viewMine, place: viewPlace, consent: viewConsent })[v](); }

  function open() {
    ensure(); sheet.classList.add('on');
    if (S.lat == null) { var saved = ls('n3pl_loc'); try { saved = saved && JSON.parse(saved); } catch (e) { saved = null; } if (saved && saved.lat && Date.now() - saved.t < 6 * 3600e3) { S.lat = saved.lat; S.lng = saved.lng; S.label = saved.label || 'Near you'; } }
    if (S.lat == null) return go('consent');
    go('list');
  }

  /* ---------- location (opt-in, never stored on the server) ---------- */
  function viewConsent() {
    setHead(LBL(), false);
    bodyEl.innerHTML = '<div class="em" style="padding-top:22px"><div style="font-size:46px">📍</div><b>See what is around you</b>Net365 can use your approximate location to show nearby businesses.<div class="note" style="margin-top:10px">Optional. It is used only for this search, never stored on our servers, and never shared with businesses or advertisers.</div></div>'
      + '<button class="btn w" id="plUse">Use my location</button><h4>Or choose a city</h4><select id="plCity"><option value="">Choose a city…</option>' + CITIES.map(function (c, i) { return '<option value="' + i + '">' + esc(c[0]) + '</option>'; }).join('') + '</select>';
    bodyEl.querySelector('#plUse').onclick = function () { locate(); };
    bodyEl.querySelector('#plCity').onchange = function () { var c = CITIES[this.value]; if (!c) return; setLoc(c[1], c[2], c[0]); go('list'); };
  }
  function setLoc(lat, lng, label) {
    S.lat = Math.round(lat * 1000) / 1000; S.lng = Math.round(lng * 1000) / 1000; S.label = label || 'Near you';
    ls('n3pl_loc', JSON.stringify({ lat: Math.round(lat * 100) / 100, lng: Math.round(lng * 100) / 100, label: S.label, t: Date.now() }));
  }
  function locate(then) {
    if (!navigator.geolocation) { toast('Your phone did not share a location. Choose a city instead.'); return go('consent'); }
    var b = bodyEl.querySelector('#plUse'); if (b) { b.disabled = true; b.textContent = 'Finding you…'; }
    navigator.geolocation.getCurrentPosition(function (p) { setLoc(p.coords.latitude, p.coords.longitude, 'Near you'); (then || function () { go('list'); })(); },
      function () { toast('Location is off. Choose a city instead.'); go('consent'); }, { enableHighAccuracy: false, timeout: 12000, maximumAge: 300000 });
  }

  /* ---------- the list ---------- */
  function hoursText(p) {
    if (p.always_open) return 'Open 24 hours';
    if (!p.open_time || !p.close_time) return '';
    var ds = (p.days || '').split(',').filter(Boolean), nm = { mon: 'Mon', tue: 'Tue', wed: 'Wed', thu: 'Thu', fri: 'Fri', sat: 'Sat', sun: 'Sun' };
    return (ds.length && ds.length < 7 ? ds.map(function (d) { return nm[d]; }).join(', ') + ' · ' : '') + p.open_time + '–' + p.close_time;
  }
  function badges(p) { return (p.verified ? '<span class="tag v">✓ Verified</span>' : '') + (p.dealer ? '<span class="tag">🤝 Net365 dealer</span>' : '') + (p.accepts_net365 ? '<span class="tag">💳 Net365 pay</span>' : ''); }
  function openTag(p) { return p.open_now === true ? '<span class="ok">Open now</span>' : (p.open_now === false ? '<span class="no">Closed</span>' : ''); }
  function wa(p) { var n = (p.whatsapp || '').replace(/\D/g, ''); return n ? 'https://wa.me/' + n : ''; }
  function dir(p) { return 'https://www.google.com/maps/dir/?api=1&destination=' + p.lat + ',' + p.lng; }
  function actions(p, sp) {
    var h = ''; if (p.phone) h += '<a class="btn s" href="tel:' + esc(p.phone) + '" data-ev="call" data-id="' + p.id + '" data-sp="' + (sp ? 1 : 0) + '">📞 Call</a>';
    if (wa(p)) h += '<a class="btn g s" target="_blank" rel="noopener" href="' + esc(wa(p)) + '" data-ev="whatsapp" data-id="' + p.id + '" data-sp="' + (sp ? 1 : 0) + '">💬 WhatsApp</a>';
    return h + '<a class="btn g s" target="_blank" rel="noopener" href="' + esc(dir(p)) + '" data-ev="directions" data-id="' + p.id + '" data-sp="' + (sp ? 1 : 0) + '">🧭 Directions</a>';
  }
  function card(p, sp) {
    var c = catOf(p.category);
    return '<div class="cd' + (sp ? ' sp' : '') + '" data-id="' + p.id + '" data-sp="' + (sp ? 1 : 0) + '"><div class="th">' + (p.has_photo ? '<img loading="lazy" alt="" src="/api/places/' + p.id + '/photo">' : esc(c[2])) + '</div><div style="min-width:0;flex:1">'
      + (sp ? '<div style="margin-bottom:3px"><span class="tag sp">Sponsored</span></div>' : '')
      + '<div class="nm">' + esc(p.name) + '</div><div class="mt">' + esc(c[1]) + ' · ' + dist(p.distance_km) + (p.open_now != null ? ' · ' : '') + openTag(p) + '</div>'
      + '<div class="ac" style="margin-top:4px">' + badges(p) + '</div>'
      + (p.offer ? '<div class="of">🎁 <b>' + esc(p.offer.title || 'Offer') + '</b>' + (p.offer.text && p.offer.text !== p.offer.title ? ' · ' + esc(p.offer.text) : '') + '</div>' : '')
      + '<div class="ac">' + actions(p, sp) + '</div></div></div>';
  }
  function viewList() {
    setHead(LBL(), false);
    var cats = (CFG.categories || []);
    var maxR = CFG.max_radius_km || 50, rs = [1, 2, 5, 10, 20, 50].filter(function (r) { return r <= maxR; });
    bodyEl.innerHTML = '<div class="loc">📍 <span><b>' + esc(S.label) + '</b></span><button class="btn g s" id="plChg">Change</button></div>'
      + '<div class="row"><input id="plQ" type="search" placeholder="Search businesses" value="' + esc(S.q) + '" aria-label="Search"><select id="plRad" class="sm" style="flex:none;width:auto;margin:4px 0" aria-label="Distance">' + rs.map(function (r) { return '<option value="' + r + '"' + (r == S.radius ? ' selected' : '') + '>' + r + ' km</option>'; }).join('') + '</select></div>'
      + '<div class="chips" id="plCats"><button class="chip' + (S.cat ? '' : ' on') + '" data-cat="">All</button>' + cats.map(function (c) { return '<button class="chip' + (S.cat === c[0] ? ' on' : '') + '" data-cat="' + esc(c[0]) + '">' + esc(c[2]) + ' ' + esc(c[1]) + '</button>'; }).join('') + '</div>'
      + '<div class="chips" id="plTg"><button class="chip' + (S.open ? ' on' : '') + '" data-t="open">Open now</button><button class="chip' + (S.offers ? ' on' : '') + '" data-t="offers">🎁 Offers</button><button class="chip' + (S.net ? ' on' : '') + '" data-t="net">💳 Net365 pay</button><button class="chip' + (S.dealer ? ' on' : '') + '" data-t="dealer">🤝 Dealers</button>'
      + '<select id="plSort" class="sm" aria-label="Sort" style="flex:none"><option value="distance"' + (S.sort === 'distance' ? ' selected' : '') + '>Nearest</option><option value="open"' + (S.sort === 'open' ? ' selected' : '') + '>Open first</option><option value="offers"' + (S.sort === 'offers' ? ' selected' : '') + '>Offers first</option></select></div>'
      + '<div id="plMapBox"></div><div id="plRes"><div class="em">Looking around you…</div></div>'
      + '<div style="display:flex;gap:8px;margin-top:14px"><button class="btn w" id="plAdd" style="margin:0">➕ Add my business</button><button class="btn g w" id="plMine" style="margin:0">My listings</button></div><div class="note" style="text-align:center;margin-top:8px">Sponsored results are paid adverts and are always labelled.</div>';
    bodyEl.querySelector('#plChg').onclick = function () { go('consent'); };
    var qt; bodyEl.querySelector('#plQ').oninput = function () { var v = this.value; clearTimeout(qt); qt = setTimeout(function () { S.q = v.trim(); fetchList(); }, 350); };
    bodyEl.querySelector('#plRad').onchange = function () { S.radius = +this.value; fetchList(); };
    bodyEl.querySelector('#plSort').onchange = function () { S.sort = this.value; fetchList(); };
    bodyEl.querySelector('#plCats').onclick = function (e) { var b = e.target.closest('[data-cat]'); if (!b) return; S.cat = b.getAttribute('data-cat'); [].forEach.call(this.children, function (x) { x.classList.toggle('on', x === b); }); fetchList(); };
    bodyEl.querySelector('#plTg').onclick = function (e) { var b = e.target.closest('[data-t]'); if (!b) return; var k = b.getAttribute('data-t'); S[k] = !S[k]; b.classList.toggle('on', S[k]); fetchList(); };
    bodyEl.querySelector('#plAdd').onclick = function () { S.cur = null; go('place'); };
    bodyEl.querySelector('#plMine').onclick = function () { go('mine'); };
    fetchList();
  }
  function fetchList() {
    var res = bodyEl.querySelector('#plRes'); if (!res) return;
    var q = '/api/places/nearby?lat=' + S.lat + '&lng=' + S.lng + '&radius_km=' + S.radius + '&sort=' + S.sort + (S.cat ? '&category=' + encodeURIComponent(S.cat) : '') + (S.q ? '&q=' + encodeURIComponent(S.q) : '') + (S.open ? '&open_now=1' : '') + (S.offers ? '&offers=1' : '') + (S.net ? '&net365=1' : '') + (S.dealer ? '&dealer=1' : '');
    var tok = S.tok = (S.tok || 0) + 1;
    j(q).then(function (r) {
      if (tok !== S.tok || !bodyEl.querySelector('#plRes')) return;
      if (!r.success) { res.innerHTML = '<div class="em"><b>Could not load</b>' + esc(r.error || 'Please try again.') + '</div>'; return; }
      S.items = r.items || []; S.spons = r.sponsored || []; S.used = r.radius_km; S.widened = r.widened;
      var h = '';
      if (r.widened) h += '<div class="note">Nothing very close, so showing the nearest businesses within ' + r.radius_km + ' km.</div>';
      if (!S.items.length && !S.spons.length) h += '<div class="em"><div style="font-size:40px">🔎</div><b>No businesses here yet</b>Try a wider distance or another category. Own a business? Add it below, it is free.</div>';
      h += S.spons.map(function (p) { return card(p, true); }).join('') + S.items.map(function (p) { return card(p, false); }).join('');
      res.innerHTML = h;
      drawMap();
    });
  }
  res_click();
  function res_click() {
    document.addEventListener('click', function (e) {
      if (!sheet || !sheet.contains(e.target)) return;
      var a = e.target.closest('[data-ev]'); if (a) { ev(a.getAttribute('data-id'), a.getAttribute('data-ev'), a.getAttribute('data-sp') === '1'); return; }
      var c = e.target.closest('.cd'); if (c && S.view === 'list') { var id = +c.getAttribute('data-id'); S.cur = S.spons.concat(S.items).filter(function (p) { return p.id === id; })[0]; if (S.cur) { if (c.getAttribute('data-sp') === '1') ev(id, 'offer', true); go('detail'); } }
    }, true);
  }
  function drawMap() {
    var box = bodyEl.querySelector('#plMapBox'); if (!box || S.view !== 'list') return;
    if (!box.firstChild) { box.innerHTML = '<div id="plMap" role="img" aria-label="Map of nearby businesses"></div>'; }
    loadLeaflet(function (ok) {
      var el = bodyEl.querySelector('#plMap'); if (!el || S.view !== 'list') return;
      if (!ok) { box.innerHTML = ''; return; }
      if (!map) { map = L.map(el, { zoomControl: false, attributionControl: true }).setView([S.lat, S.lng], 13); tiles().addTo(map); L.control.zoom({ position: 'bottomright' }).addTo(map); }
      markers.forEach(function (m) { m.remove(); }); markers = [];
      if (youMark) youMark.remove(); if (ring) ring.remove();
      youMark = L.marker([S.lat, S.lng], { icon: L.divIcon({ className: '', html: '<div class="n3you"></div>', iconSize: [16, 16] }), interactive: false }).addTo(map);
      ring = L.circle([S.lat, S.lng], { radius: S.used * 1000, color: '#2563eb', weight: 1, fillOpacity: .04 }).addTo(map);
      var pts = [[S.lat, S.lng]];
      S.spons.concat(S.items).forEach(function (p, i) {
        var sp = i < S.spons.length;
        var m = L.marker([p.lat, p.lng], { icon: L.divIcon({ className: '', html: '<div class="pin' + (sp ? ' sp' : '') + '">' + esc(catOf(p.category)[2]) + '</div>', iconSize: [30, 30], iconAnchor: [15, 15] }) }).addTo(map);
        m.on('click', function () { var c = bodyEl.querySelector('.cd[data-id="' + p.id + '"]'); [].forEach.call(bodyEl.querySelectorAll('.cd.hi'), function (x) { x.classList.remove('hi'); }); if (c) { c.classList.add('hi'); c.scrollIntoView({ behavior: 'smooth', block: 'center' }); } });
        markers.push(m); pts.push([p.lat, p.lng]);
      });
      try { if (pts.length > 1) map.fitBounds(pts, { padding: [24, 24], maxZoom: 16 }); else map.setView([S.lat, S.lng], 14); } catch (e) { }
      setTimeout(function () { try { map.invalidateSize(); } catch (e) { } }, 120);
    });
  }

  /* ---------- detail ---------- */
  function viewDetail() {
    var p = S.cur; setHead(p.name, true);
    bodyEl.innerHTML = '<div class="hero">' + (p.has_photo ? '<img alt="" src="/api/places/' + p.id + '/photo">' : esc(catOf(p.category)[2])) + '</div><div class="nm" style="font-size:20px">' + esc(p.name) + '</div><div class="mt">' + esc(catOf(p.category)[1]) + (p.distance_km != null ? ' · ' + dist(p.distance_km) + ' away' : '') + '</div><div class="ac" style="margin:6px 0">' + (p.sponsored ? '<span class="tag sp">Sponsored</span>' : '') + badges(p) + '</div><div id="plDet"><div class="note">Loading…</div></div>';
    j('/api/places/' + p.id + '?lat=' + S.lat + '&lng=' + S.lng).then(function (r) {
      var el = bodyEl.querySelector('#plDet'); if (!el || S.view !== 'detail') return;
      if (!r.success) { el.innerHTML = '<div class="em"><b>Not available</b>' + esc(r.error || '') + '</div>'; return; }
      var d = Object.assign({}, p, r.place), hrs = hoursText(d);
      el.innerHTML = (d.description ? '<p style="margin:8px 0">' + esc(d.description) + '</p>' : '')
        + (d.offer ? '<div class="of" style="font-size:14px;padding:9px 12px">🎁 <b>' + esc(d.offer.title || 'Offer') + '</b>' + (d.offer.text && d.offer.text !== d.offer.title ? '<br>' + esc(d.offer.text) : '') + (d.offer.until ? '<br><span class="note">Until ' + esc(d.offer.until) + '</span>' : '') + '</div>' : '')
        + '<div style="margin:10px 0;font-size:14px">' + (openTag(d) ? openTag(d) + (hrs ? ' · ' : '') : '') + esc(hrs) + (d.address || d.city ? '<br>📍 ' + esc([d.address, d.city].filter(Boolean).join(', ')) : '') + (d.phone ? '<br>📞 ' + esc(d.phone) : '') + '</div>'
        + '<div class="ac">' + actions(d, p.sponsored) + '</div>'
        + '<div class="ac" style="margin-top:12px"><button class="btn g s" id="plShare">Share</button><button class="btn g s" id="plRep">⚑ Report</button></div>';
      el.querySelector('#plShare').onclick = function () { ev(d.id, 'share'); var t = d.name + (d.phone ? ' · ' + d.phone : '') + '\n' + dir(d); if (navigator.share) navigator.share({ title: d.name, text: t }).catch(function () { }); else { try { navigator.clipboard.writeText(t); toast('Copied'); } catch (e) { toast(t); } } };
      el.querySelector('#plRep').onclick = function () { var why = prompt('What is wrong with this listing?\nType: scam, wrong info, closed, offensive or other'); if (why === null) return; j('/api/places/' + d.id + '/report', { reason: (why || 'other').slice(0, 40) }).then(function (x) { toast(x.message || x.error || 'Thank you'); }); };
    });
  }

  /* ---------- my listings ---------- */
  function viewMine() {
    setHead('My businesses', true); bodyEl.innerHTML = '<div class="em">Loading…</div>';
    j('/api/places/mine').then(function (r) {
      if (!r.success) { bodyEl.innerHTML = '<div class="em"><b>Sign in to manage your business</b>' + esc(r.error || 'Please sign in first.') + '</div><button class="btn w" onclick="location.href=\'/login\'">Sign in</button>'; return; }
      S.mine = r;
      var h = '';
      if (!r.places.length) h += '<div class="em"><div style="font-size:40px">🏪</div><b>No business yet</b>Add your business so people around you can find it. It is free.</div>';
      var stc = { approved: ['Live', 'var(--ok)'], pending: ['Being checked', '#d97706'], rejected: ['Not approved', 'var(--bad)'], suspended: ['Hidden', 'var(--bad)'] };
      h += r.places.map(function (p) { var s = stc[p.status] || [p.status, 'var(--sub)'];
        return '<div class="cd" style="cursor:default" data-mine="' + p.id + '"><div class="th">' + (p.has_photo ? '<img alt="" src="/api/places/' + p.id + '/photo">' : esc(catOf(p.category)[2])) + '</div><div style="flex:1;min-width:0"><div class="nm">' + esc(p.name) + '</div><div class="mt"><span class="st" style="color:' + s[1] + '">' + s[0] + '</span>' + (p.status === 'rejected' || p.status === 'suspended' ? ' ' + esc(p.note || '') : '') + '</div><div class="ac"><button class="btn g s" data-a="edit">Edit</button>' + (p.status === 'approved' ? '<button class="btn g s" data-a="share">🔗 Share my page</button><button class="btn g s" data-a="stats">Results</button><button class="btn g s" data-a="boost">Boost</button>' : '') + '<button class="btn g s" data-a="del">Remove</button></div><div class="note" data-out></div></div></div>'; }).join('');
      h += '<button class="btn w" id="plNew">➕ Add a business</button>';
      bodyEl.innerHTML = h;
      bodyEl.querySelector('#plNew').onclick = function () { S.cur = null; go('place'); };
      bodyEl.onclick = function (e) {
        var b = e.target.closest('[data-a]'); if (!b) return; var card_ = b.closest('[data-mine]'), id = +card_.getAttribute('data-mine'), p = r.places.filter(function (x) { return x.id === id; })[0], out = card_.querySelector('[data-out]');
        var a = b.getAttribute('data-a');
        if (a === 'edit') { S.cur = p; go('place'); }
        else if (a === 'del') { if (confirm('Remove ' + p.name + ' from Around me?')) j('/api/places/' + id, undefined, 'DELETE').then(function () { viewMine(); }); }
        else if (a === 'share') {
          var u = p.url || '', t = encodeURIComponent(p.name + ' on Net365'), eu = encodeURIComponent(u);
          out.innerHTML = '<div style="word-break:break-all;margin-bottom:6px"><b>' + esc(u) + '</b></div><div class="ac">'
            + '<a class="btn s" target="_blank" rel="noopener" href="https://wa.me/?text=' + encodeURIComponent(p.name + ' is on Net365: ' + u) + '">WhatsApp</a>'
            + '<a class="btn g s" target="_blank" rel="noopener" href="https://t.me/share/url?url=' + eu + '&text=' + t + '">Telegram</a>'
            + '<a class="btn g s" target="_blank" rel="noopener" href="https://www.facebook.com/sharer/sharer.php?u=' + eu + '">Facebook</a>'
            + '<a class="btn g s" target="_blank" rel="noopener" href="https://twitter.com/intent/tweet?url=' + eu + '&text=' + t + '">X</a>'
            + '<a class="btn g s" href="mailto:?subject=' + t + '&body=' + eu + '">Email</a>'
            + '<button class="btn g s" data-a="copy">Copy link</button></div><div class="note">Instagram: paste this link in your bio or story link sticker.</div>';
          out.querySelector('[data-a=copy]').onclick = function () { try { navigator.clipboard.writeText(u); toast('Link copied'); } catch (e) { prompt('Copy this link', u); } };
        }
        else if (a === 'stats') j('/api/places/' + id + '/stats').then(function (x) { var s = x.stats || {}; out.innerHTML = 'Last 30 days: seen in lists <b>' + (s.listed || 0) + '</b> · opened <b>' + (s.view || 0) + '</b> · calls <b>' + (s.call || 0) + '</b> · WhatsApp <b>' + (s.whatsapp || 0) + '</b> · directions <b>' + (s.directions || 0) + '</b>'; });
        else if (a === 'boost') { var km = prompt('Show your business to people within how many km? (1 to ' + (CFG.max_radius_km || 50) + ')', '5'); if (!km) return; var days = prompt('For how many days?', '7'); if (!days) return; j('/api/places/' + id + '/boost-request', { radius_km: +km, days: +days }).then(function (x) { out.textContent = x.success ? (x.message + (x.estimate_ngn ? ' Estimated price: ₦' + Number(x.estimate_ngn).toLocaleString() + '.' : '')) : (x.error || 'Could not send'); }); }
      };
    });
  }

  /* ---------- add / edit a business ---------- */
  function shrink(file, cb) {
    var img = new Image(), url = URL.createObjectURL(file);
    img.onload = function () {
      var w = img.width, h = img.height, m = 800, k = Math.min(1, m / Math.max(w, h)), cv = document.createElement('canvas'); cv.width = Math.round(w * k); cv.height = Math.round(h * k);
      cv.getContext('2d').drawImage(img, 0, 0, cv.width, cv.height); URL.revokeObjectURL(url);
      var q = .78, d = cv.toDataURL('image/jpeg', q); while (d.length > 190000 && q > .3) { q -= .1; d = cv.toDataURL('image/jpeg', q); }
      cb(d.length > 250000 ? '' : d);
    };
    img.onerror = function () { cb(''); }; img.src = url;
  }
  function viewPlace() {
    var p = S.cur || {}, cats = CFG.categories || [], DAYS = [['mon', 'Mon'], ['tue', 'Tue'], ['wed', 'Wed'], ['thu', 'Thu'], ['fri', 'Fri'], ['sat', 'Sat'], ['sun', 'Sun']], on = (p.days || 'mon,tue,wed,thu,fri,sat,sun').split(',');
    setHead(p.id ? 'Edit business' : 'Add your business', true);
    var pos = { lat: p.lat || S.lat, lng: p.lng || S.lng }, photo = undefined;
    bodyEl.innerHTML = '<div class="note">Free to list. We check every business before it shows, usually within a day.</div>'
      + '<input id="fName" placeholder="Business name" maxlength="80" value="' + esc(p.name || '') + '"><select id="fCat">' + cats.map(function (c) { return '<option value="' + esc(c[0]) + '"' + (p.category === c[0] ? ' selected' : '') + '>' + esc(c[2]) + ' ' + esc(c[1]) + '</option>'; }).join('') + '</select>'
      + '<textarea id="fDesc" placeholder="What do you sell or do?" maxlength="600">' + esc(p.description || '') + '</textarea>'
      + '<div class="row"><input id="fPhone" type="tel" placeholder="Phone" value="' + esc(p.phone || '') + '"><input id="fWa" type="tel" placeholder="WhatsApp (if different)" value="' + esc(p.whatsapp ? '0' + String(p.whatsapp).replace(/^234/, '') : '') + '"></div>'
      + '<input id="fAddr" placeholder="Street address" maxlength="200" value="' + esc(p.address || '') + '"><div class="row"><input id="fCity" placeholder="Town / city" maxlength="60" value="' + esc(p.city || '') + '"><input id="fState" placeholder="State" maxlength="40" value="' + esc(p.state || '') + '"></div>'
      + '<h4>Where is it? Tap the map or drag the pin</h4><div id="plMap" style="height:200px"></div><button class="btn g s" id="fHere">📍 Use my current location</button>'
      + '<h4>Opening hours</h4><label class="k"><input type="checkbox" id="fAll"' + (p.always_open ? ' checked' : '') + '> Open 24 hours</label><div id="fHrs"><div class="chips">' + DAYS.map(function (d) { return '<button type="button" class="chip' + (on.indexOf(d[0]) >= 0 ? ' on' : '') + '" data-d="' + d[0] + '">' + d[1] + '</button>'; }).join('') + '</div><div class="row"><input id="fOt" type="time" value="' + esc(p.open_time || '08:00') + '"><input id="fCt" type="time" value="' + esc(p.close_time || '18:00') + '"></div></div>'
      + '<h4>Offer (optional)</h4><input id="fOf" placeholder="e.g. 10% off today" maxlength="80" value="' + esc((p.offer && p.offer.title) || '') + '"><input id="fOd" placeholder="Details" maxlength="240" value="' + esc((p.offer && p.offer.text) || '') + '"><input id="fOu" type="date" value="' + esc((p.offer && p.offer.until) || p.offer_until || '') + '">'
      + '<h4>Picture (optional)</h4><input id="fPh" type="file" accept="image/*"><div class="note" id="fPhN"></div>'
      + '<label class="k"><input type="checkbox" id="fNet"' + (p.accepts_net365 ? ' checked' : '') + '> I accept payment with Net365</label>'
      + '<label class="k" id="fDealW" style="display:none"><input type="checkbox" id="fDeal"' + (p.dealer ? ' checked' : '') + '> Show me as a Net365 dealer</label>'
      + '<button class="btn w" id="fSave">' + (p.id ? 'Save changes' : 'Submit for checking') + '</button><div class="note" id="fErr" style="color:var(--bad)"></div>';
    j('/api/places/mine').then(function (r) { if (r && r.success && r.dealer) bodyEl.querySelector('#fDealW').style.display = ''; });
    var all = bodyEl.querySelector('#fAll'); function hrs() { bodyEl.querySelector('#fHrs').style.display = all.checked ? 'none' : ''; } all.onchange = hrs; hrs();
    bodyEl.querySelector('#fHrs .chips').onclick = function (e) { var b = e.target.closest('[data-d]'); if (b) b.classList.toggle('on'); };
    bodyEl.querySelector('#fPh').onchange = function () { var f = this.files[0]; if (!f) return; shrink(f, function (d) { photo = d; bodyEl.querySelector('#fPhN').textContent = d ? 'Picture ready.' : 'That picture could not be used.'; }); };
    loadLeaflet(function (ok) {
      var el = bodyEl.querySelector('#plMap'); if (!el) return; if (!ok) { el.outerHTML = '<div class="note">The map could not load. Use "my current location" instead.</div>'; return; }
      map = L.map(el, { zoomControl: true }).setView([pos.lat, pos.lng], p.id ? 16 : 15); tiles().addTo(map);
      var mk = L.marker([pos.lat, pos.lng], { draggable: true }).addTo(map);
      mk.on('dragend', function () { var c = mk.getLatLng(); pos = { lat: c.lat, lng: c.lng }; });
      map.on('click', function (e) { mk.setLatLng(e.latlng); pos = { lat: e.latlng.lat, lng: e.latlng.lng }; });
      bodyEl.querySelector('#fHere').onclick = function () { if (!navigator.geolocation) return toast('Location is not available on this phone.'); navigator.geolocation.getCurrentPosition(function (g) { pos = { lat: g.coords.latitude, lng: g.coords.longitude }; mk.setLatLng([pos.lat, pos.lng]); map.setView([pos.lat, pos.lng], 17); }, function () { toast('Could not get your location. Tap the map instead.'); }, { enableHighAccuracy: true, timeout: 12000 }); };
      setTimeout(function () { try { map.invalidateSize(); } catch (e) { } }, 150);
    });
    bodyEl.querySelector('#fSave').onclick = function () {
      var b = this, v = function (id) { return bodyEl.querySelector('#' + id).value.trim(); };
      var data = { name: v('fName'), category: v('fCat'), description: v('fDesc'), phone: v('fPhone'), whatsapp: v('fWa'), address: v('fAddr'), city: v('fCity'), state: v('fState'), lat: pos.lat, lng: pos.lng,
        always_open: all.checked, days: [].map.call(bodyEl.querySelectorAll('#fHrs [data-d].on'), function (x) { return x.getAttribute('data-d'); }).join(','), open_time: all.checked ? '' : v('fOt'), close_time: all.checked ? '' : v('fCt'),
        offer_title: v('fOf'), offer_text: v('fOd'), offer_until: v('fOu'), accepts_net365: bodyEl.querySelector('#fNet').checked, is_dealer: bodyEl.querySelector('#fDeal').checked };
      if (photo !== undefined) data.photo = photo;
      var err = bodyEl.querySelector('#fErr'); err.textContent = ''; b.disabled = true;
      (p.id ? j('/api/places/' + p.id, data, 'PATCH') : j('/api/places', data)).then(function (r) {
        b.disabled = false;
        if (r.success) { toast(r.message || 'Saved'); go('mine'); } else if (/sign in|login|auth/i.test(r.error || '') || r.status === 401) { err.innerHTML = 'Please <a href="/login">sign in</a> first.'; } else err.textContent = r.error || 'Could not save. Please try again.';
      });
    };
  }

  /* ---------- the orb on the home screen ---------- */
  function orb() {
    var box = document.getElementById('n3Orbit'); if (!box || box.querySelector('.o-near')) return !!box;
    var tr = box.querySelector('.o-travel');
    var b = document.createElement('button'); b.type = 'button'; b.className = 'orb o-near'; b.setAttribute('aria-label', LBL()); b.style.setProperty('--i', '5');
    b.innerHTML = '<span class="orb-ball"><svg class="n3i " viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 21s7-6.2 7-11a7 7 0 1 0-14 0c0 4.8 7 11 7 11z"/><circle cx="12" cy="10" r="2.5"/></svg></span><span class="orb-name">' + esc(LBL()) + '</span>';
    b.onclick = function () { if (typeof window.n3Orb === 'function') window.n3Orb(b, open); else open(); };
    if (tr) { tr.style.display = 'none'; box.insertBefore(b, tr); } else box.appendChild(b);
    return true;
  }
  /* ---------- a plain entry in the Discover zone (always findable, even if the orbit layout changes) ---------- */
  function discoverCard() {
    var zone = document.getElementById('n3Discover'); if (!zone) return false;
    if (document.getElementById('n3plDisc')) return true;
    var b = document.createElement('button'); b.type = 'button'; b.id = 'n3plDisc'; b.className = 'contact-btn'; b.setAttribute('aria-label', LBL());
    b.innerHTML = '<span style="width:38px;height:38px;border-radius:50%;flex:none;display:grid;place-items:center;color:#fff;background:radial-gradient(circle at 35% 28%,#fde68a,#f59e0b 45%,#ea580c)"><svg viewBox="0 0 24 24" width="20" height="20" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M12 21s7-6.2 7-11a7 7 0 1 0-14 0c0 4.8 7 11 7 11z"/><circle cx="12" cy="10" r="2.5"/></svg></span>'
      + '<span style="flex:1;min-width:0"><b style="display:block;font-size:15px">' + esc(LBL()) + '</b><span style="display:block;font-size:12.5px;opacity:.75">Shops, food, agents and offers near you</span></span><span aria-hidden="true" style="opacity:.6;font-size:20px">\u203a</span>';
    b.onclick = function () { open(); };
    zone.insertBefore(b, zone.firstChild);
    return true;
  }
  function boot() {
    j('/api/places/config').then(function (c) {
      if (!c || !c.success || !c.enabled) return;
      CFG = c; S.radius = c.default_radius_km || 5;
      if (!document.getElementById('n3plOrbCss')) { var st = document.createElement('style'); st.id = 'n3plOrbCss'; st.textContent = '.orb.o-near{--c1:#fbbf24;--c2:#ea580c;--sh:rgba(234,88,12,.55)}'; document.head.appendChild(st); }
      var tries = 0; (function t() { var a = orb(), d = discoverCard(); if ((a && d) || ++tries > 20) return; setTimeout(t, 400); })();
      window.Net365Places = { open: open };
      try { if (/[?&]around=1\b/.test(location.search)) setTimeout(open, 900); } catch (e) { }
    });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', boot); else boot();
})();
"""
ADMIN_JS = r"""(function(){
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function post(p, b){ return api(p, {method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(b || {})}); }
  function toast(m, t){ if (typeof showToast === 'function') showToast(m, t); else alert(m); }
  var ST = {pending:'#d97706', approved:'#16a34a', rejected:'#94a3b8', suspended:'#c93434'};
  var S = {status:'', q:''};
  var btn = function(label, fn, cls){ return '<button class="btn ' + (cls || 'btn-secondary') + '" style="padding:3px 8px;font-size:12px;margin:1px;" onclick="' + fn + '">' + label + '</button>'; };

  window.loadPlaces = async function(){
    var host = document.getElementById('placesPanel'); if (!host) return;
    var d = null, s = null, rp = null, bo = null;
    try { d = await api('/api/admin/places?status=' + encodeURIComponent(S.status) + '&q=' + encodeURIComponent(S.q)); s = await api('/api/admin/places/settings'); rp = await api('/api/admin/places/reports'); bo = await api('/api/admin/places/boosts'); } catch(e) {}
    if (!d || !d.success || !s || !s.success) { host.innerHTML = '<span style="color:#c93434">Could not load Businesses. Make sure net365_places.py is on the server and the app was restarted.</span>'; return; }
    var c = d.counts || {}, st = s.settings;
    var chips = [['', 'All'], ['pending', 'Waiting (' + (c.pending || 0) + ')'], ['approved', 'Live (' + (c.approved || 0) + ')'], ['suspended', 'Hidden'], ['rejected', 'Rejected']].map(function(x){
      return '<button class="btn ' + (S.status === x[0] ? 'btn-primary' : 'btn-secondary') + '" style="padding:4px 10px;font-size:12px;" onclick="placesFilter(\'' + x[0] + '\')">' + x[1] + '</button>'; }).join(' ');
    var rows = d.places.map(function(p){
      var a = '';
      if (p.status === 'pending' || p.status === 'rejected' || p.status === 'suspended') a += btn('Approve', 'placeAct(' + p.id + ',\'approve\')', 'btn-primary');
      if (p.status === 'pending') a += btn('Reject', 'placeAct(' + p.id + ',\'reject\',true)');
      if (p.status === 'approved') a += btn(p.verified ? 'Un-verify' : '✓ Verify', 'placeAct(' + p.id + ',\'' + (p.verified ? 'unverify' : 'verify') + '\')') + btn('Boost', 'placeBoost(' + p.id + ')') + btn('Hide', 'placeAct(' + p.id + ',\'suspend\',true)', 'btn-danger');
      a += btn('Delete', 'placeAct(' + p.id + ',\'delete\')', 'btn-danger');
      return '<tr style="border-top:1px solid var(--border-color,#e2e8f0);vertical-align:top;"><td style="padding:6px 4px;"><b>' + esc(p.name) + '</b>' + (p.verified ? ' ✓' : '') + (p.dealer ? ' 🤝' : '') + (p.demo ? ' <span style="font-size:11px;background:#fde68a;border-radius:6px;padding:1px 5px;">sample</span>' : '') + '<div style="font-size:12px;opacity:.7;">' + esc(p.category) + ' · ' + esc([p.address, p.city].filter(Boolean).join(', ')) + '</div>' + (p.description ? '<div style="font-size:12px;max-width:340px;">' + esc(p.description) + '</div>' : '') + (p.offer ? '<div style="font-size:12px;">🎁 ' + esc(p.offer.title || p.offer.text) + '</div>' : '') + '</td>'
        + '<td style="padding:6px 4px;font-size:12px;">' + esc(p.phone) + '<div style="opacity:.6">owner ' + esc(p.owner_id) + '</div><a target="_blank" rel="noopener" href="https://www.google.com/maps?q=' + p.lat + ',' + p.lng + '">map</a></td>'
        + '<td style="padding:6px 4px;"><span style="color:' + (ST[p.status] || '#444') + ';font-weight:700;">' + esc(p.status) + '</span><div style="font-size:11px;opacity:.7;">' + (p.taps_30d || 0) + ' taps / 30d</div></td><td style="padding:6px 4px;">' + a + '</td></tr>';
    }).join('') || '<tr><td colspan="4" style="padding:14px;opacity:.7;">No businesses yet.</td></tr>';
    var bs = (bo && bo.boosts || []).map(function(b){ var live = b.status === 'active' && b.ends_at >= bo.now;
      return '<tr style="border-top:1px solid var(--border-color,#e2e8f0);"><td style="padding:4px;">' + esc(b.place_name) + '</td><td>' + b.radius_km + ' km</td><td style="font-size:12px;">' + esc(String(b.starts_at).slice(0,10)) + ' → ' + esc(String(b.ends_at).slice(0,10)) + '</td><td>₦' + Number(b.price || 0).toLocaleString() + '</td><td>' + (b.impressions || 0) + ' shown · ' + (b.clicks || 0) + ' taps</td><td>' + (live ? btn('End', 'placeBoostEnd(' + b.id + ')') : '<span style="opacity:.6">ended</span>') + '</td></tr>'; }).join('') || '<tr><td colspan="6" style="padding:8px;opacity:.7;">No boosts yet.</td></tr>';
    var reps = (rp && rp.reports || []).filter(function(r){ return r.status === 'open'; }).map(function(r){
      return '<div style="border-top:1px solid var(--border-color,#e2e8f0);padding:6px 0;font-size:13px;"><b>' + esc(r.place_name) + '</b> · ' + esc(r.reason) + (r.detail ? ' · ' + esc(r.detail) : '') + ' <span style="opacity:.6;">' + esc(r.created_at) + '</span> ' + btn('Hide listing', 'placeAct(' + r.place_id + ',\'suspend\',true)', 'btn-danger') + btn('Resolved', 'placeReportDone(' + r.id + ')') + '</div>'; }).join('') || '<div style="opacity:.7;font-size:13px;">No open reports.</div>';
    var reqs = (rp && rp.boost_requests || []).map(function(q){
      return '<div style="border-top:1px solid var(--border-color,#e2e8f0);padding:6px 0;font-size:13px;"><b>' + esc(q.place_name) + '</b> wants ' + q.radius_km + ' km for ' + q.days + ' days' + (q.message ? ' · ' + esc(q.message) : '') + ' ' + btn('Start boost', 'placeBoost(' + q.place_id + ',' + q.radius_km + ',' + q.days + ',' + q.id + ')', 'btn-primary') + '</div>'; }).join('') || '<div style="opacity:.7;font-size:13px;">No boost requests.</div>';
    var field = function(k, label, w){ return '<label style="font-size:12px;">' + label + '<br><input id="pls_' + k + '" class="pg-in" style="width:' + (w || 110) + 'px" value="' + esc(st[k]) + '"></label> '; };
    host.innerHTML = '<h3 style="margin:0 0 8px;">Businesses (Around me)</h3>'
      + '<div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;margin-bottom:8px;">' + chips + '<input id="plsQ" class="pg-in" placeholder="Search name, city, phone" style="width:210px" value="' + esc(S.q) + '" onkeydown="if(event.key===\'Enter\')placesSearch()"> ' + btn('Search', 'placesSearch()') + '</div>'
      + '<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;"><th>Business</th><th>Contact</th><th>Status</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>'
      + '<h4 style="margin:18px 0 6px;">Sponsored boosts</h4><div style="font-size:12px;opacity:.75;margin-bottom:6px;">A boost puts a business at the top, labelled "Sponsored", for customers within its radius. Estimated price: ₦' + esc(st.boost_price_per_km_day) + ' per km per day (you can set any price).</div>'
      + '<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;"><th>Business</th><th>Radius</th><th>Dates</th><th>Price</th><th>Results</th><th></th></tr></thead><tbody>' + bs + '</tbody></table></div>'
      + '<h4 style="margin:18px 0 6px;">Boost requests</h4>' + reqs
      + '<h4 style="margin:18px 0 6px;">Reports from customers (' + (d.open_reports || 0) + ' open)</h4>' + reps
      + '<h4 style="margin:18px 0 6px;">Settings</h4><div style="display:flex;gap:10px;flex-wrap:wrap;align-items:flex-end;">'
      + '<label style="font-size:12px;">Name shown to customers<br><input id="pls_label" class="pg-in" style="width:130px" maxlength="20" value="' + esc(st.label || 'Around me') + '"></label> ' + '<label style="font-size:12px;"><input type="checkbox" id="pls_enabled"' + (st.enabled === '1' ? ' checked' : '') + '> Around me is on</label> <label style="font-size:12px;"><input type="checkbox" id="pls_auto_approve"' + (st.auto_approve === '1' ? ' checked' : '') + '> Publish new businesses without checking (not recommended)</label>'
      + field('default_radius_km', 'Starting distance (km)') + field('max_radius_km', 'Largest distance (km)') + field('max_per_user', 'Businesses per account') + field('sponsored_max', 'Sponsored slots shown') + field('min_results', 'Widen search below (results)') + field('boost_price_per_km_day', 'Boost guide price (₦/km/day)', 150)
      + btn('Save settings', 'placesSave()', 'btn-primary') + '</div>'
      + '<h4 style="margin:18px 0 6px;">Sample businesses (for testing)</h4><div style="font-size:12px;opacity:.75;margin-bottom:6px;">Adds 12 clearly marked fake businesses around a point so you can try the customer screen. Remove them before launch.</div>'
      + '<input id="pls_lat" class="pg-in" style="width:110px" placeholder="Latitude" value="6.5244"> <input id="pls_lng" class="pg-in" style="width:110px" placeholder="Longitude" value="3.3792"> ' + btn('Add samples', 'placesDemo(\'add\')') + btn('Remove all samples', 'placesDemo(\'remove\')', 'btn-danger');
  };
  window.placesFilter = function(s){ S.status = s; loadPlaces(); };
  window.placesSearch = function(){ var e = document.getElementById('plsQ'); S.q = e ? e.value.trim() : ''; loadPlaces(); };
  window.placeAct = async function(id, act, ask){
    var note = ''; if (ask) { note = prompt(act === 'reject' ? 'Reason (the owner will see this)' : 'Reason for hiding (optional)') || ''; if (act === 'reject' && !note) return; }
    if (act === 'delete' && !confirm('Delete this business?')) return;
    var r = await post('/api/admin/places/' + id + '/action', {action: act, note: note});
    if (r.success) { toast('Done'); loadPlaces(); } else toast(r.error || 'Failed', 'error');
  };
  window.placeBoost = async function(id, km, days, reqId){
    km = prompt('Radius in km', km || 5); if (!km) return; days = prompt('Days', days || 7); if (!days) return;
    var price = prompt('Price charged (₦, 0 if free)', Math.round(km * days * 200)); if (price === null) return;
    var r = await post('/api/admin/places/boosts', {place_id: id, radius_km: +km, days: +days, price: +price, request_id: reqId || null});
    if (r.success) { toast('Boost started'); loadPlaces(); } else toast(r.error || 'Failed', 'error');
  };
  window.placeBoostEnd = async function(id){ await post('/api/admin/places/boosts/' + id + '/end'); loadPlaces(); };
  window.placeReportDone = async function(id){ await post('/api/admin/places/reports/' + id + '/resolve'); loadPlaces(); };
  window.placesSave = async function(){
    var g = function(k){ return document.getElementById('pls_' + k); }, b = {};
    ['default_radius_km', 'max_radius_km', 'max_per_user', 'sponsored_max', 'min_results', 'boost_price_per_km_day', 'label'].forEach(function(k){ b[k] = g(k).value; });
    b.enabled = g('enabled').checked; b.auto_approve = g('auto_approve').checked;
    var r = await post('/api/admin/places/settings', b); if (r.success) toast('Saved'); else toast(r.error || 'Failed', 'error');
  };
  window.placesDemo = async function(a){
    if (a === 'remove' && !confirm('Remove every sample business?')) return;
    var r = await post('/api/admin/places/demo', {action: a, lat: document.getElementById('pls_lat').value, lng: document.getElementById('pls_lng').value});
    if (r.success) { toast(a === 'add' ? 'Sample businesses added' : 'Removed'); loadPlaces(); } else toast(r.error || 'Failed', 'error');
  };
})();
"""
