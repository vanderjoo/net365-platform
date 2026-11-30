"""
Net365 Ad Engine: location for businesses and customers (nothing here touches how credits are earned or spent).

1. BUSINESS LOCATION (SME). A business says whether it sells online, from a shop, or both. A shop gives an address and, if it
   wants, a pin on the map. Boost ads from a shop show "📍 address" and a "Directions" link; the link opens the customer's own
   maps app. An online seller needs none of this.
2. CUSTOMER CITY. A customer can pick their own city (one tap, editable, removable). It is used to match city-targeted Boost ads
   and is more reliable than the IP-based guess, which is only used when no city was chosen.
3. DISTANCE, ON THE DEVICE. On the success page a customer may tap "Show distance". The browser asks for permission, the
   distance is worked out in the browser, and the customer's coordinates are NOT sent to Net365 or stored anywhere.

Privacy by design: no viewer GPS is collected or stored; the business pin is entered by the business on purpose and shown only
inside that business's own ads; a customer's city can be cleared at any time.

Installed automatically by init_adcredits(); nothing to add in app.py.
"""
from __future__ import annotations

import logging
import math
import re
from datetime import datetime, timezone
from urllib.parse import quote

from flask import g, jsonify, request

logger = logging.getLogger(__name__)

_ready = False
BUSINESS_TYPES = ("online", "shop", "both")
# Rough bounding box of Nigeria: catches a pin dropped in the wrong country or with lat/lng swapped.
NG_LAT, NG_LNG = (4.0, 14.0), (2.5, 15.0)

NG_CITIES = ["Aba", "Abakaliki", "Abeokuta", "Abuja", "Ado-Ekiti", "Akure", "Asaba", "Awka", "Bauchi", "Benin City", "Calabar",
             "Dutse", "Enugu", "Gombe", "Gusau", "Ibadan", "Ikeja", "Ilorin", "Jalingo", "Jos", "Kaduna", "Kano", "Katsina",
             "Lafia", "Lagos", "Lokoja", "Maiduguri", "Makurdi", "Minna", "Nnewi", "Onitsha", "Osogbo", "Owerri", "Port Harcourt",
             "Sokoto", "Umuahia", "Uyo", "Warri", "Yola", "Zaria"]


def _ac():
    import net365_adcredits as ac
    return ac


def _conn():
    return _ac()._conn()


def _commit(c):
    return _ac()._commit(c)


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None).strftime("%Y-%m-%d %H:%M:%S")


def _schema():
    c = _conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS sme_locations (
            user_id INTEGER PRIMARY KEY, business_name TEXT, business_type TEXT NOT NULL DEFAULT 'online',
            address TEXT, city TEXT, lat REAL, lng REAL, updated_at TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS user_city (
            user_id INTEGER PRIMARY KEY, city TEXT NOT NULL, updated_at TEXT)""")
        have = {r[1] for r in c.execute("PRAGMA table_info(boost_ads)").fetchall()}
        for col, typ in (("business_type", "TEXT"), ("address", "TEXT"), ("lat", "REAL"), ("lng", "REAL")):
            if col not in have:
                c.execute(f"ALTER TABLE boost_ads ADD COLUMN {col} {typ}")
        _commit(c)
    finally:
        c.close()


# ------------------------------------------------------------------ validation
_ADDR_OK = re.compile(r"^[\w\s,.\-/#'()&]+$", re.UNICODE)


def _num(v, lo, hi, label):
    if v in (None, ""):
        return None
    try:
        n = float(v)
    except (TypeError, ValueError):
        raise ValueError(f"{label} must be a number.")
    if not (lo <= n <= hi):
        raise ValueError("That pin is outside Nigeria. Check it on the map.")
    return round(n, 6)


def validate_location(data):
    """Clean a business location. Returns (ok, error, {business_type, address, lat, lng}). A shop needs an address;
    the pin is optional, but latitude and longitude come together."""
    btype = str(data.get("business_type") or "online").strip().lower()
    if btype not in BUSINESS_TYPES:
        return False, "Choose online, shop, or both.", {}
    if btype == "online":
        return True, "", {"business_type": "online", "address": None, "lat": None, "lng": None}
    address = " ".join(str(data.get("address") or "").split())
    if not (5 <= len(address) <= 120) or not _ADDR_OK.match(address):
        return False, "Enter your shop address (5 to 120 characters, no special symbols).", {}
    try:
        lat = _num(data.get("lat"), NG_LAT[0], NG_LAT[1], "Latitude")
        lng = _num(data.get("lng"), NG_LNG[0], NG_LNG[1], "Longitude")
    except ValueError as e:
        return False, str(e), {}
    if (lat is None) != (lng is None):
        return False, "A map pin needs both latitude and longitude.", {}
    return True, "", {"business_type": btype, "address": address, "lat": lat, "lng": lng}


def directions_url(address=None, city=None, lat=None, lng=None):
    """A universal maps link (no API key). Uses the pin when there is one, else the written address."""
    if lat is not None and lng is not None:
        dest = f"{lat},{lng}"
    else:
        dest = ", ".join(x for x in (address, city) if x)
    return "https://www.google.com/maps/dir/?api=1&destination=" + quote(dest, safe="") if dest else ""


def haversine_km(lat1, lng1, lat2, lng2):
    r = 6371.0
    p1, p2 = math.radians(lat1), math.radians(lat2)
    dp, dl = p2 - p1, math.radians(lng2 - lng1)
    a = math.sin(dp / 2) ** 2 + math.cos(p1) * math.cos(p2) * math.sin(dl / 2) ** 2
    return 2 * r * math.asin(math.sqrt(a))


def saved_location(user_id):
    c = _conn()
    try:
        r = c.execute("SELECT * FROM sme_locations WHERE user_id=?", (user_id,)).fetchone()
        return dict(r) if r else None
    finally:
        c.close()


def location_for_boost(user_id, data, city):
    """Called by create_boost. Takes the location typed in the ad form, or the business's saved one when
    use_saved_location is set. Returns (ok, error, fields)."""
    if data.get("use_saved_location"):
        s = saved_location(user_id)
        if not s:
            return False, "You have not saved a business location yet.", {}
        data = {"business_type": s["business_type"], "address": s["address"], "lat": s["lat"], "lng": s["lng"]}
    ok, err, loc = validate_location(data)
    if not ok:
        return ok, err, {}
    if loc["business_type"] in ("shop", "both") and not city:
        return False, "Choose the city your shop is in.", {}
    return True, "", loc


def public_location(b):
    """What an ad may show about its business: only for shop/both, and only the address and pin the business entered."""
    try:
        if str(b.get("business_type") or "online") not in ("shop", "both"):
            return None
        if not (b.get("address") or (b.get("lat") is not None and b.get("lng") is not None)):
            return None
        return {"address": b.get("address") or "", "city": b.get("city") or "",
                "lat": b.get("lat"), "lng": b.get("lng"),
                "directions": directions_url(b.get("address"), b.get("city"), b.get("lat"), b.get("lng"))}
    except Exception:
        return None


def boost_directions(ad_id):
    """Directions link for a live Boost ad (used by the tracked redirect). '' when the ad has no location."""
    c = _conn()
    try:
        r = c.execute("SELECT business_type, address, city, lat, lng FROM boost_ads WHERE id=? AND status IN ('approved','completed','paused')",
                      (ad_id,)).fetchone()
    finally:
        c.close()
    loc = public_location(dict(r)) if r else None
    return loc["directions"] if loc else ""


# ------------------------------------------------------------------ customer city
def get_city(user_id):
    c = _conn()
    try:
        r = c.execute("SELECT city FROM user_city WHERE user_id=?", (user_id,)).fetchone()
        return r[0] if r else None
    finally:
        c.close()


def set_city(user_id, city):
    city = " ".join(str(city or "").split())
    if not city:
        c = _conn()
        try:
            c.execute("DELETE FROM user_city WHERE user_id=?", (user_id,)); _commit(c)
        finally:
            c.close()
        return True, "", None
    if not (2 <= len(city) <= 60) or not re.match(r"^[A-Za-z][A-Za-z .'\-]+$", city):
        return False, "Enter a city name using letters only.", None
    known = {x.lower(): x for x in (_ac()._cities() + NG_CITIES)}
    city = known.get(city.lower(), city.title())
    c = _conn()
    try:
        c.execute("INSERT INTO user_city(user_id, city, updated_at) VALUES(?,?,?) "
                  "ON CONFLICT(user_id) DO UPDATE SET city=excluded.city, updated_at=excluded.updated_at", (user_id, city, _now()))
        _commit(c)
    finally:
        c.close()
    return True, "", city


# ------------------------------------------------------------------ routes
def init_adlocation(app, login_required):
    global _ready
    try:
        _schema()
        _ready = True
    except Exception:
        logger.exception("adlocation: schema setup failed; location features off")
        return

    @app.get("/api/cities")
    def adloc_cities():
        pilot = _ac()._cities()
        return jsonify(success=True, cities=pilot or NG_CITIES, pilot=bool(pilot))

    @app.get("/api/me/city")
    @login_required
    def adloc_city_get():
        uid = g.current_user_id
        mine = get_city(uid)
        return jsonify(success=True, city=mine, source="chosen" if mine else ("guess" if _ac().viewer_city(uid) else None),
                       guess=None if mine else _ac().viewer_city(uid))

    @app.post("/api/me/city")
    @login_required
    def adloc_city_set():
        ok, err, city = set_city(g.current_user_id, (request.get_json(silent=True) or {}).get("city"))
        return (jsonify(success=True, city=city), 200) if ok else (jsonify(success=False, error=err), 400)

    @app.get("/api/sme/location")
    @login_required
    def adloc_sme_get():
        return jsonify(success=True, location=saved_location(g.current_user_id))

    @app.post("/api/sme/location")
    @login_required
    def adloc_sme_set():
        d = request.get_json(silent=True) or {}
        city = " ".join(str(d.get("city") or "").split())
        name = " ".join(str(d.get("business_name") or "").split())[:60]
        ok, err, loc = validate_location(d)
        if not ok:
            return jsonify(success=False, error=err), 400
        if loc["business_type"] in ("shop", "both") and not city:
            return jsonify(success=False, error="Choose the city your shop is in."), 400
        c = _conn()
        try:
            c.execute("""INSERT INTO sme_locations(user_id, business_name, business_type, address, city, lat, lng, updated_at)
                         VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(user_id) DO UPDATE SET business_name=excluded.business_name,
                         business_type=excluded.business_type, address=excluded.address, city=excluded.city, lat=excluded.lat,
                         lng=excluded.lng, updated_at=excluded.updated_at""",
                      (g.current_user_id, name, loc["business_type"], loc["address"], city, loc["lat"], loc["lng"], _now()))
            _commit(c)
        finally:
            c.close()
        return jsonify(success=True, location=saved_location(g.current_user_id))

    @app.post("/api/sme/location/clear")
    @login_required
    def adloc_sme_clear():
        c = _conn()
        try:
            c.execute("DELETE FROM sme_locations WHERE user_id=?", (g.current_user_id,)); _commit(c)
        finally:
            c.close()
        return jsonify(success=True)
