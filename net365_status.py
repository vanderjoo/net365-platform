"""Live service status for Net365 (Flask blueprint).

Setup:   from net365_status import status_bp
         app.register_blueprint(status_bp)
Then fill in fetch_recent() with a query on YOUR transaction table.
Until you do, every service is 'unknown' and nothing is shown on the site.
"""
import time
from datetime import datetime, timezone
from statistics import median

from flask import Blueprint, abort, jsonify, render_template

status_bp = Blueprint("status", __name__)

WINDOW_MINUTES = 60
MIN_SAMPLE = 20          # fewer finished transactions than this = 'unknown'
CACHE_SECONDS = 60

# slug: (display name, category). Edit to match what you actually sell.
SERVICES = {
    "mtn-airtime": ("MTN airtime", "airtime"),
    "airtel-airtime": ("Airtel airtime", "airtime"),
    "glo-airtime": ("Glo airtime", "airtime"),
    "9mobile-airtime": ("9mobile airtime", "airtime"),
    "mtn-data": ("MTN data", "data"),
    "airtel-data": ("Airtel data", "data"),
    "glo-data": ("Glo data", "data"),
    "9mobile-data": ("9mobile data", "data"),
    "ikeja-electric": ("Ikeja Electric", "electricity"),
    "eko-electric": ("Eko Electric", "electricity"),
    "abuja-electric": ("Abuja Electric", "electricity"),
    "ibadan-electric": ("Ibadan Electric", "electricity"),
    "dstv": ("DStv", "cable"),
    "gotv": ("GOtv", "cable"),
    "startimes": ("StarTimes", "cable"),
    "waec": ("WAEC PIN", "waec"),
    "jamb": ("JAMB PIN", "jamb"),
}

_cache = {"at": 0, "data": None}


def fetch_recent(minutes):
    """Return [(slug, succeeded: bool, seconds_to_deliver: float|None), ...]
    for FINISHED provider attempts in the last `minutes`.

    Count only the provider's result. Leave out pending transactions,
    declined cards and wrong meter/smartcard numbers, or a service will
    look broken when it is not.
    """
    return []  # TODO: query your database


def summarise(rows):
    grouped = {}
    for slug, ok, seconds in rows:
        grouped.setdefault(slug, []).append((ok, seconds))
    services = {}
    for slug, (name, category) in SERVICES.items():
        attempts = grouped.get(slug, [])
        item = {"name": name, "category": category, "state": "unknown",
                "success_rate": None, "median_seconds": None}
        if len(attempts) >= MIN_SAMPLE:
            rate = sum(1 for ok, _ in attempts if ok) / len(attempts)
            times = [s for ok, s in attempts if ok and s is not None]
            typical = median(times) if times else None
            if rate < 0.80:
                state = "down"
            elif rate < 0.95 or (typical or 0) > 120:
                state = "slow"
            else:
                state = "ok"
            item.update(state=state, success_rate=round(rate, 3),
                        median_seconds=None if typical is None else round(typical))
        services[slug] = item
    return services   # transaction counts are deliberately not published


def snapshot():
    if not _cache["data"] or time.time() - _cache["at"] > CACHE_SECONDS:
        _cache["data"] = {
            "updated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "services": summarise(fetch_recent(WINDOW_MINUTES)),
        }
        _cache["at"] = time.time()
    return _cache["data"]


@status_bp.get("/api/status")
def api_status():
    return jsonify(snapshot())


@status_bp.get("/status")
def status_index():
    return render_template("status.html", data=snapshot(), slug=None)


@status_bp.get("/status/<slug>")
def status_one(slug):
    if slug not in SERVICES:
        abort(404)
    return render_template("status.html", data=snapshot(), slug=slug)
