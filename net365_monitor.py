"""Provider health monitor: automatic free probes, a stability report, and OPTIONAL live N50 gap-fillers.

 1. Free probes (automatic): every few minutes, per provider, login / product list / balance checks. They cost nothing and
    show reachability, speed and credential problems. They do NOT prove an order will be delivered.
 2. Real orders (automatic): customers' orders are already recorded; the report sits beside the probe results.
 3. Staging: the same loop runs on staging with sandbox keys. Set MONITOR_GAPFILL_ALLOWED=0 there.
 4. Gap-fillers (OFF until an admin switches them on): a small real airtime purchase to the admin's own numbers, only for a
    provider and network that has had no real order for a while, within a daily spending cap.

Test purchases use TEST- references, so they never reach customer statistics, scores or the circuit breaker.
Times are UTC. Nothing here changes which provider a customer order goes to.
"""
import logging
import os
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import jsonify, request

log = logging.getLogger("net365.monitor")
_d = {"alert": None}      # alert is set in init_monitor
FMT = "%Y-%m-%d %H:%M:%S"
NETWORKS = ("mtn", "airtel", "glo", "9mobile")
DEFAULTS = {"gapfill_enabled": "0", "gapfill_amount": "50", "gapfill_daily_cap": "500", "gapfill_idle_hours": "2"}


class Refused(ValueError):
    pass


def _chat_ids():
    raw = os.getenv("PROVIDER_ALERT_CHAT_IDS", "") or os.getenv("ADMIN_ALERT_CHAT_IDS", "")
    return [x.strip() for x in raw.replace(";", ",").split(",") if x.strip()]


def alert_status():
    token = bool(os.getenv("TELEGRAM_BOT_TOKEN", "").strip())
    ids = _chat_ids()
    return {"ready": bool(token and ids), "chats": len(ids), "token": token}


_sent = {}


def telegram_alert(text, force=False):
    """Message the admin chats on Telegram. Never raises, never blocks the caller for long, and does not repeat itself within 5 min."""
    token, ids = os.getenv("TELEGRAM_BOT_TOKEN", "").strip(), _chat_ids()
    if not token or not ids:
        return False
    now = time.time()
    if not force and now - _sent.get(text, 0) < 300:
        return False
    _sent[text] = now
    base = os.getenv("TELEGRAM_API_BASE", "https://api.telegram.org").rstrip("/")

    def go():
        import requests
        for chat in ids:
            try:
                requests.post(f"{base}/bot{token}/sendMessage", json={"chat_id": chat, "text": "Net365 providers\n" + text[:900]}, timeout=8)
            except Exception as e:
                log.warning("Telegram alert not sent to %s: %s", chat, type(e).__name__)
    threading.Thread(target=go, daemon=True).start()
    return True


def _breaker_event(name, kind, text):
    _q("INSERT INTO monitor_events (provider, kind, message, created_at) VALUES (?,?,?,?)", (name, "breaker_" + kind, text[:300], _now().strftime(FMT)), write=True)
    if kind != "trial":
        telegram_alert(("Recovered: " if kind == "closed" else "ALERT: ") + text)


def _probe_ok(name):
    return _state(name) != "down"


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _q(sql, args=(), write=False):
    conn = _d["db"].get_db_connection()
    try:
        cur = conn.execute(sql, args)
        if write:
            conn.commit()
            return cur.rowcount
        names = [x[0] for x in cur.description]
        return [dict(zip(names, tuple(r))) for r in cur.fetchall()]
    finally:
        conn.close()


def get_setting(key):
    r = _q("SELECT value FROM monitor_settings WHERE key = ?", (key,))
    return r[0]["value"] if r else DEFAULTS.get(key, "")


def set_setting(key, value, who="admin"):
    _q("INSERT INTO monitor_settings (key, value, updated_by, updated_at) VALUES (?,?,?,?) "
       "ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_by = excluded.updated_by, updated_at = excluded.updated_at",
       (key, str(value), who, _now().strftime(FMT)), write=True)


def _claim(key, seconds):
    """True for exactly one caller per period, even with several server workers."""
    now = time.time()
    _q("INSERT OR IGNORE INTO monitor_settings (key, value, updated_at) VALUES (?, '0', ?)", (key, _now().strftime(FMT)), write=True)
    return _q("UPDATE monitor_settings SET value = ? WHERE key = ? AND CAST(value AS REAL) < ?",
              (str(now), key, now - seconds), write=True) == 1


# ------------------------------------------------------------------ probes
def _timed(fn):
    t = time.time()
    try:
        ok, note = fn()
    except Exception as e:
        ok, note = False, f"{type(e).__name__}: {str(e)[:120]}"
    return bool(ok), note, int((time.time() - t) * 1000)


def _probe_reloadly():
    platform = _d.get("platform")
    if platform is None:
        return None
    def operators():
        rows = platform.api._make_request("GET", "/operators/countries/NG")
        return bool(rows), "no Nigerian operators returned"
    def balance():
        r = platform.get_balance()
        return not (isinstance(r, dict) and r.get("error")), str((r or {}).get("error") or "")[:120]
    return {"login and operators": operators, "balance": balance}


def _probe_vtpass(adapter):
    def balance():
        return adapter.balance() is not None, "balance not returned"
    def plans():
        return bool(adapter.plans("mtn")), "no products returned"
    return {"balance": balance, "products": plans}


def _probe_monnify(adapter):
    def products():
        adapter._cache.clear()      # ask Monnify itself, not the saved one-hour copy
        return bool(adapter.plans("mtn")), "no products returned"
    return {"login and products": products}


def run_probes():
    """One round of free checks. Records one row per provider and raises an event when a provider changes state."""
    import net365_providers as NP
    O = _d["orch"]
    checks = {}
    try:
        for name, p in O._d["sells"]().items():
            if not p["configured"]:
                continue
            if name == "reloadly":
                c = _probe_reloadly()
            elif name == "vtpass":
                c = _probe_vtpass(NP._registry()[name])
            elif name == "monnify":
                c = _probe_monnify(NP._registry()[name])
            else:
                c = None
            if c:
                checks[name] = c
    except Exception:
        log.exception("could not list processors for probing")
    now = _now().strftime(FMT)
    for name, group in checks.items():
        results = {label: _timed(fn) for label, fn in group.items()}
        failed = {k: v for k, v in results.items() if not v[0]}
        ok = not failed
        note = "; ".join(f"{k}: {v[1] or 'failed'}" for k, v in failed.items())[:300]
        _q("INSERT INTO provider_probes (provider, ok, latency_ms, message, created_at) VALUES (?,?,?,?,?)",
           (name, int(ok), sum(v[2] for v in results.values()), note, now), write=True)
        _track_state(name, note)
    _q("DELETE FROM provider_probes WHERE created_at < ?", ((_now() - timedelta(days=30)).strftime(FMT),), write=True)
    return list(checks)


def _state(name):
    rows = _q("SELECT ok FROM provider_probes WHERE provider = ? ORDER BY id DESC LIMIT 3", (name,))
    if len(rows) < 3:
        return "unknown" if not rows else ("healthy" if rows[0]["ok"] else "degraded")
    oks = sum(r["ok"] for r in rows)
    return "healthy" if oks == 3 else "down" if oks == 0 else "degraded"


def _track_state(name, note):
    new, key = _state(name), "state_" + name
    old = get_setting(key) or "unknown"
    if new == old:
        return
    set_setting(key, new, "monitor")
    if "unknown" in (old, new) or {old, new} == {"healthy", "degraded"}:
        return
    text = f"{name} is now {new.upper()} (was {old})" + (f": {note}" if note else "")
    _q("INSERT INTO monitor_events (provider, kind, message, created_at) VALUES (?,?,?,?)",
       (name, new, text[:300], _now().strftime(FMT)), write=True)
    log.warning("PROVIDER HEALTH %s", text)
    try:
        if _d["alert"]:
            _d["alert"](text)
    except Exception:
        log.exception("alert hook failed")


# ------------------------------------------------------------------ gap-fillers
def _spent_today():
    day = _now().strftime("%Y-%m-%d 00:00:00")
    r = _q("SELECT IFNULL(SUM(amount), 0) AS n FROM canary_runs WHERE created_at >= ? AND status IN ('success', 'pending')", (day,))
    return int(r[0]["n"])


def _last_activity():
    """(provider, network) -> latest real order or gap-filler time."""
    last = {}
    def put(provider, network, at):
        if at and at > last.get((provider, network), ""):
            last[(provider, network)] = at
    for r in _q("SELECT provider, network, MAX(created_at) AS at FROM provider_attempts "
                "WHERE service = 'airtime' AND reference NOT LIKE 'TEST-%' GROUP BY provider, network"):
        put(r["provider"], r["network"], r["at"])
    for r in _q("SELECT network, MAX(created_at) AS at FROM reloadly_attempts WHERE service = 'airtime' "
                "AND IFNULL(reference, '') NOT LIKE 'TEST-%' GROUP BY network"):
        put("reloadly", r["network"], r["at"])
    for r in _q("SELECT provider, network, MAX(created_at) AS at FROM canary_runs GROUP BY provider, network"):
        put(r["provider"], r["network"], r["at"])
    return last


def gapfill_once():
    """At most one small purchase. Returns a note saying what happened, or None when nothing was due."""
    import net365_providers as NP
    O = _d["orch"]
    if get_setting("gapfill_enabled") != "1" or os.getenv("MONITOR_GAPFILL_ALLOWED", "1") == "0":
        return None
    try:
        amount = int(get_setting("gapfill_amount"))
        cap = int(get_setting("gapfill_daily_cap"))
        idle = float(get_setting("gapfill_idle_hours"))
    except ValueError:
        return None
    if _spent_today() + amount > cap:
        return "daily cap reached"
    last, now, best = _last_activity(), _now(), None
    for name, p in O._d["sells"]().items():
        if not (p["configured"] and p["switched_on"] and "airtime" in p["services"]) or O.in_maintenance(name):
            continue
        if name not in ("reloadly", "vtpass", "monnify") or _state(name) == "down":
            continue
        for net in NETWORKS:
            phone = NP.local_number(get_setting("gapfill_phone_" + net))
            if not phone:
                continue
            at = last.get((name, net))
            quiet = (now - datetime.strptime(at, FMT)).total_seconds() / 3600 if at else 9999
            if quiet >= idle and (best is None or quiet > best[0]):
                best = (quiet, name, net, phone)
    if not best:
        return None
    _, name, net, phone = best
    most = O.RELOADLY_TEST_MAX_NGN if name == "reloadly" else O.TEST_MAX_NGN
    started = time.time()
    with _d["app"].app_context():
        answer = _d["perform"](name, net, phone, min(amount, most), "auto gap-filler")
    resp = answer[0] if isinstance(answer, tuple) else answer
    j = resp.get_json() or {}
    status = j.get("status") if j.get("success") else "skipped"
    message = (j.get("message") or j.get("error") or "")[:200]
    _q("INSERT INTO canary_runs (provider, network, amount, reference, status, message, latency_ms, created_at) VALUES (?,?,?,?,?,?,?,?)",
       (name, net, min(amount, most), j.get("reference") or "", status or "unknown", message, int((time.time() - started) * 1000),
        now.strftime(FMT)), write=True)
    log.warning("GAP-FILLER %s %s N%s: %s %s", name, net, amount, status, message)
    return f"{name} {net}: {status}"


def _loop(interval):
    time.sleep(20)
    while True:
        try:
            if _claim("probe_run", interval * 0.8):
                run_probes()
            if _claim("gapfill_run", 590):
                gapfill_once()
        except Exception:
            log.exception("monitor loop error")
        time.sleep(30)


# ------------------------------------------------------------------ report and routes
def report(days):
    import net365_providers as NP
    O = _d["orch"]
    since = (_now() - timedelta(days=days)).strftime(FMT)
    day = (_now() - timedelta(days=1)).strftime(FMT)
    week = (_now() - timedelta(days=7)).strftime(FMT)
    real = {}
    for r in O.performance(1)[0]:
        if not r["network"] and r["service"] == "airtime":
            real[r["provider"]] = {"orders": r["attempts"], "success_rate": r["success_rate"],
                                   "typical_seconds": r["typical_seconds"], "slow_seconds": r["slow_seconds"]}
    out = []
    for name, p in O._d["sells"]().items():
        rows = _q("SELECT ok, latency_ms, message, created_at FROM provider_probes WHERE provider = ? AND created_at >= ? ORDER BY id", (name, week))
        d1 = [r for r in rows if r["created_at"] >= day]
        times = sorted(r["latency_ms"] for r in d1 if r["ok"])
        fails = [r for r in rows if not r["ok"]]
        runs = _q("SELECT status FROM canary_runs WHERE provider = ? AND created_at >= ? AND status IN ('success','failed','pending')", (name, since))
        out.append({
            "id": name, "label": p["label"], "probed": bool(rows), "state": _state(name) if rows else "not probed",
            "uptime_24h": round(100 * sum(r["ok"] for r in d1) / len(d1), 1) if d1 else None,
            "uptime_7d": round(100 * sum(r["ok"] for r in rows) / len(rows), 1) if rows else None,
            "typical_ms": times[len(times) // 2] if times else None,
            "slow_ms": times[min(len(times) - 1, int(0.95 * len(times)))] if times else None,
            "last_ok_at": next((r["created_at"] for r in reversed(rows) if r["ok"]), None),
            "last_failure": ({"at": fails[-1]["created_at"], "message": fails[-1]["message"]} if fails else None),
            "real_orders_24h": real.get(name), "breaker": NP.breaker_status(name),
            "gapfill": {"runs": len(runs), "delivered": sum(1 for r in runs if r["status"] == "success"),
                        "failed": sum(1 for r in runs if r["status"] == "failed")},
        })
    s = {k: get_setting(k) for k in DEFAULTS}
    s["phones"] = {n: ("…" + get_setting("gapfill_phone_" + n)[-4:] if get_setting("gapfill_phone_" + n) else "") for n in NETWORKS}
    return {"success": True, "days": days, "providers": out, "settings": s, "spent_today": _spent_today(),
            "gapfill_allowed": os.getenv("MONITOR_GAPFILL_ALLOWED", "1") != "0", "interval": _d["interval"], "alerts": alert_status(),
            "runs": _q("SELECT provider, network, amount, status, message, created_at FROM canary_runs ORDER BY id DESC LIMIT 15"),
            "events": _q("SELECT provider, kind, message, created_at FROM monitor_events ORDER BY id DESC LIMIT 15")}


def set_alert_hook(fn):
    """fn(text) is called when a provider goes down or recovers (for example a Telegram or email sender)."""
    _d["alert"] = fn


def init_monitor(app, db, admin_required, platform=None):
    import net365_orchestration as O
    import net365_providers as NP
    _d.update(db=db, app=app, platform=platform, orch=O, interval=max(60, int(os.getenv("MONITOR_PROBE_SECONDS", "300") or 300)))
    _d["perform"] = O._d["perform_test"]
    if _d["alert"] is None:
        _d["alert"] = telegram_alert
    NP._hooks["on_breaker"] = _breaker_event
    NP._hooks["probe_ok"] = _probe_ok
    for sql in ("""CREATE TABLE IF NOT EXISTS provider_probes (id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL,
                   ok INTEGER NOT NULL, latency_ms INTEGER, message TEXT, created_at TEXT NOT NULL)""",
                "CREATE INDEX IF NOT EXISTS idx_probes ON provider_probes (provider, created_at)",
                """CREATE TABLE IF NOT EXISTS monitor_settings (key TEXT PRIMARY KEY, value TEXT, updated_by TEXT, updated_at TEXT)""",
                """CREATE TABLE IF NOT EXISTS monitor_events (id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT, kind TEXT,
                   message TEXT, created_at TEXT NOT NULL)""",
                """CREATE TABLE IF NOT EXISTS canary_runs (id INTEGER PRIMARY KEY AUTOINCREMENT, provider TEXT NOT NULL, network TEXT,
                   amount INTEGER, reference TEXT, status TEXT, message TEXT, latency_ms INTEGER, created_at TEXT NOT NULL)"""):
        _q(sql, write=True)

    def who():
        from flask import g
        u = getattr(g, "current_user", None) or {}
        return str(u.get("email") or getattr(g, "current_user_id", "") or "admin")[:80]

    @admin_required
    def overview():
        return jsonify(report(max(1, min(request.args.get("days", 7, type=int), 30))))

    @admin_required
    def probe_now():
        if not _claim("probe_manual", 20):
            return jsonify({"success": False, "error": "Probes ran a moment ago"}), 429
        return jsonify({"success": True, "probed": run_probes()})

    @admin_required
    def settings():
        j = request.get_json(silent=True) or {}
        try:
            if "gapfill_amount" in j and not 50 <= int(j["gapfill_amount"]) <= 200:
                raise Refused("Amount must be N50 to N200")
            if "gapfill_daily_cap" in j and not 0 <= int(j["gapfill_daily_cap"]) <= 5000:
                raise Refused("Daily cap must be N0 to N5000")
            if "gapfill_idle_hours" in j and not 0.5 <= float(j["gapfill_idle_hours"]) <= 48:
                raise Refused("Idle time must be 0.5 to 48 hours")
            for n in NETWORKS:
                if j.get("gapfill_phone_" + n) and not NP.local_number(str(j["gapfill_phone_" + n])):
                    raise Refused(f"{n.upper()} number is not a Nigerian number")
        except (ValueError, TypeError) as e:
            return jsonify({"success": False, "error": str(e) if isinstance(e, Refused) else "Check the numbers entered"}), 400
        if j.get("gapfill_enabled") == "1":
            if j.get("confirm") != "ENABLE":
                return jsonify({"success": False, "error": "Type ENABLE to turn on live purchases"}), 400
            if os.getenv("MONITOR_GAPFILL_ALLOWED", "1") == "0":
                return jsonify({"success": False, "error": "Gap-fillers are disabled on this server (MONITOR_GAPFILL_ALLOWED=0)"}), 400
        for k in list(DEFAULTS) + ["gapfill_phone_" + n for n in NETWORKS]:
            if k in j:
                set_setting(k, str(j[k]).strip(), who())
        log.warning("MONITOR settings changed by %s: enabled=%s", who(), get_setting("gapfill_enabled"))
        return jsonify({"success": True})

    @admin_required
    def breaker():
        j = request.get_json(silent=True) or {}
        name = str(j.get("provider") or "")
        if name not in O._d["sells"]():
            return jsonify({"success": False, "error": "Choose a provider"}), 400
        NP.breaker_reset(name)
        log.warning("BREAKER for %s reset by %s", name, who())
        _q("INSERT INTO monitor_events (provider, kind, message, created_at) VALUES (?,?,?,?)",
           (name, "breaker_reset", f"{name} put back in service by {who()}", _now().strftime(FMT)), write=True)
        return jsonify({"success": True})

    @admin_required
    def alert_test():
        if not alert_status()["ready"]:
            return jsonify({"success": False, "error": "Set TELEGRAM_BOT_TOKEN and PROVIDER_ALERT_CHAT_IDS in the server environment, then restart"}), 400
        telegram_alert("Test alert from the provider monitor. If you can read this, alerts work.", force=True)
        return jsonify({"success": True})

    base = "/api/admin/monitor"
    app.add_url_rule(base + "/breaker", "mon_breaker", breaker, methods=["POST"])
    app.add_url_rule(base + "/alert-test", "mon_alert_test", alert_test, methods=["POST"])
    app.add_url_rule(base, "mon_overview", overview, methods=["GET"])
    app.add_url_rule(base + "/probe", "mon_probe", probe_now, methods=["POST"])
    app.add_url_rule(base + "/settings", "mon_settings", settings, methods=["POST"])
    if os.getenv("MONITOR_ENABLED", "1") != "0":
        threading.Thread(target=_loop, args=(_d["interval"],), daemon=True, name="net365-monitor").start()
