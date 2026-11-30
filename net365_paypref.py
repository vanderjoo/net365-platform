"""Remembers the payment method each customer used last, so every channel (website, mobile page, utilities page, Telegram, WhatsApp)
can show it first. One row per user in SQLite; shared by all channels because it is keyed by the Net365 account."""
import logging
from datetime import datetime, timezone

from flask import jsonify, request

logger = logging.getLogger(__name__)
METHODS = ("wallet", "paystack", "opay", "monnify", "flutterwave", "stripe")
_d = {}


def _conn():
    return _d["db"].get_db_connection()


def _schema():
    c = _conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS gateway_config (name TEXT PRIMARY KEY, on_off INTEGER, position INTEGER)")
        c.execute("CREATE TABLE IF NOT EXISTS payment_pref (user_id INTEGER PRIMARY KEY, method TEXT NOT NULL, updated_at TEXT NOT NULL)")
        c.commit()
    finally:
        c.close()


def save_channel(reference, channel):
    """How a paid transaction was paid (card, bank transfer, USSD...) as reported by the gateway at verification."""
    try:
        c = _conn()
        try:
            c.execute("CREATE TABLE IF NOT EXISTS tx_channel (reference TEXT PRIMARY KEY, channel TEXT)")
            c.execute("INSERT OR REPLACE INTO tx_channel (reference, channel) VALUES (?,?)", (str(reference), str(channel)[:40]))
            c.commit()
        finally:
            c.close()
    except Exception:
        logger.debug("channel not saved", exc_info=True)


def channels_for(references):
    refs = [str(r) for r in references if r]
    if not refs:
        return {}
    try:
        c = _conn()
        try:
            c.execute("CREATE TABLE IF NOT EXISTS tx_channel (reference TEXT PRIMARY KEY, channel TEXT)")
            q = ",".join("?" * len(refs))
            return {r[0]: r[1] for r in c.execute(f"SELECT reference, channel FROM tx_channel WHERE reference IN ({q})", refs)}
        finally:
            c.close()
    except Exception:
        return {}


def remember(user_id, method):
    m = str(method or "").lower()
    if m not in METHODS or not user_id:
        return False
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO payment_pref (user_id, method, updated_at) VALUES (?,?,?) "
                      "ON CONFLICT(user_id) DO UPDATE SET method=excluded.method, updated_at=excluded.updated_at",
                      (int(user_id), m, datetime.now(timezone.utc).isoformat()))
            c.commit()
        finally:
            c.close()
        return True
    except Exception:
        logger.warning("payment preference not saved", exc_info=True)
        return False


def preferred(user_id):
    try:
        c = _conn()
        try:
            r = c.execute("SELECT method FROM payment_pref WHERE user_id=?", (int(user_id),)).fetchone()
            return (r[0] if r else "") or ""
        finally:
            c.close()
    except Exception:
        return ""


GATEWAYS = (("monnify", "Monnify"), ("paystack", "Paystack"), ("opay", "OPay"), ("flutterwave", "Flutterwave"), ("stripe", "Stripe"))


def _cfg():
    """{name: (switch 1/0/None, position)} from the admin switchboard."""
    try:
        c = _conn()
        try:
            return {r[0]: (r[1], r[2]) for r in c.execute("SELECT name, on_off, position FROM gateway_config")}
        finally:
            c.close()
    except Exception:
        return {}


def switched_off(name):
    v = _cfg().get(name)
    return bool(v and v[0] == 0)


def order():
    cfg, base = _cfg(), [g[0] for g in GATEWAYS]
    return sorted(base, key=lambda n: (cfg.get(n, (None, None))[1] if cfg.get(n, (None, None))[1] is not None else base.index(n), base.index(n)))


def off_list():
    return [n for n, (sw, _p) in _cfg().items() if sw == 0]


def init_paypref(app, db, login_required, get_user_id, admin_required=None):
    """login_required: the app's decorator. get_user_id(): returns the signed-in user's id."""
    _d["db"] = db
    _schema()

    # Every gateway payment that is started is remembered automatically (the pending-transaction row has the user and gateway).
    orig = getattr(db, "create_pending", None)
    if orig and not getattr(orig, "_paypref", False):
        def wrapped(*a, **kw):
            out = orig(*a, **kw)
            try:
                remember(kw.get("user_id"), kw.get("provider"))
            except Exception:
                pass
            return out
        wrapped._paypref = True
        db.create_pending = wrapped

    @app.route("/api/payment/preferred", methods=["GET"])
    @login_required
    def paypref_get():
        resp = jsonify({"success": True, "method": preferred(get_user_id())})
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.route("/api/payment/preferred", methods=["POST"])
    @login_required
    def paypref_set():
        m = str((request.get_json(silent=True) or {}).get("method") or "").lower()
        ok = remember(get_user_id(), m)
        return jsonify({"success": ok}), (200 if ok else 400)

    # OPay / Monnify count as enabled only when their keys are set AND the admin switch is not OFF.
    for modname in ("net365_opay", "net365_monnify"):
        try:
            mod = __import__(modname)
            if not getattr(mod.enabled, "_gw", False):
                base_enabled, name = mod.enabled, modname.split("_")[1]

                def make(be, nm):
                    def enabled(*a, **k):
                        return bool(be(*a, **k)) and not switched_off(nm)
                    enabled._gw = True
                    return enabled
                mod.enabled = make(base_enabled, name)
        except Exception:
            logger.warning("gateway switch not applied to %s", modname, exc_info=True)

    @app.route("/api/payment/gateways", methods=["GET"])
    def gateways_public():
        resp = jsonify({"success": True, "order": order(), "off": off_list()})
        resp.headers["Cache-Control"] = "no-store"
        return resp

    if admin_required:
        @app.route("/api/admin/gateways", methods=["GET"])
        @admin_required
        def gateways_admin():
            cfg, rows = _cfg(), []
            conf = {}
            try:
                import net365_opay as o, net365_monnify as m
                conf = {"opay": bool(o.configured()), "monnify": bool(m.configured() if hasattr(m, "configured") else m.enabled())}
            except Exception:
                pass
            labels = dict(GATEWAYS)
            for i, n in enumerate(order()):
                sw = cfg.get(n, (None, None))[0]
                rows.append({"name": n, "label": labels[n], "position": i + 1, "on": sw != 0, "configured": conf.get(n, True)})
            return jsonify({"success": True, "gateways": rows})

        @app.route("/api/admin/gateways/switch", methods=["POST"])
        @admin_required
        def gateways_switch():
            d = request.get_json(silent=True) or {}
            n = str(d.get("name") or "").lower()
            if n not in dict(GATEWAYS):
                return jsonify({"success": False, "error": "Unknown gateway"}), 400
            if not d.get("on") and n == "paystack" and len([g for g in order() if g not in off_list()]) <= 1:
                return jsonify({"success": False, "error": "Keep at least one gateway on."}), 400
            c = _conn()
            try:
                c.execute("INSERT INTO gateway_config (name,on_off,position) VALUES (?,?,NULL) ON CONFLICT(name) DO UPDATE SET on_off=excluded.on_off", (n, 1 if d.get("on") else 0))
                c.commit()
            finally:
                c.close()
            return jsonify({"success": True})

        @app.route("/api/admin/gateways/order", methods=["POST"])
        @admin_required
        def gateways_order():
            names = [str(x).lower() for x in ((request.get_json(silent=True) or {}).get("order") or [])]
            valid = [n for n in names if n in dict(GATEWAYS)]
            c = _conn()
            try:
                for i, n in enumerate(valid):
                    c.execute("INSERT INTO gateway_config (name,on_off,position) VALUES (?,NULL,?) ON CONFLICT(name) DO UPDATE SET position=excluded.position", (n, i))
                c.commit()
            finally:
                c.close()
            return jsonify({"success": True, "order": order()})
