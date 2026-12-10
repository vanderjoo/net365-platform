"""Provider orchestration, step 1 and 2: honest measurement for every processor, and manual control.

Manual control (does not change scoring or the automatic order):
  LOCK         one service uses ONLY the chosen processor. No standby: if it cannot take the order, the order fails and
               follows the normal refund path.
  MAINTENANCE  a processor takes no new orders (all services) until the time given, or until released.
Requery and reconciliation of orders already sent are never blocked.

Measurement: router suppliers are read from provider_attempts; Reloadly attempts are recorded in reloadly_attempts.
Times are UTC.
"""
import logging
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from flask import jsonify, request

log = logging.getLogger("net365.orchestration")
_d = {}
_local = threading.local()
FMT = "%Y-%m-%d %H:%M:%S"
SERVICES = ("airtime", "data", "tv", "electricity", "education", "insurance")
NETWORKS = ("mtn", "airtel", "glo", "9mobile")
TEST_MAX_NGN = 200
RELOADLY_TEST_MAX_NGN = 500       # Reloadly's operator minimums are in dollars and can be above N200


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _query(sql, args=(), write=False):
    conn = _d["db"].get_db_connection()
    try:
        cur = conn.execute(sql, args)
        if write:
            conn.commit()
            return []
        names = [x[0] for x in cur.description]
        return [dict(zip(names, tuple(row))) for row in cur.fetchall()]
    finally:
        conn.close()


# ------------------------------------------------------------------ manual control
def controls():
    """Active controls. Expired ones are ignored (and stay listed in the audit table)."""
    if not _d:
        return []
    try:
        return _query("SELECT id, kind, target, provider, reason, created_by, created_at, expires_at FROM provider_controls "
                      "WHERE released_at IS NULL AND (expires_at IS NULL OR expires_at > ?)", (_now().strftime(FMT),))
    except Exception:
        log.exception("could not read provider controls; automatic routing continues")
        return []


def blocked(provider, service):
    """True when manual control forbids sending a NEW order for `service` to `provider`."""
    if getattr(_local, "testing", None) == provider:
        return False            # an admin test order is allowed to reach a processor under maintenance
    for c in controls():
        if c["kind"] == "maintenance" and c["provider"] == provider:
            return True
        if c["kind"] == "lock" and c["target"] == service and c["provider"] != provider:
            return True
    return False


def testing(provider):
    return getattr(_local, "testing", None) == provider


def locked_to(service):
    return next((c["provider"] for c in controls() if c["kind"] == "lock" and c["target"] == service), None)


# ------------------------------------------------------------------ the Reloadly choke point (control + measurement)
UNAVAILABLE = "This service is temporarily unavailable. Please try again later."
_billers = {}


def in_maintenance(provider):
    return any(c["kind"] == "maintenance" and c["provider"] == provider for c in controls())


def _held(service, nigeria):
    # maintenance stops everything; a lock only concerns Nigerian orders (the router cannot serve other countries)
    if testing("reloadly"):
        return False            # an admin test order
    return in_maintenance("reloadly") or (nigeria and blocked("reloadly", service))


def _record(reference, service, network, status, fault, message, started):
    try:
        _query("INSERT INTO reloadly_attempts (reference, service, network, status, fault, message, latency_ms, created_at) "
               "VALUES (?,?,?,?,?,?,?,?)", (str(reference or "")[:80], service, network, status, fault, str(message or "")[:200],
                                            int((time.time() - started) * 1000), _now().strftime(FMT)), write=True)
    except Exception:
        log.warning("could not record the Reloadly attempt", exc_info=True)


def _classify(result):
    r = result if isinstance(result, dict) else {}
    state = str(r.get("status") or "").upper()
    message = r.get("message") or r.get("error") or ""
    taken = r.get("transactionId") or r.get("id")
    if state in ("FAILED", "ERROR", "REFUNDED") or (r.get("error") and not taken):
        ours = str(r.get("error") or "").startswith("Invalid")      # bad number / amount: not Reloadly's fault
        return "failed", 0 if ours else 1, message
    if state == "SUCCESSFUL":
        return "success", 0, ""
    if taken:
        return "accepted", 0, ""        # asynchronous order: taken, delivery not confirmed here
    return "pending", 0, message


def _raised(e):
    """A definite refusal is a failure; anything else leaves the outcome unknown."""
    code = getattr(getattr(e, "response", None), "status_code", None)
    never_sent = any(m in str(e) for m in ("Failed to establish a new connection", "Name or service not known",
                                           "Temporary failure in name resolution", "ConnectTimeout", "NameResolutionError",
                                           "Failed to resolve", "getaddrinfo failed", "auth.reloadly.com"))
    definite = (code is not None and (code < 500 or code in (502, 503))) or never_sent
    return ("failed" if definite else "pending"), 1


def _why(e):
    """Reloadly's own reason (errorCode and message) when it sent one: the exception text alone only has the status."""
    response = getattr(e, "response", None)
    try:
        body = response.json()
        parts = [str(body.get(k)) for k in ("errorCode", "message") if body.get(k)]
        if parts:
            return f"{response.status_code} " + ": ".join(parts)
    except Exception:
        pass
    return str(e)


def _refusal():
    return {"status": "FAILED", "blocked": True, "error": UNAVAILABLE, "message": UNAVAILABLE}


def guard_topup(send, a):
    """`a` = make_topup's arguments by name. Anything wrong in here must not stop a sale, only a real block does."""
    if not _d:
        return send()
    phone = a.get("recipient_phone") or {}
    nigeria = str(phone.get("countryCode") or "").upper() == "NG"
    if _held("airtime", nigeria):
        log.warning("Reloadly top-up held back by manual control: %s", a.get("custom_identifier"))
        return _refusal()
    reference, network = str(a.get("custom_identifier") or ""), ""
    for prefix in ("wallet-topup-", "topup-", "bulk-"):
        if reference.startswith(prefix):
            reference = reference[len(prefix):]
            break
    if not nigeria:
        return send()
    try:
        import net365_providers as NP
        network = NP.network_for("", NP.local_number(phone.get("number")) or phone.get("number")) or ""
    except Exception:
        pass
    gated = not testing("reloadly") and not reference.startswith("TEST-")
    if gated:
        try:
            import net365_providers as NP
            if not NP._breaker_trial("reloadly"):
                log.warning("Reloadly top-up not sent: paused by the circuit breaker: %s", a.get("custom_identifier"))
                return _refusal()
        except Exception:
            log.warning("breaker check failed; sending normally", exc_info=True)
    started = time.time()
    try:
        result = send()
    except Exception as e:
        status, fault = _raised(e)
        _record(reference, "airtime", network, status, fault, _why(e), started)
        if gated:
            _trip(status, fault, _why(e))
        raise
    state, fault, message = _classify(result)
    _record(reference, "airtime", network, state, fault, message, started)
    if gated:
        _trip(state, fault, message)
    return result


def _trip(state, fault, message):
    """Tell the circuit breaker how a Reloadly order ended. Unknown outcomes (pending) change nothing."""
    try:
        import net365_providers as NP
        if state in ("success", "accepted"):
            NP._breaker_record("reloadly", True, False)
        elif state == "failed":
            NP._breaker_record("reloadly", False, bool(fault), message)
    except Exception:
        log.warning("could not update the Reloadly breaker", exc_info=True)


def _biller(platform, biller_id):
    """(service, nigeria) for a Reloadly biller, or None when Reloadly would not say."""
    key = str(biller_id)
    if key not in _billers:
        try:
            b = platform.get_utility_biller_by_id(biller_id) or {}
        except Exception:
            b = {}
        kind = str(b.get("type") or "").upper()
        if not kind:
            return None
        service = "electricity" if kind.startswith("ELECTRICITY") else "tv" if kind.startswith("TV") else "utility"
        _billers[key] = (service, str(b.get("countryCode") or "").upper() == "NG")
    return _billers[key]


def guard_utility(send, platform, a):
    if not _d:
        return send()
    info = _biller(platform, a.get("biller_id"))
    service, nigeria = info or ("utility", False)
    locks = [c for c in controls() if c["kind"] == "lock" and c["target"] == "electricity" and c["provider"] != "reloadly"]
    # unknown biller while electricity is locked elsewhere: hold it rather than guess
    if in_maintenance("reloadly") or (locks and (info is None or (service == "electricity" and nigeria))):
        log.warning("Reloadly bill payment held back by manual control: %s", a.get("reference_id"))
        return _refusal()
    reference = str(a.get("reference_id") or "")
    for prefix in ("wallet-util-", "util-"):
        if reference.startswith(prefix):
            reference = reference[len(prefix):]
            break
    started = time.time()
    try:
        result = send()
    except Exception as e:
        _record(reference, service, "", *_raised(e), _why(e), started)
        raise
    _record(reference, service, "", *_classify(result), started)
    return result


def _percentile(values, p):
    if not values:
        return None
    v = sorted(values)
    return round(v[min(len(v) - 1, int(round(p * (len(v) - 1))))] / 1000.0, 1)


def performance(days):
    since = (_now() - timedelta(days=days)).strftime(FMT)
    rows = _query("SELECT provider, service, network, status, fault, code, message, latency_ms, reference FROM provider_attempts "
                  "WHERE created_at >= ? AND reference NOT LIKE 'TEST-%'", (since,))
    reloadly = _query("SELECT 'reloadly' AS provider, service, network, status, fault, '' AS code, message, latency_ms, reference "
                      "FROM reloadly_attempts WHERE created_at >= ? AND IFNULL(reference, '') NOT LIKE 'TEST-%'", (since,))
    # An accepted order that Net365 later marked as not delivered is a failure, not a success.
    if reloadly and _query("SELECT 1 AS x FROM sqlite_master WHERE name = 'transactions'"):
        bad = {r["reference"] for r in _query(
            "SELECT reference FROM transactions WHERE status IN ('failed','fulfillment_failed','refunded') AND created_at >= ?", (since,))}
        for r in reloadly:
            if r["status"] == "accepted" and r["reference"] in bad:
                r["status"], r["fault"] = "failed", 1
    groups, reasons = {}, {}
    for r in rows + reloadly:
        service = r["service"] or "other"
        network = r["network"] if service in ("airtime", "data") else ""
        for key in {(service, r["provider"], ""), (service, r["provider"], network or "")}:
            g = groups.setdefault(key, {"attempts": 0, "delivered": 0, "accepted": 0, "pending": 0,
                                        "provider_failed": 0, "other_failed": 0, "times": []})
            g["attempts"] += 1
            if r["status"] == "success":
                g["delivered"] += 1
            elif r["status"] == "accepted":
                g["accepted"] += 1
            elif r["status"] == "failed":
                g["provider_failed" if r["fault"] else "other_failed"] += 1
            else:
                g["pending"] += 1
            if r["latency_ms"] is not None and r["status"] in ("success", "accepted"):
                g["times"].append(r["latency_ms"])
        if r["status"] == "failed":
            text = " ".join(x for x in (r["code"], r["message"]) if x)[:140] or "no reason given"
            k = (r["provider"], service, text)
            reasons[k] = reasons.get(k, 0) + 1
    out = []
    for (service, provider, network), g in sorted(groups.items()):
        times = g.pop("times")
        good = g["delivered"] + g["accepted"]
        judged = good + g["provider_failed"]
        out.append({"service": service, "provider": provider, "network": network, **g,
                    "success_rate": round(100 * good / judged, 1) if judged else None,
                    "typical_seconds": _percentile(times, 0.5), "slow_seconds": _percentile(times, 0.95)})
    top = sorted(({"provider": p, "service": s, "reason": t, "count": n} for (p, s, t), n in reasons.items()),
                 key=lambda x: -x["count"])[:15]
    return out, top


# ------------------------------------------------------------------ routes
def reloadly_operator(platform, network):
    """Reloadly's own airtime operator for a Nigerian network, from its country list. Never a hard-coded number."""
    names = {"mtn": ("mtn",), "airtel": ("airtel",), "glo": ("glo",), "9mobile": ("9mobile", "etisalat", "t2")}[network]
    for op in platform.get_operators_by_country("NG") or []:
        name = str(op.get("name") or "").lower()
        if any(op.get(k) for k in ("bundle", "data", "pin", "comboProduct")):
            continue
        # 49-52 come from app.py's built-in list, used when Reloadly cannot be reached: they are not Reloadly's numbers
        if any(name.startswith(n) for n in names) and (op.get("operatorId") or op.get("id")) not in (None, 49, 50, 51, 52):
            return op
    return None


def init_orchestration(app, db, admin_required, platform=None):
    _d["db"], _d["platform"] = db, platform
    _query("""CREATE TABLE IF NOT EXISTS provider_controls (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL,
              target TEXT NOT NULL, provider TEXT NOT NULL, reason TEXT NOT NULL, created_by TEXT, created_at TEXT NOT NULL,
              expires_at TEXT, released_at TEXT, released_by TEXT)""", write=True)
    _query("""CREATE TABLE IF NOT EXISTS reloadly_attempts (id INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT,
              service TEXT NOT NULL, network TEXT, status TEXT NOT NULL, fault INTEGER DEFAULT 0, message TEXT,
              latency_ms INTEGER, created_at TEXT NOT NULL)""", write=True)
    import net365_providers as NP
    import net365_routing as NR
    NP._ensure_schema()

    def who():
        from flask import g
        u = getattr(g, "current_user", None) or {}
        return str(u.get("email") or getattr(g, "current_user_id", "") or "admin")[:80]

    def sells():
        """Live processors from local settings only. No balance lookups: a slow provider must not slow these controls."""
        out = {}
        rl = NP._reloadly_state()
        if rl:
            out["reloadly"] = rl
        for n in NP._processor_names():
            a = NP._registry()[n]
            if isinstance(a, NP.StubAdapter):
                continue
            out[n] = {"id": n, "label": NP.PROCESSOR_LABEL.get(n, n.title()), "kind": "live", "configured": bool(a.configured()),
                      "switched_on": NP.provider_switch(n), "paused": NP._breaker_open(n),
                      "services": [s for s in NP.SUPPLIER_SERVICES + ("insurance",) if NP.adapter_serves(a, s)]}
        return out

    def bad(message, code=400):
        return jsonify({"success": False, "error": message}), code

    @admin_required
    def overview():
        days = max(1, min(request.args.get("days", 7, type=int), 90))
        rows, reasons = performance(days)
        procs = [{"id": p["id"], "label": p["label"], "configured": p["configured"], "switched_on": p["switched_on"],
                  "paused": p["paused"], "services": p["services"],
                  "discount_pct": None if p["id"] == "reloadly" else NP._discount_pct(p["id"])} for p in sells().values()]
        return jsonify({"success": True, "days": days, "processors": procs, "performance": rows, "failures": reasons,
                        "controls": controls(), "router_on": NP.enabled(), "test_max": TEST_MAX_NGN, "reloadly_test_max": RELOADLY_TEST_MAX_NGN,
                        "reloadly_test": _d.get("platform") is not None})

    def fresh_catalogues():
        NP._plan_cache.clear()
        NP._cat_cache.clear()

    @admin_required
    def add_control():
        j = request.get_json(silent=True) or {}
        kind, provider = str(j.get("kind", "")), str(j.get("provider", "")).lower()
        target = str(j.get("service", "")).lower() if kind == "lock" else provider
        reason = str(j.get("reason") or "").strip()[:200]
        try:
            minutes = int(j.get("minutes") or 0)
        except (TypeError, ValueError):
            return bad("Duration must be a number of minutes")
        p = sells().get(provider)
        if kind not in ("lock", "maintenance") or not p:
            return bad("Choose a control and a processor")
        if not reason:
            return bad("Give a reason")
        if not 0 <= minutes <= 7 * 24 * 60:
            return bad("Duration must be between 0 and 7 days")
        if kind == "lock":
            if target not in SERVICES or target not in p["services"]:
                return bad(f"{p['label']} does not sell {target}")
            if not (p["configured"] and p["switched_on"]):
                return bad(f"{p['label']} is not set up or is switched off")
            if any(c["kind"] == "maintenance" and c["provider"] == provider for c in controls()):
                return bad(f"{p['label']} is under maintenance")
        now = _now()
        _query("UPDATE provider_controls SET released_at = ?, released_by = ? WHERE kind = ? AND target = ? AND released_at IS NULL",
               (now.strftime(FMT), who(), kind, target), write=True)
        expires = (now + timedelta(minutes=minutes)).strftime(FMT) if minutes else None
        _query("INSERT INTO provider_controls (kind, target, provider, reason, created_by, created_at, expires_at) VALUES (?,?,?,?,?,?,?)",
               (kind, target, provider, reason, who(), now.strftime(FMT), expires), write=True)
        fresh_catalogues()
        log.warning("PROVIDER CONTROL %s %s -> %s until %s by %s: %s", kind, target, provider, expires or "released", who(), reason)
        return jsonify({"success": True})

    @admin_required
    def release(control_id):
        _query("UPDATE provider_controls SET released_at = ?, released_by = ? WHERE id = ? AND released_at IS NULL",
               (_now().strftime(FMT), who(), control_id), write=True)
        fresh_catalogues()
        log.warning("PROVIDER CONTROL %s released by %s", control_id, who())
        return jsonify({"success": True})

    @admin_required
    def preview():
        """Dry run: which processors an order would be offered to now. Sends nothing."""
        service = request.args.get("service", "airtime").lower()
        network = request.args.get("network", "mtn").lower()
        if service not in SERVICES:
            return bad("Unknown service")
        suppliers = [{k: v for k, v in r.items() if k != "_a"} for r in NP.rank(service, network if service in ("airtime", "data") else "")]
        return jsonify({"success": True, "service": service, "locked_to": locked_to(service), "slot_order": NR.order(service),
                        "suppliers": suppliers, "reloadly_blocked": blocked("reloadly", service)})

    @admin_required
    def test_order():
        """A REAL airtime purchase through one chosen processor, with no standby. It costs money on live keys."""
        j = request.get_json(silent=True) or {}
        provider, network = str(j.get("provider", "")).lower(), str(j.get("network", "")).lower()
        phone = str(j.get("phone") or "").strip()
        try:
            amount = int(j.get("amount") or 0)
        except (TypeError, ValueError):
            return bad("Amount must be a whole number")
        if j.get("confirm") != "SEND":
            return bad("Type SEND to confirm a real purchase")
        return perform_test(provider, network, phone, amount, who())

    def perform_test(provider, network, phone, amount, actor):
        """The checks and the purchase. Used by the admin button and by the automatic gap-filler."""
        if provider not in sells():
            return bad("Choose a processor")
        if network not in NETWORKS or not NP.local_number(phone):
            return bad("Enter a Nigerian number and its network")
        most = RELOADLY_TEST_MAX_NGN if provider == "reloadly" else TEST_MAX_NGN
        if not 50 <= amount <= most:
            return bad(f"Test amount must be ₦50 to ₦{most}")
        if provider != "reloadly" and not NP.enabled():
            return bad("The provider router is off (PROVIDER_ROUTER_ENABLED)")
        reference = "TEST-" + uuid.uuid4().hex[:12].upper()
        log.warning("PROVIDER TEST ORDER %s: %s ₦%s via %s by %s", reference, network, amount, provider, actor)
        if provider == "reloadly":
            return reloadly_test(reference, network, NP.local_number(phone), amount)
        _local.testing = provider
        try:
            row = next((r for r in NP.rank("airtime", network) if r["provider"] == provider), None)
            if not row or not row["eligible"]:      # nothing was sent: say exactly why
                why = (row or {}).get("why") or "not available in the router"
                if why == "not configured":
                    why = "not configured: its API keys are missing from the server's environment"
                return bad(f"{sells()[provider]['label']} was not sent the order. Reason: {why}.")
            res = NP.route_purchase(reference=reference, service="airtime", network=network, phone=phone, amount=amount, only=provider)
        finally:
            _local.testing = None
        return jsonify({"success": True, "reference": reference, "status": res.get("status"), "tried": res.get("tried"),
                        "message": res.get("message") or ""})

    def reloadly_test(reference, network, phone, amount):
        """Same call a customer order makes (NGN converted to USD), but synchronous so Reloadly gives a final answer."""
        platform, p = _d.get("platform"), sells()["reloadly"]
        if platform is None:
            return bad("Reloadly testing needs the updated app.py")
        if not (p["configured"] and p["switched_on"]):
            return bad("Reloadly was not sent the order. Reason: it is not set up or is switched off.")
        try:
            op = reloadly_operator(platform, network)
            if not op:
                return bad(f"Nothing was sent: Reloadly's list for Nigeria gave no airtime operator for {network.upper()}")
            operator = op.get("operatorId") or op.get("id")
            usd = round(float(platform.convert_to_usd(amount, "NGN") or 0), 2)
            live = str(platform.credentials.environment.value).lower() != "sandbox"
        except Exception as e:
            log.warning("reloadly test %s not sent: %s", reference, e)
            return bad("Nothing was sent: could not prepare the Reloadly order")
        if usd <= 0:
            return bad("Nothing was sent: no exchange rate for naira to dollars")
        if live:
            # Reloadly raises a small amount to the operator's minimum; never let a test spend more than was typed
            if str(op.get("denominationType") or "").upper() != "RANGE" or op.get("minAmount") is None:
                return bad("Nothing was sent: Reloadly does not confirm a free amount for this network, so the cost cannot be capped")
            if usd < float(op["minAmount"]):
                return bad(f"Nothing was sent: Reloadly's minimum for this network is ${op['minAmount']}, and ₦{amount} is ${usd}")
        _local.testing = "reloadly"
        try:
            result = platform.make_topup(operator_id=str(operator), amount=str(usd), use_local_amount=False,
                                         recipient_phone={"countryCode": "NG", "number": phone},
                                         custom_identifier=reference, is_async=False)
            state, _, message = _classify(result)
        except Exception as e:
            state, message = _raised(e)[0], _why(e)
            log.warning("reloadly test %s: %s", reference, message)
        finally:
            _local.testing = None
        if "NameResolutionError" in str(message) or "getaddrinfo failed" in str(message):
            message = "Nothing was sent: this server could not look up Reloadly's address. Check its internet connection and DNS."
        status = {"accepted": "pending"}.get(state, state)
        note = "delivered" if status == "success" else str(message or "")[:200]
        note += f" [Reloadly operator {operator}: {op.get('name')}]"
        if not live:
            note += " (sandbox: Reloadly's test amount may differ from the one you typed)"
        return jsonify({"success": True, "reference": reference, "status": status, "tried": ["reloadly"], "message": note.strip()})


    @admin_required
    def tx_routes():
        """Which processor(s) handled each order, newest attempt last, so a hanging route stands out."""
        data = request.get_json(silent=True) or {}
        refs = [str(r)[:80] for r in (data.get("references") or []) if r][:200]
        out = {r: [] for r in refs}
        if refs:
            q = ",".join("?" * len(refs))
            try:
                for a in _query("SELECT reference, provider, status, code, message, latency_ms, polls, needs_action, fault, created_at, updated_at "
                                "FROM provider_attempts WHERE reference IN (%s) ORDER BY id" % q, refs):
                    out[a["reference"]].append(a)
            except Exception:
                pass
            try:
                for a in _query("SELECT reference, 'reloadly' AS provider, status, message, latency_ms, fault, created_at, created_at AS updated_at "
                                "FROM reloadly_attempts WHERE reference IN (%s) ORDER BY id" % q, refs):
                    if not any(x["provider"] == "reloadly" for x in out[a["reference"]]):
                        out[a["reference"]].append(a)
            except Exception:
                pass
        return jsonify({"success": True, "routes": out})

    _d["perform_test"] = perform_test
    _d["sells"] = sells
    _d["app"] = app

    base = "/api/admin/orchestration"
    app.add_url_rule(base, "orch_overview", overview, methods=["GET"])
    app.add_url_rule(base + "/control", "orch_control", add_control, methods=["POST"])
    app.add_url_rule(base + "/control/<int:control_id>/release", "orch_release", release, methods=["POST"])
    app.add_url_rule(base + "/preview", "orch_preview", preview, methods=["GET"])
    app.add_url_rule(base + "/test", "orch_test", test_order, methods=["POST"])
    app.add_url_rule("/api/admin/tx-routes", "orch_tx_routes", tx_routes, methods=["POST"])
