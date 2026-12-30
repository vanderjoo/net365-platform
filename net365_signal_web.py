"""SafeSignal web routes. See net365_signal.py for the rules.

Customer   /safesignal  (page)   /api/signal/...        (signed-in)
Bot        /api/signal/bot       (your bot's secret)
Partners   /api/intel/v1/...     (API key issued in the admin centre)
Admin      /api/admin/signal/... (admin secret)
"""
import json
import logging
import os
import re
import secrets
from functools import wraps

from flask import jsonify, request, send_from_directory

import net365_signal as S

log = logging.getLogger("net365.signal")
HERE = os.path.dirname(os.path.abspath(__file__))


class Bad(ValueError):
    pass


def body():
    return request.get_json(silent=True) or {}


def need_state(v):
    if v not in S.STATES:
        raise Bad("Choose a Nigerian state.")
    return v


def need_category(v):
    if v not in [c[0] for c in S.CATEGORIES]:
        raise Bad("Unknown category.")
    return v


def public_incident(i):
    return {"id": i["id"], "category": i["category"], "title": i["title"], "summary": i["summary"], "states": json.loads(i["states"]),
            "areas": i["lgas"], "severity": i["severity"], "severity_label": S.SEVERITY[i["severity"]], "certainty": i["certainty"],
            "certainty_label": S.CERTAINTY_TEXT[i["certainty"]], "status": i["status"], "advice": i["advice"], "updated_at": i["updated_at"]}


def published(limit=50):
    """Only what has actually been approved for sending."""
    return S.query("SELECT * FROM sig_incident WHERE certainty!='unverified' AND status!='rejected' AND updated_at>=? AND id IN "
                   "(SELECT incident_id FROM sig_alert WHERE status IN ('approved','sent')) ORDER BY updated_at DESC LIMIT ?",
                   (S.later(days=-7), limit))


def add_report(user_id, d):
    text = S.redact(S.clean(d.get("text"), 500))
    if len(text) < 15:
        raise Bad("Say what happened and where, in at least a sentence.")
    cat, state = need_category(d.get("category")), need_state(d.get("state"))
    if S.one("SELECT COUNT(*) n FROM sig_report WHERE user_id=? AND created_at>=?", (user_id, S.later(hours=-24)))["n"] >= 5:
        raise Bad("You have sent five reports today. In an emergency call 112.")
    S.write("INSERT INTO sig_report (user_id,category,state,lga,text,created_at) VALUES (?,?,?,?,?,?)",
            (user_id, cat, state, S.clean(d.get("lga"), 60), text, S.now()))


def init_signal(app, db, admin_required, login_required=None, get_user=None, send_email=None, send_sms=None, bot_required=None):
    if not S.enabled():
        log.info("SafeSignal is off (set NET365_SIGNAL_ENABLED=true to switch it on)")
        return False
    S._d.update(db=db, send_email=send_email, send_sms=send_sms)
    S.schema()

    def route(rule, method, *guards):
        def deco(fn):
            @wraps(fn)
            def run(*a, **kw):
                try:
                    out = fn(*a, **kw)
                    return jsonify({"success": True, **(out or {})})
                except ValueError as e:
                    return jsonify({"success": False, "error": str(e)}), 400
                except Exception:
                    log.exception("SafeSignal %s", rule)
                    return jsonify({"success": False, "error": "Something went wrong."}), 500
            view = run
            for g in reversed(guards):
                view = g(view)
            app.add_url_rule(rule, "signal_" + fn.__name__, view, methods=[method])
            return fn
        return deco

    # ------------------------------------------------ pages and scripts
    app.add_url_rule("/safesignal", "signal_page", lambda: send_from_directory(HERE, "signal.html"))
    app.add_url_rule("/admin_signal.js", "signal_js", lambda: send_from_directory(HERE, "admin_signal.js", mimetype="application/javascript"))

    # ------------------------------------------------ customer
    def me():
        u = get_user()
        if not u or (u.get("account_status") or "active") in ("blocked", "deleted", "suspended"):
            raise Bad("Please sign in.")
        return u["id"]

    def signed_in(view):
        @wraps(view)
        def w(*a, **kw):
            if not get_user():
                return jsonify({"success": False, "error": "Please sign in."}), 401
            # A custom header cannot be added by another website's form, so this blocks cross-site requests.
            if request.method != "GET" and request.headers.get("X-Requested-With") != "safesignal":
                return jsonify({"success": False, "error": "Bad request."}), 403
            return view(*a, **kw)
        return w

    @route("/api/signal/options", "GET")
    def options():
        return {"states": list(S.STATES), "categories": S.query("SELECT code,name FROM sig_category WHERE enabled=1"),
                "plans": S.query("SELECT code,name,price,locations,sms,voice FROM sig_plan WHERE active=1 ORDER BY price"),
                "sms": S.flag("SIGNAL_SMS_ENABLED"), "voice": S.flag("SIGNAL_VOICE_ENABLED"), "billing": S.flag("SIGNAL_BILLING_ENABLED")}

    @route("/api/signal/me", "GET", signed_in)
    def mine():
        uid = me()
        p = S.one("SELECT * FROM sig_profile WHERE user_id=?", (uid,))
        linked = [c for c in ("telegram", "whatsapp", "email", "sms") if S.addresses(uid, c)]
        if not p:
            return {"profile": None, "locations": [], "linked": linked, "plan": "free"}
        return {"profile": {"active": bool(p["active"]), "categories": json.loads(p["categories"]), "channels": json.loads(p["channels"]),
                            "briefing": bool(p["briefing"]), "plan_expires": p["plan_expires"]},
                "plan": S.plan_of(p)["code"], "linked": linked,
                "locations": S.query("SELECT id,label,state,lga FROM sig_location WHERE user_id=? ORDER BY id", (uid,))}

    @route("/api/signal/me", "POST", signed_in)
    def save():
        uid, d = me(), body()
        if d.get("active") is False:
            S.write("UPDATE sig_profile SET active=0 WHERE user_id=?", (uid,))
            S.write("UPDATE sig_delivery SET state='cancelled' WHERE user_id=? AND state='queued'", (uid,))
            return {"active": False}
        if d.get("consent") is not True:
            raise Bad("Tick the box to agree to receive alerts.")
        cats = [need_category(c) for c in d.get("categories") or []]
        chans = [c for c in d.get("channels") or [] if c in ("telegram", "whatsapp", "email", "sms", "voice")]
        if not cats or not chans:
            raise Bad("Pick at least one category and one way to reach you.")
        S.write("INSERT OR IGNORE INTO sig_profile (user_id) VALUES (?)", (uid,))
        S.write("UPDATE sig_profile SET active=1, categories=?, channels=?, briefing=?, consent_at=COALESCE(consent_at,?) WHERE user_id=?",
                (json.dumps(cats), json.dumps(chans), 1 if d.get("briefing") else 0, S.now(), uid))
        return {"active": True}

    @route("/api/signal/locations", "POST", signed_in)
    def add_location():
        uid, d = me(), body()
        S.write("INSERT OR IGNORE INTO sig_profile (user_id) VALUES (?)", (uid,))
        limit = S.plan_of(S.one("SELECT * FROM sig_profile WHERE user_id=?", (uid,)))["locations"]
        if S.one("SELECT COUNT(*) n FROM sig_location WHERE user_id=?", (uid,))["n"] >= limit:
            raise Bad(f"Your plan covers {limit} location(s).")
        S.write("INSERT INTO sig_location (user_id,label,state,lga) VALUES (?,?,?,?)",
                (uid, S.clean(d.get("label"), 40), need_state(d.get("state")), S.clean(d.get("lga"), 60)))

    @route("/api/signal/locations/<int:lid>/delete", "POST", signed_in)
    def delete_location(lid):
        S.write("DELETE FROM sig_location WHERE id=? AND user_id=?", (lid, me()))

    @route("/api/signal/feed", "GET", signed_in)
    def feed():
        states = {r["state"] for r in S.query("SELECT state FROM sig_location WHERE user_id=?", (me(),))}
        return {"incidents": [public_incident(i) for i in published(100) if states & set(json.loads(i["states"]))][:30]}

    @route("/api/signal/report", "POST", signed_in)
    def report():
        add_report(me(), body())
        return {"message": "Thank you. It stays private and unverified until our team checks it. In an emergency call 112."}

    @route("/api/signal/subscribe", "POST", signed_in)
    def subscribe():
        """Takes the fee from the Net365 wallet. 30 days, no automatic renewal."""
        if not S.flag("SIGNAL_BILLING_ENABLED"):
            raise Bad("Paid plans are not open yet.")
        uid, d = me(), body()
        plan = S.one("SELECT * FROM sig_plan WHERE code=? AND active=1 AND price>0", (d.get("plan"),))
        nonce = str(d.get("request_id") or "")
        if not plan or not re.match(r"^[A-Za-z0-9-]{8,64}$", nonce):
            raise Bad("Choose a plan.")
        ref = f"SIGSUB-{uid}-{nonce}"
        if S.one("SELECT 1 x FROM sig_payment WHERE reference=?", (ref,)):
            return {"message": "Already paid."}
        S.write("INSERT OR IGNORE INTO sig_profile (user_id) VALUES (?)", (uid,))
        p = S.one("SELECT * FROM sig_profile WHERE user_id=?", (uid,))
        if S.plan_of(p)["code"] != "free" and p["plan_expires"] > S.later(days=3):
            raise Bad("You already have an active plan. You can change it in its last three days.")
        paid = db.debit_wallet(uid, plan["price"], description=f"{plan['name']}, 30 days", reference=ref, currency="NGN")
        if not paid.get("success"):
            raise Bad(paid.get("error") or "Payment failed.")
        same = S.plan_of(p)["code"] == plan["code"]
        start = p["plan_expires"] if same else S.now()
        # one transaction: record the payment and switch the plan on together
        c = S.conn()
        try:
            c.execute("BEGIN IMMEDIATE")
            if c.execute("INSERT OR IGNORE INTO sig_payment (reference,user_id,plan,amount,created_at) VALUES (?,?,?,?,?)",
                         (ref, uid, plan["code"], plan["price"], S.now())).rowcount:
                c.execute("UPDATE sig_profile SET plan=?, plan_expires=datetime(?, '+30 days') WHERE user_id=?", (plan["code"], start, uid))
            c.execute("COMMIT")
        finally:
            c.close()
        S.audit(f"user:{uid}", "subscribed", ref, plan["code"])
        return {"message": f"{plan['name']} is active for 30 days."}

    @route("/api/signal/zone/<code>", "GET")
    def zone(code):
        z = S.one("SELECT * FROM sig_zone WHERE code=?", (code,))
        if not z:
            raise Bad("No such community.")
        inc = [public_incident(i) for i in published(200)
               if S.matches(set(json.loads(i["states"])), i["lgas"], {"state": z["state"], "lga": z["lga"]})]
        return {"zone": {k: z[k] for k in ("name", "state", "lga", "notice", "contacts")}, "incidents": inc[:30]}

    # ------------------------------------------------ bot
    if bot_required:
        @route("/api/signal/bot", "POST", bot_required)
        def bot():
            d = body()
            link = S.one("SELECT user_id FROM whatsapp_links WHERE wa_number=? AND active=1 AND user_id IS NOT NULL", (str(d.get("wa") or ""),))
            if not link:
                return {"reply": "Link your Net365 account first."}
            uid, action = link["user_id"], d.get("action")
            if action == "stop":
                S.write("UPDATE sig_profile SET active=0 WHERE user_id=?", (uid,))
                S.write("UPDATE sig_delivery SET state='cancelled' WHERE user_id=? AND state='queued'", (uid,))
                return {"reply": "SafeSignal alerts are off."}
            if action == "report":
                add_report(uid, d)
                return {"reply": "Thank you. Our team will check it. In an emergency call 112."}
            p = S.one("SELECT active FROM sig_profile WHERE user_id=?", (uid,))
            return {"reply": "SafeSignal alerts are on." if p and p["active"] else "SafeSignal alerts are off. Set them up on the Net365 website."}

    # ------------------------------------------------ partner API
    @route("/api/intel/v1/incidents", "GET")
    def intel():
        k = S.one("SELECT * FROM sig_apikey WHERE key_hash=? AND active=1", (S.key_hash(request.headers.get("X-Api-Key", "")),))
        if not k:
            raise Bad("Unknown API key.")
        day = S.now()[:10]
        S.write("UPDATE sig_apikey SET calls=CASE WHEN day=? THEN calls+1 ELSE 1 END, day=? WHERE id=?", (day, day, k["id"]))
        if S.one("SELECT calls FROM sig_apikey WHERE id=?", (k["id"],))["calls"] > S.num("SIGNAL_API_DAILY_LIMIT", 1000):
            raise Bad("Daily limit reached.")
        cats, states = json.loads(k["categories"]), set(json.loads(k["states"]))
        out = [public_incident(i) for i in published(200)
               if (not cats or i["category"] in cats) and (not states or states & set(json.loads(i["states"])))]
        return {"incidents": out, "notice": "Information only, not a guarantee of safety."}

    # ------------------------------------------------ admin
    A = "/api/admin/signal"

    @route(A, "GET", admin_required)
    def overview():
        week = S.later(days=-7)
        incidents = S.query("SELECT * FROM sig_incident WHERE updated_at>=? ORDER BY (status IN ('open','developing')) DESC, updated_at DESC LIMIT 60", (S.later(days=-14),))
        for i in incidents:
            i["states"] = json.loads(i["states"])
            i["sources"] = S.query("SELECT s.name, s.tier, i.url, i.title FROM sig_item i JOIN sig_source s ON s.id=i.source_id WHERE i.incident_id=? LIMIT 6", (i["id"],))
        return {
            "flags": {f: S.flag(f) for f in ("SIGNAL_AUTO_OFFICIAL", "SIGNAL_AI_ENABLED", "SIGNAL_SMS_ENABLED", "SIGNAL_VOICE_ENABLED", "SIGNAL_BILLING_ENABLED")},
            "incidents": incidents,
            "alerts": S.query("SELECT a.*, (SELECT COUNT(*) FROM sig_delivery d WHERE d.alert_id=a.id AND d.state='sent') sent, "
                              "(SELECT COUNT(*) FROM sig_delivery d WHERE d.alert_id=a.id AND d.state IN ('failed','unknown')) failed, "
                              "(SELECT COUNT(*) FROM sig_delivery d WHERE d.alert_id=a.id AND d.state='queued') queued "
                              "FROM sig_alert a WHERE a.status!='cancelled' ORDER BY (a.status='pending') DESC, a.id DESC LIMIT 30"),
            "reports": S.query("SELECT * FROM sig_report WHERE status='new' ORDER BY id DESC LIMIT 50"),
            "sources": S.query("SELECT * FROM sig_source ORDER BY id"),
            "categories": S.query("SELECT * FROM sig_category"),
            "plans": S.query("SELECT * FROM sig_plan ORDER BY price"),
            "zones": S.query("SELECT * FROM sig_zone ORDER BY name"),
            "apikeys": S.query("SELECT id,name,active,created_at,day,calls,categories,states FROM sig_apikey ORDER BY id"),
            "audit": S.query("SELECT at,actor,action,ref,detail FROM sig_audit ORDER BY id DESC LIMIT 30"),
            "subscribers": {
                "active": S.one("SELECT COUNT(*) n FROM sig_profile WHERE active=1 AND consent_at IS NOT NULL")["n"],
                "paid": S.one("SELECT COUNT(*) n FROM sig_profile WHERE plan!='free' AND plan_expires>=?", (S.now(),))["n"],
                "by_state": S.query("SELECT l.state, COUNT(DISTINCT l.user_id) n FROM sig_location l JOIN sig_profile p ON p.user_id=l.user_id WHERE p.active=1 GROUP BY l.state ORDER BY n DESC")},
            "week": {"deliveries": S.query("SELECT channel, state, COUNT(*) n FROM sig_delivery WHERE send_after>=? GROUP BY channel, state", (week,)),
                     "incidents": S.query("SELECT category, COUNT(*) n FROM sig_incident WHERE created_at>=? GROUP BY category", (week,)),
                     "income": S.one("SELECT COALESCE(SUM(amount),0) n FROM sig_payment WHERE created_at>=?", (week,))["n"]},
            "states": {n: [v[0], v[1]] for n, v in S.STATES.items()},
        }

    def incident_fields(d):
        states = [need_state(s) for s in d.get("states") or []]
        severity = int(d.get("severity") or 2)
        if severity not in S.SEVERITY or d.get("certainty") not in S.CERTAINTY:
            raise Bad("Choose severity and certainty.")
        if len(S.clean(d.get("title"))) < 8:
            raise Bad("Write a clear title.")
        return states, severity, d["certainty"]

    def verification_note(d, before, after):
        if S.CERTAINTY.index(after) > S.CERTAINTY.index(before) and len(S.clean(d.get("note"))) < 10:
            raise Bad("To raise the certainty, write how you verified it.")

    @route(A + "/incidents", "POST", admin_required)
    def create_incident():
        d = body()
        states, sev, cert = incident_fields(d)
        verification_note(d, "unverified", cert)
        iid = S.new_incident(need_category(d.get("category")), d["title"], d.get("summary"), states, sev, cert, "manual",
                             d.get("advice"), lgas=d.get("lgas") or "")
        S.audit("admin", "incident created", iid, d.get("note") or "")
        return {"id": iid}

    @route(A + "/incidents/<int:iid>", "POST", admin_required)
    def edit_incident(iid):
        d, old = body(), S.one("SELECT * FROM sig_incident WHERE id=?", (iid,))
        if not old:
            raise Bad("No such incident.")
        d = {**old, "states": json.loads(old["states"]), **d}
        states, sev, cert = incident_fields(d)
        verification_note({"note": body().get("note")}, old["certainty"], cert)
        S.write("UPDATE sig_incident SET category=?,title=?,summary=?,states=?,lgas=?,severity=?,certainty=?,advice=?,updated_at=? WHERE id=?",
                (need_category(d["category"]), S.clean(d["title"], 250), S.clean(d.get("summary"), 900), json.dumps(states),
                 S.clean(d.get("lgas"), 300), sev, cert, S.clean(d.get("advice"), 600), S.now(), iid))
        # a draft written from the old facts must not be approved
        S.write("UPDATE sig_alert SET status='cancelled' WHERE incident_id=? AND status='pending'", (iid,))
        S.audit("admin", "incident edited", iid, body().get("note") or "")

    @route(A + "/incidents/<int:iid>/close", "POST", admin_required)
    def close(iid):
        d = body()
        return {"followup_alert": S.close_incident(iid, d.get("status"), "admin", S.clean(d.get("reason"), 400))}

    @route(A + "/incidents/<int:iid>/alert", "POST", admin_required)
    def draft(iid):
        sent = S.one("SELECT 1 x FROM sig_alert WHERE incident_id=? AND status IN ('approved','sent')", (iid,))
        return {"id": S.draft_alert(iid, "update" if sent else "alert", "admin")}

    @route(A + "/alerts/<int:aid>", "POST", admin_required)
    def act_on_alert(aid):
        d = body()
        act = d.get("action")
        if act in ("preview", "approve"):
            a = S.one("SELECT * FROM sig_alert WHERE id=?", (aid,))
            if not a:
                raise Bad("No such alert.")
            if act == "preview":
                inc = S.one("SELECT * FROM sig_incident WHERE id=?", (a["incident_id"],))
                return {"people": len(S.recipients(a, inc))}
            return S.approve_alert(aid, "admin")
        if act == "edit":
            if not S.write("UPDATE sig_alert SET title=?, body=? WHERE id=? AND status='pending'",
                           (S.clean(d.get("title"), 200), str(d.get("body") or "")[:1500], aid)).rowcount:
                raise Bad("Only a waiting alert can be edited.")
            S.audit("admin", "alert edited", aid)
            return {}
        if act == "cancel":
            S.write("UPDATE sig_alert SET status='cancelled' WHERE id=? AND status IN ('pending','approved')", (aid,))
            S.write("UPDATE sig_delivery SET state='cancelled' WHERE alert_id=? AND state='queued'", (aid,))
            S.audit("admin", "alert cancelled", aid)
            return {}
        raise Bad("Unknown action.")

    @route(A + "/reports/<int:rid>", "POST", admin_required)
    def handle_report(rid):
        d, r = body(), S.one("SELECT * FROM sig_report WHERE id=?", (rid,))
        if not r:
            raise Bad("No such report.")
        iid = None
        if d.get("action") == "incident":   # still unverified: cannot be broadcast until someone verifies it
            iid = S.new_incident(r["category"], d.get("title") or r["text"][:90], r["text"], [r["state"]], 2, "unverified", "community", lgas=r["lga"] or "")
        S.write("UPDATE sig_report SET status=?, incident_id=? WHERE id=?", ("used" if iid else "rejected", iid, rid))
        S.audit("admin", "report " + ("accepted" if iid else "rejected"), rid)
        return {"incident_id": iid}

    @route(A + "/sources", "POST", admin_required)
    def save_source():
        d = body()
        if d.get("id"):
            S.write("UPDATE sig_source SET enabled=?, auto_send=? WHERE id=?", (1 if d.get("enabled") else 0, 1 if d.get("auto_send") else 0, d["id"]))
            S.write("UPDATE sig_source SET auto_send=0 WHERE id=? AND tier!='official'", (d["id"],))
        else:
            if d.get("kind") not in ("rss", "cap") or d.get("tier") not in ("official", "news") or not S.safe_url(d.get("url")):
                raise Bad("Give a public https feed address, its format and whether it is official.")
            if S.one("SELECT 1 x FROM sig_source WHERE url=?", (d["url"],)):
                raise Bad("That feed is already listed.")
            S.write("INSERT INTO sig_source (name,url,kind,tier,category) VALUES (?,?,?,?,?)",
                    (S.clean(d.get("name"), 80) or d["url"][:80], d["url"], d["kind"], d["tier"],
                     need_category(d["category"]) if d.get("category") else None))
        S.audit("admin", "source saved", d.get("id") or d.get("url"), json.dumps({k: d.get(k) for k in ("enabled", "auto_send", "tier")}))

    @route(A + "/sources/<int:sid>/run", "POST", admin_required)
    def run_now(sid):
        try:
            return S.run_source(sid)
        except ValueError:
            raise
        except Exception as e:
            raise Bad(f"Could not read the feed ({type(e).__name__}).")

    @route(A + "/categories", "POST", admin_required)
    def set_category():
        d = body()
        S.write("UPDATE sig_category SET enabled=? WHERE code=?", (1 if d.get("enabled") else 0, need_category(d.get("code"))))
        S.audit("admin", "category", d.get("code"), str(bool(d.get("enabled"))))

    @route(A + "/plans", "POST", admin_required)
    def set_plan():
        d = body()
        nums = [float(d.get("price") or 0), int(d.get("locations") or 1), int(d.get("sms") or 0), int(d.get("voice") or 0)]
        if min(nums) < 0 or nums[1] < 1:
            raise Bad("Check the numbers.")
        if d.get("code") == "free":
            nums[0] = 0
        S.write("UPDATE sig_plan SET price=?, locations=?, sms=?, voice=? WHERE code=?", (*nums, d.get("code")))
        S.audit("admin", "plan changed", d.get("code"), str(nums))

    @route(A + "/zones", "POST", admin_required)
    def save_zone():
        d = body()
        code = str(d.get("code") or "").strip().lower()
        if not re.match(r"^[a-z0-9-]{3,30}$", code):
            raise Bad("Code: 3 to 30 letters, digits or hyphens.")
        S.write("INSERT INTO sig_zone (code,name,state,lga,notice,contacts) VALUES (?,?,?,?,?,?) ON CONFLICT(code) DO UPDATE SET "
                "name=excluded.name, state=excluded.state, lga=excluded.lga, notice=excluded.notice, contacts=excluded.contacts",
                (code, S.clean(d.get("name"), 80), need_state(d.get("state")), S.clean(d.get("lga"), 60),
                 S.clean(d.get("notice"), 600), str(d.get("contacts") or "")[:600]))
        S.audit("admin", "community saved", code)

    @route(A + "/apikeys", "POST", admin_required)
    def api_keys():
        d = body()
        if d.get("revoke"):
            S.write("UPDATE sig_apikey SET active=0 WHERE id=?", (d["revoke"],))
            S.audit("admin", "API key revoked", d["revoke"])
            return {}
        key = "n365_" + secrets.token_urlsafe(30)
        S.write("INSERT INTO sig_apikey (name,key_hash,categories,states,created_at) VALUES (?,?,?,?,?)",
                (S.clean(d.get("name"), 80) or "Partner", S.key_hash(key), json.dumps([need_category(c) for c in d.get("categories") or []]),
                 json.dumps([need_state(s) for s in d.get("states") or []]), S.now()))
        S.audit("admin", "API key issued", d.get("name"))
        return {"key": key}

    if S.flag("SIGNAL_WORKER_ENABLED", "true"):
        S.start_worker()
    log.info("SafeSignal loaded")
    return True
