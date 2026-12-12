"""
Net365 payment health: catches payments that fail on the gateway's own checkout page.

Why this exists
---------------
When Paystack's fraud engine (or a bank) blocks a card, it happens on Paystack's hosted page.
The customer never returns to Net365, Paystack sends no webhook for a blocked charge, and the
order simply sits "pending". Nothing in Net365 ever looked at it, so the admin saw nothing.

What it does
------------
* Every few minutes it asks the gateway about unfinished orders (10 minutes to 48 hours old)
  and saves the answer and Paystack's own reason (gateway_response), the card's bank/country/type.
* Sorts each one: fraud block, declined, not completed (customer left), never opened checkout,
  paid, or PAID BUT NOT DELIVERED (money taken, order still pending: urgent).
* Health light per gateway and admin alerts (Telegram/email through the existing alert outbox,
  falling back to plain email to ADMIN_ALERT_EMAILS).
* It never changes an order on its own. "Deliver now" for a paid-but-pending order runs the
  normal, idempotent finalize step, only when the admin presses it.

Env (all optional)
------------------
PAYHEALTH_ENABLED=true          turn the background check off with false
PAYHEALTH_INTERVAL_SEC=180      how often the background check runs
PAYHEALTH_FRAUD_ALERT=2         fraud blocks in 24h that raise an alert
PAYHEALTH_FAIL_STREAK=3         failed payments in a row (no success between) that raise an alert
"""
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta

import requests
from flask import jsonify, request, Response

logger = logging.getLogger("net365.payhealth")

FRAUD_RE = re.compile(r"fraud|block|risk|suspicious|blacklist|not\s+permitted|restricted|stolen|"
                      r"do\s+not\s+honou?r|pick\s*up|lost\s+card", re.I)
PAID_STATES = ("completed", "fulfilled", "success", "successful", "processing",
               "fulfillment_failed", "refunded", "partially_fulfilled", "delivered")
# minutes after creation at which a not-yet-finished payment is asked about again
RECHECK_AT = (10, 30, 120, 720, 2880)
FINAL = {"fraud_block", "declined", "paid", "abandoned", "never_started", "error_final"}

OUTCOME_LABEL = {
    "fraud_block": "Blocked as fraud by the gateway",
    "declined": "Declined (bank or gateway)",
    "not_completed": "Customer has not finished paying yet",
    "abandoned": "Customer left the checkout",
    "never_started": "Customer never opened the checkout",
    "paid": "Paid",
    "paid_not_processed": "PAID BUT NOT DELIVERED",
    "error": "Could not ask the gateway (will retry)",
    "error_final": "Gateway kept giving errors",
}


def _now():
    return datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")


def _gateway_for(ref, provider):
    p = str(provider or "").lower()
    r = str(ref or "")
    if r.startswith("PSK") or p == "paystack":
        return "paystack"
    if r.startswith("MNF_") or p == "monnify":
        return "monnify"
    return None


def init_payhealth(app, db, admin_required, verify=None, finalize=None, send_email=None):
    """verify(ref, provider) -> app's normal verify dict (used for Monnify).
    finalize(ref) -> app's idempotent _finalize_transaction (used only by the admin's Deliver now)."""

    def conn():
        return db.get_db_connection()

    def _setup():
        c = conn()
        c.executescript("""
        CREATE TABLE IF NOT EXISTS payment_checks (
            reference TEXT PRIMARY KEY, gateway TEXT, user_id TEXT, amount REAL, currency TEXT,
            tx_status TEXT, outcome TEXT, gw_status TEXT, reason TEXT, message TEXT,
            channel TEXT, card_bank TEXT, card_country TEXT, card_type TEXT, ip TEXT,
            checks INTEGER DEFAULT 0, tx_created_at TEXT, first_checked TEXT, last_checked TEXT,
            next_check TEXT, alerted INTEGER DEFAULT 0
        );
        CREATE INDEX IF NOT EXISTS ix_paycheck_gw ON payment_checks(gateway, last_checked);
        CREATE TABLE IF NOT EXISTS payhealth_alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT, akey TEXT, title TEXT, body TEXT,
            created_at TEXT, delivered TEXT
        );
        CREATE TABLE IF NOT EXISTS payhealth_meta (k TEXT PRIMARY KEY, v TEXT);
        """)
        c.commit()

    try:
        _setup()
    except Exception as e:
        logger.error(f"Payment health tables could not be created: {e}")

    def _tx_cols(c):
        return {r[1] for r in c.execute("PRAGMA table_info(transactions)").fetchall()}

    # ---------- asking the gateway ----------
    def _ask_paystack(ref):
        key = os.getenv("PAYSTACK_SECRET_KEY")
        if not key:
            return {"outcome": "error", "reason": "PAYSTACK_SECRET_KEY not set"}
        try:
            r = requests.get(f"https://api.paystack.co/transaction/verify/{ref}",
                             headers={"Authorization": f"Bearer {key}"}, timeout=20)
        except Exception as e:
            return {"outcome": "error", "reason": f"Network: {e.__class__.__name__}"}
        try:
            body = r.json()
        except Exception:
            body = {}
        msg = str(body.get("message") or "")
        if r.status_code in (400, 404) and re.search(r"not\s+found|invalid", msg, re.I):
            return {"outcome": "never_started", "gw_status": "not_found", "message": msg}
        if r.status_code != 200 or not body.get("status"):
            return {"outcome": "error", "reason": f"HTTP {r.status_code}: {msg[:200]}"}
        d = body.get("data") or {}
        st = str(d.get("status") or "").lower()
        gr = str(d.get("gateway_response") or "")
        auth = d.get("authorization") or {}
        log = d.get("log") or {}
        extra_msgs = " ".join(str(h.get("message") or "") for h in (log.get("history") or [])[-4:]
                              if isinstance(h, dict))
        info = {
            "gw_status": st, "reason": gr[:300], "message": (str(d.get("message") or "") + " " + extra_msgs).strip()[:300],
            "channel": d.get("channel") or "", "card_bank": auth.get("bank") or "",
            "card_country": auth.get("country_code") or "", "card_type": auth.get("card_type") or "",
            "ip": d.get("ip_address") or "",
        }
        if st == "success":
            info["outcome"] = "paid"
        elif st in ("failed", "reversed"):
            info["outcome"] = "fraud_block" if FRAUD_RE.search(gr + " " + info["message"]) else "declined"
        elif st == "abandoned":
            info["outcome"] = "not_completed"
        else:   # ongoing, pending, processing, queued
            info["outcome"] = "not_completed"
        return info

    def _ask_other(ref, gw):
        if not verify:
            return {"outcome": "error", "reason": "No verify function"}
        try:
            res = verify(ref, gw) or {}
        except Exception as e:
            return {"outcome": "error", "reason": f"{e.__class__.__name__}: {str(e)[:150]}"}
        st = str(res.get("status") or "").lower()
        reason = str(res.get("error") or res.get("message") or "")[:300]
        if res.get("success"):
            return {"outcome": "paid", "gw_status": st or "paid"}
        if res.get("pending") or st in ("pending", "ongoing", "processing", "abandoned"):
            return {"outcome": "not_completed", "gw_status": st, "reason": reason}
        if st in ("failed", "declined", "reversed", "cancelled", "canceled", "expired"):
            return {"outcome": "fraud_block" if FRAUD_RE.search(reason) else "declined", "gw_status": st, "reason": reason}
        return {"outcome": "error", "gw_status": st, "reason": reason or "No clear answer"}

    def ask(ref, gw):
        return _ask_paystack(ref) if gw == "paystack" else _ask_other(ref, gw)

    # ---------- one sweep ----------
    def _take_lock(c, seconds):
        c.execute("INSERT OR IGNORE INTO payhealth_meta(k, v) VALUES('lock', '0')")
        cur = c.execute("UPDATE payhealth_meta SET v=? WHERE k='lock' AND CAST(v AS REAL) < ?",
                        (str(time.time()), time.time() - seconds))
        c.commit()
        return cur.rowcount == 1

    def _next_check(created, checks):
        try:
            base = datetime.strptime(str(created)[:19], "%Y-%m-%d %H:%M:%S")
        except Exception:
            base = datetime.utcnow()
        for m in RECHECK_AT:
            t = base + timedelta(minutes=m)
            if t > datetime.utcnow():
                return t.strftime("%Y-%m-%d %H:%M:%S")
        return None

    def scan(limit=40, force_refs=None):
        c = conn()
        cols = _tx_cols(c)
        sel = ["reference", "status", "created_at"] + [x for x in ("provider", "user_id", "amount", "currency") if x in cols]
        if force_refs:
            q = f"SELECT {', '.join(sel)} FROM transactions WHERE reference IN ({','.join('?' * len(force_refs))})"
            rows = c.execute(q, list(force_refs)).fetchall()
        else:
            prov = "OR LOWER(COALESCE(provider,'')) IN ('paystack','monnify')" if "provider" in cols else ""
            q = (f"SELECT {', '.join(sel)} FROM transactions t "
                 f"WHERE (reference LIKE 'PSK%' OR reference LIKE 'MNF\\_%' ESCAPE '\\' {prov}) "
                 "AND created_at >= datetime('now','-48 hours') AND created_at <= datetime('now','-10 minutes') "
                 "AND (LOWER(status) IN ('pending','failed','payment_failed','cancelled','abandoned') "
                 "     OR reference IN (SELECT reference FROM payment_checks WHERE outcome='paid_not_processed')) "
                 "AND NOT EXISTS (SELECT 1 FROM payment_checks p WHERE p.reference = t.reference AND "
                 "   (p.outcome IN ('fraud_block','declined','abandoned','never_started','error_final') "
                 "    OR (p.next_check IS NOT NULL AND p.next_check > datetime('now')))) "
                 "ORDER BY created_at DESC LIMIT ?")
            rows = c.execute(q, (limit,)).fetchall()
        done = []
        for row in rows:
            r = dict(zip(sel, row))
            ref = r["reference"]
            gw = _gateway_for(ref, r.get("provider"))
            if not gw:
                continue
            old = c.execute("SELECT checks, outcome, first_checked FROM payment_checks WHERE reference=?", (ref,)).fetchone()
            checks = (old[0] if old else 0) + 1
            info = ask(ref, gw)
            out = info.get("outcome", "error")
            txst = str(r.get("status") or "").lower()
            if out == "paid" and txst in ("pending", "failed", "payment_failed", "cancelled", "abandoned"):
                out = "paid_not_processed"
            nxt = None
            if out in ("not_completed", "error", "paid_not_processed"):
                nxt = _next_check(r["created_at"], checks)
                if nxt is None:
                    out = {"not_completed": "abandoned", "error": "error_final"}.get(out, out)
                if out == "paid_not_processed":
                    nxt = (datetime.utcnow() + timedelta(minutes=5)).strftime("%Y-%m-%d %H:%M:%S")
            if out == "never_started" and checks < 2:
                out, nxt = "not_completed", _next_check(r["created_at"], checks)
            c.execute("""INSERT INTO payment_checks(reference, gateway, user_id, amount, currency, tx_status, outcome,
                         gw_status, reason, message, channel, card_bank, card_country, card_type, ip, checks,
                         tx_created_at, first_checked, last_checked, next_check)
                         VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
                         ON CONFLICT(reference) DO UPDATE SET tx_status=excluded.tx_status, outcome=excluded.outcome,
                         gw_status=excluded.gw_status, reason=COALESCE(NULLIF(excluded.reason,''), payment_checks.reason),
                         message=COALESCE(NULLIF(excluded.message,''), payment_checks.message),
                         channel=COALESCE(NULLIF(excluded.channel,''), payment_checks.channel),
                         card_bank=COALESCE(NULLIF(excluded.card_bank,''), payment_checks.card_bank),
                         card_country=COALESCE(NULLIF(excluded.card_country,''), payment_checks.card_country),
                         card_type=COALESCE(NULLIF(excluded.card_type,''), payment_checks.card_type),
                         ip=COALESCE(NULLIF(excluded.ip,''), payment_checks.ip),
                         checks=excluded.checks, last_checked=excluded.last_checked, next_check=excluded.next_check""",
                      (ref, gw, str(r.get("user_id") or ""), r.get("amount"), r.get("currency"), txst, out,
                       info.get("gw_status", ""), info.get("reason", ""), info.get("message", ""),
                       info.get("channel", ""), info.get("card_bank", ""), info.get("card_country", ""),
                       info.get("card_type", ""), info.get("ip", ""), checks, r["created_at"],
                       (old[2] if old else _now()), _now(), nxt))
            c.commit()
            done.append({"reference": ref, "gateway": gw, "outcome": out})
        # an order that later moved on (customer retried and paid, admin delivered) is no longer "paid but not delivered"
        c.execute("""UPDATE payment_checks SET outcome='paid', next_check=NULL WHERE outcome='paid_not_processed'
                     AND reference IN (SELECT reference FROM transactions WHERE LOWER(status) IN (%s))"""
                  % ",".join("'%s'" % s for s in PAID_STATES))
        c.commit()
        try:
            _alerts(c)
        except Exception as e:
            logger.warning(f"Payment health alerts failed: {e}")
        return done

    # ---------- summary + light ----------
    def summary(hours=24):
        c = conn()
        since = (datetime.utcnow() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")
        out = []
        for gw, like in (("paystack", "PSK%"), ("monnify", "MNF\\_%")):
            paid = c.execute(
                f"SELECT COUNT(*) FROM transactions WHERE reference LIKE ? ESCAPE '\\' AND created_at >= ? "
                f"AND LOWER(status) IN ({','.join('?' * len(PAID_STATES))})", (like, since, *PAID_STATES)).fetchone()[0]
            counts = dict(c.execute(
                "SELECT outcome, COUNT(*) FROM payment_checks WHERE gateway=? AND tx_created_at >= ? GROUP BY outcome",
                (gw, since)).fetchall())
            reasons = c.execute(
                "SELECT COALESCE(NULLIF(reason,''), NULLIF(message,''), outcome) AS why, COUNT(*) n FROM payment_checks "
                "WHERE gateway=? AND tx_created_at >= ? AND outcome IN ('fraud_block','declined') GROUP BY why ORDER BY n DESC LIMIT 5",
                (gw, since)).fetchall()
            fraud, declined = counts.get("fraud_block", 0), counts.get("declined", 0)
            pnp = c.execute("SELECT COUNT(*) FROM payment_checks WHERE gateway=? AND outcome='paid_not_processed'", (gw,)).fetchone()[0]
            streak = _streak(c, gw)
            fail_streak = int(os.getenv("PAYHEALTH_FAIL_STREAK", "3"))
            fraud_alert = int(os.getenv("PAYHEALTH_FRAUD_ALERT", "2"))
            attempts = paid + fraud + declined
            if pnp or fraud >= fraud_alert or streak >= fail_streak:
                light = "red"
            elif fraud or declined:
                light = "amber"
            elif attempts == 0 and not counts:
                light = "idle"
            else:
                light = "green"
            out.append({
                "gateway": gw, "light": light, "paid": paid, "fraud_block": fraud, "declined": declined,
                "not_completed": counts.get("not_completed", 0) + counts.get("abandoned", 0),
                "never_started": counts.get("never_started", 0), "paid_not_processed": pnp,
                "fail_streak": streak,
                "success_rate": round(paid * 100.0 / attempts, 1) if attempts else None,
                "top_reasons": [{"reason": r[0], "count": r[1]} for r in reasons],
            })
        return out

    def _streak(c, gw):
        """Failed payments in a row, newest first, stopping at the first paid order."""
        rows = c.execute(
            "SELECT reference, created_at, status FROM transactions WHERE reference LIKE ? ESCAPE '\\' "
            "AND created_at >= datetime('now','-48 hours') ORDER BY created_at DESC LIMIT 40",
            ("PSK%" if gw == "paystack" else "MNF\\_%",)).fetchall()
        checks = dict(c.execute("SELECT reference, outcome FROM payment_checks WHERE gateway=?", (gw,)).fetchall())
        n = 0
        for ref, _, st in rows:
            if str(st or "").lower() in PAID_STATES or checks.get(ref) in ("paid", "paid_not_processed"):
                break
            if checks.get(ref) in ("fraud_block", "declined"):
                n += 1
        return n

    # ---------- alerts ----------
    def _send(title, body):
        fn = app.config.get("NET365_SEND_ADMIN_ALERT")
        if fn:
            for call in (lambda: fn(title, body), lambda: fn(title=title, body=body),
                         lambda: fn(subject=title, message=body), lambda: fn(f"{title}\n\n{body}")):
                try:
                    call()
                    return "alerts"
                except TypeError:
                    continue
                except Exception as e:
                    logger.warning(f"Admin alert send failed: {e}")
                    break
        mail = app.extensions.get("net365_send_email") or send_email
        to = [x.strip() for x in os.getenv("ADMIN_ALERT_EMAILS", os.getenv("ADMIN_EMAIL", "")).split(",") if x.strip()]
        sent = False
        for addr in to:
            try:
                mail(addr, title, body)
                sent = True
            except Exception as e:
                logger.warning(f"Payment health email to {addr} failed: {e}")
        if not sent:
            logger.critical(f"PAYMENT HEALTH ALERT (no channel delivered): {title} | {body}")
        return "email" if sent else "log"

    def _alert_once(c, key, hours, title, body):
        if c.execute("SELECT 1 FROM payhealth_alerts WHERE akey=? AND created_at >= ?",
                     (key, (datetime.utcnow() - timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S"))).fetchone():
            return
        via = _send(title, body)
        c.execute("INSERT INTO payhealth_alerts(akey, title, body, created_at, delivered) VALUES(?,?,?,?,?)",
                  (key, title, body, _now(), via))
        c.commit()

    def _alerts(c):
        for row in c.execute("SELECT reference, gateway, amount, currency FROM payment_checks "
                             "WHERE outcome='paid_not_processed' AND alerted=0").fetchall():
            ref, gw, amt, cur = row
            _alert_once(c, f"pnp:{ref}", 24 * 30, f"Net365: customer PAID but order not delivered ({ref})",
                        f"{gw.title()} confirms payment of {cur or ''} {amt or ''} for {ref}, but the order is still "
                        f"waiting. Open Admin > Provider Routing > Payment health and press Deliver now, or refund.")
            c.execute("UPDATE payment_checks SET alerted=1 WHERE reference=?", (ref,))
        c.commit()
        for s in summary(24):
            gw = s["gateway"]
            if s["fraud_block"] >= int(os.getenv("PAYHEALTH_FRAUD_ALERT", "2")):
                reasons = "; ".join(f"{r['reason']} ({r['count']})" for r in s["top_reasons"]) or "no reason given"
                _alert_once(c, f"fraud:{gw}", 6, f"Net365: {gw.title()} blocked {s['fraud_block']} payments as fraud (24h)",
                            f"{gw.title()} is blocking customer payments on its checkout page. Paid in 24h: {s['paid']}. "
                            f"Reasons: {reasons}. Check the gateway dashboard and contact its support with the references "
                            f"shown in Admin > Provider Routing > Payment health.")
            if s["fail_streak"] >= int(os.getenv("PAYHEALTH_FAIL_STREAK", "3")):
                _alert_once(c, f"streak:{gw}", 3, f"Net365: last {s['fail_streak']} {gw.title()} payments failed",
                            f"No {gw.title()} payment has succeeded since the last {s['fail_streak']} failed ones. "
                            f"Customers may be unable to pay. Consider switching another gateway on.")

    # ---------- background loop ----------
    def _loop():
        time.sleep(45)
        every = max(60, int(os.getenv("PAYHEALTH_INTERVAL_SEC", "180")))
        while True:
            try:
                c = conn()
                if _take_lock(c, every - 10):
                    scan()
            except Exception as e:
                logger.warning(f"Payment health check error: {e}")
            time.sleep(every)

    if os.getenv("PAYHEALTH_ENABLED", "true").strip().lower() in ("1", "true", "yes", "on"):
        threading.Thread(target=_loop, daemon=True, name="payment-health").start()
        logger.info("Payment health check started (catches gateway-side blocks and declines)")

    # ---------- admin routes ----------
    @app.route("/api/admin/payhealth", methods=["GET"], endpoint="payhealth_summary")
    @admin_required
    def _ph_summary():
        hours = max(1, min(int(request.args.get("hours", 24) or 24), 24 * 30))
        c = conn()
        recent = c.execute(
            "SELECT reference, gateway, amount, currency, outcome, gw_status, reason, message, channel, card_bank, "
            "card_country, card_type, checks, tx_created_at, last_checked FROM payment_checks "
            "WHERE outcome NOT IN ('paid') ORDER BY CASE outcome WHEN 'paid_not_processed' THEN 0 ELSE 1 END, "
            "tx_created_at DESC LIMIT 40").fetchall()
        keys = ["reference", "gateway", "amount", "currency", "outcome", "gw_status", "reason", "message", "channel",
                "card_bank", "card_country", "card_type", "checks", "created_at", "last_checked"]
        alerts = c.execute("SELECT title, created_at, delivered FROM payhealth_alerts ORDER BY id DESC LIMIT 8").fetchall()
        last = c.execute("SELECT MAX(last_checked) FROM payment_checks").fetchone()[0]
        return jsonify({
            "success": True, "hours": hours, "gateways": summary(hours), "last_scan": last,
            "labels": OUTCOME_LABEL,
            "recent": [dict(zip(keys, r)) for r in recent],
            "alerts": [{"title": a[0], "created_at": a[1], "via": a[2]} for a in alerts],
            "can_deliver": bool(finalize),
        })

    @app.route("/api/admin/payhealth/scan", methods=["POST"], endpoint="payhealth_scan")
    @admin_required
    def _ph_scan():
        try:
            done = scan(limit=60)
            return jsonify({"success": True, "checked": len(done), "results": done})
        except Exception as e:
            logger.exception("Payment health manual scan failed")
            return jsonify({"success": False, "error": str(e)[:200]}), 500

    @app.route("/api/admin/payhealth/<ref>/recheck", methods=["POST"], endpoint="payhealth_recheck")
    @admin_required
    def _ph_recheck(ref):
        done = scan(force_refs=[ref])
        if not done:
            return jsonify({"success": False, "error": "Order not found or not a Paystack/Monnify payment"}), 404
        return jsonify({"success": True, "result": done[0]})

    @app.route("/api/admin/payhealth/<ref>/deliver", methods=["POST"], endpoint="payhealth_deliver")
    @admin_required
    def _ph_deliver(ref):
        if not finalize:
            return jsonify({"success": False, "error": "Deliver is not available on this server"}), 400
        c = conn()
        row = c.execute("SELECT outcome FROM payment_checks WHERE reference=?", (ref,)).fetchone()
        if not row or row[0] != "paid_not_processed":
            return jsonify({"success": False, "error": "Only orders the gateway confirms as paid can be delivered here"}), 400
        try:
            res = finalize(ref) or {}
        except Exception as e:
            logger.exception(f"Deliver now failed for {ref}")
            return jsonify({"success": False, "error": str(e)[:200]}), 500
        scan(force_refs=[ref])
        return jsonify({"success": bool(res.get("success")), "result": {k: res.get(k) for k in ("success", "message", "error", "already_fulfilled", "status") if k in res}})

    @app.route("/admin_payhealth.js", methods=["GET"], endpoint="payhealth_js")
    def _ph_js():
        return Response(ADMIN_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    return {"scan": scan, "summary": summary}


ADMIN_JS = r"""
(function(){
  var COL = {green:'#16a34a', amber:'#d97706', red:'#c93434', idle:'#94a3b8'};
  var TXT = {green:'Working', amber:'Some payments failing', red:'Needs attention', idle:'No recent payments'};
  var OC = {fraud_block:'#c93434', declined:'#d97706', paid_not_processed:'#7c3aed', not_completed:'#64748b', abandoned:'#94a3b8', never_started:'#94a3b8', error:'#94a3b8', error_final:'#94a3b8'};
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(ch){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[ch]; }); }
  function api(path, opt){
    if (typeof adminFetch === 'function') return adminFetch(path, opt);
    opt = opt || {}; opt.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || ''}, opt.headers || {});
    return fetch(path, opt).then(function(r){ return r.json(); });
  }
  function toast(m, t){ if (typeof showToast === 'function') showToast(m, t); else alert(m); }
  function box(){
    var b = document.getElementById('payHealthPanel');
    if (!b) {
      var tab = document.getElementById('tab-routing'); if (!tab) return null;
      b = document.createElement('div'); b.className = 'panel'; b.id = 'payHealthPanel';
      tab.insertBefore(b, tab.firstChild);
    }
    return b;
  }
  window.loadPayHealth = async function(){
    var b = box(); if (!b) return;
    var d = null; try { d = await api('/api/admin/payhealth'); } catch(e) {}
    if (!d || !d.success) { b.innerHTML = '<h3>💳 Payment health</h3><span style="color:#c93434">Could not load payment health. Make sure net365_payhealth.py is on the server.</span>'; return; }
    var gws = d.gateways.map(function(g){
      var bits = [g.paid + ' paid'];
      if (g.fraud_block) bits.push('<b style="color:#c93434">' + g.fraud_block + ' blocked as fraud</b>');
      if (g.declined) bits.push(g.declined + ' declined');
      if (g.not_completed) bits.push(g.not_completed + ' not finished by customer');
      if (g.paid_not_processed) bits.push('<b style="color:#7c3aed">' + g.paid_not_processed + ' PAID BUT NOT DELIVERED</b>');
      var rate = g.success_rate == null ? '' : ' · success rate ' + g.success_rate + '%';
      var why = g.top_reasons.length ? '<div style="font-size:12px;opacity:.8;margin:3px 0 0 21px;">Gateway reasons: ' + g.top_reasons.map(function(r){ return esc(r.reason) + ' (' + r.count + ')'; }).join(' · ') + '</div>' : '';
      var streak = g.fail_streak >= 2 ? '<div style="font-size:12px;color:#c93434;margin:3px 0 0 21px;">Last ' + g.fail_streak + ' payments failed in a row</div>' : '';
      return '<div style="padding:8px 0;border-top:1px solid var(--border-color,#e2e8f0);">'
        + '<div style="display:flex;align-items:center;gap:10px;flex-wrap:wrap;"><span style="width:11px;height:11px;border-radius:50%;background:' + COL[g.light] + ';display:inline-block;"></span>'
        + '<b style="min-width:80px;text-transform:capitalize;">' + esc(g.gateway) + '</b><span style="font-weight:600;color:' + COL[g.light] + '">' + TXT[g.light] + '</span>'
        + '<span style="font-size:12px;flex:1;min-width:200px;">' + bits.join(' · ') + rate + ' (24h)</span></div>' + why + streak + '</div>';
    }).join('');
    var rows = d.recent.map(function(r){
      var card = [r.card_type, r.card_bank, r.card_country].filter(Boolean).join(' · ');
      var why = r.reason || r.message || '';
      var act = '<button class="btn btn-secondary" style="padding:3px 8px;font-size:12px;" onclick="payHealthRecheck(\'' + esc(r.reference) + '\')">Check again</button>';
      if (r.outcome === 'paid_not_processed' && d.can_deliver) act = '<button class="btn btn-primary" style="padding:3px 8px;font-size:12px;" onclick="payHealthDeliver(\'' + esc(r.reference) + '\')">Deliver now</button> ' + act;
      return '<tr style="border-top:1px solid var(--border-color,#e2e8f0);">'
        + '<td style="padding:6px 4px;font-family:monospace;font-size:11px;">' + esc(r.reference) + '<div style="opacity:.6;font-family:inherit;">' + esc(r.created_at) + ' UTC</div></td>'
        + '<td style="padding:6px 4px;">' + esc(r.currency || '') + ' ' + esc(r.amount == null ? '' : r.amount) + '</td>'
        + '<td style="padding:6px 4px;"><span style="color:#fff;background:' + (OC[r.outcome] || '#64748b') + ';border-radius:999px;padding:2px 8px;font-size:11px;font-weight:700;white-space:nowrap;">' + esc(d.labels[r.outcome] || r.outcome) + '</span>'
        + (why ? '<div style="font-size:12px;margin-top:3px;">' + esc(why) + '</div>' : '') + (card ? '<div style="font-size:11px;opacity:.7;">' + esc(card) + '</div>' : '') + '</td>'
        + '<td style="padding:6px 4px;white-space:nowrap;">' + act + '</td></tr>';
    }).join('');
    var alerts = d.alerts.length ? '<div style="margin-top:10px;font-size:12px;"><b>Recent payment alerts</b>' + d.alerts.map(function(a){ return '<div style="padding:2px 0;opacity:.85;">' + esc(a.created_at) + ' · ' + esc(a.title) + ' · sent by ' + esc(a.via) + '</div>'; }).join('') + '</div>' : '';
    b.innerHTML = '<h3>💳 Payment health</h3>'
      + '<p style="color:var(--text-secondary);font-size:13px;margin-bottom:8px;">Payments that fail on the gateway\'s own checkout page (fraud blocks, bank declines) never come back to Net365 on their own. Every few minutes Net365 asks Paystack and Monnify about unfinished orders and shows the gateway\'s reason here. Orders are never changed automatically.</p>'
      + gws
      + '<div style="display:flex;gap:8px;align-items:center;margin:10px 0;flex-wrap:wrap;"><button class="btn btn-primary" id="phScanBtn" onclick="payHealthScan()">Check now</button><span style="font-size:12px;opacity:.7;">Last check: ' + esc(d.last_scan ? d.last_scan + ' UTC' : 'not yet') + '</span></div>'
      + (rows ? '<div style="overflow-x:auto;"><table style="width:100%;border-collapse:collapse;font-size:13px;"><thead><tr style="text-align:left;font-size:12px;opacity:.7;"><th>Order</th><th>Amount</th><th>What the gateway says</th><th></th></tr></thead><tbody>' + rows + '</tbody></table></div>' : '<div style="font-size:13px;opacity:.7;">No failed or unfinished payments found yet.</div>')
      + alerts;
  };
  window.payHealthScan = async function(){
    var btn = document.getElementById('phScanBtn'); if (btn) { btn.disabled = true; btn.textContent = 'Checking…'; }
    try { var d = await api('/api/admin/payhealth/scan', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
      toast(d.success ? ('Checked ' + d.checked + ' unfinished payment' + (d.checked === 1 ? '' : 's')) : (d.error || 'Check failed'), d.success ? 'success' : 'error'); }
    catch(e) { toast(e.message || 'Check failed', 'error'); }
    loadPayHealth();
  };
  window.payHealthRecheck = async function(ref){
    try { var d = await api('/api/admin/payhealth/' + encodeURIComponent(ref) + '/recheck', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
      toast(d.success ? ('Gateway says: ' + d.result.outcome.replace(/_/g, ' ')) : (d.error || 'Failed'), d.success ? 'success' : 'error'); }
    catch(e) { toast(e.message || 'Failed', 'error'); }
    loadPayHealth();
  };
  window.payHealthDeliver = async function(ref){
    if (!confirm('The gateway confirms ' + ref + ' was paid. Deliver it now? This runs the normal order step, which never delivers twice.')) return;
    try { var d = await api('/api/admin/payhealth/' + encodeURIComponent(ref) + '/deliver', {method:'POST', headers:{'Content-Type':'application/json'}, body:'{}'});
      toast(d.success ? 'Order sent for delivery' : ((d.result && (d.result.error || d.result.message)) || d.error || 'Could not deliver'), d.success ? 'success' : 'error'); }
    catch(e) { toast(e.message || 'Could not deliver', 'error'); }
    loadPayHealth();
  };
})();
"""
