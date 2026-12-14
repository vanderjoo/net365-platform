"""
Net365 invite-a-friend upgrade.

* POST /api/referral/invite-email   send an invitation email (rate limited, de-duplicated)
* POST /api/referral/invite-log     record that an invite was sent through a channel (for the tracker)
* GET  /api/referral/invite-info    code, link, the reward the admin has set, daily allowance, invites sent
* GET  /net365-invite.js            adds the "Invite a friend" panel to the Rewards sheet of mobile.html

The reward itself is NOT decided here. It is whatever the admin sets in the existing
Bonus / Commission tab (referral_bonus_config) and is paid by the existing referral code.
"""
import hashlib
import html
import json
import os
import re
import time
from datetime import datetime

from flask import g, jsonify, request

from net365_invite_qr import QR_JS

DAILY_LIMIT = 10
SERVER_DAILY_LIMIT = 5
CHANNELS = ("whatsapp", "sms", "telegram", "x", "facebook", "instagram", "email", "link", "copy",
            "status", "wa_group", "tg_group", "contacts", "linkedin", "threads", "snapchat", "tiktok", "fb_post", "x_post",
            "qr", "flyer", "server_sms", "server_wa")
# Every channel can be switched on/off by the admin (Admin > Invites). Server-sent SMS / WhatsApp are off by default.
CHANNEL_DEFAULTS = {
    "whatsapp": True, "sms": True, "telegram": True, "x": True, "facebook": True, "instagram": True, "email": True,
    "status": True, "wa_group": True, "tg_group": True, "contacts": True, "linkedin": True, "threads": True,
    "snapchat": True, "tiktok": True, "fb_post": True, "x_post": True, "qr": True, "flyer": True,
    "server_sms": False, "server_wa": False,
}
CHANNEL_LABELS = {
    "whatsapp": "WhatsApp number (opens WhatsApp)", "sms": "SMS from the user's own phone", "telegram": "Telegram @username",
    "x": "X / Twitter @handle", "facebook": "Facebook username (Messenger)", "instagram": "Instagram @handle",
    "email": "Email sent by Net365", "status": "Invite card image (WhatsApp Status, stories)", "wa_group": "Share to a WhatsApp group",
    "tg_group": "Share to a Telegram group", "contacts": "Phone contacts picker", "linkedin": "LinkedIn post", "threads": "Threads post",
    "snapchat": "Snapchat", "tiktok": "TikTok", "fb_post": "Facebook post", "x_post": "X post to followers", "qr": "QR code (show in person)",
    "flyer": "Printable flyer / PDF", "server_sms": "SMS sent by Net365 (paid, needs Termii)", "server_wa": "WhatsApp sent by Net365 (paid, needs approved template)",
}


def init_invite(app, db, login_required, send_email=None, admin_required=None):
    def conn():
        return db.get_db_connection()

    def setup():
        c = conn()
        c.execute("""CREATE TABLE IF NOT EXISTS invite_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT, user_id TEXT NOT NULL, channel TEXT NOT NULL,
            target_hash TEXT, created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS ix_invite_user ON invite_log(user_id, created_at)")
        c.execute("CREATE TABLE IF NOT EXISTS invite_settings (k TEXT PRIMARY KEY, v TEXT)")
        c.commit()
        c.close()

    try:
        setup()
    except Exception:
        pass

    def load_settings():
        c = conn()
        try:
            row = c.execute("SELECT v FROM invite_settings WHERE k='cfg'").fetchone()
        finally:
            c.close()
        cfg = {}
        try:
            cfg = json.loads(row[0]) if row and row[0] else {}
        except Exception:
            cfg = {}
        ch = dict(CHANNEL_DEFAULTS)
        ch.update({k: bool(v) for k, v in (cfg.get("channels") or {}).items() if k in CHANNEL_DEFAULTS})
        def _n(key, dflt, lo, hi):
            try:
                return max(lo, min(hi, int(cfg.get(key, dflt))))
            except Exception:
                return dflt
        return {"channels": ch, "daily_limit": _n("daily_limit", DAILY_LIMIT, 1, 100), "server_daily_limit": _n("server_daily_limit", SERVER_DAILY_LIMIT, 1, 50)}

    def sms_ready():
        return bool(os.environ.get("TERMII_API_KEY"))

    def wa_ready():
        return bool(os.environ.get("WA_CLOUD_TOKEN") and os.environ.get("WA_PHONE_NUMBER_ID") and os.environ.get("WA_INVITE_TEMPLATE"))

    def uid():
        return str(getattr(g, "current_user_id", None) or (getattr(g, "current_user", None) or {}).get("id") or "")

    def sent_today(c, u):
        return c.execute("SELECT COUNT(*) FROM invite_log WHERE user_id=? AND created_at >= date('now')", (u,)).fetchone()[0]

    def code_for(u):
        try:
            code = db.get_referral_code_by_user_id(u)
            if not code:
                code = db.create_referral_code(u)
            return code
        except Exception:
            return None

    def reward_info():
        try:
            cfg = db.get_referral_bonus_config() or {}
        except Exception:
            cfg = {}
        return {"enabled": bool(cfg.get("enabled", False)), "percentage": cfg.get("bonus_percentage"),
                "min_bonus": cfg.get("min_bonus"), "max_bonus": cfg.get("max_bonus")}

    def base_url():
        """Public address of THIS app. INVITE_BASE_URL wins, then FRONTEND_URL, then the address the request came in on."""
        for k in ("INVITE_BASE_URL", "FRONTEND_URL"):
            v = (os.environ.get(k) or "").strip().rstrip("/")
            if v.startswith("https://") or v.startswith("http://"):
                return v
        return (request.host_url or "").rstrip("/")

    def link_for(code):
        base = base_url()
        return f"{base}/?ref={code}" if code else base

    @app.route("/api/referral/invite-info", methods=["GET"], endpoint="invite_info")
    @login_required
    def invite_info():
        u = uid()
        c = conn()
        try:
            code = code_for(u)
            n = sent_today(c, u)
            total = c.execute("SELECT COUNT(*) FROM invite_log WHERE user_id=?", (u,)).fetchone()[0]
        finally:
            c.close()
        cfg = load_settings()
        chans = dict(cfg["channels"])
        chans["server_sms"] = chans["server_sms"] and sms_ready()
        chans["server_wa"] = chans["server_wa"] and wa_ready()
        return jsonify({"success": True, "code": code, "link": link_for(code), "page": f"{base_url()}/invite/{code}" if code else "", "reward": reward_info(), "channels": chans,
                        "daily_limit": cfg["daily_limit"], "sent_today": n, "total_invites": total})

    @app.route("/api/referral/invite-log", methods=["POST"], endpoint="invite_log")
    @login_required
    def invite_log():
        u = uid()
        d = request.get_json(silent=True) or {}
        ch = str(d.get("channel") or "").lower()
        if ch not in CHANNELS:
            return jsonify({"success": False, "error": "Unknown channel"}), 400
        c = conn()
        try:
            if sent_today(c, u) >= load_settings()["daily_limit"] * 3:
                return jsonify({"success": False, "error": "Daily invite limit reached"}), 429
            tgt = re.sub(r"\s+", "", str(d.get("target") or "").lower())[:80]
            c.execute("INSERT INTO invite_log(user_id, channel, target_hash, created_at) VALUES(?,?,?,?)",
                      (u, ch, hashlib.sha256(tgt.encode()).hexdigest() if tgt else None, datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True})

    @app.route("/api/referral/invite-email", methods=["POST"], endpoint="invite_email")
    @login_required
    def invite_email():
        u = uid()
        d = request.get_json(silent=True) or {}
        email = str(d.get("email") or "").strip().lower()
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]{2,}$", email) or len(email) > 120:
            return jsonify({"success": False, "error": "Enter a valid email address"}), 400
        if send_email is None or not load_settings()["channels"].get("email"):
            return jsonify({"success": False, "error": "Email invites are not available right now"}), 503
        try:
            me = db.get_user(u) or {}
        except Exception:
            me = {}
        own = str(me.get("email") or "").lower()
        if own and email == own:
            return jsonify({"success": False, "error": "That is your own email"}), 400
        c = conn()
        try:
            lim = load_settings()["daily_limit"]
            if sent_today(c, u) >= lim:
                return jsonify({"success": False, "error": f"You can send {lim} invites a day. Try again tomorrow."}), 429
            h = hashlib.sha256(email.encode()).hexdigest()
            if c.execute("SELECT 1 FROM invite_log WHERE user_id=? AND channel='email' AND target_hash=? AND created_at >= datetime('now','-14 days')", (u, h)).fetchone():
                return jsonify({"success": False, "error": "You already invited this email recently"}), 409
            code = code_for(u)
            name = str(me.get("full_name") or "A friend").split(" ")[0][:30]
            note = re.sub(r"[\r\n<>]", " ", str(d.get("note") or ""))[:140].strip()
            msg = (f"{name} invited you to Net365.\n\nBuy airtime, data, electricity, cable TV and exam pins in seconds, all in one app."
                   + (f"\n\n\"{note}\"" if note else "") + f"\n\nJoin here: {link_for(code)}\nReferral code: {code}\n\n"
                   "You are receiving this one message because someone you know shared your email. We will not email you again unless you sign up.")
            ok = False
            try:
                ok = bool(send_email(email, f"{name} invited you to Net365", msg))
            except Exception:
                ok = False
            if not ok:
                return jsonify({"success": False, "error": "Could not send the email. Please try again."}), 502
            c.execute("INSERT INTO invite_log(user_id, channel, target_hash, created_at) VALUES(?,?,?,?)", (u, "email", h, datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")))
            c.commit()
        finally:
            c.close()
        return jsonify({"success": True, "sent_today": None})

    def _intl(n):
        d = re.sub(r"\D", "", str(n or ""))
        if d.startswith("234"):
            return d
        if d.startswith("0"):
            return "234" + d[1:]
        return d

    def _server_gate(kind):
        """Common checks for invites that Net365 itself sends (paid channels). Returns (error_response, user_id, number, name, link)."""
        u = uid()
        cfg = load_settings()
        d = request.get_json(silent=True) or {}
        num = _intl(d.get("phone"))
        if not cfg["channels"].get(kind):
            return (jsonify({"success": False, "error": "This invite option is not available right now"}), 503), None, None, None, None
        if (kind == "server_sms" and not sms_ready()) or (kind == "server_wa" and not wa_ready()):
            return (jsonify({"success": False, "error": "This invite option is not set up yet"}), 503), None, None, None, None
        if not re.match(r"^234[789]\d{9}$", num):
            return (jsonify({"success": False, "error": "Enter a valid Nigerian mobile number"}), 400), None, None, None, None
        c = conn()
        try:
            if c.execute("SELECT COUNT(*) FROM invite_log WHERE user_id=? AND channel IN ('server_sms','server_wa') AND created_at >= date('now')", (u,)).fetchone()[0] >= cfg["server_daily_limit"]:
                return (jsonify({"success": False, "error": f"You can send {cfg['server_daily_limit']} of these a day. Try again tomorrow."}), 429), None, None, None, None
            h = hashlib.sha256(num.encode()).hexdigest()
            if c.execute("SELECT 1 FROM invite_log WHERE channel IN ('server_sms','server_wa') AND target_hash=? AND created_at >= datetime('now','-14 days')", (h,)).fetchone():
                return (jsonify({"success": False, "error": "That number was invited recently"}), 409), None, None, None, None
        finally:
            c.close()
        try:
            me = db.get_user(u) or {}
        except Exception:
            me = {}
        name = str(me.get("full_name") or "A friend").split(" ")[0][:30]
        return None, u, num, name, link_for(code_for(u))

    def _record(u, kind, num):
        c = conn()
        try:
            c.execute("INSERT INTO invite_log(user_id, channel, target_hash, created_at) VALUES(?,?,?,?)",
                      (u, kind, hashlib.sha256(num.encode()).hexdigest(), datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S")))
            c.commit()
        finally:
            c.close()

    @app.route("/api/referral/invite-sms", methods=["POST"], endpoint="invite_sms")
    @login_required
    def invite_sms():
        """SMS sent by Net365 through Termii. Off until the admin turns it on AND TERMII_API_KEY is set."""
        err, u, num, name, link = _server_gate("server_sms")
        if err:
            return err
        import requests
        body = {"to": num, "from": os.environ.get("TERMII_SENDER_ID", "Net365"), "type": "plain",
                "channel": os.environ.get("TERMII_CHANNEL", "dnd"), "api_key": os.environ.get("TERMII_API_KEY"),
                "sms": f"{name} invited you to Net365: airtime, data, bills and exam pins in seconds. Join: {link}"}
        try:
            r = requests.post("https://api.ng.termii.com/api/sms/send", json=body, timeout=15)
            ok = r.status_code == 200 and ("message_id" in r.text or "successfully" in r.text.lower())
        except Exception:
            ok = False
        if not ok:
            return jsonify({"success": False, "error": "Could not send the SMS. Please try again."}), 502
        _record(u, "server_sms", num)
        return jsonify({"success": True})

    @app.route("/api/referral/invite-wa", methods=["POST"], endpoint="invite_wa")
    @login_required
    def invite_wa():
        """WhatsApp sent by Net365 using an approved template (body variables: {{1}} inviter's first name, {{2}} link)."""
        err, u, num, name, link = _server_gate("server_wa")
        if err:
            return err
        import requests
        payload = {"messaging_product": "whatsapp", "to": num, "type": "template",
                   "template": {"name": os.environ.get("WA_INVITE_TEMPLATE"), "language": {"code": os.environ.get("WA_INVITE_TEMPLATE_LANG", "en")},
                                "components": [{"type": "body", "parameters": [{"type": "text", "text": name}, {"type": "text", "text": link}]}]}}
        try:
            r = requests.post(f"https://graph.facebook.com/v21.0/{os.environ.get('WA_PHONE_NUMBER_ID')}/messages", json=payload, timeout=15,
                              headers={"Authorization": f"Bearer {os.environ.get('WA_CLOUD_TOKEN')}"})
            ok = r.status_code in (200, 201)
        except Exception:
            ok = False
        if not ok:
            return jsonify({"success": False, "error": "Could not send the WhatsApp message. Please try again."}), 502
        _record(u, "server_wa", num)
        return jsonify({"success": True})

    if admin_required is not None:
        @app.route("/api/admin/invite/settings", methods=["GET"], endpoint="invite_admin_get")
        @admin_required
        def invite_admin_get():
            cfg = load_settings()
            c = conn()
            try:
                rows = c.execute("SELECT channel, COUNT(*) FROM invite_log WHERE created_at >= datetime('now','-30 days') GROUP BY channel").fetchall()
                inviters = c.execute("SELECT COUNT(DISTINCT user_id) FROM invite_log WHERE created_at >= datetime('now','-30 days')").fetchone()[0]
            finally:
                c.close()
            return jsonify({"success": True, "settings": cfg, "labels": CHANNEL_LABELS, "sms_ready": sms_ready(), "wa_ready": wa_ready(),
                            "last30": {r[0]: r[1] for r in rows}, "inviters_30d": inviters})

        @app.route("/api/admin/invite/settings", methods=["POST"], endpoint="invite_admin_set")
        @admin_required
        def invite_admin_set():
            d = request.get_json(silent=True) or {}
            cur = load_settings()
            chans = dict(cur["channels"])
            for k, v in (d.get("channels") or {}).items():
                if k in CHANNEL_DEFAULTS:
                    chans[k] = bool(v)
            def _n(key, lo, hi):
                try:
                    return max(lo, min(hi, int(d.get(key, cur[key]))))
                except Exception:
                    return cur[key]
            cfg = {"channels": chans, "daily_limit": _n("daily_limit", 1, 100), "server_daily_limit": _n("server_daily_limit", 1, 50)}
            c = conn()
            try:
                c.execute("INSERT INTO invite_settings(k, v) VALUES('cfg', ?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (json.dumps(cfg),))
                c.commit()
            finally:
                c.close()
            return jsonify({"success": True, "settings": cfg})

    @app.route("/admin_invite.js", methods=["GET"], endpoint="invite_admin_js")
    def invite_admin_js():
        return app.response_class(ADMIN_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})

    @app.route("/net365-qr.js", methods=["GET"], endpoint="invite_qr_js")
    def invite_qr_js():
        return app.response_class(QR_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "public, max-age=86400"})

    @app.route("/invite/<code>", methods=["GET"], endpoint="invite_page")
    def invite_page(code):
        """Public invite card: QR + join button. Also the printable flyer (?print=1 opens the print dialog)."""
        if not re.match(r"^[A-Za-z0-9_\-]{3,24}$", code or ""):
            return "Not found", 404
        link = f"{base_url()}/?ref={code}"
        page = INVITE_PAGE.replace("__CODE__", html.escape(code)).replace("__LINK__", html.escape(link, quote=True)).replace("__LINKJS__", json.dumps(link).replace("<", "\\u003c"))
        return app.response_class(page, content_type="text/html; charset=utf-8", headers={"Cache-Control": "no-cache"})

    @app.route("/net365-invite.js", methods=["GET"], endpoint="invite_js")
    def invite_js():
        return app.response_class(INVITE_JS, content_type="application/javascript; charset=utf-8", headers={"Cache-Control": "no-cache"})


INVITE_PAGE = """<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Join Net365</title><meta property="og:title" content="Join Net365"><meta property="og:description" content="Airtime, data, electricity, cable TV and exam pins in seconds.">
<style>:root{color-scheme:light dark;--bg:#f4f1ff;--card:#fff;--ink:#16122b;--sub:#5d5877;--brand:#5b3df5}
@media(prefers-color-scheme:dark){:root{--bg:#0b0a14;--card:#16142a;--ink:#f3f1ff;--sub:#a9a4c6}}
body{margin:0;min-height:100vh;display:grid;place-items:center;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;padding:16px}
.card{width:min(420px,100%);background:var(--card);border-radius:28px;padding:28px 24px;text-align:center;box-shadow:0 18px 50px rgba(91,61,245,.25)}
h1{margin:0;font-size:30px}h1 b{color:#ff6a00}.sub{color:var(--sub);margin:6px 0 18px}
#qr{background:#fff;border-radius:16px;padding:14px;display:inline-block}#qr svg{display:block;width:230px;height:230px}
.code{margin:16px 0 4px;font-size:13px;letter-spacing:.14em;color:var(--sub)}.code b{display:block;font-size:26px;letter-spacing:.08em;color:var(--ink)}
a.btn,button{display:block;margin:12px 0 0;padding:14px;border-radius:14px;border:0;background:var(--brand);color:#fff;font:inherit;font-weight:700;text-decoration:none;cursor:pointer}
button.alt{background:transparent;color:var(--brand);border:1px solid var(--brand)}
@media print{body{background:#fff;color:#000}.card{box-shadow:none;border:2px solid #000}a.btn,button{display:none}}</style></head>
<body><div class="card"><h1>Net<b>365</b></h1><p class="sub">Airtime, data, electricity, cable TV and exam pins in seconds.</p>
<div id="qr"></div><div class="code">SCAN OR USE MY CODE<b>__CODE__</b></div>
<a class="btn" href="__LINK__">Join Net365</a><button class="alt" onclick="window.print()">Print or save as PDF</button></div>
<script src="/net365-qr.js"></script>
<script>(function(){var link=__LINKJS__;try{var q=qrcode(0,'M');q.addData(link);q.make();document.getElementById('qr').innerHTML=q.createSvgTag({cellSize:6,margin:0,scalable:true});}catch(e){document.getElementById('qr').textContent=link;}
if(/[?&]print=1/.test(location.search))setTimeout(function(){window.print();},600);})();</script></body></html>"""

ADMIN_JS = r"""
(function(){
  function api(p, o){ if (typeof adminFetch === 'function') return adminFetch(p, o); o = o || {}; o.headers = Object.assign({'X-Admin-Secret': localStorage.getItem('adminSecret') || '', 'Content-Type': 'application/json'}, o.headers || {}); return fetch(p, o).then(function(r){ return r.json(); }); }
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  window.loadInviteAdmin = async function(){
    var el = document.getElementById('invitePanel'); if (!el) return;
    el.innerHTML = 'Loading…';
    var d = await api('/api/admin/invite/settings');
    if (!d || !d.success) { el.innerHTML = '<p>Could not load invite settings.</p>'; return; }
    var s = d.settings, ch = s.channels, lab = d.labels || {}, n = d.last30 || {};
    var paid = {server_sms: !d.sms_ready ? 'Needs TERMII_API_KEY (and optional TERMII_SENDER_ID) on the server' : 'Ready', server_wa: !d.wa_ready ? 'Needs WA_CLOUD_TOKEN, WA_PHONE_NUMBER_ID and WA_INVITE_TEMPLATE' : 'Ready'};
    el.innerHTML = '<h3 style="margin:0 0 4px">Invite channels</h3><p style="opacity:.75;margin:0 0 12px">Choose which ways customers and dealers can invite friends. Changes apply to the app and the bots straight away. Reward amounts are set in the Bonus / Commission tab.</p>'
      + '<div style="display:grid;gap:8px">' + Object.keys(ch).map(function(k){
          return '<label style="display:flex;justify-content:space-between;gap:10px;align-items:center;padding:10px 12px;border:1px solid rgba(128,128,128,.3);border-radius:12px"><span><b>' + esc(lab[k] || k) + '</b>'
            + (paid[k] ? '<br><small style="opacity:.75">' + esc(paid[k]) + '</small>' : '') + '<br><small style="opacity:.6">Last 30 days: ' + (n[k] || 0) + ' sent</small></span><input type="checkbox" data-k="' + k + '"' + (ch[k] ? ' checked' : '') + ' style="width:22px;height:22px"></label>'; }).join('') + '</div>'
      + '<div style="display:flex;gap:12px;margin-top:12px;flex-wrap:wrap"><label>Invites per user per day <input id="ivDaily" type="number" min="1" max="100" value="' + s.daily_limit + '" style="width:70px"></label>'
      + '<label>Paid SMS / WhatsApp per user per day <input id="ivSrv" type="number" min="1" max="50" value="' + s.server_daily_limit + '" style="width:70px"></label></div>'
      + '<p style="opacity:.7;margin-top:8px">' + (d.inviters_30d || 0) + ' people sent invites in the last 30 days.</p>'
      + '<button id="ivSave" class="btn btn-primary" style="margin-top:8px">Save invite settings</button> <span id="ivMsg"></span>';
    document.getElementById('ivSave').onclick = async function(){
      var c = {}; Array.prototype.forEach.call(el.querySelectorAll('input[data-k]'), function(i){ c[i.getAttribute('data-k')] = i.checked; });
      var r = await api('/api/admin/invite/settings', {method: 'POST', body: JSON.stringify({channels: c, daily_limit: Number(document.getElementById('ivDaily').value), server_daily_limit: Number(document.getElementById('ivSrv').value)})});
      document.getElementById('ivMsg').textContent = r && r.success ? 'Saved' : 'Could not save';
    };
  };
})();
"""

INVITE_JS = r"""
(function(){
  'use strict';
  function $(id){ return document.getElementById(id); }
  function esc(s){ return String(s == null ? '' : s).replace(/[&<>"']/g, function(c){ return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]; }); }
  function j(url, body){ var o = {credentials:'include', headers:{'Content-Type':'application/json'}}; if (body !== undefined) { o.method = 'POST'; o.body = JSON.stringify(body); }
    return fetch(url, o).then(function(r){ return r.json().catch(function(){ return {success:false, error:'Server error'}; }); }); }
  function tst(m, t){ if (typeof window.toast === 'function') window.toast(m, t || 'info'); else alert(m); }
  var info = null;
  function on(k){ return !info || !info.channels || info.channels[k] !== false; }
  var BTN = 'border:0;border-radius:12px;padding:10px 6px;background:rgba(128,128,128,.2);color:inherit;font:inherit;font-size:12px';
  function intl(n){ var d = String(n || '').replace(/\D/g, ''); if (d.indexOf('234') === 0) return d; if (d.charAt(0) === '0') return '234' + d.slice(1); return d; }
  function handle(h){ return String(h || '').trim().replace(/^@/, '').replace(/^https?:\/\/[^\/]+\//, '').replace(/[^A-Za-z0-9_.\-]/g, ''); }
  function myName(){ try { return (currentUser && (currentUser.full_name || currentUser.name) || '').split(' ')[0]; } catch (e) { return ''; } }
  function link(){ return info ? info.link : location.origin; }
  function message(){ var n = myName(); return (n ? n + ' invited you to Net365. ' : 'Join me on Net365. ') + 'Airtime, data, electricity, cable TV and exam pins in seconds. Join with my link: ' + link() + (info && info.code ? ' (code ' + info.code + ')' : ''); }
  function copy(t){ try { if (navigator.clipboard) return navigator.clipboard.writeText(t); } catch (e) {} return Promise.resolve(); }
  function logSend(ch, target){ j('/api/referral/invite-log', {channel: ch, target: target || ''}); }
  function go(url){ window.open(url, '_blank'); }

  /* ---- QR + invite card (drawn locally, no external service) ---- */
  var qrP = null;
  function loadQR(){
    if (window.qrcode) return Promise.resolve();
    if (!qrP) qrP = new Promise(function(res, rej){ var s = document.createElement('script'); s.src = '/net365-qr.js'; s.onload = res; s.onerror = rej; document.head.appendChild(s); });
    return qrP;
  }
  function drawQR(ctx, text, x, y, size){
    var q = window.qrcode(0, 'M'); q.addData(text); q.make(); var n = q.getModuleCount(), cell = size / n;
    ctx.fillStyle = '#fff'; ctx.fillRect(x - 16, y - 16, size + 32, size + 32); ctx.fillStyle = '#000';
    for (var r = 0; r < n; r++) for (var c = 0; c < n; c++) if (q.isDark(r, c)) ctx.fillRect(x + c * cell, y + r * cell, Math.ceil(cell), Math.ceil(cell));
  }
  async function cardCanvas(){
    await loadQR();
    var cv = document.createElement('canvas'); cv.width = 1080; cv.height = 1350; var c = cv.getContext('2d');
    var g = c.createLinearGradient(0, 0, 1080, 1350); g.addColorStop(0, '#5b3df5'); g.addColorStop(1, '#ff6a00'); c.fillStyle = g; c.fillRect(0, 0, 1080, 1350);
    c.fillStyle = '#fff'; c.textAlign = 'center';
    c.font = '800 96px system-ui, sans-serif'; c.fillText('Net365', 540, 190);
    c.font = '600 44px system-ui, sans-serif'; c.fillText((myName() ? myName() + ' invited you' : 'You are invited'), 540, 270);
    c.font = '400 36px system-ui, sans-serif'; c.fillText('Airtime, data, electricity, cable TV', 540, 330); c.fillText('and exam pins in seconds', 540, 380);
    drawQR(c, link(), 290, 470, 500);
    c.fillStyle = '#fff'; c.font = '600 34px system-ui, sans-serif'; c.fillText('Scan to join, or use my code', 540, 1100);
    c.font = '800 80px system-ui, sans-serif'; c.fillText(info && info.code || '', 540, 1200);
    c.font = '400 30px system-ui, sans-serif'; c.fillText(link().replace(/^https?:\/\//, ''), 540, 1270);
    return cv;
  }
  async function shareCard(){
    try {
      var cv = await cardCanvas();
      cv.toBlob(async function(blob){
        var f = new File([blob], 'net365-invite.png', {type: 'image/png'});
        if (navigator.canShare && navigator.canShare({files: [f]})) { try { await navigator.share({files: [f], text: message()}); logSend('status'); refresh(); return; } catch (e) { return; } }
        var a = document.createElement('a'); a.href = URL.createObjectURL(blob); a.download = 'net365-invite.png'; document.body.appendChild(a); a.click(); a.remove();
        tst('Invite card saved. Post it to your WhatsApp Status or stories.', 'success'); logSend('status'); refresh();
      }, 'image/png');
    } catch (e) { tst('Could not make the card', 'error'); }
  }
  async function showQR(){
    try { await loadQR(); } catch (e) { return tst('Could not make the QR code', 'error'); }
    var ov = document.createElement('div'); ov.style.cssText = 'position:fixed;inset:0;z-index:99999;background:rgba(0,0,0,.85);display:grid;place-items:center;padding:20px';
    var cv = document.createElement('canvas'); cv.width = 640; cv.height = 640; cv.style.cssText = 'width:min(80vw,380px);height:auto;border-radius:16px'; var c = cv.getContext('2d'); c.fillStyle = '#fff'; c.fillRect(0, 0, 640, 640); drawQR(c, link(), 40, 40, 560);
    var box = document.createElement('div'); box.style.cssText = 'text-align:center;color:#fff';
    box.innerHTML = '<div style="font-size:18px;margin-bottom:10px">Let them scan this to join Net365</div>'; box.appendChild(cv);
    var code = document.createElement('div'); code.style.cssText = 'font-size:24px;font-weight:800;margin-top:12px;letter-spacing:.08em'; code.textContent = (info && info.code) || ''; box.appendChild(code);
    var x = document.createElement('button'); x.textContent = 'Close'; x.style.cssText = 'margin-top:14px;padding:12px 28px;border-radius:12px;border:0;font:inherit;font-weight:700'; x.onclick = function(){ ov.remove(); }; box.appendChild(x);
    ov.appendChild(box); ov.onclick = function(e){ if (e.target === ov) ov.remove(); }; document.body.appendChild(ov); logSend('qr');
  }
  async function pickContacts(){
    if (!(navigator.contacts && navigator.contacts.select)) return tst('This phone cannot open contacts from the browser. Use the number box above.', 'info');
    var list; try { list = await navigator.contacts.select(['name', 'tel'], {multiple: true}); } catch (e) { return; }
    if (!list || !list.length) return;
    var ov = document.createElement('div'); ov.style.cssText = 'position:fixed;inset:0;z-index:99999;background:rgba(0,0,0,.8);display:grid;place-items:center;padding:16px';
    var box = document.createElement('div'); box.style.cssText = 'background:var(--card,#16142a);color:inherit;border-radius:20px;padding:16px;width:min(420px,100%);max-height:80vh;overflow:auto';
    box.innerHTML = '<b>Send to your contacts</b><div style="font-size:12px;opacity:.7;margin:4px 0 8px">Tap a button for each person. Only the contacts you picked are used, and nothing is uploaded.</div>' + list.map(function(p, i){
      var num = (p.tel && p.tel[0]) || '', nm = (p.name && p.name[0]) || num;
      return '<div style="display:flex;justify-content:space-between;align-items:center;gap:8px;padding:8px 0;border-top:1px solid rgba(128,128,128,.25)"><span style="min-width:0;overflow:hidden;text-overflow:ellipsis">' + esc(nm) + '</span><span style="white-space:nowrap"><button data-w="' + i + '" style="' + BTN + '">WhatsApp</button> <button data-s="' + i + '" style="' + BTN + '">SMS</button></span></div>'; }).join('')
      + '<button id="ivCx" style="margin-top:12px;width:100%;' + BTN + '">Done</button>';
    ov.appendChild(box); document.body.appendChild(ov);
    box.querySelector('#ivCx').onclick = function(){ ov.remove(); refresh(); };
    Array.prototype.forEach.call(box.querySelectorAll('[data-w]'), function(b){ b.onclick = function(){ var p = list[Number(b.getAttribute('data-w'))]; var n = intl((p.tel || [''])[0]); go('https://wa.me/' + n + '?text=' + encodeURIComponent(message())); logSend('contacts', n); b.textContent = 'Sent ✓'; }; });
    Array.prototype.forEach.call(box.querySelectorAll('[data-s]'), function(b){ b.onclick = function(){ var p = list[Number(b.getAttribute('data-s'))]; var n = intl((p.tel || [''])[0]); location.href = 'sms:+' + n + '?&body=' + encodeURIComponent(message()); logSend('contacts', n); b.textContent = 'Sent ✓'; }; });
  }

  /* ---- one-person invites ---- */
  var CH = [
    ['whatsapp', 'WhatsApp number', '0803 123 4567', 'tel'], ['sms', 'SMS from my phone', '0803 123 4567', 'tel'],
    ['server_sms', 'SMS sent by Net365', '0803 123 4567', 'tel'], ['server_wa', 'WhatsApp sent by Net365', '0803 123 4567', 'tel'],
    ['telegram', 'Telegram @username', '@username', 'text'], ['x', 'X / Twitter @handle', '@handle', 'text'],
    ['facebook', 'Facebook username', 'username', 'text'], ['instagram', 'Instagram @handle', '@handle', 'text'], ['email', 'Email address', 'friend@example.com', 'email']
  ];
  async function send(){
    var ch = $('ivCh').value, raw = $('ivTo').value.trim(), msg = message(), enc = encodeURIComponent(msg);
    if (!raw) { tst('Enter who you want to invite', 'info'); return; }
    if (ch === 'whatsapp') { var n = intl(raw); if (n.length < 11) return tst('That number looks too short', 'error'); go('https://wa.me/' + n + '?text=' + enc); }
    else if (ch === 'sms') { var p = intl(raw); if (p.length < 11) return tst('That number looks too short', 'error'); location.href = 'sms:+' + p + '?&body=' + enc; }
    else if (ch === 'server_sms' || ch === 'server_wa') {
      var b = $('ivGo'); b.disabled = true; var r = await j(ch === 'server_sms' ? '/api/referral/invite-sms' : '/api/referral/invite-wa', {phone: raw}); b.disabled = false;
      if (r.success) { tst('Invitation sent', 'success'); $('ivTo').value = ''; refresh(); } else tst(r.error || 'Could not send', 'error'); return;
    }
    else if (ch === 'telegram') { var t = handle(raw); if (!t) return tst('Enter their Telegram username', 'error'); await copy(msg); tst('Message copied. Paste it in the chat that opens.', 'success'); go('https://t.me/' + t); }
    else if (ch === 'x') { var x = handle(raw); if (!x) return tst('Enter their X handle', 'error'); go('https://twitter.com/intent/tweet?text=' + encodeURIComponent('@' + x + ' ' + msg)); }
    else if (ch === 'facebook') { var f = handle(raw); if (!f) return tst('Enter their Facebook username', 'error'); await copy(msg); tst('Message copied. Paste it in Messenger.', 'success'); go('https://m.me/' + f); }
    else if (ch === 'instagram') { var ig = handle(raw); if (!ig) return tst('Enter their Instagram handle', 'error'); await copy(msg); tst('Message copied. Paste it in the chat.', 'success'); go('https://ig.me/m/' + ig); }
    else if (ch === 'email') {
      var b2 = $('ivGo'); b2.disabled = true; var r2 = await j('/api/referral/invite-email', {email: raw}); b2.disabled = false;
      if (r2.success) { tst('Invitation emailed', 'success'); $('ivTo').value = ''; refresh(); } else tst(r2.error || 'Could not send', 'error'); return;
    }
    logSend(ch, raw); refresh();
  }

  /* ---- share to many ---- */
  var MANY = [
    ['status', '🖼 Invite card', shareCard], ['qr', '🔳 Show QR', showQR],
    ['wa_group', '👥 WhatsApp group', function(){ go('https://wa.me/?text=' + encodeURIComponent(message())); logSend('wa_group'); }],
    ['tg_group', '✈️ Telegram group', function(){ go('https://t.me/share/url?url=' + encodeURIComponent(link()) + '&text=' + encodeURIComponent('Join me on Net365: airtime, data, bills and exam pins in seconds.')); logSend('tg_group'); }],
    ['contacts', '📇 My contacts', pickContacts],
    ['fb_post', '📘 Facebook post', function(){ go('https://www.facebook.com/sharer/sharer.php?u=' + encodeURIComponent(link()) + '&quote=' + encodeURIComponent(message())); logSend('fb_post'); }],
    ['x_post', '🐦 X post', function(){ go('https://twitter.com/intent/tweet?text=' + encodeURIComponent(message())); logSend('x_post'); }],
    ['linkedin', '💼 LinkedIn', function(){ go('https://www.linkedin.com/sharing/share-offsite/?url=' + encodeURIComponent(link())); logSend('linkedin'); }],
    ['threads', '🧵 Threads', function(){ go('https://www.threads.net/intent/post?text=' + encodeURIComponent(message())); logSend('threads'); }],
    ['snapchat', '👻 Snapchat', function(){ go('https://www.snapchat.com/scan?attachmentUrl=' + encodeURIComponent(link())); logSend('snapchat'); }],
    ['tiktok', '🎵 TikTok', async function(){ await copy(message()); tst('Message copied. Paste it in your TikTok bio, comment or message.', 'success'); go('https://www.tiktok.com/'); logSend('tiktok'); }],
    ['flyer', '🖨 Print flyer', function(){ if (info && info.code) { go((info.page || ('/invite/' + encodeURIComponent(info.code))) + '?print=1'); logSend('flyer'); } }]
  ];

  function render(){
    var box = $('ivBox'); if (!box) return;
    var opts = CH.filter(function(c){ return on(c[0]) && (c[0].indexOf('server_') !== 0 || (info && info.channels && info.channels[c[0]])); });
    var sel = $('ivCh'), cur = sel.value; sel.innerHTML = opts.map(function(c){ return '<option value="' + c[0] + '">' + c[1] + '</option>'; }).join(''); if (cur) sel.value = cur; if (!sel.value && opts[0]) sel.value = opts[0][0];
    $('ivOne').style.display = opts.length ? '' : 'none';
    var many = MANY.filter(function(m){ return on(m[0]) && (m[0] !== 'contacts' || (navigator.contacts && navigator.contacts.select)); });
    $('ivMany').innerHTML = many.map(function(m){ return '<button type="button" data-m="' + m[0] + '" style="' + BTN + '">' + m[1] + '</button>'; }).join('');
    Array.prototype.forEach.call($('ivMany').querySelectorAll('[data-m]'), function(b){ b.onclick = function(){ MANY.filter(function(m){ return m[0] === b.getAttribute('data-m'); })[0][2](); }; });
    $('ivManyWrap').style.display = many.length ? '' : 'none';
    sel.onchange(); 
  }

  function build(){
    var sheet = $('referralSheet'); if (!sheet || $('ivBox')) return;
    var host = sheet.querySelector('.sheet'); var anchor = host && host.querySelector('.ref-box'); if (!anchor) return;
    var box = document.createElement('div'); box.id = 'ivBox'; box.style.cssText = 'margin-top:14px';
    box.innerHTML = '<div id="ivReward" style="font-size:13px;opacity:.85;margin-bottom:8px"></div>'
      + '<div id="ivOne" style="display:grid;grid-template-columns:1fr;gap:8px"><b style="font-size:13px">Invite one person</b>'
      + '<select id="ivCh" style="padding:12px;border-radius:12px;border:1px solid rgba(128,128,128,.35);background:transparent;color:inherit;font:inherit"></select>'
      + '<div style="display:flex;gap:8px"><input id="ivTo" placeholder="0803 123 4567" style="flex:1;padding:12px;border-radius:12px;border:1px solid rgba(128,128,128,.35);background:transparent;color:inherit;font:inherit;min-width:0"><button type="button" id="ivPick" style="display:none;border:0;border-radius:12px;padding:0 12px;background:rgba(128,128,128,.2);color:inherit">📇</button></div>'
      + '<button type="button" class="btn-hero inline" id="ivGo">Send invite</button></div>'
      + '<div id="ivManyWrap" style="margin-top:12px"><b style="font-size:13px">Share to many people</b><div id="ivMany" style="display:grid;grid-template-columns:repeat(3,1fr);gap:6px;margin-top:6px"></div></div>'
      + '<div style="display:flex;gap:8px;margin-top:8px;flex-wrap:wrap"><button type="button" id="ivCopy" style="flex:1;' + BTN + '">Copy link</button><button type="button" id="ivMore" style="flex:1;' + BTN + '">More apps…</button></div>'
      + '<div id="ivStats" style="margin-top:12px;font-size:13px"></div>'
      + '<div style="font-size:11px;opacity:.65;margin-top:8px">Invites open in your own app, so the message comes from you. Paid SMS or WhatsApp from Net365 only go to numbers you type yourself.</div>';
    anchor.insertAdjacentElement('afterend', box);
    var old = host.querySelector('button.btn-hero.inline[onclick*="shareReferral"]'); if (old) old.style.display = 'none';
    $('ivCh').onchange = function(){ var c = CH.filter(function(x){ return x[0] === $('ivCh').value; })[0]; if (!c) return; $('ivTo').placeholder = c[2]; $('ivTo').type = c[3] === 'tel' ? 'tel' : (c[3] === 'email' ? 'email' : 'text'); $('ivTo').value = '';
      $('ivPick').style.display = (navigator.contacts && navigator.contacts.select && c[3] !== 'text') ? '' : 'none'; };
    $('ivGo').onclick = send;
    $('ivCopy').onclick = async function(){ await copy(message()); logSend('copy'); tst('Invite message copied', 'success'); refresh(); };
    $('ivMore').onclick = function(){ if (navigator.share) { navigator.share({title: 'Join Net365', text: message()}).then(function(){ logSend('link'); refresh(); }).catch(function(){}); } else { copy(message()); tst('Invite message copied', 'success'); } };
    $('ivPick').onclick = async function(){ try { var ch = $('ivCh').value; var r = await navigator.contacts.select([ch === 'email' ? 'email' : 'tel'], {multiple: false}); if (r && r[0]) { var v = (ch === 'email' ? r[0].email : r[0].tel); if (v && v[0]) $('ivTo').value = v[0]; } } catch (e) {} };
    render();
  }

  async function refresh(){
    build(); if (!$('ivBox')) return;
    var i = await j('/api/referral/invite-info'); if (i && i.success) { info = i; render(); }
    var st = await j('/api/referral/stats');
    if (info && info.reward) {
      var r = info.reward;
      $('ivReward').innerHTML = r.enabled && r.percentage ? '🎁 You earn <b>' + esc(r.percentage) + '%</b> of what your friend spends' + (r.max_bonus ? ' (up to ₦' + Number(r.max_bonus).toLocaleString('en-NG') + ' per order)' : '') + '.' : 'Invite friends and they get started with Net365.';
    }
    var s = (st && st.stats) || {};
    if ($('ivStats')) $('ivStats').innerHTML = '<div style="display:grid;grid-template-columns:repeat(4,1fr);gap:6px;text-align:center">'
      + [['Invites sent', info ? info.total_invites : 0], ['Joined', s.total || 0], ['Bought', s.completed || 0], ['Earned', '₦' + Number(s.total_earnings || 0).toLocaleString('en-NG')]].map(function(x){ return '<div><b style="display:block;font-size:16px">' + esc(x[1]) + '</b><small style="opacity:.7">' + x[0] + '</small></div>'; }).join('') + '</div>';
  }

  var _open = window.openRewards;
  window.openRewards = function(){ var r = _open ? _open.apply(this, arguments) : undefined; setTimeout(refresh, 150); return r; };
  document.addEventListener('DOMContentLoaded', build);
})();
"""
