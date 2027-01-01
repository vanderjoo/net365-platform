"""Tracked "buy in chat" links: website buttons, receipt links, social posts and posters.

OFF unless NET365_REACH_ENABLED=true.
  /go/<tg|wa>/<source>/<service>   counts the tap and opens the bot on that service
  /reach.js                        adds the buttons to the website and mobile page
  /reach                           report and ready-made links (admin secret needed)

WhatsApp buttons appear only when WHATSAPP_BOT_NUMBER is set to the BOT's number (digits, e.g. 2348012345678).
"""
import logging
import os
import re
from datetime import datetime, timezone
from urllib.parse import quote

from flask import Response, jsonify, redirect, request

log = logging.getLogger("net365.reach")
SERVICES = ("airtime", "data", "tv", "electricity")
SOURCE_RE = re.compile(r"^[a-z0-9]{2,20}$")
PAID = ("success", "successful", "completed")


def enabled():
    return os.getenv("NET365_REACH_ENABLED", "").strip().lower() in ("1", "true", "yes", "on")


def wa_number():
    n = re.sub(r"\D", "", os.getenv("WHATSAPP_BOT_NUMBER", ""))
    return n if 10 <= len(n) <= 15 else ""


def bot_name():
    n = os.getenv("TELEGRAM_BOT_USERNAME", "").strip().lstrip("@")
    return n if re.fullmatch(r"\w{5,32}", n) else "Net365_Bot"


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def target(channel, source, service):
    if channel == "wa":
        return f"https://wa.me/{wa_number()}?text=" + quote(f"Buy {service} (via {source})")
    return f"https://t.me/{bot_name()}?start={service}_{source}"


def receipt_line(context):
    """A short 'buy in chat next time' line for receipt emails. Empty when off or not a receipt."""
    kind = str((context or {}).get("tx_type") or "").lower()
    base = (os.getenv("NET365_PUBLIC_URL") or os.getenv("FRONTEND_URL") or "").strip().rstrip("/")
    if not enabled() or not kind or not base:
        return ""
    service = ("data" if "data" in kind else "tv" if "cable" in kind or kind == "tv"
               else "electricity" if "electric" in kind or "util" in kind else "airtime")
    line = f"\n\nNext time, buy in chat.\nTelegram: {base}/go/tg/receipt/{service}"
    if wa_number():
        line += f"\nWhatsApp: {base}/go/wa/receipt/{service}"
    return line


class Reach:
    def __init__(self, db):
        self.db = db
        self.sql("CREATE TABLE IF NOT EXISTS reach_click (id INTEGER PRIMARY KEY AUTOINCREMENT, at TEXT, channel TEXT, source TEXT, service TEXT)")
        self.sql("CREATE TABLE IF NOT EXISTS reach_chat (wa TEXT PRIMARY KEY, source TEXT, service TEXT, first_at TEXT, was_buyer INTEGER NOT NULL DEFAULT 0)")

    def sql(self, q, args=()):
        c = self.db.get_db_connection()
        try:
            cur = c.execute(q, args)
            rows = [dict(r) for r in cur.fetchall()] if cur.description else cur.rowcount
            c.commit()
            return rows
        finally:
            c.close()

    def arrived(self, wa, source, service):
        """First time this chat came through a tracked link."""
        marks = ",".join("?" * len(PAID))
        was = 0
        try:
            was = 1 if self.sql(f"SELECT 1 x FROM transactions t JOIN whatsapp_links l ON l.user_id=t.user_id "
                                f"WHERE l.wa_number=? AND lower(t.status) IN ({marks}) LIMIT 1", (wa, *PAID)) else 0
        except Exception:
            log.debug("no chat links yet", exc_info=True)
        self.sql("INSERT OR IGNORE INTO reach_chat (wa,source,service,first_at,was_buyer) VALUES (?,?,?,?,?)",
                 (wa, source, service, now(), was))

    def report(self):
        rows = {}

        def row(source):
            return rows.setdefault(source, {"source": source, "taps": 0, "chats": 0, "new_buyers": 0, "sales": 0, "amount": 0})

        for r in self.sql("SELECT source, COUNT(*) n FROM reach_click GROUP BY source"):
            row(r["source"])["taps"] = r["n"]
        for r in self.sql("SELECT source, COUNT(*) n FROM reach_chat GROUP BY source"):
            row(r["source"])["chats"] = r["n"]
        marks = ",".join("?" * len(PAID))
        try:
            paid = self.sql(f"SELECT c.source source, c.was_buyer was, COUNT(DISTINCT c.wa) people, COUNT(*) n, SUM(t.amount) total "
                            f"FROM reach_chat c JOIN whatsapp_links l ON l.wa_number=c.wa "
                            f"JOIN transactions t ON t.user_id=l.user_id AND t.created_at>=c.first_at AND lower(t.status) IN ({marks}) "
                            f"AND t.currency='NGN' GROUP BY c.source, c.was_buyer", PAID)
        except Exception:
            log.warning("Reach report: could not read purchases", exc_info=True)
            paid = []
        for r in paid:
            x = row(r["source"])
            x["sales"] += r["n"]
            x["amount"] += r["total"] or 0
            if not r["was"]:
                x["new_buyers"] += r["people"]
        return sorted(rows.values(), key=lambda x: (-x["new_buyers"], -x["chats"], -x["taps"]))


BUTTONS_JS = r"""(function(){
  var WA = __WA__;
  var LABEL = {airtime:'Airtime', data:'Data', tv:'Cable TV', electricity:'Electricity'};
  function bar(source, services){
    var box = document.createElement('div');
    box.className = 'n365-reach';
    box.style.cssText = 'margin:10px 0 14px;padding:12px;border:1px solid rgba(128,128,128,.28);border-radius:14px';
    var h = document.createElement('div'); h.textContent = 'Or buy in chat. No app to install.';
    h.style.cssText = 'font-weight:700;font-size:13px;margin-bottom:8px'; box.appendChild(h);
    services.forEach(function(s){
      var row = document.createElement('div');
      row.style.cssText = 'display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:6px';
      var name = document.createElement('span'); name.textContent = LABEL[s]; name.style.cssText = 'min-width:86px;font-size:13px';
      row.appendChild(name);
      (WA ? [['tg','Telegram','#1d8bd1'],['wa','WhatsApp','#128c4a']] : [['tg','Telegram','#1d8bd1']]).forEach(function(c){
        var a = document.createElement('a');
        a.href = '/go/' + c[0] + '/' + source + '/' + s; a.target = '_blank'; a.rel = 'noopener';
        a.textContent = c[1];
        a.style.cssText = 'background:' + c[2] + ';color:#fff;border-radius:999px;padding:7px 14px;font-size:13px;font-weight:700;text-decoration:none';
        row.appendChild(a);
      });
      box.appendChild(row);
    });
    return box;
  }
  function place(id, how, source, services){
    var el = document.getElementById(id); if (!el || el.querySelector('.n365-reach')) return;
    var head = el.querySelector(how);
    if (head) head.insertAdjacentElement('afterend', bar(source, services)); else el.insertAdjacentElement('afterbegin', bar(source, services));
  }
  place('rechargeSection', '.card-header', 'website', ['airtime','data','electricity','tv']);
  place('view-recharge', '.page-head', 'mobile', ['airtime','data']);
  place('utilitiesLive', ':scope > .none', 'mobile', ['electricity','tv']);
})();
"""

PAGE = """<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chat channels</title>
<style>body{font:15px/1.5 system-ui,sans-serif;margin:0 auto;max-width:760px;padding:16px}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #ccc;padding:6px;text-align:right}td:first-child,th:first-child{text-align:left}input,button,select{font:inherit;padding:8px}
.l{word-break:break-all;margin:4px 0}.w{overflow-x:auto}</style>
<h1>Chat channels</h1>
<p><input id="k" type="password" placeholder="Admin secret"> <button onclick="load()">Show</button></p><p id="m"></p>
<div class="w"><table id="t"></table></div>
<h2>Make a link</h2>
<p>Name where it will appear (letters and numbers, e.g. <b>flyer</b>, <b>instagram</b>, <b>church1</b>)
<input id="s" value="instagram" oninput="makeLinks()"> <select id="v" onchange="makeLinks()"><option>airtime</option><option>data</option><option>tv</option><option>electricity</option></select></p>
<div id="o"></div>
<script>
var WA = __WA__;
function makeLinks(){
  var s = document.getElementById('s').value.toLowerCase().replace(/[^a-z0-9]/g,''), v = document.getElementById('v').value, o = document.getElementById('o');
  o.textContent = '';
  if (s.length < 2) return;
  (WA ? ['tg','wa'] : ['tg']).forEach(function(c){
    var d = document.createElement('div'); d.className = 'l';
    d.textContent = (c === 'tg' ? 'Telegram: ' : 'WhatsApp: ') + location.origin + '/go/' + c + '/' + s + '/' + v; o.appendChild(d);
  });
}
function load(){
  var m = document.getElementById('m'), t = document.getElementById('t'); m.textContent = 'Loading...';
  fetch('/api/admin/reach', {headers:{'X-Admin-Secret': document.getElementById('k').value}}).then(function(r){ return r.json(); }).then(function(d){
    if (!d.success) { m.textContent = 'Not allowed. Check the admin secret.'; return; }
    m.textContent = d.rows.length ? '' : 'No taps yet.'; t.textContent = '';
    var cols = [['source','Source'],['taps','Taps'],['chats','Chats'],['new_buyers','New buyers'],['sales','Sales'],['amount','Sales \\u20a6']];
    var h = t.insertRow(); cols.forEach(function(c){ var th = document.createElement('th'); th.textContent = c[1]; h.appendChild(th); });
    d.rows.forEach(function(x){ var tr = t.insertRow(); cols.forEach(function(c){ tr.insertCell().textContent = c[0] === 'amount' ? Math.round(x[c[0]]).toLocaleString() : x[c[0]]; }); });
  }).catch(function(){ m.textContent = 'Could not load.'; });
}
makeLinks();
</script></html>"""


def init_reach(app, db, admin_required):
    if not enabled():
        return False
    reach = Reach(db)
    flag = lambda: "true" if wa_number() else "false"

    def go(channel, source, service):
        if channel not in ("tg", "wa") or service not in SERVICES or not SOURCE_RE.match(source) or (channel == "wa" and not wa_number()):
            return redirect("/")
        try:
            reach.sql("INSERT INTO reach_click (at,channel,source,service) VALUES (?,?,?,?)", (now(), channel, source, service))
        except Exception:
            log.warning("tap not counted", exc_info=True)
        return redirect(target(channel, source, service))

    def buttons():
        return Response(BUTTONS_JS.replace("__WA__", flag()), mimetype="application/javascript", headers={"Cache-Control": "no-cache"})

    def page():
        return Response(PAGE.replace("__WA__", flag()), mimetype="text/html", headers={"Cache-Control": "no-store", "X-Robots-Tag": "noindex"})

    def arrived():
        d = request.get_json(silent=True) or {}
        wa, source, service = re.sub(r"\D", "", str(d.get("wa") or "")), str(d.get("source") or ""), str(d.get("service") or "")
        if not 8 <= len(wa) <= 15 or not SOURCE_RE.match(source) or service not in SERVICES:
            return jsonify({"success": False}), 400
        reach.arrived(wa, source, service)
        return jsonify({"success": True})

    def report():
        return jsonify({"success": True, "rows": reach.report()})

    app.add_url_rule("/go/<channel>/<source>/<service>", "reach_go", go)
    app.add_url_rule("/reach.js", "reach_js", buttons)
    app.add_url_rule("/reach", "reach_page", page)
    app.add_url_rule("/api/admin/reach", "reach_report", admin_required(report))
    try:
        from net365_whatsapp import bot_required
        app.add_url_rule("/api/reach/arrived", "reach_arrived", bot_required(arrived), methods=["POST"])
    except Exception:
        log.exception("Reach: chats will not be counted (taps still are)")
    print("Chat channel links are on")
    return True
