"""Net365 system ads: adverts the admin makes directly in the admin panel (no /ads#create needed).

Two moments
    login            shown once a customer has fully signed in (valid session, account active).
                     Stored in system_ads (this module).
    payment_success  shown after a successful payment. These are the existing success-page ads
                     (success_page_ads, served by /api/success-ads/recommend, which the customer app
                     already displays). The admin panel here creates them through /api/admin/success-ads,
                     so payment-success ads never show twice.

How the login ad reaches customers
    A small script (/net365-system-ads.js) is added to customer HTML pages automatically (set
    SYSTEM_ADS_INJECT=false to stop that and add the script tag by hand). On page load, and right after a
    sign-in/registration request succeeds, it asks /api/system-ads/next?moment=login. The server answers
    only for a signed-in, active account, and only once per sign-in session (or per day / once ever, as the
    admin chose), so the ad appears right after login and not on every page.

Routes
    admin:    GET/POST /api/admin/system-ads, PUT/DELETE /api/admin/system-ads/<id>,
              POST /api/admin/system-ads/upload (image), GET /admin_systemads.js
    customer: GET /api/system-ads/next, POST /api/system-ads/event, GET /system-ads/img/<id>,
              GET /net365-system-ads.js
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import sqlite3
from datetime import datetime, timedelta, timezone

from flask import Response, jsonify, request

logger = logging.getLogger(__name__)

_db = None
MOMENTS = ("login",)
FREQUENCIES = ("every_login", "once_per_day", "once_ever")
AUDIENCES = ("all", "new", "returning")
MAX_IMAGE = 2 * 1024 * 1024
IMAGE_TYPES = {b"\x89PNG": "image/png", b"\xff\xd8\xff": "image/jpeg", b"GIF8": "image/gif", b"RIFF": "image/webp"}
SKIP_PATHS = ("/admin", "/api", "/ads", "/marketplace", "/bots", "/system-ads", "/static")
COLOR = re.compile(r"^#[0-9a-fA-F]{3,8}$")

FIELDS = {
    "name": 120, "headline": 140, "body": 600, "image_url": 500, "cta_text": 40, "cta_url": 500,
    "bg_color": 9, "accent_color": 9, "text_color": 9, "start_at": 32, "end_at": 32,
}


def _now():
    return datetime.now(timezone.utc)


def _iso(d=None):
    return (d or _now()).isoformat(timespec="seconds")


def _conn():
    c = _db.get_db_connection()
    c.row_factory = sqlite3.Row
    return c


def _ensure_schema():
    c = _conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS system_ads (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            moment TEXT NOT NULL DEFAULT 'login',
            name TEXT NOT NULL,
            headline TEXT NOT NULL,
            body TEXT,
            image_url TEXT,
            cta_text TEXT,
            cta_url TEXT,
            bg_color TEXT DEFAULT '#0b1735',
            accent_color TEXT DEFAULT '#4f8cff',
            text_color TEXT DEFAULT '#ffffff',
            frequency TEXT NOT NULL DEFAULT 'every_login',
            audience TEXT NOT NULL DEFAULT 'all',
            priority INTEGER NOT NULL DEFAULT 0,
            delay_seconds INTEGER NOT NULL DEFAULT 1,
            auto_close_seconds INTEGER NOT NULL DEFAULT 0,
            max_impressions INTEGER,
            start_at TEXT,
            end_at TEXT,
            active INTEGER NOT NULL DEFAULT 1,
            impressions INTEGER NOT NULL DEFAULT 0,
            clicks INTEGER NOT NULL DEFAULT 0,
            closes INTEGER NOT NULL DEFAULT 0,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        c.execute("""CREATE TABLE IF NOT EXISTS system_ad_views (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ad_id INTEGER NOT NULL,
            user_id INTEGER,
            session_hash TEXT,
            event TEXT NOT NULL,
            created_at TEXT NOT NULL)""")
        c.execute("CREATE INDEX IF NOT EXISTS idx_system_ad_views ON system_ad_views(ad_id, user_id, event)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_system_ad_views_sess ON system_ad_views(session_hash)")
        c.execute("""CREATE TABLE IF NOT EXISTS system_ad_images (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            mime TEXT NOT NULL,
            data BLOB NOT NULL,
            created_at TEXT NOT NULL)""")
        c.commit()
    finally:
        c.close()


def _clean(d, partial=False):
    """Validate admin input. -> (values, error)."""
    out = {}
    for k, n in FIELDS.items():
        if k in d or not partial:
            v = d.get(k)
            v = None if v is None else str(v).strip()[:n]
            out[k] = v or None
    for k in ("bg_color", "accent_color", "text_color"):
        if out.get(k) and not COLOR.match(out[k]):
            return None, f"{k} must be a colour like #0b1735"
    for k in ("cta_url", "image_url"):
        u = out.get(k)
        if u and not (u.startswith("https://") or u.startswith("/") or u.startswith("http://")):
            return None, f"{k} must start with https:// or /"
        if u and u.startswith("//"):
            return None, f"{k} must start with https:// or /"
    if "moment" in d or not partial:
        out["moment"] = d.get("moment") if d.get("moment") in MOMENTS else "login"
    if "frequency" in d or not partial:
        out["frequency"] = d.get("frequency") if d.get("frequency") in FREQUENCIES else "every_login"
    if "audience" in d or not partial:
        out["audience"] = d.get("audience") if d.get("audience") in AUDIENCES else "all"
    for k, lo, hi, dflt in (("priority", -1000, 1000, 0), ("delay_seconds", 0, 60, 1),
                            ("auto_close_seconds", 0, 300, 0)):
        if k in d or not partial:
            try:
                out[k] = max(lo, min(hi, int(d.get(k) if d.get(k) not in (None, "") else dflt)))
            except (TypeError, ValueError):
                return None, f"{k} must be a number"
    if "max_impressions" in d or not partial:
        v = d.get("max_impressions")
        try:
            out["max_impressions"] = int(v) if v not in (None, "", 0, "0") else None
        except (TypeError, ValueError):
            return None, "max_impressions must be a number"
    if "active" in d or not partial:
        out["active"] = 1 if d.get("active", True) in (True, 1, "1", "true", "on") else 0
    if not partial and (not out.get("name") or not out.get("headline")):
        return None, "Name and headline are required"
    return out, None


def _session_hash(token):
    return hashlib.sha256(("n365sa:" + str(token or "")).encode()).hexdigest()[:32] if token else None


def _parse(ts):
    if not ts:
        return None
    try:
        d = datetime.fromisoformat(str(ts).replace("Z", "+00:00"))
        return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception:
        return None


def _is_new(user):
    joined = _parse(user.get("created_at"))
    return bool(joined and _now() - joined < timedelta(days=7))


def _pick(c, user, sess):
    uid = user.get("id")
    now = _now()
    # one login ad per sign-in, never a queue of pop-ups
    if sess and c.execute("SELECT 1 FROM system_ad_views WHERE session_hash=? AND event='view' LIMIT 1", (sess,)).fetchone():
        return None
    rows = c.execute("SELECT * FROM system_ads WHERE active=1 AND moment='login' "
                     "ORDER BY priority DESC, impressions ASC, id DESC").fetchall()
    for a in rows:
        if a["start_at"] and (_parse(a["start_at"]) or now) > now:
            continue
        if a["end_at"] and (_parse(a["end_at"]) or now) < now:
            continue
        if a["max_impressions"] and a["impressions"] >= a["max_impressions"]:
            continue
        if a["audience"] == "new" and not _is_new(user):
            continue
        if a["audience"] == "returning" and _is_new(user):
            continue
        seen = None
        if a["frequency"] == "every_login":
            seen = c.execute("SELECT 1 FROM system_ad_views WHERE ad_id=? AND session_hash=? AND event='view' LIMIT 1",
                             (a["id"], sess)).fetchone()
        elif a["frequency"] == "once_per_day":
            seen = c.execute("SELECT 1 FROM system_ad_views WHERE ad_id=? AND user_id=? AND event='view' AND created_at>=? LIMIT 1",
                             (a["id"], uid, _iso(now - timedelta(days=1)))).fetchone()
        else:
            seen = c.execute("SELECT 1 FROM system_ad_views WHERE ad_id=? AND user_id=? AND event='view' LIMIT 1",
                             (a["id"], uid)).fetchone()
        if seen:
            continue
        return a
    return None


def _shape(a):
    return {k: a[k] for k in ("id", "headline", "body", "image_url", "cta_text", "cta_url", "bg_color",
                              "accent_color", "text_color", "delay_seconds", "auto_close_seconds")}


def init_systemads(app, db, admin_required, get_user, get_token):
    """get_user() -> signed-in user dict or None; get_token() -> the request's session token or None."""
    global _db
    _db = db
    _ensure_schema()

    # ------------------------------------------------ admin
    @app.get("/api/admin/system-ads")
    @admin_required
    def sysads_list():
        c = _conn()
        try:
            ads = [dict(r) for r in c.execute("SELECT * FROM system_ads ORDER BY active DESC, priority DESC, id DESC").fetchall()]
        finally:
            c.close()
        return jsonify(success=True, ads=ads)

    @app.post("/api/admin/system-ads")
    @admin_required
    def sysads_create():
        vals, err = _clean(request.get_json(silent=True) or {})
        if err:
            return jsonify(success=False, error=err), 400
        vals["created_at"] = vals["updated_at"] = _iso()
        cols = list(vals)
        c = _conn()
        try:
            cur = c.execute(f"INSERT INTO system_ads ({','.join(cols)}) VALUES ({','.join('?' * len(cols))})",
                            [vals[k] for k in cols])
            c.commit()
            new_id = cur.lastrowid
        finally:
            c.close()
        logger.info(f"System ad {new_id} created ({vals['moment']})")
        return jsonify(success=True, id=new_id)

    @app.put("/api/admin/system-ads/<int:ad_id>")
    @admin_required
    def sysads_update(ad_id):
        vals, err = _clean(request.get_json(silent=True) or {}, partial=True)
        if err:
            return jsonify(success=False, error=err), 400
        if not vals:
            return jsonify(success=False, error="Nothing to change"), 400
        vals["updated_at"] = _iso()
        c = _conn()
        try:
            cur = c.execute(f"UPDATE system_ads SET {', '.join(k + '=?' for k in vals)} WHERE id=?",
                            [*vals.values(), ad_id])
            c.commit()
        finally:
            c.close()
        if not cur.rowcount:
            return jsonify(success=False, error="Ad not found"), 404
        return jsonify(success=True)

    @app.delete("/api/admin/system-ads/<int:ad_id>")
    @admin_required
    def sysads_delete(ad_id):
        c = _conn()
        try:
            c.execute("DELETE FROM system_ads WHERE id=?", (ad_id,))
            c.execute("DELETE FROM system_ad_views WHERE ad_id=?", (ad_id,))
            c.commit()
        finally:
            c.close()
        return jsonify(success=True)

    @app.post("/api/admin/system-ads/upload")
    @admin_required
    def sysads_upload():
        f = request.files.get("image")
        if not f:
            return jsonify(success=False, error="Choose an image"), 400
        data = f.read(MAX_IMAGE + 1)
        if len(data) > MAX_IMAGE:
            return jsonify(success=False, error="Image is larger than 2 MB"), 400
        mime = next((m for sig, m in IMAGE_TYPES.items() if data.startswith(sig)), None)
        if mime == "image/webp" and data[8:12] != b"WEBP":
            mime = None
        if not mime:
            return jsonify(success=False, error="Use a PNG, JPG, GIF or WebP image"), 400
        c = _conn()
        try:
            cur = c.execute("INSERT INTO system_ad_images (mime, data, created_at) VALUES (?,?,?)",
                            (mime, sqlite3.Binary(data), _iso()))
            c.commit()
            img_id = cur.lastrowid
        finally:
            c.close()
        return jsonify(success=True, url=f"/system-ads/img/{img_id}")

    @app.get("/system-ads/img/<int:img_id>")
    def sysads_image(img_id):
        c = _conn()
        try:
            r = c.execute("SELECT mime, data FROM system_ad_images WHERE id=?", (img_id,)).fetchone()
        finally:
            c.close()
        if not r:
            return "Not found", 404
        resp = Response(bytes(r["data"]), mimetype=r["mime"])
        resp.headers["Cache-Control"] = "public, max-age=31536000, immutable"
        resp.headers["X-Content-Type-Options"] = "nosniff"
        return resp

    # ------------------------------------------------ customer
    @app.get("/api/system-ads/next")
    def sysads_next():
        if request.args.get("moment", "login") != "login":
            return jsonify(success=True, ad=None)
        try:
            user = get_user()
        except Exception:
            user = None
        if not user or (user.get("account_status") or "active") not in ("active", ""):
            return jsonify(success=True, ad=None)
        sess = _session_hash(get_token())
        c = _conn()
        try:
            a = _pick(c, user, sess)
            if not a:
                return jsonify(success=True, ad=None)
            c.execute("INSERT INTO system_ad_views (ad_id, user_id, session_hash, event, created_at) VALUES (?,?,?,?,?)",
                      (a["id"], user.get("id"), sess, "view", _iso()))
            c.execute("UPDATE system_ads SET impressions = impressions + 1 WHERE id=?", (a["id"],))
            c.commit()
        finally:
            c.close()
        resp = jsonify(success=True, ad=_shape(a))
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.post("/api/system-ads/event")
    def sysads_event():
        d = request.get_json(silent=True) or {}
        ev = d.get("event")
        try:
            ad_id = int(d.get("ad_id"))
        except (TypeError, ValueError):
            return jsonify(success=False), 400
        if ev not in ("click", "close"):
            return jsonify(success=False), 400
        try:
            user = get_user()
        except Exception:
            user = None
        if not user:
            return jsonify(success=False), 401
        c = _conn()
        try:
            # one click/close per view, so the counters can't be inflated by replaying the request
            sess = _session_hash(get_token())
            viewed = c.execute("SELECT 1 FROM system_ad_views WHERE ad_id=? AND user_id=? AND event='view' LIMIT 1",
                               (ad_id, user.get("id"))).fetchone()
            dup = c.execute("SELECT 1 FROM system_ad_views WHERE ad_id=? AND session_hash=? AND event=? LIMIT 1",
                            (ad_id, sess, ev)).fetchone()
            if viewed and not dup:
                c.execute("INSERT INTO system_ad_views (ad_id, user_id, session_hash, event, created_at) VALUES (?,?,?,?,?)",
                          (ad_id, user.get("id"), sess, ev, _iso()))
                c.execute(f"UPDATE system_ads SET {'clicks' if ev == 'click' else 'closes'} = "
                          f"{'clicks' if ev == 'click' else 'closes'} + 1 WHERE id=?", (ad_id,))
                c.commit()
        finally:
            c.close()
        return jsonify(success=True)

    @app.get("/net365-system-ads.js")
    def sysads_js():
        resp = Response(CUSTOMER_JS, mimetype="application/javascript")
        resp.headers["Cache-Control"] = "public, max-age=300"
        return resp

    @app.get("/admin_systemads.js")
    def sysads_admin_js():
        resp = Response(ADMIN_JS, mimetype="application/javascript")
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    # ------------------------------------------------ add the script to customer pages
    if os.getenv("SYSTEM_ADS_INJECT", "true").strip().lower() not in ("0", "false", "no", "off"):
        tag = b'<script src="/net365-system-ads.js" defer></script>'

        @app.after_request
        def _sysads_inject(resp):
            try:
                if (request.method != "GET" or resp.status_code != 200 or resp.mimetype != "text/html"
                        or resp.direct_passthrough or resp.is_streamed
                        or request.path.startswith(SKIP_PATHS)):
                    return resp
                body = resp.get_data()
                if b"net365-system-ads.js" in body:
                    return resp
                i = body.rfind(b"</body>")
                if i < 0:
                    return resp
                resp.set_data(body[:i] + tag + body[i:])
            except Exception:
                logger.debug("system ads: script not injected", exc_info=True)
            return resp

    logger.info("System ads loaded (login ads; payment-success ads via success-page ads)")


# ---------------------------------------------------------------- customer overlay
CUSTOMER_JS = r"""
(function () {
  if (window.__n365SysAds) return; window.__n365SysAds = true;
  var busy = false, shown = false;

  function check(delayMs) {
    setTimeout(function () {
      if (busy || shown) return; busy = true;
      fetch('/api/system-ads/next?moment=login', { credentials: 'same-origin', cache: 'no-store' })
        .then(function (r) { return r.ok ? r.json() : null; })
        .then(function (d) { busy = false; if (d && d.ad) show(d.ad); })
        .catch(function () { busy = false; });
    }, delayMs || 0);
  }

  function send(ad, ev) {
    try {
      fetch('/api/system-ads/event', { method: 'POST', credentials: 'same-origin', keepalive: true,
        headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ad_id: ad.id, event: ev }) });
    } catch (e) { }
  }

  function safeUrl(u) {
    u = String(u || '');
    return (/^https?:\/\//i.test(u) || (u.charAt(0) === '/' && u.charAt(1) !== '/')) ? u : '';
  }

  function show(ad) {
    shown = true;
    setTimeout(function () {
      var host = document.createElement('div');
      host.setAttribute('data-n365-system-ad', ad.id);
      host.style.cssText = 'position:fixed;inset:0;z-index:2147483000';
      var root = host.attachShadow ? host.attachShadow({ mode: 'open' }) : host;
      var bg = ad.bg_color || '#0b1735', fg = ad.text_color || '#ffffff', ac = ad.accent_color || '#4f8cff';
      root.innerHTML =
        '<style>' +
        '.sh{position:fixed;inset:0;background:rgba(3,8,20,.62);display:flex;align-items:center;justify-content:center;padding:16px;animation:f .25s ease}' +
        '.cd{position:relative;width:100%;max-width:400px;max-height:calc(100vh - 32px);overflow:auto;border-radius:20px;box-shadow:0 24px 60px rgba(0,0,0,.45);font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;animation:u .3s cubic-bezier(.2,.8,.2,1)}' +
        '.im{display:block;width:100%;max-height:260px;object-fit:cover}' +
        '.tx{padding:20px 22px 22px}' +
        '.kk{font-size:11px;letter-spacing:.08em;text-transform:uppercase;opacity:.7;margin:0 0 6px}' +
        'h2{margin:0 0 8px;font-size:21px;line-height:1.25}' +
        'p{margin:0 0 16px;font-size:14.5px;line-height:1.5;opacity:.9;white-space:pre-line}' +
        '.cta{display:block;width:100%;box-sizing:border-box;text-align:center;padding:13px 16px;border-radius:12px;font-weight:700;font-size:15px;text-decoration:none;border:0;cursor:pointer}' +
        '.x{position:absolute;top:10px;right:10px;width:34px;height:34px;border-radius:50%;border:0;background:rgba(0,0,0,.45);color:#fff;font-size:20px;line-height:34px;cursor:pointer}' +
        '.sk{display:block;margin:10px auto 0;background:none;border:0;font-size:13px;opacity:.7;cursor:pointer;color:inherit}' +
        '@keyframes f{from{opacity:0}}@keyframes u{from{transform:translateY(24px) scale(.97);opacity:0}}' +
        '</style><div class="sh" part="shade"><div class="cd" role="dialog" aria-modal="true"></div></div>';
      var card = root.querySelector('.cd');
      card.style.background = bg; card.style.color = fg;
      var close = document.createElement('button'); close.className = 'x'; close.setAttribute('aria-label', 'Close'); close.textContent = '×';
      card.appendChild(close);
      var img = safeUrl(ad.image_url);
      if (img) { var i = document.createElement('img'); i.className = 'im'; i.alt = ''; i.src = img; card.appendChild(i); }
      var tx = document.createElement('div'); tx.className = 'tx';
      var k = document.createElement('div'); k.className = 'kk'; k.textContent = 'Net365'; tx.appendChild(k);
      var h = document.createElement('h2'); h.textContent = ad.headline || ''; tx.appendChild(h);
      if (ad.body) { var p = document.createElement('p'); p.textContent = ad.body; tx.appendChild(p); }
      var href = safeUrl(ad.cta_url);
      var cta = document.createElement(href ? 'a' : 'button'); cta.className = 'cta';
      cta.textContent = ad.cta_text || (href ? 'Learn more' : 'Continue');
      cta.style.background = ac; cta.style.color = '#fff';
      if (href) { cta.href = href; if (/^https?:/i.test(href) && href.indexOf(location.origin) !== 0) { cta.target = '_blank'; cta.rel = 'noopener'; } }
      tx.appendChild(cta);
      var skip = document.createElement('button'); skip.className = 'sk'; skip.textContent = 'Not now'; tx.appendChild(skip);
      card.appendChild(tx);

      var gone = false, timer = null;
      function dismiss(ev) {
        if (gone) return; gone = true; if (timer) clearTimeout(timer);
        if (ev) send(ad, ev);
        host.remove(); document.removeEventListener('keydown', onKey);
      }
      function onKey(e) { if (e.key === 'Escape') dismiss('close'); }
      close.onclick = function () { dismiss('close'); };
      skip.onclick = function () { dismiss('close'); };
      root.querySelector('.sh').addEventListener('click', function (e) { if (e.target === this) dismiss('close'); });
      cta.addEventListener('click', function () { send(ad, 'click'); setTimeout(function () { dismiss(null); }, 50); });
      document.addEventListener('keydown', onKey);
      if (ad.auto_close_seconds > 0) timer = setTimeout(function () { dismiss('close'); }, ad.auto_close_seconds * 1000);
      document.body.appendChild(host);
    }, Math.max(0, Number(ad.delay_seconds || 0)) * 1000);
  }

  // Re-check right after a sign-in or registration succeeds (single-page app: no reload happens).
  var AUTH = /\/api\/auth\/(login|register|verify-email|verify|otp|google)|\/api\/identity\/verify|\/login\b/i;
  if (window.fetch) {
    var orig = window.fetch;
    window.fetch = function (input, init) {
      var url = typeof input === 'string' ? input : (input && input.url) || '';
      var p = orig.apply(this, arguments);
      if (AUTH.test(url)) p.then(function (r) { if (r && r.ok) check(1200); }).catch(function () { });
      return p;
    };
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', function () { check(600); });
  else check(600);
})();
"""

# ---------------------------------------------------------------- admin panel (rendered into #tab-system-ads)
ADMIN_JS = r"""
(function () {

  if (!document.getElementById('n365ToolsCss')) { const st = document.createElement('style'); st.id = 'n365ToolsCss';
    st.textContent = '#tab-purge input:not([type=checkbox]):not([type=color]):not([type=file]),#tab-purge textarea,#tab-system-ads input:not([type=checkbox]):not([type=color]):not([type=file]),#tab-system-ads textarea,#tab-system-ads select{padding:8px 10px;border:1px solid var(--border,#cbd5e1);border-radius:8px;font:inherit;font-size:13px;margin-top:4px;box-sizing:border-box;background:var(--bg-card,#fff);color:inherit}#tab-system-ads input[type=color]{width:100%;height:36px;margin-top:4px;border-radius:8px}@media(max-width:900px){#tab-system-ads .sa-grid{grid-template-columns:1fr!important}}';
    document.head.appendChild(st); }
  const $ = (id) => document.getElementById(id);
  const esc = (s) => (typeof escapeHtml === 'function' ? escapeHtml(String(s ?? '')) : String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])));
  const toast = (m, t) => (typeof showToast === 'function' ? showToast(m, t || 'info') : alert(m));
  const api = (p, method, body) => adminFetch(p, { method: method || 'GET', headers: { 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  let editing = null;   // {kind:'login'|'payment', id}

  const FREQ = { every_login: 'Every time they sign in', once_per_day: 'At most once a day', once_ever: 'Only once per customer' };
  const AUD = { all: 'All customers', new: 'New customers (joined in the last 7 days)', returning: 'Returning customers' };

  function shell() {
    $('tab-system-ads').innerHTML = `
    <div class="panel">
      <h3><i class="fas fa-wand-magic-sparkles"></i> System Ads</h3>
      <p style="color:var(--text-secondary);font-size:13px">Net365's own adverts, made here — no need for the /ads advertiser page. Choose when each one appears.</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin-top:10px">
        <button class="btn btn-primary" id="saNewLogin"><i class="fas fa-right-to-bracket"></i> New login ad</button>
        <button class="btn btn-primary" id="saNewPay"><i class="fas fa-circle-check"></i> New payment-success ad</button>
      </div>
    </div>
    <div class="panel" id="saForm" style="display:none"></div>
    <div class="panel"><h3><i class="fas fa-right-to-bracket"></i> After sign-in</h3>
      <p style="color:var(--text-secondary);font-size:13px">Shown as a pop-up once a customer has fully signed in.</p><div id="saLoginList"></div></div>
    <div class="panel"><h3><i class="fas fa-circle-check"></i> After a successful payment</h3>
      <p style="color:var(--text-secondary);font-size:13px">Shown on the payment-success screen (these are the same ads as the Success Page Ads tab).</p><div id="saPayList"></div></div>`;
    $('saNewLogin').onclick = () => form('login');
    $('saNewPay').onclick = () => form('payment');
  }

  function field(id, label, value, attrs) {
    return `<label style="display:block;font-size:13px;margin-bottom:10px">${label}<br>
      <input id="${id}" value="${esc(value ?? '')}" ${attrs || ''} style="width:100%"></label>`;
  }
  function select(id, label, opts, value) {
    return `<label style="display:block;font-size:13px;margin-bottom:10px">${label}<br><select id="${id}" style="width:100%">` +
      Object.entries(opts).map(([k, v]) => `<option value="${k}" ${k === value ? 'selected' : ''}>${esc(v)}</option>`).join('') + '</select></label>';
  }

  function form(kind, ad) {
    ad = ad || {};
    editing = { kind, id: ad.id || null };
    const isLogin = kind === 'login';
    const f = $('saForm');
    f.style.display = '';
    f.innerHTML = `
      <h3>${ad.id ? 'Edit' : 'New'} ${isLogin ? 'login' : 'payment-success'} ad</h3>
      <div style="display:grid;grid-template-columns:minmax(0,1fr) 320px;gap:20px" class="sa-grid">
        <div>
          ${field('saName', 'Internal name *', ad.name)}
          ${field('saHeadline', 'Headline *', ad.headline, 'maxlength="140"')}
          <label style="display:block;font-size:13px;margin-bottom:10px">Message<br><textarea id="saBody" rows="3" maxlength="600" style="width:100%">${esc(isLogin ? ad.body : (ad.body || ad.subheadline))}</textarea></label>
          <label style="display:block;font-size:13px;margin-bottom:10px">Picture<br>
            <input id="saImage" value="${esc(ad.image_url || '')}" placeholder="https://… or upload" style="width:100%;margin-bottom:6px">
            <input type="file" id="saFile" accept="image/png,image/jpeg,image/gif,image/webp"> <span style="color:var(--text-secondary);font-size:12px">PNG/JPG/GIF/WebP up to 2 MB, wide (about 800×450) works best</span></label>
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
            ${field('saCta', 'Button text', ad.cta_text || '')}
            ${field('saUrl', 'Button link (https://… or /page)', ad.cta_url || '')}
          </div>
          <div style="display:grid;grid-template-columns:repeat(3,1fr);gap:10px">
            ${field('saBg', 'Background', (isLogin ? ad.bg_color : ad.background_color) || '#0b1735', 'type="color"')}
            ${field('saAccent', 'Button colour', ad.accent_color || '#4f8cff', 'type="color"')}
            ${field('saText', 'Text colour', ad.text_color || '#ffffff', 'type="color"')}
          </div>
          ${isLogin ? `
          <div style="display:grid;grid-template-columns:1fr 1fr;gap:10px">
            ${select('saFreq', 'How often', FREQ, ad.frequency || 'every_login')}
            ${select('saAud', 'Who sees it', AUD, ad.audience || 'all')}
            ${field('saDelay', 'Show after (seconds)', ad.delay_seconds ?? 1, 'type="number" min="0" max="60"')}
            ${field('saAuto', 'Close by itself after (seconds, 0 = no)', ad.auto_close_seconds ?? 0, 'type="number" min="0" max="300"')}
          </div>` : `
          ${select('saTx', 'Only after this kind of payment', { '': 'Any payment', topup: 'Airtime top-up', data: 'Data', utility: 'Utility bills', electricity: 'Electricity', tv: 'TV', insurance: 'Insurance', giftcard: 'Gift cards', wallet_funding: 'Wallet funding', bulk_recharge: 'Bulk recharge' }, ad.target_tx_type || '')}`}
          <div style="display:grid;grid-template-columns:1fr 1fr 1fr;gap:10px">
            ${field('saPriority', 'Priority (higher shows first)', ad.priority ?? 0, 'type="number"')}
            ${field('saStart', 'Start (optional)', (isLogin ? ad.start_at : ad.start_date) ? String(isLogin ? ad.start_at : ad.start_date).slice(0, 16) : '', 'type="datetime-local"')}
            ${field('saEnd', 'End (optional)', (isLogin ? ad.end_at : ad.end_date) ? String(isLogin ? ad.end_at : ad.end_date).slice(0, 16) : '', 'type="datetime-local"')}
          </div>
          ${field('saMax', 'Stop after this many views (blank = no limit)', ad.max_impressions || '', 'type="number" min="0"')}
          <label style="font-size:13px"><input type="checkbox" id="saActive" ${ad.active === 0 ? '' : 'checked'}> Live now</label>
          <div style="display:flex;gap:8px;margin-top:14px">
            <button class="btn btn-primary" id="saSave"><i class="fas fa-save"></i> Save</button>
            <button class="btn" id="saCancel">Cancel</button>
          </div>
        </div>
        <div><div style="font-size:12px;color:var(--text-secondary);margin-bottom:6px">Preview</div><div id="saPreview"></div></div>
      </div>`;
    f.querySelectorAll('input,textarea,select').forEach(x => x.addEventListener('input', preview));
    $('saFile').onchange = upload;
    $('saSave').onclick = save;
    $('saCancel').onclick = () => { f.style.display = 'none'; editing = null; };
    preview();
    f.scrollIntoView({ behavior: 'smooth', block: 'start' });
  }

  function preview() {
    const img = $('saImage').value.trim();
    $('saPreview').innerHTML = `<div style="border-radius:18px;overflow:hidden;box-shadow:0 10px 30px rgba(0,0,0,.35);background:${esc($('saBg').value)};color:${esc($('saText').value)};font-family:system-ui,sans-serif">
      ${img ? `<img src="${esc(img)}" style="display:block;width:100%;max-height:180px;object-fit:cover" onerror="this.style.display='none'">` : ''}
      <div style="padding:16px 18px 18px"><div style="font-size:10px;letter-spacing:.08em;text-transform:uppercase;opacity:.7">Net365</div>
      <div style="font-size:18px;font-weight:700;margin:4px 0 6px">${esc($('saHeadline').value || 'Your headline')}</div>
      <div style="font-size:13px;opacity:.9;margin-bottom:12px;white-space:pre-line">${esc($('saBody').value)}</div>
      <div style="background:${esc($('saAccent').value)};color:#fff;text-align:center;padding:11px;border-radius:10px;font-weight:700">${esc($('saCta').value || 'Continue')}</div></div></div>`;
  }

  async function upload() {
    const file = $('saFile').files[0];
    if (!file) return;
    const fd = new FormData(); fd.append('image', file);
    try {
      const d = await adminFetch('/api/admin/system-ads/upload', { method: 'POST', body: fd });
      if (!d.success) { toast(d.error || 'Upload failed', 'error'); return; }
      $('saImage').value = location.origin + d.url; preview(); toast('Picture uploaded', 'success');
    } catch (e) { toast(e.message, 'error'); }
  }

  const iso = (v) => v ? new Date(v).toISOString() : null;

  async function save() {
    const name = $('saName').value.trim(), headline = $('saHeadline').value.trim();
    if (!name || !headline) { toast('Name and headline are required', 'error'); return; }
    const common = { name, headline, image_url: $('saImage').value.trim() || null, cta_text: $('saCta').value.trim() || null,
      cta_url: $('saUrl').value.trim() || null, accent_color: $('saAccent').value, text_color: $('saText').value,
      priority: Number($('saPriority').value || 0), active: $('saActive').checked ? 1 : 0,
      max_impressions: $('saMax').value ? Number($('saMax').value) : null };
    let path, body;
    if (editing.kind === 'login') {
      body = Object.assign(common, { moment: 'login', body: $('saBody').value.trim() || null, bg_color: $('saBg').value,
        frequency: $('saFreq').value, audience: $('saAud').value, delay_seconds: Number($('saDelay').value || 0),
        auto_close_seconds: Number($('saAuto').value || 0), start_at: iso($('saStart').value), end_at: iso($('saEnd').value) });
      path = editing.id ? `/api/admin/system-ads/${editing.id}` : '/api/admin/system-ads';
    } else {
      body = Object.assign(common, { slot: 'primary', subheadline: null, body: $('saBody').value.trim() || null,
        background_color: $('saBg').value, advertiser_name: 'Net365', sponsored: 0,
        target_tx_type: $('saTx').value || null, start_date: iso($('saStart').value), end_date: iso($('saEnd').value) });
      path = editing.id ? `/api/admin/success-ads/${editing.id}` : '/api/admin/success-ads';
    }
    try {
      const d = await api(path, editing.id ? 'PUT' : 'POST', body);
      if (!d.success) { toast(d.error || 'Save failed', 'error'); return; }
      toast('Ad saved', 'success');
      $('saForm').style.display = 'none'; editing = null; lists();
    } catch (e) { toast(e.message, 'error'); }
  }

  function card(a, kind) {
    const live = !!a.active;
    const views = kind === 'login' ? a.impressions : a.impressions_used;
    const clicks = kind === 'login' ? a.clicks : a.clicks_used;
    const ctr = views ? ((clicks || 0) / views * 100).toFixed(1) + '%' : '–';
    return `<div class="ad-campaign-item" style="${live ? '' : 'opacity:.55'}">
      <div class="ad-title">${esc(a.headline)} <span class="badge ${live ? 'badge-success' : 'badge-danger'}">${live ? 'Live' : 'Paused'}</span>
        <span class="badge badge-warning">Priority ${a.priority || 0}</span>
        ${kind === 'login' ? `<span class="badge badge-info">${esc(FREQ[a.frequency] || a.frequency)}</span>` : (a.target_tx_type ? `<span class="badge badge-info">${esc(a.target_tx_type)}</span>` : '')}</div>
      <div class="ad-body">${esc(a.name)}${a.body ? ' — ' + esc(String(a.body).slice(0, 120)) : ''}</div>
      <div class="ad-meta"><span>👁 ${(views || 0).toLocaleString()} views</span><span>🖱 ${(clicks || 0).toLocaleString()} clicks</span><span>CTR ${ctr}</span>
        ${kind === 'login' ? `<span>✕ ${(a.closes || 0).toLocaleString()} closed</span>` : ''}</div>
      <div class="ad-actions">
        <button class="btn btn-sm btn-primary" data-edit="${a.id}" data-kind="${kind}">Edit</button>
        <button class="btn btn-sm ${live ? 'btn-warning' : 'btn-success'}" data-toggle="${a.id}" data-kind="${kind}" data-on="${live ? 0 : 1}">${live ? 'Pause' : 'Go live'}</button>
        <button class="btn btn-sm btn-danger" data-del="${a.id}" data-kind="${kind}">Delete</button>
      </div></div>`;
  }

  let cache = { login: [], payment: [] };
  async function lists() {
    try {
      const [l, p] = await Promise.all([adminFetch('/api/admin/system-ads'), adminFetch('/api/admin/success-ads?limit=100')]);
      cache.login = l.ads || []; cache.payment = p.ads || [];
    } catch (e) { toast(e.message, 'error'); }
    $('saLoginList').innerHTML = cache.login.map(a => card(a, 'login')).join('') || '<div class="empty-state">No login ads yet.</div>';
    $('saPayList').innerHTML = cache.payment.map(a => card(a, 'payment')).join('') || '<div class="empty-state">No payment-success ads yet.</div>';
    document.querySelectorAll('#tab-system-ads [data-edit]').forEach(b => b.onclick = () => {
      const k = b.dataset.kind; form(k, cache[k].find(a => String(a.id) === b.dataset.edit)); });
    document.querySelectorAll('#tab-system-ads [data-toggle]').forEach(b => b.onclick = async () => {
      const base = b.dataset.kind === 'login' ? '/api/admin/system-ads/' : '/api/admin/success-ads/';
      const d = await api(base + b.dataset.toggle, 'PUT', { active: Number(b.dataset.on) });
      d.success ? lists() : toast(d.error || 'Failed', 'error'); });
    document.querySelectorAll('#tab-system-ads [data-del]').forEach(b => b.onclick = async () => {
      if (!confirm('Delete this ad?')) return;
      const base = b.dataset.kind === 'login' ? '/api/admin/system-ads/' : '/api/admin/success-ads/';
      const d = await api(base + b.dataset.del, 'DELETE');
      d.success ? lists() : toast(d.error || 'Failed', 'error'); });
  }

  window.loadSystemAds = function () { if (!$('saLoginList')) shell(); lists(); };
})();
"""
