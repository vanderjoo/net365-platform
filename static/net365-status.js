/* Net365 live service status strip. Reads /api/status. Shows NOTHING if data is missing or stale. */
(function () {
  'use strict';
  var BY_PATH = { '/airtime': 'airtime', '/mobile-data': 'data', '/electricity': 'electricity', '/cable-tv': 'cable', '/waec': 'waec', '/jamb': 'jamb' };
  var TEXT = { ok: 'Working normally', slow: 'Slower than usual', down: 'Having problems' };
  var COLOR = { ok: '#16a34a', slow: '#d97706', down: '#dc2626' };
  var RANK = { ok: 1, slow: 2, down: 3 };
  var path = location.pathname.replace(/\/+$/, '') || '/';
  if (path.indexOf('/status') === 0) return;               // status pages already show it
  var category = BY_PATH[path] || null, box = null;

  function remove() { if (box) { box.remove(); box = null; } }

  function show(data) {
    remove();
    if (!data || !data.services || Date.now() - Date.parse(data.updated_at) > 15 * 60000 || isNaN(Date.parse(data.updated_at))) return;
    var list = Object.keys(data.services).map(function (k) { return data.services[k]; })
      .filter(function (s) { return RANK[s.state] && (!category || s.category === category); });
    if (!list.length) return;
    var bad = list.filter(function (s) { return s.state !== 'ok'; }).sort(function (a, b) { return RANK[b.state] - RANK[a.state]; });
    var hero = category && document.querySelector('.hero');
    if (!hero && !bad.length) return;                      // on app screens, only speak up when something is wrong
    var worst = bad.length ? bad[0].state : 'ok';
    var label = bad.length
      ? bad[0].name + ': ' + TEXT[worst].toLowerCase() + (bad.length > 1 ? ' (+' + (bad.length - 1) + ' more)' : '')
      : (list.length === 1 ? list[0].name + ': working normally' : 'All monitored services here are working normally');

    box = document.createElement('a');
    box.href = '/status';
    box.setAttribute('role', 'status');
    var dot = document.createElement('span');
    dot.style.cssText = 'width:10px;height:10px;border-radius:50%;flex:none;background:' + COLOR[worst];
    var text = document.createElement('span');
    text.textContent = label + ' · See status';
    box.appendChild(dot); box.appendChild(text);
    box.style.cssText = 'display:flex;align-items:center;gap:9px;background:#fff;color:#0f172a;border:1px solid ' + COLOR[worst] +
      ';border-radius:12px;padding:10px 14px;font:600 13px/1.4 system-ui,sans-serif;text-decoration:none;box-shadow:0 6px 20px rgba(15,23,42,.15);';
    if (hero) {
      box.style.margin = '14px auto 0'; box.style.maxWidth = '820px';
      hero.insertAdjacentElement('afterend', box);
    } else {
      box.style.cssText += 'position:fixed;left:12px;bottom:calc(84px + env(safe-area-inset-bottom));max-width:calc(100vw - 24px);z-index:9000;';
      document.body.appendChild(box);
    }
  }

  function load() {
    if (document.hidden) return;
    fetch('/api/status', { headers: { Accept: 'application/json' } })
      .then(function (r) { if (!r.ok) throw new Error(r.status); return r.json(); })
      .then(show).catch(remove);
  }
  load(); setInterval(load, 60000);
})();
