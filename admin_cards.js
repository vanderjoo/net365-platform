/* Net365 Admin: Business Cards. Self-installing tab after Profitability/Simulator. Server: net365_cards.py (/api/admin/cards/*). */
(function (root) {
  'use strict';
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  var $ = function (i) { return document.getElementById(i); };
  var S = { sum: null, list: [], q: '', rep: false, loaded: 0, sms: false };
  var CSS = '.bc-k{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}.bc-k div{background:var(--bg-secondary,#fff);border:1px solid var(--border-color,#e5e7eb);border-radius:14px;padding:12px}.bc-k small{color:var(--text-secondary,#6b7280);font-size:11px;display:block}.bc-k b{font-size:22px}' +
    '.bc-c{background:var(--bg-secondary,#fff);border:1px solid var(--border-color,#e5e7eb);border-radius:16px;padding:14px 16px;margin-bottom:14px}.bc-c h4{margin:0 0 10px;font-size:14px}.bc-t{width:100%;border-collapse:collapse;font-size:12.5px}.bc-t th{text-align:left;font-size:11px;text-transform:uppercase;color:var(--text-secondary,#6b7280);padding:6px 8px;border-bottom:1px solid var(--border-color,#e5e7eb)}.bc-t td{padding:7px 8px;border-bottom:1px solid var(--border-color,#e5e7eb)}' +
    '.bc-b{border:0;background:#4f46e5;color:#fff;border-radius:8px;padding:6px 12px;font-weight:600;cursor:pointer;font-size:12px}.bc-b.o{background:transparent;color:inherit;border:1px solid var(--border-color,#e5e7eb)}.bc-b.d{background:#ef4444}.bc-in{border:1px solid var(--border-color,#e5e7eb);background:transparent;color:inherit;border-radius:8px;padding:6px 9px;font-size:12.5px}' +
    '.bc-hero{border-radius:16px;padding:16px 20px;color:#fff;background:linear-gradient(135deg,#1c1917,#7c2d12 60%,#b45309);margin-bottom:14px}.bc-hero h2{margin:0;font-size:19px}.bc-hero p{margin:4px 0 0;opacity:.85;font-size:12.5px}.bc-sp{display:flex;align-items:flex-end;gap:2px;height:50px}.bc-sp i{flex:1;background:#b45309;border-radius:2px 2px 0 0;min-height:2px}.bc-tg{display:inline-block;background:#ef444422;color:#ef4444;border-radius:99px;padding:1px 8px;font-size:11px}';
  function api(p, o) { return root.adminFetch(p, o); }
  function post(p, b) { return api(p, { method: 'POST', body: JSON.stringify(b || {}), headers: { 'Content-Type': 'application/json' } }); }
  function toast(m, t) { try { root.showToast(m, t || 'info'); } catch (e) { } }
  function load() {
    return Promise.all([api('/api/admin/cards/summary'), api('/api/admin/cards/list?q=' + encodeURIComponent(S.q) + (S.rep ? '&reported=1' : '')), api('/api/admin/cards/settings')]).then(function (r) {
      if (!r[0].success) throw new Error(r[0].error || 'Could not load'); S.sum = r[0]; S.list = r[1].items || []; S.sms = !!r[2].sms_available; S.loaded = Date.now(); draw();
    }).catch(function (e) { var p = $('tab-cards'); if (p) p.innerHTML = '<div class="bc-c">Could not load business cards: ' + esc(e.message) + '</div>'; });
  }
  function draw() {
    var p = $('tab-cards'), s = S.sum; if (!p || !s) return; var w = s.week || {}, st = s.settings, mx = Math.max.apply(null, s.new_cards.map(function (x) { return x.n; }).concat([1]));
    p.innerHTML = '<style>' + CSS + '</style><div class="bc-hero"><h2>Digital Business Cards</h2><p>Cards, QR scans and swaps across Net365. Every card page invites a new person to create their own, which is a free acquisition loop.</p></div>' +
      '<div class="bc-k"><div><small>Cards</small><b>' + s.cards + '</b></div><div><small>Live now</small><b>' + s.active + '</b></div><div><small>Views (7 days)</small><b>' + ((w.view || 0) + (w.scan || 0)) + '</b></div><div><small>QR scans (7 days)</small><b>' + (w.scan || 0) + '</b></div><div><small>Swaps (7 days)</small><b>' + (w.exchange || 0) + '</b></div><div><small>Contacts saved</small><b>' + s.contacts + '</b></div><div><small>Links sent / opened</small><b>' + s.shares + ' / ' + s.shares_opened + '</b></div><div><small>Signups via card owners</small><b>' + s.referred_signups + '</b></div></div>' +
      '<div class="bc-c"><h4>New cards, last 30 days</h4><div class="bc-sp">' + s.new_cards.map(function (x) { return '<i title="' + x.d + ': ' + x.n + '" style="height:' + Math.max(4, x.n / mx * 100) + '%"></i>'; }).join('') + '</div></div>' +
      '<div class="bc-c"><h4>Settings</h4><div style="display:flex;gap:16px;flex-wrap:wrap;align-items:center">' +
      '<label><input type="checkbox" id="bcEn" ' + (st.enabled === '1' ? 'checked' : '') + '> Feature on</label>' +
      '<label title="Each SMS costs money"><input type="checkbox" id="bcSms" ' + (st.sms_enabled === '1' ? 'checked' : '') + (S.sms ? '' : ' disabled') + '> Allow sending cards by SMS' + (S.sms ? '' : ' (no SMS sender connected)') + '</label>' +
      '<label>Sends per user per day <input class="bc-in" id="bcDs" type="number" min="1" style="width:70px" value="' + esc(st.daily_sends) + '"></label><label>Max contacts per user <input class="bc-in" id="bcMc" type="number" min="1" style="width:80px" value="' + esc(st.max_contacts) + '"></label>' +
      '<label>Public address <input class="bc-in" id="bcBu" placeholder="https://app.net365co.com" style="width:230px" value="' + esc(st.base_url) + '"></label><button class="bc-b" id="bcSave">Save settings</button></div></div>' +
      '<div class="bc-c"><h4>Most viewed</h4><table class="bc-t"><thead><tr><th>Card</th><th>Business</th><th>Views</th><th>Swaps</th></tr></thead><tbody>' + (s.top.map(function (t) { return '<tr><td><a target="_blank" href="/c/' + esc(t.slug) + '">' + esc(t.display_name) + '</a></td><td>' + esc(t.business || '') + '</td><td>' + t.views + '</td><td>' + t.ex + '</td></tr>'; }).join('') || '<tr><td colspan="4">No cards yet</td></tr>') + '</tbody></table></div>' +
      '<div class="bc-c"><h4>All cards <span style="font-weight:400"><input class="bc-in" id="bcQ" placeholder="Search name, business, phone" value="' + esc(S.q) + '"> <label><input type="checkbox" id="bcRep" ' + (S.rep ? 'checked' : '') + '> Reported only</label></span></h4><table class="bc-t"><thead><tr><th>Card</th><th>Business</th><th>Phone</th><th>Views</th><th>Status</th><th></th></tr></thead><tbody>' +
      (S.list.map(function (c) { return '<tr><td><a target="_blank" href="/c/' + esc(c.slug) + '">' + esc(c.display_name) + '</a></td><td>' + esc(c.business || '') + '</td><td>' + esc(c.phone || '') + '</td><td>' + c.views + '</td><td>' + esc(c.status) + (c.reports ? ' <span class="bc-tg" title="' + esc((c.reasons || []).join(' | ')) + '">' + c.reports + ' report(s)</span>' : '') + '</td><td>' + (c.status === 'active' ? '<button class="bc-b d" data-s="suspended" data-id="' + c.id + '">Suspend</button>' : '<button class="bc-b o" data-s="active" data-id="' + c.id + '">Restore</button>') + '</td></tr>'; }).join('') || '<tr><td colspan="6">Nothing found</td></tr>') + '</tbody></table></div>';
    $('bcSave').onclick = function () { post('/api/admin/cards/settings', { enabled: $('bcEn').checked, sms_enabled: $('bcSms').checked, daily_sends: $('bcDs').value, max_contacts: $('bcMc').value, base_url: $('bcBu').value }).then(function (r) { toast(r.success ? 'Saved' : (r.error || 'Failed'), r.success ? 'success' : 'error'); load(); }); };
    var t; $('bcQ').oninput = function () { S.q = this.value; clearTimeout(t); t = setTimeout(function () { load().then(function () { var q = $('bcQ'); if (q) { q.focus(); q.setSelectionRange(q.value.length, q.value.length); } }); }, 400); };
    $('bcRep').onchange = function () { S.rep = this.checked; load(); };
    Array.prototype.forEach.call(p.querySelectorAll('[data-s]'), function (b) { b.onclick = function () { if (b.dataset.s === 'suspended' && !confirm('Hide this card from the public?')) return; post('/api/admin/cards/' + b.dataset.id + '/status', { status: b.dataset.s }).then(function () { load(); }); }; });
  }
  function install() {
    if ($('tab-cards')) return; var host = $('tab-simulator') || $('tab-profit'); if (!host) return;
    var panel = document.createElement('div'); panel.className = 'tab-panel'; panel.id = 'tab-cards'; host.insertAdjacentElement('afterend', panel);
    var anchor = document.querySelector('.admin-tab[data-tab="simulator"]') || document.querySelector('.admin-tab[data-tab="profit"]');
    var btn = document.createElement('button'); btn.className = 'admin-tab'; btn.setAttribute('data-tab', 'cards'); btn.setAttribute('onclick', "switchTab('cards')"); btn.innerHTML = '<i class="fas fa-address-card"></i> Business Cards';
    if (anchor) anchor.insertAdjacentElement('afterend', btn);
    var orig = root.switchTab; if (typeof orig === 'function') root.switchTab = function (tab) { var r = orig.apply(this, arguments); if (tab === 'cards' && Date.now() - S.loaded > 20000) load(); return r; };
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install();
  root.Net365Cards = { install: install };
})(window);
