/* Net365 Connect admin tab. Uses the dashboard's adminFetch and switchTab. All server text is escaped. */
(function () {
    'use strict';
    var data, API = '/api/admin/connect';
    function el(id) { return document.getElementById(id); }
    function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
    function say(t, bad) { var m = el('ncMsg'); m.textContent = t || ''; m.style.color = bad ? 'var(--danger,#dc2626)' : 'var(--success,#16a34a)'; }
    async function call(path, payload) {
        var d = await adminFetch(API + path, payload === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) });
        if (!d.success) throw new Error(d.error || 'Something went wrong.');
        return d;
    }
    async function act(path, payload, done) { try { var r = await call(path, payload); await load(); say(done ? done(r) : 'Saved.'); } catch (e) { say(e.message, true); } }
    function btn(label, a, id) { return '<button class="nc-btn" data-a="' + a + '" data-id="' + esc(id) + '">' + esc(label) + '</button>'; }
    function card(title, inner, open) { return '<details class="nc-card"' + (open ? ' open' : '') + '><summary>' + esc(title) + '</summary>' + inner + '</details>'; }
    function none(t) { return '<p class="nc-dim">' + esc(t) + '</p>'; }

    function render() {
        var d = data, s = d.stats;
        var h = '<div class="nc-grid">' + Object.keys(s).map(function (k) { return '<div><b>' + s[k] + '</b>' + esc(k) + '</div>'; }).join('') + '</div><div class="nc-row">' + btn('Run matching now', 'match', '') + '</div>';
        h += card('Members (' + d.members.length + ')', d.members.map(function (m) {
            return '<div class="nc-item"><b>' + esc(m.name) + '</b> ' + (m.verified ? '✔ verified' : '') + (m.suspended ? ' ⛔ suspended' : '') + (m.active ? '' : ' (paused)') + '<div class="nc-dim">' + esc(m.kind + ' · ' + (m.town || '') + ' ' + m.state + ' · ' + m.phone + ' · ' + m.email) + '</div><div class="nc-dim">' + esc(m.items || 'nothing listed') + '</div><div class="nc-row">' +
                btn(m.verified ? 'Remove verification' : 'Mark verified', 'verify', m.user_id) + btn(m.suspended ? 'Restore' : 'Suspend', 'suspend', m.user_id) + '</div></div>';
        }).join('') || none('Nobody has joined yet.'), true);
        h += card('Requests with no supplier: recruit these (' + d.gaps.length + ')', d.gaps.map(function (g) { return '<div class="nc-item">' + esc(g.trade + ' in ' + g.state + ': ' + g.n) + '</div>'; }).join('') || none('None.'), true);
        h += card('Complaints (' + d.reports.length + ')', d.reports.map(function (r) { return '<div class="nc-item"><b>About ' + esc(r.about_name) + '</b><div>' + esc(r.text) + '</div><div class="nc-row">' + btn('Uphold', 'uphold', r.id) + btn('Dismiss', 'dismiss', r.id) + '</div></div>'; }).join('') || none('None.'), !!d.reports.length);
        var sectors = d.trades.map(function (t) { return t.sector; }).filter(function (x, i, a) { return a.indexOf(x) === i; });
        h += card('Products and services', d.suggestions.map(function (x) { return '<div class="nc-item">Suggested: <b>' + esc(x.text) + '</b><div class="nc-row">' + btn('Add it', 'add', x.id) + '</div></div>'; }).join('') +
            '<form class="nc-row" id="ncTrade"><input name="sector" list="ncSectors" placeholder="Sector" aria-label="Sector" required><input name="name" placeholder="Product or service" aria-label="Product or service" required><button class="nc-btn">Add</button></form><datalist id="ncSectors">' + sectors.map(function (x) { return '<option value="' + esc(x) + '">'; }).join('') + '</datalist>' +
            sectors.map(function (x) { return '<h4>' + esc(x) + '</h4>' + d.trades.filter(function (t) { return t.sector === x; }).map(function (t) { return '<label class="nc-check"><input type="checkbox" data-trade="' + t.id + '"' + (t.active ? ' checked' : '') + '> ' + esc(t.name) + '</label>'; }).join(''); }).join(''));
        el('ncBody').innerHTML = h;
        el('ncTrade').addEventListener('submit', function (ev) { ev.preventDefault(); act('/trades', { sector: this.elements.sector.value, name: this.elements.name.value }); });
    }
    async function load() { data = await call(''); render(); }

    function clicked(ev) {
        var b = ev.target.closest('button[data-a]'); if (!b) return;
        var a = b.getAttribute('data-a'), id = b.getAttribute('data-id');
        var m = data.members.filter(function (x) { return String(x.user_id) === id; })[0];
        if (a === 'match') act('/match', {}, function (r) { return r.new + ' new introduction(s).'; });
        else if (a === 'verify') act('/members/' + id, { verified: !m.verified });
        else if (a === 'suspend') { if (m.suspended || window.confirm('Suspend ' + m.name + '? Their open introductions close.')) act('/members/' + id, { suspended: !m.suspended }); }
        else if (a === 'uphold' || a === 'dismiss') act('/reports/' + id, { uphold: a === 'uphold' });
        else if (a === 'add') {
            var sug = data.suggestions.filter(function (x) { return String(x.id) === id; })[0];
            var sector = window.prompt('Which sector does "' + sug.text + '" belong to?', 'Services');
            if (sector) act('/trades', { sector: sector, name: sug.text, suggestion: id });
        }
    }

    function install() {
        var anchor = document.querySelector('.admin-tab[data-tab="places"]') || document.querySelector('.admin-tab');
        var panel = document.querySelector('.tab-panel');
        if (!anchor || !panel || el('tab-connect')) return;
        var tab = anchor.cloneNode(false);
        tab.className = 'admin-tab'; tab.setAttribute('data-tab', 'connect'); tab.removeAttribute('onclick'); tab.textContent = 'Connect';
        anchor.parentNode.insertBefore(tab, anchor.nextSibling);
        var p = document.createElement('div');
        p.className = 'tab-panel'; p.id = 'tab-connect';
        p.innerHTML = '<h2 style="margin:0 0 8px">Net365 Connect</h2><div id="ncMsg" role="status"></div><div id="ncBody">Open the tab to load.</div>';
        panel.parentNode.appendChild(p);
        var st = document.createElement('style');
        st.textContent = '#tab-connect .nc-card{background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:12px;padding:12px 16px;margin:12px 0;color:var(--text-primary)}#tab-connect summary{cursor:pointer;font-weight:700}' +
            '#tab-connect .nc-item{border-top:1px solid var(--border-color);padding:10px 0;overflow-wrap:anywhere}#tab-connect .nc-dim{color:var(--text-secondary);font-size:13px}#tab-connect .nc-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}' +
            '#tab-connect .nc-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(105px,1fr));gap:10px;font-size:12px;color:var(--text-secondary)}#tab-connect .nc-grid b{display:block;font-size:22px;color:var(--text-primary)}' +
            '#tab-connect .nc-btn,#tab-connect input:not([type=checkbox]){font:inherit;font-size:14px;padding:8px 12px;border-radius:8px;border:1px solid var(--border-color);background:var(--bg-primary);color:var(--text-primary)}#tab-connect .nc-btn{cursor:pointer;font-weight:600}' +
            '#tab-connect .nc-check{display:inline-block;margin:4px 14px 4px 0;font-size:14px}';
        document.head.appendChild(st);
        tab.addEventListener('click', function () { switchTab('connect'); load().catch(function (e) { say(e.message, true); }); });
        p.addEventListener('click', clicked);
        p.addEventListener('change', function (ev) { var t = ev.target.getAttribute('data-trade'); if (t) act('/trades', { id: t, active: ev.target.checked }); });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install();
})();
