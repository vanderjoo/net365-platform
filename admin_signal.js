/* SafeSignal Intelligence Centre. Uses the dashboard's adminFetch and switchTab. All server text is escaped. */
(function () {
    'use strict';
    var data = null, API = '/api/admin/signal';
    var SEV = { 1: 'Information', 2: 'Advisory', 3: 'High alert', 4: 'Critical' };
    var CERT = ['unverified', 'single_source', 'corroborated', 'official'];

    function el(id) { return document.getElementById(id); }
    function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
    function say(t, bad) { var m = el('sgMsg'); if (m) { m.textContent = t || ''; m.style.color = bad ? 'var(--danger,#dc2626)' : 'var(--success,#16a34a)'; } }
    async function call(path, payload) {
        var o = payload === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) };
        var d = await adminFetch(API + path, o);
        if (!d.success) throw new Error(d.error || 'Something went wrong.');
        return d;
    }
    async function act(path, payload, done) {
        try { var r = await call(path, payload); await load(); say(done ? done(r) : 'Saved.'); return r; }
        catch (e) { say(e.message, true); }
    }
    function opts(list, chosen) { return list.map(function (x) { return '<option value="' + esc(x[0]) + '"' + (String(x[0]) === String(chosen) ? ' selected' : '') + '>' + esc(x[1]) + '</option>'; }).join(''); }
    function cats() { return data.categories.map(function (c) { return [c.code, c.name]; }); }
    function card(title, inner, open) { return '<details class="sg-card"' + (open ? ' open' : '') + '><summary>' + esc(title) + '</summary>' + inner + '</details>'; }
    function btn(label, a, id, main) { return '<button class="sg-btn' + (main ? ' sg-main' : '') + '" data-a="' + a + '" data-id="' + esc(id) + '">' + esc(label) + '</button>'; }
    function none(t) { return '<p class="sg-dim">' + esc(t) + '</p>'; }

    function incidentForm(i) {
        i = i || { category: 'weather', states: [], severity: 2, certainty: 'single_source' };
        return '<form class="sg-form" data-form="incident" data-id="' + esc(i.id || '') + '">' +
            '<label class="sg-wide">Title<input name="title" value="' + esc(i.title) + '" required></label>' +
            '<label class="sg-wide">What happened<textarea name="summary" rows="3">' + esc(i.summary) + '</textarea></label>' +
            '<label class="sg-wide">What people should do<input name="advice" value="' + esc(i.advice) + '"></label>' +
            '<label>Category<select name="category">' + opts(cats(), i.category) + '</select></label>' +
            '<label>How serious<select name="severity">' + opts(Object.keys(SEV).map(function (k) { return [k, SEV[k]]; }), i.severity) + '</select></label>' +
            '<label>How sure<select name="certainty">' + opts(CERT.map(function (c) { return [c, c.replace('_', ' ')]; }), i.certainty) + '</select></label>' +
            '<label>States (hold Ctrl for several)<select name="states" multiple size="5">' + Object.keys(data.states).map(function (s) { return '<option' + (i.states.indexOf(s) >= 0 ? ' selected' : '') + '>' + esc(s) + '</option>'; }).join('') + '</select></label>' +
            '<label class="sg-wide">Towns or LGAs (leave blank for the whole state)<input name="lgas" value="' + esc(i.lgas) + '"></label>' +
            '<label class="sg-wide">How you verified it (required to raise certainty)<input name="note"></label>' +
            '<button class="sg-btn sg-main">Save incident</button></form>';
    }

    function map() {
        var counts = {};
        data.incidents.forEach(function (i) { if (i.status === 'open' || i.status === 'developing') i.states.forEach(function (s) { counts[s] = Math.max(counts[s] || 0, i.severity); }); });
        var colour = { 1: '#64748b', 2: '#d97706', 3: '#ea580c', 4: '#dc2626' };
        var dots = Object.keys(data.states).map(function (s) {
            var p = data.states[s], x = (p[1] - 2.5) * 46, y = (14 - p[0]) * 46, sev = counts[s];
            return '<g><title>' + esc(s + (sev ? ': ' + SEV[sev] : ': nothing open')) + '</title><circle cx="' + x.toFixed(0) + '" cy="' + y.toFixed(0) + '" r="' + (sev ? 6 + sev * 2 : 4) + '" fill="' + (sev ? colour[sev] : 'currentColor') + '" opacity="' + (sev ? 0.95 : 0.28) + '"/>' +
                (sev ? '<text x="' + (x + 12).toFixed(0) + '" y="' + (y + 4).toFixed(0) + '" font-size="13" fill="currentColor">' + esc(s) + '</text>' : '') + '</g>';
        }).join('');
        return '<svg viewBox="0 0 570 470" role="img" aria-label="Open incidents by state" style="width:100%;max-width:620px">' + dots + '</svg>' + none('Dots are approximate state centres. Larger and redder means more serious.');
    }

    function render() {
        var d = data, f = d.flags, h = '';
        h += '<div class="sg-grid"><div><b>' + d.subscribers.active + '</b>subscribers</div><div><b>' + d.subscribers.paid + '</b>paid plans</div><div><b>' +
            d.alerts.filter(function (a) { return a.status === 'pending'; }).length + '</b>waiting for you</div><div><b>' + d.reports.length + '</b>new reports</div><div><b>₦' + Number(d.week.income).toLocaleString() + '</b>income, 7 days</div></div>';
        h += none('Switches (set on the server): ' + Object.keys(f).map(function (k) { return k.replace('SIGNAL_', '').replace('_ENABLED', '').toLowerCase().replace('_', ' ') + ' ' + (f[k] ? 'on' : 'off'); }).join(', '));

        h += card('Alerts', d.alerts.map(function (a) {
            var head = '<b>' + esc(a.title) + '</b><div class="sg-dim">' + esc(a.status + ' · ' + SEV[a.severity] + ' · ' + a.certainty.replace('_', ' ') + ' · sent ' + a.sent + ', waiting ' + a.queued + ', failed ' + a.failed) + '</div>';
            if (a.status !== 'pending') return '<div class="sg-item">' + head + (a.status === 'approved' ? btn('Stop sending', 'cancel', a.id) : '') + '</div>';
            return '<div class="sg-item">' + head + '<form class="sg-form" data-form="alert" data-id="' + a.id + '"><label class="sg-wide">Title<input name="title" value="' + esc(a.title) + '"></label><label class="sg-wide">Message<textarea name="body" rows="7">' + esc(a.body) + '</textarea></label><button class="sg-btn">Save wording</button></form><div class="sg-row">' + btn('Approve and send', 'approve', a.id, true) + btn('Discard', 'cancel', a.id) + '</div></div>';
        }).join('') || none('No alerts yet.'), true);

        h += card('Incidents', d.incidents.map(function (i) {
            var open = i.status === 'open' || i.status === 'developing';
            var src = i.sources.map(function (s) { return '<li>' + esc(s.name + ' (' + s.tier + '): ') + (/^https:/.test(s.url) ? '<a href="' + esc(s.url) + '" target="_blank" rel="noopener noreferrer">' + esc(s.title) + '</a>' : esc(s.title)) + '</li>'; }).join('');
            return '<div class="sg-item"><b>' + esc(i.title) + '</b><div class="sg-dim">' + esc(SEV[i.severity] + ' · ' + i.certainty.replace('_', ' ') + ' · ' + i.status + ' · ' + i.category + ' · ' + (i.states.join(', ') || 'no state yet')) + '</div>' +
                (src ? '<ul>' + src + '</ul>' : '') + (open ? '<details><summary>Edit or verify</summary>' + incidentForm(i) + '</details><div class="sg-row">' + btn('Write alert', 'draft', i.id, true) + btn('Mark ended', 'resolved', i.id) + btn('Withdraw (it was wrong)', 'withdrawn', i.id) + btn('Reject', 'rejected', i.id) + '</div>' : '') + '</div>';
        }).join('') || none('No incidents in the last 14 days.'), true);
        h += card('New incident', incidentForm());

        h += card('Community reports', d.reports.map(function (r) {
            return '<div class="sg-item"><div>' + esc(r.text) + '</div><div class="sg-dim">' + esc(r.category + ' · ' + r.state + ' ' + (r.lga || '') + ' · user ' + r.user_id + ' · ' + r.created_at) + '</div><div class="sg-row">' + btn('Open as unverified incident', 'use', r.id) + btn('Reject', 'drop', r.id) + '</div></div>';
        }).join('') || none('No new reports. Reports are never sent to anyone until verified.'));

        h += card('Map', map());

        h += card('Sources', d.sources.map(function (s) {
            return '<div class="sg-item"><b>' + esc(s.name) + '</b><div class="sg-dim">' + esc(s.kind.toUpperCase() + ' · ' + s.tier + ' · ' + s.url) + '</div><div class="sg-dim">' + esc(s.last_error ? 'Last error: ' + s.last_error : s.last_ok ? 'Read OK ' + s.last_ok + ' UTC, ' + s.last_count + ' item(s)' : 'Never read') + '</div>' +
                '<div class="sg-row">' + btn('Test now', 'run', s.id) + btn(s.enabled ? 'Turn off' : 'Turn on', 'toggle', s.id) + (s.tier === 'official' ? btn(s.auto_send ? 'Stop automatic sending' : 'Send automatically', 'auto', s.id) : '') + '</div></div>';
        }).join('') + '<form class="sg-form" data-form="source"><label>Name<input name="name"></label><label class="sg-wide">Feed address (https)<input name="url" required></label><label>Format<select name="kind">' + opts([['rss', 'RSS or Atom'], ['cap', 'CAP warnings']]) + '</select></label><label>Trust<select name="tier">' + opts([['news', 'News'], ['official', 'Official agency']]) + '</select></label><label>Category<select name="category">' + opts([['', 'Work it out']].concat(cats())) + '</select></label><button class="sg-btn">Add source</button></form>' +
            none('Test a source and check the dates on its items before turning it on. Respect each site’s terms.'));

        h += card('Categories', d.categories.map(function (c) { return '<label class="sg-check"><input type="checkbox" data-cat="' + esc(c.code) + '"' + (c.enabled ? ' checked' : '') + '> ' + esc(c.name) + '</label>'; }).join(''));

        h += card('Plans', d.plans.map(function (p) {
            return '<form class="sg-form" data-form="plan" data-id="' + esc(p.code) + '"><b class="sg-wide">' + esc(p.name) + '</b><label>₦ per 30 days<input type="number" name="price" value="' + p.price + '" min="0"></label><label>Locations<input type="number" name="locations" value="' + p.locations + '" min="1"></label><label>SMS a month<input type="number" name="sms" value="' + p.sms + '" min="0"></label><label>Calls a month<input type="number" name="voice" value="' + p.voice + '" min="0"></label><button class="sg-btn">Save</button></form>';
        }).join(''));

        h += card('Communities', d.zones.map(function (z) { return '<div class="sg-item"><b>' + esc(z.name) + '</b><div class="sg-dim">' + esc(z.state + ' ' + (z.lga || '') + ' · /safesignal?community=' + z.code) + '</div></div>'; }).join('') +
            '<form class="sg-form" data-form="zone"><label>Code<input name="code" placeholder="aba" required></label><label>Name<input name="name" required></label><label>State<select name="state">' + opts(Object.keys(d.states).map(function (s) { return [s, s]; })) + '</select></label><label>Town or LGA<input name="lga"></label><label class="sg-wide">Community notice<textarea name="notice"></textarea></label><label class="sg-wide">Emergency contacts<textarea name="contacts"></textarea></label><button class="sg-btn">Save community</button></form>');

        h += card('Partner API keys', d.apikeys.map(function (k) { return '<div class="sg-item"><b>' + esc(k.name) + '</b><div class="sg-dim">' + esc((k.active ? 'active' : 'revoked') + ' · ' + (k.day ? k.calls + ' calls on ' + k.day : 'never used')) + '</div>' + (k.active ? btn('Revoke', 'revoke', k.id) : '') + '</div>'; }).join('') +
            '<form class="sg-form" data-form="apikey"><label>Partner name<input name="name" required></label><button class="sg-btn">Issue key</button></form>');

        var table = function (rows, cols) { return rows.length ? '<table>' + rows.map(function (r) { return '<tr>' + cols.map(function (c) { return '<td>' + esc(r[c]) + '</td>'; }).join('') + '</tr>'; }).join('') + '</table>' : none('Nothing yet.'); };
        h += card('Reports: last 7 days', '<h4>Messages</h4>' + table(d.week.deliveries, ['channel', 'state', 'n']) + '<h4>Incidents</h4>' + table(d.week.incidents, ['category', 'n']) + '<h4>Subscribers by state</h4>' + table(d.subscribers.by_state, ['state', 'n']));
        h += card('Audit trail', table(d.audit, ['at', 'actor', 'action', 'ref', 'detail']));
        el('sgBody').innerHTML = h;
    }

    async function load() {
        var open = [].map.call(document.querySelectorAll('#sgBody > details'), function (x) { return x.open; });
        data = await call('');
        render();
        if (open.length) [].forEach.call(document.querySelectorAll('#sgBody > details'), function (x, i) { x.open = open[i]; });
    }

    function clicked(ev) {
        var b = ev.target.closest('button[data-a]'); if (!b) return;
        var a = b.getAttribute('data-a'), id = b.getAttribute('data-id');
        if (a === 'approve') {
            call('/alerts/' + id, { action: 'preview' }).then(function (p) {
                if (window.confirm('This matches ' + p.people + ' subscriber(s). Send it now? It cannot be unsent.'))
                    act('/alerts/' + id, { action: 'approve' }, function (r) { return 'Approved: ' + r.messages + ' message(s) to ' + r.people + ' people.'; });
            }).catch(function (e) { say(e.message, true); });
        } else if (a === 'cancel') act('/alerts/' + id, { action: 'cancel' });
        else if (a === 'draft') act('/incidents/' + id + '/alert', {}, function () { return 'Draft written. Check it under Alerts.'; });
        else if (a === 'resolved' || a === 'withdrawn' || a === 'rejected') {
            var why = window.prompt(a === 'withdrawn' ? 'What was wrong? People who were told will see this.' : 'Short note (optional)');
            if (why !== null) act('/incidents/' + id + '/close', { status: a, reason: why }, function (r) { return r.followup_alert ? 'Closed. A follow-up is waiting for approval under Alerts.' : 'Closed.'; });
        } else if (a === 'use' || a === 'drop') act('/reports/' + id, { action: a === 'use' ? 'incident' : 'reject' });
        else if (a === 'run') act('/sources/' + id + '/run', {}, function (r) { return r.items + ' item(s) read, ' + r.new_incidents + ' new incident(s).'; });
        else if (a === 'toggle' || a === 'auto') {
            var s = data.sources.filter(function (x) { return String(x.id) === id; })[0];
            act('/sources', { id: s.id, enabled: a === 'toggle' ? !s.enabled : !!s.enabled, auto_send: a === 'auto' ? !s.auto_send : !!s.auto_send });
        } else if (a === 'revoke') act('/apikeys', { revoke: id });
    }

    function submitted(ev) {
        var f = ev.target.closest('form[data-form]'); if (!f) return;
        ev.preventDefault();
        var kind = f.getAttribute('data-form'), id = f.getAttribute('data-id'), v = {};
        [].forEach.call(f.elements, function (x) {
            if (x.name) v[x.name] = x.multiple ? [].map.call(x.selectedOptions, function (o) { return o.value; }) : x.value;
        });
        if (kind === 'incident') act('/incidents' + (id ? '/' + id : ''), v);
        else if (kind === 'alert') { v.action = 'edit'; act('/alerts/' + id, v); }
        else if (kind === 'plan') { v.code = id; act('/plans', v); }
        else if (kind === 'source') act('/sources', v);
        else if (kind === 'zone') act('/zones', v);
        else if (kind === 'apikey') call('/apikeys', v).then(function (r) { window.prompt('Copy this key now. It is not shown again.', r.key); return load(); }).catch(function (e) { say(e.message, true); });
    }

    function install() {
        var anchor = document.querySelector('.admin-tab[data-tab="growth"]') || document.querySelector('.admin-tab[data-tab="profit"]') || document.querySelector('.admin-tab');
        var panel = document.querySelector('.tab-panel');
        if (!anchor || !panel || el('tab-signal')) return;
        var tab = anchor.cloneNode(false);
        tab.className = 'admin-tab'; tab.setAttribute('data-tab', 'signal'); tab.removeAttribute('onclick'); tab.textContent = 'SafeSignal';
        anchor.parentNode.insertBefore(tab, anchor.nextSibling);
        var p = document.createElement('div');
        p.className = 'tab-panel'; p.id = 'tab-signal';
        p.innerHTML = '<h2 style="margin:0 0 8px">SafeSignal Intelligence Centre</h2><div id="sgMsg" role="status"></div><div id="sgBody">Open the tab to load.</div>';
        panel.parentNode.appendChild(p);
        var st = document.createElement('style');
        st.textContent = '#tab-signal .sg-card{background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:12px;padding:12px 16px;margin-bottom:12px;color:var(--text-primary)}' +
            '#tab-signal ul{margin:6px 0;padding-left:20px}' +
            '#tab-signal summary{cursor:pointer;font-weight:700;padding:4px 0}#tab-signal .sg-item{border-top:1px solid var(--border-color);padding:12px 0;overflow-wrap:anywhere}' +
            '#tab-signal .sg-dim{color:var(--text-secondary);font-size:13px}#tab-signal .sg-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:10px;margin:10px 0;font-size:12px;color:var(--text-secondary)}#tab-signal .sg-grid b{display:block;font-size:20px;color:var(--text-primary)}' +
            '#tab-signal .sg-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-top:10px;align-items:end}#tab-signal .sg-wide{grid-column:1/-1}#tab-signal label{display:block;font-size:12px;color:var(--text-secondary);min-width:0}' +
            '#tab-signal input:not([type=checkbox]),#tab-signal select,#tab-signal textarea{font:inherit;font-size:16px;width:100%;box-sizing:border-box;padding:8px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-primary);color:var(--text-primary)}' +
            '#tab-signal .sg-check{display:inline-block;margin:6px 16px 6px 0;font-size:14px;color:var(--text-primary)}#tab-signal .sg-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}' +
            '#tab-signal .sg-btn{font:inherit;font-size:13px;font-weight:600;padding:9px 14px;border-radius:8px;border:1px solid var(--border-color);background:var(--bg-primary);color:var(--text-primary);cursor:pointer}#tab-signal .sg-main{background:var(--primary,#4f46e5);border-color:var(--primary,#4f46e5);color:#fff}' +
            '#tab-signal table{width:100%;border-collapse:collapse;font-size:12px;display:block;overflow-x:auto}#tab-signal td{border-top:1px solid var(--border-color);padding:4px 10px 4px 0}#sgMsg{font-size:14px;margin:6px 0}';
        document.head.appendChild(st);
        tab.addEventListener('click', function () { switchTab('signal'); load().catch(function (e) { say(e.message, true); }); });
        p.addEventListener('click', clicked);
        p.addEventListener('submit', submitted);
        p.addEventListener('change', function (ev) {
            var c = ev.target.getAttribute('data-cat');
            if (c) act('/categories', { code: c, enabled: ev.target.checked });
        });
    }
    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install();
})();
