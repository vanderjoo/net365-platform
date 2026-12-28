/* Campaign scoreboard tab for admin.html. Adds its own tab button and panel; needs adminFetch() and switchTab(). */
(function () {
    'use strict';
    var state = { data: null, open: null };
    var esc = function (v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); };
    var naira = function (v) { return (v < 0 ? '-' : '') + '₦' + Math.abs(Number(v) || 0).toLocaleString('en-NG', { maximumFractionDigits: 0 }); };
    var VERDICT = { paid_back: ['Paid back', 'ok'], not_yet: ['Not paid back yet', 'bad'], no_spend: ['No spend recorded', 'mid'], no_signups: ['No sign-ups yet', 'mid'] };

    var css = '#tab-growth .gr-card{background:var(--bg-secondary);border:1px solid var(--border-color);border-radius:var(--radius,12px);padding:16px;margin-bottom:14px;color:var(--text-primary)}' +
        '#tab-growth h3{margin:0 0 4px;font-size:16px}#tab-growth .gr-dim{color:var(--text-secondary);font-size:13px}' +
        '#tab-growth .gr-head{display:flex;gap:10px;justify-content:space-between;align-items:flex-start;flex-wrap:wrap}' +
        '#tab-growth .gr-pill{font-size:12px;font-weight:700;padding:3px 10px;border-radius:99px;border:1px solid currentColor;white-space:nowrap}' +
        '#tab-growth .gr-pill.ok{color:var(--success,#16a34a)}#tab-growth .gr-pill.bad{color:var(--danger,#dc2626)}#tab-growth .gr-pill.mid{color:var(--text-secondary)}' +
        '#tab-growth .gr-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(115px,1fr));gap:10px;margin:12px 0}' +
        '#tab-growth .gr-grid div{font-size:12px;color:var(--text-secondary)}#tab-growth .gr-grid b{display:block;font-size:19px;color:var(--text-primary);font-variant-numeric:tabular-nums}' +
        '#tab-growth input,#tab-growth select,#tab-growth textarea{font:inherit;font-size:16px;padding:8px 10px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-primary);color:var(--text-primary);width:100%;box-sizing:border-box}' +
        '#tab-growth label{display:block;font-size:12px;color:var(--text-secondary);min-width:0}' +
        '#tab-growth .gr-form{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin-top:10px;align-items:end}' +
        '#tab-growth button.gr-btn{font:inherit;font-size:13px;font-weight:600;padding:9px 14px;border-radius:8px;border:1px solid var(--border-color);background:var(--bg-primary);color:var(--text-primary);cursor:pointer}' +
        '#tab-growth button.gr-main{background:var(--primary,#4f46e5);border-color:var(--primary,#4f46e5);color:#fff}' +
        '#tab-growth .gr-row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}#tab-growth code{word-break:break-all;font-size:12px}' +
        '#tab-growth .gr-msg{margin:8px 0;font-size:13px}';

    function el(id) { return document.getElementById(id); }
    function say(text, bad) { var m = el('grMsg'); if (m) { m.textContent = text || ''; m.style.color = bad ? 'var(--danger,#dc2626)' : 'var(--success,#16a34a)'; } }
    async function call(path, payload) {
        var o = payload === undefined ? {} : { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(payload) };
        var d = await adminFetch(path, o);
        if (!d.success) throw new Error(d.error || 'Something went wrong.');
        return d;
    }
    function options(list, chosen) { return list.map(function (x) { return '<option value="' + esc(x) + '"' + (x === chosen ? ' selected' : '') + '>' + esc(x) + '</option>'; }).join(''); }

    function card(c) {
        var v = VERDICT[c.verdict] || VERDICT.no_signups;
        var cell = function (label, value) { return '<div>' + label + '<b>' + value + '</b></div>'; };
        var link = state.data.link_base + '/c/' + c.code;
        return '<div class="gr-card" data-id="' + c.id + '">' +
            '<div class="gr-head"><div><h3>' + esc(c.name) + '</h3><div class="gr-dim">' + esc([c.channel, c.segment, c.status === 'ended' ? 'ended' : ''].filter(Boolean).join(' · ')) + '</div></div>' +
            '<span class="gr-pill ' + v[1] + '">' + v[0] + '</span></div>' +
            '<div class="gr-grid">' + cell('Result (est.)', naira(c.result)) + cell('Spent', naira(c.spend)) + cell('Clicks', c.clicks) + cell('Sign-ups', c.signups) +
            cell('Paying customers', c.paying) + cell('Bought again', c.repeat) + cell('Cost per paying customer', c.cost_per_paying === null ? '-' : naira(c.cost_per_paying)) +
            cell('Spend recovered', c.recovered_pct === null ? '-' : c.recovered_pct + '%') + '</div>' +
            '<div class="gr-dim">Customers paid ' + naira(c.value) + ' · contribution ' + naira(c.contribution) + ' · less bonuses ' + naira(c.bonuses) + ' · less WhatsApp messages ' + naira(c.messages) +
            (c.other_currency_purchases ? ' · ' + c.other_currency_purchases + ' non-naira purchases not counted' : '') + '</div>' +
            '<div class="gr-dim" style="margin-top:8px">Link: <code>' + esc(link) + '</code><br>Bot start code: <code>' + esc(c.code) + '</code></div>' +
            '<div class="gr-row"><button class="gr-btn gr-main" data-act="spend">Record spend</button><button class="gr-btn" data-act="people">Add sign-ups</button>' +
            '<button class="gr-btn" data-act="copy">Copy link</button><button class="gr-btn" data-act="status">' + (c.status === 'ended' ? 'Reopen' : 'End campaign') + '</button></div>' +
            '<div class="gr-more"></div></div>';
    }

    function render() {
        var box = el('grBox'), d = state.data;
        if (!d.enabled) {
            box.innerHTML = '<div class="gr-card"><h3>The scoreboard is switched off</h3><p class="gr-dim">Set NET365_GROWTH_ENABLED=true on the server and restart. Nothing is tracked until then.</p></div>';
            return;
        }
        box.innerHTML = '<div class="gr-card"><h3>New campaign</h3><div class="gr-form">' +
            '<label>Name<input id="grName" maxlength="80" placeholder="POS operators, Aba"></label>' +
            '<label>Who it targets<input id="grSeg" maxlength="80" placeholder="POS operators"></label>' +
            '<label>Channel<select id="grChan">' + options(d.channels, 'flyer') + '</select></label>' +
            '<label>Page the link opens<input id="grPath" value="/"></label>' +
            '<button class="gr-btn gr-main" id="grCreate">Create campaign</button></div></div>' +
            (d.campaigns.length ? d.campaigns.map(card).join('') : '<div class="gr-card gr-dim">No campaigns yet. Create one, then share its link.</div>') +
            '<p class="gr-dim">All money results are estimates: contribution, not net profit. ' + (d.assumptions_customised ? '' : 'Supplier margins and gateway charges are still typical rates; set yours under Profitability. ') +
            'Only new accounts are counted, and a result does not prove the campaign caused the purchases. Referral bonuses and cashback are counted for you, so do not record them as spend. Points, milestones, agent and ambassador earnings are not counted.</p>';
    }

    async function load() {
        try {
            state.data = await call('/api/admin/growth');
            render();
        } catch (e) { el('grBox').innerHTML = '<div class="gr-card">' + esc(e.message) + '</div>'; }
    }

    async function showSpend(cardEl, id) {
        var more = cardEl.querySelector('.gr-more');
        var d = await call('/api/admin/growth/campaigns/' + id + '/spend');
        more.innerHTML = '<div class="gr-form"><label>Amount (₦)<input class="gr-amt" type="number" min="1" step="0.01"></label>' +
            '<label>For<select class="gr-kind">' + options(state.data.spend_kinds, 'ads') + '</select></label>' +
            '<label>Date<input class="gr-date" type="date"></label><label>Note<input class="gr-note" maxlength="200"></label>' +
            '<button class="gr-btn gr-main" data-act="save-spend">Save spend</button></div>' +
            d.spend.map(function (s) {
                return '<div class="gr-row gr-dim" style="justify-content:space-between;align-items:center"><span' + (s.voided ? ' style="text-decoration:line-through"' : '') + '>' +
                    esc(s.spent_on) + ' · ' + esc(s.kind) + ' · ' + naira(s.amount) + (s.note ? ' · ' + esc(s.note) : '') + '</span>' +
                    (s.voided ? '<span>removed</span>' : '<button class="gr-btn" data-act="void" data-sid="' + s.id + '">Remove</button>') + '</div>';
            }).join('');
    }

    async function onClick(ev) {
        var btn = ev.target.closest('button');
        if (!btn) return;
        try {
            if (btn.id === 'grCreate') {
                await call('/api/admin/growth/campaigns', { name: el('grName').value, segment: el('grSeg').value, channel: el('grChan').value, landing_path: el('grPath').value });
                say('Campaign created.'); return load();
            }
            var cardEl = btn.closest('[data-id]');
            if (!cardEl) return;
            var id = +cardEl.getAttribute('data-id'), act = btn.getAttribute('data-act');
            var c = state.data.campaigns.find(function (x) { return x.id === id; });
            var more = cardEl.querySelector('.gr-more');
            say('');
            if (act === 'spend') return showSpend(cardEl, id);
            if (act === 'save-spend') {
                btn.disabled = true;
                try {
                    await call('/api/admin/growth/campaigns/' + id + '/spend', { amount: more.querySelector('.gr-amt').value, kind: more.querySelector('.gr-kind').value, spent_on: more.querySelector('.gr-date').value, note: more.querySelector('.gr-note').value });
                } finally { btn.disabled = false; }
                say('Spend saved.'); return load();
            }
            if (act === 'void') {
                if (!confirm('Stop counting this spend entry?')) return;
                await call('/api/admin/growth/spend/' + btn.getAttribute('data-sid') + '/void', {});
                say('Entry removed.'); return load();
            }
            if (act === 'people') {
                more.innerHTML = '<label style="margin-top:10px">Emails or phone numbers of new customers, one per line<textarea class="gr-contacts" rows="4"></textarea></label><div class="gr-row"><button class="gr-btn gr-main" data-act="save-people">Add</button></div>';
                return;
            }
            if (act === 'save-people') {
                var r = await call('/api/admin/growth/campaigns/' + id + '/customers', { contacts: more.querySelector('.gr-contacts').value });
                say(r.added + ' added.' + (r.skipped.length ? ' Not added (not found, older than the campaign, or already counted): ' + r.skipped.join(', ') : ''), !r.added);
                return load();
            }
            if (act === 'copy') { await navigator.clipboard.writeText(state.data.link_base + '/c/' + c.code); say('Link copied.'); return; }
            if (act === 'status') { await call('/api/admin/growth/campaigns/' + id, { status: c.status === 'ended' ? 'active' : 'ended' }); return load(); }
        } catch (e) { say(e.message, true); }
    }

    function mount() {
        if (el('tab-growth')) return;
        var anchor = document.querySelector('.admin-tab[data-tab="profit"]');
        var sibling = document.querySelector('.tab-panel');
        if (!anchor || !sibling) return;
        var style = document.createElement('style'); style.textContent = css; document.head.appendChild(style);
        var btn = document.createElement('button');
        btn.className = 'admin-tab'; btn.setAttribute('data-tab', 'growth');
        btn.innerHTML = '<i class="fas fa-bullseye"></i> Scoreboard';
        btn.addEventListener('click', function () { switchTab('growth'); load(); });
        anchor.insertAdjacentElement('afterend', btn);
        var panel = document.createElement('div');
        panel.className = 'tab-panel'; panel.id = 'tab-growth';
        panel.innerHTML = '<div id="grMsg" class="gr-msg" role="status"></div><div id="grBox"><div class="gr-card gr-dim">Loading…</div></div>';
        sibling.parentNode.appendChild(panel);
        panel.addEventListener('click', onClick);
    }

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', mount); else mount();
})();
