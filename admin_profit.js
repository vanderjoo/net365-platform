/* Net365 Admin: Profitability & Budget Monitor
 * Loaded by admin.html like admin_insights.js / admin_audit.js. Renders into #tab-profit.
 *
 * ESTIMATE MODE: the transaction list does not yet store fee, commission or gateway cost, so this module
 * estimates them from the rates in Settings. When the backend records the real values per transaction,
 * replace estimateRow() with the stored fields; the rest of the module stays the same.
 *
 * Reads only: GET /api/admin/transactions (the same endpoint the Transactions tab uses). It changes nothing
 * on the server. Settings and budgets are kept in this browser (localStorage) until a settings API exists.
 */
(function (root) {
  'use strict';

  var LS_KEY = 'net365_profit_cfg_v1';
  var TZ = 'Africa/Lagos';
  var NAIRA = '₦';

  var DEFAULTS = {
    feeMode: 'auto',          // auto: treat amount as fee-inclusive when amount / (1 + pct) is a whole naira; always; never
    feeIncludedPct: 2.5,      // service fee already included in the amount the customer paid
    allowancePct: 0.5,        // COT, VAT and other costs, as % of the amount collected
    commission: { airtime: 3.0, data: 3.0, electricity: 1.3, tv: 1.5, education: 0, other: 0 },
    gateway: {
      paystack:    { pct: 1.5, flat: 100, flatFrom: 2500, cap: 2000 },
      monnify:     { pct: 1.5, flat: 0,   flatFrom: 0,    cap: 2000 },
      opay:        { pct: 1.5, flat: 100, flatFrom: 2500, cap: 2000 },
      flutterwave: { pct: 1.5, flat: 100, flatFrom: 2500, cap: 2000 },
      other:       { pct: 1.5, flat: 100, flatFrom: 2500, cap: 2000 }
    },
    budget: { sales: 0, contribution: 0, transactions: 0, successRate: 85 },
    alerts: { refundRatePct: 10, pendingHours: 24, minMarginPct: 0.5, paceWarnPct: 90, paceRiskPct: 70 }
  };

  var SERVICE_LABEL = {
    airtime: 'Airtime', data: 'Mobile data', electricity: 'Electricity & utilities',
    tv: 'Cable TV', education: 'Education', other: 'Other'
  };
  var SERVICE_MAP = {
    topup: 'airtime', airtime: 'airtime', scheduled_airtime: 'airtime',
    data: 'data',
    electricity: 'electricity', utility: 'electricity', scheduled_utility: 'electricity',
    tv: 'tv', education: 'education'
  };
  var CHANNEL_KEYS = ['paystack', 'monnify', 'opay', 'flutterwave', 'other'];

  // ---------- small helpers ----------
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function merge(base, over) {
    if (!over || typeof over !== 'object') return base;
    Object.keys(over).forEach(function (k) {
      if (base[k] && typeof base[k] === 'object' && !Array.isArray(base[k]) && typeof over[k] === 'object') merge(base[k], over[k]);
      else if (typeof over[k] === typeof base[k]) base[k] = over[k];
    });
    return base;
  }
  function esc(s) {
    return String(s === null || s === undefined ? '' : s).replace(/[&<>"']/g, function (c) {
      return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
    });
  }
  function num(v) { var n = Number(v); return isFinite(n) ? n : 0; }
  function money(n) {
    n = num(n);
    var neg = n < 0, a = Math.abs(n);
    var s = a >= 1000 ? Math.round(a).toLocaleString('en-US') : a.toLocaleString('en-US', { maximumFractionDigits: 2 });
    return (neg ? '-' : '') + NAIRA + s;
  }
  function pct(n, d) { return (isFinite(n) ? n : 0).toFixed(d === undefined ? 1 : d) + '%'; }

  var dayFmt = null;
  function lagosDay(d) {
    if (!dayFmt) dayFmt = new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' });
    return dayFmt.format(d);
  }
  function parseTs(v) {
    if (!v) return null;
    var s = String(v).trim().replace(' ', 'T');
    if (!/[zZ]$|[+-]\d\d:?\d\d$/.test(s)) s += 'Z';
    var d = new Date(s);
    return isNaN(d.getTime()) ? null : d;
  }
  function daysInMonth(month) {
    var p = month.split('-'); return new Date(Date.UTC(+p[0], +p[1], 0)).getUTCDate();
  }

  // ---------- classification ----------
  function kindOf(type) {
    if (type === 'wallet_funding') return 'funding';
    if (type === 'cart' || type === 'bulk_recharge') return 'bundle';
    return 'sale';
  }
  function serviceOf(type) { return SERVICE_MAP[type] || 'other'; }
  function statusGroup(s) {
    s = String(s || '').toLowerCase();
    if (s === 'fulfilled' || s === 'completed') return 'success';
    if (s === 'failed' || s === 'fulfillment_failed') return 'failed';
    if (s === 'refunded') return 'refunded';
    return 'pending';
  }
  function channelKey(provider) {
    var p = String(provider || '').toLowerCase();
    return CHANNEL_KEYS.indexOf(p) >= 0 && p !== 'other' ? p : 'other';
  }

  // ---------- cost model (estimates) ----------
  function gatewayCost(channel, amount, cfg) {
    var g = cfg.gateway[channelKey(channel)] || cfg.gateway.other;
    var c = amount * g.pct / 100 + (amount >= g.flatFrom ? g.flat : 0);
    if (g.cap > 0 && c > g.cap) c = g.cap;
    return c;
  }
  function collectCost(channel, amount, cfg) {
    return gatewayCost(channel, amount, cfg) + amount * cfg.allowancePct / 100;
  }
  function splitFee(amount, cfg) {
    var p = cfg.feeIncludedPct / 100;
    if (cfg.feeMode === 'never' || p <= 0) return { face: amount, fee: 0 };
    var face = amount / (1 + p);
    if (cfg.feeMode === 'auto' && Math.abs(face - Math.round(face)) >= 0.011) return { face: amount, fee: 0 };
    return { face: face, fee: amount - face };
  }
  function isBundleChild(t) { return t.ref.indexOf('BULK-') === 0 || t.channel === 'cart'; }
  function isWalletLike(t) { return t.channel === 'wallet' || t.channel === 'reloadly' || t.channel === 'vtpass'; }

  // ---------- main computation ----------
  function normalise(rows) {
    var out = [];
    (rows || []).forEach(function (r) {
      var d = parseTs(r.created_at || r.date);
      if (!d) return;
      out.push({
        ts: d.getTime(), day: lagosDay(d),
        ref: String(r.reference || r.ref || ''), type: String(r.tx_type || r.type || '').toLowerCase(),
        amount: num(r.amount), cur: String(r.currency || 'NGN').toUpperCase(),
        group: statusGroup(r.status), status: String(r.status || ''),
        channel: String(r.provider || '').toLowerCase()
      });
    });
    return out;
  }

  function emptyAgg() { return { n: 0, sales: 0, commission: 0, fee: 0, cost: 0, net: 0 }; }
  function addTo(a, e) {
    a.n += e.n || 0; a.sales += e.sales || 0; a.commission += e.commission || 0;
    a.fee += e.fee || 0; a.cost += e.cost || 0; a.net += e.net || 0;
  }

  function compute(rawRows, cfg, month, nowMs) {
    var rows = normalise(rawRows);
    nowMs = nowMs || Date.now();
    var today = lagosDay(new Date(nowMs));
    var dim = daysInMonth(month);
    var inProgress = today.slice(0, 7) === month;
    var elapsed = inProgress ? Math.min(dim, +today.slice(8, 10)) : (today.slice(0, 7) < month ? 0 : dim);
    var pace = dim ? elapsed / dim : 0;

    // wallet funding cost rate: all loaded successful naira fundings
    var fundAmt = 0, fundCost = 0;
    rows.forEach(function (t) {
      if (t.cur === 'NGN' && kindOf(t.type) === 'funding' && t.group === 'success') {
        fundAmt += t.amount; fundCost += collectCost(t.channel, t.amount, cfg);
      }
    });
    var walletRate = fundAmt > 0 ? fundCost / fundAmt : (cfg.gateway.paystack.pct + cfg.allowancePct) / 100;

    var total = emptyAgg();
    var byService = {}, byChannel = {}, byDay = {};
    var exposure = { success: { n: 0, v: 0 }, pending: { n: 0, v: 0 }, failed: { n: 0, v: 0 }, refunded: { n: 0, v: 0 } };
    var funding = { n: 0, v: 0 };
    var foreign = {}; var foreignN = 0;
    var stalePending = { n: 0, v: 0 };
    var staleMs = cfg.alerts.pendingHours * 3600 * 1000;
    var monthRows = 0;

    function bucket(map, key) { if (!map[key]) map[key] = emptyAgg(); return map[key]; }

    rows.forEach(function (t) {
      if (t.day.slice(0, 7) !== month) return;
      monthRows++;
      if (t.cur !== 'NGN') { foreign[t.cur] = (foreign[t.cur] || 0) + 1; foreignN++; return; }
      var kind = kindOf(t.type);
      if (kind === 'funding') {
        if (t.group === 'success') { funding.n++; funding.v += t.amount; }
        return;
      }
      if (kind === 'bundle') {
        // The payment row of a cart or bulk order: no sale of its own (its child rows are the sales),
        // but the payment cost belongs to the period.
        if (t.group === 'success') {
          var bc = collectCost(t.channel, t.amount, cfg);
          var s0 = bucket(byService, 'bundle'); s0.cost += bc; s0.net -= bc;
          var c0 = bucket(byChannel, channelKey(t.channel)); c0.cost += bc; c0.net -= bc;
          var d0 = bucket(byDay, t.day); d0.cost += bc; d0.net -= bc;
          total.cost += bc; total.net -= bc;
        }
        return;
      }
      // sale rows
      var ex = exposure[t.group]; ex.n++; ex.v += t.amount;
      if (t.group === 'pending' && nowMs - t.ts > staleMs) { stalePending.n++; stalePending.v += t.amount; }
      if (t.group !== 'success') return;

      var sf = splitFee(t.amount, cfg);
      var svc = serviceOf(t.type);
      var commission = sf.face * cfg.commission[svc] / 100;
      var cost = isBundleChild(t) ? 0 : (isWalletLike(t) ? t.amount * walletRate : collectCost(t.channel, t.amount, cfg));
      var e = { n: 1, sales: sf.face, commission: commission, fee: sf.fee, cost: cost, net: commission + sf.fee - cost };
      addTo(total, e); addTo(bucket(byService, svc), e);
      addTo(bucket(byChannel, isWalletLike(t) ? 'wallet' : (isBundleChild(t) ? 'bundled' : channelKey(t.channel))), e);
      addTo(bucket(byDay, t.day), e);
    });

    var terminal = exposure.success.n + exposure.failed.n + exposure.refunded.n;
    var successRate = terminal > 0 ? exposure.success.n / terminal * 100 : 0;
    var refundRate = terminal > 0 ? exposure.refunded.n / terminal * 100 : 0;
    var margin = total.sales > 0 ? total.net / total.sales * 100 : 0;

    var b = cfg.budget, A = cfg.alerts;
    function proj(actual) { return inProgress && pace > 0 ? actual / pace : actual; }
    function line(key, label, actual, budget, isMoney) {
      var expected = budget * (inProgress ? pace : (elapsed ? 1 : 0));
      var ratio = expected > 0 ? actual / expected : null;
      var status = 'none';
      if (budget > 0 && ratio !== null) {
        status = ratio >= 1 ? 'ahead' : ratio >= A.paceWarnPct / 100 ? 'ontrack' : ratio >= A.paceRiskPct / 100 ? 'behind' : 'risk';
      }
      return { key: key, label: label, isMoney: isMoney, actual: actual, budget: budget, expected: expected,
               variance: actual - expected, ratio: ratio, projected: proj(actual), status: status };
    }
    var kpis = {
      sales: line('sales', 'Sales (face value)', total.sales, b.sales, true),
      contribution: line('contribution', 'Net contribution', total.net, b.contribution, true),
      transactions: line('transactions', 'Successful transactions', total.n, b.transactions, false),
      successRate: { key: 'successRate', label: 'Success rate', actual: successRate, budget: b.successRate,
                     status: b.successRate > 0 && terminal > 0 ? (successRate >= b.successRate ? 'ahead' : 'risk') : 'none' }
    };

    // alerts
    var alerts = [];
    if (kpis.contribution.status === 'behind' || kpis.contribution.status === 'risk') {
      alerts.push({ sev: kpis.contribution.status === 'risk' ? 'danger' : 'warning',
        text: 'Net contribution is ' + pct(kpis.contribution.ratio * 100, 0) + ' of the budget pace (' + money(total.net) + ' against ' + money(kpis.contribution.expected) + ' expected by now).' });
    }
    if ((kpis.sales.status === 'behind' || kpis.sales.status === 'risk')) {
      alerts.push({ sev: kpis.sales.status === 'risk' ? 'danger' : 'warning',
        text: 'Sales are ' + pct(kpis.sales.ratio * 100, 0) + ' of the budget pace (' + money(total.sales) + ' against ' + money(kpis.sales.expected) + ' expected by now).' });
    }
    if (kpis.successRate.status === 'risk') {
      alerts.push({ sev: 'warning', text: 'Success rate ' + pct(successRate) + ' is below the ' + pct(b.successRate, 0) + ' floor.' });
    }
    if (refundRate > A.refundRatePct) {
      alerts.push({ sev: 'warning', text: 'Refunds are ' + pct(refundRate) + ' of completed outcomes (limit ' + pct(A.refundRatePct, 0) + '). Check the refunded services in Refunds & Recovery.' });
    }
    Object.keys(byService).forEach(function (k) {
      var s = byService[k];
      if (k !== 'bundle' && s.n >= 3 && s.net < 0) {
        alerts.push({ sev: 'danger', text: (SERVICE_LABEL[k] || k) + ' is losing money this month: ' + money(s.net) + ' on ' + s.n + ' sales. Review its fee and commission settings.' });
      }
    });
    if (total.sales > 0 && margin < A.minMarginPct) {
      alerts.push({ sev: 'warning', text: 'Overall margin ' + pct(margin, 2) + ' is below the ' + pct(A.minMarginPct, 2) + ' floor.' });
    }
    if (stalePending.n > 0) {
      alerts.push({ sev: 'warning', text: stalePending.n + ' transactions (' + money(stalePending.v) + ') have been pending for over ' + A.pendingHours + ' hours and need reconciliation.' });
    }
    if (foreignN > 0) {
      alerts.push({ sev: 'info', text: foreignN + ' foreign-currency transactions are excluded from the naira totals (' +
        Object.keys(foreign).map(function (c) { return c + ' ' + foreign[c]; }).join(', ') + ').' });
    }

    // daily detail
    var days = [];
    var cumNet = 0;
    for (var d = 1; d <= dim; d++) {
      var key = month + '-' + (d < 10 ? '0' : '') + d;
      var a = byDay[key] || emptyAgg();
      cumNet += a.net;
      days.push({ date: key, n: a.n, sales: a.sales, commission: a.commission, fee: a.fee, cost: a.cost, net: a.net,
                  cumNet: cumNet, cumBudget: b.contribution * d / dim, future: inProgress && d > elapsed });
    }

    return {
      month: month, daysInMonth: dim, elapsed: elapsed, pace: pace, inProgress: inProgress,
      total: total, margin: margin, successRate: successRate, refundRate: refundRate, terminal: terminal,
      byService: byService, byChannel: byChannel, days: days, exposure: exposure, funding: funding,
      foreign: foreign, foreignN: foreignN, walletRate: walletRate, kpis: kpis, alerts: alerts, monthRows: monthRows,
      stalePending: stalePending
    };
  }

  // ---------- settings storage ----------
  function loadCfg() {
    var cfg = clone(DEFAULTS);
    try {
      var raw = root.localStorage && root.localStorage.getItem(LS_KEY);
      if (raw) merge(cfg, JSON.parse(raw));
    } catch (e) { /* use defaults */ }
    return cfg;
  }
  function saveCfg(cfg) {
    try { root.localStorage.setItem(LS_KEY, JSON.stringify(cfg)); return true; } catch (e) { return false; }
  }

  // ---------- rendering ----------
  var CACHE = { rows: null, at: 0, truncated: false };
  var STATE = { month: null, settingsOpen: false, busy: false, error: '' };

  var STATUS_BADGE = {
    ahead: ['badge-success', 'Ahead'], ontrack: ['badge-info', 'On track'], behind: ['badge-warning', 'Behind'],
    risk: ['badge-danger', 'At risk'], none: ['badge-warning', 'No budget']
  };
  function badge(status, done) {
    var b = STATUS_BADGE[status] || STATUS_BADGE.none;
    var label = b[1];
    if (done && status === 'ahead') label = 'Met';
    if (done && status === 'ontrack') label = 'Close';
    if (done && (status === 'behind' || status === 'risk')) label = 'Missed';
    return '<span class="badge ' + b[0] + '">' + label + '</span>';
  }
  function fmtVal(v, isMoney) { return isMoney ? money(v) : Math.round(v).toLocaleString('en-US'); }

  function kpiCard(label, value, sub, ratio, status) {
    var width = ratio === null || ratio === undefined ? 0 : Math.max(0, Math.min(100, ratio * 100));
    var color = status === 'risk' ? 'var(--danger)' : status === 'behind' ? 'var(--warning)' : 'var(--success)';
    return '<div class="metric-card"><div class="value">' + value + '</div><div class="label">' + esc(label) + '</div>' +
      '<div class="device-bar-bg" style="margin:10px 0 6px;"><div class="device-bar-fill" style="width:' + width + '%;background:' + color + ';"></div></div>' +
      '<div style="font-size:12px;color:var(--text-secondary);">' + sub + '</div></div>';
  }

  function table(head, body, empty) {
    if (!body.length) return '<div class="empty-state">' + esc(empty || 'No data') + '</div>';
    return '<div style="overflow-x:auto;"><table><thead><tr>' + head.map(function (h) {
      return '<th' + (h.r ? ' style="text-align:right;"' : '') + '>' + esc(h.t) + '</th>';
    }).join('') + '</tr></thead><tbody>' + body.join('') + '</tbody></table></div>';
  }
  function td(v, right, style) { return '<td' + (right || style ? ' style="' + (right ? 'text-align:right;' : '') + (style || '') + '"' : '') + '>' + v + '</td>'; }

  function chartSvg(rep, cfg) {
    var n = rep.days.length, W = 900, H = 230, top = 12, plotH = 170, left = 8, bw = (W - left * 2) / n;
    var vals = rep.days.map(function (d) { return d.net; });
    var dailyBudget = cfg.budget.contribution > 0 ? cfg.budget.contribution / n : 0;
    var yMax = Math.max(1, dailyBudget, Math.max.apply(null, vals)), yMin = Math.min(0, Math.min.apply(null, vals));
    var scale = plotH / (yMax - yMin);
    function y(v) { return top + (yMax - v) * scale; }
    var out = '<svg viewBox="0 0 ' + W + ' ' + H + '" width="100%" role="img" aria-label="Net contribution per day">';
    out += '<title>Net contribution per day' + (dailyBudget ? ' against the daily budget' : '') + '</title>';
    out += '<line x1="0" x2="' + W + '" y1="' + y(0) + '" y2="' + y(0) + '" style="stroke:var(--border-color);" />';
    rep.days.forEach(function (d, i) {
      var x = left + i * bw + bw * 0.15, w = bw * 0.7;
      var y1 = y(Math.max(d.net, 0)), y2 = y(Math.min(d.net, 0));
      var h = Math.max(d.net === 0 ? 0 : 1, y2 - y1);
      out += '<rect x="' + x.toFixed(1) + '" y="' + y1.toFixed(1) + '" width="' + w.toFixed(1) + '" height="' + h.toFixed(1) +
        '" rx="2" style="fill:' + (d.net < 0 ? 'var(--danger)' : 'var(--primary)') + ';opacity:' + (d.future ? 0.2 : 0.9) + ';"><title>' +
        esc(d.date + ': ' + money(d.net) + ' from ' + d.n + ' sales') + '</title></rect>';
      out += '<text x="' + (x + w / 2).toFixed(1) + '" y="' + (H - 6) + '" text-anchor="middle" style="font-size:9px;fill:var(--text-secondary);">' + (i + 1) + '</text>';
    });
    if (dailyBudget > 0) {
      out += '<line x1="0" x2="' + W + '" y1="' + y(dailyBudget).toFixed(1) + '" y2="' + y(dailyBudget).toFixed(1) +
        '" style="stroke:var(--warning);stroke-width:1.5;stroke-dasharray:6 4;"><title>Daily budget ' + esc(money(dailyBudget)) + '</title></line>';
    }
    return out + '</svg>';
  }

  function settingsForm(cfg) {
    function inp(id, val, step, w) {
      return '<input type="number" id="' + id + '" value="' + esc(val) + '" step="' + (step || 'any') + '" min="0" style="width:' + (w || 90) + 'px;padding:6px 8px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-primary);color:var(--text-primary);">';
    }
    function row(label, html) { return '<div style="display:flex;justify-content:space-between;align-items:center;gap:10px;padding:5px 0;"><span style="font-size:13px;">' + label + '</span>' + html + '</div>'; }
    var h = '<div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:20px;">';
    h += '<div><b>Monthly budget</b>' +
      row('Sales (face value, ' + NAIRA + ')', inp('pf_b_sales', cfg.budget.sales, 1000, 130)) +
      row('Net contribution (' + NAIRA + ')', inp('pf_b_contribution', cfg.budget.contribution, 1000, 130)) +
      row('Successful transactions', inp('pf_b_transactions', cfg.budget.transactions, 100, 130)) +
      row('Success rate floor (%)', inp('pf_b_successRate', cfg.budget.successRate, 1)) + '</div>';
    h += '<div><b>Commission earned (% of face value)</b>' +
      Object.keys(cfg.commission).map(function (k) { return row(SERVICE_LABEL[k], inp('pf_c_' + k, cfg.commission[k], 0.05)); }).join('') + '</div>';
    h += '<div><b>Customer fee and other costs</b>' +
      row('Fee already in amount', '<select id="pf_feeMode" style="padding:6px;border:1px solid var(--border-color);border-radius:8px;background:var(--bg-primary);color:var(--text-primary);">' +
        ['auto', 'always', 'never'].map(function (m) { return '<option value="' + m + '"' + (cfg.feeMode === m ? ' selected' : '') + '>' + m + '</option>'; }).join('') + '</select>') +
      row('Fee included (%)', inp('pf_feeIncludedPct', cfg.feeIncludedPct, 0.1)) +
      row('COT, VAT and other (% of amount)', inp('pf_allowancePct', cfg.allowancePct, 0.1)) + '</div>';
    h += '<div><b>Payment gateway costs</b><div style="font-size:11px;color:var(--text-secondary);margin:4px 0;">% + flat (from amount), capped</div>' +
      CHANNEL_KEYS.map(function (k) {
        var g = cfg.gateway[k];
        return '<div style="padding:4px 0;font-size:13px;"><div style="text-transform:capitalize;">' + k + '</div><div style="display:flex;gap:6px;flex-wrap:wrap;">' +
          inp('pf_g_' + k + '_pct', g.pct, 0.1, 62) + inp('pf_g_' + k + '_flat', g.flat, 1, 62) + inp('pf_g_' + k + '_flatFrom', g.flatFrom, 100, 72) + inp('pf_g_' + k + '_cap', g.cap, 100, 72) + '</div></div>';
      }).join('') + '</div>';
    h += '<div><b>Alert thresholds</b>' +
      row('Refund rate limit (%)', inp('pf_a_refundRatePct', cfg.alerts.refundRatePct, 1)) +
      row('Pending older than (hours)', inp('pf_a_pendingHours', cfg.alerts.pendingHours, 1)) +
      row('Minimum margin (%)', inp('pf_a_minMarginPct', cfg.alerts.minMarginPct, 0.1)) +
      row('On track from (% of pace)', inp('pf_a_paceWarnPct', cfg.alerts.paceWarnPct, 1)) +
      row('At risk below (% of pace)', inp('pf_a_paceRiskPct', cfg.alerts.paceRiskPct, 1)) + '</div>';
    h += '</div><div style="display:flex;gap:10px;margin-top:14px;flex-wrap:wrap;">' +
      '<button class="btn btn-primary btn-sm" id="pfSave"><i class="fas fa-save"></i> Save settings</button>' +
      '<button class="btn btn-sm" id="pfReset">Reset to defaults</button></div>' +
      '<p style="font-size:12px;color:var(--text-secondary);margin-top:10px;">Saved in this browser only, until a settings API exists. Rates are estimates from the Monnify and VTpass rate cards and the gateway terms; replace them with confirmed figures.</p>';
    return h;
  }

  function render() {
    var el = document.getElementById('tab-profit');
    if (!el) return;
    var cfg = loadCfg();
    var h = '<div class="panel"><h3><i class="fas fa-sack-dollar"></i> Profitability &amp; Budget Monitor</h3>';
    h += '<div class="filters"><label style="font-size:13px;">Month <input type="month" id="pfMonth" value="' + esc(STATE.month || '') + '"></label>' +
      '<button class="btn btn-primary btn-sm" id="pfRefresh"><i class="fas fa-refresh"></i> Refresh</button>' +
      '<button class="btn btn-success btn-sm" id="pfExport"><i class="fas fa-download"></i> Export daily CSV</button>' +
      '<span id="pfStatus" style="font-size:12px;color:var(--text-secondary);"></span></div>';
    h += '<p style="font-size:12px;color:var(--text-secondary);margin:0;"><b>Estimate mode.</b> Fee, commission and gateway cost are estimated from the rates in Settings because transactions do not store them yet. Naira transactions only, trading days in Lagos time. Bundled orders and wallet funding are not counted as sales.</p></div>';

    if (STATE.error) { h += '<div class="panel"><p style="color:#c93434;"><b>Could not load transactions.</b> ' + esc(STATE.error) + '</p></div>'; el.innerHTML = h + '<div class="panel"><details id="pfSettings"><summary style="cursor:pointer;font-weight:600;">Settings and budget</summary><div style="margin-top:14px;">' + settingsForm(cfg) + '</div></details></div>'; bind(); return; }
    if (!CACHE.rows) { el.innerHTML = h + '<div class="panel"><div class="empty-state">Loading transactions...</div></div>'; bind(); return; }

    var rep = compute(CACHE.rows, cfg, STATE.month);
    var done = !rep.inProgress;
    var K = rep.kpis;

    if (CACHE.truncated) h += '<div class="panel"><p style="color:#b45309;font-size:13px;">Only the most recent ' + CACHE.rows.length.toLocaleString('en-US') + ' transactions were loaded, so older months may be incomplete.</p></div>';
    if (!rep.monthRows) h += '<div class="panel"><div class="empty-state">No transactions in ' + esc(STATE.month) + '. Pick another month.</div></div>';

    // KPI cards
    h += '<div class="metric-grid">' +
      kpiCard('Sales (face value)', money(rep.total.sales), K.sales.budget > 0 ? pct((K.sales.ratio || 0) * 100, 0) + ' of pace · budget ' + money(K.sales.budget) : 'No budget set', K.sales.ratio, K.sales.status) +
      kpiCard('Net contribution', money(rep.total.net), K.contribution.budget > 0 ? pct((K.contribution.ratio || 0) * 100, 0) + ' of pace · budget ' + money(K.contribution.budget) : 'No budget set', K.contribution.ratio, K.contribution.status) +
      kpiCard('Margin on sales', pct(rep.margin, 2), 'Contribution ÷ sales', null, 'ahead') +
      kpiCard('Successful transactions', rep.total.n.toLocaleString('en-US'), K.transactions.budget > 0 ? pct((K.transactions.ratio || 0) * 100, 0) + ' of pace · budget ' + K.transactions.budget.toLocaleString('en-US') : 'No budget set', K.transactions.ratio, K.transactions.status) +
      kpiCard('Success rate', pct(rep.successRate), 'Floor ' + pct(K.successRate.budget, 0) + ' · refunds ' + pct(rep.refundRate), K.successRate.budget > 0 ? Math.min(1, rep.successRate / 100) : null, K.successRate.status) +
      '</div>';

    // budget vs actual
    var bvaRows = ['sales', 'contribution', 'transactions'].map(function (k) {
      var x = K[k];
      return '<tr>' + td(esc(x.label)) + td(x.budget > 0 ? fmtVal(x.budget, x.isMoney) : '—', true) + td(x.budget > 0 ? fmtVal(x.expected, x.isMoney) : '—', true) +
        td(fmtVal(x.actual, x.isMoney), true) + td(x.budget > 0 ? fmtVal(x.variance, x.isMoney) : '—', true, x.variance < 0 && x.budget > 0 ? 'color:#c93434;' : '') +
        td(x.ratio === null ? '—' : pct(x.ratio * 100, 0), true) + td(x.budget > 0 ? fmtVal(x.projected, x.isMoney) : '—', true) + td(badge(x.status, done)) + '</tr>';
    });
    bvaRows.push('<tr>' + td('Success rate') + td(pct(K.successRate.budget, 0) + ' floor', true) + td('—', true) + td(pct(rep.successRate), true) + td('—', true) + td('—', true) + td('—', true) + td(badge(K.successRate.status, done)) + '</tr>');
    h += '<div class="panel"><h3><i class="fas fa-bullseye"></i> Budget vs actual · ' + esc(rep.month) + ' <span class="badge badge-info">' +
      (rep.inProgress ? 'day ' + rep.elapsed + ' of ' + rep.daysInMonth : 'month complete') + '</span></h3>' +
      table([{ t: 'Measure' }, { t: 'Month budget', r: 1 }, { t: 'Expected by now', r: 1 }, { t: 'Actual', r: 1 }, { t: 'Variance', r: 1 }, { t: '% of expected', r: 1 }, { t: rep.inProgress ? 'Projected month end' : 'Final', r: 1 }, { t: 'Status' }], bvaRows) +
      '<p style="font-size:12px;color:var(--text-secondary);margin-top:8px;">Expected by now = budget × days elapsed ÷ days in month. The projection is a simple run-rate and is a forecast, not a result.</p></div>';

    // alerts
    h += '<div class="panel"><h3><i class="fas fa-bell"></i> Alerts <span class="badge-count">' + rep.alerts.filter(function (a) { return a.sev !== 'info'; }).length + '</span></h3>' +
      (rep.alerts.length ? rep.alerts.map(function (a) {
        return '<div class="promo-item" style="margin-bottom:8px;"><span class="badge badge-' + (a.sev === 'danger' ? 'danger' : a.sev === 'info' ? 'info' : 'warning') + '">' + (a.sev === 'danger' ? 'Action' : a.sev === 'info' ? 'Note' : 'Watch') + '</span> ' + esc(a.text) + '</div>';
      }).join('') : '<div class="empty-state">Nothing needs attention.</div>') + '</div>';

    // chart
    h += '<div class="panel"><h3><i class="fas fa-chart-column"></i> Net contribution per day</h3>' + chartSvg(rep, cfg) +
      '<p style="font-size:12px;color:var(--text-secondary);">Bars: daily net contribution (red = loss). Dashed line: the daily budget (monthly budget ÷ days).</p></div>';

    // by service
    var svcKeys = Object.keys(rep.byService).sort(function (a, b) { return rep.byService[b].net - rep.byService[a].net; });
    h += '<div class="panel"><h3><i class="fas fa-layer-group"></i> By service</h3>' + table(
      [{ t: 'Service' }, { t: 'Sales', r: 1 }, { t: 'Value', r: 1 }, { t: 'Commission', r: 1 }, { t: 'Fees', r: 1 }, { t: 'Costs', r: 1 }, { t: 'Net contribution', r: 1 }, { t: 'Margin', r: 1 }],
      svcKeys.map(function (k) {
        var s = rep.byService[k]; var m = s.sales > 0 ? s.net / s.sales * 100 : null;
        return '<tr>' + td(esc(k === 'bundle' ? 'Bundled orders (payment cost only)' : SERVICE_LABEL[k] || k)) + td(s.n.toLocaleString('en-US'), true) + td(money(s.sales), true) + td(money(s.commission), true) + td(money(s.fee), true) + td(money(s.cost), true) +
          td('<b>' + money(s.net) + '</b>', true, s.net < 0 ? 'color:#c93434;' : '') + td(m === null ? '—' : pct(m, 2), true) + '</tr>';
      }), 'No successful sales this month.') + '</div>';

    // by channel
    var chKeys = Object.keys(rep.byChannel).sort(function (a, b) { return rep.byChannel[b].sales - rep.byChannel[a].sales; });
    h += '<div class="panel"><h3><i class="fas fa-credit-card"></i> By payment channel</h3>' + table(
      [{ t: 'Channel' }, { t: 'Sales', r: 1 }, { t: 'Value', r: 1 }, { t: 'Commission', r: 1 }, { t: 'Fees', r: 1 }, { t: 'Costs', r: 1 }, { t: 'Net contribution', r: 1 }],
      chKeys.map(function (k) {
        var s = rep.byChannel[k];
        return '<tr>' + td(esc(k)) + td(s.n.toLocaleString('en-US'), true) + td(money(s.sales), true) + td(money(s.commission), true) + td(money(s.fee), true) + td(money(s.cost), true) + td('<b>' + money(s.net) + '</b>', true, s.net < 0 ? 'color:#c93434;' : '') + '</tr>';
      }), 'No data.') +
      '<p style="font-size:12px;color:var(--text-secondary);margin-top:8px;">Wallet purchases carry an allocated share of the wallet funding cost (' + pct(rep.walletRate * 100, 2) + ' of the amount, from all loaded fundings). Bundled orders carry no cost of their own, because the cost sits on the payment row.</p></div>';

    // exposure
    var E = rep.exposure;
    h += '<div class="panel"><h3><i class="fas fa-triangle-exclamation"></i> Transaction outcomes and exposure</h3>' + table(
      [{ t: 'Outcome' }, { t: 'Count', r: 1 }, { t: 'Value', r: 1 }, { t: 'Counted as revenue' }],
      [['Successful', E.success, 'Yes'], ['Pending or processing', E.pending, 'No'], ['Failed', E.failed, 'No'], ['Refunded', E.refunded, 'No (reversed)']].map(function (r) {
        return '<tr>' + td(r[0]) + td(r[1].n.toLocaleString('en-US'), true) + td(money(r[1].v), true) + td(r[2]) + '</tr>';
      }).concat(['<tr>' + td('Wallet funding received (cash, not sales)') + td(rep.funding.n.toLocaleString('en-US'), true) + td(money(rep.funding.v), true) + td('No') + '</tr>'])) + '</div>';

    // daily detail
    h += '<div class="panel"><h3><i class="fas fa-calendar-days"></i> Daily detail</h3>' + table(
      [{ t: 'Date' }, { t: 'Sales', r: 1 }, { t: 'Value', r: 1 }, { t: 'Commission', r: 1 }, { t: 'Fees', r: 1 }, { t: 'Costs', r: 1 }, { t: 'Net', r: 1 }, { t: 'Cumulative net', r: 1 }, { t: 'Cumulative budget', r: 1 }],
      rep.days.filter(function (d) { return !d.future; }).map(function (d) {
        return '<tr>' + td(esc(d.date)) + td(d.n.toLocaleString('en-US'), true) + td(money(d.sales), true) + td(money(d.commission), true) + td(money(d.fee), true) + td(money(d.cost), true) +
          td('<b>' + money(d.net) + '</b>', true, d.net < 0 ? 'color:#c93434;' : '') + td(money(d.cumNet), true) + td(cfg.budget.contribution > 0 ? money(d.cumBudget) : '—', true) + '</tr>';
      }), 'No days yet.') + '</div>';

    h += '<div class="panel"><details id="pfSettings"' + (STATE.settingsOpen ? ' open' : '') + '><summary style="cursor:pointer;font-weight:600;"><i class="fas fa-sliders"></i> Settings and budget</summary><div style="margin-top:14px;">' + settingsForm(cfg) + '</div></details></div>';

    el.innerHTML = h;
    var st = document.getElementById('pfStatus');
    if (st) st.textContent = CACHE.rows.length.toLocaleString('en-US') + ' transactions loaded · ' + new Date(CACHE.at).toLocaleTimeString('en-GB', { timeZone: TZ });
    root.__net365ProfitLast = rep;
    bind();
  }

  // ---------- events ----------
  function readNum(id, fallback, max) {
    var e = document.getElementById(id); if (!e) return fallback;
    var v = parseFloat(e.value); if (!isFinite(v) || v < 0) return fallback;
    return max ? Math.min(v, max) : v;
  }
  function collectCfg() {
    var cfg = loadCfg();
    ['sales', 'contribution', 'transactions'].forEach(function (k) { cfg.budget[k] = readNum('pf_b_' + k, cfg.budget[k]); });
    cfg.budget.successRate = readNum('pf_b_successRate', cfg.budget.successRate, 100);
    Object.keys(cfg.commission).forEach(function (k) { cfg.commission[k] = readNum('pf_c_' + k, cfg.commission[k], 100); });
    var fm = document.getElementById('pf_feeMode'); if (fm && ['auto', 'always', 'never'].indexOf(fm.value) >= 0) cfg.feeMode = fm.value;
    cfg.feeIncludedPct = readNum('pf_feeIncludedPct', cfg.feeIncludedPct, 100);
    cfg.allowancePct = readNum('pf_allowancePct', cfg.allowancePct, 100);
    CHANNEL_KEYS.forEach(function (k) {
      var g = cfg.gateway[k];
      g.pct = readNum('pf_g_' + k + '_pct', g.pct, 100); g.flat = readNum('pf_g_' + k + '_flat', g.flat);
      g.flatFrom = readNum('pf_g_' + k + '_flatFrom', g.flatFrom); g.cap = readNum('pf_g_' + k + '_cap', g.cap);
    });
    cfg.alerts.refundRatePct = readNum('pf_a_refundRatePct', cfg.alerts.refundRatePct, 100);
    cfg.alerts.pendingHours = readNum('pf_a_pendingHours', cfg.alerts.pendingHours);
    cfg.alerts.minMarginPct = readNum('pf_a_minMarginPct', cfg.alerts.minMarginPct, 100);
    cfg.alerts.paceWarnPct = readNum('pf_a_paceWarnPct', cfg.alerts.paceWarnPct, 200);
    cfg.alerts.paceRiskPct = readNum('pf_a_paceRiskPct', cfg.alerts.paceRiskPct, 200);
    return cfg;
  }
  function toast(msg, type) { if (typeof root.showToast === 'function') root.showToast(msg, type || 'info'); }

  function bind() {
    var m = document.getElementById('pfMonth');
    if (m) m.addEventListener('change', function () { if (m.value) { STATE.month = m.value; render(); } });
    var r = document.getElementById('pfRefresh');
    if (r) r.addEventListener('click', function () { loadProfit(true); });
    var d = document.getElementById('pfSettings');
    if (d) d.addEventListener('toggle', function () { STATE.settingsOpen = d.open; });
    var s = document.getElementById('pfSave');
    if (s) s.addEventListener('click', function () {
      var cfg = collectCfg();
      if (saveCfg(cfg)) { STATE.settingsOpen = true; toast('Profitability settings saved in this browser', 'success'); render(); }
      else toast('Could not save settings in this browser', 'error');
    });
    var rs = document.getElementById('pfReset');
    if (rs) rs.addEventListener('click', function () {
      if (!root.confirm('Reset all profitability settings and budgets to the defaults?')) return;
      try { root.localStorage.removeItem(LS_KEY); } catch (e) { /* ignore */ }
      STATE.settingsOpen = true; render();
    });
    var x = document.getElementById('pfExport');
    if (x) x.addEventListener('click', function () {
      var rep = root.__net365ProfitLast;
      if (!rep || typeof root.downloadCSV !== 'function') { toast('Nothing to export yet', 'warning'); return; }
      root.downloadCSV('net365_profitability_' + rep.month + '.csv',
        ['Date (Lagos)', 'Successful transactions', 'Sales (face value)', 'Commission (est.)', 'Customer fees (est.)', 'Costs (est.)', 'Net contribution (est.)', 'Cumulative net', 'Cumulative budget'],
        rep.days.filter(function (d) { return !d.future; }).map(function (d) {
          return [d.date, d.n, +d.sales.toFixed(2), +d.commission.toFixed(2), +d.fee.toFixed(2), +d.cost.toFixed(2), +d.net.toFixed(2), +d.cumNet.toFixed(2), +d.cumBudget.toFixed(2)];
        }));
    });
  }

  // ---------- loading ----------
  async function loadProfit(force) {
    var el = document.getElementById('tab-profit');
    if (!el) return;
    var fresh = CACHE.rows && Date.now() - CACHE.at < 5 * 60 * 1000;
    if (!force && fresh) { render(); return; }
    STATE.error = '';
    if (!CACHE.rows) render();
    try {
      var max = typeof root.EXPORT_MAX_ROWS === 'number' ? root.EXPORT_MAX_ROWS : 20000;
      var build = function (limit, offset) { return '/api/admin/transactions?limit=' + limit + '&offset=' + offset; };
      var rows = await root.fetchAllPages(build, 'transactions', 100, max);
      CACHE.rows = rows; CACHE.at = Date.now(); CACHE.truncated = rows.length >= max;
      if (!STATE.month) {
        var cur = lagosDay(new Date()).slice(0, 7);
        var norm = normalise(rows);
        var has = norm.some(function (t) { return t.day.slice(0, 7) === cur; });
        STATE.month = has || !norm.length ? cur : norm.reduce(function (a, t) { return t.day > a ? t.day : a; }, '0000').slice(0, 7);
      }
    } catch (e) {
      if (e && e.message === 'unauthorized' && typeof root.showGateAgain === 'function') { root.showGateAgain(); return; }
      STATE.error = e && e.message ? e.message : 'Unknown error';
      if (!STATE.month) STATE.month = lagosDay(new Date()).slice(0, 7);
    }
    render();
  }

  root.loadProfit = loadProfit;
  root.Net365Profit = { compute: compute, DEFAULTS: DEFAULTS, normalise: normalise, splitFee: splitFee, gatewayCost: gatewayCost };
  if (typeof module !== 'undefined' && module.exports) module.exports = root.Net365Profit;
})(typeof window !== 'undefined' ? window : globalThis);
