/* Net365 Admin: Simulator (Mission Control)
 * Self-installing: adds a "Simulator" tab after Profitability, renders into #tab-simulator.
 * Server: net365_simulator.py  (/api/admin/sim/*). Money maths mirrors net365_profit.py:
 *   contribution per sale = customer fee + supplier margin - payment cost (- message cost).
 * Transaction value is never treated as revenue; "throughput" is money passing through.
 * The forecasting engine runs in the browser so sliders answer instantly; the server supplies calibration,
 * live pulse, history, saved scenarios and the plan that Pulse tracks. Exposed for tests as window.Net365Sim.
 */
(function (root) {
  'use strict';
  var NAIRA = '\u20A6';

  // ------------------------------------------------------------------ helpers
  function num(v, d) { var n = Number(v); return isFinite(n) ? n : (d || 0); }
  function clamp(v, a, b) { return Math.min(b, Math.max(a, v)); }
  function clone(o) { return JSON.parse(JSON.stringify(o)); }
  function esc(s) { return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) { return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function fm(n, plain) {
    n = num(n); var a = Math.abs(n), s;
    if (a >= 1e9) s = (a / 1e9).toFixed(2) + 'b'; else if (a >= 1e6) s = (a / 1e6).toFixed(a >= 1e7 ? 1 : 2) + 'm';
    else if (a >= 1e4) s = (a / 1e3).toFixed(0) + 'k'; else s = Math.round(a).toLocaleString('en-US');
    return (n < 0 ? '-' : '') + (plain ? '' : NAIRA) + s;
  }
  function sg(v) { return (v >= 0 ? '+' : '') + fm(v); }
  function fx(n) { return (n < 0 ? '-' : '') + NAIRA + Math.round(Math.abs(num(n))).toLocaleString('en-US'); }
  function pc(n, d) { return (num(n) * 100).toFixed(d == null ? 0 : d) + '%'; }
  function mulberry(a) { return function () { a |= 0; a = a + 0x6D2B79F5 | 0; var t = Math.imul(a ^ a >>> 15, 1 | a); t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t; return ((t ^ t >>> 14) >>> 0) / 4294967296; }; }
  function gauss(rnd) { var u = 0, v = 0; while (!u) u = rnd(); v = rnd(); return Math.sqrt(-2 * Math.log(u)) * Math.cos(2 * Math.PI * v); }

  // ------------------------------------------------------------------ engine
  var SVC = ['airtime', 'data', 'electricity', 'tv', 'education'];
  var DEFAULT_A = {
    svc_margin: { airtime: 2.87, data: 1.0, electricity: 0.5, tv: 0.39, education: 1.0 },
    gateway: { paystack: { pct: 1.5, flat: 100, cap: 2000, flat_from: 2500 }, monnify: { pct: 1.5, flat: 0, cap: 2000, flat_from: 0 }, opay: { pct: 1.5, flat: 100, cap: 2000, flat_from: 2500 }, flutterwave: { pct: 1.5, flat: 100, cap: 2000, flat_from: 2500 }, other: { pct: 1.5, flat: 100, cap: 2000, flat_from: 2500 } },
    allowance_pct: 0.5, fee_included_pct: 2.5
  };
  var DEFAULT_P = {
    agents: 10, newpa: 500, act: 0.6, ramp: 2, organic: 0,
    F: 3, ff: 0.7, ticket: 2000, r1: 0.55, r: 0.85,
    mix: { airtime: 0.6, data: 0.3, electricity: 0.06, tv: 0.03, education: 0.01 },
    feePct: 2.5, feeCover: 0.8, walletShare: 0.5, route: { paystack: 0.5, monnify: 0.3, opay: 0.2, flutterwave: 0 }, walletRate: 2.0, msg: 3,
    payModel: 'salary', salary: 50000, transport: 0, incentive: 0, bonus: 0, share: 35, fixed: 3000000, invest: 5000000, months: 12
  };

  function gwCost(A, gw, amt) {
    var s = (A.gateway && (A.gateway[gw] || A.gateway.other)) || DEFAULT_A.gateway.other;
    var c = amt * s.pct / 100 + (amt >= (s.flat_from || 0) ? (s.flat || 0) : 0);
    if (s.cap) c = Math.min(c, s.cap);
    return Math.max(0, c);
  }
  // economics of one average purchase
  function unit(P, A) {
    A = A || DEFAULT_A;
    var t = P.ticket, fp = P.feePct / 100;
    var fee = P.feeCover * t * fp / (1 + fp), face = t - fee;
    var ms = 0, tot = 0; SVC.forEach(function (k) { tot += (P.mix[k] || 0); });
    SVC.forEach(function (k) { ms += ((P.mix[k] || 0) / (tot || 1)) * (A.svc_margin[k] || 0); });
    var sup = face * ms / 100;
    var rt = 0, rs = 0; Object.keys(P.route).forEach(function (g) { rs += P.route[g]; });
    var gw = 0; Object.keys(P.route).forEach(function (g) { gw += (P.route[g] / (rs || 1)) * (gwCost(A, g, t) + t * (A.allowance_pct || 0) / 100); });
    var w = P.walletShare;
    var cost = (1 - w) * gw + w * t * P.walletRate / 100;
    var cpt = fee + sup - cost - P.msg, dist = Math.max(0, sup - cost - P.msg);
    return { fee: fee, sup: sup, gw: cost, msg: P.msg, cpt: cpt, dist: dist, face: face, ms: ms };
  }
  function pRet(P, k) { return k === 0 ? 1 : P.r1 * Math.pow(P.r, k - 1); }

  function run(P, A) {
    var M = Math.round(P.months), u = unit(P, A), ag = [], og = [], rows = [], cum = -P.invest, minCum = cum, be = null, beC = null, regCum = 0, tCon = 0, tThru = 0, tPay = 0;
    for (var m = 0; m < M; m++) {
      var ramp = Math.min(1, (m + 1) / Math.max(1, P.ramp));
      var newReg = P.agents * P.newpa * ramp, newA = newReg * P.act;
      ag.push(newA); og.push(P.organic); regCum += newReg + P.organic / Math.max(0.05, P.act);
      var actA = 0, actO = 0, txA = 0, txO = 0;
      for (var c = 0; c <= m; c++) {
        var k = m - c, p = pRet(P, k), f = P.F * (k === 0 ? P.ff : 1);
        actA += ag[c] * p; txA += ag[c] * p * f; actO += og[c] * p; txO += og[c] * p * f;
      }
      var tx = txA + txO, con = tx * u.cpt, thru = tx * P.ticket;
      var pay = P.agents * (P.salary + P.transport + P.bonus) + P.incentive * newA + (P.payModel === 'commission' ? P.share / 100 * u.dist * txA : 0);
      var profit = con - pay - P.fixed; cum += profit; minCum = Math.min(minCum, cum); tCon += con; tThru += thru; tPay += pay;
      if (be === null && profit > 0) be = m + 1;
      if (beC === null && cum >= 0) beC = m + 1;
      rows.push({ m: m + 1, newA: newA, newO: P.organic, activeA: actA, activeO: actO, active: actA + actO, tx: tx, thru: thru, con: con, pay: pay, fixed: P.fixed, profit: profit, cum: cum, reg: regCum });
    }
    var last = rows[rows.length - 1] || { active: 0, cum: -P.invest };
    // lifetime value per activated customer (24 months) net of commission, and acquisition cost
    var ltv = 0; for (var k2 = 0; k2 < 24; k2++) ltv += pRet(P, k2) * P.F * (k2 === 0 ? P.ff : 1) * (u.cpt - (P.payModel === 'commission' ? P.share / 100 * u.dist : 0));
    var perAgent = P.salary + P.transport + P.bonus, newFull = P.newpa * P.act;
    var cac = newFull > 0 ? perAgent / newFull + P.incentive / Math.max(0.01, P.act) * P.act : 0;
    var perActive = u.cpt * P.F;
    return { rows: rows, u: u, cum: last.cum, be: be, beC: beC, risk: Math.max(0, -minCum), con: tCon, thru: tThru, pay: tPay, active: last.active, reg: last.reg,
      ltv: ltv, cac: cac, ltvcac: cac > 0 ? ltv / cac : null, payback: perActive > 0 && cac > 0 ? cac / perActive : null, perActive: perActive,
      agentBE: perActive > 0 ? (P.salary + P.transport + P.bonus) / perActive : null };
  }
  function monteCarlo(P, A, n, seed) {
    var rnd = mulberry(seed || 7), M = Math.round(P.months), bands = [], fin = [], risk = [], beOK = 0, posOK = 0, i, m;
    for (m = 0; m < M; m++) bands.push([]);
    n = n || 300;
    for (i = 0; i < n; i++) {
      var Q = clone(P);
      Q.F = P.F * Math.exp(0.15 * gauss(rnd)); Q.ticket = P.ticket * Math.exp(0.15 * gauss(rnd));
      Q.r1 = clamp(P.r1 * Math.exp(0.12 * gauss(rnd)), 0.05, 0.97); Q.r = clamp(P.r * Math.exp(0.04 * gauss(rnd)), 0.3, 0.99);
      Q.newpa = P.newpa * Math.exp(0.2 * gauss(rnd)); Q.act = clamp(P.act * Math.exp(0.12 * gauss(rnd)), 0.05, 1);
      var R = run(Q, A);
      for (m = 0; m < M; m++) bands[m].push(R.rows[m].cum);
      fin.push(R.cum); risk.push(R.risk); if (R.beC !== null) beOK++; if (R.cum >= 0) posOK++;
    }
    function q(arr, p) { var s = arr.slice().sort(function (a, b) { return a - b; }); return s[Math.min(s.length - 1, Math.floor(p * s.length))]; }
    return { p10: bands.map(function (b) { return q(b, 0.1); }), p50: bands.map(function (b) { return q(b, 0.5); }), p90: bands.map(function (b) { return q(b, 0.9); }),
      probPositive: posOK / n, probBE: beOK / n, riskP90: q(risk, 0.9), finP10: q(fin, 0.1), finP50: q(fin, 0.5), finP90: q(fin, 0.9) };
  }
  var DRIVERS = [['F', 'Purchases per customer'], ['ticket', 'Average purchase'], ['r1', 'Month-1 retention'], ['r', 'Ongoing retention'], ['newpa', 'Sign-ups per agent'], ['act', 'Signed-up who buy'], ['agents', 'Number of agents'], ['salary', 'Agent pay'], ['fixed', 'Fixed overhead'], ['msg', 'Message cost']];
  function tornado(P, A) {
    var base = run(P, A).cum, out = [];
    DRIVERS.forEach(function (d) {
      var lo = clone(P), hi = clone(P); lo[d[0]] = P[d[0]] * 0.8; hi[d[0]] = P[d[0]] * 1.2;
      if (d[0] === 'r1' || d[0] === 'r' || d[0] === 'act') { lo[d[0]] = clamp(lo[d[0]], 0.02, 0.99); hi[d[0]] = clamp(hi[d[0]], 0.02, 0.99); }
      var a = run(lo, A).cum - base, b = run(hi, A).cum - base;
      out.push({ k: d[0], label: d[1], lo: a, hi: b, swing: Math.abs(b - a) });
    });
    return out.sort(function (a, b) { return b.swing - a.swing; });
  }
  function heat(P, A, xk, xs, yk, ys) {
    return ys.map(function (y) { return xs.map(function (x) { var Q = clone(P); Q[xk] = x; Q[yk] = y; return run(Q, A).cum; }); });
  }
  function optimize(P, A, maxRisk) {
    var res = [], ag = [1, 2, 3, 5, 8, 10, 15, 20, 30, 50, 75, 100], models = ['salary', 'commission'];
    models.forEach(function (pm) {
      ag.forEach(function (n) {
        var Q = clone(P); Q.agents = n; Q.payModel = pm;
        if (pm === 'commission') { Q.salary = Math.min(P.salary, 20000); }
        var R = run(Q, A); res.push({ P: Q, agents: n, payModel: pm, cum: R.cum, risk: R.risk, be: R.beC, ok: R.risk <= maxRisk });
      });
    });
    var ok = res.filter(function (r) { return r.ok; }).sort(function (a, b) { return b.cum - a.cum; });
    var top = ok.slice(0, 5); top.forEach(function (t) { t.mc = monteCarlo(t.P, A, 200, 11); });
    return { all: res, top: top, feasible: ok.length };
  }
  function targets(P, A) { return run(P, A).rows.map(function (r) { return { month: r.m, contribution: Math.round(r.con), throughput: Math.round(r.thru), new: Math.round(r.newA + r.newO), active: Math.round(r.active) }; }); }

  // ------------------------------------------------------------------ parameter metadata
  var GROUPS = [
    ['Agents & acquisition', [
      { k: 'agents', l: 'Field agents', min: 0, max: 100, step: 1, f: function (v) { return Math.round(v); }, act: function (S) { var a = S.state && S.state.agents; return a && a.approved ? a.approved : null; } },
      { k: 'newpa', l: 'Sign-ups per agent / month', min: 50, max: 1000, step: 10, f: function (v) { return Math.round(v); }, act: function (S) { var a = S.state && S.state.agents; return a && a.approved && a.attached_30d ? a.attached_30d / a.approved : null; } },
      { k: 'act', l: 'Signed-up who actually buy', min: 0.1, max: 1, step: 0.01, f: pc, act: function (S) { var a = S.state && S.state.actual; return a && a.activation_rate; } },
      { k: 'ramp', l: 'Agent ramp-up (months)', min: 1, max: 6, step: 1, f: function (v) { return Math.round(v); } },
      { k: 'organic', l: 'Organic new buyers / month', min: 0, max: 3000, step: 10, f: function (v) { return Math.round(v); }, act: function (S) { var a = S.state && S.state.actual; return a && a.organic_new_30d != null ? a.organic_new_30d : null; } }]],
    ['Customer behaviour', [
      { k: 'F', l: 'Purchases per active customer / month', min: 0.5, max: 12, step: 0.1, f: function (v) { return v.toFixed(1); }, act: function (S) { var a = S.state && S.state.actual; return a && a.tx_per_active; } },
      { k: 'ff', l: 'First-month activity vs normal', min: 0.2, max: 1.2, step: 0.05, f: pc },
      { k: 'ticket', l: 'Average purchase (' + NAIRA + ')', min: 300, max: 20000, step: 100, f: fx, act: function (S) { var a = S.state && S.state.actual; return a && a.avg_ticket; } },
      { k: 'r1', l: 'Still buying the month after first', min: 0.05, max: 0.95, step: 0.01, f: pc, act: function (S) { var a = S.state && S.state.actual; return a && a.retention && a.retention.r1; } },
      { k: 'r', l: 'Monthly retention after that', min: 0.4, max: 0.99, step: 0.01, f: pc, act: function (S) { var a = S.state && S.state.actual; return a && a.retention && a.retention.r; } }]],
    ['Money per purchase', [
      { k: 'feePct', l: 'Customer fee %', min: 0, max: 6, step: 0.1, f: function (v) { return v.toFixed(1) + '%'; }, act: function (S) { var a = S.state && S.state.actual; return a && a.fee_pct_avg; } },
      { k: 'feeCover', l: 'Purchases that carry the fee', min: 0, max: 1, step: 0.05, f: pc, act: function (S) { var a = S.state && S.state.actual; return a && a.fee_coverage; } },
      { k: 'walletShare', l: 'Paid from wallet', min: 0, max: 1, step: 0.05, f: pc, act: function (S) { var a = S.state && S.state.actual && S.state.actual.route; return a && a.wallet != null ? a.wallet : null; } },
      { k: 'msg', l: 'Message cost per purchase (' + NAIRA + ')', min: 0, max: 40, step: 0.5, f: function (v) { return NAIRA + v.toFixed(1); } }]],
    ['Product mix', [
      { k: 'mix.airtime', l: 'Airtime share', min: 0, max: 1, step: 0.01, f: pc, act: function (S) { return mixAct(S, 'airtime'); } },
      { k: 'mix.data', l: 'Data share', min: 0, max: 1, step: 0.01, f: pc, act: function (S) { return mixAct(S, 'data'); } },
      { k: 'mix.electricity', l: 'Electricity share', min: 0, max: 1, step: 0.01, f: pc, act: function (S) { return mixAct(S, 'electricity'); } },
      { k: 'mix.tv', l: 'Cable TV share', min: 0, max: 1, step: 0.01, f: pc, act: function (S) { return mixAct(S, 'tv'); } }]],
    ['Agent pay & overhead', [
      { k: 'salary', l: 'Agent monthly pay (' + NAIRA + ')', min: 0, max: 200000, step: 5000, f: fx },
      { k: 'transport', l: 'Transport / data allowance (' + NAIRA + ')', min: 0, max: 60000, step: 1000, f: fx },
      { k: 'incentive', l: 'Bonus per customer who buys (' + NAIRA + ')', min: 0, max: 1500, step: 25, f: fx },
      { k: 'bonus', l: 'Agent target bonus / month (' + NAIRA + ')', min: 0, max: 50000, step: 1000, f: fx },
      { k: 'share', l: 'Commission share of margin', min: 0, max: 60, step: 1, f: function (v) { return Math.round(v) + '%'; }, act: function (S) { var a = S.state && S.state.agents && S.state.agents.tiers; return a && a.length ? a[0].share_pct : null; } },
      { k: 'fixed', l: 'Fixed overhead / month (' + NAIRA + ')', min: 0, max: 20000000, step: 100000, f: fx },
      { k: 'invest', l: 'Up-front investment (' + NAIRA + ')', min: 0, max: 50000000, step: 250000, f: fx },
      { k: 'months', l: 'Months to simulate', min: 6, max: 36, step: 1, f: function (v) { return Math.round(v); } }]]
  ];
  function mixAct(S, k) { var a = S.state && S.state.actual && S.state.actual.mix; if (!a) return null; var v = 0; Object.keys(a).forEach(function (x) { if (x === k) v += a[x]; }); return Object.keys(a).length ? v : null; }
  function getK(P, k) { var p = k.split('.'); return p.length === 2 ? P[p[0]][p[1]] : P[k]; }
  function setK(P, k, v) { var p = k.split('.'); if (p.length === 2) P[p[0]][p[1]] = v; else P[k] = v; }

  var PRESETS = {
    conservative: { label: 'Cautious', set: { F: 2.2, r1: 0.4, r: 0.78, act: 0.45, ticket: 1500, newpa: 350 } },
    realistic: { label: 'Realistic', set: { F: 3, r1: 0.55, r: 0.85, act: 0.6, ticket: 2000, newpa: 500 } },
    aggressive: { label: 'Ambitious', set: { F: 4.5, r1: 0.7, r: 0.9, act: 0.75, ticket: 4000, newpa: 600, organic: 300 } },
    zero: { label: 'Salary-free', set: { salary: 0, transport: 0, payModel: 'commission', share: 35 } }
  };

  // ------------------------------------------------------------------ insights
  function insights(S, R, T) {
    var P = S.P, A = S.A, out = [], u = R.u, act = S.state && S.state.actual;
    if (R.beC === null) out.push({ sev: 'danger', t: 'Does not pay back in ' + P.months + ' months', b: 'Cumulative profit ends at ' + fx(R.cum) + '. The biggest swing factor is "' + T[0].label + '".', ap: null });
    else out.push({ sev: 'good', t: 'Pays back in month ' + R.beC, b: 'Monthly profit turns positive in month ' + (R.be || '-') + ', and the up-front money is recovered in month ' + R.beC + '. Most cash at risk: ' + fx(R.risk) + '.' });
    if (u.cpt <= 0) out.push({ sev: 'danger', t: 'Each purchase loses money', b: 'Fee ' + fx(u.fee) + ' + supplier margin ' + fx(u.sup) + ' does not cover payment cost ' + fx(u.gw + u.msg) + '. More customers means a bigger loss until fees or margins change.', ap: { feeCover: 1, walletShare: Math.min(1, P.walletShare + 0.2) }, apl: 'Try fee on all purchases, more wallet' });
    if (R.agentBE !== null && R.perActive > 0) {
      var have = P.F * 0 + (R.rows.length ? R.rows[R.rows.length - 1].activeA / Math.max(1, P.agents) : 0);
      out.push({ sev: have >= R.agentBE ? 'good' : 'warning', t: 'Each agent must keep ' + Math.ceil(R.agentBE) + ' customers buying', b: 'A customer earns you about ' + fx(R.perActive) + ' a month. At month ' + P.months + ' the model has ' + Math.round(have) + ' active customers per agent' + (have >= R.agentBE ? ', so each agent more than pays for themself.' : ', so agents do not cover their own pay yet. Raise purchases per customer or retention before adding agents.') });
    }
    var top = T[0];
    if (top && ['r1', 'r', 'F', 'ticket'].indexOf(top.k) >= 0) out.push({ sev: 'info', t: 'Biggest lever: ' + top.label.toLowerCase(), b: 'A 20% change moves cumulative profit by about ' + fm(Math.max(Math.abs(top.lo), Math.abs(top.hi))) + '. Spend effort here before spending on more agents.' });
    if (act) {
      var chk = [['F', act.tx_per_active, 'purchases per customer', function (v) { return v.toFixed(1); }], ['ticket', act.avg_ticket, 'average purchase', fx], ['r1', act.retention && act.retention.r1, 'month-1 retention', pc]];
      chk.forEach(function (c) {
        if (c[1] == null || !(c[1] > 0)) return; var a = P[c[0]], d = (a - c[1]) / c[1];
        if (Math.abs(d) > 0.25) out.push({ sev: d > 0 ? 'warning' : 'info', t: 'Assumed ' + c[2] + ' is ' + (d > 0 ? 'above' : 'below') + ' reality', b: 'You use ' + c[3](a) + '; your last 30 days show ' + c[3](c[1]) + '.', ap: (function () { var o = {}; o[c[0]] = c[1]; return o; })(), apl: 'Use actual ' + c[3](c[1]) });
      });
      if (act.success_rate != null && act.success_rate < 92) out.push({ sev: 'warning', t: 'Failed purchases are leaking ' + (100 - act.success_rate).toFixed(1) + '%', b: 'Only ' + act.success_rate + '% of attempts succeed. Each failure is a sale, and often a customer, lost.' });
    }
    var m1 = clone(P); m1.agents = P.agents + 1; var gain = run(m1, A).cum - R.cum;
    out.push({ sev: gain > 0 ? 'info' : 'warning', t: 'One more agent ' + (gain > 0 ? 'adds ' : 'costs ') + fm(Math.abs(gain)) + ' over ' + P.months + ' months', b: gain > 0 ? 'Scaling is still profitable at the margin.' : 'The next agent does not pay for themself in this window.' });
    (S.state && S.state.notes || []).forEach(function (n) { out.push({ sev: 'warning', t: 'Data note', b: n }); });
    return out;
  }

  // ------------------------------------------------------------------ state
  var S = { P: clone(DEFAULT_P), A: clone(DEFAULT_A), state: null, mode: 'forecast', pulse: null, scen: [], cmp: {}, hist: null, mcOn: true, optRisk: 10000000, opt: null, timer: null, loadedAt: 0, err: null, calibrated: false, tip: null, prevKpi: {} };
  var CH = {};
  var $ = function (id) { return document.getElementById(id); };
  function api(path, opts) { return (typeof root.adminFetch === 'function' ? root.adminFetch(path, opts) : Promise.reject(new Error('adminFetch missing'))); }
  function toast(m, t) { try { root.showToast(m, t || 'info'); } catch (e) { } }
  function tz() { try { return typeof root.txTz === 'function' ? root.txTz() : 60; } catch (e) { return 60; } }

  function calibrate() {
    var st = S.state, a = st && st.actual; if (!st) return;
    S.A = { svc_margin: Object.assign({}, DEFAULT_A.svc_margin, st.assumptions.svc_margin), gateway: Object.assign({}, DEFAULT_A.gateway, st.assumptions.gateway), allowance_pct: st.assumptions.allowance_pct, fee_included_pct: st.assumptions.fee_included_pct };
    if (!a || !a.tx_30d) return;
    var P = S.P;
    if (a.tx_per_active) P.F = clamp(a.tx_per_active, 0.5, 12);
    if (a.avg_ticket) P.ticket = clamp(a.avg_ticket, 300, 20000);
    if (a.retention && a.retention.r1) P.r1 = clamp(a.retention.r1, 0.05, 0.95);
    if (a.retention && a.retention.r) P.r = clamp(a.retention.r, 0.4, 0.99);
    if (a.fee_coverage != null) P.feeCover = clamp(a.fee_coverage, 0, 1);
    if (a.fee_pct_avg) P.feePct = clamp(a.fee_pct_avg, 0, 6);
    if (a.mix) { var tot = 0; SVC.forEach(function (k) { tot += a.mix[k] || 0; }); if (tot > 0.5) SVC.forEach(function (k) { P.mix[k] = (a.mix[k] || 0) / tot; }); }
    if (a.route) {
      P.walletShare = clamp(a.route.wallet || 0, 0, 1);
      var rs = 0; ['paystack', 'monnify', 'opay', 'flutterwave'].forEach(function (g) { rs += a.route[g] || 0; });
      if (a.route.other) rs += a.route.other;
      if (rs > 0) { P.route = {}; ['paystack', 'monnify', 'opay', 'flutterwave'].forEach(function (g) { P.route[g] = (a.route[g] || 0) / rs; }); if (a.route.other) P.route.other = a.route.other / rs; }
    }
    if (a.wallet_cost_rate_pct) P.walletRate = clamp(a.wallet_cost_rate_pct, 0, 6);
    if (a.organic_new_30d != null) P.organic = Math.round(a.organic_new_30d);
    if (st.agents && st.agents.tiers && st.agents.tiers.length) { P.share = st.agents.tiers[0].share_pct; P.payModel = 'commission'; P.salary = 0; }
    if (st.agents && st.agents.approved) P.agents = Math.max(P.agents, st.agents.approved);
    S.calibrated = true;
  }

  // ------------------------------------------------------------------ svg charts
  function niceMax(v) { if (v <= 0) return 1; var e = Math.pow(10, Math.floor(Math.log10(v))), f = v / e; return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * e; }
  function chart(id, o) {
    // o: {n, labels[], lines:[{v[],c,name,w,dash}], bars:{v[],pos,neg}, band:{lo[],hi[],c}, h, fmt, zero:true, tips:fn(i)->html, marks:[{i,label}], xl}
    var W = o.w || 720, H = o.h || 230, L = 52, R = 14, T = 12, B = 26, n = o.n, all = [];
    (o.lines || []).forEach(function (l) { l.v.forEach(function (x) { if (x != null) all.push(x); }); });
    if (o.bars) o.bars.v.forEach(function (x) { all.push(x); });
    if (o.band) { o.band.lo.forEach(function (x) { all.push(x); }); o.band.hi.forEach(function (x) { all.push(x); }); }
    var mn = Math.min.apply(null, all.concat([0])), mx = Math.max.apply(null, all.concat([0]));
    if (mx === mn) mx = mn + 1; var pad = (mx - mn) * 0.06; mx += pad; if (mn < 0) mn -= pad;
    var X = function (i) { return L + (n <= 1 ? 0 : i * (W - L - R) / (n - 1)); }, Y = function (v) { return T + (mx - v) * (H - T - B) / (mx - mn); };
    var s = '<svg class="sx-svg" viewBox="0 0 ' + W + ' ' + H + '" data-ch="' + id + '">';
    var ticks = 4;
    for (var t = 0; t <= ticks; t++) { var v = mn + (mx - mn) * t / ticks, y = Y(v); s += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + y + '" y2="' + y + '" class="sx-grid"/><text x="' + (L - 6) + '" y="' + (y + 3) + '" class="sx-ax" text-anchor="end">' + (o.fmt || fm)(v, true) + '</text>'; }
    if (mn < 0) s += '<line x1="' + L + '" x2="' + (W - R) + '" y1="' + Y(0) + '" y2="' + Y(0) + '" class="sx-zero"/>';
    var step = Math.max(1, Math.ceil(n / 12)); for (var i = 0; i < n; i += step) s += '<text x="' + X(i) + '" y="' + (H - 8) + '" class="sx-ax" text-anchor="middle">' + esc(o.labels[i]) + '</text>';
    if (o.bars) { var bw = Math.max(3, (W - L - R) / Math.max(1, n) * 0.6); o.bars.v.forEach(function (x, i) { var y0 = Y(0), y1 = Y(x); s += '<rect x="' + (X(i) - bw / 2) + '" y="' + Math.min(y0, y1) + '" width="' + bw + '" height="' + Math.max(1, Math.abs(y1 - y0)) + '" rx="2" fill="' + (x >= 0 ? (o.bars.pos || '#10b981') : (o.bars.neg || '#ef4444')) + '" opacity=".75"/>'; }); }
    if (o.band) { var up = o.band.hi.map(function (x, i) { return X(i) + ',' + Y(x); }).join(' '), dn = o.band.lo.map(function (x, i) { return X(i) + ',' + Y(x); }).reverse().join(' '); s += '<polygon points="' + up + ' ' + dn + '" fill="' + (o.band.c || '#6366f1') + '" opacity=".16"/>'; }
    (o.lines || []).forEach(function (l) {
      var d = '', li = 0; l.v.forEach(function (x, i) { if (x != null) { li = i; d += (d ? 'L' : 'M') + X(i).toFixed(1) + ',' + Y(x).toFixed(1); } });
      if (l.area) s += '<path d="' + d + 'L' + X(li) + ',' + Y(0) + 'L' + X(0) + ',' + Y(0) + 'Z" fill="' + l.c + '" opacity=".1"/>';
      s += '<path d="' + d + '" fill="none" stroke="' + l.c + '" stroke-width="' + (l.w || 2.4) + '" ' + (l.dash ? 'stroke-dasharray="' + l.dash + '"' : '') + ' stroke-linejoin="round" stroke-linecap="round"' + (l.dash ? '' : ' class="sx-draw"') + '/>';
    });
    (o.marks || []).forEach(function (mk) { var x = X(mk.i); s += '<line x1="' + x + '" x2="' + x + '" y1="' + T + '" y2="' + (H - B) + '" class="sx-mark-l"/><text x="' + x + '" y="' + (T + 9) + '" class="sx-mk" text-anchor="middle">' + esc(mk.label) + '</text>'; });
    s += '<line class="sx-cursor" x1="0" x2="0" y1="' + T + '" y2="' + (H - B) + '" style="display:none"/></svg>';
    CH[id] = { n: n, L: L, R: R, W: W, tip: o.tips, H: H };
    var leg = (o.lines || []).filter(function (l) { return l.name; }).map(function (l) { return '<span><i style="background:' + l.c + '"></i>' + esc(l.name) + '</span>'; }).join('') + (o.band ? '<span><i style="background:' + (o.band.c || '#6366f1') + ';opacity:.35"></i>' + esc(o.band.name || 'Range') + '</span>' : '') + (o.bars && o.bars.name ? '<span><i style="background:' + (o.bars.pos || '#10b981') + '"></i>' + esc(o.bars.name) + '</span>' : '');
    return '<div class="sx-chw" data-chw="' + id + '">' + s + '</div>' + (leg ? '<div class="sx-leg">' + leg + '</div>' : '');
  }
  function hbar(items, fmtv) {
    var mx = 0; items.forEach(function (i) { mx = Math.max(mx, Math.abs(i.lo), Math.abs(i.hi)); }); mx = mx || 1;
    return '<div class="sx-torn">' + items.map(function (i) {
      var lw = Math.abs(i.lo) / mx * 50, hw = Math.abs(i.hi) / mx * 50;
      function seg(v, w) { return v >= 0 ? '<b class="sx-up" style="left:50%;width:' + w + '%"></b>' : '<b class="sx-dn" style="right:50%;width:' + w + '%"></b>'; }
      return '<div class="sx-trow"><span class="sx-tl">' + esc(i.label) + '</span><div class="sx-tb"><u></u>' + seg(i.lo, lw) + seg(i.hi, hw) + '</div><span class="sx-tv">' + sg(i.lo) + ' / ' + sg(i.hi) + '</span></div>';
    }).join('') + '</div><div class="sx-dim" style="font-size:11px;margin-top:4px">Change in cumulative profit when each assumption is 20% lower / 20% higher.</div>';
  }
  function heatmap(id, grid, xs, ys, xf, yf, xl, yl) {
    var mx = 0; grid.forEach(function (r) { r.forEach(function (v) { mx = Math.max(mx, Math.abs(v)); }); }); mx = mx || 1;
    var h = '<div class="sx-hm"><div class="sx-hy">' + esc(yl) + '</div><table><thead><tr><th></th>' + xs.map(function (x) { return '<th>' + xf(x) + '</th>'; }).join('') + '</tr></thead><tbody>';
    grid.forEach(function (r, j) {
      h += '<tr><th>' + yf(ys[j]) + '</th>' + r.map(function (v, i) {
        var a = Math.min(1, Math.abs(v) / mx), bg = v >= 0 ? 'rgba(16,185,129,' + (0.12 + a * 0.6).toFixed(2) + ')' : 'rgba(239,68,68,' + (0.12 + a * 0.6).toFixed(2) + ')';
        return '<td style="background:' + bg + '" data-hx="' + xs[i] + '" data-hy="' + ys[j] + '" data-hid="' + id + '" title="' + fx(v) + '">' + fm(v, true) + '</td>';
      }).join('') + '</tr>';
    });
    return h + '</tbody></table><div class="sx-hx">' + esc(xl) + '</div></div>';
  }
  function gauge(ratio, label) {
    var r = clamp(ratio == null ? 0 : ratio, 0, 1.6), a = Math.PI * (1 - r / 1.6), cx = 90, cy = 88, rad = 70;
    var x = cx + rad * Math.cos(a), y = cy - rad * Math.sin(a), col = r < 0.7 ? '#ef4444' : r < 0.9 ? '#f59e0b' : '#10b981';
    return '<svg viewBox="0 0 180 104" class="sx-gauge"><path d="M20,88 A70,70 0 0 1 160,88" stroke="rgba(128,128,128,.25)" stroke-width="12" fill="none" stroke-linecap="round"/>' +
      '<path d="M20,88 A70,70 0 0 1 ' + x.toFixed(1) + ',' + y.toFixed(1) + '" stroke="' + col + '" stroke-width="12" fill="none" stroke-linecap="round" class="sx-draw"/>' +
      '<text x="90" y="80" text-anchor="middle" class="sx-gv" fill="' + col + '">' + (ratio == null ? '-' : Math.round(ratio * 100) + '%') + '</text><text x="90" y="98" text-anchor="middle" class="sx-gl">' + esc(label) + '</text></svg>';
  }

  // ------------------------------------------------------------------ view
  var CSS = '\
#tab-simulator{--sx-a:#6366f1;--sx-b:#22d3ee;--sx-ok:#10b981;--sx-bad:#ef4444;--sx-warn:#f59e0b;--sx-card:var(--bg-secondary,#fff);--sx-line:var(--border-color,#e5e7eb);--sx-tx:var(--text-primary,#111827);--sx-dim:var(--text-secondary,#6b7280)}\
#tab-simulator .sx{color:var(--sx-tx);font-size:13.5px}\
.sx-hero{position:relative;overflow:hidden;border-radius:18px;padding:20px 22px;color:#fff;background:radial-gradient(1200px 300px at 90% -40%,rgba(34,211,238,.45),transparent 60%),radial-gradient(700px 300px at 0% 120%,rgba(168,85,247,.45),transparent 60%),linear-gradient(135deg,#0f172a,#1e1b4b 60%,#312e81);box-shadow:0 10px 40px -12px rgba(79,70,229,.55);margin-bottom:14px}\
.sx-hero:after{content:"";position:absolute;inset:0;background-image:linear-gradient(rgba(255,255,255,.04) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.04) 1px,transparent 1px);background-size:26px 26px;mask-image:linear-gradient(90deg,transparent,#000 60%);pointer-events:none}\
.sx-hero h2{margin:0;font-size:21px;letter-spacing:.2px;font-weight:800}.sx-hero p{margin:4px 0 0;opacity:.8;max-width:760px;font-size:12.5px}\
.sx-live{display:inline-flex;align-items:center;gap:6px;font-size:11px;background:rgba(255,255,255,.12);padding:3px 10px;border-radius:99px;margin-left:8px;vertical-align:middle}.sx-live i{width:7px;height:7px;border-radius:50%;background:#34d399;box-shadow:0 0 0 0 rgba(52,211,153,.8);animation:sxp 1.8s infinite}\
@keyframes sxp{70%{box-shadow:0 0 0 8px rgba(52,211,153,0)}100%{box-shadow:0 0 0 0 rgba(52,211,153,0)}}\
.sx-modes{display:flex;gap:6px;flex-wrap:wrap;margin-top:14px;position:relative;z-index:1}\
.sx-mode{border:1px solid rgba(255,255,255,.2);background:rgba(255,255,255,.07);color:#fff;border-radius:99px;padding:6px 14px;font-weight:600;cursor:pointer;font-size:12.5px;transition:.2s}.sx-mode:hover{background:rgba(255,255,255,.18)}.sx-mode.on{background:#fff;color:#312e81;border-color:#fff}\
.sx-badge{background:#ef4444;color:#fff;border-radius:99px;padding:0 6px;font-size:10px;margin-left:5px}\
.sx-grid2{display:grid;grid-template-columns:330px minmax(0,1fr);gap:14px;align-items:start}@media(max-width:1000px){.sx-grid2{grid-template-columns:1fr}}\
.sx-card{background:var(--sx-card);border:1px solid var(--sx-line);border-radius:16px;padding:14px 16px;margin-bottom:14px;box-shadow:0 1px 2px rgba(0,0,0,.04)}\
.sx-card h4{margin:0 0 10px;font-size:13px;display:flex;justify-content:space-between;align-items:center;gap:8px;font-weight:700}.sx-dim{color:var(--sx-dim)}\
.sx-ctl{position:sticky;top:8px;max-height:calc(100vh - 20px);overflow:auto}\
.sx-grp{font-size:10.5px;text-transform:uppercase;letter-spacing:.8px;color:var(--sx-dim);margin:14px 0 4px;font-weight:700}\
.sx-sl{margin:7px 0}.sx-sl label{display:flex;justify-content:space-between;font-size:12px;gap:6px}.sx-sl b{font-variant-numeric:tabular-nums;color:var(--sx-a)}\
.sx-rg{position:relative;height:22px}.sx-rg input{width:100%;margin:0;position:absolute;top:2px;left:0;accent-color:var(--sx-a)}\
.sx-am{position:absolute;top:0;width:3px;height:22px;background:var(--sx-b);border-radius:2px;cursor:pointer;z-index:2;box-shadow:0 0 8px var(--sx-b)}\
.sx-am:hover:after{content:attr(data-t);position:absolute;bottom:26px;left:50%;transform:translateX(-50%);background:#0f172a;color:#fff;padding:3px 7px;border-radius:6px;white-space:nowrap;font-size:11px}\
.sx-pre{display:flex;gap:5px;flex-wrap:wrap}.sx-chip{border:1px solid var(--sx-line);background:transparent;color:var(--sx-tx);border-radius:99px;padding:4px 11px;font-size:12px;cursor:pointer}.sx-chip:hover,.sx-chip.on{border-color:var(--sx-a);color:var(--sx-a);background:rgba(99,102,241,.08)}\
.sx-btn{border:0;background:linear-gradient(135deg,#6366f1,#8b5cf6);color:#fff;border-radius:10px;padding:7px 14px;font-weight:600;cursor:pointer;font-size:12.5px}.sx-btn:hover{filter:brightness(1.1)}.sx-btn.o{background:transparent;color:var(--sx-tx);border:1px solid var(--sx-line)}.sx-btn.sm{padding:4px 10px;font-size:11.5px}.sx-btn.d{background:#ef4444}\
.sx-kpis{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:10px;margin-bottom:14px}\
.sx-k{background:var(--sx-card);border:1px solid var(--sx-line);border-radius:14px;padding:11px 13px;position:relative;overflow:hidden}.sx-k:before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--c,var(--sx-a))}\
.sx-k small{display:block;color:var(--sx-dim);font-size:11px}.sx-k strong{display:block;font-size:19px;white-space:nowrap;margin:2px 0;font-variant-numeric:tabular-nums;font-weight:800}.sx-k em{font-style:normal;font-size:11px;color:var(--sx-dim)}\
.sx-neg{color:var(--sx-bad)}.sx-pos{color:var(--sx-ok)}\
.sx-svg{width:100%;height:auto;display:block;overflow:visible}.sx-grid{stroke:var(--sx-line);stroke-width:1}.sx-zero{stroke:var(--sx-dim);stroke-width:1;stroke-dasharray:3 3}.sx-ax{fill:var(--sx-dim);font-size:10px}.sx-mk{fill:var(--sx-a);font-size:9.5px;font-weight:700}.sx-mark-l{stroke:var(--sx-a);stroke-dasharray:2 3;opacity:.6}.sx-cursor{stroke:var(--sx-dim);stroke-width:1}\
.sx-draw{stroke-dasharray:var(--l,2000);animation:sxd 1s ease-out both}@keyframes sxd{from{stroke-dashoffset:2000}to{stroke-dashoffset:0}}\
.sx-chw{position:relative}.sx-leg{display:flex;gap:14px;flex-wrap:wrap;font-size:11.5px;color:var(--sx-dim);margin-top:4px}.sx-leg i{display:inline-block;width:10px;height:10px;border-radius:3px;margin-right:5px}\
.sx-tip{position:fixed;z-index:99999;background:#0f172a;color:#e2e8f0;padding:8px 11px;border-radius:10px;font-size:12px;pointer-events:none;box-shadow:0 8px 30px rgba(0,0,0,.35);max-width:260px;display:none;line-height:1.45}.sx-tip b{color:#fff}\
.sx-ins{display:flex;flex-direction:column;gap:8px}.sx-in{border:1px solid var(--sx-line);border-left:4px solid var(--c);border-radius:12px;padding:9px 12px;display:flex;gap:10px;align-items:flex-start;justify-content:space-between}.sx-in b{display:block;font-size:13px}.sx-in span{color:var(--sx-dim);font-size:12.5px}\
.sx-in.danger{--c:#ef4444}.sx-in.warning{--c:#f59e0b}.sx-in.good{--c:#10b981}.sx-in.info{--c:#6366f1}\
.sx-torn .sx-trow{display:grid;grid-template-columns:150px 1fr 130px;gap:8px;align-items:center;margin:5px 0;font-size:12px}.sx-tb{position:relative;height:14px;background:rgba(128,128,128,.1);border-radius:7px}.sx-tb u{position:absolute;left:50%;top:-2px;bottom:-2px;width:1px;background:var(--sx-dim)}.sx-tb b{position:absolute;top:0;bottom:0;border-radius:6px}.sx-up{background:#10b981}.sx-dn{background:#ef4444}.sx-tv{color:var(--sx-dim);font-size:11px;text-align:right}\
.sx-hm{position:relative;padding-left:18px}.sx-hy{position:absolute;left:-2px;top:40%;transform:rotate(-90deg);transform-origin:left top;font-size:10.5px;color:var(--sx-dim);white-space:nowrap}.sx-hm table{border-collapse:separate;border-spacing:2px;width:100%}.sx-hm th{font-size:10.5px;color:var(--sx-dim);font-weight:600;padding:2px 4px}.sx-hm td{text-align:center;font-size:11px;padding:7px 2px;border-radius:6px;cursor:pointer;font-variant-numeric:tabular-nums}.sx-hm td:hover{outline:2px solid var(--sx-a)}.sx-hx{text-align:center;font-size:10.5px;color:var(--sx-dim);margin-top:2px}\
.sx-t{width:100%;border-collapse:collapse;font-size:12px}.sx-t th{font-size:10.5px;text-transform:uppercase;letter-spacing:.5px;color:var(--sx-dim);text-align:right;padding:6px 8px;border-bottom:1px solid var(--sx-line)}.sx-t td{text-align:right;padding:6px 8px;border-bottom:1px solid var(--sx-line);font-variant-numeric:tabular-nums}.sx-t th:first-child,.sx-t td:first-child{text-align:left}.sx-tw{overflow:auto}\
.sx-two{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:1100px){.sx-two{grid-template-columns:1fr}}\
.sx-gauge{width:100%;max-width:210px;display:block;margin:0 auto}.sx-gv{font-size:26px;font-weight:800}.sx-gl{font-size:9.5px;fill:var(--sx-dim)}\
.sx-tick{display:flex;gap:8px;flex-wrap:wrap}.sx-tk{border:1px solid var(--sx-line);border-radius:10px;padding:5px 10px;font-size:11.5px;animation:sxin .5s both}@keyframes sxin{from{opacity:0;transform:translateY(8px)}}\
.sx-sel{border:1px solid var(--sx-line);background:transparent;color:var(--sx-tx);border-radius:8px;padding:5px 8px;font-size:12.5px}.sx-in2{border:1px solid var(--sx-line);background:transparent;color:var(--sx-tx);border-radius:8px;padding:6px 9px;font-size:12.5px}\
.sx-sc{border:1px solid var(--sx-line);border-radius:14px;padding:12px;display:flex;flex-direction:column;gap:6px;background:var(--sx-card)}.sx-sc.plan{border-color:var(--sx-a);box-shadow:0 0 0 2px rgba(99,102,241,.18)}\
.sx-scg{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}\
.sx-drift{display:grid;grid-template-columns:150px 1fr 110px;gap:8px;align-items:center;margin:7px 0;font-size:12px}.sx-dbar{height:8px;border-radius:4px;background:rgba(128,128,128,.15);position:relative}.sx-dbar i{position:absolute;top:-3px;width:3px;height:14px;border-radius:2px}\
.sx-skel{height:120px;border-radius:14px;background:linear-gradient(90deg,rgba(128,128,128,.1),rgba(128,128,128,.2),rgba(128,128,128,.1));background-size:200% 100%;animation:sxs 1.3s infinite}@keyframes sxs{to{background-position:-200% 0}}\
';

  function slider(g) {
    var P = S.P, v = getK(P, g.k), ac = g.act ? g.act(S) : null, h = '<div class="sx-sl"><label><span>' + esc(g.l) + '</span><b data-val="' + g.k + '">' + g.f(v) + '</b></label><div class="sx-rg"><input type="range" data-k="' + g.k + '" min="' + g.min + '" max="' + g.max + '" step="' + g.step + '" value="' + v + '">';
    if (ac != null && isFinite(ac) && ac >= g.min && ac <= g.max) h += '<span class="sx-am" data-use="' + g.k + '" data-v="' + ac + '" data-t="Your actual: ' + esc(String(g.f(ac)).replace(/&/g, '')) + ' (click to use)" style="left:calc(' + ((ac - g.min) / (g.max - g.min) * 100).toFixed(1) + '% * .96 + 2%)"></span>';
    return h + '</div></div>';
  }
  function controls() {
    var h = '<div class="sx-card sx-ctl"><h4>Scenario <span class="sx-dim" style="font-weight:400">cyan marks = your real numbers</span></h4><div class="sx-pre">';
    Object.keys(PRESETS).forEach(function (k) { h += '<button class="sx-chip" data-preset="' + k + '">' + PRESETS[k].label + '</button>'; });
    h += '<button class="sx-chip' + (S.calibrated ? ' on' : '') + '" data-preset="calibrated">Calibrated to my data</button></div>';
    h += '<div style="margin-top:10px"><label class="sx-dim" style="font-size:12px">Agent pay model </label> <select class="sx-sel" data-sel="payModel"><option value="salary"' + (S.P.payModel === 'salary' ? ' selected' : '') + '>Salary only</option><option value="commission"' + (S.P.payModel === 'commission' ? ' selected' : '') + '>Salary + commission on margin</option></select></div>';
    GROUPS.forEach(function (g) { h += '<div class="sx-grp">' + g[0] + '</div>'; g[1].forEach(function (s) { h += slider(s); }); });
    return h + '</div>';
  }
  function kpi(id, label, val, sub, col, raw) { return '<div class="sx-k" style="--c:' + col + '"><small>' + label + '</small><strong data-kpi="' + id + '" data-raw="' + (raw == null ? '' : raw) + '">' + val + '</strong><em>' + sub + '</em></div>'; }

  function forecastView() {
    var P = S.P, R = run(P, S.A), T = tornado(P, S.A), mc = S.mcOn ? monteCarlo(P, S.A, 300, 7) : null, M = R.rows.length, lab = R.rows.map(function (r) { return 'M' + r.m; });
    S._R = R; S._mc = mc;
    var h = '<div class="sx-kpis">' +
      kpi('cum', 'Profit after ' + P.months + ' months', fx(R.cum), mc ? 'likely range ' + fm(mc.finP10) + ' to ' + fm(mc.finP90) : 'after the up-front cost', R.cum >= 0 ? '#10b981' : '#ef4444', R.cum) +
      kpi('be', 'Pays back in', R.beC ? 'Month ' + R.beC : 'Not within ' + P.months, 'monthly profit positive: ' + (R.be ? 'month ' + R.be : 'never') + (mc ? ' | ' + Math.round(mc.probBE * 100) + '% chance of payback' : ''), '#6366f1', R.beC || 0) +
      kpi('risk', 'Most cash at risk', fx(R.risk), mc ? '90% of runs stay under ' + fm(mc.riskP90) : 'deepest point of cumulative cash', '#f59e0b', R.risk) +
      kpi('act', 'Active customers (end)', Math.round(R.active).toLocaleString('en-US'), Math.round(R.reg).toLocaleString('en-US') + ' signed up in total', '#22d3ee', R.active) +
      kpi('con', 'Platform contribution', fx(R.con), 'what Net365 keeps before agents and overhead', '#8b5cf6', R.con) +
      kpi('thru', 'Money passing through', fx(R.thru), 'not revenue. ' + pc(R.con / (R.thru || 1), 2) + ' is kept', '#64748b', R.thru) +
      kpi('ltv', 'Customer lifetime value', fx(R.ltv), R.cac ? 'cost to win one: ' + fx(R.cac) + (R.ltvcac ? ' | ' + R.ltvcac.toFixed(1) + 'x' : '') : '2 years, net of commission', '#10b981', R.ltv) +
      kpi('u', 'Earned per purchase', fx(R.u.cpt), 'fee ' + fx(R.u.fee) + ' + margin ' + fx(R.u.sup) + ' - costs ' + fx(R.u.gw + R.u.msg), R.u.cpt >= 0 ? '#10b981' : '#ef4444', R.u.cpt) + '</div>';
    h += '<div class="sx-card"><h4>Cumulative profit ' + (mc ? '<span class="sx-dim" style="font-weight:400">shaded = 80% of 300 random runs</span>' : '') + ' <label class="sx-dim" style="font-weight:400;font-size:12px"><input type="checkbox" data-mc ' + (S.mcOn ? 'checked' : '') + '> show uncertainty</label></h4>' +
      chart('cum', {
        n: M, labels: lab, h: 250,
        lines: [{ v: R.rows.map(function (r) { return r.cum; }), c: '#6366f1', name: 'Cumulative profit', area: true }].concat(mc ? [{ v: mc.p50, c: '#22d3ee', name: 'Median of random runs', w: 1.6, dash: '4 4' }] : []),
        band: mc ? { lo: mc.p10, hi: mc.p90, c: '#6366f1', name: 'Likely range' } : null,
        marks: R.beC ? [{ i: R.beC - 1, label: 'payback' }] : [],
        tips: function (i) { var r = R.rows[i]; return '<b>Month ' + r.m + '</b><br>Cumulative ' + fx(r.cum) + (mc ? '<br>Range ' + fm(mc.p10[i]) + ' to ' + fm(mc.p90[i]) : '') + '<br>Active customers ' + Math.round(r.active).toLocaleString('en-US') + '<br>Month profit ' + fx(r.profit); }
      }) + '</div>';
    h += '<div class="sx-two"><div class="sx-card"><h4>Monthly profit and contribution</h4>' + chart('mon', {
      n: M, labels: lab, w: 480, h: 210, bars: { v: R.rows.map(function (r) { return r.profit; }), name: 'Profit after agents and overhead' }, lines: [{ v: R.rows.map(function (r) { return r.con; }), c: '#8b5cf6', name: 'Platform contribution', w: 2 }, { v: R.rows.map(function (r) { return r.pay + r.fixed; }), c: '#f59e0b', name: 'Agent pay + overhead', w: 2, dash: '5 4' }],
      tips: function (i) { var r = R.rows[i]; return '<b>Month ' + r.m + '</b><br>Contribution ' + fx(r.con) + '<br>Agent pay ' + fx(r.pay) + '<br>Overhead ' + fx(r.fixed) + '<br><b>Profit ' + fx(r.profit) + '</b>'; } }) + '</div>' +
      '<div class="sx-card"><h4>Customers: signed up vs actually buying</h4>' + chart('cust', {
        n: M, labels: lab, w: 480, h: 210, lines: [{ v: R.rows.map(function (r) { return r.reg; }), c: '#94a3b8', name: 'Signed up (cumulative)', w: 1.8, dash: '5 4' }, { v: R.rows.map(function (r) { return r.active; }), c: '#22d3ee', name: 'Buying this month', area: true }],
        tips: function (i) { var r = R.rows[i]; return '<b>Month ' + r.m + '</b><br>Signed up ' + Math.round(r.reg).toLocaleString('en-US') + '<br>Buying ' + Math.round(r.active).toLocaleString('en-US') + '<br>New buyers ' + Math.round(r.newA + r.newO).toLocaleString('en-US') + '<br>Purchases ' + Math.round(r.tx).toLocaleString('en-US'); } }) + '</div></div>';
    var ins = insights(S, R, T);
    h += '<div class="sx-card"><h4>What the numbers are telling you</h4><div class="sx-ins">' + ins.map(function (i, ix) {
      return '<div class="sx-in ' + i.sev + '"><div><b>' + esc(i.t) + '</b><span>' + esc(i.b) + '</span></div>' + (i.ap ? '<button class="sx-btn sm o" data-apply="' + ix + '">' + esc(i.apl || 'Apply') + '</button>' : '') + '</div>';
    }).join('') + '</div></div>'; S._ins = ins;
    h += '<div class="sx-two"><div class="sx-card"><h4>What matters most</h4>' + hbar(T) + '</div>';
    var fs = [1, 2, 3, 4, 5, 6, 8], ts = [1000, 1500, 2500, 4000, 6000, 10000];
    h += '<div class="sx-card"><h4>Purchases per customer vs purchase size <span class="sx-dim" style="font-weight:400">cumulative profit, click to apply</span></h4>' + heatmap('ft', heat(P, S.A, 'ticket', ts, 'F', fs), ts, fs, function (x) { return fm(x, true); }, function (y) { return y + 'x'; }, 'Average purchase (' + NAIRA + ')', 'Purchases / month') + '</div></div>';
    var ags = [1, 3, 5, 10, 20, 50, 100], nps = [200, 350, 500, 700, 900];
    h += '<div class="sx-card"><h4>Number of agents vs sign-ups per agent <span class="sx-dim" style="font-weight:400">cumulative profit, click to apply</span></h4>' + heatmap('an', heat(P, S.A, 'agents', ags, 'newpa', nps), ags, nps, function (x) { return x; }, function (y) { return y; }, 'Field agents', 'Sign-ups / agent') + '</div>';
    h += '<div class="sx-card"><h4>Month by month <button class="sx-btn sm o" data-csv>Download CSV</button></h4><div class="sx-tw"><table class="sx-t"><thead><tr><th>Month</th><th>New buyers</th><th>Active</th><th>Purchases</th><th>Money through</th><th>Contribution</th><th>Agent pay</th><th>Overhead</th><th>Profit</th><th>Cumulative</th></tr></thead><tbody>' +
      R.rows.map(function (r) { return '<tr><td>' + r.m + '</td><td>' + Math.round(r.newA + r.newO).toLocaleString('en-US') + '</td><td>' + Math.round(r.active).toLocaleString('en-US') + '</td><td>' + Math.round(r.tx).toLocaleString('en-US') + '</td><td>' + fx(r.thru) + '</td><td>' + fx(r.con) + '</td><td>' + fx(r.pay) + '</td><td>' + fx(r.fixed) + '</td><td class="' + (r.profit < 0 ? 'sx-neg' : 'sx-pos') + '">' + fx(r.profit) + '</td><td class="' + (r.cum < 0 ? 'sx-neg' : 'sx-pos') + '">' + fx(r.cum) + '</td></tr>'; }).join('') + '</tbody></table></div></div>';
    return '<div class="sx-grid2"><div>' + controls() + '</div><div>' + h + '</div></div>';
  }

  function pulseView() {
    var p = S.pulse; if (!p) return '<div class="sx-skel"></div>';
    if (p.empty) return '<div class="sx-card">No sales yet. Pulse starts working once orders come in.</div>';
    var t = p.today, m = p.month, h = '';
    if (p.alerts && p.alerts.length) h += '<div class="sx-card"><h4>Needs your attention</h4><div class="sx-ins">' + p.alerts.map(function (a) { return '<div class="sx-in ' + a.sev + '"><div><b>' + esc(a.text) + '</b><span>' + esc(a.next || '') + '</span></div></div>'; }).join('') + '</div></div>';
    h += '<div class="sx-kpis">' + kpi('pc', 'Earned today so far', fx(t.contribution), t.tx + ' purchases, ' + fx(t.throughput) + ' through', '#8b5cf6', t.contribution) + kpi('pe', 'Expected by end of today', fx(t.projected_end_of_day), 'a normal day: ' + fx(t.typical_day_total), '#22d3ee', t.projected_end_of_day) +
      kpi('pm', 'This month so far', fx(m.mtd), 'day ' + m.days_elapsed + ' of ' + m.days_in_month, '#6366f1', m.mtd) + kpi('pf', 'Month-end forecast', fx(m.projected_end), m.low != null ? 'likely ' + fm(m.low) + ' to ' + fm(m.high) + ' | confidence ' + m.confidence : 'building history', '#10b981', m.projected_end) +
      kpi('ps', 'Success rate today', t.success_rate == null ? '-' : t.success_rate + '%', t.buyers_last_hour + ' customers bought in the last hour', t.success_rate != null && t.success_rate < 85 ? '#ef4444' : '#10b981') + kpi('pn', 'New buyers today', t.new_buyers, 'first purchase ever', '#f59e0b', t.new_buyers) + '</div>';
    var hrs = []; for (var i = 0; i < 24; i++) hrs.push(i + 'h');
    h += '<div class="sx-two"><div class="sx-card"><h4>Pace against a normal day</h4><div style="display:grid;grid-template-columns:200px 1fr;gap:12px;align-items:center"><div>' + gauge(t.pace_ratio, 'of normal pace') + '</div><div>' + chart('hr', {
      n: 24, labels: hrs, w: 480, h: 190, bars: { v: t.hourly, pos: '#6366f1', neg: '#ef4444', name: 'Today' }, lines: [{ v: t.typical_hourly, c: '#22d3ee', name: 'Typical (same weekday, last ' + t.baseline_days + ')', w: 2, dash: '4 3' }],
      tips: function (i) { return '<b>' + i + ':00</b><br>Today ' + fx(t.hourly[i]) + '<br>Typical ' + fx(t.typical_hourly[i]); }, marks: [{ i: t.hour, label: 'now' }] }) + '</div></div></div>';
    var ser = p.series.map(function (x) { return x.c; }), fc = p.forecast.map(function (x) { return x.c; });
    h += '<div class="sx-card"><h4>Daily contribution, last 30 days and next 14</h4>' + chart('dly', {
      w: 480, n: ser.length + fc.length, labels: p.series.map(function (x) { return x.d.slice(5); }).concat(p.forecast.map(function (x) { return x.d.slice(5); })), h: 200,
      lines: [{ v: ser.concat(fc.map(function () { return null; })), c: '#6366f1', name: 'Actual', area: true }, { v: ser.map(function (x, i) { return i === ser.length - 1 ? x : null; }).concat(fc), c: '#22d3ee', name: 'Forecast', dash: '5 4', w: 2 }],
      tips: function (i) { var a = i < ser.length ? p.series[i] : p.forecast[i - ser.length]; return '<b>' + a.d + '</b><br>' + (i < ser.length ? 'Earned ' : 'Forecast ') + fx(a.c); } }) + '</div></div>';
    h += '<div class="sx-card"><h4>Latest purchases <span class="sx-dim" style="font-weight:400">refreshes every minute</span></h4><div class="sx-tick">' + (p.ticker || []).map(function (x, i) { return '<div class="sx-tk" style="animation-delay:' + i * 40 + 'ms"><b>' + esc(x.svc) + '</b> ' + fx(x.amt) + ' <span class="' + (x.con >= 0 ? 'sx-pos' : 'sx-neg') + '">' + (x.con >= 0 ? '+' : '') + fx(x.con) + '</span> <span class="sx-dim">' + esc(x.gw) + ' | ' + (x.min_ago < 1 ? 'now' : x.min_ago + 'm') + '</span></div>'; }).join('') + '</div></div>';
    return h;
  }

  function planView() {
    var p = S.pulse, a = S.state && S.state.actual, h = '';
    if (p && p.plan) {
      var pl = p.plan, am = pl.actual_months || [], tg = pl.all_targets || [], n = Math.min(tg.length, 12), lab = [], tc = [], ac = [], cumT = 0, cumA = 0;
      for (var i = 0; i < n; i++) { cumT += tg[i].contribution; lab.push('M' + (i + 1)); tc.push(cumT); if (i < am.length) { cumA += am[i].contribution; ac.push(cumA); } else ac.push(null); }
      h += '<div class="sx-kpis">' + kpi('x1', 'Plan', esc(pl.name), 'month ' + pl.month_index + ' of the plan (from ' + pl.start + ')', '#6366f1') + kpi('x2', 'This month target', fx(pl.target_month), 'by today: ' + fx(pl.expected_by_now), '#8b5cf6', pl.target_month) +
        kpi('x3', 'This month so far', fx(pl.actual), pl.ratio != null ? Math.round(pl.ratio * 100) + '% of plan pace' : '', pl.ratio >= 0.9 ? '#10b981' : '#ef4444', pl.actual) + kpi('x4', 'On track to finish at', pl.projected_vs_target != null ? Math.round(pl.projected_vs_target * 100) + '%' : '-', 'of this month\'s target', '#22d3ee') + '</div>';
      h += '<div class="sx-card"><h4>Platform contribution, plan vs actual (cumulative)</h4>' + chart('pva', { n: n, labels: lab, h: 230, lines: [{ v: tc, c: '#6366f1', name: 'Plan', dash: '5 4' }, { v: ac, c: '#10b981', name: 'Actual', area: true }], tips: function (i) { return '<b>Month ' + (i + 1) + '</b><br>Plan ' + fx(tc[i]) + '<br>Actual ' + (ac[i] == null ? 'not yet' : fx(ac[i])); } }) + '</div>';
    } else h += '<div class="sx-card"><h4>No plan set yet</h4><div class="sx-dim">Build a scenario in Forecast, save it, then press "Set as plan" in Scenarios. Pulse and this page will then compare reality with it every day and warn you when you slip.</div></div>';
    if (a && a.tx_30d) {
      var rows = [['Purchases per active customer', S.P.F, a.tx_per_active, function (v) { return v.toFixed(2); }], ['Average purchase', S.P.ticket, a.avg_ticket, fx], ['Month-1 retention', S.P.r1, a.retention && a.retention.r1, pc], ['Ongoing retention', S.P.r, a.retention && a.retention.r, pc], ['Earned per purchase', run(S.P, S.A).u.cpt, a.contribution_per_tx, fx]];
      h += '<div class="sx-card"><h4>Reality check <span class="sx-dim" style="font-weight:400">your assumptions vs the last 30 days</span></h4>' + rows.map(function (r) {
        if (r[2] == null) return ''; var d = r[2] ? (r[1] - r[2]) / Math.abs(r[2]) : 0, col = Math.abs(d) < 0.15 ? '#10b981' : Math.abs(d) < 0.3 ? '#f59e0b' : '#ef4444', pos = clamp(50 + d * 100, 3, 97);
        return '<div class="sx-drift"><span>' + r[0] + '</span><div class="sx-dbar"><i style="left:50%;background:var(--sx-dim)"></i><i style="left:' + pos + '%;background:' + col + '"></i></div><span style="text-align:right">assumed ' + r[3](r[1]) + '<br><span class="sx-dim">actual ' + r[3](r[2]) + '</span></span></div>';
      }).join('') + '<div style="margin-top:8px"><button class="sx-btn sm" data-preset="calibrated">Use my real numbers</button></div></div>';
      if (a.retention && a.retention.curve && a.retention.curve.length) h += '<div class="sx-card"><h4>Do customers come back? <span class="sx-dim" style="font-weight:400">share of each first-purchase group still buying k months later</span></h4>' + chart('ret', { n: a.retention.curve.length, labels: a.retention.curve.map(function (x, i) { return i + 'mo'; }), h: 170, fmt: function (v) { return Math.round(v * 100) + '%'; }, lines: [{ v: a.retention.curve, c: '#22d3ee', name: 'Actual', area: true }, { v: a.retention.curve.map(function (x, i) { return pRet(S.P, i); }), c: '#6366f1', name: 'Assumed', dash: '5 4', w: 2 }], tips: function (i) { return '<b>' + i + ' months later</b><br>Actual ' + (a.retention.curve[i] == null ? 'n/a' : pc(a.retention.curve[i], 1)) + '<br>Assumed ' + pc(pRet(S.P, i), 1); } }) + '</div>';
      if (a.monthly && a.monthly.length) h += '<div class="sx-card"><h4>History by month <span class="sx-dim" style="font-weight:400">from daily snapshots</span> <button class="sx-btn sm o" data-snap>Rebuild now</button></h4><div class="sx-tw"><table class="sx-t"><thead><tr><th>Month</th><th>Contribution</th><th>Money through</th><th>Purchases</th><th>New buyers</th><th>Sign-ups</th></tr></thead><tbody>' + a.monthly.map(function (m) { return '<tr><td>' + m.month + '</td><td>' + fx(m.contribution) + '</td><td>' + fx(m.throughput) + '</td><td>' + (m.tx || 0).toLocaleString('en-US') + '</td><td>' + (m.new_buyers || 0) + '</td><td>' + (m.new_users || 0) + '</td></tr>'; }).join('') + '</tbody></table></div></div>';
    }
    return h;
  }

  function scenView() {
    var h = '<div class="sx-card"><h4>Save this scenario</h4><div style="display:flex;gap:8px;flex-wrap:wrap"><input class="sx-in2" id="sxName" placeholder="e.g. Lagos launch, 10 agents" maxlength="60" style="flex:1;min-width:220px"><button class="sx-btn" data-save>Save</button><button class="sx-btn o" data-snap>Rebuild history now</button></div></div>';
    var list = S.scen;
    if (!list.length) return h + '<div class="sx-card sx-dim">No saved scenarios yet. Adjust the sliders in Forecast, then save the version you want to remember, compare or track.</div>';
    var sel = list.filter(function (x) { return S.cmp[x.id]; });
    if (sel.length) {
      var cols = ['#6366f1', '#10b981', '#f59e0b', '#ef4444', '#22d3ee', '#a78bfa'], N = 0, ls = sel.map(function (x, i) { var R = run(Object.assign(clone(DEFAULT_P), x.params), S.A); N = Math.max(N, R.rows.length); return { v: R.rows.map(function (r) { return r.cum; }), c: cols[i % 6], name: x.name }; });
      h += '<div class="sx-card"><h4>Comparison: cumulative profit</h4>' + chart('cmp', { n: N, labels: ls[0].v.map(function (x, i) { return 'M' + (i + 1); }), h: 240, lines: ls, tips: function (i) { return '<b>Month ' + (i + 1) + '</b>' + ls.map(function (l) { return '<br><span style="color:' + l.c + '">&#9679;</span> ' + esc(l.name) + ': ' + (l.v[i] == null ? '-' : fx(l.v[i])); }).join(''); } }) + '</div>';
    }
    h += '<div class="sx-scg">' + list.map(function (x) {
      var R = run(Object.assign(clone(DEFAULT_P), x.params), S.A);
      return '<div class="sx-sc' + (x.is_plan ? ' plan' : '') + '"><div style="display:flex;justify-content:space-between;gap:6px"><b>' + esc(x.name) + '</b>' + (x.is_plan ? '<span class="sx-badge" style="background:#6366f1">PLAN</span>' : '') + '</div><div class="sx-dim" style="font-size:11.5px">' + x.params.agents + ' agents | ' + Number(x.params.F).toFixed(1) + ' purchases | ' + fx(x.params.ticket) + ' | saved ' + esc(String(x.created_at || '').slice(0, 10)) + '</div>' +
        '<div style="font-size:12.5px">Profit <b class="' + (R.cum < 0 ? 'sx-neg' : 'sx-pos') + '">' + fx(R.cum) + '</b> | payback ' + (R.beC ? 'month ' + R.beC : 'never') + ' | risk ' + fm(R.risk) + '</div>' +
        '<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:4px"><button class="sx-btn sm" data-load="' + x.id + '">Open</button><label class="sx-chip" style="cursor:pointer"><input type="checkbox" data-cmp="' + x.id + '" ' + (S.cmp[x.id] ? 'checked' : '') + '> compare</label><button class="sx-btn sm o" data-plan="' + x.id + '">' + (x.is_plan ? 'Restart plan here' : 'Set as plan') + '</button><button class="sx-btn sm d" data-del="' + x.id + '">Delete</button></div></div>';
    }).join('') + '</div>';
    return h;
  }

  function optView() {
    var h = '<div class="sx-card"><h4>Best size of the sales team</h4><div class="sx-dim" style="margin-bottom:8px">Finds the number of agents and the pay model that makes the most profit without putting more than your limit of cash at risk. Uses the other settings from Forecast.</div><div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap"><label>Most cash I can put at risk (' + NAIRA + ')</label><input class="sx-in2" id="sxRisk" type="number" step="500000" value="' + S.optRisk + '" style="width:150px"><button class="sx-btn" data-opt>Find the best plan</button></div></div>';
    if (S.opt) {
      var o = S.opt;
      h += o.top.length ? '<div class="sx-card"><h4>Top picks (' + o.feasible + ' of ' + o.all.length + ' options fit your limit)</h4><div class="sx-tw"><table class="sx-t"><thead><tr><th>Agents</th><th>Pay model</th><th>Profit</th><th>Cash at risk</th><th>Payback</th><th>Chance profit &gt; 0</th><th></th></tr></thead><tbody>' + o.top.map(function (t, i) { return '<tr><td><b>' + t.agents + '</b></td><td>' + (t.payModel === 'commission' ? 'Stipend + commission' : 'Salary') + '</td><td class="' + (t.cum < 0 ? 'sx-neg' : 'sx-pos') + '">' + fx(t.cum) + '</td><td>' + fx(t.risk) + '</td><td>' + (t.be ? 'month ' + t.be : 'never') + '</td><td>' + Math.round(t.mc.probPositive * 100) + '%</td><td><button class="sx-btn sm" data-optapply="' + i + '">Use</button></td></tr>'; }).join('') + '</tbody></table></div></div>' : '<div class="sx-card sx-neg">Nothing fits that limit with the current assumptions. Raise the limit or improve retention or purchases per customer first.</div>';
      var pts = o.all.filter(function (x) { return x.payModel === S.P.payModel; });
      h += '<div class="sx-card"><h4>Profit by team size (' + (S.P.payModel === 'commission' ? 'stipend + commission' : 'salary') + ')</h4>' + chart('opt', { n: pts.length, labels: pts.map(function (x) { return x.agents; }), h: 210, bars: { v: pts.map(function (x) { return x.cum; }), name: 'Profit' }, lines: [{ v: pts.map(function (x) { return -x.risk; }), c: '#f59e0b', name: 'Cash at risk (negative)', w: 2, dash: '4 3' }], tips: function (i) { var x = pts[i]; return '<b>' + x.agents + ' agents</b><br>Profit ' + fx(x.cum) + '<br>Cash at risk ' + fx(x.risk); } }) + '</div>';
    }
    return h;
  }

  function render() {
    var root_ = $('tab-simulator'); if (!root_) return;
    var open = (S.state && S.state.actual && S.state.actual.tx_30d) ? 'live data' : 'defaults';
    var nal = S.pulse && S.pulse.alerts ? S.pulse.alerts.filter(function (a) { return a.sev !== 'good'; }).length : 0;
    var modes = [['forecast', 'Forecast'], ['pulse', 'Live Pulse'], ['plan', 'Plan vs Actual'], ['scen', 'Scenarios'], ['opt', 'Optimizer']];
    var scroll = root.scrollY;
    var body = S.err ? '<div class="sx-card sx-neg">' + esc(S.err) + '</div>' : S.mode === 'forecast' ? forecastView() : S.mode === 'pulse' ? pulseView() : S.mode === 'plan' ? planView() : S.mode === 'scen' ? scenView() : optView();
    var keep = null; var ct = root_.querySelector('.sx-ctl'); if (ct) keep = ct.scrollTop;
    root_.innerHTML = '<style>' + CSS + '</style><div class="sx"><div class="sx-hero"><h2>Simulator <span class="sx-live"><i></i>' + open + '</span></h2><p>Try a plan before you spend on it, then watch real sales against it every day. Everything here is built on what a purchase really earns after fees, supplier margin and payment costs, not on the money that passes through.</p>' +
      '<div class="sx-modes">' + modes.map(function (m) { return '<button class="sx-mode' + (S.mode === m[0] ? ' on' : '') + '" data-mode="' + m[0] + '">' + m[1] + (m[0] === 'pulse' && nal ? '<span class="sx-badge">' + nal + '</span>' : '') + '</button>'; }).join('') + '<button class="sx-mode" data-refresh style="margin-left:auto">Refresh data</button></div></div>' + body + '<div class="sx-tip" id="sxTip"></div></div>';
    ct = root_.querySelector('.sx-ctl'); if (ct && keep != null) ct.scrollTop = keep;
    animate();
  }
  function animate() {
    var els = document.querySelectorAll('#tab-simulator [data-kpi]');
    Array.prototype.forEach.call(els, function (el) {
      var id = el.getAttribute('data-kpi'), to = parseFloat(el.getAttribute('data-raw')), from = S.prevKpi[id], txt = el.textContent;
      if (!isFinite(to)) return; S.prevKpi[id] = to; if (from == null || !isFinite(from) || from === to) return;
      var t0 = null, isF = /^-?\u20A6/.test(txt) && txt.indexOf('Month') < 0;
      if (!isF) return;
      (function step(ts) { if (!t0) t0 = ts; var k = Math.min(1, (ts - t0) / 450), e = 1 - Math.pow(1 - k, 3); el.textContent = fx(from + (to - from) * e); if (k < 1) requestAnimationFrame(step); else el.textContent = txt; })(performance.now());
    });
  }

  // ------------------------------------------------------------------ actions
  var rt = null;
  function recalc() { clearTimeout(rt); rt = setTimeout(render, 60); }
  function setPreset(k) {
    if (k === 'calibrated') { S.P = clone(DEFAULT_P); calibrate(); S.calibrated = true; }
    else { Object.keys(PRESETS[k].set).forEach(function (x) { S.P[x] = PRESETS[k].set[x]; }); S.calibrated = false; }
    render();
  }
  function csv() {
    var R = run(S.P, S.A), head = ['Month', 'New buyers', 'Active customers', 'Purchases', 'Money through', 'Contribution', 'Agent pay', 'Overhead', 'Profit', 'Cumulative'];
    var rows = R.rows.map(function (r) { return [r.m, Math.round(r.newA + r.newO), Math.round(r.active), Math.round(r.tx), Math.round(r.thru), Math.round(r.con), Math.round(r.pay), Math.round(r.fixed), Math.round(r.profit), Math.round(r.cum)]; });
    if (typeof root.downloadCSV === 'function') root.downloadCSV('net365_simulation.csv', head, rows);
  }
  function loadAll(force) {
    S.err = null;
    var p1 = api('/api/admin/sim/state?tz=' + tz() + (force ? '&fresh=1' : '')).then(function (d) { if (!d.success) throw new Error(d.error || 'Could not load calibration'); S.state = d; if (!S.calibrated || force) { if (!S.loadedAt) { S.P = clone(DEFAULT_P); calibrate(); } else { S.A = S.A; calibrate2(); } } });
    var p2 = api('/api/admin/sim/scenarios').then(function (d) { if (d.success) S.scen = d.items; });
    var p3 = loadPulse();
    return Promise.all([p1, p2, p3]).then(function () { S.loadedAt = Date.now(); render(); }).catch(function (e) { S.err = 'Could not load simulator data: ' + e.message; render(); });
  }
  function calibrate2() { var keep = clone(S.P); calibrate(); /* keep user's planning inputs, refresh only measured assumptions on explicit refresh */ ['agents', 'newpa', 'act', 'ramp', 'salary', 'transport', 'incentive', 'bonus', 'fixed', 'invest', 'months', 'share', 'payModel', 'msg'].forEach(function (k) { S.P[k] = keep[k]; }); }
  function loadPulse() { return api('/api/admin/sim/pulse?tz=' + tz()).then(function (d) { if (d.success) S.pulse = d; }).catch(function () { }); }
  function poll() {
    clearInterval(S.timer);
    S.timer = setInterval(function () { var p = $('tab-simulator'); if (!p || !p.classList.contains('active') || document.hidden) return; if (S.mode === 'pulse' || S.mode === 'plan') loadPulse().then(render); }, 60000);
  }
  function post(path, body, m) { return api(path, { method: m || 'POST', body: JSON.stringify(body || {}), headers: { 'Content-Type': 'application/json' } }); }

  function onClick(e) {
    var t = e.target.closest('[data-mode],[data-preset],[data-use],[data-apply],[data-csv],[data-save],[data-load],[data-plan],[data-del],[data-opt],[data-optapply],[data-snap],[data-refresh],[data-hid]'); if (!t) return;
    var d = t.dataset;
    if (d.mode) { S.mode = d.mode; if (d.mode === 'pulse' || d.mode === 'plan') loadPulse().then(render); render(); }
    else if (d.preset) setPreset(d.preset);
    else if (d.use) { var g = null; GROUPS.forEach(function (x) { x[1].forEach(function (s) { if (s.k === d.use) g = s; }); }); setK(S.P, d.use, num(d.v)); render(); }
    else if (d.apply !== undefined) { var ins = S._ins[+d.apply]; if (ins && ins.ap) { Object.keys(ins.ap).forEach(function (k) { S.P[k] = ins.ap[k]; }); render(); } }
    else if (d.hid) { var x = num(d.hx), y = num(d.hy); if (d.hid === 'ft') { S.P.ticket = x; S.P.F = y; } else { S.P.agents = x; S.P.newpa = y; } render(); }
    else if (t.hasAttribute('data-csv')) csv();
    else if (t.hasAttribute('data-save')) {
      var nm = ($('sxName') || {}).value; if (!nm || !nm.trim()) { toast('Give the scenario a name first', 'error'); return; }
      var R = run(S.P, S.A);
      post('/api/admin/sim/scenarios', { name: nm.trim(), params: S.P, headline: { cum: R.cum, beC: R.beC, risk: R.risk }, targets: targets(S.P, S.A) }).then(function (r) { if (!r.success) throw new Error(r.error); toast('Saved', 'success'); return api('/api/admin/sim/scenarios'); }).then(function (r) { S.scen = r.items; render(); }).catch(function (er) { toast(er.message || 'Could not save', 'error'); });
    }
    else if (d.load) { var sc = S.scen.filter(function (z) { return String(z.id) === d.load; })[0]; if (sc) { S.P = Object.assign(clone(DEFAULT_P), sc.params); S.calibrated = false; S.mode = 'forecast'; render(); toast('Opened "' + sc.name + '"', 'success'); } }
    else if (d.plan) post('/api/admin/sim/scenarios/' + d.plan + '/plan', {}).then(function (r) { if (!r.success) throw new Error(r.error); toast('This is now your plan. Pulse tracks it daily from ' + r.start, 'success'); return Promise.all([api('/api/admin/sim/scenarios'), loadPulse()]); }).then(function (r) { S.scen = r[0].items; render(); }).catch(function (er) { toast(er.message || 'Failed', 'error'); });
    else if (d.del) { if (!confirm('Delete this scenario?')) return; post('/api/admin/sim/scenarios/' + d.del, {}, 'DELETE').then(function () { S.scen = S.scen.filter(function (z) { return String(z.id) !== d.del; }); render(); }); }
    else if (t.hasAttribute('data-opt')) { S.optRisk = num(($('sxRisk') || {}).value, 10000000); t.textContent = 'Working...'; setTimeout(function () { S.opt = optimize(S.P, S.A, S.optRisk); render(); }, 30); }
    else if (d.optapply !== undefined) { var o = S.opt.top[+d.optapply]; if (o) { S.P.agents = o.agents; S.P.payModel = o.payModel; S.P.salary = o.P.salary; S.mode = 'forecast'; render(); } }
    else if (t.hasAttribute('data-snap')) { toast('Rebuilding history...', 'info'); post('/api/admin/sim/snapshot', { days: 180 }).then(function (r) { toast(r.success ? 'History rebuilt (' + (r.days || 0) + ' days)' : (r.error || 'Failed'), r.success ? 'success' : 'error'); return loadAll(true); }); }
    else if (t.hasAttribute('data-refresh')) { loadAll(true); }
  }
  function onInput(e) {
    var t = e.target;
    if (t.matches && t.matches('input[type=range][data-k]')) {
      var g = null; GROUPS.forEach(function (x) { x[1].forEach(function (s) { if (s.k === t.getAttribute('data-k')) g = s; }); });
      var v = parseFloat(t.value); setK(S.P, g.k, v); var lb = document.querySelector('#tab-simulator [data-val="' + g.k + '"]'); if (lb) lb.textContent = g.f(v); S.calibrated = false;
      if (e.type === 'change' || true) { clearTimeout(rt); rt = setTimeout(function () { var a = document.activeElement, key = a && a.getAttribute && a.getAttribute('data-k'); render(); if (key) { var n = document.querySelector('#tab-simulator input[data-k="' + key + '"]'); if (n && e.type === 'input') { /* keep dragging smooth */ } } }, 120); }
    } else if (t.hasAttribute && t.hasAttribute('data-sel')) { S.P[t.getAttribute('data-sel')] = t.value; render(); }
    else if (t.hasAttribute && t.hasAttribute('data-mc')) { S.mcOn = t.checked; render(); }
    else if (t.hasAttribute && t.hasAttribute('data-cmp')) { S.cmp[t.getAttribute('data-cmp')] = t.checked; render(); }
  }
  function onMove(e) {
    var w = e.target.closest && e.target.closest('[data-chw]'), tip = $('sxTip'); if (!tip) return;
    if (!w) { tip.style.display = 'none'; return; }
    var c = CH[w.getAttribute('data-chw')], svg = w.querySelector('svg'); if (!c || !svg || !c.tip) return;
    var r = svg.getBoundingClientRect(), x = (e.clientX - r.left) / r.width * c.W, i = clamp(Math.round((x - c.L) / (c.W - c.L - c.R) * (c.n - 1)), 0, c.n - 1);
    var cur = svg.querySelector('.sx-cursor'); if (cur) { var px = c.L + (c.n <= 1 ? 0 : i * (c.W - c.L - c.R) / (c.n - 1)); cur.setAttribute('x1', px); cur.setAttribute('x2', px); cur.style.display = ''; }
    tip.innerHTML = c.tip(i); tip.style.display = 'block'; tip.style.left = Math.min(window.innerWidth - 270, e.clientX + 14) + 'px'; tip.style.top = (e.clientY + 14) + 'px';
  }

  // ------------------------------------------------------------------ install
  function install() {
    if ($('tab-simulator') || typeof document === 'undefined') return;
    var anchor = document.querySelector('.admin-tab[data-tab="profit"]'), host = $('tab-profit');
    if (!host) return;
    var panel = document.createElement('div'); panel.className = 'tab-panel'; panel.id = 'tab-simulator'; host.insertAdjacentElement('afterend', panel);
    var btn = document.createElement('button'); btn.className = 'admin-tab'; btn.setAttribute('data-tab', 'simulator'); btn.setAttribute('onclick', "switchTab('simulator')"); btn.innerHTML = '<i class="fas fa-rocket"></i> Simulator';
    if (anchor) anchor.insertAdjacentElement('afterend', btn); else { var tabs = document.querySelector('.admin-tab'); if (tabs) tabs.parentNode.appendChild(btn); }
    panel.addEventListener('click', onClick); panel.addEventListener('input', onInput); panel.addEventListener('change', onInput); panel.addEventListener('mousemove', onMove); panel.addEventListener('mouseleave', function () { var t = $('sxTip'); if (t) t.style.display = 'none'; });
    var orig = root.switchTab;
    if (typeof orig === 'function') root.switchTab = function (tab) { var r = orig.apply(this, arguments); if (tab === 'simulator') open(); return r; };
    panel.innerHTML = '<style>' + CSS + '</style><div class="sx"><div class="sx-skel"></div></div>';
    poll();
  }
  function open() { if (!S.loadedAt || Date.now() - S.loadedAt > 120000) { if (!S.loadedAt) panel_loading(); loadAll(false); } else { render(); loadPulse().then(function () { if (S.mode === 'pulse' || S.mode === 'plan') render(); }); } }
  function panel_loading() { var p = $('tab-simulator'); if (p) p.innerHTML = '<style>' + CSS + '</style><div class="sx"><div class="sx-hero"><h2>Simulator</h2><p>Reading your sales to calibrate the model...</p></div><div class="sx-skel"></div></div>'; }

  var api_ = { run: run, unit: unit, monteCarlo: monteCarlo, tornado: tornado, optimize: optimize, targets: targets, DEFAULT_P: DEFAULT_P, DEFAULT_A: DEFAULT_A, install: install, _S: S, _render: render, _setState: function (st, pulse) { S.state = st; S.pulse = pulse; S.P = clone(DEFAULT_P); calibrate(); S.loadedAt = Date.now(); } };
  root.Net365Sim = api_;
  if (typeof module !== 'undefined' && module.exports) module.exports = api_;
  if (typeof document !== 'undefined') { if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', install); else install(); }
})(typeof window !== 'undefined' ? window : globalThis);
