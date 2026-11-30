'use strict';
/**
 * Net365 chat banking bot (WhatsApp + Telegram)
 *
 * WhatsApp  ->  this server  ->  Net365 (Flask) API
 *
 * What users can do (after linking their WhatsApp number to their Net365 account):
 *   Buy airtime (wallet + PIN, or a card payment link) · Wallet balance · Fund wallet ·
 *   Last 5 transactions · Link / unlink account · Help
 *
 * Security model
 *   - Every webhook is verified with Meta's X-Hub-Signature-256 (HMAC of the raw body).
 *   - Linking needs an emailed one-time code; spending/balance/history need the user's 4-digit PIN
 *     (5 wrong tries = 30 minute lock, enforced by Net365, not by this bot).
 *   - The bot never stores a Net365 session: it asks Net365 for a 5-minute token per action and
 *     revokes it straight away.
 *   - PINs, OTP codes and message text are never written to the logs.
 */
require('dotenv').config();

const express = require('express');
const crypto = require('crypto');
const nodePath = require('path');
const axios = require('axios');

// ---------------------------------------------------------------------------
// CONFIG
// ---------------------------------------------------------------------------
const env = (k, d) => (process.env[k] !== undefined && process.env[k] !== '' ? process.env[k] : d);

const PORT = Number(env('PORT', 3001));
const VERIFY_TOKEN = process.env.WHATSAPP_VERIFY_TOKEN;
const APP_SECRET = process.env.WHATSAPP_APP_SECRET;
const ACCESS_TOKEN = process.env.WHATSAPP_ACCESS_TOKEN;
const PHONE_NUMBER_ID = process.env.WHATSAPP_PHONE_NUMBER_ID;
const BOT_SECRET = process.env.WHATSAPP_BOT_SECRET;

// Telegram (optional second channel). Long polling: no public URL, tunnel or business verification needed.
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const TELEGRAM_API_BASE = env('TELEGRAM_API_BASE', 'https://api.telegram.org').replace(/\/+$/, '');
// While testing, set TELEGRAM_ALLOWED_IDS=123456789,987654321 so only those Telegram accounts can use the bot.
const TELEGRAM_ALLOWED_IDS = new Set(env('TELEGRAM_ALLOWED_IDS', '').split(',').map((x) => x.trim()).filter(Boolean));

const GRAPH_VERSION = env('WHATSAPP_GRAPH_VERSION', 'v26.0');
const GRAPH_BASE = env('WHATSAPP_GRAPH_BASE', 'https://graph.facebook.com');
const NET365_API_URL = env('NET365_API_URL', 'http://127.0.0.1:3000').replace(/\/+$/, '');
const NET365_PUBLIC_URL = env('NET365_PUBLIC_URL', NET365_API_URL).replace(/\/+$/, '');

const AIRTIME_MIN = Number(env('AIRTIME_MIN', 50));
const AIRTIME_MAX = Number(env('AIRTIME_MAX', 50000));
// Must match the Flask app's fee rule (FEE_PERCENT / FEE_MIN_NGN). The server rejects a payment whose fee
// is lower than its own calculation, so keep these two values identical on both sides.
const FEE_PERCENT = Number(env('FEE_PERCENT', 2.5));
const FEE_MIN_NGN = Number(env('FEE_MIN_NGN', 0));
const feeFor = (amount) => Math.max(Math.round(amount * FEE_PERCENT) / 100, FEE_MIN_NGN);
const FUND_MIN = Number(env('FUND_MIN', 100));
// WALLET_ENABLED=false -> no wallet balance / funding / wallet payments; every purchase is paid
// per transaction by card or bank transfer through the payment provider. Required until Net365
// holds the licence (or a licensed partner) for stored-value wallets.
const WALLET_ENABLED = String(env('WALLET_ENABLED', 'true')).toLowerCase() === 'true';
// Bills are paid by card/transfer (no wallet) and need a linked account. Set BOT_UTILITY_ENABLED=false to switch off.
const BOT_UTILITY_ENABLED = String(env('BOT_UTILITY_ENABLED', 'true')).toLowerCase() === 'true';
let BOT_USERNAME = '';
const SUPPORT_EMAIL = env('SUPPORT_EMAIL', 'support@net365co.com');
const SUPPORT_WHATSAPP = env('SUPPORT_WHATSAPP', '');

const SESSION_TTL_MS = 10 * 60 * 1000;
const MSG_PER_MINUTE = Number(env('MSG_PER_MINUTE', 25));

const isUnset = (v) => !v || /^your_|_here$/.test(v);
const waVars = { WHATSAPP_VERIFY_TOKEN: VERIFY_TOKEN, WHATSAPP_APP_SECRET: APP_SECRET, WHATSAPP_ACCESS_TOKEN: ACCESS_TOKEN, WHATSAPP_PHONE_NUMBER_ID: PHONE_NUMBER_ID };
const waSet = Object.entries(waVars).filter(([, v]) => !isUnset(v)).map(([k]) => k);
const WHATSAPP_ENABLED = waSet.length === Object.keys(waVars).length;
const TELEGRAM_ENABLED = !isUnset(TELEGRAM_BOT_TOKEN);

const missing = [];
if (isUnset(BOT_SECRET)) missing.push('WHATSAPP_BOT_SECRET');
// A half-filled WhatsApp setup is almost certainly a mistake: say which values are missing.
if (waSet.length > 0 && !WHATSAPP_ENABLED) missing.push(...Object.entries(waVars).filter(([, v]) => isUnset(v)).map(([k]) => k));
if (!WHATSAPP_ENABLED && !TELEGRAM_ENABLED && waSet.length === 0) missing.push('TELEGRAM_BOT_TOKEN (or the four WHATSAPP_* values)');

if (missing.length && require.main === module) {
  console.error('❌ Missing or placeholder env vars:', missing.join(', '));
  console.error('   Fill in the real values in .env, then restart.');
  process.exit(1);
}

// ---------------------------------------------------------------------------
// LOGGING (no message text, no PINs, numbers masked)
// ---------------------------------------------------------------------------
const mask = (n) => (n ? `***${String(n).slice(-4)}` : '?');
const log = (...a) => console.log(new Date().toISOString(), ...a);

// ---------------------------------------------------------------------------
// NET365 API CLIENT
// ---------------------------------------------------------------------------
const net365 = axios.create({
  baseURL: NET365_API_URL,
  timeout: 70000, // wallet airtime waits for the operator
  validateStatus: () => true,
  headers: { 'Content-Type': 'application/json' },
});

// A sleeping free-tier Flask needs about a minute to wake. If we have not heard from it for a while, wake it with a
// harmless GET first (safe to repeat), then make the real call, so a payment or code request is never sent twice.
const API_IS_PUBLIC = /^https:\/\//.test(NET365_API_URL) || /^(1|true|yes)$/i.test(env('API_WARMUP_FORCE', ''));
const API_WARM_AFTER_MS = Number(env('API_WARM_AFTER_MIN', '8')) * 60000;
const API_HEALTH_PATH = '/' + String(env('KEEPALIVE_API_PATH', '/api/health')).replace(/^\/+/, '');
let lastApiOk = 0;
let warming = null;
function noteApiOk() { lastApiOk = Date.now(); }
async function ensureAwake() {
  if (!API_IS_PUBLIC || Date.now() - lastApiOk < API_WARM_AFTER_MS) return;
  if (!warming) {
    warming = (async () => {
      const t0 = Date.now();
      for (let i = 0; i < 2; i++) {
        try {
          const r = await axios.get(NET365_API_URL + API_HEALTH_PATH, { timeout: 75000, validateStatus: () => true });
          if (r.status < 500) { noteApiOk(); if (Date.now() - t0 > 4000) log(`   Net365 API woke up in ${Math.round((Date.now() - t0) / 1000)}s`); return; }
        } catch (_) { /* try once more */ }
      }
    })().finally(() => { warming = null; });
  }
  await warming;
}
async function bot(path, body) {
  await ensureAwake();
  try {
    const r = await net365.post(path, body, { headers: { 'X-Bot-Secret': BOT_SECRET }, timeout: 25000 });
    if (r.status < 500) noteApiOk();
    return { status: r.status, data: r.data || {} };
  } catch (e) {
    log('❌ Net365 bot API unavailable', path, e.code || e.message);
    return { status: 503, data: { success: false, error: 'service_unavailable' } };
  }
}
async function net365Get(path, params = {}) {
  await ensureAwake();
  try {
    const r = await net365.get(path, { params, timeout: 20000 });
    return { status: r.status, data: r.data || {} };
  } catch (e) {
    log('❌ Net365 GET unavailable', path, e.code || e.message);
    return { status: 503, data: { success: false, error: 'service_unavailable' } };
  }
}

async function asUser(token, method, path, body) {
  await ensureAwake();
  try {
    const r = await net365.request({
      method, url: path, data: body,
      headers: { Authorization: `Bearer ${token}` },
      timeout: 20000,
    });
    return { status: r.status, data: r.data || {} };
  } catch (e) {
    log('❌ Net365 user API unavailable', method, path, e.code || e.message);
    return { status: 503, data: { success: false, error: 'service_unavailable' } };
  }
}
async function revoke(token) {
  try { await asUser(token, 'POST', '/api/auth/logout'); } catch (_) { /* token expires in 5 min anyway */ }
}


// ---------------------------------------------------------------------------
// CHANNELS
// A WhatsApp user is identified by their phone number (digits). A Telegram user is identified by
// '999' + their numeric Telegram id. 999 is not an assigned country calling code, so the two can never
// collide, and the Flask API (which only wants 8-15 digits) needs no changes.
// ---------------------------------------------------------------------------
const isTg = (id) => /^999\d{1,12}$/.test(String(id));
const tgId = (wa) => String(wa).slice(3);
const waFromTg = (chatId) => '999' + String(chatId);
const chan = (wa) => (isTg(wa) ? 'Telegram' : 'WhatsApp');

// ---- Languages (English, French, Arabic, Igbo, Hausa, Yoruba, Chinese). One preference per chat, saved to a small JSON file.
const i18n = require('./i18n');
// server.js and i18n.js must be the same version. Fail loudly at start-up, and never break typed commands if they are not.
for (const fn of ['tr', 'parseLangWord', 'allQuickKeys', 'isLang', 'fromTelegram']) if (typeof i18n[fn] !== 'function') { console.error(`FATAL: i18n.js is out of date (missing ${fn}). Replace i18n.js with the one delivered with this server.js.`); process.exit(1); }
if (typeof i18n.normalizeCommand !== 'function') { i18n.normalizeCommand = (t) => String(t || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/[^\p{L}\p{N}\s]/gu, ' ').replace(/\s+/g, ' ').trim(); console.warn('⚠️ i18n.js is older than server.js; using a built-in fallback. Please update i18n.js.'); }
const fsLang = require('fs');
// Saved OUTSIDE the project folder on purpose: file watchers (nodemon, node --watch, IDE live-restart) would otherwise restart the bot
// every time someone changes language. Override with LANG_STORE=<path>, or LANG_STORE=memory to disable saving.
const LANG_STORE = env('LANG_STORE', nodePath.join(require('os').homedir(), '.net365-bot', 'lang-store.json'));
const LANG_STORE_OLD = nodePath.join(__dirname, 'lang-store.json'); // earlier location, still read once if present
const langs = new Map();
const langHintShown = new Set(); // show the 'language' hint once per chat per run
for (const f of [LANG_STORE_OLD, LANG_STORE]) { // new location last, so it wins
  if (f === 'memory') continue;
  try { for (const [k, v] of Object.entries(JSON.parse(fsLang.readFileSync(f, 'utf8')))) if (i18n.ORDER.includes(v)) langs.set(k, v); } catch (_) { /* no file yet */ }
}
let langSaveTimer = null;
function saveLangs() {
  if (langSaveTimer || LANG_STORE === 'memory') return;
  langSaveTimer = setTimeout(() => {
    langSaveTimer = null;
    try { fsLang.mkdirSync(nodePath.dirname(LANG_STORE), { recursive: true }); fsLang.writeFileSync(LANG_STORE, JSON.stringify(Object.fromEntries(langs))); } catch (e) { log('⚠️ could not save language preferences:', e.message); }
  }, 500);
  langSaveTimer.unref();
}
/** Current language of a chat; falls back to English if the language was switched off with LANGS_ENABLED. */
const getLang = (wa) => { const c = langs.get(String(wa)); return c && i18n.isLang(c) ? c : 'en'; };
const setLang = (wa, code) => { langs.set(String(wa), code); saveLangs(); };
const T = (wa, key, vars) => i18n.tr(getLang(wa), key, vars);
const clip = (str, n) => { const a = Array.from(String(str)); return a.length > n ? a.slice(0, n - 1).join('') + '…' : a.join(''); };

const tgEsc = (t) => String(t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
/** WhatsApp-style *bold* and _italic_ -> Telegram HTML. URLs are left untouched so underscores in links survive. */
function tgHtml(text) {
  // ```fenced``` blocks (receipt cards) become <pre>; everything else is formatted as before
  const fenced = String(text).split(/```\n?([\s\S]*?)\n?```/g);
  if (fenced.length > 1) return fenced.map((seg, i) => (i % 2 ? `<pre>${tgEsc(seg)}</pre>` : tgHtmlInline(seg))).join('');
  return tgHtmlInline(text);
}
function tgHtmlInline(text) {
  return String(text).split(/(https?:\/\/[^\s]+)/g).map((part, i) => {
    if (i % 2) return tgEsc(part);
    return tgEsc(part)
      .replace(/\|\|([^|\n]+)\|\|/g, '<tg-spoiler>$1</tg-spoiler>')
      .replace(/`([^`\n]+)`/g, '<code>$1</code>')
      .replace(/\*([^*\n]+)\*/g, '<b>$1</b>')
      .replace(/(^|[\s(])_([^_\n]+)_(?=$|[\s).,!?])/g, '$1<i>$2</i>');
  }).join('');
}

async function tgCall(method, payload, timeout = 15000) {
  const r = await axios.post(`${TELEGRAM_API_BASE}/bot${TELEGRAM_BOT_TOKEN}/${method}`, payload || {}, { timeout, validateStatus: () => true });
  if (!r.data || !r.data.ok) {
    const err = new Error((r.data && r.data.description) || `HTTP ${r.status}`);
    err.status = r.status; throw err;
  }
  return r.data.result;
}

async function tgSend(to, text, keyboard) {
  const chat_id = tgId(to);
  const body = beautify(text).slice(0, 4000);
  const base = { chat_id, disable_web_page_preview: true };
  if (keyboard) base.reply_markup = { inline_keyboard: keyboard };
  try {
    await tgCall('sendMessage', { ...base, text: tgHtml(body), parse_mode: 'HTML' });
    return true;
  } catch (e) {
    if (e.status === 400 && /parse|entit/i.test(e.message)) {
      try { await tgCall('sendMessage', { ...base, text: body }); return true; } catch (e2) { e = e2; }
    }
    log('❌ telegram send failed', mask(chat_id), e.message);
    return false;
  }
}

/** Send a payment link. Telegram rejects URL buttons over ~2000 characters (Stripe checkout links are long),
 *  and a rejected message used to vanish silently. So: try the button, and if the link is too long or the
 *  send fails, send the same link as plain text instead. */
async function sendPayLink(wa, text, url) {
  if (isTg(wa) && publicHttps(url) && url.length <= 1900) {
    const ok = await tgSend(wa, text, [[{ text: T(wa, 'ui.paynow'), url }]]);
    if (ok) return;
    log('⚠️ pay button rejected, sending the link as text', mask(tgId(wa)), `len=${url.length}`);
  }
  return sendText(wa, `${text}\n\n👉 Tap to pay:\n${url}`);
}

const tgRows = (buttons, perRow = 3) => {
  const rows = [];
  for (let i = 0; i < buttons.length; i += perRow) rows.push(buttons.slice(i, i + perRow).map((b) => (b.url ? { text: b.title, url: b.url } : { text: b.title, callback_data: String(b.id).slice(0, 60) })));
  return rows;
};
const tgButtons = (buttons) => buttons.map((b) => [{ text: b.title, callback_data: String(b.id).slice(0, 60) }]);

// ---------------------------------------------------------------------------
// WHATSAPP SENDING
// ---------------------------------------------------------------------------
async function graph(payload) {
  const url = `${GRAPH_BASE}/${GRAPH_VERSION}/${PHONE_NUMBER_ID}/messages`;
  return axios.post(url, { messaging_product: 'whatsapp', recipient_type: 'individual', ...payload }, {
    headers: { Authorization: `Bearer ${ACCESS_TOKEN}`, 'Content-Type': 'application/json' },
    timeout: 15000,
  });
}

async function sendText(to, body) {
  if (isTg(to)) return tgSend(to, body);
  try {
    await graph({ to, type: 'text', text: { body: beautify(body).slice(0, 4000), preview_url: true } });
  } catch (e) {
    log('❌ send failed', mask(to), e.response?.data?.error?.message || e.message);
  }
}

async function sendButtons(to, body, buttons) {
  if (isTg(to)) return tgSend(to, body, tgButtons(buttons));
  // WhatsApp allows up to 3 reply buttons, titles up to 20 characters
  try {
    await graph({
      to, type: 'interactive',
      interactive: {
        type: 'button',
        body: { text: beautify(body).slice(0, 1024) },
        action: { buttons: buttons.slice(0, 3).map((b) => ({ type: 'reply', reply: { id: b.id, title: Array.from(String(b.title)).slice(0, 20).join('') } })) },
      },
    });
  } catch (e) {
    log('⚠️ buttons failed, using text', mask(to), e.response?.data?.error?.message || e.message);
    await sendText(to, `${body}\n\n${buttons.map((b) => `• ${b.title}`).join('\n')}`);
  }
}

const webCtaShown = new Set();
/** WhatsApp has no Mini Apps, so offer the website once per chat as a tap-to-open button. Never blocks the flow. */
async function sendWebCta(to) {
  if (isTg(to) || !WHATSAPP_ENABLED || webCtaShown.has(to)) return;
  webCtaShown.add(to);
  try {
    await graph({ to, type: 'interactive', interactive: { type: 'cta_url', body: { text: 'Prefer a full app view? Open Net365 in your browser.' }, action: { name: 'cta_url', parameters: { display_text: 'Open Net365', url: NET365_PUBLIC_URL } } } });
  } catch (e) { log('⚠️ web button not sent', mask(to), e.response?.data?.error?.message || e.message); }
}

// Menu rows, grouped so the screen stays calm: Pay / Plan & track / More. Titles and descriptions follow the chat's language.
const mkR = (lang = 'en') => {
  const t = (k) => i18n.tr(lang, k);
  const row = (id, key, dKey) => ({ id, title: t(key), description: t(dKey || key + '.d') });
  return {
    AIRTIME: row('AIRTIME', 'm.airtime', INTL_VISIBLE ? 'm.airtime.d2' : INTL_ENABLED ? 'm.airtime.d3' : 'm.airtime.d'),
    BILLS: row('BILLS', 'm.bills'), GIFTCARD: row('GIFTCARD', 'm.gift'), SPENDING: row('SPENDING', 'm.spend'),
    REPORTS: row('REPORTS', 'm.reports'), SCHEDULE: row('SCHEDULE', 'm.sched'), HISTORY: row('HISTORY', 'm.hist'),
    SAVED: row('SAVED', 'm.saved'), STATUS: row('STATUS', 'm.status'), BIZ: row('BIZ', 'm.biz'), LINK: row('LINK', 'm.link'),
    RECENT: row('RECENT', 'm.again'), OFFERS: row('OFFERS', 'm.offers'), INVITE: row('INVITE', 'm.invite'), INTL: row('INTL', 'm.intl'),
    LANG: row('LANG', 'm.lang'),
    CONTACT: { id: 'CONTACT', title: '📱 My number & email', description: 'See, change or verify them' },
    NAVSET: { id: 'NAVSET', title: '⚙️ Customize menu', description: 'Pin favourites, lock or auto-arrange' },
    SUPPORT: { id: 'SUPPORT', title: 'Talk to support', description: 'Message our team right here' },
    ASKNET: { id: 'ASKNET', title: 'Ask Net365', description: 'Quick answers about your spending' },
    MORE: { id: 'MORE', title: t('m.more'), description: '' },
    BALANCE: { id: 'BALANCE', title: 'Wallet balance', description: 'See what you have (PIN)' },
    FUND: { id: 'FUND', title: 'Fund wallet', description: 'Add money by card or transfer' },
  };
};
// === NET365 NEURAL NAVIGATION: the menu order comes from the Net365 server's ranking engine, per customer ===
// The bot only renders the order it is given. If the engine is missing, slow or down, the default menu is shown, so the menu never breaks.
const BOT_BUILD = '2026-11-25-one-number-jamb';   // shown by *contact check* so you can see which bot version is running
const NAV_ENABLED = String(env('NAV_ENABLED', 'true')).toLowerCase() !== 'false';
const NAV_POOL = ['AIRTIME', 'DATA', 'UTILITY_ELECTRICITY', 'UTILITY_CABLE', 'INVITE', 'EDU', 'HISTORY', 'ASKNET'];
const NAV_ALL = new Set([...NAV_POOL, 'GIFTCARD', 'SPENDING', 'SCHEDULE', 'INTL', 'SAVED', 'BIZ', 'REPORTS']);
const navCache = new Map();
const NAV_TTL_MS = 5 * 60 * 1000;
let navDownUntil = 0;
const navWithTimeout = (p, ms) => Promise.race([p, new Promise((_, rej) => setTimeout(() => rej(new Error('timeout')), ms))]);
async function navOrder(wa) {
  if (!NAV_ENABLED || Date.now() < navDownUntil) return null;
  const h = navCache.get(wa);
  if (h && Date.now() - h.at < NAV_TTL_MS) return h.data;
  try {
    const r = await navWithTimeout(bot('/api/bot/nav/order', { wa }), 1500);
    if (r.status === 200 && r.data && Array.isArray(r.data.order)) { navCache.set(wa, { at: Date.now(), data: r.data }); if (navCache.size > 5000) navCache.clear(); return r.data; }
    if (r.status === 404 || r.status === 405) navDownUntil = Date.now() + 10 * 60 * 1000; // engine not installed: stop asking for a while
  } catch (_) { navDownUntil = Date.now() + 60 * 1000; }
  return h ? h.data : null;
}
const navSeen = new Map();
function navLog(wa, service, event = 'tap') {
  if (!NAV_ENABLED || !NAV_ALL.has(service) || Date.now() < navDownUntil) return;
  const k = `${wa}|${service}|${event}`, t = Date.now();
  if (t - (navSeen.get(k) || 0) < 5000) return;      // the same tap twice in 5 seconds counts once
  navSeen.set(k, t); if (navSeen.size > 5000) navSeen.clear();
  bot('/api/bot/nav/event', { wa, service, event }).catch(() => {}); // fire and forget: never slows the chat
}
/** Which menu service a finished purchase belongs to. Only completed purchases are sent; failed ones never are. */
function navServiceFor(n) {
  if (n.kind === 'topup') return 'AIRTIME';
  if (n.kind === 'giftcard') return 'GIFTCARD';
  if (n.kind !== 'utility') return '';
  const b = String(n.biller_name || '');
  if (/electric|disco|power|ikeja|eko\b|abuja|kano|ibadan|enugu|phed|aedc|ikedc|ekedc|kaduna|jos\b|yola|benin|kedco|ibedc|eedc/i.test(b)) return 'UTILITY_ELECTRICITY';
  if (/dstv|gotv|startimes|showmax|cable|\btv\b/i.test(b)) return 'UTILITY_CABLE';
  if (/waec|jamb|neco|exam|education|school/i.test(b)) return 'EDU';
  if (/mtn|airtel|glo\b|9mobile|t2|data|bundle|spectranet|smile/i.test(b)) return 'DATA';
  return '';
}
function navApply(items, nav) {
  if (!nav || !Array.isArray(nav.order) || !nav.order.length) return items;
  const by = new Map(items.map((i) => [i.id, i]));
  const out = [];
  for (const id of nav.order) if (by.has(id)) { out.push(by.get(id)); by.delete(id); }
  return [...out, ...by.values()];
}
// Keep the first screen deliberately small. Wallet, saved items and business tools live under More.
const menuSets = (lang = 'en') => {
  const R = mkR(lang);
  return {
    R,
    // Customer-facing main grid (2 columns): Airtime | Data, Electricity | Cable TV, Invite | Education, History | Ask Net365
    MAIN: (() => {
      const t = (k) => i18n.tr(lang, k);
      const ico = (e, k, fb) => { const x = String(t(k) || fb); return /\p{Extended_Pictographic}/u.test(x.slice(0, 3)) ? x : `${e} ${x}`; };
      const out = [{ id: 'AIRTIME', title: ico('📱', 'm.airtime', 'Airtime'), description: t('m.airtime.d') }];
      if (svcVisible('DATA')) out.push({ id: 'DATA', title: ico('📶', 'bills.data', 'Data'), description: t('svc.data.d') });
      out.push({ id: 'UTILITY_ELECTRICITY', title: ico('💡', 'bills.elec', 'Electricity'), description: t('svc.elec.d') });
      out.push({ id: 'UTILITY_CABLE', title: ico('📺', 'bills.tv', 'Cable TV'), description: t('svc.tv.d') });
      out.push({ id: 'INVITE', title: ico('💰', 'm.invite', 'Invite Friends'), description: t('m.invite.d') });
      if (svcVisible('EDU')) out.push({ id: 'EDU', title: ico('📚', 'svc.edu', 'Education'), description: t('svc.edu.d') });
      out.push({ id: 'HISTORY', title: ico('📜', 'm.hist', 'History'), description: t('m.hist.d') });
      out.push({ id: 'ASKNET', title: '🤖 Ask Net365', description: 'Quick answers, or talk to support' });
      return out;
    })(),
    PAY: [R.AIRTIME, R.BILLS, R.GIFTCARD, ...(INTL_VISIBLE ? [R.INTL] : [])],
    PLAN: [R.SPENDING, R.SCHEDULE, R.HISTORY],
    MORE: [R.MORE],
  };
};
/** WhatsApp list rows: title <= 24 characters, description <= 72, and the description may not be empty. */
const waRow = (r) => ({ id: r.id, title: clip(r.title, 24), ...(r.description ? { description: clip(r.description, 72) } : {}) });

async function sendMore(to) {
  const lang = getLang(to);
  const { R } = menuSets(lang);
  const rows = [
    R.CONTACT, ...(INTL_ENABLED ? [R.INTL] : []), R.GIFTCARD, R.SPENDING, R.SCHEDULE, ...(NAV_ENABLED ? [R.NAVSET] : []), R.SAVED, R.STATUS, R.RECENT,
    ...(WALLET_ENABLED ? [R.BALANCE, R.FUND] : []),
    R.BIZ, R.LINK, R.REPORTS, R.OFFERS, ...(isTg(to) ? [{ id: 'GEO', title: 'My location', description: 'Optional' }] : []), R.LANG,
    { id: 'MENU', title: i18n.tr(lang, 'ui.back') },
  ];
  if (isTg(to)) return tgSend(to, beautify(i18n.tr(lang, 'more.title')), tgRows(rows, 2));

  // WhatsApp list messages support at most 10 rows. Keep the most-used account tools here;
  // language selection remains available by typing "language" or the language name.
  const waRows = rows.filter((r) => !['LANG', 'MENU'].includes(r.id)).slice(0, 8);
  waRows.push({ id: 'LANG', title: clip(i18n.tr(lang, 'm.lang'), 24), description: 'Change your language' });
  waRows.push({ id: 'MENU', title: i18n.tr(lang, 'ui.back') });
  try {
    await graph({
      to, type: 'interactive',
      interactive: {
        type: 'list',
        body: { text: beautify(i18n.tr(lang, 'more.title')).slice(0, 1024) },
        action: {
          button: clip(i18n.tr(lang, 'ui.openmenu'), 20),
          sections: [{ title: clip(i18n.tr(lang, 'sec.more'), 24), rows: waRows.slice(0, 10).map(waRow) }],
        },
      },
    });
  } catch (e) {
    log('⚠️ More menu failed, using text', mask(to), e.response?.data?.error?.message || e.message);
    await sendText(to, `${i18n.tr(lang, 'more.title')}\n\n${waRows.map((r) => `• ${r.title}`).join('\n')}\n\nType *menu* to return.`);
  }
}

/** Bills & services hub: one list for everything bill-like. Rows follow the chat language; "soon" rows say so. */
async function sendBillsHub(to) {
  const lang = getLang(to);
  const t = (k) => i18n.tr(lang, k);
  const soon = (k) => svcState(k) === 'soon';
  const rows = [
    { id: 'UTILITY_ELECTRICITY', title: t('bills.elec'), description: t('svc.elec.d') },
    { id: 'UTILITY_CABLE', title: t('bills.tv'), description: t('svc.tv.d') },
    ...(svcVisible('DATA') ? [{ id: 'DATA', title: t('bills.data'), soon: soon('DATA'), description: (soon('DATA') ? t('svc.soontag') + ' · ' : '') + t('svc.data.d') }] : []),
    ...(svcVisible('EDU') ? [{ id: 'EDU', title: t('svc.edu'), soon: soon('EDU'), description: (soon('EDU') ? t('svc.soontag') + ' · ' : '') + t('svc.edu.d') }] : []),
    ...(svcVisible('INSURANCE') ? [{ id: 'INSURANCE', title: t('svc.ins'), soon: soon('INSURANCE'), description: (soon('INSURANCE') ? t('svc.soontag') + ' · ' : '') + t('svc.ins.d') }] : []),
    { id: 'MENU', title: t('ui.back') },
  ];
  if (isTg(to)) {
    return tgSend(to, beautify(t('bills.title')), tgRows(rows.map((r) => (r.soon ? { ...r, title: r.title + ' 🔜' } : r)), 1));
  }
  try {
    await graph({
      to, type: 'interactive',
      interactive: {
        type: 'list',
        body: { text: beautify(t('bills.title')).slice(0, 1024) },
        action: { button: clip(t('ui.openmenu'), 20), sections: [{ title: clip(t('m.bills').replace(/^\S+\s/, ''), 24), rows: rows.slice(0, 10).map(waRow) }] },
      },
    });
  } catch (e) {
    log('⚠️ bills list failed, using text', mask(to), e.response?.data?.error?.message || e.message);
    await sendText(to, `${t('bills.title')}\n\n${rows.filter((r) => r.id !== 'MENU').map((r) => `• ${r.title}`).join('\n')}\n\n${i18n.tr(lang, 'ui.menu')}: *menu*`);
  }
}

/** Data / exams / insurance entry. Opens a purchase flow only if that flow exists (SVC_BUILT); otherwise a clear "coming soon". */
async function serviceEntry(wa, key) {
  reset(wa);
  if (!svcVisible(key)) return sendText(wa, T(wa, 'svc.off'));
  if (svcState(key) === 'live' && (key === 'DATA' || key === 'EDU')) return svcStart(wa, key === 'DATA' ? 'data' : 'education');
  if (svcState(key) === 'live' && key === 'INSURANCE') return insStart(wa);
  return sendButtons(wa, T(wa, 'svc.soon.' + key), [
    { id: 'BILLS', title: clip(T(wa, 'm.bills'), 20) },
    { id: 'AIRTIME', title: clip(T(wa, 'm.airtime'), 20) },
    { id: 'MENU', title: T(wa, 'ui.menu') },
  ]);
}

// ---- VTpass services flow: data bundles, TV subscriptions, exam PINs. All prices come from the server (provider catalogue);
// the bot only shows them. Numbered replies work the same on WhatsApp and Telegram.
const SVC_PAGE = 8;
const SVC_PRODUCTS = {
  tv: [['dstv', 'DStv'], ['gotv', 'GOtv'], ['startimes', 'StarTimes'], ['showmax', 'Showmax']],
  education: [['waec', 'WAEC result checker PIN'], ['waec-registration', 'WAEC registration PIN'], ['jamb', 'JAMB PIN (UTME / Direct Entry)']],
  data: [['mtn', 'MTN'], ['airtel', 'Airtel'], ['glo', 'Glo'], ['9mobile', 'T2']],
};
const SVC_TITLE = { tv: '📺 *TV subscription*', education: '🎓 *Exams & education*', data: '📡 *Data bundle*' };
const svcLabel = (service, product) => ((SVC_PRODUCTS[service] || []).find((x) => x[0] === product) || [0, product])[1];
const svcPhone = (raw) => {
  const d = String(raw || '').replace(/[^\d]/g, '');
  if (/^0\d{10}$/.test(d)) return d;
  if (/^234\d{10}$/.test(d)) return '0' + d.slice(3);
  return '';
};
// WhatsApp ids are the phone number; use it as the delivery contact when it is Nigerian. Telegram has none, so we ask.
const svcWaPhone = (wa) => (isTg(wa) ? '' : svcPhone(String(wa).replace(/^whatsapp:/, '')));

// === CONTACT MEMORY: the receipt number and email come from the account, never from typing ===
// A linked customer is asked for a number or email only when nothing is on file. Everything below can be changed per payment or saved.
const ctCache = new Map();
const CT_TTL_MS = 5 * 60 * 1000;
// The bot also keeps its own copy (a small file), used ONLY when the Net365 server cannot be reached, so a hiccup never makes
// a customer type their details again.
const CT_STORE = LANG_STORE === 'memory' ? 'memory' : nodePath.join(nodePath.dirname(LANG_STORE), 'contact-memory.json');
const ctLocal = new Map();
if (CT_STORE !== 'memory') { try { for (const [k, v] of Object.entries(JSON.parse(fsLang.readFileSync(CT_STORE, 'utf8')))) if (v) ctLocal.set(k, v); } catch (_) { /* none yet */ } }
let ctSaveTimer = null;
function ctSaveLocal() {
  if (ctSaveTimer || CT_STORE === 'memory') return;
  ctSaveTimer = setTimeout(() => {
    ctSaveTimer = null;
    while (ctLocal.size > 5000) ctLocal.delete(ctLocal.keys().next().value);
    try { fsLang.mkdirSync(nodePath.dirname(CT_STORE), { recursive: true }); fsLang.writeFileSync(CT_STORE, JSON.stringify(Object.fromEntries(ctLocal))); } catch (e) { log('⚠️ could not save contact memory:', e.message); }
  }, 500);
  ctSaveTimer.unref();
}
function ctFromLocal(wa) {
  const l = ctLocal.get(wa);
  if (!l || (!l.phone && !l.email)) return { linked: false };
  return { success: true, linked: true, phone: l.phone || '', phone_source: l.phone ? 'saved' : '', email: l.email || '', email_masked: ctMaskEmail(l.email), email_source: l.email ? 'saved' : '' };
}
async function chatContact(wa, fresh = false) {
  const hit = ctCache.get(wa);
  if (!fresh && hit && Date.now() - hit.at < CT_TTL_MS) return hit.data;
  let r = await bot('/api/bot/contact/get', { wa });
  if (r.status === 404 || r.status === 405) r = await bot('/api/chat/contact/get', { wa }); // older server without the new route
  if (r.status === 200 && r.data && r.data.success) {
    let d = r.data;
    if (!d.linked) { // no account link: this chat's own saved copy, or the WhatsApp number itself, still counts
      const lc = ctFromLocal(wa);
      if (lc.linked) return d.phone && !lc.phone ? { ...lc, phone: d.phone, phone_source: 'chat' } : lc;
      return d.phone ? { success: true, linked: true, phone: d.phone, phone_source: 'chat', email: '', email_masked: '', email_source: '' } : d;
    }
    if (d.linked) {                      // fill any gap from this chat's own copy so a saved number is never lost
      const l = ctLocal.get(wa);
      if (l && ((!d.phone && l.phone) || (!d.email && l.email))) d = { ...d, phone: d.phone || l.phone || '', phone_source: d.phone ? d.phone_source : 'saved', email: d.email || l.email || '', email_masked: d.email ? d.email_masked : ctMaskEmail(l.email), email_source: d.email ? d.email_source : 'saved' };
    }
    if (d.linked && (d.phone || d.email)) ctCache.set(wa, { at: Date.now(), data: d }); // never cache "not linked / nothing yet": linking or saving must show at once
    return d;
  }
  if (r.status >= 500 || r.status === 0) return ctFromLocal(wa); // server unreachable: use what this chat saved
  return ctFromLocal(wa);
}
const ctPhone = async (wa) => { const c = await chatContact(wa); return (c.linked && c.phone) || svcWaPhone(wa) || ''; };
const ctEmail = async (wa) => { const c = await chatContact(wa); return (c.linked && c.email) || ''; };
const ctMaskPhone = (p) => (p ? `${String(p).slice(0, 4)}••••${String(p).slice(-3)}` : '');
const ctMaskEmail = (e) => { const [n, d] = String(e || '').split('@'); return d ? `${n.slice(0, 1)}***@${d}` : ''; };
let ctLastErr = '';
async function ctRemember(wa, kind, value) {
  const l = ctLocal.get(wa) || {}; l[kind] = value; ctLocal.set(wa, l); ctSaveLocal(); // always keep a copy here too
  let r = await bot('/api/bot/contact/set', { wa, [kind]: value });
  if (r.status === 404 || r.status === 405) r = await bot('/api/chat/contact/set', { wa, [kind]: value });
  ctCache.delete(wa);
  ctLastErr = '';
  if (r.status === 200 && r.data && r.data.success === true) return true;
  if (r.status === 200 && r.data && r.data.error_code === 'link_required') return true; // not linked yet: this chat's own copy holds it
  if (r.status >= 500 || r.status === 0) return true;      // server down: the local copy holds it until it is back
  ctLastErr = (r.data && r.data.error) || '';
  { const l2 = ctLocal.get(wa) || {}; delete l2[kind]; ctLocal.set(wa, l2); ctSaveLocal(); } // refused: do not keep a copy that disagrees with the account
  return false;
}
/** Nothing was on file, so the customer typed it once: keep it and say so. */
async function ctAutoSave(wa, kind, value) {
  if (await ctRemember(wa, kind, value)) await sendText(wa, `💾 Saved ${kind === 'phone' ? ctMaskPhone(value) : ctMaskEmail(value)} for your receipts. You won't be asked again. Reply *my contact* to change it.`);
}
const ctFlow = (s) => (s.state === 'SVC_CONFIRM' ? 'svc' : s.state === 'INS_CONFIRM' ? 'ins' : s.state === 'UTILITY_CONFIRM' ? 'util' : '');
const CT_BTN = { id: 'CT_CHG', title: '✏️ Change contact' };

// === INVITES: refer friends, add contacts, get people to join, all from the chat ===
// The bot never messages a stranger first (WhatsApp and Telegram forbid it, and it would be spam). It hands the member a ready-made
// message and a one-tap link, so the invite comes from the member. A friend who opens the bot with a code is remembered until they link.
const BOT_WA_NUMBER = String(env('WHATSAPP_BOT_NUMBER', '')).replace(/\D/g, '');
const waLink = (intl, text) => `https://wa.me/${intl}?text=${encodeURIComponent(text)}`;
const tgShareLink = (url, text) => `https://t.me/share/url?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`;
const invText = (d, name) => `Hi${name ? ' ' + name : ''}! I use Net365 for airtime, data, TV, electricity and gift cards in one chat. Join with my link and we both earn points: ${d.url}`;
const invBotLines = (d) => [
  BOT_USERNAME ? `✈️ Telegram: https://t.me/${BOT_USERNAME}?start=ref_${d.code}` : '',
  BOT_WA_NUMBER ? `💬 WhatsApp: https://wa.me/${BOT_WA_NUMBER}?text=${encodeURIComponent('join ' + d.code)}` : '',
].filter(Boolean).join('\n');
const INV_BTNS = [{ id: 'INV_CONTACT', title: '📇 Invite someone' }, { id: 'INV_LIST', title: '👥 My invites' }, { id: 'MENU', title: 'Menu' }];

async function invInfo(wa) { const r = await bot('/api/chat/invite/info', { wa }); return r.status === 200 && r.data && r.data.success ? r.data : null; }

/** The Invite home. Returns false when the new endpoint is not deployed, so the old invite screen still works. */
async function invHome(wa) {
  const d = await invInfo(wa); if (!d) return false;
  reset(wa);
  if (d.guest) return sendButtons(wa, '🎁 *Invite friends*\nLink a free Net365 account to get your personal invite link and earn points when friends join.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  if (!d.available) return sendText(wa, '🎁 Your invite link is not ready yet. Please try again later.');
  const stats = d.invited || d.joined ? `\n📈 ${d.joined} joined from your link · ${d.invited} saved to invite` : '';
  const bots = invBotLines(d);
  return sendButtons(wa, `🎁 *Invite friends to Net365*\nYou earn Net365 points when a friend joins and buys.${stats}\n\n👉 Your link:\n${d.url}${bots ? `\n\nOpen the chat directly:\n${bots}` : ''}\n\nTap *Invite someone* and I will make a message you can send to a friend in one tap.`, INV_BTNS);
}
function invAsk(wa) {
  const s = getSession(wa); s.state = 'INV_ADD'; s.data = {};
  return sendText(wa, `📇 Who should I help you invite? Send their name and number, like *Chi 08012345678*.\nOutside Nigeria, start with +, like *Sam +14165551234*.${isTg(wa) ? '\nOn Telegram you can also share a contact.' : ''}\nReply *back* to cancel.`);
}
function invParse(text) {
  const m = /^(.*?)[\s:,-]*(\+?\d[\d\s()-]{7,18})$/.exec(String(text || '').trim());
  if (!m) return null;
  const phone = m[2].replace(/[\s()-]/g, '');
  return { name: m[1].replace(/[^\p{L}\p{N} .'-]/gu, '').trim().slice(0, 40), phone };
}
async function invSave(wa, name, phone) {
  const r = await bot('/api/chat/invite/contact', { wa, name, phone });
  if (r.status === 403) return sendButtons(wa, '📇 Link a free Net365 account first, then I can keep your contacts and track who joins.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  if (r.status === 400) return sendText(wa, r.data.error === 'own_number' ? '😄 That is your own number. Send a friend’s number.' : '❌ That number does not look right. Try *Chi 08012345678*, or *+14165551234* for a number outside Nigeria. Reply *back* to cancel.');
  if (r.status === 429) return sendText(wa, '📇 You have reached the limit of 200 saved contacts. Remove old ones on the website to add more.');
  if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not save that right now. Please try again in a moment.');
  reset(wa);
  const who = r.data.name || 'them';
  if (r.data.already_member) return sendButtons(wa, `✅ Saved. *${who}* is already on Net365, so no invite is needed.`, INV_BTNS);
  const d = await invInfo(wa);
  if (!d || !d.available) return sendButtons(wa, `✅ Saved *${who}*.`, INV_BTNS);
  const msg = invText(d, r.data.name);
  return sendButtons(wa, `✅ Saved *${who}*. Tap to send the invite yourself (it comes from you, I never message anyone first):\n\n💬 WhatsApp: ${waLink(r.data.phone, msg)}${isTg(wa) ? `\n✈️ Telegram: ${tgShareLink(d.url, msg)}` : ''}`, INV_BTNS);
}
async function invList(wa) {
  const r = await bot('/api/chat/invite/list', { wa });
  reset(wa);
  if (r.status === 403) return sendButtons(wa, '👥 Link a free Net365 account to keep a list of people you invite.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not load your invites right now.');
  const items = r.data.items || [];
  if (!items.length) return sendButtons(wa, '👥 *My invites*\n\nNobody saved yet. Tap *Invite someone* to add a friend.', INV_BTNS);
  const lines = items.slice(0, 15).map((i) => `${i.joined ? '✅' : '⏳'} ${i.name || 'Friend'} ${i.masked}${i.joined ? ' · joined' : ''}`).join('\n');
  return sendButtons(wa, `👥 *My invites*\n\n${lines}\n\n✅ joined · ⏳ not yet`, INV_BTNS);
}
async function invButton(wa, id) {
  if (id === 'INV_CONTACT') return invAsk(wa);
  if (id === 'INV_LIST') return invList(wa);
  return invHome(wa).then((r) => (r === false ? startIntent(wa, 'MENU') : r));
}
/** A friend arrives with someone's code (Telegram deep link or "join CODE" on WhatsApp). */
// ---- Phone confirmation started on the website (no code to type) -------------------------------------------------
// WhatsApp: the page opens this chat with "VERIFY N365-XXXXXX". A message that arrives FROM a number proves the sender
//           controls it, so the sender's own number is verified.
// Telegram: the page opens the bot with the code; the customer taps "Share my number". Telegram vouches for the number,
//           and we only accept the sender's OWN contact.
const VF_ERR = {
  invalid_code: '⚠️ That confirmation code was not recognised or was already used. Go back to the Net365 page and tap the button again.',
  invalid: '⚠️ I could not read that number. Please tap *Share my number* again.',
  expired: '⌛ That confirmation link has expired. Go back to the Net365 page and tap the button again.',
  phone_in_use: '⚠️ This number is already registered with another Net365 account. Sign in to that account, or contact ' + SUPPORT_EMAIL + ' if it is yours.',
  rate_limited: '⏳ Too many tries. Please wait a while and try again.',
  use_telegram: '⚠️ Telegram chats have no phone number. Start from the Telegram button on the Net365 page instead.',
  not_own_contact: '⚠️ That is not your own number. Please tap *Share my number* and share your own contact.',
};
async function vfResult(wa, r) {
  if (r.status === 200 && r.data.success) {
    const n = r.data.national || r.data.masked || 'Your number';
    const text = `✅ *Number confirmed.*\n${n} is now verified on your Net365 account. You can go back to the website, it will update by itself.`;
    if (isTg(wa)) { await tgCall('sendMessage', { chat_id: tgId(wa), text: beautify(text).replace(/\*/g, ''), reply_markup: tgMainKeyboard(getLang(wa)) }).catch(() => {}); return; }
    return sendButtons(wa, text, [{ id: 'MENU', title: 'Menu' }]);
  }
  const code = r.data && r.data.error_code;
  if (r.status === 503 || r.status === 403) return sendText(wa, '⚠️ I could not confirm that right now. Please try again in a minute, or contact ' + SUPPORT_EMAIL + '.');
  return sendText(wa, VF_ERR[code] || VF_ERR.invalid_code);
}
async function vfWhatsApp(wa, code) {
  if (isTg(wa)) return sendText(wa, VF_ERR.use_telegram);
  return vfResult(wa, await bot('/api/bot/identity/claim', { wa, code }));
}
async function vfAskContact(wa, code) {
  const s = getSession(wa); s.state = 'VF_CONTACT'; s.data = { code };
  return tgCall('sendMessage', {
    chat_id: tgId(wa), text: '📲 To confirm your phone number, tap the button below to share it. Telegram vouches for it, so there is no code to type.',
    reply_markup: { keyboard: [[{ text: '📲 Share my number', request_contact: true }], [{ text: 'Cancel' }]], resize_keyboard: true, one_time_keyboard: true },
  }).catch((e) => { log('❌ vf ask contact failed', e.message); });
}
async function vfRemind(wa) {
  return tgCall('sendMessage', {
    chat_id: tgId(wa), text: 'Please tap *Share my number* below, or send Cancel.'.replace(/\*/g, ''),
    reply_markup: { keyboard: [[{ text: '📲 Share my number', request_contact: true }], [{ text: 'Cancel' }]], resize_keyboard: true, one_time_keyboard: true },
  }).catch(() => {});
}
async function vfContact(wa, msg) {
  const s = getSession(wa); const code = s.data && s.data.code;
  if (!isTg(wa) || !code) { reset(wa); return invSave(wa, msg.name || '', msg.phone); }
  if (!msg.own) return sendText(wa, VF_ERR.not_own_contact);
  const r = await bot('/api/bot/identity/claim-contact', { chat: wa, code, phone: msg.phone, own: true });
  reset(wa);
  return vfResult(wa, r);
}

async function refClaim(wa, code) {
  const r = await bot('/api/chat/referral/claim', { wa, code });
  if (r.status === 200 && r.data.member) return sendButtons(wa, '👋 You are already on Net365. To invite your own friends, reply *invite*.', [{ id: 'INVITE', title: '🎁 Invite friends' }, { id: 'MENU', title: 'Menu' }]);
  if (r.status !== 200 || !r.data.success) return sendButtons(wa, '👋 That invite code was not recognised, but you can still use Net365 and join any time.', [{ id: 'AIRTIME', title: 'Buy airtime' }, { id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  const who = r.data.referrer_first_name;
  return sendButtons(wa, `🎉 ${who ? `*${who}* invited you to Net365.` : 'You were invited to Net365.'}\nLink a free account and you both earn points. You can try airtime as a guest first.`, [{ id: 'LINK', title: 'Link account' }, { id: 'AIRTIME', title: 'Buy airtime' }, { id: 'MENU', title: 'Menu' }]);
}

async function ctShow(wa) {
  reset(wa);
  const c = await chatContact(wa, true);
  if (!c.linked) return sendButtons(wa, '🔓 Link a free Net365 account and I will remember your receipt number and email, so you never type them again.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  const src = { account: 'from your account', saved: 'saved in this chat', chat: 'this chat’s number' };
  const lines = [`📱 ${c.phone ? `*${ctMaskPhone(c.phone)}* (${src[c.phone_source] || 'on file'})` : '_none yet_'}`, `✉️ ${c.email ? `*${c.email_masked}* (${src[c.email_source] || 'on file'})` : '_none yet_'}`];
  const body = `🧾 *Your receipt details*\n\n${lines.join('\n')}\n\nI use these for airtime to *me*, education, cable TV, electricity and insurance, so you never type them. Change them any time.`;
  if (isTg(wa)) return tgSend(wa, body, [[{ text: '📱 Change number', callback_data: 'CT_SPHONE' }, { text: '✉️ Change email', callback_data: 'CT_SEMAIL' }], [{ text: c.phone_verified ? '✅ Number verified' : '📲 Verify my number (1 tap)', callback_data: 'CT_SHARE' }], [{ text: '🔎 Contact check', callback_data: 'CT_CHECK' }, { text: 'Menu', callback_data: 'MENU' }]]);
  return sendButtons(wa, body,
    [{ id: 'CT_SPHONE', title: '📱 Change number' }, { id: 'CT_SEMAIL', title: '✉️ Change email' }, { id: 'CT_CHECK', title: '🔎 Contact check' }]);
}
function ctAsk(wa, kind) {
  const s = getSession(wa); s.state = kind === 'phone' ? 'CT_PHONE' : 'CT_EMAIL';
  if (isTg(wa) && kind === 'phone') return tgSend(wa, '📱 Send the Nigerian phone number for receipts, like *08012345678*, or tap the button to share yours in one tap. Reply *back* to keep what you have.', [[{ text: '📲 Share my number', callback_data: 'CT_SHARE' }]]);
  return sendText(wa, kind === 'phone' ? '📱 Send the Nigerian phone number for receipts, like *08012345678*. Reply *back* to keep what you have.' : '✉️ Send the email address for receipts. Reply *back* to keep what you have.');
}
async function ctChange(wa) {
  const s = getSession(wa); const kind = ctFlow(s); if (!kind) return ctShow(wa);
  s.data.ctBack = kind;
  if (kind === 'ins') { s.state = 'CT_PICK'; return sendButtons(wa, 'What would you like to change for this payment?', [{ id: 'CT_PHONE', title: '📱 Phone number' }, { id: 'CT_EMAIL', title: '✉️ Email' }, { id: 'CT_BACK', title: 'Back' }]); }
  return ctAsk(wa, 'phone');
}
async function ctReturn(wa) {
  const s = getSession(wa); const back = s.data.ctBack; delete s.data.ctNew;
  if (back === 'svc' && s.data.svc) return svcConfirm(wa);
  if (back === 'ins' && s.data.ins) return insConfirm(wa);
  if (back === 'util') {
    s.state = 'UTILITY_CONFIRM';
    const po = await payOptions(wa, 'UTILITY_PAY'); if (po.length < 3) po.push(CT_BTN);
    return sendButtons(wa, `✅ Receipt number for this payment: *${ctMaskPhone(s.data.contactPhone || await ctPhone(wa))}*.\nTap *Pay* to continue.`, po);
  }
  return ctShow(wa);
}
async function ctTyped(wa, kind, value) {
  const s = getSession(wa);
  if (!s.data.ctBack) { // changed from "my contact": that is a deliberate save
    if (!(await ctRemember(wa, kind, value))) return sendText(wa, ctLastErr ? `⚠️ ${ctLastErr}` : '⚠️ I could not save that right now. Please try again in a moment.');
    await sendText(wa, `✅ Saved. Receipts now go to *${kind === 'phone' ? ctMaskPhone(value) : ctMaskEmail(value)}*.`);
    return ctShow(wa);
  }
  s.data.ctNew = { kind, value }; s.state = 'CT_KEEP';
  return sendButtons(wa, `Use *${kind === 'phone' ? ctMaskPhone(value) : ctMaskEmail(value)}* for this payment only, or remember it for next time?`, [{ id: 'CT_ONCE', title: 'Just this time' }, { id: 'CT_SAVE', title: 'Remember it' }]);
}
// Telegram "Share my number": Telegram itself vouches for the number, so it is saved VERIFIED on the account in one tap.
async function ctShareAsk(wa) {
  const s = getSession(wa); const back = s.data && s.data.ctBack; s.state = 'CT_SHARE'; s.data = { ctBack: back };
  return tgCall('sendMessage', {
    chat_id: tgId(wa), text: '📲 Tap the button below to share your number. Telegram vouches for it, so there is no code to type, and I will remember it for airtime to yourself, bills and receipts.',
    reply_markup: { keyboard: [[{ text: '📲 Share my number', request_contact: true }], [{ text: 'Cancel' }]], resize_keyboard: true, one_time_keyboard: true },
  }).catch((e) => { log('❌ contact share ask failed', e.message); });
}
async function ctShared(wa, msg) {
  if (!isTg(wa) || !msg.own) return sendText(wa, VF_ERR.not_own_contact);
  const r = await bot('/api/bot/contact/share', { wa, phone: msg.phone, own: true });
  ctCache.delete(wa);
  const back = getSession(wa).data && getSession(wa).data.ctBack;
  if (r.status === 200 && r.data && r.data.success) {
    if (r.data.phone) { const l = ctLocal.get(wa) || {}; l.phone = r.data.phone; ctLocal.set(wa, l); ctSaveLocal(); }
    reset(wa);
    await tgCall('sendMessage', { chat_id: tgId(wa), text: `✅ Number verified and saved${r.data.phone ? ' (' + ctMaskPhone(r.data.phone) + ')' : ''}. I will use it for airtime to yourself, bills and receipts, so you will not type it again.`, reply_markup: tgMainKeyboard(getLang(wa)) }).catch(() => {});
    return back ? undefined : ctShow(wa);
  }
  reset(wa);
  const code = r.data && r.data.error_code;
  if (code === 'link_required') return sendButtons(wa, '🔓 Link a free Net365 account first, then share your number.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  log('⚠️ contact share failed', mask(wa), r.status, code || '');
  return sendText(wa, VF_ERR[code] || `⚠️ I could not save that right now. Please try again in a moment.${r.status === 404 ? ' (The server needs the latest net365_chat_memory.py.)' : code ? ' (' + code + ')' : r.status ? ' (' + r.status + ')' : ''}`);
}
async function ctCheck(wa) {
    const r = await bot('/api/bot/contact/debug', { wa });
    const d = r.data || {};
    let why;
    if (r.status === 404 || r.status === 405) why = '❌ The Net365 server does not have the memory module. Put *net365_chat_memory.py* beside app.py, redeploy, and check the logs for "Chat contact memory ready".';
    else if (r.status !== 200 || !d.success) why = `⚠️ The Net365 server answered ${r.status || 'nothing'}. Check that WHATSAPP_BOT_SECRET matches on both services.`;
    else if (d.error) why = '⚠️ ' + d.error;
    else if (!(d.links || []).length) why = '🔓 This chat is not linked to any Net365 account. Reply *link*, sign in once, and the number will be remembered.';
    else if (d.guest) why = '✅ This chat works as a guest. Your number and email are remembered for this chat. Reply *link* to also keep them on a full account.';
    else if (!d.linked) why = (d.links || []).every((l) => l.guest) ? '🔓 This chat is only a guest chat, not linked to your account. Reply *link* to link your real account.' : '🔓 The link to your account is switched off. Reply *link* to link again.';
    else if (!d.phone) why = '✅ Linked to your account, but no phone number is saved on it. Reply *my contact* → Change number, once. (On Telegram you can tap Share my number.)';
    else why = `✅ Linked. Number found (${d.phone_source === 'saved' ? 'saved in chat' : 'from your account'}). Email ${d.email ? 'found (' + (d.email_source === 'saved' ? 'saved in chat' : 'from your account') + ')' : 'not found'}.`;
    const have = d.success ? `\n\nNumber on file: ${d.phone ? 'yes (' + (d.phone_source === 'saved' ? 'saved in chat' : d.phone_source === 'chat' ? 'this chat' : 'your account') + (d.phone_verified ? ', verified' : ', not verified yet') + ')' : 'no'}\nEmail on file: ${d.email ? 'yes' : 'no'}` : '';
    return sendText(wa, `🔎 *Contact check*\n\n${why}${have}\n\n_Bot build ${BOT_BUILD} · server memory build ${d.build || 'old (update net365_chat_memory.py)'}_`);
}

async function ctButton(wa, id) {
  const s = getSession(wa);
  if (id === 'CT_SHARE') return isTg(wa) ? ctShareAsk(wa) : ctAsk(wa, 'phone');
  if (id === 'CT_CHECK') return ctCheck(wa);
  if (id === 'CT_CHG') return ctChange(wa);
  if (id === 'CT_PHONE') return ctAsk(wa, 'phone');
  if (id === 'CT_EMAIL') return ctAsk(wa, 'email');
  if (id === 'CT_SPHONE') { reset(wa); return ctAsk(wa, 'phone'); }
  if (id === 'CT_SEMAIL') { reset(wa); return ctAsk(wa, 'email'); }
  if (id === 'CT_BACK') return ctReturn(wa);
  if ((id === 'CT_ONCE' || id === 'CT_SAVE') && s.data.ctNew) {
    const { kind, value } = s.data.ctNew;
    if (kind === 'phone') { if (s.data.svc) s.data.svc.phone = value; if (s.data.ins) s.data.ins.phone = value; s.data.contactPhone = value; }
    else if (s.data.ins) s.data.ins.d.email = value;
    if (id === 'CT_SAVE') await ctRemember(wa, kind, value);
    return ctReturn(wa);
  }
  return ctShow(wa);
}

async function svcStart(wa, service) {
  reset(wa);
  const s = getSession(wa);
  s.state = 'SVC_PRODUCT'; s.data = { svc: { service } };
  const lines = SVC_PRODUCTS[service].map((x, i) => `${i + 1}. ${x[1]}`).join('\n');
  return sendText(wa, `${SVC_TITLE[service]}\n\nWhat would you like?\n\n${lines}\n\nReply with a number, or *cancel*.`);
}

async function svcAskAccount(wa) {
  const s = getSession(wa); const v = s.data.svc;
  const p = v.product;
  s.state = 'SVC_ACCOUNT';
  if (['dstv', 'gotv', 'startimes'].includes(p)) { v.kind = 'smartcard'; return sendText(wa, `📟 Send the *${svcLabel('tv', p)} smartcard / IUC number* (the long number on your decoder or bill).`); }
  if (p === 'jamb') { v.kind = 'profile'; return sendText(wa, `🆔 Send the candidate's *JAMB profile code* (from the JAMB website / registration).`); }
  v.kind = 'phone';
  const what = p === 'showmax' ? 'the phone number on the *Showmax* account' : (v.service === 'data' ? 'the phone number to receive the data' : 'the phone number for this PIN');
  return sendText(wa, `📱 Send ${what} (e.g. 08012345678).`);
}

async function svcLoadPlans(wa) {
  const v = getSession(wa).data.svc;
  const r = v.service === 'data' ? await net365Get('/api/data/plans', { network: v.product }) : await net365Get('/api/services/catalog', { product: v.product });
  const plans = (r.data && r.data.plans) || [];
  if (r.status !== 200 || !plans.length) return null;
  return plans.slice().sort((a, b) => a.price - b.price);
}

async function svcShowPlans(wa) {
  const s = getSession(wa); const v = s.data.svc;
  if (!v.plans) {
    const plans = await svcLoadPlans(wa);
    if (!plans) { reset(wa); return sendText(wa, `⚠️ I could not load the plans right now. You have not been charged. Please try again in a few minutes.`); }
    v.plans = plans; v.page = 0;
  }
  const pages = Math.ceil(v.plans.length / SVC_PAGE);
  v.page = ((v.page % pages) + pages) % pages;
  const from = v.page * SVC_PAGE;
  const lines = v.plans.slice(from, from + SVC_PAGE).map((p, i) => `${from + i + 1}. ${String(p.name).slice(0, 60)}: *${naira(p.price)}*`).join('\n');
  s.state = 'SVC_PLAN';
  return sendText(wa, `${v.mode === 'change' ? '🔄 *Pick the new bouquet*' : '📋 *Choose a plan*'} (${v.page + 1}/${pages})\n\n${lines}\n\nReply with a number${pages > 1 ? ', *more* for the next page' : ''}, or *cancel*.`);
}

async function svcConfirm(wa) {
  const s = getSession(wa); const v = s.data.svc;
  if (!v.phone) {
    v.phone = await ctPhone(wa);
    if (!v.phone) { s.state = 'SVC_PHONE'; return sendText(wa, `📱 Which *phone number* should the receipt and confirmation be linked to? (e.g. 08012345678)`); }
  }
  const renew = v.mode === 'renew';
  const amount = renew ? v.renewal : v.plan.price;
  const fee = v.product === 'jamb' ? 0 : feeFor(amount);
  v.amount = amount; v.fee = fee;
  if (v.schedule) {
    // Scheduling, not buying: keep the details and ask how often. The hub re-checks the price before every run.
    const label = svcLabel(v.service, v.product);
    Object.assign(s.data, {
      schedBill: true, schedSvc: true, amount, billerName: renew ? `${label} renewal` : `${label} ${v.plan.name}`.slice(0, 60),
      subscriberAccount: v.kind === 'phone' ? v.phone : v.account,
    });
    s.state = 'SCH_FREQ';
    return sendButtons(wa, `📺 *${label}*${v.customer ? ` · ${v.customer}` : ''}\n${renew ? 'Renew current bouquet' : v.plan.name}: *${naira(amount)}* today.\n\nHow often should I remind you? I re-check the price a few hours before each one and tell you if it goes up or down.`,
      [{ id: 'SCHF_weekly', title: 'Every week' }, { id: 'SCHF_monthly', title: 'Every month' }]);
  }
  const rows = [['Service', svcLabel(v.service, v.product)]];
  if (v.customer) rows.push(['Name', v.customer]);
  if (v.kind === 'smartcard') rows.push(['Smartcard', v.account]);
  if (v.kind === 'profile') rows.push(['Profile', v.account]);
  if (v.kind === 'phone') rows.push(['Phone', v.account]);
  rows.push(['Plan', renew ? 'Renew current bouquet' : v.plan.name]);
  rows.push(['Price', naira(amount)], ['Fee', fee ? naira(fee) : 'none']);
  if (v.phone) rows.push(['Receipt to', ctMaskPhone(v.phone)]);
  s.state = 'SVC_CONFIRM';
  return sendButtons(wa, `🧾 *Please check*\n\n${card('Order', rows, ['TOTAL', naira(amount + fee)])}\nPay by card or bank transfer. I'll send your ${v.service === 'education' ? 'PIN' : 'confirmation'} here once it's done.`,
    [{ id: 'SVC_PAY', title: 'Pay' }, CT_BTN, { id: 'MENU', title: 'Cancel' }]);
}

async function svcVerifyCall(wa, product, code, variation) {
  const a = await authFor(wa);
  if (a.status !== 200 || !a.data.token) { reset(wa); await sendText(wa, authFailText(a)); return null; }
  try { return await asUser(a.data.token, 'POST', '/api/services/verify', { product, billers_code: code, variation_code: variation || '' }); }
  finally { revoke(a.data.token); }
}

async function svcPay(wa) {
  const v = getSession(wa).data.svc;
  return startPayment(wa, '/api/services/checkout', {
    service: v.service, product: v.product, variation_code: v.plan ? v.plan.code : '', billers_code: v.account || '', phone: v.phone,
    subscription_type: v.mode === 'renew' ? 'renew' : (v.mode === 'change' ? 'change' : ''), quantity: 1,
    source: isTg(wa) ? 'telegram' : 'whatsapp', return_url: `${NET365_PUBLIC_URL}/payment/success`,
  }, `🚀 *Final step!*\n\n${card('Pay', [['For', `${svcLabel(v.service, v.product)}${v.plan ? ' · ' + String(v.plan.name).slice(0, 40) : ''}`]], ['PAY', naira(v.amount + v.fee)])}\nBy card or bank transfer. I'll message you here when it goes through.`);
}

// ---- Motor insurance (VTpass third-party). Cover options and the premium come from the server; the server re-checks every field.
const INS_FIELDS = [
  ['Insured_Name', "the *owner's full name*", /^[A-Za-z][A-Za-z .'-]{2,59}$/],
  ['Plate_Number', 'the *plate number* (e.g. ABC123XY)', /^[A-Za-z0-9][A-Za-z0-9 -]{3,11}$/],
  ['Chasis_Number', 'the *chassis number (VIN)*: letters and digits only, no spaces', /^[A-Za-z0-9]{5,25}$/],
  ['vehicle_Make', 'the *vehicle make* (e.g. Toyota)', /^[A-Za-z0-9][A-Za-z0-9 .-]{1,29}$/],
  ['vehicle_Model', 'the *vehicle model* (e.g. Corolla)', /^[A-Za-z0-9][A-Za-z0-9 .-]{0,29}$/],
  ['vehicle_Color', 'the *colour*', /^[A-Za-z][A-Za-z \/-]{1,29}$/],
  ['YearofMake', 'the *year the vehicle was made* (e.g. 2018)', /^(19[89]\d|20\d\d)$/],
  ['engine_capacity', 'the *engine size in cc* (e.g. 1600)', /^\d{3,5}$/],
  ['state', 'the *state* where the vehicle is registered', /^[A-Za-z][A-Za-z .-]{1,39}$/],
  ['lga', 'the *local government area*', /^[A-Za-z][A-Za-z .\/-]{1,39}$/],
  ['email', 'your *email address* (your certificate is sent here)', /^[^@\s]{1,64}@[^@\s]{1,120}\.[A-Za-z]{2,}$/],
];

async function insStart(wa) {
  reset(wa);
  const r = await net365Get('/api/insurance/products');
  const prod = r.status === 200 && r.data && r.data.success && r.data.products && r.data.products[0];
  const plans = prod && (prod.plans || []).slice().sort((a, b) => a.price - b.price);
  if (!plans || !plans.length) return sendText(wa, '⚠️ Motor insurance is not available right now. You have not been charged. Please try again later.');
  const s = getSession(wa);
  s.state = 'INS_PLAN'; s.data = { ins: { product: prod.product, plans, d: {}, i: 0 } };
  const lines = plans.map((p, i) => `${i + 1}. ${String(p.name).slice(0, 50)}: *${naira(p.price)}*`).join('\n');
  return sendText(wa, `🛡️ *Motor insurance (third-party)*\n\nThis is the legal minimum cover. Choose your vehicle type:\n\n${lines}\n\nReply with a number, or *cancel*.`);
}

async function insAsk(wa) {
  const s = getSession(wa); const v = s.data.ins;
  s.state = 'INS_FIELD';
  const f = INS_FIELDS[v.i];
  if (f[0] === 'email') { const em = await ctEmail(wa); if (em) { v.d.email = em; v.i += 1; return insConfirm(wa); } } // the email on the account: no typing
  const head = v.i === 0 ? 'Enter the details exactly as on the vehicle papers. They go on the policy and cannot be changed afterwards.\n\n' : '';
  return sendText(wa, `${head}(${v.i + 1}/${INS_FIELDS.length}) Send ${f[1]}.`);
}

async function insConfirm(wa) {
  const s = getSession(wa); const v = s.data.ins;
  if (!v.phone) {
    v.phone = await ctPhone(wa);
    if (!v.phone) { s.state = 'INS_PHONE'; return sendText(wa, '📱 Which *phone number* should the receipt be linked to? (e.g. 08012345678)'); }
  }
  const fee = feeFor(v.plan.price);
  v.amount = v.plan.price; v.fee = fee;
  const d = v.d;
  s.state = 'INS_CONFIRM';
  return sendButtons(wa, `🧾 *Please check carefully*\n\n${card('Policy', [['Cover', `Third-party · ${String(v.plan.name).slice(0, 30)}`], ['Owner', d.Insured_Name], ['Plate', d.Plate_Number.toUpperCase()],
    ['Chassis', d.Chasis_Number.toUpperCase()], ['Vehicle', `${d.vehicle_Make} ${d.vehicle_Model}, ${d.vehicle_Color}, ${d.YearofMake}`], ['Engine', `${d.engine_capacity} cc`],
    ['Where', `${d.lga}, ${d.state}`], ['Email', d.email], ['Receipt to', ctMaskPhone(v.phone)], ['Premium', naira(v.amount)], ['Fee', fee ? naira(fee) : 'none']], ['TOTAL', naira(v.amount + fee)])}\nBy tapping *Pay* you confirm these details are correct and accept the insurance terms: ${NET365_PUBLIC_URL}/terms`,
    [{ id: 'INS_PAY', title: 'Pay' }, CT_BTN, { id: 'MENU', title: 'Cancel' }]);
}

async function insStep(wa, msg, raw) {
  const s = getSession(wa); const v = s.data.ins;
  if (!v) { reset(wa); return sendText(wa, 'Let us start again. Type *menu*.'); }
  switch (s.state) {
    case 'INS_PLAN': {
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > v.plans.length) return sendText(wa, '❌ Reply with one of the numbers shown, or *cancel*.');
      v.plan = v.plans[n - 1];
      return insAsk(wa);
    }
    case 'INS_FIELD': {
      const f = INS_FIELDS[v.i];
      const val = raw.replace(/\s+/g, ' ').trim();
      if (!f[2].test(val)) return sendText(wa, `❌ That does not look right. Send ${f[1]}, or *cancel*.`);
      v.d[f[0]] = val; v.i += 1;
      return v.i < INS_FIELDS.length ? insAsk(wa) : insConfirm(wa);
    }
    case 'INS_PHONE': {
      const ph = svcPhone(raw.replace(/\s+/g, ''));
      if (!ph) return sendText(wa, '❌ That does not look like a Nigerian phone number. Send it like 08012345678, or *cancel*.');
      v.phone = ph; await ctAutoSave(wa, 'phone', ph);
      return insConfirm(wa);
    }
    case 'INS_CONFIRM': {
      if (msg.id !== 'INS_PAY' && !/^(pay|confirm|yes)$/i.test(raw)) return sendText(wa, 'Tap *Pay* to continue, or reply *cancel*.');
      return startPayment(wa, '/api/insurance/checkout', {
        product: v.product, variation_code: v.plan.code, details: v.d, phone: v.phone, accept: true,
        source: isTg(wa) ? 'telegram' : 'whatsapp', return_url: `${NET365_PUBLIC_URL}/payment/success`,
      }, `🚀 *Final step!*\n\n${card('Pay', [['For', `Motor insurance · ${String(v.plan.name).slice(0, 30)}`]], ['PAY', naira(v.amount + v.fee)])}\nBy card or bank transfer. Your certificate is sent here and by email once the insurer issues it.`);
    }
    default:
      reset(wa); return sendText(wa, 'Let us start again. Type *menu*.');
  }
}

/** One step of the services flow. Returns true when it handled the message. */
async function svcStep(wa, msg, raw) {
  const s = getSession(wa); const v = s.data.svc;
  if (!v) { reset(wa); return sendText(wa, 'Let us start again. Type *menu*.'); }
  switch (s.state) {
    case 'SVC_PRODUCT': {
      const list = SVC_PRODUCTS[v.service]; const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > list.length) return sendText(wa, '❌ Reply with one of the numbers shown, or *cancel*.');
      v.product = list[n - 1][0];
      // JAMB: the profile check depends on the exam type (UTME with or without mock), so the PIN type is chosen FIRST,
      // then the profile code is verified against that type. Asking the profile first checked every profile as "no mock".
      if (v.product === 'jamb') return svcShowPlans(wa);
      return svcAskAccount(wa);
    }
    case 'SVC_ACCOUNT': {
      const typed = raw.replace(/\s+/g, '');
      if (v.kind === 'phone') {
        const ph = svcPhone(typed);
        if (!ph) return sendText(wa, '❌ That does not look like a Nigerian phone number. Send it like 08012345678, or *cancel*.');
        v.account = ph; v.phone = ph;
        return svcShowPlans(wa);
      }
      if (!/^\d{6,16}$/.test(typed)) return sendText(wa, `❌ That number does not look right. Check it and send it again, or *cancel*.`);
      v.account = typed;
      if (v.kind === 'profile') {
        await sendText(wa, '🔎 Checking the profile…');
        const r = await svcVerifyCall(wa, v.product, typed, v.plan && v.plan.code);
        if (!r) return;
        if (r.status !== 200 || !r.data.success) { s.state = 'SVC_ACCOUNT'; return sendText(wa, `❌ ${(r.data && (r.data.message || r.data.error)) || 'I could not verify that profile.'}\nNo payment has been made. Send the correct code or *cancel*.`); }
        v.customer = r.data.name;
        return svcConfirm(wa);
      }
      await sendText(wa, '🔎 Checking the smartcard…');
      const r = await svcVerifyCall(wa, v.product, typed);
      if (!r) return;
      if (r.status !== 200 || !r.data.success) return sendText(wa, `❌ ${(r.data && (r.data.message || r.data.error)) || 'I could not verify that smartcard.'}\nNo payment has been made. Send the correct number or *cancel*.`);
      v.customer = r.data.name;
      const d = r.data;
      const info = `✅ *Found it*\n\nName: ${d.name}${d.status ? `\nStatus: ${d.status}` : ''}${d.bouquet ? `\nCurrent plan: ${d.bouquet}` : ''}${d.due_date ? `\nDue date: ${d.due_date}` : ''}${d.balance != null ? `\nBalance: ${naira(d.balance)}` : ''}`;
      if (['dstv', 'gotv'].includes(v.product)) {
        v.renewal = Number(d.renewal_amount) || 0;
        s.state = 'SVC_MODE';
        const btns = [];
        if (v.renewal > 0) btns.push({ id: 'SVC_RENEW', title: clip(`Renew ${nairaShort(v.renewal)}`, 20) });
        btns.push({ id: 'SVC_CHANGE', title: 'Change bouquet' }, { id: 'MENU', title: 'Cancel' });
        return sendButtons(wa, `${info}\n\nWhat would you like to do?`, btns);
      }
      await sendText(wa, info);
      return svcShowPlans(wa);
    }
    case 'SVC_MODE': {
      if (msg.id === 'SVC_RENEW' && v.renewal > 0) { v.mode = 'renew'; v.plan = null; return svcConfirm(wa); }
      if (msg.id === 'SVC_CHANGE') { v.mode = 'change'; return svcShowPlans(wa); }
      return sendText(wa, 'Please tap *Renew* or *Change bouquet*, or reply *cancel*.');
    }
    case 'SVC_PLAN': {
      if (/^(more|next)$/i.test(raw)) { v.page += 1; return svcShowPlans(wa); }
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > v.plans.length) return sendText(wa, '❌ Reply with a plan number from the list, *more*, or *cancel*.');
      v.plan = v.plans[n - 1];
      if (v.product === 'jamb' && !v.account) return svcAskAccount(wa);
      return svcConfirm(wa);
    }
    case 'SVC_PHONE': {
      const ph = svcPhone(raw.replace(/\s+/g, ''));
      if (!ph) return sendText(wa, '❌ Send a Nigerian phone number like 08012345678, or *cancel*.');
      v.phone = ph; await ctAutoSave(wa, 'phone', ph);
      return svcConfirm(wa);
    }
    case 'SVC_CONFIRM': {
      if (msg.id !== 'SVC_PAY' && !/^(pay|confirm|yes)$/i.test(raw)) return sendText(wa, 'Tap *Pay* to continue, or reply *cancel*.');
      return svcPay(wa);
    }
  }
  return sendText(wa, 'Let us start again. Type *menu*.');
}

async function sendLanguagePicker(to) {
  const text = i18n.tr(getLang(to), 'lang.pick');
  const list = i18n.LANGS.filter((l) => i18n.isLang(l.code));
  if (isTg(to)) return tgSend(to, text, tgRows(list.map((l) => ({ id: 'LANG_' + l.code, title: `${l.flag} ${l.name}` })), 2));
  try {
    await graph({
      to, type: 'interactive',
      interactive: { type: 'list', body: { text: beautify(text).slice(0, 1024) }, action: { button: clip(i18n.tr(getLang(to), 'm.lang').replace(/^\S+\s/, ''), 20), sections: [{ title: clip(i18n.tr(getLang(to), 'm.lang').replace(/^\S+\s/, ''), 24), rows: list.map((l) => ({ id: 'LANG_' + l.code, title: clip(`${l.flag} ${l.name}`, 24) })) }] } },
    });
  } catch (e) {
    log('⚠️ language list failed, using text', mask(to), e.response?.data?.error?.message || e.message);
    await sendText(to, `${text}\n\n${list.map((l) => `• *language ${l.code}*  ${l.flag} ${l.name}`).join('\n')}`);
  }
}

// ---- Welcome: built from what is REALLY switched on (never advertises wallet, data, bulk or API features the bot does not have).
// First visit gets the full welcome; after that a short one. Bulk recharge and business tools are pointed to the website.
const WELCOME_STORE = LANG_STORE === 'memory' ? 'memory' : nodePath.join(nodePath.dirname(LANG_STORE), 'welcome-seen.json');
const welcomeSeen = new Set();
if (WELCOME_STORE !== 'memory') { try { for (const k of JSON.parse(fsLang.readFileSync(WELCOME_STORE, 'utf8'))) welcomeSeen.add(String(k)); } catch (_) { /* none yet */ } }
let welcomeTimer = null;
function saveWelcome() {
  if (welcomeTimer || WELCOME_STORE === 'memory') return;
  welcomeTimer = setTimeout(() => {
    welcomeTimer = null;
    try { fsLang.mkdirSync(nodePath.dirname(WELCOME_STORE), { recursive: true }); fsLang.writeFileSync(WELCOME_STORE, JSON.stringify([...welcomeSeen].slice(-50000))); } catch (e) { log('⚠️ could not save welcome list:', e.message); }
  }, 500);
  welcomeTimer.unref();
}
const siteUrl = () => (/^https:\/\//.test(NET365_PUBLIC_URL) && !/(localhost|127\.0\.0\.1)/.test(NET365_PUBLIC_URL) ? NET365_PUBLIC_URL : '');
function welcomeText(wa, linked) {
  const L = (k, v) => T(wa, k, v);
  const feats = [L('wf.airtime')];
  if (linked) {
    if (INTL_VISIBLE) feats.push(L('wf.intl'));
    if (BOT_UTILITY_ENABLED) feats.push(L('wf.bills'));
    feats.push(L('wf.gift'), L('wf.sched'), L('wf.spend'));
    if (WALLET_ENABLED) feats.push(L('wf.wallet'));
  }
  const web = L('wf.web') + (siteUrl() ? '\n' + siteUrl() : '');
  const build = (withTry, withIntro) => [L('wf.title'), withIntro ? L('wf.intro') : '', `${L('wf.head')}\n${feats.join('\n')}`, linked ? '' : L('wf.guest'), web, withTry ? L('wf.try') : '', L('wf.ask')].filter(Boolean).join('\n\n');
  let t = build(true, true);
  if (!isTg(wa) && Array.from(t).length > 950) t = build(false, true); // WhatsApp list bodies hold 1024 characters
  if (!isTg(wa) && Array.from(t).length > 950) t = build(false, false);
  return t;
}

async function sendMenu(to, intro) {
  const lang = getLang(to);
  const { R, MAIN: MAIN_DEFAULT } = menuSets(lang);
  const MAIN = navApply(MAIN_DEFAULT, await navOrder(to));
  if (isTg(to)) {
    const kb = tgRows(MAIN, 2); kb.push([{ text: R.MORE.title, callback_data: 'MORE' }]);
    if (MINI_APP_URL) kb.unshift([{ text: i18n.tr(lang, 'ui.openapp'), web_app: { url: MINI_APP_URL } }]);
    return tgSend(to, intro, kb);
  }
  // WhatsApp lists hold 10 rows in total
  const sections = [
    { title: clip(i18n.tr(lang, 'sec.pay'), 24), rows: MAIN.map(waRow) },
    { title: clip(i18n.tr(lang, 'sec.more'), 24), rows: [R.MORE].map(waRow) },
  ];
  try {
    await graph({
      to, type: 'interactive',
      interactive: {
        type: 'list',
        body: { text: beautify(intro).slice(0, 1024) },
        action: { button: clip(i18n.tr(lang, 'ui.openmenu'), 20), sections },
      },
    });
  } catch (e) {
    log('⚠️ list failed, using text', mask(to), e.response?.data?.error?.message || e.message);
    await sendText(to, `${intro}\n\nType a command: *airtime*, *bills*, *gift cards*, *spending*, *schedules*, *history*, *saved*, *link*, *language* or *help*.`);
  }
}

// ---------------------------------------------------------------------------
// SESSION STATE (in memory; use Redis if you run more than one bot instance)
// ---------------------------------------------------------------------------
const sessions = new Map();
const seen = new Map();        // message id -> time (Meta retries deliveries)
const rate = new Map();        // number -> [timestamps]
const queues = new Map();      // number -> promise chain (one message at a time per user)

function getSession(wa) {
  let s = sessions.get(wa);
  if (!s || Date.now() - s.t > SESSION_TTL_MS) s = { state: 'IDLE', data: {}, t: Date.now() };
  s.t = Date.now();
  sessions.set(wa, s);
  return s;
}
const reset = (wa) => sessions.set(wa, { state: 'IDLE', data: {}, t: Date.now() });

setInterval(() => {
  const now = Date.now();
  for (const [k, s] of sessions) if (now - s.t > SESSION_TTL_MS) sessions.delete(k);
  for (const [k, t] of seen) if (now - t > 60 * 60 * 1000) seen.delete(k);
  for (const [k, arr] of rate) { const a = arr.filter((x) => now - x < 60000); a.length ? rate.set(k, a) : rate.delete(k); }
}, 60 * 1000).unref();

function tooFast(wa) {
  const now = Date.now();
  const arr = (rate.get(wa) || []).filter((t) => now - t < 60000);
  arr.push(now); rate.set(wa, arr);
  return arr.length > MSG_PER_MINUTE;
}

// ---------------------------------------------------------------------------
// HELPERS
// ---------------------------------------------------------------------------
const naira = (n) => `₦${Number(n || 0).toLocaleString('en-NG', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}`;
const EMAIL_RE = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
/** "Step 2 of 4" progress trail so the flow feels like levels, not a form. */
// ---- Telegram Mini App (Telegram only). Needs a PUBLIC https URL of THIS bot service, e.g. https://bot.example.com/app ----
const MINI_APP_URL = /^https:\/\//.test(String(env('MINI_APP_URL', ''))) ? String(env('MINI_APP_URL', '')).replace(/\/+$/, '') : '';
const MINI_APP_MAX_AGE_S = Number(env('MINI_APP_MAX_AGE_S', 3600));
const BOT_STYLE = String(env('BOT_STYLE', 'brand')).toLowerCase(); // set BOT_STYLE=plain to switch the branded look off
/** Every message gets the same branded header strip. A leading *bold title* line becomes the header title. */
// NEXUS tone: status is shown with glyphs and words, never decorative emoji at the start of a line.
const DECOR = /^(?:[ \t]*)(?:❌|⚠️|⚠|⏳|🔒|🔓|📣|💡|📱|🔗|🧾|📧|🔐|💳|🎉|✅|👋|🎁|🔎|📦|🏪|⛔|📊|🎯|✨|💰|ℹ️)[ \t]*/gmu;
const calm = (t) => String(t).replace(DECOR, '');
function beautify(text) {
  const t = calm(text);
  if (BOT_STYLE === 'plain' || t.includes('```') || t.includes('◆')) return t;
  const m = t.match(/^([^\n*]{0,6}?)\*([^*\n]{2,60})\*[ \t]*(?:\n|$)/);
  const title = m ? `${m[1].trim()} ${m[2]}`.trim() : '';
  const rest = m ? t.slice(m[0].length).replace(/^\n+/, '') : t;
  const rule = '─'.repeat(24);
  return `\`\`\`\n◆ NET365${title ? ` · ${title}` : ''}\n${rule}\n\`\`\`\n${rest}`;
}
/** Receipt-style card (monospace block, renders on both Telegram and WhatsApp). rows = [[label, value], ...] */
function card(title, rows, total) {
  const list = rows.filter((r) => r && r[1] !== undefined && r[1] !== null && r[1] !== '');
  const w = Math.max(...list.map((r) => String(r[0]).length), total ? String(total[0]).length : 0) + 2;
  const fmt = ([k, v]) => `${String(k).padEnd(w)}${v}`;
  const head = `◆ NET365 · ${String(title).toUpperCase()}`;
  const body = list.map(fmt);
  const last = total ? fmt(total) : '';
  const rule = '─'.repeat(Math.max(24, Math.min(34, Math.max(head.length, ...body.map((l) => l.length), last.length))));
  return ['```', head, rule, ...body, ...(total ? [rule, last] : []), '```'].join('\n');
}
// NEXUS status vocabulary: one glyph + one word everywhere (success / pending / failed)
const STATUS = { ok: '● Successful', wait: '◐ Pending', fail: '○ Failed' };
const trail = (n, total = 4, lang = 'en') => `${'▰'.repeat(n)}${'▱'.repeat(total - n)}  ${i18n.tr(lang, 'step', { n, t: total })}`;
const publicHttps = (u) => /^https:\/\//.test(u) && !/(localhost|127\.0\.0\.1)/.test(u);
const QUICK_AMOUNTS = [100, 200, 500, 1000, 2000, 5000];

// ---- International airtime (off by default; Stripe + Reloadly). Set INTL_ENABLED=true to switch on. ----
const INTL_ENABLED = String(env('INTL_ENABLED', 'true')).toLowerCase() === 'true';
const INTL_MAX_MULT = Number(env('INTL_MAX_MULT', 100)); // max = currency minimum x this (USD 1 x 100 = $100)
const COUNTRIES = [
  ['GH', 'Ghana', '🇬🇭', '233'], ['KE', 'Kenya', '🇰🇪', '254'], ['ZA', 'South Africa', '🇿🇦', '27'],
  ['UG', 'Uganda', '🇺🇬', '256'], ['TZ', 'Tanzania', '🇹🇿', '255'], ['GB', 'United Kingdom', '🇬🇧', '44'],
  ['US', 'United States', '🇺🇸', '1'], ['CA', 'Canada', '🇨🇦', '1'], ['FR', 'France', '🇫🇷', '33'],
  ['DE', 'Germany', '🇩🇪', '49'], ['ES', 'Spain', '🇪🇸', '34'], ['IT', 'Italy', '🇮🇹', '39'],
  ['IE', 'Ireland', '🇮🇪', '353'], ['NL', 'Netherlands', '🇳🇱', '31'], ['AU', 'Australia', '🇦🇺', '61'],
  ['IN', 'India', '🇮🇳', '91'], ['PH', 'Philippines', '🇵🇭', '63'],
  ['CM', 'Cameroon', '🇨🇲', '237'], ['RW', 'Rwanda', '🇷🇼', '250'], ['SZ', 'Eswatini', '🇸🇿', '268'], ['YE', 'Yemen', '🇾🇪', '967'],
].map(([cc, name, flag, dial]) => ({ cc, name, flag, dial }));
// Customers just type the number and Net365 works out local vs foreign, the country and the network, so the "Airtime abroad" menu
// entries are hidden by default. Typing "abroad" still works. Set INTL_MENU_VISIBLE=true to show them again.
// The short list above is only the favourites. The full list (every country Net365 sells airtime to) comes from the Net365 server.
const flagOf = (cc) => { try { return String.fromCodePoint(...[...cc].map((ch) => 0x1F1E6 + ch.charCodeAt(0) - 65)); } catch (_) { return '🌍'; } };
let COUNTRIES_LOADED_AT = 0;
async function loadCountries() {
  try {
    const r = await net365Get('/api/countries');
    const list = Array.isArray(r.data) ? r.data : Array.isArray(r.data && r.data.countries) ? r.data.countries : [];
    if (r.status !== 200 || !list.length) return;
    const have = new Set(COUNTRIES.map((c) => c.cc));
    let added = 0;
    for (const c of list) {
      const cc = String(c.isoName || c.iso || c.code || '').toUpperCase();
      if (!/^[A-Z]{2}$/.test(cc) || cc === 'NG' || have.has(cc)) continue;
      const dial = String((c.callingCodes && c.callingCodes[0]) || '').replace(/\D/g, '');
      COUNTRIES.push({ cc, name: String(c.name || regionName(cc)), flag: flagOf(cc), dial: dial || '', extra: true }); have.add(cc); added++;
    }
    if (added) { DIAL_SORTED = [...COUNTRIES].filter((x) => x.dial).sort((a, b) => b.dial.length - a.dial.length); log(`🌍 countries loaded: ${COUNTRIES.length} (+${added})`); }
    COUNTRIES_LOADED_AT = Date.now();
  } catch (e) { log('⚠️ could not load the full country list:', e.message); }
}
const INTL_VISIBLE = INTL_ENABLED && String(env('INTL_MENU_VISIBLE', 'false')).toLowerCase() === 'true';

// Services in the Bills & services hub that are backed by the VTpass products.
//   SVC_DATA / SVC_EDU / SVC_INSURANCE = off (hidden) | soon (shown, "coming soon") | live (open).
// A service only opens when its purchase flow exists in this bot. Add its key to SVC_BUILT when that flow ships; until
// then "live" safely behaves like "soon", so nobody can be sent into a flow that does not exist or be charged for it.
const SVC_DEFAULTS = { DATA: 'soon', EDU: 'live', INSURANCE: 'off', TV: 'live' };
// TV = the VTpass TV flow (DStv/GOtv/StarTimes/Showmax). 'live' replaces the older cable-biller list; otherwise that older flow stays.
const SVC_BUILT = new Set(['DATA', 'EDU', 'TV', 'INSURANCE']);
const svcState = (k) => {
  const v = String(env('SVC_' + k, SVC_DEFAULTS[k] || 'off')).toLowerCase();
  const st = ['off', 'soon', 'live'].includes(v) ? v : 'soon';
  return st === 'live' && !SVC_BUILT.has(k) ? 'soon' : st;
};
const svcVisible = (k) => svcState(k) !== 'off';
// Country detection for ANY number. Optional: `npm i libphonenumber-js`. Without it the built-in dial-code table above is used.
let LPN = null;
try { LPN = require('libphonenumber-js/min'); } catch (e) { /* not installed: fall back to the table */ }
const LPN_FOLD = { GG: 'GB', JE: 'GB', IM: 'GB' }; // Channel Islands and Isle of Man are served as UK numbers
function lpnCountry(plus) {
  if (!LPN) return null;
  try {
    const p = LPN.parsePhoneNumberFromString(plus);
    if (p && p.country && (p.isValid() || p.isPossible())) return { cc: LPN_FOLD[p.country] || p.country };
  } catch (e) { /* ignore */ }
  return null;
}
const regionName = (cc) => { try { return new Intl.DisplayNames(['en'], { type: 'region' }).of(cc) || cc; } catch (e) { return cc; } };
const ALIASES = { uk: 'GB', england: 'GB', britain: 'GB', 'great britain': 'GB', usa: 'US', america: 'US', 'u.s.': 'US', uae: 'AE' };
function findCountry(text) {
  const t = String(text || '').trim().toLowerCase();
  if (!t) return null;
  if (ALIASES[t]) return COUNTRIES.find((c) => c.cc === ALIASES[t]) || null;
  return COUNTRIES.find((c) => c.cc.toLowerCase() === t || c.name.toLowerCase() === t) || COUNTRIES.find((c) => t.length >= 3 && c.name.toLowerCase().startsWith(t)) || COUNTRIES.find((c) => t.length >= 5 && c.name.toLowerCase().includes(t)) || null;
}
/** "+233 24 123 4567" -> { country, national } using the longest matching dial code (+1 resolves to US). */
function countryFromPlus(text) {
  const raw = String(text || '').trim();
  if (!raw.startsWith('+')) return null;
  const d = raw.replace(/\D/g, '');
  const c = [...COUNTRIES].filter((x) => x.dial).sort((a, b) => b.dial.length - a.dial.length).find((x) => d.startsWith(x.dial));
  return c ? { country: c, national: d.slice(c.dial.length).replace(/^0+/, '') } : null;
}
function intlNational(country, input) {
  let d = String(input || '').replace(/\D/g, '');
  if (d.startsWith(country.dial) && d.length > country.dial.length + 6) d = d.slice(country.dial.length);
  d = d.replace(/^0+/, '');
  const ok = (country.dial === '1') ? d.length === 10 : (d.length >= 6 && d.length <= 11);
  return ok ? d : null;
}
const moneyIn = (cur, n) => `${cur.symbol}${Number(n || 0).toLocaleString('en-US', { minimumFractionDigits: cur.decimals === 0 ? 0 : 2, maximumFractionDigits: cur.decimals === 0 ? 0 : 2 })}`;
function parseMoney(text) {
  const t = String(text).toLowerCase().replace(/[$£€₦,\s]/g, '').replace(/[a-z]{3}$/, '');
  const m = t.match(/^(\d+(?:\.\d+)?)(k)?$/);
  if (!m) return null;
  const v = parseFloat(m[1]) * (m[2] ? 1000 : 1);
  return Number.isFinite(v) ? Math.round(v * 100) / 100 : null;
}

const QUIZ = [
  { q: 'How many kobo make one naira?', o: ['10', '100', '1,000'], a: 1, why: '100 kobo = ₦1.' },
  { q: 'Lagos sits on the coast of which ocean?', o: ['Atlantic', 'Indian', 'Pacific'], a: 0, why: 'The Atlantic Ocean.' },
  { q: 'In a data plan, "GB" stands for…', o: ['Giga-bundle', 'Gigabyte', 'Great byte'], a: 1, why: 'Gigabyte, about a thousand megabytes.' },
  { q: 'Which is the most populous country in Africa?', o: ['Nigeria', 'Egypt', 'Kenya'], a: 0, why: 'Nigeria, with over 200 million people.' },
  { q: 'What does "USSD" help you do on any phone?', o: ['Use codes like *123# with no data', 'Edit photos', 'Charge faster'], a: 0, why: 'USSD codes work without internet.' },
];

/** 08031234567 | +2348031234567 | 2348031234567 | 8031234567  ->  8031234567 (10-digit national) */
function nigerianNational(input, selfWa) {
  let d = String(input).replace(/\D/g, '');
  if (/^(me|my number|this)$/i.test(String(input).trim()) && selfWa) d = selfWa;
  if (d.startsWith('234')) d = d.slice(3);
  if (d.startsWith('0')) d = d.slice(1);
  return /^[789][01]\d{8}$/.test(d) ? d : null;
}

function parseAmount(text) {
  const t = String(text).toLowerCase().replace(/[₦,\s]|ngn|naira/g, '');
  const m = t.match(/^(\d+(?:\.\d+)?)(k)?$/);
  if (!m) return null;
  const v = parseFloat(m[1]) * (m[2] ? 1000 : 1);
  return Number.isFinite(v) ? Math.round(v * 100) / 100 : null;
}

const MENU_WORDS = /^((hi|hello|hey|menu|start|home|hola|bonjour|salut|salam|sannu|nnoo|bawo|good (morning|afternoon|evening))\b|مرحبا|مرحباً|أهلا|اهلا|السلام عليكم|你好|您好|开始)/i;
function intentFrom(text) {
  const t = text.toLowerCase();
  if (/^(my (receipt )?(contact|contacts|details|number and email)|(receipt )?contact (details|info)|change (my )?(receipt )?(contact|number|phone|email))$/.test(t)) return 'CONTACT';
  if (INTL_ENABLED && /^(abroad|international|foreign|overseas|send airtime abroad|airtime abroad)\b/.test(t)) return 'INTL';
  if (/^(resend |send |show |get |my |lost |forgot |missing )*(my )?(electricity |light |power |meter |nepa |prepaid )?token( again)?$/.test(t) || /^(resend|send again) (my )?(electricity |power |meter )?token/.test(t)) return 'TOKEN';
  if (/^(my (tickets?|reports?)|tickets?)$/.test(t)) return 'VOICE_TICKETS';
  if (/^(ideas?|votes?|vote for|roadmap|what should (you|net365) build)\b/.test(t)) return 'VOICE_IDEAS';
  if (/^(feedback|complain\w*|report (a |my )?(problem|issue)|suggest\w*|voice|rate net365)\b/.test(t)) return 'VOICE';
  if (/^(data|data bundle|buy data|buy a data|recharge data|internet bundle)\b/.test(t)) return 'DATA';
  if (/^(waec|neco|nabteb|jamb|utme|exams?|exam pins?|result checker|education|school fees?)\b/.test(t)) return 'EDU';
  if (/^(insurance|motor insurance|car insurance|third[- ]party)\b/.test(t)) return 'INSURANCE';
  if (/^(1|airtime|buy|buy airtime|recharge|top ?up)\b/.test(t)) return 'AIRTIME';
  if (/^(bills?|utilities|electricity|power bill|dstv|gotv|startimes|cable tv)\b/.test(t)) return 'BILLS';
  if (/^(gift ?cards? code|resend (my )?(gift ?card )?code|my (gift ?card )?code)/.test(t)) return 'GIFTCODE';
  if (/^(gift ?cards?|vouchers?|steam|playstation|xbox|apple card|google play|netflix|spotify|amazon)\b/.test(t)) return 'GIFTCARD';
  if (/^(offers?|deals?|promos?|promotions?)\b/.test(t)) return 'OFFERS';
  if (/^(bulk|bulk recharge|bulk airtime|bulk top ?up|business api|api|developers?|integration)\b/.test(t)) return 'WEBONLY';
  if (WALLET_ENABLED && /^(2|balance|wallet|bal)\b/.test(t)) return 'BALANCE';
  if (WALLET_ENABLED && /^(3|fund|add money|deposit)\b/.test(t)) return 'FUND';
  if (/^(4|history|transactions?|statement)\b/.test(t)) return 'HISTORY';
  if (/^(spending|spend|expenses?|expenditure|insights?|my money|monitor|analytics|budget)\b/.test(t)) return 'SPENDING';
  if (/^(reports?|weekly report|monthly report|money report)\b/.test(t)) return 'REPORTS';
  if (/^(more|more options|everything)$/.test(t)) return 'MORE';
  if (/^(schedules?|scheduler|scheduled|reminders?|recurring|auto ?top ?up)\b/.test(t)) return 'SCHEDULE';
  if (/^(5|link|register|sign ?up)\b/.test(t)) return 'LINK';
  if (/^(again|repeat|recent|redo)\b/.test(t)) return 'RECENT';
  if (/^(status|track|where|order|delivery|airtime status)\b/.test(t)) return 'STATUS';
  if (/^(invite|refer|referral|share|earn|rewards)\b/.test(t)) return 'INVITE';
  if (/^(saved|my saved|saved numbers?|my numbers?|beneficiar\w*|favou?rites?)\b/.test(t)) return 'SAVED';
  if (/^(business|biz|pay (a )?business|pay (a )?merchant|accept payments?|my (business|shop|store)|sales|register (my )?business)\b/.test(t)) return 'BIZ';
  if (/^(my card|saved card|card)\b/.test(t)) return 'CARD';
  if (/^(unfreeze|un-freeze)\b/.test(t)) return 'UNFREEZE';
  if (/^(unlink|disconnect)\b/.test(t)) return 'UNLINK';
  if (/^(talk to (support|a person|an agent|human)|support|agent|human|contact support)\b/.test(t)) return 'SUPPORT';
  if (/^ask net365\b/.test(t)) return 'ASKNET';
  if (/^(customi[sz]e( my)? menu|my menu|menu settings)$/.test(t)) return 'NAVSET';
  if (/^(suggested|recommended)( for me)?$/.test(t)) return 'NAV_REC';
  if (/^(6|help)\b/.test(t)) return 'HELP';
  return null;
}

function explainApiError(r, fallback) {
  const d = r.data || {};
  if (r.status === 401) return 'Your session could not be verified. Please try again.';
  return d.error || d.message || fallback;
}

// ---------------------------------------------------------------------------
// ACTIONS
// ---------------------------------------------------------------------------
// ---------------------------------------------------------------------------
// WRONG NETWORK: detection can be wrong (ported numbers, prefix fallback, sandbox stand-in operator), so the user can always
// change it, exactly like on the website. Operator ids always come from the live operator list, never hard-coded.
// ---------------------------------------------------------------------------
const NET_DEFS = [['MTN', /mtn/i], ['Airtel', /airtel/i], ['Glo', /\bglo\b/i], ['T2', /9\s?mobile|etisalat|\bt2\b/i]];
const netShort = (name) => { const h = NET_DEFS.find(([, rx]) => rx.test(String(name || ''))); return h ? h[0] : String(name || 'Network').replace(/\s*nigeria\s*/i, '').trim() || 'Network'; };
let opCache = { t: 0, list: [] };
// Reloadly's list can leave a network out (sandbox, a flagged operator, a renamed entry). A customer must still be able to pick it,
// so any missing network falls back to the Net365 standard operator id (the same 49-52 ids the website backend uses). If Reloadly
// then refuses it, the backend's routing hands the order to VTpass, which only needs the network name.
const NG_FALLBACK = { MTN: ['49', 'MTN Nigeria'], Glo: ['50', 'Glo Nigeria'], Airtel: ['51', 'Airtel Nigeria'], T2: ['52', '9mobile Nigeria'] };
const fallbackNg = (short) => ({ id: NG_FALLBACK[short][0], name: NG_FALLBACK[short][1], short, fallback: true });
let opMissingLogged = '';
async function ngOperators() {
  if (Date.now() - opCache.t < 10 * 60 * 1000 && opCache.list.length) return opCache.list;
  const r = await net365Get('/api/operators/country/NG');
  const arr = Array.isArray(r.data) ? r.data : (Array.isArray(r.data && r.data.operators) ? r.data.operators : []);
  if (r.status !== 200 || !arr.length) return opCache.list.length ? opCache.list : NET_DEFS.map(([short]) => fallbackNg(short)); // an old list beats no list; no list at all beats an empty menu
  const out = [], missing = [];
  const notProduct = (o) => !/data|bundle|\bpin\b|voucher/i.test(o.name || '') && o.data !== true && o.pin !== true;
  for (const [short, rx] of NET_DEFS) {
    const base = arr.filter((o) => (o.operatorId || o.id) && rx.test(o.name || '') && notProduct(o));
    const pick = (l) => l.sort((a, b) => String(a.name).length - String(b.name).length)[0];
    const c = pick(base.filter((o) => !o.status || /active/i.test(o.status))) || pick(base); // an unusual status text must not hide the network
    if (c) out.push({ id: String(c.operatorId || c.id), name: c.name, short });
    else { out.push(fallbackNg(short)); missing.push(short); }
  }
  const key = missing.join(',');
  if (key !== opMissingLogged) { opMissingLogged = key; if (key) log('⚠️ Reloadly did not list these Nigerian networks, using standard ids instead:', key); }
  opCache = { t: Date.now(), list: out };
  return out;
}
// A correction is remembered per chat and number, so the same mistake is not made twice.
const NET_STORE = LANG_STORE === 'memory' ? 'memory' : nodePath.join(nodePath.dirname(LANG_STORE), 'net-overrides.json');
const netMem = new Map();
if (NET_STORE !== 'memory') { try { for (const [k, v] of Object.entries(JSON.parse(fsLang.readFileSync(NET_STORE, 'utf8')))) if (v && v.id) netMem.set(k, v); } catch (_) { /* none yet */ } }
let netSaveTimer = null;
function saveNet() {
  if (netSaveTimer || NET_STORE === 'memory') return;
  netSaveTimer = setTimeout(() => {
    netSaveTimer = null;
    while (netMem.size > 5000) netMem.delete(netMem.keys().next().value);
    try { fsLang.mkdirSync(nodePath.dirname(NET_STORE), { recursive: true }); fsLang.writeFileSync(NET_STORE, JSON.stringify(Object.fromEntries(netMem))); } catch (e) { log('⚠️ could not save network corrections:', e.message); }
  }, 500);
  netSaveTimer.unref();
}
/** The last successful (or customer-confirmed) network for a number comes from the Net365 database, so the website, mobile page and
 *  bots all share it. If the backend does not have the endpoint yet, this bot's own file is used instead. */
async function netMemGet(wa, national, cc = 'NG') {
  const r = await bot('/api/whatsapp/netmem/get', { wa, number: national, country: cc });
  if (r.status === 200 && r.data.success) return r.data.found ? { id: String(r.data.operator_id), name: r.data.operator_name, source: r.data.source, successes: Number(r.data.successes || 0) } : (netMem.get(wa + ':' + national) || null);
  return netMem.get(wa + ':' + national) || null;
}
async function netMemSet(wa, national, op, source = 'confirmed', cc = 'NG') {
  const r = await bot('/api/whatsapp/netmem/set', { wa, number: national, country: cc, operator_id: op.id, operator_name: op.name, source });
  if (r.status === 200 && r.data.success) { if (netMem.delete(wa + ':' + national)) saveNet(); return; }
  netMem.set(wa + ':' + national, { id: op.id, name: op.name }); saveNet(); // guest chat or older backend: keep it in the bot
}
/** Compare memory with detection.
 *  'same' / 'none': nothing to do. 'ask': they disagree, so ask whether the number was ported (mode 'detect').
 *  'applied': memory used silently (mode 'stored' for saved numbers, or when detection is only a sandbox stand-in). */
async function applyNetMemory(wa, d, typedNetwork, source, mode = 'detect') {
  const m = await netMemGet(wa, d.national);
  if (!m) return 'none';
  const memShort = netShort(m.name), detShort = netShort(d.operatorName);
  if (memShort === detShort) return 'same';
  if (typedNetwork && memShort !== typedNetwork) return 'none'; // what they just typed is handled by the typed-vs-detected question
  const list = await ngOperators();
  const hit = list.find((o) => o.short === memShort) || list.find((o) => o.id === String(m.id));
  if (!hit || String(hit.id) === String(d.operatorId)) return 'none';
  d.detected = { id: d.operatorId, name: d.operatorName };
  d.lastNet = hit;
  if (mode === 'detect' && source !== 'sandbox_fallback') return 'ask';
  d.operatorId = hit.id; d.operatorName = hit.name; d.netRemembered = true; d.mismatch = null; d.guessed = false;
  return 'applied';
}
function askPort(wa) {
  const s = getSession(wa); const d = s.data;
  const now = netShort(d.operatorName), last = d.lastNet.short;
  s.state = 'AIR_PORT';
  return sendButtons(wa, T(wa, 'net.port', { last, now }), [{ id: 'PORT_new', title: clip(T(wa, 'net.port_yes', { now }), 20) }, { id: 'PORT_old', title: clip(T(wa, 'net.port_no', { last }), 20) }]);
}
async function askNetwork(wa) {
  const s = getSession(wa);
  const list = await ngOperators();
  if (!list.length) return sendText(wa, T(wa, 'net.unavail'));
  s.data.returnState = s.state; s.state = 'AIR_NETWORK';
  const text = `${T(wa, 'net.pick')}\n0${s.data.national}`;
  if (isTg(wa)) return tgSend(wa, text, tgRows(list.map((o) => ({ id: 'NET_' + o.id, title: (String(o.id) === String(s.data.operatorId) ? '✓ ' : '') + o.short })), 2));
  try {
    await graph({ to: wa, type: 'interactive', interactive: { type: 'list', body: { text: beautify(text).slice(0, 1024) },
      action: { button: clip(T(wa, 'net.choose'), 20), sections: [{ title: clip(T(wa, 'l.network'), 24), rows: list.map((o) => ({ id: 'NET_' + o.id, title: clip((String(o.id) === String(s.data.operatorId) ? '✓ ' : '') + o.short, 24) })) }] } } });
  } catch (e) {
    log('⚠️ network list failed, using text', mask(wa), e.response?.data?.error?.message || e.message);
    await sendText(wa, `${text}\n\n${list.map((o, i) => `${i + 1}. ${o.short}`).join('\n')}`);
  }
}
async function setNetwork(wa, hit) {
  const s = getSession(wa); const d = s.data;
  const det = d.detected || { id: d.operatorId, name: d.operatorName };
  const differs = String(hit.id) !== String(det.id) && netShort(det.name) !== hit.short;
  d.detected = det; d.operatorId = hit.id; d.operatorName = hit.name; d.mismatch = null; d.guessed = false; d.netRemembered = false;
  d.netOverride = differs ? { net: hit.short, found: netShort(det.name) } : null;
  await netMemSet(wa, d.national, { id: hit.id, name: hit.name }, 'chosen'); // the customer picked it, so it is the current truth
  if (differs) log('🔄 network override', mask(wa), `${netShort(det.name)} -> ${hit.short}`, d.detSource || '');
  await sendText(wa, T(wa, 'net.set', { net: hit.short }));
  return d.amount ? airConfirm(wa) : askAmount(wa);
}
/** Add the "wrong network?" button (Telegram always; WhatsApp when a reply-button slot is free), otherwise a text hint. */
function withNetBtn(wa, buttons) {
  const btn = { id: 'NETWORK', title: clip(T(wa, 'net.btn'), 20) };
  if (isTg(wa) || buttons.length < 3) return { buttons: [...buttons.slice(0, -1), btn, buttons[buttons.length - 1]], hint: '' };
  return { buttons, hint: `\n${T(wa, 'net.hint')}` };
}
const NETWORK_CMD = /^(network|change network|wrong network|switch network|wrong operator|change operator|operator|reseau|changer de reseau|mauvais reseau|شبكة|الشبكة|网络|换网络|更换网络|netwok|layi|netiwoki)$/;

function askAmount(wa) {
  const s = getSession(wa);
  const base = `✅ 0${s.data.national} · *${s.data.operatorName}*${s.data.guessed ? '\n' + T(wa, 'air.guess') : ''}${s.data.netRemembered ? '\n' + T(wa, 'net.remembered') : ''}\n${trail(2, 4, getLang(wa))}\n\n${T(wa, 'air.pick', { min: naira(AIRTIME_MIN), max: naira(AIRTIME_MAX) })}`;
  s.state = 'AIR_AMOUNT';
  if (isTg(wa)) return tgSend(wa, base, [...tgRows(QUICK_AMOUNTS.map((n) => ({ id: 'AMT_' + n, title: '₦' + n.toLocaleString() })), 3), [{ text: T(wa, 'net.btn'), callback_data: 'NETWORK' }]]);
  return sendButtons(wa, `${base}\n${T(wa, 'net.hint')}`, [100, 500, 1000].map((n) => ({ id: 'AMT_' + n, title: '₦' + n.toLocaleString() })));
}

const FROZEN_TEXT = '🧊 *Purchases are frozen on this account.*\n\nReply *unfreeze* and enter your PIN to turn them back on. If this was not you, contact ' + SUPPORT_EMAIL + '.';

// Server-enforced PIN step-up: a purchase from ₦20,000 up (or the foreign equivalent) comes back PIN_REQUIRED.
// The bot parks a retry, asks for the PIN, and the PIN-verified token is used once for that retry.
const stepupPending = new Map();
function needStepUp(wa, r, retry) {
  if (!(r && r.data && r.data.code === 'PIN_REQUIRED')) return false;
  const s = getSession(wa);
  s.state = 'STEPUP_PIN';
  stepupPending.set(wa, { retry, at: Date.now() });
  const amt = r.data.stepup_amount ? ` of ${naira(r.data.stepup_amount)} or more` : '';
  sendText(wa, `🔐 *Confirm with your PIN*\n\nPurchases${amt} need your Net365 PIN.\nType it here${isTg(wa) ? ' (I will delete the message)' : ' and delete the message afterwards'}, or reply *cancel*.`);
  return true;
}
// Reuses a freshly PIN-verified token (once), otherwise mints a normal PIN-less one.
async function authFor(wa) {
  const s = getSession(wa);
  if (s.data && s.data._pt && Date.now() - (s.data._ptAt || 0) < 4 * 60000) {
    const token = s.data._pt; delete s.data._pt; delete s.data._ptAt;
    return { status: 200, data: { token } };
  }
  return bot('/api/whatsapp/auth', { wa, require_pin: false });
}
const authFailText = (a) => (a.data && a.data.error === 'frozen' ? FROZEN_TEXT : '⚠️ I could not start the payment. Please try again.');

async function pinAuth(wa, pin) {
  const r = await bot('/api/whatsapp/auth', { wa, pin, require_pin: true });
  return r;
}

async function startIntent(wa, intent, opts = {}) {
  const s = getSession(wa);
  if (intent === 'CONTACT') return ctShow(wa);
  if (intent === 'NAVSET' || intent === 'NAV_REC' || intent === 'NAV_LOCK' || intent === 'NAV_AUTO' || intent === 'NAV_RESET') {
    reset(wa);
    const act = intent === 'NAV_LOCK' ? 'lock' : intent === 'NAV_AUTO' ? 'auto' : intent === 'NAV_RESET' ? 'reset' : 'get';
    const r = await bot('/api/bot/nav/prefs', { wa, action: act });
    navCache.delete(wa);
    if (r.status !== 200 || !r.data || !r.data.ok) return sendText(wa, '⚙️ Menu personalisation is not available right now. Your menu stays as it is.');
    const d = r.data; const lang = getLang(wa);
    const label = (id) => { const it = menuSets(lang).MAIN.find((x) => x.id === id); return it ? it.title : id; };
    if (intent === 'NAV_REC') {
      const recs = (d.recommended || []).slice(0, 3);
      if (!recs.length) return sendButtons(wa, '💡 Nothing new to suggest right now. Use Net365 a little more and I will learn what helps you.', [{ id: 'NAVSET', title: 'Back' }, { id: 'MENU', title: 'Menu' }]);
      const body = '*Suggested for you* 💡\n\n' + recs.map((x) => `${label(x.service)}: ${x.why}`).join('\n');
      const btns = recs.map((x) => ({ id: x.service, title: clip(label(x.service), 20) }));
      return isTg(wa) ? tgSend(wa, body, [...btns.map((b) => [{ text: b.title, callback_data: b.id }]), [{ text: 'Menu', callback_data: 'MENU' }]]) : sendButtons(wa, body, btns.slice(0, 3));
    }
    const note = intent === 'NAV_LOCK' ? '🔒 Your menu is locked. It will not move.\n\n' : intent === 'NAV_AUTO' ? '🔄 Auto menu is on. Net365 arranges your menu around how you use it.\n\n' : intent === 'NAV_RESET' ? '♻️ Menu reset to the default.\n\n' : '';
    const pins = (d.pins || []).map(label).join(', ');
    const body = `${note}*Your menu* ⚙️\n\nMode: *${d.mode === 'locked' ? 'Locked (it never moves)' : 'Auto (arranged for you)'}*\nPinned to the top: ${pins || '_none_'}`;
    const lockBtn = d.mode === 'locked' ? { id: 'NAV_AUTO', title: '🔄 Auto menu' } : { id: 'NAV_LOCK', title: '🔒 Lock menu' };
    if (isTg(wa)) return tgSend(wa, body, [[{ text: '📌 Pin a service', callback_data: 'NAV_PIN' }], [{ text: lockBtn.title, callback_data: lockBtn.id }, { text: '♻️ Reset', callback_data: 'NAV_RESET' }], [{ text: '💡 Suggested for you', callback_data: 'NAV_REC' }, { text: 'Menu', callback_data: 'MENU' }]]);
    return sendButtons(wa, body + '\n\nReply *suggested* to see ideas for you.', [{ id: 'NAV_PIN', title: '📌 Pin a service' }, lockBtn, { id: 'NAV_RESET', title: '♻️ Reset menu' }]);
  }
  if (intent === 'NAV_PIN') {
    const r = await bot('/api/bot/nav/prefs', { wa, action: 'get' });
    if (r.status !== 200 || !r.data || !r.data.ok) return sendText(wa, '⚙️ Menu personalisation is not available right now.');
    const lang = getLang(wa); const pins = r.data.pins || [];
    const label = (id) => { const it = menuSets(lang).MAIN.find((x) => x.id === id); return it ? it.title : id; };
    s.state = 'NAV_PIN'; s.data = { navList: NAV_POOL.slice() };
    return sendText(wa, `*Pin a service* 📌\n\nPinned services stay at the top of your menu, always. You can pin up to 3.\n\n${NAV_POOL.map((id, i) => `${i + 1}. ${label(id)}${pins.includes(id) ? ' 📌' : ''}`).join('\n')}\n\nReply with a number to pin it (or unpin it), or *back*.`);
  }
  if (intent === 'SUPPORT') {
    reset(wa);
    const body = `*Talk to support* 💬\n\nTell us what went wrong and a real person will follow up here and by email. No calls needed.\n\n${V_WARN}`;
    const go = isTg(wa)
      ? tgSend(wa, body, [[{ text: 'Message support', callback_data: 'VOICE_REPORT' }], [{ text: 'My reports', callback_data: 'VOICE_TICKETS' }, { text: 'Menu', callback_data: 'MENU' }]])
      : sendButtons(wa, body, [{ id: 'VOICE_REPORT', title: 'Message support' }, { id: 'VOICE_TICKETS', title: 'My reports' }, { id: 'MENU', title: 'Menu' }]);
    return go;
  }
  if (intent === 'ASKNET') {
    reset(wa);
    const body = '*Ask Net365* 🤖\n\nGet a quick answer about your own spending and top-ups, or message a real person if something went wrong. No calls or emails needed.';
    return isTg(wa)
      ? tgSend(wa, body, [[{ text: '💬 Ask a question', callback_data: 'ASKQ' }], [{ text: '🧑‍💼 Talk to support', callback_data: 'SUPPORT' }], [{ text: 'My reports', callback_data: 'VOICE_TICKETS' }, { text: 'Menu', callback_data: 'MENU' }]])
      : sendButtons(wa, body, [{ id: 'ASKQ', title: 'Ask a question' }, { id: 'SUPPORT', title: 'Talk to support' }, { id: 'MENU', title: 'Menu' }]);
  }
  if (intent === 'ASKQ') {
    s.state = 'ASK_Q'; s.data = {};
    return sendText(wa, '💬 *Ask Net365*\n\nType your question, for example:\n• How much did I spend on electricity last month?\n• Which number did I top up the most?\n• How much of my budget is left?\n\nNeed a person instead? Reply *support*.');
  }
  if (intent === 'HELP') {
    reset(wa);
    return sendText(wa,
      `${T(wa, 'help.title')}\n\n${card('Support', [['Email', SUPPORT_EMAIL], ['WhatsApp', SUPPORT_WHATSAPP], ['Web', NET365_PUBLIC_URL.replace(/^https?:\/\//, '')]])}\n` +
      `${T(wa, 'help.quickbuy')} *airtime 2000 mtn*, *recharge mtn 500*, *airtime 08012345678 500*, *airtime mum 500*.\n` +
      `${T(wa, 'help.cmds')} *language*, *airtime*, *bills*, *gift cards*, *spending*, *schedules*, *reports*, *saved*, *business*, *pay CODE*, *card*, *again*, *status*, *offers*, *invite*, *link*, *menu*, *stop updates*.\n` +
      `For a specific order, send: *status YOUR_REFERENCE*.\n\n` +
      T(wa, 'help.never')).then(async () => {
        try {
          if (isTg(wa)) return await tgSend(wa, 'Something went wrong with an order, or want a person to look at it?', [[{ text: 'Talk to support', callback_data: 'VOICE_REPORT' }], [{ text: 'My reports', callback_data: 'VOICE_TICKETS' }, { text: 'Menu', callback_data: 'MENU' }]]);
          return await sendButtons(wa, 'Something went wrong with an order, or want a person to look at it?', [{ id: 'VOICE_REPORT', title: 'Talk to support' }, { id: 'VOICE_TICKETS', title: 'My reports' }, { id: 'MENU', title: 'Menu' }]);
        } catch (_) { /* the help text already went out */ }
      });
  }
  if (!WALLET_ENABLED && (intent === 'BALANCE' || intent === 'FUND')) {
    reset(wa);
    return sendText(wa, '💡 Wallets are not available yet. You pay for each purchase by card or bank transfer — reply *airtime* to buy now.');
  }
  const st = await bot('/api/whatsapp/status', { wa });
  if (st.status !== 200) {
    reset(wa);
    return sendText(wa, '⚠️ Net365 is temporarily unable to verify this chat. Please try again in a minute.');
  }
  const linked = !!st.data.linked;
  let guest = st.status === 200 && !!st.data.guest;
  // Guest mode: nobody has to register to buy airtime. The chat id is the identity.
  if (!linked && !guest && ['AIRTIME', 'BIZ', 'PAYBIZ'].includes(intent) && !st.data.blocked) {
    const g = await bot('/api/whatsapp/guest/start', { wa });
    guest = g.status === 200 && g.data.success;
  }

  if (intent === 'LINK') {
    if (linked) { reset(wa); const em = st.data.masked_email ? ` (${st.data.masked_email})` : ''; const oth = (st.data.also_linked || []).length ? `\nAlso linked: ${(st.data.also_linked || []).map((x) => x === 'telegram' ? 'Telegram' : 'WhatsApp').join(', ')}.` : ''; return sendText(wa, `This ${chan(wa)} chat is linked to ${st.data.first_name}'s Net365 account${em}.${oth}\n\nTo use a different account, reply *unlink* first, then *link*.\nReply *menu* to continue.`); }
    s.state = 'IDLE'; s.data = {};
    return sendButtons(wa, '*Link your account*\n\nHow would you like to sign in?\n_Sign in or create an account on a secure web page: your password never goes in this chat. Your PIN protects payments._',
      [{ id: 'LINK_WEB', title: 'Sign in / Sign up' }, ...(st.data && st.data.google ? [{ id: 'LINK_GOOGLE', title: 'Google' }] : []), { id: 'LINK_EMAILCODE', title: 'Email me a code' }]);
  }
  if (!linked && guest && !['AIRTIME', 'RECENT', 'STATUS', 'INVITE', 'OFFERS', 'BIZ', 'PAYBIZ', 'MORE'].includes(intent)) {
    const what = ['SCHEDULE', 'SPENDING', 'SPEND_BUDGET', 'REPORTS', 'HISTORY', 'INTL', 'BILLS', 'DATA', 'EDU', 'INSURANCE', 'UTILITY_ELECTRICITY', 'UTILITY_CABLE', 'GIFTCARD', 'GIFTCODE', 'TOKEN', 'SAVED', 'MYBIZ', 'CARD'].includes(intent) ? 'Bills, gift cards, airtime abroad, spending insights, schedules, history, saved numbers, saved cards and accepting payments need a free Net365 account (it protects your money).' : 'Guests can buy airtime right away.';
    s.state = 'IDLE';
    return sendButtons(wa, `🔓 You are using Net365 as a *guest*. ${what} Link a free account to unlock bills, gift cards, history, rewards and higher limits.`,
      [{ id: 'AIRTIME', title: clip(T(wa, 'm.airtime'), 20) }, { id: 'LINK', title: T(wa, 'ui.link') }]);
  }
  if (!linked && !guest && intent === 'OFFERS') { reset(wa); return sendText(wa, '📣 No offers right now. Check back soon, or reply *airtime* to top up.'); }
  if (!linked && !guest && ['RECENT', 'STATUS'].includes(intent)) {
    reset(wa);
    return sendButtons(wa, '🙂 No top-ups yet. Buy your first airtime and I will remember it for next time.', [{ id: 'AIRTIME', title: 'Buy airtime' }, { id: 'MENU', title: 'Menu' }]);
  }
  if (!linked && !guest) {
    s.state = 'IDLE';
    return sendButtons(wa,
      st.data.blocked
        ? '⚠️ This account is unavailable. Please contact support.'
        : '🔗 Please link your Net365 account first. It takes about a minute and keeps your money safe.',
      st.data.blocked ? [{ id: 'HELP', title: 'Contact support' }] : [{ id: 'LINK', title: 'Link my account' }, { id: 'HELP', title: 'Help' }]);
  }

  switch (intent) {
    case 'BILLS':
      reset(wa);
      return sendBillsHub(wa);
    case 'SAVED': {
      const r = await bot('/api/whatsapp/saved/list', { wa });
      reset(wa);
      if (r.status !== 200) return sendText(wa, '⚠️ I could not load your saved numbers right now.');
      const items = r.data.items || [];
      const card = r.data.card ? `\n\n💳 Saved card •••• ${r.data.card.last4}. Reply *remove card* to delete it.` : '';
      if (!items.length) return sendButtons(wa, `⭐ *Saved numbers*\n\nNothing saved yet. After your next top-up or bill, tap *💾 Save this* and next time it takes two taps.${card}`, [{ id: 'AIRTIME', title: 'Buy airtime' }, { id: 'BILLS', title: 'Pay a bill' }, { id: 'MENU', title: 'Menu' }]);
      const s2 = getSession(wa); s2.state = 'SV_PICK'; s2.data = { savedIds: items.map((i) => i.id) };
      const lines = items.map((i, n) => `${n + 1}. ${i.label}`).join('\n');
      const text = `⭐ *Your saved numbers*\n\n${lines}\n\nTap or reply with a number. Reply *forget 2* to remove one.${card}`;
      return isTg(wa) ? tgSend(wa, text, items.map((i) => [{ text: String(i.label).slice(0, 40), callback_data: 'SV_' + i.id }])) : sendText(wa, text);
    }
    case 'CARD': {
      const r = await bot('/api/whatsapp/card/status', { wa });
      reset(wa);
      if (r.status !== 200 || !r.data.enabled) return sendText(wa, '💳 Saved cards are not available yet. You can keep paying with *Pay now*.');
      if (!r.data.card) return sendText(wa, '💳 No card saved. At checkout choose *💾 Pay & save card*. Next time you can pay in one tap, confirmed with your PIN. Net365 never stores your card number.');
      return sendButtons(wa, `💳 *Saved card* •••• ${r.data.card.last4}\n\nUse it at checkout for one-tap payments, confirmed with your PIN. Net365 never stores your card number.`, [{ id: 'CARD_REMOVE', title: 'Remove card' }, { id: 'MENU', title: 'Menu' }]);
    }
    case 'BIZ':
      reset(wa);
      return sendButtons(wa, '🏪 *Business payments*\n\nPay a business with its code, or accept payments from your own customers. Net365 never holds the money: Paystack settles it straight to the business bank account.',
        [{ id: 'PAYBIZ', title: 'Pay a business' }, { id: 'MYBIZ', title: 'My business' }, { id: 'MENU', title: 'Menu' }]);
    case 'PAYBIZ':
      s.state = 'MP_CODE'; s.data = {};
      return sendText(wa, '🏪 Send the *business code* (for example *MAMAP37*). Businesses share it with their customers.');
    case 'MYBIZ': {
      const r = await bot('/api/whatsapp/merchant/mine', { wa });
      if (r.status !== 200) { reset(wa); return sendText(wa, '⚠️ I could not load your business right now.'); }
      if (!r.data.linked) { reset(wa); return sendButtons(wa, '🔓 Accepting payments needs a free Net365 account.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]); }
      if (!r.data.has) {
        if (r.data.enabled === false) { reset(wa); return sendText(wa, '🏪 Accepting payments is coming soon.'); }
        s.state = 'MR_NAME'; s.data = {};
        return sendText(wa, '🏪 *Accept payments from your customers*\n\nCustomers pay by card or transfer on Paystack and the money goes straight to your bank account. Net365 never holds it and charges a small fee, shown once you are approved.\n\nWhat is your *business name*?');
      }
      reset(wa);
      const d = r.data;
      const recent = (d.recent || []).map((x) => `• ${naira(x.amount)}${x.note ? ` · ${x.note}` : ''}`).join('\n');
      return sendText(wa, `🏪 *${d.business_name}*\nCode: *${d.code}* · ${d.status === 'active' ? '● Active' : d.status === 'pending' ? '◐ Awaiting approval' : '○ Suspended'}\nSettles to: ${d.bank_name || 'your bank'} ••${d.account_last4}\n\nToday: ${d.today_count} payment${d.today_count === 1 ? '' : 's'} · ${naira(d.today_total)}\nAll time: ${naira(d.all_total)}\n${recent ? `\nLatest:\n${recent}\n` : ''}\nShare this link with customers:\n${d.link}\nOr they can send: *pay ${d.code}*`);
    }
    case 'GIFTCARD': {
      const r = await bot('/api/whatsapp/giftcards/search', { wa, q: '' });
      return showGiftcards(wa, r, '');
    }
    case 'GIFTCODE': {
      const r = await bot('/api/whatsapp/giftcards/resend', { wa });
      reset(wa);
      if (r.status === 429) return sendText(wa, '⏳ Please wait a minute before asking for your code again.');
      if (r.status !== 200) return sendText(wa, '⚠️ I could not fetch your code right now. Please try again shortly, or contact ' + SUPPORT_EMAIL + '.');
      if (!r.data.found) return sendText(wa, '🎁 You have no delivered gift cards yet. Reply *gift cards* to buy one.');
      if (!(r.data.cards || []).length) return sendText(wa, `⏳ Your ${r.data.product} code is not ready yet. Try again in a minute. Ref: ${r.data.reference}`);
      return sendText(wa, `🎁 *Your ${r.data.product}*\n\n${cardLines(r.data.cards, isTg(wa))}\n\n🔒 Keep this private. Anyone with the code can use it.`);
    }
    case 'TOKEN': {
      const r = await bot('/api/whatsapp/utility/resend', { wa });
      reset(wa);
      if (r.status === 429) return sendText(wa, '⏳ Please wait a minute before asking for your token again.');
      if (r.status !== 200) return sendText(wa, '⚠️ I could not fetch your token right now. Please try again shortly, or contact ' + SUPPORT_EMAIL + '.');
      if (!r.data.found) return sendText(wa, '⚡ You have no delivered bill payments yet. Reply *bills* to pay one.');
      const meter = r.data.meter ? ` · ${r.data.meter}` : '';
      if (!r.data.token) return sendText(wa, `⚡ *${r.data.biller}*${meter}\nAmount: ${naira(r.data.amount)}\n\nThis payment did not return a token (postpaid and cable payments do not have one). Ref: ${r.data.reference}`);
      return sendText(wa, `⚡ *${r.data.biller}*${meter}\nAmount: ${naira(r.data.amount)}\n\n*Token:* ${isTg(wa) ? '`' + r.data.token + '`' : r.data.token}\n\n🔒 Keep this private. Ref: ${r.data.reference}`);
    }
    case 'OFFERS': {
      const r = await bot('/api/whatsapp/offers', { wa });
      reset(wa);
      if (r.status !== 200) return sendText(wa, '⚠️ I could not load offers right now. Please try again shortly.');
      if (r.data.opted_out) return sendText(wa, '🔕 You turned promotions off. Reply *start ads* to see offers again.');
      const items = r.data.items || [];
      if (!items.length) return sendText(wa, '📣 No offers right now. Check back soon, or reply *airtime* to top up.');
      for (const it of items) {
        const body = `${it.sponsored ? '📣 *Sponsored*' : '✨ *From Net365*'}${it.sponsored && it.advertiser ? ` · ${it.advertiser}` : ''}\n*${it.title || ''}*${it.body ? `\n${String(it.body).slice(0, 220)}` : ''}`;
        if (isTg(wa) && it.url && publicHttps(it.url)) await tgSend(wa, body, [[{ text: `${it.cta || 'Open'}`, url: it.url }]]);
        else await sendText(wa, it.url ? `${body}\n\n👉 ${it.url}` : body);
      }
      return sendButtons(wa, '_Reply *stop ads* to turn promotions off._', [{ id: 'AIRTIME', title: 'Buy airtime' }, { id: 'MENU', title: 'Menu' }]);
    }
    case 'WEBONLY': {
      reset(wa);
      const url = siteUrl();
      if (isTg(wa) && url) return tgSend(wa, T(wa, 'web.only.nourl'), [[{ text: T(wa, 'ui.website'), url }], [{ text: T(wa, 'ui.menu'), callback_data: 'MENU' }]]);
      return sendText(wa, url ? T(wa, 'web.only', { url }) : T(wa, 'web.only.nourl'));
    }
    case 'DATA':
    case 'EDU':
    case 'INSURANCE':
      return serviceEntry(wa, intent);
    case 'UTILITY_ELECTRICITY':
    case 'UTILITY_CABLE': {
      if (intent === 'UTILITY_CABLE' && svcState('TV') === 'live') return svcStart(wa, 'tv');
      if (!BOT_UTILITY_ENABLED) { reset(wa); return sendText(wa, `⚡ Bill payments are switched off in this bot right now. You can pay bills on ${NET365_PUBLIC_URL}.`); }
      let billers;
      if (intent === 'UTILITY_ELECTRICITY' && !opts.schedule) {
        // Electricity: Net365's own list of distribution companies. Which processor pays the bill is decided on the server
        // (admin routing policy), so nothing about processors appears here.
        let er = await net365Get('/api/electricity/providers', { country: 'NG' });
        if (er.status !== 200 || !((er.data && er.data.discos) || []).length) { await new Promise((ok) => setTimeout(ok, 1500)); er = await net365Get('/api/electricity/providers', { country: 'NG' }); }   // one retry: the API may be waking up
        const discos = (er.data && er.data.discos) || [];
        billers = discos.filter((d) => d.key && d.name).map((d) => ({ id: d.key, name: d.name, elecHub: true }));
        if (!billers.length) {
          // The VTpass company list is not available: use the original biller list so electricity keeps working as before.
          // The server still sends those orders to VTpass first (Reloadly only if VTpass certainly did not take it).
          log('⚠️ /api/electricity/providers returned', er.status, JSON.stringify(er.data).slice(0, 200), '- using the original biller list');
          const r0 = await net365Get('/api/utilities/billers', { countryISOCode: 'NG', size: 100 });
          const all0 = Array.isArray(r0.data) ? r0.data : (r0.data.billers || []);
          billers = all0.filter((b) => /ELECTRIC|POWER/i.test(String(b.type || b.name || '')) && (b.id || b.billerId));
        }
        if (!billers.length) { reset(wa); return sendText(wa, '⚠️ I could not load the electricity companies right now. Please try again later or use the Net365 app.'); }
      } else {
        const r = await net365Get('/api/utilities/billers', { countryISOCode: 'NG', size: 100 });
        const all = Array.isArray(r.data) ? r.data : (r.data.billers || []);
        const wanted = intent === 'UTILITY_ELECTRICITY' ? /ELECTRIC|POWER/i : /CABLE|DSTV|GOTV|STARTIME|TV/i;
        billers = all.filter(b => wanted.test(String(b.type || b.name || '')) && (b.id || b.billerId));
        if (r.status !== 200 || !billers.length) { reset(wa); return sendText(wa, '⚠️ I could not load a verified biller list. Please try again later or use the Net365 app.'); }
      }
      s.data = { utilityKind: intent, billers: billers.slice(0, 50) };
      s.state = 'UTILITY_BILLER';
      const lines = s.data.billers.map((b, i) => `${i + 1}. ${String(b.name || `Biller ${b.id || b.billerId}`).slice(0, 55)}`).join('\n');
      let geoHint = '';
      if (intent === 'UTILITY_ELECTRICITY') {
        const gp = await bot('/api/whatsapp/geo/profile', { wa });
        if (gp.status === 200 && gp.data.consent === 'granted' && gp.data.disco_hint) geoHint = `_Based on the ${gp.data.source === 'CUSTOMER_SELECTED' ? 'place you chose' : 'location you shared'} (${gp.data.state}, approximate), you are probably served by ${gp.data.disco_hint.join(' or ')}. Check your meter or bill to be sure._\n\n`;
      }
      return sendText(wa, `${geoHint}${T(wa, intent === 'UTILITY_ELECTRICITY' ? 'bill.pick_elec' : 'bill.pick_tv')}\n\n${lines}\n\n${T(wa, 'bill.reply')}`);
    }
    case 'INTL':
      if (!INTL_ENABLED) { reset(wa); return sendText(wa, `🌍 Airtime abroad is not switched on yet. For now I can top up Nigerian numbers. Reply *airtime* to start.`); }
      return intlAskCountry(wa);
    case 'SCHEDULE': return schedulesList(wa);
    case 'SPENDING': return spendingView(wa);
    case 'REPORTS': return reportsStart(wa);
    case 'SPEND_BUDGET': return budgetAsk(wa);
    case 'MORE': reset(wa); return sendMore(wa);
    case 'AIRTIME': {
      s.state = 'AIR_PHONE'; s.data = {};
      // Net365 already holds the customer's number: offer it first so nobody retypes it. Change it, or buy for someone else, in one tap.
      const mine = await ctPhone(wa);
      const abroad = INTL_ENABLED ? '\n\n🌍 *Foreign number?* Type it with the country code, like *+233 24 123 4567*.' : '';
      if (mine) {
        const body = `${T(wa, 'air.title')}\n${trail(1, 4, getLang(wa))}\n\n📱 Buy airtime for *${ctMaskPhone(mine)}*?\nTap *My number*, or send another number.${abroad}`;
        if (isTg(wa)) return tgSend(wa, body, [[{ text: `📱 My number (${ctMaskPhone(mine)})`, callback_data: 'AIR_ME' }], [{ text: '👥 Another number', callback_data: 'AIR_OTHER' }, { text: '✏️ Change my number', callback_data: 'CT_SPHONE' }]]);
        return sendButtons(wa, body, [{ id: 'AIR_ME', title: '📱 My number' }, { id: 'AIR_OTHER', title: '👥 Another number' }, { id: 'CT_SPHONE', title: '✏️ Change my number' }]);
      }
      if (isTg(wa)) {
        const rows = [[{ text: '📲 Share my number (1 tap)', callback_data: 'CT_SHARE' }]];
        return tgSend(wa, `${T(wa, 'air.title')}\n${trail(1, 4, getLang(wa))}\n\n${T(wa, 'air.whose')}\n${T(wa, 'air.send')}.${abroad}\n\n_Share your number once and I will remember it._`, rows);
      }
      return sendText(wa, `${T(wa, 'air.title')}\n${trail(1, 4, getLang(wa))}\n\n${T(wa, 'air.whose')}\n${T(wa, 'air.send')} ${T(wa, 'air.me')}${abroad}`);
    }
    case 'RECENT': {
      const r = await bot('/api/whatsapp/recent', { wa });
      if (r.status !== 200) { reset(wa); return sendText(wa, '⚠️ I could not load your recent top-ups right now. Please try again shortly.'); }
      const items = (r.data && r.data.items) || [];
      reset(wa);
      if (!items.length) return sendButtons(wa, '🙂 No past top-ups to repeat yet. Buy one and I will remember it.', [{ id: 'AIRTIME', title: 'Buy airtime' }, { id: 'MENU', title: 'Menu' }]);
      getSession(wa).data = { recent: items };
      return sendButtons(wa, '🔁 *Top up again*\nWho are we recharging?',
        items.map((it, i) => ({ id: 'RP_' + i, title: `0${it.national.slice(0, 3)}••••${it.national.slice(-3)} ${it.operator_name}`.slice(0, 40) })));
    }
    case 'STATUS': {
      const r = await bot('/api/whatsapp/order', { wa });
      reset(wa);
      const o = r.data || {};
      if (r.status !== 200) return sendText(wa, '⚠️ I could not check your latest top-up right now. Please try again shortly.');
      if (!o.found) return sendText(wa, '🔎 I could not find a recent top-up. Reply *airtime* to buy one.');
      const st = ['fulfilled', 'completed', 'success'].includes(o.status) ? `${STATUS.ok}. Delivered.`
        : ['pending', 'processing', 'paid'].includes(o.status) ? `${STATUS.wait}. If you have paid, it will arrive within a few minutes. You do not need to pay again.`
        : `${STATUS.fail}. You are only charged if payment succeeded. Contact ${SUPPORT_EMAIL} with your reference.`;
      return sendText(wa, `📦 *Your latest top-up*\n\n${card('Status', [['To', o.phone_masked || 'your number'], ['Ref', o.reference], ['Date', o.created_at]], ['AMOUNT', naira(o.amount)])}\n${st}`);
    }
    case 'INVITE': {
      { const nv = await invHome(wa); if (nv !== false) return nv; }
      const r = await bot('/api/whatsapp/invite', { wa });
      reset(wa);
      if (r.status !== 200) return sendText(wa, '⚠️ I could not generate your invite link right now. Please try again shortly.');
      const d = r.data || {};
      if (d.guest) return sendButtons(wa, '🎁 *Invite friends*\nLink a free Net365 account to get your personal invite link and earn points when friends join.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
      if (!d.available) return sendText(wa, '🎁 Your invite link is not ready yet. Please try again later.');
      return sendText(wa, `🎁 *Invite friends to Net365*\n\n${card('Invite', [['Earn', 'Net365 points'], ['When', 'friends sign up + buy']])}\n👉 Your personal link:\n${d.url}\n${BOT_USERNAME && isTg(wa) ? `\nOr send them straight to the bot: https://t.me/${BOT_USERNAME}\n` : ''}`);
    }
    case 'BALANCE':
      s.state = 'PIN'; s.data = { next: 'BALANCE', tries: 0 };
      return sendText(wa, '🔐 Enter your Net365 PIN to see your balance.');
    case 'HISTORY':
      s.state = 'PIN'; s.data = { next: 'HISTORY', tries: 0 };
      return sendText(wa, '🔐 Enter your Net365 PIN to see your recent transactions.');
    case 'FUND':
      s.state = 'FUND_AMOUNT'; s.data = {};
      return sendText(wa, `➕ *Fund wallet*\n\nHow much would you like to add? (minimum ${naira(FUND_MIN)})\nExample: *5000* or *5k*`);
    case 'VOICE': return voiceMenu(wa);
    case 'VOICE_TICKETS': return voiceTickets(wa);
    case 'VOICE_IDEAS': return voiceFeatures(wa);
    case 'UNFREEZE':
      s.state = 'PIN'; s.data = { next: 'UNFREEZE', tries: 0 };
      return sendText(wa, `🔐 Enter your PIN to turn ${chan(wa)} purchases back on.`);
    case 'UNLINK':
      s.state = 'PIN'; s.data = { next: 'UNLINK', tries: 0 };
      return sendText(wa, `🔐 Enter your PIN to disconnect ${chan(wa)} from your Net365 account.`);
    default:
      return sendMenu(wa, T(wa, 'menu.ask'));
  }
}

async function handlePin(wa, text) {
  const s = getSession(wa);
  const pin = text.trim();
  if (!/^\d{4,6}$/.test(pin)) return sendText(wa, '❌ Your PIN is 4 to 6 digits. Please try again, or reply *cancel*.');
  const next = s.data.next;

  if (next === 'UNLINK') {
    const r = await bot('/api/whatsapp/unlink', { wa, pin });
    reset(wa);
    if (r.status === 200 && r.data.success) return sendText(wa, `*Disconnected.* This ${chan(wa)} chat is no longer linked to your Net365 account. We emailed you a confirmation.\n\nReply *link* to connect an account again.`);
    return sendText(wa, r.data.error === 'locked' ? '🔒 Too many wrong PINs. Try again in 30 minutes.' : '❌ Wrong PIN. Nothing was changed.');
  }

  if (next === 'UNFREEZE') {
    const r = await bot('/api/whatsapp/unfreeze', { wa, pin });
    if (r.status === 200 && r.data.success) { reset(wa); return sendText(wa, `● *Purchases are back on* for this ${chan(wa)} chat. We emailed you a confirmation.`); }
    if (r.data.error === 'locked') { reset(wa); return sendText(wa, '🔒 Too many wrong PINs. Try again in 30 minutes.'); }
    if (r.status === 404) { reset(wa); return sendText(wa, 'There is nothing to unfreeze on this chat.'); }
    return sendText(wa, `❌ Wrong PIN. ${r.data.attempts_left !== undefined ? r.data.attempts_left + ' left before a 30-minute lock. ' : ''}Try again or reply *cancel*.`);
  }

  const a = await pinAuth(wa, pin);
  if (a.status === 423 && a.data.error === 'frozen') { reset(wa); return sendText(wa, FROZEN_TEXT); }
  if (a.status === 423) { reset(wa); return sendText(wa, `🔒 Too many wrong PINs. Your ${chan(wa)} banking is locked for about ${a.data.retry_minutes || 30} minutes. If this wasn't you, contact ${SUPPORT_EMAIL}.`); }
  if (a.status === 401) {
    s.data.tries = (s.data.tries || 0) + 1;
    return sendText(wa, `❌ Wrong PIN. ${a.data.attempts_left} attempt${a.data.attempts_left === 1 ? '' : 's'} left before a 30-minute lock.\n\nTry again or reply *cancel*.`);
  }
  if (a.status !== 200 || !a.data.token) { reset(wa); return sendText(wa, '⚠️ I could not verify you right now. Please try again in a moment.'); }

  const token = a.data.token;
  try {
    if (next === 'BALANCE') {
      const r = await asUser(token, 'GET', '/api/dashboard/summary');
      reset(wa);
      if (!r.data.success) return sendText(wa, '⚠️ I could not load your balance right now.');
      const wallets = (r.data.summary.wallet.wallets || []).filter((w) => Number(w.balance) > 0 || w.currency === 'NGN');
      const lines = wallets.map((w) => `• ${w.currency === 'NGN' ? naira(w.balance) : `${w.currency} ${Number(w.balance).toLocaleString(undefined, { minimumFractionDigits: 2 })}`}`);
      const rw = r.data.summary.rewards || {};
      return sendText(wa, `💰 *Your Net365 wallet*\n\n${lines.join('\n') || '• ₦0.00'}\n\n⭐ ${rw.level || 'Bronze'} · ${rw.points || 0} points\n\nReply *menu* for more.`);
    }
    if (next === 'HISTORY') {
      const r = await asUser(token, 'GET', '/api/user/transactions?limit=5');
      reset(wa);
      const list = r.data.transactions || [];
      if (!list.length) return sendText(wa, '🧾 No transactions yet. Reply *airtime* to make your first recharge!');
      const lines = list.map((t) => {
        const sym = t.currency === 'NGN' || !t.currency ? '₦' : `${t.currency} `;
        const when = String(t.created_at || '').slice(0, 10);
        const state = ['fulfilled', 'completed', 'success'].includes(t.status) ? '●' : ['pending', 'processing', 'paid'].includes(t.status) ? '◐' : '○';
        return `${state} ${(t.description || t.tx_type || 'Transaction').toString().slice(0, 38)}\n    ${sym}${Number(t.amount).toLocaleString()} · ${when}`;
      });
      return sendText(wa, `*Recent transactions*\n_● successful   ◐ pending   ○ not completed_\n\n${lines.join('\n\n')}\n\nReply *menu* for more.`);
    }
    if (next === 'UTILITY_PAY') {
      const d = s.data;
      const r = await asUser(token, 'POST', '/api/wallet/utility', {
        biller_id: d.billerId,
        subscriber_account: d.subscriberAccount,
        amount: d.utilityAmount,
        currency: 'NGN',
        reference: `BOT-UTIL-${Date.now()}-${crypto.randomBytes(3).toString('hex')}`,
      });
      reset(wa);
      if (r.status === 200 && r.data.success) {
        return sendText(wa, `✅ *Bill payment submitted successfully*\n\nProvider: ${d.billerName}\nAccount: ${d.subscriberAccount}\nAmount: ${naira(d.utilityAmount)}\nStatus: ${r.data.status || 'Completed'}\nReference: ${r.data.reference || '—'}\n\nKeep this reference as your proof of payment. Thank you for using Net365.`);
      }
      const refunded = r.data.refunded === true;
      return sendText(wa, `❌ *We could not complete this bill payment.*\n${r.data.error || 'Please contact support before trying again.'}\n${refunded ? 'Your wallet has been refunded.' : 'Do not retry until you check your wallet and transaction history.'}\nReference: ${r.data.reference || '—'}\nSupport: ${SUPPORT_EMAIL}`);
    }

    if (next === 'PAY_SAVED') {
      const d = s.data;
      let body;
      let resume;
      if (d.gcProduct) { body = { type: 'giftcard', product_id: d.gcProduct.id, denomination: d.gcChoice.value }; resume = ['GC_CONFIRM', 'GC_PAY']; }
      else if (d.billerId) { body = { type: 'utility', biller_id: d.billerId, subscriber_account: d.subscriberAccount, amount: d.utilityAmount, biller_name: d.billerName }; resume = ['UTILITY_CONFIRM', 'UTILITY_PAY']; }
      else { body = { type: 'topup', amount: d.amount, operator_id: d.operatorId, phone: d.national, operator_name: d.operatorName }; resume = ['AIR_CONFIRM', 'PAY_LINK']; }
      body.source = isTg(wa) ? 'telegram' : 'whatsapp';
      const r = await asUser(token, 'POST', '/api/saved/pay', body);
      if (r.status === 200 && r.data.success) {
        reset(wa);
        return sendText(wa, `✅ *Paid ${naira(r.data.amount)}* with your saved card.\n\nI'm delivering it now. Your confirmation arrives here in a moment.\n🧾 Ref: ${r.data.reference}`);
      }
      if (r.status === 202) {
        reset(wa);
        return sendText(wa, `⏳ *Payment received.* Delivery is taking longer than usual. You do not need to pay again; I'll message you here as soon as it completes.\n🧾 Ref: ${r.data.reference}`);
      }
      s.state = resume[0]; s.data.next = null; s.data.cardLast4 = null;
      return sendButtons(wa, `❌ ${explainApiError(r, 'Your card could not be charged.')}\n\nYou were not charged.`, [{ id: resume[1], title: 'Pay now' }, { id: 'CANCEL', title: 'Cancel' }]);
    }

    if (next === 'AIR_WALLET') {
      const d = s.data;
      const r = await asUser(token, 'POST', '/api/payment/init', {
        type: 'topup', provider: 'wallet', currency: 'NGN', country_code: 'NG',
        amount: d.total, service_amount: d.amount, operator_id: d.operatorId, phone: d.national,
      });
      reset(wa);
      const x = r.data;
      if (r.status === 200 && x.success) {
        return sendText(wa, `✅ *Airtime sent!*\n\n${naira(x.service_amount || d.amount)} → 0${d.national}\nNetwork: ${d.operatorName}\nCharged: ${naira(x.amount || d.total)}\nBalance: ${naira(x.wallet_balance)}\nRef: ${x.reference}\n\nThank you for using Net365 💙`);
      }
      if (r.status === 202) {
        return sendText(wa, `⏳ *Your recharge is processing.*\n\nWe'll finish it automatically — there's no need to pay again. Check *history* in a few minutes.\nRef: ${x.reference || '—'}`);
      }
      if (x.code === 'INSUFFICIENT_WALLET_FUNDS') {
        return sendButtons(wa, `❌ Your wallet has ${naira(x.wallet_balance)} but this needs ${naira(x.required || d.total)}.`, [{ id: 'FUND', title: 'Fund wallet' }, { id: 'MENU', title: 'Main menu' }]);
      }
      return sendText(wa, `❌ ${explainApiError(r, 'The recharge could not be completed.')}\n\nYou were not charged unless a reference was shown. Reply *menu* to try again.`);
    }
  } finally {
    revoke(token);
  }
}

// ---------------------------------------------------------------------------
// ANY NUMBER, ANY COUNTRY: the customer just types a number. Net365 decides local or abroad, detects the network, and the customer
// can correct the country or the network before paying. Mistyped foreign numbers cost real money, so a first top-up to a new number
// needs the last 4 digits typed back, and is capped until one top-up to that number has succeeded.
// ---------------------------------------------------------------------------
const INTL_FIRST_MAX_MULT = Number(env('INTL_FIRST_MAX_MULT', 20)); // first top-up to a new number: currency minimum x this
let DIAL_SORTED = [...COUNTRIES].sort((a, b) => b.dial.length - a.dial.length);
function classifyNumber(raw) {
  let t = String(raw || '').replace(/[\s().-]/g, '');
  if (/^00\d{8,15}$/.test(t)) t = '+' + t.slice(2);
  if (/^\+\d{8,15}$/.test(t)) {
    if (/^\+234\d{10}$/.test(t)) return { kind: 'ng' };
    const lp = lpnCountry(t);
    if (lp) {
      if (lp.cc === 'NG') return { kind: 'ng' };
      const lc = COUNTRIES.find((x) => x.cc === lp.cc);
      return lc ? { kind: 'intl', country: lc, raw: t } : { kind: 'unsupported', raw: t, cc: lp.cc };
    }
    const pc = countryFromPlus(t);
    return pc ? { kind: 'intl', country: pc.country, raw: t } : { kind: 'unsupported', raw: t };
  }
  if (/^(0[789][01]\d{8}|234[789][01]\d{8})$/.test(t)) return { kind: 'ng' };
  if (/^[789]\d{9}$/.test(t)) return { kind: 'ambiguous', raw: t }; // a Nigerian number without its 0, or a US/Canadian one
  if (/^[2-6]\d{9}$/.test(t)) return { kind: 'intl', country: COUNTRIES.find((c) => c.cc === 'US'), raw: '+1' + t, guessed: true };
  if (/^\d{11,14}$/.test(t)) {
    const c = DIAL_SORTED.find((x) => t.startsWith(x.dial) && intlNational(x, t));
    if (c && c.cc !== 'NG') return { kind: 'intl', country: c, raw: '+' + t, guessed: true };
  }
  return { kind: 'none' };
}
const fmtIntl = (country, national) => `+${country.dial} ${String(national).replace(/^(\d{3})(\d{3})(\d+)$/, '$1 $2 $3')}`;
const opShort = (name, country) => clip(String(name || 'Network').replace(new RegExp(country ? country.name : '@@', 'i'), '').replace(/\b(USA|UK|airtime|prepaid)\b/gi, '').replace(/\s+/g, ' ').trim() || String(name), 16);

/** A foreign number needs a linked account. Sets the country, then reads the number. */
async function startForeign(wa, cls) {
  const gate = await bot('/api/whatsapp/status', { wa });
  if (!(gate.status === 200 && gate.data.linked)) { reset(wa); return sendButtons(wa, '🔓 Airtime abroad needs a free Net365 account. Link one to continue.', [{ id: 'LINK', title: T(wa, 'ui.link') }, { id: 'MENU', title: T(wa, 'ui.menu') }]); }
  await intlSetCountry(wa, cls.country);
  if (getSession(wa).state === 'INTL_PHONE') return intlHandlePhone(wa, cls.raw);
}
function askWhere(wa, raw) {
  const s = getSession(wa);
  s.state = 'AIR_WHERE'; s.data = { rawNumber: raw };
  const btns = [{ id: 'WHERE_NG', title: clip(T(wa, 'where.ng'), 20) }, { id: 'WHERE_ABROAD', title: clip(T(wa, 'where.abroad'), 20) }, { id: 'CANCEL', title: T(wa, 'ui.cancel') }];
  return sendButtons(wa, T(wa, 'where.ask', { num: raw }), btns);
}
/** true when the text was a foreign or ambiguous number and has been handled; false means "carry on with the normal Nigerian flow".
 *  ctx 'idle': a number typed out of the blue, so a bare 10-digit number is ambiguous and the customer is asked.
 *  ctx 'phone': they already said "airtime", so a bare 10-digit number is read as Nigerian (as before). */
async function routeNumber(wa, raw, ctx = 'phone') {
  if (!INTL_ENABLED) return false;
  const cls = classifyNumber(raw);
  if (cls.kind === 'ambiguous') { if (ctx !== 'idle') return false; await askWhere(wa, cls.raw); return true; }
  if (cls.kind === 'unsupported') { reset(wa); await sendText(wa, siteUrl() ? (cls.cc ? T(wa, 'intl.unsupported2', { country: regionName(cls.cc), url: siteUrl() }) : T(wa, 'intl.unsupported', { url: siteUrl() })) : T(wa, 'web.only.nourl')); return true; }
  if (cls.kind === 'intl') { await startForeign(wa, cls); return true; }
  return false;
}
async function requireLinked(wa) {
  const gate = await bot('/api/whatsapp/status', { wa });
  if (gate.status === 200 && gate.data.linked) return true;
  reset(wa);
  await sendButtons(wa, '🔓 Airtime abroad needs a free Net365 account. Link one to continue.', [{ id: 'LINK', title: T(wa, 'ui.link') }, { id: 'MENU', title: T(wa, 'ui.menu') }]);
  return false;
}

const CTRY_PAGE = 10;
function intlAskCountry(wa, page = -1) {
  const s = getSession(wa);
  const keep = s.data && s.data.rawNumber;
  s.state = 'INTL_COUNTRY'; s.data = keep ? { rawNumber: keep } : {};
  const sorted = [...COUNTRIES].sort((x, y) => x.name.localeCompare(y.name));
  const pages = Math.max(1, Math.ceil(sorted.length / CTRY_PAGE));
  if (page < 0) { // first screen: favourites, with a button for the full list
    const text = `🌍 *Send airtime abroad*\n\nWhich country is the number in? Tap one, or type the country name.\nTip: you can also just type the number with its country code, like *+233 24 123 4567*.\n\n_You pay in that country's currency by card. Reply *cancel* to stop._`;
    const top = COUNTRIES.filter((c) => !c.extra).slice(0, 8).map((c) => ({ id: 'ICTRY_' + c.cc, title: `${c.flag} ${c.name}` }));
    if (isTg(wa)) return tgSend(wa, text, [...tgRows(top, 2), [{ text: `🌍 All ${sorted.length} countries`, callback_data: 'ICTRY_PAGE_0' }]]);
    return sendButtons(wa, `${text}\n\n${top.map((c) => c.title).join('\n')}`, [{ id: 'ICTRY_PAGE_0', title: `🌍 All ${sorted.length} countries` }, { id: 'MENU', title: 'Menu' }]);
  }
  const pg = Math.min(Math.max(0, page), pages - 1);
  const slice = sorted.slice(pg * CTRY_PAGE, pg * CTRY_PAGE + CTRY_PAGE);
  s.data.ctryPage = pg; s.data.ctryList = slice.map((c) => c.cc);
  const body = `🌍 *All countries* (${pg + 1}/${pages})\n\nTap a country or type its name.`;
  if (isTg(wa)) {
    const nav = [];
    if (pg > 0) nav.push({ text: '◀ Back', callback_data: `ICTRY_PAGE_${pg - 1}` });
    if (pg < pages - 1) nav.push({ text: 'More ▶', callback_data: `ICTRY_PAGE_${pg + 1}` });
    return tgSend(wa, body, [...tgRows(slice.map((c) => ({ id: 'ICTRY_' + c.cc, title: `${c.flag} ${c.name}` })), 2), ...(nav.length ? [nav] : [])]);
  }
  return sendText(wa, `${body}\n\n${slice.map((c, i) => `${i + 1}. ${c.flag} ${c.name}`).join('\n')}\n\nReply with a number or the country name${pg < pages - 1 ? ', *more* for the next page' : ''}${pg > 0 ? ', *back* for the previous' : ''}.`);
}

/** Look up the currency Net365 must charge for this country. Returns null (and tells the user) if unavailable. */
async function intlSetCountry(wa, country, afterText) {
  const s = getSession(wa);
  if (await viOwns(country.cc)) return viStart(wa, country); // this country is served by VTpass: naira + Paystack, not Stripe
  const keep = s.data && s.data.rawNumber;
  let r;
  try { r = await net365.get('/api/payment/preferences', { params: { country: country.cc }, timeout: 15000 }); }
  catch (e) { reset(wa); return sendText(wa, '⚠️ I could not check that country right now. Please try again in a moment.'); }
  const d = r.data || {};
  const cur = d.currency && d.supported_currencies && d.supported_currencies[d.currency];
  const stripeOk = d.recommended_provider === 'stripe' || (d.alternatives || []).includes('stripe');
  if (r.status !== 200 || !d.success || !cur || d.currency === 'NGN' || !stripeOk) {
    reset(wa);
    return sendText(wa, `😕 Airtime to ${country.flag} ${country.name} is not available in chat yet. You can try on ${NET365_PUBLIC_URL}, or reply *airtime* for a Nigerian top-up.`);
  }
  s.data = { country, cc: country.cc, currency: d.currency, cur: { symbol: cur.symbol || d.currency + ' ', decimals: cur.decimals == null ? 2 : cur.decimals, min: Number(cur.min_amount || 1) }, rawNumber: keep };
  s.state = 'INTL_PHONE';
  if (keep) return; // the caller carries on with the number they already typed
  return sendText(wa, `${country.flag} *${country.name}* · you'll pay in *${d.currency}*\n\nSend the phone number to top up (with or without the leading 0, e.g. +${country.dial} …).${afterText || ''}`);
}

async function intlHandlePhone(wa, raw) {
  const s = getSession(wa);
  const c = s.data.country;
  const national = intlNational(c, raw);
  if (!national) return sendText(wa, `❌ That does not look like a valid ${c.name} number. Send it again, or reply *cancel*.`);
  const full = c.dial + national;
  await sendText(wa, '🔎 Checking the number and network…');
  let r;
  try { r = await net365.get('/api/operators/auto-detect', { params: { phone: full, country_code: c.cc }, timeout: 25000 }); }
  catch (e) { return sendText(wa, '⚠️ Network detection is taking longer than expected. Please try again in a moment.'); }
  const op = r.data && r.data.operator;
  if (r.status !== 200 || !r.data.success || !op || !(op.operatorId || op.id)) {
    return sendText(wa, `⚠️ I could not detect that network for a ${c.name} number. Please check the number and try again, or reply *country* if it is in another country.`);
  }
  s.data.rawNumber = undefined;
  s.data.full = full; s.data.national = national;
  s.data.operatorId = String(op.operatorId || op.id); s.data.operatorName = op.name || 'Network';
  s.data.detSource = r.data.source || 'api';
  s.data.guessed = r.data.source === 'prefix_fallback' || r.data.source === 'sandbox_fallback';
  // Last successful network for this number (shared with the website): disagreement means it may have been ported
  const mem = await netMemGet(wa, full, c.cc);
  s.data.firstTime = !(mem && mem.successes > 0);
  if (mem && String(mem.id) !== s.data.operatorId) {
    s.data.detected = { id: s.data.operatorId, name: s.data.operatorName };
    if (s.data.detSource === 'sandbox_fallback') { s.data.operatorId = mem.id; s.data.operatorName = mem.name; s.data.netRemembered = true; s.data.guessed = false; }
    else {
      s.data.lastNet = { id: mem.id, name: mem.name };
      return intlPortPrompt(wa);
    }
  }
  return intlAskAmount(wa);
}

function intlPortPrompt(wa) {
  const s = getSession(wa); const d = s.data; s.state = 'INTL_PORT';
  const last = opShort(d.lastNet.name, d.country), now = opShort(d.operatorName, d.country);
  return sendButtons(wa, T(wa, 'net.port', { last, now }), [{ id: 'IPORT_new', title: clip(T(wa, 'net.port_yes', { now }), 20) }, { id: 'IPORT_old', title: clip(T(wa, 'net.port_no', { last }), 20) }]);
}

function intlAskAmount(wa) {
  const s = getSession(wa); const d = s.data; const cur = d.cur;
  s.state = 'INTL_AMOUNT';
  const quick = [5, 10, 20].map((k) => Math.round(cur.min * k * 100) / 100);
  const max = cur.min * (d.firstTime ? INTL_FIRST_MAX_MULT : INTL_MAX_MULT);
  const text = `✅ ${d.country.flag} ${d.country.name} · ${fmtIntl(d.country, d.national)} · *${d.operatorName}*${d.guessed ? '\n_(network inferred while testing)_' : ''}${d.netRemembered ? '\n' + T(wa, 'net.remembered') : ''}\n\n💥 *How much airtime?*\nTap an amount or type your own (${moneyIn(cur, cur.min)} – ${moneyIn(cur, max)}).${d.firstTime ? `\n_${T(wa, 'intl.firstcap', { max: moneyIn(cur, max) })}_` : ''}`;
  const btns = quick.filter((n) => n <= max).map((n) => ({ id: 'IAMT_' + n, title: moneyIn(cur, n) }));
  if (isTg(wa)) return tgSend(wa, text, [...tgRows(btns, 3), [{ text: T(wa, 'intl.btn_country'), callback_data: 'ICOUNTRY' }, { text: T(wa, 'net.btn'), callback_data: 'NETWORK' }]]);
  return sendButtons(wa, `${text}\n${T(wa, 'intl.hint')}`, btns);
}

async function intlHandleAmount(wa, msg, raw) {
  const s = getSession(wa);
  const cur = s.data.cur;
  const q = /^IAMT_([\d.]+)$/.exec(msg.id || '');
  const amount = q ? Number(q[1]) : parseMoney(raw);
  const max = cur.min * (s.data.firstTime ? INTL_FIRST_MAX_MULT : INTL_MAX_MULT);
  if (!amount || amount < cur.min || amount > max) return sendText(wa, `❌ Enter an amount from ${moneyIn(cur, cur.min)} to ${moneyIn(cur, max)}.${s.data.firstTime && amount > max ? `\n_${T(wa, 'intl.firstcap', { max: moneyIn(cur, max) })}_` : ''}`);
  const dec = cur.decimals === 0 ? 0 : 2;
  const svc = Number(amount.toFixed(dec));
  const fee = Number((svc * FEE_PERCENT / 100).toFixed(dec === 0 ? 0 : 2));
  s.data.amount = svc; s.data.fee = fee; s.data.total = Number((svc + fee).toFixed(dec));
  return intlConfirm(wa);
}

/** The read-back card. A brand-new number must first be verified by typing its last 4 digits. */
async function intlConfirm(wa) {
  const s = getSession(wa); const d = s.data; const cur = d.cur;
  const L = (k, v) => T(wa, k, v);
  const verifying = d.firstTime && !d.verified;
  s.state = verifying ? 'INTL_VERIFY' : 'INTL_CONFIRM';
  const warn = d.netOverride ? `${L('net.override', d.netOverride)}\n\n` : '';
  const rows = [[L('l.country'), `${d.country.flag} ${d.country.name}`], [L('l.to'), fmtIntl(d.country, d.national)], [L('l.network'), d.operatorName], [L('l.airtime'), moneyIn(cur, d.amount)], [L('l.fee'), moneyIn(cur, d.fee)]];
  const body = `🌍 *Ready to send?*\n\n${warn}${card(L('l.order'), rows, [L('l.total'), moneyIn(cur, d.total)])}\n${L('intl.warn')}\n\n${verifying ? L('intl.verify') : L('air.paytxt')}`;
  const country = { id: 'ICOUNTRY', title: clip(L('intl.btn_country'), 20) };
  const cancel = { id: 'CANCEL', title: L('ui.cancel') };
  const pay = { id: 'PAY_INTL', title: L('ui.paynow') };
  const net = { id: 'NETWORK', title: clip(L('net.btn'), 20) };
  if (isTg(wa)) return tgSend(wa, body, [...(verifying ? [] : [[{ text: pay.title, callback_data: pay.id }]]), [{ text: country.title, callback_data: country.id }, { text: net.title, callback_data: net.id }], [{ text: cancel.title, callback_data: cancel.id }]]);
  return sendButtons(wa, `${body}\n${L('net.hint')}`, verifying ? [country, cancel] : [pay, country, cancel]);
}

// Operator list for a foreign country (airtime operators only, detected one first, then A-Z), paged 5 at a time
const opCacheIntl = new Map();
async function intlOperators(cc) {
  const hit = opCacheIntl.get(cc);
  if (hit && Date.now() - hit.t < 10 * 60 * 1000) return hit.list;
  const r = await net365Get(`/api/operators/country/${cc}`);
  const arr = Array.isArray(r.data) ? r.data : (Array.isArray(r.data && r.data.operators) ? r.data.operators : []);
  if (r.status !== 200 || !arr.length) return hit ? hit.list : [];
  const list = arr.filter((o) => (o.operatorId || o.id) && !/data|bundle|\bpin\b|voucher/i.test(o.name || '') && o.data !== true && o.pin !== true && (!o.status || /active/i.test(o.status)))
    .map((o) => ({ id: String(o.operatorId || o.id), name: o.name })).sort((a, b) => String(a.name).localeCompare(String(b.name)));
  if (list.length) opCacheIntl.set(cc, { t: Date.now(), list });
  return list;
}
async function askIntlNetwork(wa, page = 0) {
  const s = getSession(wa); const d = s.data;
  const all = await intlOperators(d.cc);
  if (!all.length) return sendText(wa, T(wa, 'net.unavail'));
  const det = (d.detected && d.detected.id) || d.operatorId;
  const list = [...all.filter((o) => o.id === String(det)), ...all.filter((o) => o.id !== String(det))];
  const per = 5; const slice = list.slice(page * per, page * per + per); const more = list.length > (page + 1) * per;
  if (d.returnState === undefined || s.state !== 'INTL_NETWORK') d.returnState = s.state;
  s.state = 'INTL_NETWORK'; d.netPage = page;
  const text = `${T(wa, 'net.pick')}\n${d.country.flag} ${fmtIntl(d.country, d.national)}`;
  const rows = [...slice.map((o) => ({ id: 'INET_' + o.id, title: (o.id === String(d.operatorId) ? '✓ ' : '') + opShort(o.name, d.country) })), ...(more ? [{ id: 'INET_MORE', title: T(wa, 'net.more') }] : [])];
  if (isTg(wa)) return tgSend(wa, text, tgRows(rows, 2));
  try {
    await graph({ to: wa, type: 'interactive', interactive: { type: 'list', body: { text: beautify(text).slice(0, 1024) },
      action: { button: clip(T(wa, 'net.choose'), 20), sections: [{ title: clip(T(wa, 'l.network'), 24), rows: rows.map((r) => ({ id: r.id, title: clip(r.title, 24) })) }] } } });
  } catch (e) {
    await sendText(wa, `${text}\n\n${rows.map((r, i) => `${i + 1}. ${r.title}`).join('\n')}`);
  }
}
async function setIntlNetwork(wa, op) {
  const s = getSession(wa); const d = s.data;
  const det = d.detected || { id: d.operatorId, name: d.operatorName };
  const differs = String(op.id) !== String(det.id);
  d.detected = det; d.operatorId = op.id; d.operatorName = op.name; d.guessed = false; d.netRemembered = false;
  d.netOverride = differs ? { net: opShort(op.name, d.country), found: opShort(det.name, d.country) } : null;
  await netMemSet(wa, d.full, { id: op.id, name: op.name }, 'chosen', d.cc);
  if (differs) log('🔄 network override (abroad)', mask(wa), d.cc, `${det.name} -> ${op.name}`, d.detSource || '');
  await sendText(wa, T(wa, 'net.set', { net: opShort(op.name, d.country) }));
  const back = d.returnState; d.returnState = undefined;
  return back === 'INTL_CONFIRM' || back === 'INTL_VERIFY' ? intlConfirm(wa) : intlAskAmount(wa);
}

async function payIntl(wa) {
  const s = getSession(wa);
  const d = s.data;
  if (await dupAsk(wa, d.full, d.amount, '+' + d.full, moneyIn(d.cur, d.amount), 'payIntl')) return;
  const a = await authFor(wa);
  if (a.status !== 200 || !a.data.token) { reset(wa); return sendText(wa, authFailText(a)); }
  try {
    const r = await asUser(a.data.token, 'POST', '/api/payment/init', {
      type: 'topup', provider: 'stripe', currency: d.currency, country_code: d.cc,
      amount: d.total, service_amount: d.amount, operator_id: d.operatorId, phone: d.full,
      return_url: `${NET365_PUBLIC_URL}/payment/success`,
      source: isTg(wa) ? 'telegram' : 'whatsapp', operator_name: d.operatorName,
    });
    if (needStepUp(wa, r, () => payIntl(wa))) return;
    const url = r.data.authorization_url || r.data.checkout_url;
    if (r.data.success && url) {
      dupRecord(wa, d.full, d.amount);
      const okText = `🚀 *Final step: pay and it's delivered!*\n\n${card('Pay', [['To', '+' + d.full], ['Airtime', moneyIn(d.cur, d.amount)]], ['PAY', moneyIn(d.cur, d.total)])}\nBy card. It lands the moment payment succeeds, and I'll message you right here.`;
      reset(wa);
      return sendPayLink(wa, okText, url);
    }
    { const pg = await profileGate(wa, r); if (pg === 'retry') return payIntl(wa); if (pg) return; }
    reset(wa);
    if (r.data.code === 'ACCOUNT_REQUIRED') return sendButtons(wa, '🔓 Airtime abroad needs a free Net365 account. Link one to continue.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
    if (r.data.code === 'RATES_UNAVAILABLE') return sendText(wa, '⏳ Foreign exchange rates are updating, so I cannot price this safely right now. You have not been charged. Please try again in a few minutes.');
    return sendText(wa, `❌ ${explainApiError(r, 'I could not create the payment link.')}\n\nYou have not been charged.`);
  } finally { revoke(a.data.token); }
}

// ---------------------------------------------------------------------------
// OVERSEAS BUNDLES SERVED BY VTPASS. An admin switches a country to VTpass; it is then paid in naira by Paystack (never Stripe)
// and a country is served by exactly one processor, so this and the Reloadly flow above never both handle the same country.
// Prices and products come from the server (VTpass's own list); the server re-checks everything at checkout.
// ---------------------------------------------------------------------------
async function viOwns(cc) {
  try { const r = await net365Get('/api/intl/route', { country: cc }); return !!(r.status === 200 && r.data && r.data.success && r.data.vtpass); } catch (_) { return false; }
}
const viLines = (items, label, from = 0) => items.map((it, i) => `${from + i + 1}. ${label(it)}`).join('\n');
function viAsk(wa, text, items, from = 0, more = false) {
  if (!isTg(wa)) return sendText(wa, text);
  const rows = items.map((it, i) => ({ id: 'NUM_' + (from + i + 1), title: String(from + i + 1) }));
  if (more) rows.push({ id: 'VI_MORE', title: 'More ▸' });
  return tgSend(wa, text, tgRows(rows, 4));
}
async function viStart(wa, country) {
  const s = getSession(wa); const keep = s.data && s.data.rawNumber;
  const r = await net365Get('/api/intl/vtpass/catalog', { country: country.cc });
  const types = (r.data && r.data.product_types) || [];
  if (r.status !== 200 || !types.length) { reset(wa); return sendText(wa, `😕 Top-ups to ${country.flag} ${country.name} are not available right now. Please try again shortly, or reply *airtime* for a Nigerian top-up.`); }
  s.data = { vi: { country, cc: country.cc, cur: (r.data && r.data.currency) || '', types } };
  s.state = 'VI_PHONE';
  if (keep) return viPhone(wa, keep);
  return sendText(wa, `${country.flag} *${country.name}*\n\nSend the phone number to top up (with or without the leading 0, e.g. +${country.dial} …).\n\n_You pay in naira by card or bank transfer. Reply *cancel* to stop._`);
}
async function viPhone(wa, raw) {
  const s = getSession(wa); const v = s.data.vi;
  const national = intlNational(v.country, raw);
  if (!national) return sendText(wa, `❌ That does not look like a valid ${v.country.name} number. Send it again, or reply *cancel*.`);
  v.national = national; v.full = v.country.dial + national;
  if (v.types.length === 1) { v.type = v.types[0]; return viAskOperators(wa); }
  s.state = 'VI_TYPE';
  return viAsk(wa, `📦 What would you like to send to *${fmtIntl(v.country, national)}*?\n\n${viLines(v.types, (t) => t.name)}\n\nReply with a number.`, v.types);
}
async function viAskOperators(wa) {
  const s = getSession(wa); const v = s.data.vi;
  const r = await net365Get('/api/intl/vtpass/catalog', { country: v.cc, product_type_id: v.type.id });
  const ops = (r.data && r.data.operators) || [];
  if (r.status !== 200 || !ops.length) { reset(wa); return sendText(wa, `😕 I could not load the networks for ${v.country.name} right now. Please try again shortly.`); }
  v.ops = ops.slice(0, 20);
  if (v.ops.length === 1) { v.op = v.ops[0]; return viAskVariations(wa, 0); }
  s.state = 'VI_OP';
  return viAsk(wa, `📶 Which network?\n\n${viLines(v.ops, (o) => o.name)}\n\nReply with a number.`, v.ops);
}
async function viAskVariations(wa, page = 0) {
  const s = getSession(wa); const v = s.data.vi;
  if (!v.vars) {
    const r = await net365Get('/api/intl/vtpass/catalog', { country: v.cc, product_type_id: v.type.id, operator_id: v.op.id });
    v.vars = (r.data && r.data.variations) || [];
    if (r.status !== 200 || !v.vars.length) { reset(wa); return sendText(wa, `😕 There are no ${v.type.name} options for ${v.op.name} right now. Please try again shortly.`); }
  }
  const per = 8; const from = page * per; const slice = v.vars.slice(from, from + per); const more = v.vars.length > from + per;
  v.page = page; s.state = 'VI_VAR';
  const label = (x) => x.fixed ? `${String(x.name).slice(0, 48)} — ${naira(x.price_ngn)}` : `${String(x.name).slice(0, 48)} — you choose the amount`;
  return viAsk(wa, `🛒 *${v.op.name}* · ${fmtIntl(v.country, v.national)}\n\n${viLines(slice, label, from)}\n\n${more ? 'Reply with a number, or *more* for more options.' : 'Reply with a number.'}`, slice, from, more);
}
async function viPick(wa, x) {
  const s = getSession(wa); const v = s.data.vi;
  v.pick = x;
  if (x.fixed) { v.local = null; v.price = x.price_ngn; return viConfirm(wa); }
  s.state = 'VI_AMOUNT';
  return sendText(wa, `💬 How much should I send${v.cur ? ' (in *' + v.cur + '*)' : ''}? Reply with the amount, like *10*.`);
}
function viConfirm(wa) {
  const s = getSession(wa); const v = s.data.vi;
  const fee = feeFor(v.price); v.fee = fee; v.total = Math.round((v.price + fee) * 100) / 100;
  const rows = [['Country', `${v.country.flag} ${v.country.name}`], ['To', fmtIntl(v.country, v.national)], ['Network', v.op.name], ['Product', String(v.pick.name).slice(0, 30)]];
  if (v.local) rows.push(['Amount', `${v.cur} ${v.local}`]);
  rows.push(['Price', naira(v.price)], ['Fee', fee ? naira(fee) : 'none']);
  s.state = 'VI_CONFIRM';
  return sendButtons(wa, `🌍 *Ready to send?*\n\n${card('Order', rows, ['TOTAL', naira(v.total)])}\nDouble-check the number: overseas top-ups cannot be reversed. Pay by card or bank transfer.\n_If the price moves before you pay, I will tell you._`,
    [{ id: 'VI_PAY', title: 'Pay now' }, { id: 'ICOUNTRY', title: 'Change country' }, { id: 'CANCEL', title: 'Cancel' }]);
}
async function viPay(wa) {
  const v = getSession(wa).data.vi;
  return startPayment(wa, '/api/intl/vtpass/checkout', {
    country: v.cc, operator_id: v.op.id, product_type_id: v.type.id, variation_code: v.pick.code, phone: v.full,
    local_amount: v.local || undefined, source: isTg(wa) ? 'telegram' : 'whatsapp', return_url: `${NET365_PUBLIC_URL}/payment/success`,
  }, `🚀 *Final step: pay and it's delivered!*\n\n${card('Pay', [['To', '+' + v.full], ['Product', String(v.pick.name).slice(0, 30)]], ['PAY', naira(v.total)])}\nBy card or bank transfer. It lands the moment payment succeeds, and I'll message you right here.`);
}

// ---------------------------------------------------------------------------
// SCHEDULES (recurring top-up reminders with a pay link; Net365 never charges without the customer paying)
// ---------------------------------------------------------------------------
const DAY_NAMES = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday'];
const cap = (w) => w.charAt(0).toUpperCase() + w.slice(1);
function parseClock(text) {
  const m = /^(\d{1,2})(?::(\d{2}))?\s*(am|pm)?$/i.exec(String(text || '').trim());
  if (!m) return null;
  let h = Number(m[1]); const min = Number(m[2] || 0); const ap = (m[3] || '').toLowerCase();
  if (ap === 'pm' && h < 12) h += 12;
  if (ap === 'am' && h === 12) h = 0;
  if (h > 23 || min > 59) return null;
  return `${String(h).padStart(2, '0')}:${String(min).padStart(2, '0')}`;
}
function parseDay(text) {
  const t = String(text || '').trim().toLowerCase();
  return t.length >= 3 ? DAY_NAMES.findIndex((d) => d.startsWith(t)) : -1;
}
function whenText(d) {
  if (d.freq === 'daily') return `every day at ${d.time}`;
  if (d.freq === 'weekly') return `every ${cap(DAY_NAMES[d.dow])} at ${d.time}`;
  return `on day ${d.dom} of every month at ${d.time}`;
}
const freqWord = (f, s) => (f === 'daily' ? 'every day' : f === 'weekly' ? `weekly${s.day_of_week != null ? ' ' + cap(DAY_NAMES[Number(s.day_of_week)] || '').slice(0, 3) : ''}` : f === 'monthly' ? `monthly (day ${s.day_of_month || 1})` : String(f || ''));

async function withUser(wa, fn) {
  const a = await bot('/api/whatsapp/auth', { wa, require_pin: false });
  if (a.status !== 200 || !a.data.token) return null;
  try { return await fn(a.data.token); } finally { revoke(a.data.token); }
}

async function schedulesList(wa) {
  const r = await withUser(wa, (tok) => asUser(tok, 'GET', '/api/scheduler/schedules'));
  const s = getSession(wa);
  if (!r || r.status !== 200 || !r.data.success) { reset(wa); return sendText(wa, '⚠️ I could not load your schedules right now. Please try again shortly.'); }
  const list = (r.data.schedules || []).filter((x) => String(x.status || 'active') !== 'deleted').slice(0, 8);
  s.state = 'SCH_LIST'; s.data = { schIds: list.map((x) => x.id) };
  const buttons = [{ id: 'SCH_NEW', title: 'New schedule' }, ...(list.length ? [{ id: 'SCH_DEL', title: 'Remove one' }] : []), { id: 'MENU', title: 'Menu' }];
  if (!list.length) {
    return sendButtons(wa, `⏰ *Your schedules*\n\nNothing scheduled yet. Set up a recurring top-up or bill (for example airtime for Mum, or your light bill every month). When it is due I message you here with a pay link. Nothing is charged unless you pay.`, buttons);
  }
  const lines = list.map((x, i) => {
    const who = x.service_type === 'utility' ? `${x.biller_name || 'Bill'} ${maskAcct(x.subscriber_account)}`.trim() : x.phone ? `0${String(x.phone).replace(/\D/g, '').slice(-10, -7)}••••${String(x.phone).replace(/\D/g, '').slice(-3)}` : (x.biller_name || x.service_type || '');
    const icon = x.service_type === 'utility' ? (/ELECTRIC|POWER|DISCO|IKEDC|EKEDC|AEDC|PHED|IBEDC|KEDCO/i.test(x.biller_name || '') ? '💡' : '📺') : '📱';
    const paused = String(x.status) === 'paused' ? ' (paused)' : '';
    return `${i + 1}. ${icon} *${String(x.name || 'Schedule').slice(0, 30)}*${paused}\n    ${who} · ${naira(x.amount)} · ${freqWord(x.frequency, x)}`;
  });
  return sendButtons(wa, `⏰ *Your schedules*\n\n${lines.join('\n\n')}\n\n_I message you here with a pay link when one is due. Nothing is charged unless you pay._`, buttons);
}

async function scheduleDetectNumber(wa, raw) {
  const s = getSession(wa);
  const national = nigerianNational(raw, wa);
  if (!national) return sendText(wa, '❌ Please send a valid Nigerian number, e.g. *08012345678*, or reply *cancel*.');
  await sendText(wa, '🔎 Checking the number and network…');
  let r;
  try { r = await net365.get('/api/operators/auto-detect', { params: { phone: '0' + national, country_code: 'NG' }, timeout: 20000 }); }
  catch (e) { return sendText(wa, '⚠️ Network detection is taking longer than expected. Please try again in a moment.'); }
  const op = r.data && r.data.operator;
  if (r.status !== 200 || !r.data.success || !op || !(op.operatorId || op.id)) return sendText(wa, '⚠️ I could not detect that network. Please check the number and try again.');
  s.data.national = national; s.data.operatorId = String(op.operatorId || op.id); s.data.operatorName = op.name || 'Network';
  await applyNetMemory(wa, s.data, undefined, undefined, 'stored');
  s.state = 'SCH_AMOUNT';
  const text = `✅ 0${national} · *${s.data.operatorName}*\n\nHow much airtime each time? Tap an amount or type your own (${naira(AIRTIME_MIN)} – ${naira(AIRTIME_MAX)}).`;
  if (isTg(wa)) return tgSend(wa, text, tgRows(QUICK_AMOUNTS.map((n) => ({ id: 'AMT_' + n, title: '₦' + n.toLocaleString() })), 3));
  return sendButtons(wa, text, [100, 500, 1000].map((n) => ({ id: 'AMT_' + n, title: '₦' + n.toLocaleString() })));
}

const maskAcct = (a) => { a = String(a || ''); return a.length > 6 ? `${a.slice(0, 2)}••••${a.slice(-3)}` : a; };
function schedRows(d) {
  return d.schedBill
    ? [['Bill', d.billerName], ['Account', maskAcct(d.subscriberAccount)], ['Amount', naira(d.amount)], ['When', whenText(d)]]
    : [['For', `0${d.national.slice(0, 3)}••••${d.national.slice(-3)}`], ['Network', d.operatorName], ['Amount', naira(d.amount)], ['When', whenText(d)]];
}

async function scheduleCreate(wa) {
  const d = getSession(wa).data;
  const masked = d.schedBill ? maskAcct(d.subscriberAccount) : `0${d.national.slice(0, 3)}••••${d.national.slice(-3)}`;
  const base = { recipient_type: 'individual', frequency: d.freq, amount: d.amount, currency: 'NGN', country_code: 'NG', day_of_month: d.dom || 1, day_of_week: d.dow || 0, time: d.time, timezone: 'Africa/Lagos', status: 'active' };
  const sv = d.svc;
  const body = d.schedSvc && sv
    ? { ...base, name: `${String(d.billerName).slice(0, 28)} ${masked}`, service_type: 'tv', biller_name: d.billerName, subscriber_account: d.subscriberAccount, phone: sv.phone,
        metadata: { product: sv.product, variation_code: sv.mode === 'renew' ? '' : (sv.plan ? sv.plan.code : ''), subscription_type: ['dstv', 'gotv'].includes(sv.product) ? (sv.mode === 'renew' ? 'renew' : 'change') : '', contact_phone: sv.phone, max_amount: null } }
    : d.schedBill
    ? { ...base, name: `${String(d.billerName).slice(0, 28)} ${masked}`, service_type: 'utility', biller_id: d.billerId, biller_name: d.billerName, subscriber_account: d.subscriberAccount }
    : { ...base, name: `Airtime ${masked}`, service_type: 'airtime', operator_id: d.operatorId, operator_name: d.operatorName, phone: '0' + d.national };
  const r = await withUser(wa, (tok) => asUser(tok, 'POST', '/api/scheduler/schedules', body));
  if (!r || r.status !== 200 || !r.data.success) { reset(wa); return sendText(wa, `❌ ${r && r.data && r.data.error ? r.data.error : 'I could not save that schedule.'}\n\nNothing was scheduled.`); }
  const text = `✅ *Schedule saved*\n\n${card('Schedule', schedRows(d))}\nWhen it is due I'll message you here with a pay link. Nothing is charged unless you pay.`;
  reset(wa);
  return sendButtons(wa, text, [{ id: 'SCHEDULE', title: '⏰ My schedules' }, { id: 'MENU', title: 'Menu' }]);
}

// ---------------------------------------------------------------------------
// SPENDING MONITOR (facts from the customer's own completed Net365 payments; not financial advice)
// ---------------------------------------------------------------------------
const nairaShort = (n) => `₦${Math.round(Number(n || 0)).toLocaleString('en-NG')}`;
const bar = (pct, n = 8) => { const f = Math.max(0, Math.min(n, Math.round((Number(pct) || 0) / 100 * n))); return '▰'.repeat(f) + '▱'.repeat(n - f); };

function renderSpending(d, heading, lang = 'en') {
  const L = (k, v) => i18n.tr(lang, k, v);
  const catName = (n) => { const e = i18n.S['cat.' + n]; return e ? L('cat.' + n) : n; };
  if (!d.count) {
    return `📊 *${heading || L('sp.title')}* · ${d.label || d.month}\n\n${L('sp.empty')}${d.abroad_count ? `\n\n_${L('sp.abroad', { n: d.abroad_count }).trim()}_` : ''}`;
  }
  const vs = d.last_month_total > 0 && d.change_pct !== null && d.change_pct !== undefined ? `${nairaShort(d.last_month_total)} (${d.change_pct >= 0 ? '+' : ''}${d.change_pct}%)` : L('sp.nodata');
  const top = Math.max(...d.by_category.map((c) => c.amount), 1);
  const summary = card(L('sp.sum'), [[L('sp.spent'), naira(d.total)], [L('sp.payments'), String(d.count)], [L('sp.fees'), naira(d.fees)], [L('sp.before'), vs]]);
  const where = card(L('sp.where'), d.by_category.slice(0, 5).map((c) => [catName(c.name), `${nairaShort(c.amount)} ${bar(c.amount / top * 100, 6)}`]));
  const bud = d.budget ? `\n${card(L('sp.budget'), [[L('sp.limit'), naira(d.budget)], [L('sp.used'), `${bar(Math.min(100, d.budget_pct), 8)} ${d.budget_pct}%`], [L('sp.days'), String(d.days_left)]])}` : '';
  const up = (d.upcoming || []).length ? `\n📅 *${L('sp.coming')}*\n${d.upcoming.map((u) => `• ${String(u.name).slice(0, 32)} · ${nairaShort(u.amount)} · ${u.due_label}`).join('\n')}\n` : '';
  const tips = (d.tips || []).length ? `\n${d.tips.map((t) => `💡 ${t}`).join('\n')}\n` : '';
  const foot = `\n_${L('sp.foot', { abroad: d.abroad_count ? L('sp.abroad', { n: d.abroad_count }) : '' })}_`;
  return `📊 *${heading || L('sp.title')}* · ${d.label || d.month}\n\n${summary}\n${where}${bud}${up}${tips}${foot}`;
}

async function spendingView(wa, period) {
  const r = await bot('/api/whatsapp/spending', { wa, period: period || 'monthly' });
  reset(wa);
  if (r.status === 404 || (r.status === 200 && r.data.guest)) {
    return sendButtons(wa, T(wa, 'sp.guest'), [{ id: 'LINK', title: T(wa, 'ui.link') }, { id: 'MENU', title: T(wa, 'ui.menu') }]);
  }
  if (r.status !== 200 || !r.data.success) return sendText(wa, T(wa, 'err.spend'));
  const d = r.data;
  return sendButtons(wa, renderSpending(d, null, getLang(wa)), [{ id: 'SPEND_BUDGET', title: T(wa, d.budget ? 'sp.change' : 'sp.set') }, { id: 'REPORTS', title: clip(T(wa, 'm.reports'), 20) }, { id: 'MENU', title: T(wa, 'ui.menu') }]);
}

// Reports: weekly / monthly summaries delivered to this chat and/or the verified account email
async function reportsStart(wa) {
  const r = await bot('/api/whatsapp/report_prefs', { wa });
  if (r.status === 403) { reset(wa); return sendButtons(wa, '🔓 Reports need a free Net365 account. Link one to continue.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]); }
  if (r.status !== 200 || !r.data.success) { reset(wa); return sendText(wa, '⚠️ I could not load your report settings. Please try again shortly.'); }
  const p = r.data.prefs;
  const s = getSession(wa); s.state = 'REP_FREQ'; s.data = { emailOk: !!r.data.email_ok };
  const now = p.enabled ? `*${p.period}* reports to ${p.channel === 'both' ? 'this chat and your email' : p.channel === 'email' ? 'your email' : 'this chat'}` : '*off*';
  return sendButtons(wa, `📬 *Money reports*\n\nA short summary of what you spent, how it compares, and what is coming up. Right now: ${now}.\n\nHow often would you like one?`, [{ id: 'REPF_weekly', title: 'Weekly' }, { id: 'REPF_monthly', title: 'Monthly' }, { id: 'REPF_off', title: 'Off' }]);
}
async function reportsSave(wa, period, channel) {
  const r = await bot('/api/whatsapp/report_prefs', { wa, period, channel });
  reset(wa);
  if (r.status === 400 && r.data.error === 'email_not_verified') return sendButtons(wa, '✉️ Verify the email on your Net365 account first to get reports by email. Chat reports still work.', [{ id: 'REPORTS', title: 'Reports' }, { id: 'MENU', title: 'Menu' }]);
  if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not save that. Please try again.');
  if (period === 'off') return sendButtons(wa, '🔕 Reports are off. You can turn them back on any time.', [{ id: 'REPORTS', title: 'Reports' }, { id: 'MENU', title: 'Menu' }]);
  const when = period === 'weekly' ? 'every Monday morning' : 'on the 1st of each month';
  return sendButtons(wa, `✅ Done. You will get a ${period} report ${when} (Lagos time), only when there is something to report.`, [{ id: 'SPENDING', title: 'Spending now' }, { id: 'MENU', title: 'Menu' }]);
}

// Plain-language questions: "how much did I spend on electricity last month?"
const ASK_RE = /^(ask\b|how much\b|how many\b|what('?s| is| was| were| did)\b.*\b(spen[dt]|bills?|budget|fees?|top ?ups?|paid)|did i\b|am i\b|compare\b|which number\b)/;
async function askAdvisor(wa, question) {
  const r = await bot('/api/whatsapp/ask', { wa, question: String(question).slice(0, 500) });
  reset(wa);
  if (r.status === 403) return sendButtons(wa, '🔓 I can answer questions about your spending once you link a free Net365 account.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
  if (r.status !== 200 || !r.data.success) return sendText(wa, T(wa, 'sp.q.fail'));
  return sendButtons(wa, `💬 ${r.data.answer}\n\n${T(wa, 'sp.q.foot')}`, [{ id: 'SPENDING', title: T(wa, 'qk.spend') }, { id: 'MENU', title: T(wa, 'ui.menu') }]);
}

async function budgetAsk(wa) {
  const s = getSession(wa);
  s.state = 'SPEND_BUDGET'; s.data = {};
  const text = '🎯 *Monthly budget*\n\nHow much do you want to spend on airtime and bills each month? Tap an amount or type your own, e.g. *30000* or *30k*. I will warn you when you pass 80%.\n\nReply *off* to remove it, or *cancel*.';
  if (isTg(wa)) return tgSend(wa, text, [...tgRows([10000, 20000, 50000, 100000].map((n) => ({ id: 'BUD_' + n, title: nairaShort(n) })), 2), [{ text: 'Remove budget', callback_data: 'BUD_off' }]]);
  return sendButtons(wa, text, [10000, 20000, 50000].map((n) => ({ id: 'BUD_' + n, title: nairaShort(n) })));
}

async function budgetSet(wa, amount) {
  if (amount === null || Number.isNaN(amount) || (amount !== 0 && (amount < 1000 || amount > 100000000))) return sendText(wa, `❌ Send a monthly budget from ${nairaShort(1000)} to ${nairaShort(100000000)}, e.g. *30000*, or reply *off*.`);
  const r = await bot('/api/whatsapp/budget', { wa, amount });
  if (r.status === 403) { reset(wa); return sendButtons(wa, '🔓 Budgets need a free Net365 account. Link one to continue.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]); }
  if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not save that budget. Please try again.');
  await sendText(wa, amount ? `✅ Budget set to *${naira(amount)}* a month.` : '✅ Budget removed.');
  return spendingView(wa);
}

// ---------------------------------------------------------------------------
// Duplicate-send guard: the same chat, number and amount within DUP_WINDOW_MIN minutes asks before a second payment link.
// Ratings: after a delivered order Flask may include rate_ref; the buttons carry no reference (kept here per chat).
// ---------------------------------------------------------------------------
const RATING_DELAY_MS = process.env.RATING_DELAY_MS !== undefined ? Number(process.env.RATING_DELAY_MS) : 4000;
const DUP_GUARD_ENABLED = !/^(0|false|no|off)$/i.test(String(process.env.DUP_GUARD_ENABLED || 'true'));
const DUP_WINDOW_MIN = Math.max(1, Number(process.env.DUP_WINDOW_MIN) || 10);
const recentPay = new Map();
const ratePending = new Map();
function dupKey(wa, number, amount) { return `${wa}|${String(number).replace(/\D/g, '')}|${Number(amount).toFixed(2)}`; }
function dupRecord(wa, number, amount) {
  const now = Date.now();
  for (const [k, t] of recentPay) if (now - t > DUP_WINDOW_MIN * 60000) recentPay.delete(k);
  recentPay.set(dupKey(wa, number, amount), now);
}
/** Returns true when it asked the question (the caller must stop). */
async function dupAsk(wa, number, amount, shownTo, shownAmount, fnName) {
  const s = getSession(wa);
  if (!DUP_GUARD_ENABLED) return false;
  if (s.data.dupOk) { s.data.dupOk = false; return false; }
  const t = recentPay.get(dupKey(wa, number, amount));
  if (!t || Date.now() - t > DUP_WINDOW_MIN * 60000) return false;
  s.data.dupFn = fnName;
  await sendButtons(wa, T(wa, 'dup.warn', { to: shownTo, amount: shownAmount, min: Math.max(1, Math.round((Date.now() - t) / 60000)) }),
    [{ id: 'DUP_YES', title: T(wa, 'dup.yes') }, { id: 'DUP_NO', title: T(wa, 'dup.no') }]);
  return true;
}
// 5-point scale: 5 Excellent, 4 Good, 3 Average, 2 Poor, 1 Very poor. Button ids are RATE5_<n>; the old RATE_1..3 ids (messages
// sent before this version) are mapped in the dispatcher.
const RATE_FACES = { 5: '😍', 4: '🙂', 3: '😐', 2: '🙁', 1: '😞' };
async function askRating(wa, ref) {
  ratePending.set(wa, { ref, at: Date.now() });
  if (isTg(wa)) {
    return tgSend(wa, `${T(wa, 'rate.ask')}\n_${T(wa, 'rate.legend')}_`, [[5, 4, 3, 2, 1].map((n) => ({ text: `${RATE_FACES[n]} ${n}`, callback_data: `RATE5_${n}` }))]);
  }
  try {
    await graph({ to: wa, type: 'interactive', interactive: { type: 'list', body: { text: beautify(T(wa, 'rate.ask')).slice(0, 1024) },
      action: { button: clip(T(wa, 'rate.btn'), 20), sections: [{ title: clip(T(wa, 'rate.btn'), 24), rows: [5, 4, 3, 2, 1].map((n) => ({ id: `RATE5_${n}`, title: clip(T(wa, `rate.${n}`), 24) })) }] } } });
  } catch (e) {
    log('⚠️ rating list failed, using buttons', mask(wa), e.response?.data?.error?.message || e.message);
    await sendButtons(wa, `${T(wa, 'rate.ask')}\n${T(wa, 'rate.legend')}`, [{ id: 'RATE5_5', title: clip(T(wa, 'rate.5'), 20) }, { id: 'RATE5_3', title: clip(T(wa, 'rate.3'), 20) }, { id: 'RATE5_1', title: clip(T(wa, 'rate.1'), 20) }]);
  }
}
async function handleRating(wa, score) {
  const p = ratePending.get(wa);
  if (!p) return sendText(wa, T(wa, 'rate.thanks'));
  await bot('/api/whatsapp/rate', { wa, reference: p.ref, rating: score, scale: 5 });
  if (score <= 2) { // Poor or Very poor: ask what went wrong so support can follow up
    const s = getSession(wa);
    s.state = 'RATE_NOTE'; s.data = { ref: p.ref, score };
    return sendText(wa, T(wa, 'rate.note', { ref: p.ref }));
  }
  ratePending.delete(wa);
  await sendText(wa, T(wa, 'rate.thanks'));
  return maybeNps(wa);
}

async function payByLink(wa) {
  const s = getSession(wa);
  const d = s.data;
  if (await dupAsk(wa, d.national, d.amount, '0' + d.national, naira(d.amount), 'payByLink')) return;
  const a = await authFor(wa);
  if (a.status !== 200 || !a.data.token) { reset(wa); return sendText(wa, authFailText(a)); }
  try {
    const r = await asUser(a.data.token, 'POST', '/api/payment/init', {
      type: 'topup', provider: 'paystack', currency: 'NGN', country_code: 'NG',
      amount: d.total, service_amount: d.amount, operator_id: d.operatorId, phone: d.national,
      return_url: `${NET365_PUBLIC_URL}/payment/success`,
      source: isTg(wa) ? 'telegram' : 'whatsapp', operator_name: d.operatorName, save_card: !!d.saveCard,
    });
    if (needStepUp(wa, r, () => payByLink(wa))) return;
    const url = r.data.authorization_url || r.data.checkout_url;
    if (r.data.success && url) {
      dupRecord(wa, d.national, d.amount);
      reset(wa);
      const msgText = `${T(wa, 'air.final_title')}\n${trail(4, 4, getLang(wa))}\n\n${card(T(wa, 'l.pay_card'), [[T(wa, 'l.to'), '0' + d.national], [T(wa, 'l.airtime'), naira(d.amount)]], [T(wa, 'l.pay'), naira(d.total)])}\n${T(wa, 'air.final2')}`;
      return sendPayLink(wa, msgText, url);
    }
    { const pg = await profileGate(wa, r); if (pg === 'retry') return payByLink(wa); if (pg) return; }
    if (r.data.code === 'EMAIL_NEEDED') { s.state = 'GUEST_EMAIL'; return sendText(wa, '📧 Where should we email your receipt?'); }
    reset(wa);
    return sendText(wa, `❌ ${explainApiError(r, 'I could not create the payment link.')}`);
  } finally { revoke(a.data.token); }
}

// On Telegram secrets are hidden behind a tap (||spoiler||); WhatsApp has no spoilers so it keeps monospace.
const secretText = (v, tg) => (tg ? `||${v}||` : `\`${v}\``);
const cardLines = (cards, tg) => (cards || []).map((c, i) => [
  cards.length > 1 ? `Card ${i + 1}` : null,
  c.cardNumber ? `Code: ${secretText(c.cardNumber, tg)}` : null,
  c.pinCode ? `PIN: ${secretText(c.pinCode, tg)}` : null,
  c.redemptionUrl ? `Redeem: ${c.redemptionUrl}` : null,
].filter(Boolean).join('\n')).join('\n\n');

function showGiftcards(wa, r, q) {
  const s = getSession(wa);
  if (r.status !== 200) { reset(wa); return sendText(wa, '⚠️ I could not load gift cards right now. Please try again shortly.'); }
  if (r.data.enabled === false) { reset(wa); return sendText(wa, '🎁 Gift cards are coming very soon. Reply *airtime* to top up in the meantime.'); }
  const items = (r.data.items || []).slice(0, 8);
  if (!items.length) { s.state = 'GC_PICK'; s.data = { gcItems: [] }; return sendText(wa, q ? `🔎 No gift cards matched "${q}". Try another brand (e.g. *steam*, *netflix*), or reply *cancel*.` : '🎁 No gift cards are available right now.'); }
  s.state = 'GC_PICK'; s.data = { gcItems: items };
  const lines = items.map((it, i) => `${i + 1}. ${it.name}${it.from_ngn ? ` — from ${naira(it.from_ngn)}` : ''}`).join('\n');
  const text = `🎁 *Gift cards*${q ? ` matching "${q}"` : ' — popular picks'}\n\n${lines}\n\nReply with a number, or type a brand name to search.`;
  return isTg(wa) ? tgSend(wa, text, tgRows(items.map((it, i) => ({ id: 'NUM_' + (i + 1), title: String(i + 1) })), 4)) : sendText(wa, text);
}

async function payOptions(wa, payId) {
  const s = getSession(wa);
  s.data.cardLast4 = null; s.data.saveCard = false;
  const cancel = { id: 'CANCEL', title: T(wa, 'ui.cancel') };
  const r = await bot('/api/whatsapp/card/status', { wa });
  if (r.status === 200 && r.data.enabled) {
    if (r.data.card) { s.data.cardLast4 = r.data.card.last4; return [{ id: 'PAY_SAVED', title: T(wa, 'ui.paysaved', { last4: r.data.card.last4 }) }, { id: payId, title: T(wa, 'ui.other') }, cancel]; }
    return [{ id: payId, title: T(wa, 'ui.paynow') }, { id: payId + '_SAVE', title: T(wa, 'ui.paysave') }, cancel];
  }
  return [{ id: payId, title: T(wa, 'ui.paynow') }, cancel];
}

function askSavedCardPin(wa) {
  const s = getSession(wa);
  const d = s.data;
  const total = d.gcChoice ? d.gcChoice.price : d.billerId ? d.utilityTotal : d.total;
  s.state = 'PIN'; s.data.next = 'PAY_SAVED'; s.data.tries = 0;
  return sendText(wa, `🔐 Enter your Net365 PIN to pay ${naira(total)} with your saved card •••• ${d.cardLast4 || ''}.`);
}

async function billerLimits(billerId) {
  try {
    const r = await net365Get('/api/utilities/billers', { countryISOCode: 'NG', size: 100 });
    const list = Array.isArray(r.data) ? r.data : (r.data.billers || []);
    const b = list.find((x) => String(x.id || x.billerId) === String(billerId));
    if (b) return { min: Number(b.minAmount || b.min || 50), max: Number(b.maxAmount || b.max || 500000), sandbox: b.isSandbox === true };
  } catch (_) { /* fall through */ }
  return { min: 50, max: 500000, sandbox: false };
}

async function useSaved(wa, id) {
  const s = getSession(wa);
  const pre = Number(s.data && s.data.preAmount) || null; // set by "airtime to mum 500"
  const r = await bot('/api/whatsapp/saved/get', { wa, id });
  if (r.status !== 200 || !r.data.success) { reset(wa); return sendText(wa, '⚠️ That saved item is no longer available. Reply *saved* to see your list.'); }
  const d = r.data;
  if (d.kind === 'airtime') {
    s.data = { national: d.national, operatorId: d.operator_id, operatorName: d.operator_name || 'Network' };
    await applyNetMemory(wa, s.data, undefined, undefined, 'stored');
    if (pre && pre >= AIRTIME_MIN && pre <= AIRTIME_MAX) { s.data.amount = pre; return airConfirm(wa); }
    return askAmount(wa);
  }
  await sendText(wa, T(wa, 'bill.checking'));
  const lim = await billerLimits(d.biller_id);
  const v = await net365.post('/api/utilities/validate', { biller_id: d.biller_id, subscriber_account: d.account }, { timeout: 20000, validateStatus: () => true });
  const vd = v.data || {};
  if (v.status !== 200 || vd.valid !== true) { reset(wa); return sendText(wa, `❌ I could not verify that account with ${d.biller_name} right now. No payment has been made. Try again shortly.`); }
  s.data = { billerId: d.biller_id, billerName: d.biller_name, subscriberAccount: d.account, customerName: vd.customerName || vd.customer_name || '', minAmount: lim.min, maxAmount: lim.max, sandbox: lim.sandbox };
  s.state = 'UTILITY_AMOUNT';
  return sendText(wa, `✅ *${d.label}*\n${s.data.customerName ? `Customer: ${s.data.customerName}\n` : ''}\nEnter the amount in naira (${naira(lim.min)} – ${naira(lim.max)}).`);
}

const MERCHANT_MAX = Number(env('MERCHANT_MAX_NGN', '200000'));
const MERCHANT_CATS = [['shop', '🛍️ Shop / store'], ['food', '🍲 Food & drinks'], ['school', '🎓 School / training'], ['faith', '⛪ Faith / community'], ['services', '🛠️ Services'], ['other', '📦 Other']];

async function startPayCode(wa, code) {
  const s = getSession(wa);
  const r = await bot('/api/whatsapp/merchant/lookup', { wa, code });
  if (r.status !== 200) { reset(wa); return sendText(wa, '⚠️ I could not look that business up right now. Please try again shortly.'); }
  if (r.data.enabled === false) { reset(wa); return sendText(wa, '🏪 Business payments are coming soon.'); }
  if (!r.data.found) { s.state = 'MP_CODE'; s.data = {}; return sendText(wa, `🔎 I could not find "${String(code).slice(0, 14)}". Check the code and send it again, or reply *cancel*.`); }
  if (!r.data.active) { reset(wa); return sendText(wa, `⏳ *${r.data.business_name}* is not accepting Net365 payments yet.`); }
  s.data = { mCode: r.data.code, mName: r.data.business_name }; s.state = 'MP_AMOUNT';
  const text = `🏪 *${r.data.business_name}*\n\nHow much would you like to pay? (${naira(100)} – ${naira(MERCHANT_MAX)})\nTap an amount or type your own, like *3500*.`;
  return isTg(wa) ? tgSend(wa, text, tgRows([500, 1000, 2000, 5000, 10000].map((n) => ({ id: 'AMT_' + n, title: '₦' + n.toLocaleString() })), 3)) : sendText(wa, text);
}

async function payMerchant(wa) {
  const s = getSession(wa);
  const d = s.data;
  const st = await bot('/api/whatsapp/status', { wa });
  if (st.status === 200 && !st.data.linked && !st.data.guest) await bot('/api/whatsapp/guest/start', { wa });
  return startPayment(wa, '/api/merchants/pay-init', {
    code: d.mCode, amount: d.mAmount, note: d.mNote || '', source: isTg(wa) ? 'telegram' : 'whatsapp',
    return_url: `${NET365_PUBLIC_URL}/payment/success`,
  }, `🚀 *Final step!*\n\n${card('Pay', [['To', d.mName], ['Extra fee', 'none']], ['PAY', naira(d.mAmount)])}\nYou'll get a confirmation here the moment it goes through.`, 'MP');
}

// Net365 only moves money for accounts with a VERIFIED mobile number. Instead of leaving the customer stuck on an error, fix it in the chat.
// Returns false (not this error), 'retry' (a WhatsApp chat's own number was just adopted: run the payment once more) or true (handled).
const profRetryAt = new Map();
async function profileGate(wa, r) {
  if (!r || !r.data || r.data.error_code !== 'PROFILE_INCOMPLETE') return false;
  if (!isTg(wa) && Date.now() - (profRetryAt.get(wa) || 0) > 60000) {
    profRetryAt.set(wa, Date.now()); if (profRetryAt.size > 5000) profRetryAt.clear();
    await bot('/api/bot/contact/get', { wa }); ctCache.delete(wa);
    return 'retry';
  }
  reset(wa);
  const pu = r.data.complete_profile_url || `${NET365_PUBLIC_URL}/complete-profile`;
  const why = '📲 *One quick step*\n\nTo protect your money, Net365 needs your mobile number *verified* before a payment. You have not been charged.\n\n';
  if (isTg(wa)) await tgSend(wa, why + 'Tap the button and share your own number. It takes one tap, and you will not be asked again. Then start your purchase again.', [[{ text: '📲 Verify my number (1 tap)', callback_data: 'CT_SHARE' }], [{ text: 'Menu', callback_data: 'MENU' }]]);
  else await sendButtons(wa, why + `Verify it once here: ${pu}\nThen come back and try again.`, [{ id: 'MENU', title: 'Menu' }]);
  return true;
}
async function startPayment(wa, path, payload, okText, resume, hooks = {}) {
  const a = await authFor(wa);
  if (a.status !== 200 || !a.data.token) { reset(wa); return sendText(wa, authFailText(a)); }
  try {
    const r = await asUser(a.data.token, 'POST', path, payload);
    if (needStepUp(wa, r, () => startPayment(wa, path, payload, okText, resume))) return;
    const url = r.data.authorization_url || r.data.checkout_url;
    if (r.data.code === 'EMAIL_NEEDED' && resume) {
      const s = getSession(wa);
      s.state = 'GUEST_EMAIL'; s.data.resume = resume;
      return sendText(wa, `📧 *One quick thing*\nWhere should we email your receipt?\n\n_Only used for your receipt and Net365 updates. Reply *cancel* to stop._`);
    }
    if (hooks.phoneNeeded && !(r.data.success && url) && /valid Nigerian phone/i.test(String(r.data.error || ''))) return hooks.phoneNeeded();
    reset(wa);
    if (r.data.success && url) {
      return sendPayLink(wa, okText, url);
    }
    { const pg = await profileGate(wa, r); if (pg === 'retry') return startPayment(wa, path, payload, okText, resume, hooks); if (pg) return; }
    if (r.data.code === 'FROZEN') return sendText(wa, FROZEN_TEXT);
    if (r.data.code === 'ACCOUNT_REQUIRED') return sendButtons(wa, '🔓 This needs a free Net365 account. Link one to continue.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
    return sendText(wa, `❌ ${explainApiError(r, 'I could not create the payment link.')}\n\nYou have not been charged.`);
  } finally { revoke(a.data.token); }
}

async function payUtility(wa) {
  const d = getSession(wa).data;
  if (d.elecHub) {
    return startPayment(wa, '/api/electricity/checkout', {
      key: d.discoKey, meter: d.subscriberAccount, meter_type: d.meterType || 'prepaid', amount: d.utilityAmount,
      phone: d.contactPhone || (await ctPhone(wa)) || (isTg(wa) ? undefined : String(wa).replace(/\D/g, '')),
      return_url: `${NET365_PUBLIC_URL}/payment/success`, source: isTg(wa) ? 'telegram' : 'whatsapp', save_card: !!d.saveCard,
    }, `🚀 *Final step!*\n\n${card('Pay', [['Bill', d.billerName]], ['PAY', naira(d.utilityTotal)])}\nBy card or bank transfer. It goes through right after, and I'll message you here with your token and receipt.`, undefined, {
      // No usable phone on the account: ask for it here, so the number is never mistaken for an airtime request.
      phoneNeeded: () => { const s2 = getSession(wa); s2.state = 'UTILITY_PHONE'; return sendText(wa, '📱 Which phone number should receive your receipt for this electricity payment? Send it like *08012345678*, or reply *cancel*.'); },
    });
  }
  return startPayment(wa, '/api/utilities/pay', {
    biller_id: d.billerId, subscriber_account: d.subscriberAccount, amount: d.utilityAmount,
    currency: 'NGN', provider: 'paystack', return_url: `${NET365_PUBLIC_URL}/payment/success`,
    source: isTg(wa) ? 'telegram' : 'whatsapp', biller_name: d.billerName, save_card: !!d.saveCard,
  }, `🚀 *Final step!*\n\n${card('Pay', [['Bill', d.billerName]], ['PAY', naira(d.utilityTotal)])}\nBy card or bank transfer. It goes through right after, and I'll message you here.`);
}

async function payGiftcard(wa) {
  const d = getSession(wa).data;
  return startPayment(wa, '/api/giftcards/init', {
    product_id: d.gcProduct.id, denomination: d.gcChoice.value, provider: 'paystack',
    return_url: `${NET365_PUBLIC_URL}/payment/success`, source: isTg(wa) ? 'telegram' : 'whatsapp', save_card: !!d.saveCard,
  }, `🚀 *Final step!*\n\n${card('Pay', [['Card', d.gcProduct.name], ['Value', '$' + d.gcChoice.value]], ['PAY', naira(d.gcChoice.price)])}\nYour code is sent here and to your email the moment payment succeeds.`);
}

async function handleFundAmount(wa, text) {
  const amount = parseAmount(text);
  if (!amount || amount < FUND_MIN || amount > 5000000) return sendText(wa, `❌ Enter an amount from ${naira(FUND_MIN)} to ${naira(5000000)}, e.g. *5000* or *5k*.`);
  const a = await authFor(wa);
  if (a.status !== 200 || !a.data.token) { reset(wa); return sendText(wa, authFailText(a)); }
  try {
    const r = await asUser(a.data.token, 'POST', '/api/wallet/fund', {
      amount, currency: 'NGN', return_url: `${NET365_PUBLIC_URL}/payment/success`,
    });
    const url = r.data.authorization_url || r.data.checkout_url;
    reset(wa);
    if (r.data.success && url) return sendText(wa, `➕ *Add ${naira(amount)} to your wallet*\n\n${url}\n\nYour balance updates as soon as the payment succeeds.`);
    return sendText(wa, `❌ ${explainApiError(r, 'I could not create the funding link.')}`);
  } finally { revoke(a.data.token); }
}

// ---------------------------------------------------------------------------
// CONVERSATION ENGINE
// ---------------------------------------------------------------------------
/** msg = { kind: 'text'|'reply'|'other', text, id } */
async function applyLanguage(wa, code) {
  setLang(wa, code); reset(wa);
  if (isTg(wa)) await tgCall('sendMessage', { chat_id: tgId(wa), text: i18n.tr(code, 'lang.done'), reply_markup: tgMainKeyboard(code) }).catch(() => {});
  else await sendText(wa, i18n.tr(code, 'lang.done'));
  return sendMenu(wa, T(wa, 'welcome'));
}
/** One word (or the first word of an airtime one-liner) typed in another language -> the English command. */
function localizeCommand(lower, state) {
  const normalized = i18n.normalizeCommand(lower);
  const normalizedWordMap = {};
  for (const [key, command] of Object.entries(i18n.WORD_MAP)) {
    normalizedWordMap[i18n.normalizeCommand(key)] = command;
  }

  const exact = normalizedWordMap[normalized];
  if (exact && (state === 'IDLE' || exact === 'cancel')) return exact;
  if (state !== 'IDLE') return null;

  // Match the longest localized airtime phrase first (e.g. "katin waya 500 MTN").
  const leads = [...i18n.AIRTIME_LEADS]
    .map((lead) => i18n.normalizeCommand(lead))
    .sort((a, b) => b.length - a.length);
  for (const lead of leads) {
    if (normalized.startsWith(lead + ' ') && /\d/.test(normalized)) {
      return 'airtime ' + normalized.slice(lead.length).trim();
    }
  }

  const parts = normalized.split(/\s+/);
  const cmdLead = parts.length > 1 ? normalizedWordMap[parts[0]] : null;
  if (cmdLead === 'spending' || cmdLead === 'reports') return cmdLead;
  return null;
}


// ---- Plain-sentence airtime requests: "I want to recharge my mother's phone with ₦5,000".
// This only REWRITES the sentence into the one-line command the bot already understands; nothing is paid without a tap on Pay now.
const REL_GROUPS = [['mum', 'mom', 'mother', 'mama', 'mummy', 'ma', 'mommy'], ['dad', 'father', 'papa', 'daddy', 'pa'], ['sister', 'sis'], ['brother', 'bro'], ['wife', 'wifey'], ['husband', 'hubby'], ['uncle'], ['aunty', 'auntie', 'aunt'], ['son'], ['daughter'], ['friend']];
const relGroup = (w) => REL_GROUPS.find((g) => g.includes(w)) || null;
const NL_STOP = new Set(['me', 'my', 'mine', 'myself', 'the', 'a', 'an', 'mtn', 'airtel', 'glo', '9mobile', 't2', 'etisalat', 'naira', 'ngn', 'please', 'pls', 'now', 'today', 'again', 'phone', 'number', 'line', 'sim', 'airtime', 'credit', 'with', 'of', 'worth', 'for', 'to', 'on', 'and', 'i', 'want', 'need', 'would', 'like', 'could', 'can', 'you', 'help', 'recharge', 'top', 'up', 'topup', 'buy', 'send', 'load', 'some']);
function nlAirtime(text) {
  const t = String(text || '').trim();
  if (!t || t.length > 160 || t.split(/\s+/).length > 22) return null;
  const low = t.toLowerCase().replace(/[’`]/g, "'");
  if (!/\b(recharge|top[- ]?up|airtime|load (some )?(credit|airtime))\b/.test(low)) return null;
  const phone = (low.match(/(?:\+?234|0)\d{10}\b|\+?\d{10,13}\b/) || [null])[0];
  const rest = phone ? low.replace(phone, ' ') : low;
  const am = /(?:₦|ngn\s*|n\s?(?=\d))\s*(\d[\d,]*(?:\.\d+)?)(k)?|\b(\d[\d,]*(?:\.\d+)?)(k)?\s*(?:naira|ngn)\b|\b(\d[\d,]{0,6}(?:\.\d+)?)(k)?\b/.exec(rest);
  let amount = null;
  if (am) { const num = am[1] || am[3] || am[5]; const k = am[2] || am[4] || am[6]; const v = parseFloat(num.replace(/,/g, '')) * (k ? 1000 : 1); if (Number.isFinite(v) && v > 0) amount = v; }
  const net = (/\b(mtn|airtel|glo|9mobile|t2|etisalat)\b/.exec(low) || [null, null])[1];
  let name = null, self = false;
  const nm = /\b(?:for|to)\s+(?:my\s+|our\s+|the\s+)?([a-z][a-z'.-]*(?:\s+[a-z][a-z'.-]*){0,2})/.exec(rest) || /\bmy\s+([a-z][a-z'.-]*(?:\s+[a-z][a-z'.-]*){0,1})/.exec(rest);
  if (nm) {
    const words = nm[1].replace(/'s\b/g, '').split(/\s+/).filter((w) => !NL_STOP.has(w));
    if (words.length) name = words.slice(0, 2).join(' ');
    else if (/\b(my|me)\b/.test(nm[0] + ' ' + low) && !/\b(my|our)\s+[a-z]+(?:'s)?\s+(phone|number|line)/.test(low)) self = true;
  }
  if (!name && /\bmy (own )?(phone|number|line)\b|\bfor me\b/.test(low)) self = true;
  if (!name && !self && !phone && amount === null && /^(how|what|why|when|where|which|can i|does|do i|is it|are you)\b/.test(low)) return null; // a question, not an order
  const bits = ['airtime'];
  if (name) bits.push(name);
  else if (self) bits.push('me');
  if (phone) bits.push(phone);
  if (amount !== null) bits.push(String(amount));
  if (net) bits.push(net);
  return bits.join(' ');
}

// One-line airtime commands: "airtime 2000 mtn", "recharge MTN 500", "airtime 08012345678 500", "airtime 1k for me".
// Words can come in any order. The parser only PREPARES the order; payment still needs a tap on Pay now.
const NETWORK_WORDS = [['MTN', /^mtn$/], ['Airtel', /^airtel$/], ['Glo', /^glo$/], ['T2', /^(9mobile|etisalat|t2|t2mobile)$/]];
const normName = (t) => String(t || '').normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase().replace(/[^\p{L}\p{N} ]/gu, ' ').replace(/\s+/g, ' ').trim();
function parseAirtimeCommand(text, selfWa) {
  const m = /^(send airtime|send(?=\s+\d)|airtime|recharge|top ?up|buy airtime|load)\b[\s:,-]*(.*)$/i.exec(String(text || '').trim());
  if (!m || !m[2]) return null;
  let amount = null, network = null, national = null, bad = false;
  const nameWords = [];
  const toks = m[2].toLowerCase().replace(/[,]/g, '').split(/\s+/).filter(Boolean);
  for (let i = 0; i < toks.length; i++) {
    const tok = toks[i];
    if (/^(for|to|on|of|naira|ngn|with|please|pls)$/.test(tok)) continue;
    const nw = NETWORK_WORDS.find(([, rx]) => rx.test(tok));
    if (nw) { network = nw[0]; continue; }
    const nextIsName = toks[i + 1] && !/^\d/.test(toks[i + 1]) && !NETWORK_WORDS.some(([, rx]) => rx.test(toks[i + 1]));
    if (/^my$/.test(tok) && nextIsName) continue; // "airtime to my mum 500"
    if (/^(me|my|mine|myself)$/.test(tok)) { if (!isTg(selfWa)) national = nigerianNational('me', selfWa); continue; }
    if (/^\+?\d{10,13}$/.test(tok)) { national = nigerianNational(tok, selfWa); if (!national) bad = true; continue; }
    const a = parseAmount(tok);
    if (a !== null && amount === null) { amount = a; continue; }
    if (/^[\p{L}][\p{L}\p{N}'’.-]{0,23}$/u.test(tok) && nameWords.length < 3) { nameWords.push(tok); continue; }
    return null; // something we cannot read: let the normal conversation handle it
  }
  if (bad) return null;
  if (nameWords.length) {
    if (national) return null;
    return { amount, network, national: null, name: normName(nameWords.join(' ')) };
  }
  if (amount === null && !national) return null;
  return { amount, network, national };
}

/** Look a nickname up in the user's saved list. Never guesses: no match means the normal flow takes over. */
async function findSaved(wa, name) {
  const r = await bot('/api/whatsapp/saved/list', { wa });
  if (r.status !== 200 || !r.data.success || !r.data.linked) return { linked: false, items: [], matches: [] };
  const items = r.data.items || [];
  const find = (nm) => {
    if (!nm) return [];
    const exact = items.filter((i) => normName(i.label) === nm);
    const loose = items.filter((i) => { const l = normName(i.label); return l.includes(nm) || l.split(' ').some((w) => w.startsWith(nm)); });
    return exact.length ? exact : (nm.length >= 2 ? loose : []);
  };
  const nm = normName(name);
  let matches = find(nm);
  if (!matches.length) { // "mother" finds "Mum", "papa" finds "Dad"
    const g = relGroup(nm.split(' ')[0]);
    if (g) for (const w of g) { const m2 = find(w); if (m2.length) { matches = m2; break; } }
  }
  return { linked: true, items, matches };
}

async function airConfirm(wa) {
  const s = getSession(wa);
  const amount = s.data.amount;
  s.data.fee = feeFor(amount); s.data.total = Math.round((amount + s.data.fee) * 100) / 100;
  s.state = 'AIR_CONFIRM';
  const warn = (s.data.netOverride ? `${T(wa, 'net.override', s.data.netOverride)}\n\n` : '')
    + (s.data.mismatch ? `${T(wa, 'air.mismatch', { asked: s.data.mismatch, found: s.data.operatorName })}\n\n` : '')
    + (s.data.netRemembered ? `${T(wa, 'net.remembered')}\n\n` : '');
  const base = WALLET_ENABLED
    ? [{ id: 'PAY_WALLET', title: 'Net365 wallet' }, { id: 'PAY_LINK', title: 'Card / transfer' }, { id: 'CANCEL', title: 'Cancel' }]
    : await payOptions(wa, 'PAY_LINK');
  const nb = withNetBtn(wa, base);
  return sendButtons(wa,
    `${T(wa, 'air.ready')}\n${trail(3, 4, getLang(wa))}\n\n${warn}${card(T(wa, 'l.order'), [[T(wa, 'l.to'), '0' + s.data.national], [T(wa, 'l.network'), s.data.operatorName], [T(wa, 'l.airtime'), naira(amount)], [T(wa, 'l.fee'), naira(s.data.fee)]], [T(wa, 'l.total'), naira(s.data.total)])}\n${WALLET_ENABLED ? 'How would you like to pay?' : T(wa, 'air.paytxt')}${nb.hint}`,
    nb.buttons);
}

// ---------------------------------------------------------------------------
// TERMS OF SERVICE GATE (net365_legal.py). A chat must accept the current Terms before it can use the bot.
// Fails OPEN: if the Terms service cannot be reached the customer is let through, never locked out by our own hiccup.
// ---------------------------------------------------------------------------
const termsSeen = new Map();     // chat -> time until which we trust "accepted" (re-checked every 30 min so a new version is picked up)
const termsPending = new Map();  // chat -> { version, summary, url, replay }
const TERMS_CHECK_MS = 30 * 60 * 1000;

async function termsOk(wa, msg) {
  const hit = termsSeen.get(wa);
  if (hit && hit > Date.now()) return true;
  const r = await bot('/api/whatsapp/terms/status', { wa });
  if (r.status !== 200 || !r.data || !r.data.success) return true;
  if (r.data.accepted) { termsSeen.set(wa, Date.now() + TERMS_CHECK_MS); termsPending.delete(wa); return true; }
  const keep = termsPending.get(wa);
  termsPending.set(wa, { version: r.data.version, summary: r.data.summary, url: r.data.url,
    replay: keep && keep.replay ? keep.replay : (msg && msg.kind === 'text' && msg.text ? { kind: 'text', text: msg.text } : null) });
  return false;
}

async function promptTerms(wa) {
  const p = termsPending.get(wa);
  if (!p) return;
  if (isTg(wa)) {
    const rows = [[{ text: 'Accept', callback_data: 'TERMS_ACCEPT' }, { text: 'Decline', callback_data: 'TERMS_DECLINE' }]];
    if (publicHttps(p.url)) rows.unshift([{ text: 'Read full Terms', url: p.url }]);
    return tgSend(wa, p.summary, rows);
  }
  return sendButtons(wa, p.summary, [{ id: 'TERMS_ACCEPT', title: 'Accept' }, { id: 'TERMS_DECLINE', title: 'Decline' }]);
}

async function handleTermsReply(wa, id) {
  if (id === 'TERMS_DECLINE') {
    return sendButtons(wa, 'No problem. Without accepting the Terms we cannot open Net365 for you in this chat. You can accept any time.', [{ id: 'TERMS_ACCEPT', title: 'Accept' }]);
  }
  let p = termsPending.get(wa);
  if (!p) { if (await termsOk(wa)) return handleMessage(wa, { kind: 'text', text: 'menu' }); p = termsPending.get(wa); }
  if (!p) return;
  const r = await bot('/api/whatsapp/terms/accept', { wa, version: p.version });
  if (r.status === 409) { termsSeen.delete(wa); if (!(await termsOk(wa))) return promptTerms(wa); }
  if (r.status !== 200 || !r.data || !r.data.success) return sendText(wa, '⚠️ I could not save that right now. Please tap Accept again in a moment.');
  termsSeen.set(wa, Date.now() + TERMS_CHECK_MS);
  termsPending.delete(wa);
  await sendText(wa, '✅ Thank you. You can use Net365 now.');
  const again = p.replay && !/^(accept|decline)$/i.test(p.replay.text) ? p.replay : { kind: 'text', text: 'menu' };
  return handleMessage(wa, again);
}

async function handleMessage(wa, msg) {
  const s = getSession(wa);
  const numBtn = /^NUM_(\d{1,2})$/.exec(msg.id || '');
  let raw = numBtn ? numBtn[1] : (msg.text || '').trim();
  let lower = raw.toLowerCase();

  // Terms of Service gate: nothing else runs until this chat has accepted the current Terms.
  if (msg.kind === 'reply' && (msg.id === 'TERMS_ACCEPT' || msg.id === 'TERMS_DECLINE')) return handleTermsReply(wa, msg.id);
  if (!(await termsOk(wa, msg))) return promptTerms(wa);

  // Free-text VOICE steps are shielded like PIN steps: what the customer types is their message, never a command.
  if (/^(VOICE_CAT|VOICE_TEXT|VOICE_REPLY|VOICE_APP|VOICE_APP_NOTE|VOICE_VOTE|VOICE_IDEA|NPS)$/.test(s.state) && msg.kind === 'text' && !/^(cancel|menu|stop)$/i.test(raw)) return handleVoiceState(wa, raw, lower);
  // Language: tap a language, or type "language", "language fr", "français", "中文"...
  const lg = /^LANG_([a-z]{2})$/.exec(msg.id || '');
  if (lg && i18n.isLang(lg[1])) return applyLanguage(wa, lg[1]);
  if (msg.id === 'LANG') { reset(wa); return sendLanguagePicker(wa); }
  if (msg.kind === 'text' && !['PIN', 'LINK_PIN', 'LINK_GPIN', 'LINK_CODE', 'STEPUP_PIN'].includes(s.state)) {
    const toks = lower.split(/\s+/);
    if (i18n.LANG_COMMANDS.has(toks[0])) {
      const code = toks.length > 1 ? i18n.parseLangWord(toks.slice(1).join(' ')) : null;
      if (code) return applyLanguage(wa, code);
      reset(wa); return sendLanguagePicker(wa);
    }
    if (s.state === 'IDLE' && (lower.length >= 4 || /[^\x00-\x7f]/.test(lower))) {
      const code = i18n.parseLangWord(lower);
      if (code) return applyLanguage(wa, code);
    }
    // Words in other languages map to the commands the bot already understands ("dépenses" -> spending)
    const loc = localizeCommand(lower, s.state);
    if (loc) { raw = loc; lower = loc.toLowerCase(); }
  }

  // Receipt contact: Change-contact buttons, and "change my number/email" while on a confirm screen
  if (msg.kind === 'reply' && /^CT_/.test(msg.id || '')) return ctButton(wa, msg.id);
  // Invites: buttons, a shared contact, "join CODE", "add contact Chi 0801...", "invite Chi 0801...", "my invites"
  if (msg.kind === 'reply' && /^INV_/.test(msg.id || '')) return invButton(wa, msg.id);
  if (msg.kind === 'contact' && s.state === 'VF_CONTACT') return vfContact(wa, msg);
  if (msg.kind === 'contact' && s.state === 'CT_SHARE') return ctShared(wa, msg);
  if (msg.kind === 'text') { const vm = /^verify\s+(N365-[A-Za-z0-9]{6})$/i.exec(raw); if (vm) { reset(wa); return vfWhatsApp(wa, vm[1].toUpperCase()); } }
  if (msg.kind === 'contact' && msg.phone) return invSave(wa, msg.name || '', msg.phone);
  if (msg.kind === 'text' && s.state === 'IDLE') {
    const jn = /^(?:join|ref|referral)\s+([A-Za-z0-9-]{4,24})$/i.exec(raw);
    if (jn) return refClaim(wa, jn[1]);
    if (/^(my invites|invited|who (did i|have i) invited)$/i.test(raw)) return invList(wa);
    const ac = /^(?:(?:add|save)\s+contact|invite)\s+(.+)$/i.exec(raw);
    const ap = ac && invParse(ac[1]);
    if (ap) return invSave(wa, ap.name, ap.phone);
  }
  if (msg.kind === 'text' && ctFlow(s) && /^(change|edit|update) (my )?(receipt )?(contact|number|phone|email)( details)?$/i.test(raw)) return ctChange(wa);

  // Global commands win over any state (this fixes the old "buy anywhere restarts everything" bug)
  const explicitStatus = /^(?:status|track|order)\s+([A-Za-z0-9_-]{4,100})$/i.exec(raw);
  if (explicitStatus) {
    const r = await bot('/api/whatsapp/order', { wa, reference: explicitStatus[1] });
    const o = r.data || {};
    if (r.status !== 200) return sendText(wa, '⚠️ I could not check that order right now. Please try again shortly.');
    if (!o.found) return sendText(wa, '🔎 I could not find that reference on this chat. Check the reference and try again.');
    const st = ['fulfilled', 'completed', 'success'].includes(String(o.status).toLowerCase()) ? '✅ Delivered'
      : ['pending', 'processing', 'paid'].includes(String(o.status).toLowerCase()) ? '⏳ Processing / awaiting delivery'
      : `❌ Status: ${o.status || 'Not completed'}`;
    return sendText(wa, `📦 *Order status*\n\n${naira(o.amount)} → ${o.phone_masked || 'your number'}\n${st}\n🧾 Ref: ${o.reference}\n🕒 ${o.created_at || '—'}`);
  }
  if (/^(cancel|stop|exit|quit)$/.test(lower) || msg.id === 'CANCEL') {
    reset(wa);
    return sendText(wa, T(wa, 'cancelled'));
  }
  const pcm = /^(?:start\s+pay_|pay\s+(?!business$|merchant$|bills?$|biz$))([A-Za-z0-9]{4,12})$/i.exec(raw);
  if (pcm) { reset(wa); return startPayCode(wa, pcm[1]); }
  if (msg.id === 'MENU' || MENU_WORDS.test(lower)) {
    reset(wa);
    let intro = T(wa, 'welcome');
    if (!welcomeSeen.has(wa)) { // first visit: the full, feature-aware welcome
      const st = await bot('/api/whatsapp/status', { wa });
      intro = welcomeText(wa, st.status === 200 && !!st.data.linked);
      welcomeSeen.add(wa); saveWelcome();
    } else if (getLang(wa) === 'en') { // returning customer: greet by name, by Lagos time of day
      const st = await bot('/api/whatsapp/status', { wa });
      const hr = Number(new Intl.DateTimeFormat('en-GB', { hour: 'numeric', hour12: false, timeZone: 'Africa/Lagos' }).format(new Date()));
      const hello = hr < 12 ? 'Good morning' : hr < 17 ? 'Good afternoon' : 'Good evening';
      if (st.status === 200 && st.data.linked && st.data.first_name) intro = `◆ *NET365*\n_${hello}, ${String(st.data.first_name).slice(0, 30)}._\n\nWhat would you like to do?`;
    }
    await sendMenu(wa, intro + (langHintShown.has(wa) ? '' : (langHintShown.add(wa), '\n\n' + i18n.tr('en', 'lang.hint'))));
    return sendWebCta(wa);
  }
  if (msg.kind === 'location') return handleLocation(wa, msg);
  if (msg.kind === 'reply' && ['GEO', 'GEO_ALLOW', 'GEO_NO', 'GEO_SHARE', 'GEO_FORGET', 'GEO_TYPE'].includes(msg.id)) return handleGeo(wa, msg.id);
  if (msg.kind === 'text' && s.state === 'IDLE') {
    if (/^(my |share |update |set )?(my )?location$/.test(lower)) return handleGeo(wa, 'GEO');
    if (/^(forget|delete|remove|clear) (my )?location$/.test(lower)) return handleGeo(wa, 'GEO_FORGET');
    if (/^type my (state|country|state or country)$/.test(lower)) return handleGeo(wa, 'GEO_TYPE');
  }
  if (msg.kind === 'other') {
    return sendText(wa, 'I can only read text messages for now. Reply *menu* to see what I can do.');
  }

  if (msg.kind === 'reply' && /^RP_\d$/.test(msg.id)) {
    const it = (s.data.recent || [])[Number(msg.id.slice(3))];
    if (!it) { reset(wa); return sendMenu(wa, T(wa, 'menu.ask')); }
    s.data = { national: it.national, operatorId: it.operator_id, operatorName: it.operator_name };
    await applyNetMemory(wa, s.data, undefined, undefined, 'stored');
    return askAmount(wa);
  }
  if (msg.kind === 'reply' && /^SV_\d+$/.test(msg.id)) return useSaved(wa, Number(msg.id.slice(3)));
  if (msg.kind === 'reply' && /^SAVE_/.test(msg.id)) {
    const ref = msg.id.slice(5);
    const r = await bot('/api/whatsapp/saved/add', { wa, reference: ref });
    if (r.status === 403) return sendButtons(wa, '🔓 Saving needs a free Net365 account.', [{ id: 'LINK', title: 'Link account' }, { id: 'MENU', title: 'Menu' }]);
    if (r.status !== 200 || !r.data.success) return sendText(wa, `⚠️ ${(r.data && r.data.error) || 'I could not save that.'}`);
    if (r.data.already) return sendText(wa, `⭐ Already saved as *${r.data.label}*. Reply *saved* to use it.`);
    reset(wa);
    const s2 = getSession(wa); s2.state = 'SAVE_NAME'; s2.data = { savedId: r.data.id, savedLabel: r.data.label };
    return sendButtons(wa, `💾 Saved as *${r.data.label}*.\n\nWant a nicer name, like *Mum* or *Shop meter*? Type it now.`, [{ id: 'SAVE_SKIP', title: 'Keep this name' }]);
  }
  if (msg.id === 'CARD_REMOVE' || /^(remove|delete|forget) (my |saved )?card$/.test(lower)) {
    const r = await bot('/api/whatsapp/card/remove', { wa });
    reset(wa);
    return sendText(wa, r.status === 200 && r.data.removed ? '🗑 Your saved card has been removed. Net365 no longer holds a token for it.' : '💳 You have no saved card.');
  }
  const fg = /^(?:forget|delete|remove)\s+(\d{1,2})$/.exec(lower);
  if (fg && s.state === 'SV_PICK') {
    const id = (s.data.savedIds || [])[Number(fg[1]) - 1];
    if (!id) return sendText(wa, '❌ That number is not in your list.');
    await bot('/api/whatsapp/saved/delete', { wa, id });
    reset(wa);
    return sendText(wa, '🗑 Removed. Reply *saved* to see your list.');
  }
  if (msg.kind === 'reply' && (msg.id === 'PLAY' || /^QZ_/.test(msg.id))) return handleQuiz(wa, msg.id);
  if (/^(play|quiz|game)$/.test(lower)) return handleQuiz(wa, 'PLAY');
  if (/^(stop|no) ?(ads|updates|promos|promotions|messages)$|^unsubscribe$/.test(lower)) {
    await bot('/api/whatsapp/ads', { wa, opt_out: true });
    return sendText(wa, '🔕 Done. I will stop sending updates and promotions. Reply *start updates* any time to bring them back.');
  }
  if (/^start (ads|updates|promos)$/.test(lower)) {
    await bot('/api/whatsapp/ads', { wa, opt_out: false });
    return sendText(wa, '🔔 Updates and promotions are back on.');
  }

  if (msg.kind === 'text' && /^(contact|my contact) (check|debug)$/.test(lower)) return ctCheck(wa);

  if (msg.kind === 'text' && s.state === 'IDLE' && ASK_RE.test(lower)) {
    const q = raw.replace(/^ask\s*(net365)?\s*/i, '').trim();
    if (!q && /^ask\s*net365\s*$/i.test(raw)) return startIntent(wa, 'ASKNET');
    if (q.length < 3) { s.state = 'ASK_Q'; return sendText(wa, '💬 What would you like to know? For example:\n• How much did I spend on electricity last month?\n• Which number did I top up the most?\n• How much of my budget is left?'); }
    return askAdvisor(wa, q);
  }
  // "budget 20000" / "budget off" works from anywhere (not mid-PIN)
  const bm = msg.kind === 'text' && !['PIN', 'LINK_PIN', 'LINK_GPIN', 'LINK_CODE', 'STEPUP_PIN'].includes(s.state) ? /^budget\s+(off|clear|remove|none|[\d.,]+k?|₦?[\d.,]+k?)$/.exec(lower.replace(/[₦\s]+(?=\d)/g, ' ')) : null;
  if (bm) return budgetSet(wa, /^(off|clear|remove|none)$/.test(bm[1]) ? 0 : parseAmount(bm[1]));

  // One-line airtime commands from IDLE: "airtime 2000 mtn", "recharge mtn 500", "airtime to mum 500"
  if (msg.kind === 'text' && s.state === 'IDLE') {
    const numCls = classifyNumber(raw); // just typing a phone number starts airtime for it
    if (numCls.kind === 'ng') { s.state = 'AIR_PHONE'; s.data = {}; return handleMessage(wa, { kind: 'text', text: raw }); }
    if (numCls.kind !== 'none' && (await routeNumber(wa, raw, 'idle'))) return;
    let ac = parseAirtimeCommand(raw, wa);
    if (!ac && intentFrom(raw) !== 'WEBONLY') { const nl = nlAirtime(raw); if (nl && nl !== 'airtime') ac = parseAirtimeCommand(nl, wa); else if (nl === 'airtime' && !/^(airtime|recharge|top ?up|buy airtime)$/i.test(raw)) return startIntent(wa, 'AIRTIME'); }
    if (ac && ac.name) {
      if (ac.amount !== null && (ac.amount < AIRTIME_MIN || ac.amount > AIRTIME_MAX)) return sendText(wa, T(wa, 'cmd.range', { min: naira(AIRTIME_MIN), max: naira(AIRTIME_MAX) }));
      const f = await findSaved(wa, ac.name);
      if (!f.linked || !f.items.length) ac = null; // guests and people with nothing saved: normal flow
      else if (!f.matches.length) {
        s.state = 'AIR_PHONE'; s.data = { preAmount: ac.amount, preNetwork: ac.network };
        return sendText(wa, T(wa, 'nick.none', { name: ac.name }));
      } else {
        const air = f.matches.filter((i) => i.kind === 'airtime');
        if (!air.length) return sendText(wa, T(wa, 'nick.bill'));
        s.data = { preAmount: ac.amount };
        if (air.length === 1) { await sendText(wa, T(wa, 'nick.use', { label: air[0].label })); return useSaved(wa, air[0].id); }
        const opts = air.slice(0, 5);
        s.state = 'SV_PICK'; s.data = { savedIds: opts.map((i) => i.id), preAmount: ac.amount };
        const text = `${T(wa, 'nick.ambig')}\n\n${opts.map((i, n) => `${n + 1}. ${i.label}${i.masked ? ` · ${i.masked}` : ''}`).join('\n')}`;
        return isTg(wa)
          ? tgSend(wa, text, opts.map((i) => [{ text: clip(i.label, 40), callback_data: 'SV_' + i.id }]))
          : (opts.length <= 3 ? sendButtons(wa, text, opts.map((i) => ({ id: 'SV_' + i.id, title: clip(i.label, 20) }))) : sendText(wa, text));
      }
    }
    if (ac) {
      if (ac.amount !== null && (ac.amount < AIRTIME_MIN || ac.amount > AIRTIME_MAX)) return sendText(wa, T(wa, 'cmd.range', { min: naira(AIRTIME_MIN), max: naira(AIRTIME_MAX) }));
      s.state = 'AIR_PHONE'; s.data = { preAmount: ac.amount, preNetwork: ac.network };
      if (ac.national) return handleMessage(wa, { kind: 'text', text: '0' + ac.national });
      return sendText(wa, `${T(wa, 'cmd.head', { amt: ac.amount ? `*${naira(ac.amount)}*` : T(wa, 'l.airtime'), net: ac.network ? T(wa, 'cmd.on', { net: ac.network }) : '' })}\n${T(wa, 'air.send')}${isTg(wa) ? '' : ' ' + T(wa, 'air.me')}`);
    }
  }

  // A few plain commands work from anywhere, even in the middle of a flow
  const ANYWHERE = { ...(INTL_ENABLED ? { abroad: 'INTL', international: 'INTL' } : {}), schedules: 'SCHEDULE', schedule: 'SCHEDULE', spending: 'SPENDING', insights: 'SPENDING', reports: 'REPORTS', more: 'MORE', reminders: 'SCHEDULE', saved: 'SAVED', 'my saved': 'SAVED', 'saved numbers': 'SAVED', business: 'BIZ', 'my business': 'MYBIZ', card: 'CARD', 'my card': 'CARD', offers: 'OFFERS' };
  if (msg.kind === 'text' && /^(freeze|freeze (my )?(account|chat|purchases?))$/.test(lower) && !['PIN', 'LINK_PIN', 'LINK_GPIN', 'LINK_CODE', 'STEPUP_PIN'].includes(s.state)) {
    const r = await bot('/api/whatsapp/freeze', { wa });
    stepupPending.delete(wa); reset(wa);
    if (r.status === 200 && r.data.success) return sendText(wa, `🧊 *Frozen.* No purchases can be made from this ${chan(wa)} chat until you reply *unfreeze* and enter your PIN. We emailed you.`);
    if (r.status === 404) return sendText(wa, 'Freeze applies to linked accounts. Reply *link* to connect one.');
    return sendText(wa, '⚠️ I could not freeze right now. Please try again, or contact ' + SUPPORT_EMAIL + '.');
  }
  if (msg.kind === 'text' && ANYWHERE[lower] && s.state !== 'PIN' && s.state !== 'LINK_PIN' && s.state !== 'LINK_GPIN' && s.state !== 'LINK_CODE' && s.state !== 'STEPUP_PIN') return startIntent(wa, ANYWHERE[lower]);

  if (msg.kind === 'reply' && ['LINK_WEB', 'LINK_GOOGLE', 'LINK_EMAILCODE', 'GOOGLE_CHECK', 'GOOGLE_CONT'].includes(msg.id)) return handleGoogleLink(wa, msg.id);

  // Menu / button choices from IDLE (or when the user taps a menu row mid-flow)
  const picked = msg.kind === 'reply' ? msg.id : (s.state === 'IDLE' ? intentFrom(lower) : null);
  if (picked && ['CONTACT', 'AIRTIME', 'INTL', 'BALANCE', 'FUND', 'HISTORY', 'LINK', 'UNLINK', 'UNFREEZE', 'VOICE', 'VOICE_IDEAS', 'VOICE_TICKETS', 'HELP', 'RECENT', 'STATUS', 'INVITE', 'BILLS', 'GIFTCARD', 'GIFTCODE', 'TOKEN', 'OFFERS', 'DATA', 'EDU', 'INSURANCE', 'WEBONLY', 'UTILITY_ELECTRICITY', 'UTILITY_CABLE', 'SAVED', 'BIZ', 'PAYBIZ', 'MYBIZ', 'CARD', 'SCHEDULE', 'SPENDING', 'SPEND_BUDGET', 'REPORTS', 'MORE', 'SUPPORT', 'ASKNET', 'ASKQ', 'NAVSET', 'NAV_PIN', 'NAV_LOCK', 'NAV_AUTO', 'NAV_RESET', 'NAV_REC'].includes(picked)) {
    navLog(wa, picked, msg.kind === 'reply' ? 'tap' : 'search');
    return startIntent(wa, picked);
  }
  if (s.state === 'IDLE' && /^unlink\b/.test(lower)) return startIntent(wa, 'UNLINK');

  if (msg.kind === 'reply' && /^(VOICE_(REPORT|IDEAS|RATE|TICKETS)|TKT_(FIXED|NOT)_NV-[A-Z0-9]{6}|SUPPORT_REPLY_NV-[A-Z0-9]{6})$/.test(msg.id || '')) return handleVoiceReply(wa, msg.id);
  { const rp = /^reply\s+(nv-[a-z0-9]{6})$/i.exec(raw); if (rp) return handleVoiceReply(wa, 'SUPPORT_REPLY_' + rp[1].toUpperCase()); }
  if (msg.kind === 'reply' && /^RATE5_[1-5]$/.test(msg.id || '')) return handleRating(wa, Number(msg.id.slice(6)));
  if (msg.kind === 'reply' && /^RATE_[123]$/.test(msg.id || '')) return handleRating(wa, ({ 3: 5, 2: 3, 1: 1 })[Number(msg.id.slice(5))]); // old 3-point buttons
  if (s.state === 'RATE_NOTE') {
    const p = ratePending.get(wa); ratePending.delete(wa);
    const note = /^(skip|cancel|menu)$/i.test(raw) ? '' : raw;
    if (p && note) await bot('/api/whatsapp/rate', { wa, reference: p.ref, rating: s.data.score || 1, scale: 5, comment: note.slice(0, 300) });
    const ref = (p && p.ref) || s.data.ref || '';
    reset(wa);
    return sendText(wa, note ? T(wa, 'rate.noted', { ref }) : T(wa, 'rate.thanks'));
  }
  if (msg.kind === 'reply' && msg.id === 'DUP_NO') { reset(wa); return sendText(wa, T(wa, 'dup.cancelled')); }
  if (msg.kind === 'reply' && msg.id === 'DUP_YES') {
    const fn = s.data && s.data.dupFn;
    if (fn !== 'payByLink' && fn !== 'payIntl') return sendText(wa, T(wa, 'dup.cancelled'));
    s.data.dupOk = true; s.data.dupFn = null;
    return fn === 'payByLink' ? payByLink(wa) : payIntl(wa);
  }
  if ((s.state === 'AIR_AMOUNT' || s.state === 'AIR_CONFIRM') && (msg.id === 'NETWORK' || (msg.kind === 'text' && NETWORK_CMD.test(i18n.normalizeCommand(raw))))) return askNetwork(wa);
  if (['INTL_AMOUNT', 'INTL_CONFIRM', 'INTL_VERIFY'].includes(s.state)) {
    const nrm = msg.kind === 'text' ? i18n.normalizeCommand(raw) : '';
    if (msg.id === 'NETWORK' || NETWORK_CMD.test(nrm)) return askIntlNetwork(wa);
    if (msg.id === 'ICOUNTRY' || /^(country|wrong country|change country|autre pays|pays|بلد|国家)$/.test(nrm)) return intlAskCountry(wa);
  }
  if (typeof s.state === 'string' && s.state.startsWith('SVC_')) return svcStep(wa, msg, raw);
  if (typeof s.state === 'string' && s.state.startsWith('INS_')) return insStep(wa, msg, raw);
  switch (s.state) {
    // ---------------- utility bills ----------------
    case 'UTILITY_BILLER': {
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > (s.data.billers || []).length) return sendText(wa, '❌ Reply with one of the biller numbers shown above, or *cancel*.');
      const b = s.data.billers[n - 1];
      s.data.billerId = b.id || b.billerId;
      s.data.billerName = b.name || `Biller ${s.data.billerId}`;
      s.data.sandbox = b.isSandbox === true;
      s.data.minAmount = Number(b.minAmount || b.min || 50);
      s.data.maxAmount = Number(b.maxAmount || b.max || 500000);
      if (b.elecHub) {
        s.data.elecHub = true; s.data.discoKey = String(b.id); s.data.minAmount = 500; s.data.maxAmount = 200000;
        s.state = 'UTILITY_METERTYPE';
        return sendButtons(wa, `⚡ *${s.data.billerName}*\n\nIs your meter prepaid or postpaid?`, [{ id: 'MT_prepaid', title: 'Prepaid' }, { id: 'MT_postpaid', title: 'Postpaid' }]);
      }
      s.state = 'UTILITY_ACCOUNT';
      return sendText(wa, T(wa, 'bill.selected', { name: s.data.billerName }));
    }
    case 'VF_CONTACT': {
      if (/^(cancel|menu|stop)$/i.test(raw)) { reset(wa); return sendText(wa, 'Okay, cancelled. You can start again from the website any time.'); }
      return vfRemind(wa);
    }
    case 'INV_ADD': {
      if (/^(back|cancel)$/i.test(raw)) { reset(wa); return invHome(wa); }
      const p = invParse(raw);
      if (!p) return sendText(wa, '❌ Send a name and number, like *Chi 08012345678*, or reply *back*.');
      return invSave(wa, p.name, p.phone);
    }
    case 'CT_PHONE': {
      if (/^back$/i.test(raw)) return ctReturn(wa);
      const ph = svcPhone(raw.replace(/\s+/g, ''));
      if (!ph) return sendText(wa, '❌ Send a Nigerian number like *08012345678*, or reply *back*.');
      return ctTyped(wa, 'phone', ph);
    }
    case 'CT_EMAIL': {
      if (/^back$/i.test(raw)) return ctReturn(wa);
      if (!EMAIL_RE.test(raw) || raw.length > 160) return sendText(wa, '❌ That does not look like an email address. Send it again, or reply *back*.');
      return ctTyped(wa, 'email', raw.trim());
    }
    case 'NAV_PIN': {
      if (/^(back|done)$/i.test(raw)) return startIntent(wa, 'NAVSET');
      const n = /^\d{1,2}$/.test(raw) ? Number(raw) : 0; const list = (s.data && s.data.navList) || NAV_POOL;
      if (n < 1 || n > list.length) return sendText(wa, `Reply a number from 1 to ${list.length}, or *back*.`);
      const cur = await bot('/api/bot/nav/prefs', { wa, action: 'get' });
      const pinned = ((cur.data && cur.data.pins) || []).includes(list[n - 1]);
      const r = await bot('/api/bot/nav/prefs', { wa, action: pinned ? 'unpin' : 'pin', service: list[n - 1] });
      navCache.delete(wa);
      if (r.status === 400 && r.data && r.data.error === 'too_many_pins') return sendText(wa, 'You can pin up to 3 services. Reply with a pinned number to unpin it first, or *back*.');
      return startIntent(wa, 'NAVSET');
    }
    case 'CT_SHARE': return vfRemind(wa);
    case 'CT_PICK': case 'CT_KEEP': return sendText(wa, 'Tap one of the buttons above, or reply *back*.');
    case 'UTILITY_PHONE': {
      const ph = raw.replace(/[\s-]/g, '');
      if (!/^(\+?234|0)[789]\d{9}$/.test(ph)) return sendText(wa, '❌ That does not look like a Nigerian phone number. Send it like *08012345678*, or reply *cancel*.');
      s.data.contactPhone = ph; s.state = 'UTILITY_CONFIRM'; await ctAutoSave(wa, 'phone', svcPhone(ph) || ph);
      return payUtility(wa);
    }
    case 'UTILITY_METERTYPE': {
      const mt = msg.id === 'MT_postpaid' || /^(2|post(paid)?)$/i.test(raw) ? 'postpaid' : (msg.id === 'MT_prepaid' || /^(1|pre(paid)?)$/i.test(raw) ? 'prepaid' : '');
      if (!mt) return sendButtons(wa, 'Please choose your meter type.', [{ id: 'MT_prepaid', title: 'Prepaid' }, { id: 'MT_postpaid', title: 'Postpaid' }]);
      s.data.meterType = mt; s.state = 'UTILITY_ACCOUNT';
      return sendText(wa, `Send your *${mt}* meter number.`);
    }
    case 'UTILITY_ACCOUNT': {
      const account = raw.replace(/\s+/g, '');
      if (!/^[A-Za-z0-9-]{5,30}$/.test(account)) return sendText(wa, '❌ That account number does not look valid. Please check and send it again.');
      await sendText(wa, T(wa, 'bill.checking'));
      if (s.data.elecHub) {
        const a = await authFor(wa);
        if (a.status !== 200 || !a.data.token) { reset(wa); return sendText(wa, authFailText(a)); }
        let ev;
        try { ev = await asUser(a.data.token, 'POST', '/api/electricity/verify', { key: s.data.discoKey, meter: account, meter_type: s.data.meterType || 'prepaid' }); }
        finally { revoke(a.data.token); }
        if (ev.status !== 200 || !ev.data.success) return sendText(wa, `❌ ${(ev.data && (ev.data.error || ev.data.message)) || 'I could not verify that meter right now.'} No payment has been made. Check the number and send it again, or reply *cancel*.`);
        s.data.subscriberAccount = account;
        s.data.customerName = ev.data.name || '';
        s.data.minAmount = Number(ev.data.min_amount || 500); s.data.maxAmount = Number(ev.data.max_amount || 200000);
        s.state = 'UTILITY_AMOUNT';
        return sendText(wa, `${T(wa, 'bill.verified')}\n${s.data.customerName ? `${T(wa, 'l.customer')}: ${s.data.customerName}\n` : ''}${T(wa, 'l.account')}: ${account}\n${T(wa, 'l.provider')}: ${s.data.billerName}\n\n${T(wa, 'bill.enter', { min: naira(s.data.minAmount), max: naira(s.data.maxAmount) })}`);
      }
      const v = await net365.post('/api/utilities/validate', { biller_id: s.data.billerId, subscriber_account: account }, { timeout: 20000, validateStatus: () => true });
      const vd = v.data || {};
      if (v.status !== 200 || vd.valid !== true || (!s.data.sandbox && /^Customer_\d+$/i.test(String(vd.customerName || '')))) return sendText(wa, `❌ I could not verify that account with ${s.data.billerName} through the biller's validation service. Check the number or try later. No payment has been made.`);
      s.data.subscriberAccount = account;
      s.data.customerName = vd.customerName || vd.customer_name || '';
      s.state = 'UTILITY_AMOUNT';
      return sendText(wa, `${T(wa, 'bill.verified')}\n${s.data.customerName ? `${T(wa, 'l.customer')}: ${s.data.customerName}\n` : ''}${T(wa, 'l.account')}: ${account}\n${T(wa, 'l.provider')}: ${s.data.billerName}\n\n${T(wa, 'bill.enter', { min: naira(s.data.minAmount), max: naira(s.data.maxAmount) })}`);
    }
    case 'UTILITY_AMOUNT': {
      const amount = parseAmount(raw);
      if (!amount || amount < s.data.minAmount || amount > s.data.maxAmount) return sendText(wa, `❌ Enter an amount between ${naira(s.data.minAmount)} and ${naira(s.data.maxAmount)}.`);
      if (s.data.schedBill) {
        s.data.amount = amount; s.state = 'SCH_FREQ';
        return sendButtons(wa, `${naira(amount)} for ${s.data.billerName}. How often?`, [{ id: 'SCHF_weekly', title: 'Every week' }, { id: 'SCHF_monthly', title: 'Every month' }]);
      }
      s.data.utilityAmount = amount;
      s.data.utilityFee = feeFor(amount);
      s.data.utilityTotal = Math.round((amount + s.data.utilityFee) * 100) / 100;
      s.state = 'UTILITY_CONFIRM';
      const rcp = s.data.contactPhone || await ctPhone(wa);
      const po = await payOptions(wa, 'UTILITY_PAY'); if (po.length < 3) po.push(CT_BTN);
      return sendButtons(wa, `${T(wa, 'bill.review')}\n\n${card(T(wa, 'l.bill'), [[T(wa, 'l.provider'), s.data.billerName], [T(wa, 'l.account'), s.data.subscriberAccount], [T(wa, 'l.customer'), s.data.customerName], [T(wa, 'l.bill'), naira(amount)], [T(wa, 'l.fee'), naira(s.data.utilityFee)], ...(rcp ? [['Receipt to', ctMaskPhone(rcp)]] : [])], [T(wa, 'l.total'), naira(s.data.utilityTotal)])}\n${T(wa, 'bill.confirm')}`, po);
    }
    case 'UTILITY_CONFIRM': {
      if (msg.id === 'PAY_SAVED' && s.data.cardLast4) return askSavedCardPin(wa);
      if (msg.id === 'UTILITY_PAY_SAVE') s.data.saveCard = true;
      if (!['UTILITY_PAY', 'UTILITY_PAY_SAVE'].includes(msg.id) && !/^(confirm|yes|pay)$/i.test(raw)) return sendText(wa, T(wa, 'tap_pay'));
      return payUtility(wa);
    }
    // ---------------- gift cards ----------------
    case 'GC_PICK': {
      const n = Number(raw);
      const items = s.data.gcItems || [];
      if (!Number.isInteger(n)) { const r = await bot('/api/whatsapp/giftcards/search', { wa, q: raw.slice(0, 40) }); return showGiftcards(wa, r, raw); }
      if (n < 1 || n > items.length) return sendText(wa, '❌ Reply with one of the numbers above, type a brand name, or *cancel*.');
      const r = await bot('/api/whatsapp/giftcards/product', { wa, id: items[n - 1].id });
      if (r.status !== 200 || !r.data.product) { return sendText(wa, '⚠️ That card is not available right now. Pick another or reply *cancel*.'); }
      const p = r.data.product;
      s.data = { gcProduct: p }; s.state = 'GC_DENOM';
      const lines = p.denominations.map((d, i) => `${i + 1}. $${d.value} → *${naira(d.price_ngn)}*`).join('\n');
      const text = `🎁 *${p.name}*\n\nChoose a value:\n${lines}\n\n${p.redeem ? `_${p.redeem}_\n\n` : ''}Reply with the number, or *cancel*.`;
      return isTg(wa) ? tgSend(wa, text, tgRows(p.denominations.map((d, i) => ({ id: 'NUM_' + (i + 1), title: `$${d.value}` })), 4)) : sendText(wa, text);
    }
    case 'GC_DENOM': {
      const n = Number(raw);
      const p = s.data.gcProduct;
      if (!p || !Number.isInteger(n) || n < 1 || n > p.denominations.length) return sendText(wa, '❌ Reply with one of the numbers above, or *cancel*.');
      const d = p.denominations[n - 1];
      s.data.gcChoice = { value: d.value, price: d.price_ngn }; s.state = 'GC_CONFIRM';
      return sendButtons(wa, `🎁 *Review your gift card*\n\n${card('Gift card', [['Card', p.name], ['Value', '$' + d.value]], ['TOTAL', naira(d.price_ngn)])}\nPay by card or bank transfer. Your code is sent here and to your email right after payment. Gift cards cannot be refunded once delivered.`, await payOptions(wa, 'GC_PAY'));
    }
    case 'GC_CONFIRM': {
      if (msg.id === 'PAY_SAVED' && s.data.cardLast4) return askSavedCardPin(wa);
      if (msg.id === 'GC_PAY_SAVE') s.data.saveCard = true;
      if (!['GC_PAY', 'GC_PAY_SAVE'].includes(msg.id) && !/^(pay|yes|confirm|ok)$/i.test(raw)) return sendText(wa, T(wa, 'tap_pay'));
      return payGiftcard(wa);
    }
    // ---------------- linking ----------------
    case 'LINK_EMAIL': {
      if (!EMAIL_RE.test(raw)) return sendText(wa, '❌ That does not look like an email address. Please send it again, or reply *cancel*.');
      const r = await bot('/api/whatsapp/link/start', { wa, email: raw });
      if (r.status === 429) { reset(wa); return sendText(wa, '⏳ Too many codes requested. Please try again in an hour.'); }
      if (r.status !== 200) return sendButtons(wa, '⚠️ I could not confirm that the code was emailed. Check Spam in a minute, or sign in with the secure page instead. You can also send the email address again.', [{ id: 'LINK_WEB', title: 'Sign in / Sign up' }]);
      s.data = { email: raw.toLowerCase(), codeSentAt: Date.now() }; s.state = 'LINK_CODE';
      return sendText(wa, `*Check your email*\n\nIf an account exists for ${r.data.masked_email}, we have sent a 6-digit code there. It expires in 10 minutes.\n\nType the code here.\n_Nothing after a minute? Check Spam or Promotions, and make sure this is the email on your Net365 account. Reply *resend* for a new code, or *link* to try another address._`);
    }
    case 'LINK_CODE': {
      if (/^(resend|send again|new code|resend code|no code|didn'?t get (it|the code)|not received)\b/i.test(raw)) {
        if (!s.data.email) { s.state = 'LINK_EMAIL'; return sendText(wa, 'What email address did you sign up with on Net365?'); }
        if (Date.now() - (s.data.codeSentAt || 0) < 45000) return sendText(wa, '⏳ A code was just sent. Please wait about a minute before asking for another one.');
        const rr = await bot('/api/whatsapp/link/start', { wa, email: s.data.email });
        if (rr.status === 429) { reset(wa); return sendText(wa, '⏳ Too many codes requested. Please try again in an hour, or reply *link* and choose Sign in / Sign up.'); }
        if (rr.status !== 200) return sendButtons(wa, '⚠️ I could not confirm that the code was emailed. Check Spam in a minute, or sign in with the secure page instead. You can also send the email address again.', [{ id: 'LINK_WEB', title: 'Sign in / Sign up' }]);
        s.data.codeSentAt = Date.now();
        return sendText(wa, `*New code sent*\n\nIf an account exists for ${rr.data.masked_email}, a fresh 6-digit code is on its way. The old one no longer works.\n\nType the new code here.`);
      }
      const code = raw.replace(/\D/g, '');
      if (code.length !== 6) return sendText(wa, '❌ The code has 6 digits. Please check your email and try again.');
      s.data.code = code; s.state = 'LINK_PIN';
      return sendText(wa, '🔐 Now choose a *4 to 6 digit PIN*. You will use it to see your history and confirm sensitive actions.\n\nAvoid birthdays and patterns like 1234.\n\n' + (isTg(wa) ? '_I will delete your PIN message from this chat automatically._' : '_After sending, long-press your PIN message and tap *Delete* so it does not stay in this chat._'));
    }
    case 'GEO_SELECT': {
      if (/^(cancel|back|menu|no|not now)$/i.test(raw)) { reset(wa); return sendText(wa, 'No problem. Everything works without location.'); }
      const r = await bot('/api/whatsapp/geo/select', { wa, text: raw });
      if (r.status === 200 && r.data.success) {
        reset(wa);
        const where = [r.data.state, r.data.country].filter(Boolean).join(', ');
        return sendText(wa, `*Saved: ${where}*\n\nI will use this only to make suggestions more relevant. It is the place you chose, not a verified address.${r.data.disco_hint ? `\n\nFor electricity you are probably served by ${r.data.disco_hint.join(' or ')}.` : ''}\n\nReply *forget my location* any time to delete it.`);
      }
      if (r.status === 403) { reset(wa); return sendText(wa, 'Location is switched off for this chat. Reply *location* to turn it on.'); }
      return sendText(wa, 'I could not match that. Type a Nigerian state such as *Lagos* or *Kano*, or a country name. Or reply *cancel*.');
    }
    case 'LINK_GPIN': {
      if (!/^\d{4,6}$/.test(raw)) return sendText(wa, 'Your PIN must be 4 to 6 digits.');
      const r = await bot('/api/whatsapp/google/confirm', { wa, pin: raw });
      if (r.status === 200 && r.data.success) {
        reset(wa);
        return sendText(wa, `*Linked, ${r.data.first_name}.*\n\n${chan(wa)} is now connected to ${r.data.masked_email || 'your Net365 account'} through Google.${r.data.switched_account ? '\nThis chat was moved from a different account.' : ''}${r.data.moved_from_other_chat ? `\nYour previous ${chan(wa)} chat was disconnected.` : ''}\n\n${isTg(wa) ? '' : 'Please delete your PIN message now (long-press, then Delete).\n\n'}Reply *menu* to start.`);
      }
      const e = r.data && r.data.error;
      if (e === 'weak_pin') return sendText(wa, 'That PIN is too easy to guess. Choose a different 4 to 6 digit PIN. Avoid repeats like 1111 or runs like 1234.');
      if (e === 'not_verified') { reset(wa); return sendButtons(wa, 'Your sign-in expired. Please start again.', [{ id: 'LINK_WEB', title: 'Sign in / Sign up' }, { id: 'LINK_EMAILCODE', title: 'Email me a code' }]); }
      if (e === 'already_linked') { reset(wa); return sendText(wa, 'This chat is already linked. Reply *unlink* first to use a different account.'); }
      reset(wa);
      return sendText(wa, 'I could not link your account. Please start again with *link*.');
    }
    case 'LINK_PIN': {
      if (!/^\d{4,6}$/.test(raw)) return sendText(wa, '❌ Your PIN must be 4 to 6 digits.');
      const r = await bot('/api/whatsapp/link/confirm', { wa, email: s.data.email, code: s.data.code, pin: raw });
      if (r.status === 200 && r.data.success) {
        reset(wa);
        return sendText(wa, `*Linked, ${r.data.first_name}.*\n\n${chan(wa)} is now connected to ${r.data.masked_email || 'your Net365 account'}.${r.data.switched_account ? '\nThis chat was moved from a different account.' : ''}${r.data.moved_from_other_chat ? `\nYour previous ${chan(wa)} chat was disconnected.` : ''}\n\n${isTg(wa) ? '' : 'Please delete your PIN message now (long-press, then Delete).\n\n'}Reply *menu* to start.`);
      }
      const e = r.data.error;
      if (e === 'weak_pin') return sendText(wa, '❌ That PIN is too easy to guess. Choose a different 4 to 6 digit PIN. Avoid repeats like 1111 or runs like 1234.');
      if (e === 'bad_code') { s.state = 'LINK_CODE'; delete s.data.code; return sendText(wa, `❌ That code was wrong or expired${r.data.attempts_left !== undefined ? ` (${r.data.attempts_left} tries left)` : ''}. Type the 6-digit code again, or reply *cancel*.`); }
      if (r.status === 429) { reset(wa); return sendText(wa, '⏳ Too many attempts. Please try again in 15 minutes.'); }
      reset(wa);
      return sendText(wa, '⚠️ I could not link your account. Please start again with *link*.');
    }

    // ---------------- airtime ----------------
    case 'AIR_PHONE': {
      if (msg.id === 'AIR_OTHER') return sendText(wa, '👥 Send the number to top up, like *08012345678*.');
      if (INTL_ENABLED && /^(abroad|international|foreign|overseas)$/i.test(raw)) return startIntent(wa, 'INTL');
      let rawIn = raw;
      if (msg.id === 'AIR_ME' || /^(me|my number|my phone|mine|myself|this)$/i.test(raw.trim())) {
        const mine = await ctPhone(wa);
        if (!mine) return sendText(wa, `I do not have your number yet. Send the number once (like *08012345678*) and reply *my contact* to save it, so *me* works from then on.`);
        rawIn = mine;
      }
      if (await routeNumber(wa, rawIn, 'phone')) return;
      const national = nigerianNational(rawIn, wa);
      if (!national) return sendText(wa, T(wa, 'air.badnum'));
      await sendText(wa, T(wa, 'air.checking'));
      let r;
      try { r = await net365.get('/api/operators/auto-detect', { params: { phone: '0' + national, country_code: 'NG' }, timeout: 20000 }); }
      catch (e) { return sendText(wa, T(wa, 'air.nodetect')); }
      const op = r.data && r.data.operator;
      if (r.status !== 200 || !r.data.success || !op || !(op.operatorId || op.id)) {
        return sendText(wa, `${T(wa, 'air.nodetect')}\n${NET365_PUBLIC_URL}`);
      }
      const pre = { amount: s.data.preAmount, network: s.data.preNetwork };
      s.data = {
        national, operatorId: String(op.operatorId || op.id), operatorName: op.name || 'Network', detSource: r.data.source || 'api',
        guessed: r.data.source === 'prefix_fallback' || r.data.source === 'sandbox_fallback',
      };
      if (pre.amount) s.data.amount = pre.amount;
      const mr = await applyNetMemory(wa, s.data, pre.network, r.data.source);
      if (mr === 'ask') return askPort(wa); // last time MTN, now Airtel: was it ported?
      if (!s.data.netRemembered && pre.network && netShort(s.data.operatorName) !== pre.network) {
        const typed = (await ngOperators()).find((o) => o.short === pre.network);
        if (!typed) s.data.mismatch = pre.network; // cannot offer the choice: keep the warning
        else if (r.data.source === 'sandbox_fallback') { // detection is a stand-in here, so the network they typed is the better evidence
          s.data.detected = { id: s.data.operatorId, name: s.data.operatorName }; s.data.operatorId = typed.id; s.data.operatorName = typed.name; s.data.guessed = false;
        } else {
          s.data.typed = typed; s.state = 'AIR_NETCHOICE';
          const found = netShort(s.data.operatorName);
          return sendButtons(wa, T(wa, 'net.ask', { found, asked: typed.short }), [{ id: 'NC_typed', title: clip(typed.short, 20) }, { id: 'NC_det', title: clip(found, 20) }]);
        }
      }
      if (s.data.amount) return airConfirm(wa);
      return askAmount(wa);
    }
    case 'AIR_AMOUNT': {
      const quick = /^AMT_(\d+)$/.exec(msg.id || '');
      const amount = quick ? Number(quick[1]) : parseAmount(raw);
      if (!amount || amount < AIRTIME_MIN || amount > AIRTIME_MAX) return sendText(wa, T(wa, 'air.range', { min: naira(AIRTIME_MIN), max: naira(AIRTIME_MAX) }));
      s.data.amount = amount;
      return airConfirm(wa);
    }
    case 'INTL_COUNTRY': {
      const pgm = /^ICTRY_PAGE_(\d+)$/.exec(msg.id || '');
      if (pgm) return intlAskCountry(wa, Number(pgm[1]));
      const cur = Number(s.data && s.data.ctryPage);
      if (Number.isFinite(cur) && /^more$/i.test(raw)) return intlAskCountry(wa, cur + 1);
      if (Number.isFinite(cur) && /^back$/i.test(raw)) return intlAskCountry(wa, cur - 1);
      const q = /^ICTRY_([A-Z]{2})$/.exec(msg.id || '');
      const byNum = /^\d{1,2}$/.test(raw) && s.data && s.data.ctryList ? COUNTRIES.find((x) => x.cc === s.data.ctryList[Number(raw) - 1]) : null;
      const c = q ? COUNTRIES.find((x) => x.cc === q[1]) : (byNum || findCountry(raw));
      if (!c) return sendText(wa, `❌ I could not find that country. Type its name (like *Ghana*), tap *All countries*, or type the number with its country code, like *+233 24 123 4567*.`);
      await intlSetCountry(wa, c);
      { const s2 = getSession(wa); if (s2.state === 'INTL_PHONE' && s2.data.rawNumber) return intlHandlePhone(wa, s2.data.rawNumber); }
      return;
    }
    case 'VI_PHONE': return viPhone(wa, raw);
    case 'VI_TYPE': {
      const v = s.data.vi; const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > v.types.length) return sendText(wa, '❌ Reply with one of the numbers above, or *cancel*.');
      v.type = v.types[n - 1]; v.vars = null; return viAskOperators(wa);
    }
    case 'VI_OP': {
      const v = s.data.vi; const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > v.ops.length) return sendText(wa, '❌ Reply with one of the numbers above, or *cancel*.');
      v.op = v.ops[n - 1]; v.vars = null; return viAskVariations(wa, 0);
    }
    case 'VI_VAR': {
      const v = s.data.vi;
      if (msg.id === 'VI_MORE' || /^more$/i.test(raw)) return viAskVariations(wa, (v.page + 1) * 8 < v.vars.length ? v.page + 1 : 0);
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > v.vars.length) return sendText(wa, '❌ Reply with one of the numbers above, *more*, or *cancel*.');
      return viPick(wa, v.vars[n - 1]);
    }
    case 'VI_AMOUNT': {
      const v = s.data.vi; const amt = Number(String(raw).replace(/[,\s]|[A-Za-z]{3}/g, ''));
      if (!Number.isFinite(amt) || amt <= 0) return sendText(wa, '❌ Send the amount as a number, like *10*, or reply *cancel*.');
      v.local = amt; v.price = Math.round(v.pick.rate * amt * 100) / 100; return viConfirm(wa);
    }
    case 'VI_CONFIRM': {
      if (msg.id === 'ICOUNTRY') return intlAskCountry(wa);
      if (msg.id !== 'VI_PAY' && !/^(pay|yes|confirm|ok)$/i.test(raw)) return sendText(wa, 'Tap *Pay now* to continue, or reply *cancel*.');
      return viPay(wa);
    }
    case 'INTL_PHONE': return intlHandlePhone(wa, raw);
    case 'INTL_AMOUNT': return intlHandleAmount(wa, msg, raw);
    case 'AIR_WHERE': {
      const raw0 = s.data.rawNumber; const t = String(raw || '').toLowerCase().replace(/[^a-z]/g, '');
      if (msg.id === 'WHERE_NG' || ['nigeria', 'ng', 'naija', 'local', 'nigerian'].includes(t)) { s.state = 'AIR_PHONE'; s.data = {}; return handleMessage(wa, { kind: 'text', text: '0' + raw0 }); }
      if (msg.id === 'WHERE_ABROAD' || ['abroad', 'international', 'foreign', 'overseas', 'outside'].includes(t)) {
        if (!(await requireLinked(wa))) return;
        s.state = 'INTL_COUNTRY'; s.data = { rawNumber: raw0 }; return intlAskCountry(wa);
      }
      return askWhere(wa, raw0);
    }
    case 'INTL_VERIFY': {
      const d = s.data; const last4 = String(d.national).slice(-4); const t = String(raw || '').replace(/\D/g, '');
      if (t === last4) { d.verified = true; d.vTries = 0; return intlConfirm(wa); }
      d.vTries = (d.vTries || 0) + 1;
      if (d.vTries >= 3) { reset(wa); return sendText(wa, T(wa, 'intl.verify_stop')); }
      return sendText(wa, T(wa, 'intl.verify_bad', { left: 3 - d.vTries }));
    }
    case 'INTL_PORT': {
      const d = s.data; const t = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      const isNew = msg.id === 'IPORT_new' || ['yes', 'y', 'ok', 'ported'].includes(t);
      const isOld = msg.id === 'IPORT_old' || ['no', 'n', 'nope'].includes(t);
      if (isNew && !isOld) { await netMemSet(wa, d.full, { id: d.operatorId, name: d.operatorName }, 'confirmed', d.cc); d.lastNet = null; return intlAskAmount(wa); }
      if (isOld) { const op = d.lastNet; d.lastNet = null; d.returnState = 'INTL_AMOUNT'; return setIntlNetwork(wa, op); }
      return intlPortPrompt(wa);
    }
    case 'INTL_NETWORK': {
      const d = s.data;
      if (msg.id === 'INET_MORE') return askIntlNetwork(wa, (d.netPage || 0) + 1);
      const all = await intlOperators(d.cc);
      const q = /^INET_(.+)$/.exec(msg.id || '');
      let op = q ? all.find((o) => o.id === q[1]) : null;
      if (!op) { const nm = normName(raw); if (nm.length >= 3) op = all.find((o) => normName(opShort(o.name, d.country)) === nm) || all.find((o) => normName(o.name).includes(nm)); }
      if (!op) return askIntlNetwork(wa, d.netPage || 0);
      return setIntlNetwork(wa, op);
    }
    case 'INTL_CONFIRM': {
      if (msg.id === 'PAY_INTL' || /^(pay|pay now|yes|ok|confirm)$/.test(lower)) return payIntl(wa);
      return sendText(wa, T(wa, 'tap_pay'));
    }
    case 'REP_FREQ': {
      const f = /^REPF_(weekly|monthly|off)$/.exec(msg.id || '') || /^(weekly|monthly|off)$/.exec(lower);
      if (!f) return sendText(wa, 'Tap *Weekly*, *Monthly* or *Off*, or reply *cancel*.');
      if (f[1] === 'off') return reportsSave(wa, 'off', 'chat');
      s.data.period = f[1]; s.state = 'REP_CHAN';
      const btns = [{ id: 'REPC_chat', title: 'This chat' }, ...(s.data.emailOk ? [{ id: 'REPC_email', title: 'Email' }, { id: 'REPC_both', title: 'Chat + email' }] : [])];
      return sendButtons(wa, `Where should I send your ${f[1]} report?${s.data.emailOk ? '' : '\n_(Email needs a verified email on your account.)_'}`, btns);
    }
    case 'REP_CHAN': {
      const c = /^REPC_(chat|email|both)$/.exec(msg.id || '') || /^(chat|email|both)$/.exec(lower);
      if (!c) return sendText(wa, 'Tap *This chat*, *Email* or *Chat + email*, or reply *cancel*.');
      return reportsSave(wa, s.data.period, c[1]);
    }
    case 'ASK_Q': return askAdvisor(wa, raw);
    case 'SPEND_BUDGET': {
      const quick = /^BUD_(\d+|off)$/.exec(msg.id || '');
      if ((quick && quick[1] === 'off') || /^(off|none|remove|clear)$/.test(lower)) return budgetSet(wa, 0);
      return budgetSet(wa, quick ? Number(quick[1]) : parseAmount(raw));
    }
    case 'SCH_LIST': {
      if (msg.id === 'SCH_NEW' || /^(new|add|create)\b/.test(lower)) {
        s.state = 'SCH_TYPE'; s.data = {};
        return sendButtons(wa, `⏰ *New schedule*\n\nWhat should I remind you to pay?`, [{ id: 'SCHT_air', title: 'Airtime' }, { id: 'SCHT_elec', title: 'Electricity' }, { id: 'SCHT_tv', title: 'Cable TV' }]);
      }
      if ((msg.id === 'SCH_DEL' || /^(remove|delete)\b/.test(lower)) && (s.data.schIds || []).length) { s.state = 'SCH_DELPICK'; return sendText(wa, 'Which one should I remove? Reply with its number, or *cancel*.'); }
      return sendText(wa, 'Tap *New schedule*, or reply *cancel*.');
    }
    case 'SCH_TYPE': {
      const t = /^SCHT_(air|elec|tv)$/.exec(msg.id || '') || (/^airtime$/.test(lower) ? [0, 'air'] : /^(electricity|light|power)$/.test(lower) ? [0, 'elec'] : /^(cable|tv|cable tv|dstv|gotv)$/.test(lower) ? [0, 'tv'] : null);
      if (!t) return sendText(wa, 'Tap *Airtime*, *Electricity* or *Cable TV*, or reply *cancel*.');
      if (t[1] === 'air') { s.state = 'SCH_PHONE'; s.data = {}; return sendText(wa, `📱 Which number should get airtime? Send it (e.g. *08012345678*). Reply *cancel* to stop.`); }
      await startIntent(wa, t[1] === 'elec' ? 'UTILITY_ELECTRICITY' : 'UTILITY_CABLE', { schedule: true });   // schedules keep the biller-id list; the server still routes those orders VTpass-first
      const s2 = getSession(wa);
      if (s2.state === 'UTILITY_BILLER') s2.data.schedBill = true;
      if (s2.state === 'SVC_PRODUCT' && s2.data.svc) s2.data.svc.schedule = true;   // TV flow: collect the schedule, do not pay now
      return;
    }
    case 'SCH_DELPICK': {
      const n = Number(raw); const ids = s.data.schIds || [];
      if (!Number.isInteger(n) || n < 1 || n > ids.length) return sendText(wa, '❌ Reply with one of the numbers in your list, or *cancel*.');
      const r = await withUser(wa, (tok) => asUser(tok, 'DELETE', `/api/scheduler/schedules/${encodeURIComponent(ids[n - 1])}`));
      if (!r || r.status !== 200 || !r.data.success) { reset(wa); return sendText(wa, '⚠️ I could not remove that schedule. Please try again.'); }
      await sendText(wa, '🗑 Removed. It will not remind you again.');
      return schedulesList(wa);
    }
    case 'SCH_PHONE': return scheduleDetectNumber(wa, raw);
    case 'SCH_AMOUNT': {
      const quick = /^AMT_(\d+)$/.exec(msg.id || '');
      const amount = quick ? Number(quick[1]) : parseAmount(raw);
      if (!amount || amount < AIRTIME_MIN || amount > AIRTIME_MAX) return sendText(wa, `❌ Enter an amount from ${naira(AIRTIME_MIN)} to ${naira(AIRTIME_MAX)}.`);
      s.data.amount = amount; s.state = 'SCH_FREQ';
      return sendButtons(wa, `${naira(amount)} each time. How often?`, [{ id: 'SCHF_daily', title: 'Every day' }, { id: 'SCHF_weekly', title: 'Every week' }, { id: 'SCHF_monthly', title: 'Every month' }]);
    }
    case 'SCH_FREQ': {
      const f = /^SCHF_(daily|weekly|monthly)$/.exec(msg.id || '') || /^(daily|weekly|monthly)$/.exec(lower);
      if (!f) return sendText(wa, 'Tap *Every day*, *Every week* or *Every month*, or reply *cancel*.');
      if (s.data.schedBill && f[1] === 'daily') return sendText(wa, 'Bills can be scheduled *weekly* or *monthly*. Tap one of them, or reply *cancel*.');
      s.data.freq = f[1];
      if (f[1] === 'daily') { s.state = 'SCH_TIME'; return sendText(wa, 'What time should I remind you? (Lagos time) e.g. *9am* or *18:30*'); }
      s.state = 'SCH_DAY';
      return sendText(wa, f[1] === 'weekly' ? 'Which day of the week? e.g. *Monday*' : 'Which day of the month? Send a number from *1* to *28*.');
    }
    case 'SCH_DAY': {
      if (s.data.freq === 'weekly') { const i = parseDay(raw); if (i < 0) return sendText(wa, '❌ Send a day name, e.g. *Monday* or *Fri*.'); s.data.dow = i; }
      else { const n = Number(raw); if (!Number.isInteger(n) || n < 1 || n > 28) return sendText(wa, '❌ Send a day from *1* to *28*.'); s.data.dom = n; }
      s.state = 'SCH_TIME';
      return sendText(wa, 'What time should I remind you? (Lagos time) e.g. *9am* or *18:30*');
    }
    case 'SCH_TIME': {
      const t = parseClock(raw);
      if (!t) return sendText(wa, '❌ I did not catch that time. Try *9am*, *6:30pm* or *18:30*.');
      s.data.time = t; s.state = 'SCH_CONFIRM';
      return sendButtons(wa, `🗓 *Ready to schedule?*\n\n${card('Schedule', schedRows(s.data))}\nI will message you here with a pay link when it is due. Nothing is charged unless you pay.`, [{ id: 'SCH_OK', title: 'Save it' }, { id: 'CANCEL', title: 'Cancel' }]);
    }
    case 'SCH_CONFIRM': {
      if (msg.id === 'SCH_OK' || /^(yes|ok|save|confirm)$/.test(lower)) return scheduleCreate(wa);
      return sendText(wa, 'Tap *Save it* to confirm, or reply *cancel*.');
    }
    case 'AIR_NETWORK': {
      const list = await ngOperators();
      const q = /^NET_(.+)$/.exec(msg.id || '');
      const t = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      let hit = q ? list.find((o) => o.id === q[1]) : null;
      if (!hit && /^[1-9]$/.test(t)) hit = list[Number(t) - 1];
      if (!hit) hit = list.find((o) => o.short.toLowerCase() === t) || (['etisalat', '9mobile', 't2mobile'].includes(t) ? list.find((o) => o.short === 'T2') : null);
      if (!hit) return sendText(wa, T(wa, 'net.pick_again', { names: list.map((o) => o.short).join(', ') }));
      return setNetwork(wa, hit);
    }
    case 'AIR_PORT': {
      const d = s.data; const last = d.lastNet; const now = netShort(d.operatorName);
      const t = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      const isNew = msg.id === 'PORT_new' || ['yes', 'y', 'ok', 'ported', now.toLowerCase()].includes(t);
      const isOld = msg.id === 'PORT_old' || ['no', 'n', 'nope', last.short.toLowerCase()].includes(t);
      if (isNew && !isOld) { await netMemSet(wa, d.national, { id: d.operatorId, name: d.operatorName }, 'confirmed'); d.lastNet = null; return d.amount ? airConfirm(wa) : askAmount(wa); }
      if (isOld) return setNetwork(wa, last);
      return askPort(wa);
    }
    case 'AIR_NETCHOICE': {
      const typed = s.data.typed; const found = netShort(s.data.operatorName);
      const t = String(raw || '').toLowerCase().replace(/[^a-z0-9]/g, '');
      if (msg.id === 'NC_typed' || (typed && t === typed.short.toLowerCase())) return setNetwork(wa, typed);
      if (msg.id === 'NC_det' || t === found.toLowerCase()) return s.data.amount ? airConfirm(wa) : askAmount(wa);
      return sendButtons(wa, T(wa, 'net.ask', { found, asked: typed.short }), [{ id: 'NC_typed', title: clip(typed.short, 20) }, { id: 'NC_det', title: clip(found, 20) }]);
    }
    case 'AIR_CONFIRM': {
      let choice = msg.id || (WALLET_ENABLED && /wallet/.test(lower) ? 'PAY_WALLET' : /(card|link|transfer|paystack|pay|yes|ok)/.test(lower) ? 'PAY_LINK' : '');
      if (choice === 'PAY_SAVED' && s.data.cardLast4) return askSavedCardPin(wa);
      if (choice === 'PAY_LINK_SAVE') { s.data.saveCard = true; choice = 'PAY_LINK'; }
      if (choice === 'PAY_WALLET' && WALLET_ENABLED) { s.state = 'PIN'; s.data.next = 'AIR_WALLET'; s.data.tries = 0; return sendText(wa, `🔐 Enter your 4 to 6 digit PIN to pay ${naira(s.data.total)} from your wallet.`); }
      if (choice === 'PAY_LINK') {
        const st = await bot('/api/whatsapp/status', { wa });
        if (st.status === 200 && st.data.guest && !st.data.has_email) {
          s.state = 'GUEST_EMAIL';
          return sendText(wa, `📧 *One quick thing*\nWhere should we email your receipt?\n\n_Only used for your receipt and Net365 updates. Reply *cancel* to stop._`);
        }
        return payByLink(wa);
      }
      return sendText(wa, WALLET_ENABLED ? 'Please tap *Net365 wallet* or *Card / transfer*, or reply *cancel*.' : 'Tap *Pay now* to continue, or reply *cancel*.');
    }

    case 'GUEST_EMAIL': {
      if (!EMAIL_RE.test(raw)) return sendText(wa, '❌ That does not look like an email address. Please send it again, or reply *cancel*.');
      const r = await bot('/api/whatsapp/guest/email', { wa, email: raw });
      if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not save that email. Please try again.');
      if (s.data.resume === 'MP') { s.state = 'MP_CONFIRM'; return payMerchant(wa); }
      s.state = 'AIR_CONFIRM';
      return payByLink(wa);
    }

    // ---------------- saved numbers ----------------
    case 'SV_PICK': {
      const n = Number(raw);
      const ids = s.data.savedIds || [];
      if (!Number.isInteger(n) || n < 1 || n > ids.length) return sendText(wa, '❌ Tap one of the saved items, reply with its number, or *cancel*.');
      return useSaved(wa, ids[n - 1]);
    }
    case 'SAVE_NAME': {
      if (msg.id === 'SAVE_SKIP' || /^skip$/i.test(raw)) { reset(wa); return sendText(wa, `✅ Kept as *${s.data.savedLabel}*. Reply *saved* any time.`); }
      const r = await bot('/api/whatsapp/saved/rename', { wa, id: s.data.savedId, label: raw });
      const label = r.data && r.data.label;
      reset(wa);
      return sendText(wa, label ? `✅ Saved as *${label}*. Reply *saved* any time to use it.` : '⚠️ I could not rename it, but it is saved. Reply *saved* to see it.');
    }

    // ---------------- pay a business ----------------
    case 'MP_CODE': {
      const it = intentFrom(lower);
      if (it && !/\d/.test(raw)) return startIntent(wa, it);
      return startPayCode(wa, raw.replace(/^pay\s+/i, ''));
    }
    case 'MP_AMOUNT': {
      const quick = /^AMT_(\d+)$/.exec(msg.id || '');
      const amount = quick ? Number(quick[1]) : parseAmount(raw);
      if (!amount || amount < 100 || amount > MERCHANT_MAX) return sendText(wa, `❌ Enter an amount from ${naira(100)} to ${naira(MERCHANT_MAX)}.`);
      s.data.mAmount = amount; s.state = 'MP_NOTE';
      return sendButtons(wa, `📝 Add a short note for *${s.data.mName}* (optional), like *2 plates jollof*. Or tap Skip.`, [{ id: 'MP_SKIP', title: 'Skip' }, { id: 'CANCEL', title: 'Cancel' }]);
    }
    case 'MP_NOTE': {
      s.data.mNote = msg.id === 'MP_SKIP' ? '' : raw.slice(0, 60); s.state = 'MP_CONFIRM';
      return sendButtons(wa, `🧾 *Review your payment*\n\n${card('Payment', [['To', s.data.mName], ['Note', s.data.mNote], ['Extra fee', 'none']], ['AMOUNT', naira(s.data.mAmount)])}\nPaystack processes the payment and sends it straight to the business bank account. Net365 never holds your money.`,
        [{ id: 'MP_PAY', title: 'Pay now' }, { id: 'CANCEL', title: 'Cancel' }]);
    }
    case 'MP_CONFIRM': {
      if (msg.id !== 'MP_PAY' && !/^(pay|yes|confirm|ok)$/i.test(raw)) return sendText(wa, T(wa, 'tap_pay'));
      return payMerchant(wa);
    }

    // ---------------- register a business ----------------
    case 'MR_NAME': {
      const name = raw.replace(/[^\w &'.\-]/g, '').trim();
      if (name.length < 3 || name.length > 40) return sendText(wa, '❌ Please send your business name (3 to 40 characters).');
      s.data.mrName = name; s.state = 'MR_CAT';
      const lines = MERCHANT_CATS.map((c, i) => `${i + 1}. ${c[1]}`).join('\n');
      const text = `✅ *${name}*\n\nWhat kind of business is it?\n${lines}`;
      return isTg(wa) ? tgSend(wa, text, tgRows(MERCHANT_CATS.map((c, i) => ({ id: 'NUM_' + (i + 1), title: c[1] })), 2)) : sendText(wa, `${text}\n\nReply with the number.`);
    }
    case 'MR_CAT': {
      const n = Number(raw);
      if (!Number.isInteger(n) || n < 1 || n > MERCHANT_CATS.length) return sendText(wa, '❌ Reply with one of the numbers above, or *cancel*.');
      s.data.mrCat = MERCHANT_CATS[n - 1][0]; s.state = 'MR_BANK';
      return sendText(wa, '🏦 Which bank should your money go to? Type the bank name, like *Access*, *GTBank* or *Opay*.');
    }
    case 'MR_BANK': {
      const r = await bot('/api/whatsapp/merchant/banks', { wa, q: raw });
      const items = (r.data && r.data.items) || [];
      if (!items.length) return sendText(wa, '🔎 I could not find that bank. Try a shorter name, like *access* or *first*.');
      s.data.mrBanks = items; s.state = 'MR_BANKPICK';
      const lines = items.map((b, i) => `${i + 1}. ${b.name}`).join('\n');
      return isTg(wa) ? tgSend(wa, `🏦 Pick your bank:\n${lines}`, tgRows(items.map((b, i) => ({ id: 'NUM_' + (i + 1), title: String(i + 1) })), 4)) : sendText(wa, `🏦 Pick your bank:\n${lines}\n\nReply with the number.`);
    }
    case 'MR_BANKPICK': {
      const n = Number(raw);
      const items = s.data.mrBanks || [];
      if (!Number.isInteger(n) || n < 1 || n > items.length) return sendText(wa, '❌ Reply with one of the numbers above, or type the bank name again.');
      s.data.mrBank = items[n - 1]; s.state = 'MR_ACCT';
      return sendText(wa, `✅ ${s.data.mrBank.name}\n\nSend your 10-digit *account number*. I'll check the account name with the bank.`);
    }
    case 'MR_ACCT': {
      const acct = raw.replace(/\D/g, '');
      if (acct.length !== 10) return sendText(wa, '❌ Account numbers have 10 digits. Please send it again.');
      const r = await bot('/api/whatsapp/merchant/resolve', { wa, bank_code: s.data.mrBank.code, account_number: acct });
      if (r.status !== 200 || !r.data.account_name) return sendText(wa, `❌ ${explainApiError(r, 'I could not verify that account.')}\nCheck the number, or reply *cancel*.`);
      s.data.mrAcct = acct; s.data.mrAcctName = r.data.account_name; s.state = 'MR_CONFIRM';
      return sendButtons(wa, `🧾 *Please confirm*\n\nBusiness: *${s.data.mrName}*\nBank: ${s.data.mrBank.name}\nAccount name: *${r.data.account_name}*\nAccount: ••••${acct.slice(-4)}\n\nCustomer payments will be settled by Paystack straight to this account. Net365 never holds the money and keeps a small fee.`,
        [{ id: 'MR_OK', title: 'Confirm' }, { id: 'CANCEL', title: 'Cancel' }]);
    }
    case 'MR_CONFIRM': {
      if (msg.id !== 'MR_OK' && !/^(yes|confirm|ok)$/i.test(raw)) return sendText(wa, 'Tap *Confirm* to continue, or reply *cancel*.');
      const d = s.data;
      const r = await bot('/api/whatsapp/merchant/register', { wa, business_name: d.mrName, category: d.mrCat, bank_code: d.mrBank.code, account_number: d.mrAcct });
      reset(wa);
      if (r.status !== 200 || !r.data.success) return sendText(wa, `❌ ${explainApiError(r, 'I could not register your business.')}`);
      return sendText(wa, `🎉 *${d.mrName}* is registered!\n\nYour code: *${r.data.code}*\nStatus: ${r.data.status === 'active' ? '✅ Active' : '⏳ Awaiting approval. We review every business before it can take payments, and I will not take any until then.'}\n\nShare this link with customers:\n${r.data.link}\nOr they can send: *pay ${r.data.code}*\n\nReply *my business* any time to see your sales.`);
    }

    // ---------------- PIN gate ----------------
    case 'PIN': return handlePin(wa, raw);
    case 'STEPUP_PIN': {
      if (!/^\d{4,6}$/.test(raw)) return sendText(wa, '❌ Your PIN is 4 to 6 digits. Try again, or reply *cancel*.');
      const p = stepupPending.get(wa);
      if (!p || Date.now() - p.at > 5 * 60000) { stepupPending.delete(wa); reset(wa); return sendText(wa, '⏳ That took too long, so I stopped. Nothing was charged. Please start the purchase again.'); }
      const a = await pinAuth(wa, raw);
      if (a.status === 423) { stepupPending.delete(wa); reset(wa); return sendText(wa, a.data.error === 'frozen' ? FROZEN_TEXT : `🔒 Too many wrong PINs. This chat is locked for about ${a.data.retry_minutes || 30} minutes. If this was not you, contact ${SUPPORT_EMAIL}.`); }
      if (a.status === 401) return sendText(wa, `❌ Wrong PIN. ${a.data.attempts_left} attempt${a.data.attempts_left === 1 ? '' : 's'} left before a 30-minute lock.\n\nTry again or reply *cancel*.`);
      if (a.status !== 200 || !a.data.token) { stepupPending.delete(wa); reset(wa); return sendText(wa, '⚠️ I could not verify you right now. Please try again in a moment.'); }
      stepupPending.delete(wa);
      s.data._pt = a.data.token; s.data._ptAt = Date.now();
      return p.retry();
    }

    // ---------------- funding ----------------
    case 'FUND_AMOUNT': return handleFundAmount(wa, raw);

    default:
      if (/gift\s?cards?|electricity|utility|cable|dstv|gotv|data bundle|buy data|steam|playstation|xbox/i.test(raw)) {
        return sendText(wa, `🚧 That service is not enabled in this chat bot yet. You can check the current services on ${NET365_PUBLIC_URL}. I won't take payment for a service that is not active.`);
      }
      return sendMenu(wa, T(wa, 'menu.what'));
  }
}

// ---------------------------------------------------------------------------
// QUICK QUIZ (no prizes, no randomness-for-value: just a bit of fun after a top-up)
// ---------------------------------------------------------------------------
async function handleQuiz(wa, id) {
  const s = getSession(wa);
  if (id === 'PLAY') {
    const order = QUIZ.map((_, i) => i).sort(() => Math.random() - 0.5).slice(0, 3);
    s.quiz = { order, step: 0, score: 0 };
    return askQuiz(wa);
  }
  const m = /^QZ_(\d+)_(\d+)$/.exec(id);
  if (!m || !s.quiz) return sendText(wa, 'Reply *play* for a quick 3-question quiz.');
  const item = QUIZ[Number(m[1])];
  if (!item || s.quiz.order[s.quiz.step] !== Number(m[1])) return;
  const right = Number(m[2]) === item.a;
  if (right) s.quiz.score++;
  s.quiz.step++;
  const verdict = right ? `✅ *Correct!* ${item.why}` : `❌ Not quite. ${item.why}`;
  if (s.quiz.step >= s.quiz.order.length) {
    const sc = s.quiz.score; s.quiz = null;
    const medal = sc === 3 ? '🏆 Perfect score!' : sc === 2 ? '🥈 Nice one!' : '🎈 Good try!';
    await sendText(wa, `${verdict}\n\n${medal} You got *${sc}/3*.`);
    return sendButtons(wa, 'Want another round, or a top-up?', [{ id: 'PLAY', title: 'Play again' }, { id: 'AIRTIME', title: 'Buy airtime' }, { id: 'MENU', title: 'Menu' }]);
  }
  await sendText(wa, verdict);
  return askQuiz(wa);
}
function askQuiz(wa) {
  const s = getSession(wa);
  const idx = s.quiz.order[s.quiz.step];
  const item = QUIZ[idx];
  return sendButtons(wa, `🎮 *Quick quiz* · ${s.quiz.step + 1} of ${s.quiz.order.length}\n\n${item.q}`,
    item.o.map((t, i) => ({ id: `QZ_${idx}_${i}`, title: t })));
}

// ---------------------------------------------------------------------------
// COMPLETION MESSAGE (called by Flask the moment a top-up is delivered)
// ---------------------------------------------------------------------------
function buildCompletion(n, tg, lang = 'en') {
  const L = (k, v) => i18n.tr(lang, k, v);
  const kind = n.kind || 'topup';
  const lines = [];
  let hasRef = false;
  if (kind === 'giftcard') {
    lines.push('*Your gift card is ready*', `${STATUS.ok}`, '');
    lines.push(`${n.product || 'Gift card'}${n.denomination ? ` · $${n.denomination}` : ''}`);
    if ((n.cards || []).length) lines.push('', cardLines(n.cards, tg), '', 'Keep this private. Anyone with the code can use it.');
    else lines.push('', `${STATUS.wait}: your code is being prepared. Reply *gift card code* in a minute to get it.`);
    if (n.redeem_help) lines.push('', `*How to redeem:* ${String(n.redeem_help).slice(0, 300)}`);
  } else if (kind === 'merchant') {
    lines.push('*Payment sent*', '');
    lines.push(card('Receipt', [['Status', STATUS.ok], ['To', n.merchant_name || 'the business'], ['Note', n.note], ['Ref', n.reference]], ['PAID', naira(n.amount)]));
    lines.push('Settled by Paystack to the business bank account.');
    hasRef = true;
  } else if (kind === 'utility') {
    lines.push(L('done.bill'), '');
    lines.push(card(L('l.receipt'), [['Status', STATUS.ok], [L('l.biller'), n.biller_name || '—'], [L('l.account'), n.account_masked], [L('l.ref'), n.reference]], [L('l.paid'), naira(n.amount)]));
    if (n.token) lines.push('', `${L('done.token')} ${secretText(n.token, tg)}${tg ? '  ' + L('done.reveal') : ''}`);
    hasRef = true;
  } else {
    lines.push(L('done.air'), '');
    const intl = n.currency && n.currency !== 'NGN';
    const amt = intl ? `${n.currency} ${Number(n.amount || 0).toLocaleString('en-US', { minimumFractionDigits: 2, maximumFractionDigits: 2 })}` : naira(n.amount);
    lines.push(card(L('l.receipt'), [['Status', STATUS.ok], [L('l.to'), n.phone_masked || '—'], [L('l.network'), n.operator], [L('l.ref'), n.reference]], [L('l.delivered'), amt]));
    hasRef = true;
  }
  if (!hasRef) lines.push(L('done.ref', { ref: n.reference }));
  if (n.card_saved) lines.push(L('done.card', { last4: n.card_saved }));
  if (n.email_masked) lines.push(L('done.email', { email: n.email_masked }));
  if (n.budget_note) lines.push(`Budget: ${n.budget_note}`);
  const p = n.points;
  if (p) {
    lines.push('', `${L('done.pts', { n: p.earned })} · ${p.emoji} ${p.level}${p.new_level ? '  🎊 LEVEL UP!' : ''}`);
    if (p.next_at) {
      const pct = Math.max(0, Math.min(5, Math.round((p.total / p.next_at) * 5)));
      lines.push(`${'▰'.repeat(pct)}${'▱'.repeat(5 - pct)}  ${p.total}/${p.next_at} to ${p.next_title}`);
    }
    if (p.streak > 1) lines.push(L('done.streak', { n: p.streak }));
    if (p.next_unlock) lines.push(`Next unlock: ${p.next_unlock.emoji} ${p.next_unlock.name} at ${p.next_unlock.at} pts`);
    if (p.guest) lines.push('Tip: reply *link* to keep these points on a free Net365 account.');
  }
  const ad = n.ad;
  let adUrl = null;
  if (ad) {
    lines.push('', `${ad.sponsored ? '*Sponsored*' : '*From Net365*'}${ad.advertiser && ad.sponsored ? ` · ${ad.advertiser}` : ''}`, `*${ad.title || ''}*`);
    if (ad.body) lines.push(String(ad.body).slice(0, 220));
    if (ad.id && ad.has_url && n.click_base) adUrl = `${n.click_base}${ad.id}?r=${encodeURIComponent(n.reference)}`;
  }
  if (n.tip && n.tip.title) lines.push('', `*Today's headline:* ${String(n.tip.title).slice(0, 140)}${n.tip.source ? ` (${n.tip.source})` : ''}`);
  if (ad) lines.push('', '_Reply *stop ads* to turn promotions off._');
  return { text: lines.join('\n'), adUrl, ctaText: (ad && ad.cta) || 'Learn more' };
}

// ---- Location (voluntary, consent first). Never required for any service. ----
const GEO_NOTICE = '*Share your location?*\n\nNet365 can use your approximate location to make suggestions more relevant, for example which electricity company probably serves you.\n\n- Optional. Everything works without it.\n- Stored roughly (about 1 km), never your exact position, and never shared with advertisers.\n- Kept for 90 days. Delete it any time with *forget my location*.';
async function geoAsGuestIfNeeded(wa) {
  const st = await bot('/api/whatsapp/status', { wa });
  if (st.status === 200 && !st.data.linked && !st.data.guest) await bot('/api/whatsapp/guest/start', { wa });
}
async function geoPromptShare(wa) {
  const text = 'Tap the button to share your location. You can also type your state or country instead.';
  if (isTg(wa)) {
    return tgCall('sendMessage', { chat_id: tgId(wa), text, reply_markup: { keyboard: [[{ text: 'Share my location', request_location: true }], [{ text: 'Type my state or country' }, { text: 'Cancel' }]], resize_keyboard: true, one_time_keyboard: true } }).catch(() => {});
  }
  try {
    await graph({ to: wa, type: 'interactive', interactive: { type: 'location_request_message', body: { text }, action: { name: 'send_location' } } });
  } catch (e) {
    await sendButtons(wa, `${text}\n\nOn WhatsApp: tap the + (attachment) icon, choose Location, then Send your current location.`, [{ id: 'GEO_TYPE', title: 'Type my state' }]);
  }
}
async function geoDone(wa, text) {
  if (isTg(wa)) return tgCall('sendMessage', { chat_id: tgId(wa), text: text.replace(/\*/g, '').replace(/_/g, ''), reply_markup: tgMainKeyboard(getLang(wa)) }).catch(() => sendText(wa, text));
  return sendText(wa, text);
}
async function handleGeo(wa, id) {
  const s = getSession(wa);
  const consentBtns = [{ id: 'GEO_ALLOW', title: 'Yes, allow' }, { id: 'GEO_NO', title: 'Not now' }];
  if (id === 'GEO_NO') { delete s.data.pendingGeo; await bot('/api/whatsapp/geo/consent', { wa, status: 'declined' }); return geoDone(wa, 'No problem. Everything works without location. Reply *location* if you change your mind.'); }
  await geoAsGuestIfNeeded(wa);
  if (id === 'GEO_FORGET') {
    const r = await bot('/api/whatsapp/geo/delete', { wa }); reset(wa);
    return geoDone(wa, r.status === 200 ? '*Done.* Your saved location was deleted and location sharing is off for this chat.' : 'I could not delete that right now. Please try again shortly.');
  }
  const p = await bot('/api/whatsapp/geo/profile', { wa });
  if (p.status !== 200 || p.data.enabled === false) return sendText(wa, 'Location features are not available right now.');
  const granted = p.data.consent === 'granted';
  if (id === 'GEO_ALLOW') {
    await bot('/api/whatsapp/geo/consent', { wa, status: 'granted' });
    const pend = s.data.pendingGeo; delete s.data.pendingGeo;
    if (pend && Date.now() - pend.at < 10 * 60 * 1000) return saveLocationNow(wa, pend);
    return geoPromptShare(wa);
  }
  if (id === 'GEO_SHARE') return granted ? geoPromptShare(wa) : sendButtons(wa, GEO_NOTICE, consentBtns);
  if (id === 'GEO_TYPE') {
    if (!granted) return sendButtons(wa, GEO_NOTICE, consentBtns);
    s.state = 'GEO_SELECT'; s.data = {};
    return sendText(wa, 'Type your *state* (for example Lagos) or your *country*. Reply *cancel* to skip.');
  }
  // GEO: show status
  if (granted && p.data.has_location) {
    const where = [p.data.state, p.data.country].filter(Boolean).join(', ') || 'Unknown place';
    return sendButtons(wa, `*Your location*\n\n${where}\nSource: ${p.data.source === 'CUSTOMER_SELECTED' ? 'chosen by you' : 'shared by you'} · ${p.data.accuracy_note}\nUpdated: ${String(p.data.updated || '').slice(0, 10)}\n\nIt is only used to make suggestions more relevant.`,
      [{ id: 'GEO_SHARE', title: 'Update location' }, { id: 'GEO_FORGET', title: 'Delete it' }, { id: 'MENU', title: 'Menu' }]);
  }
  if (granted) return geoPromptShare(wa);
  return sendButtons(wa, GEO_NOTICE, consentBtns);
}
async function saveLocationNow(wa, loc) {
  const r = await bot('/api/whatsapp/geo/location', { wa, lat: loc.lat, lng: loc.lng, accuracy: loc.acc, message_id: loc.mid, live: loc.live });
  const s = getSession(wa);
  if (r.status === 200 && r.data.success) {
    if (!r.data.known) { s.state = 'GEO_SELECT'; s.data = {}; return geoDone(wa, '*Location received.* I could not tell which country that is, so please type your state or country, or reply *cancel*.'); }
    const where = [r.data.state, r.data.country].filter(Boolean).join(', ');
    return geoDone(wa, `*Location saved: ${where}*\n\nApproximate only (about 1 km).${loc.live ? ' I only used the first point of your live location and I am not tracking you.' : ''}${r.data.disco_hint ? `\n\nFor electricity you are probably served by ${r.data.disco_hint.join(' or ')}.` : ''}\n\nReply *forget my location* any time to delete it.`);
  }
  if (r.status === 403) return sendButtons(wa, GEO_NOTICE, [{ id: 'GEO_ALLOW', title: 'Yes, allow' }, { id: 'GEO_NO', title: 'Not now' }]);
  return geoDone(wa, 'I could not save that location. You can type your state or country instead (reply *location*).');
}
async function handleLocation(wa, msg) {
  const s = getSession(wa);
  if (['PIN', 'LINK_PIN', 'LINK_GPIN', 'LINK_CODE', 'STEPUP_PIN'].includes(s.state)) return; // never act on a location while a PIN is being entered
  await geoAsGuestIfNeeded(wa);
  const p = await bot('/api/whatsapp/geo/profile', { wa });
  if (p.status !== 200 || p.data.enabled === false) return sendText(wa, 'Location features are not available right now.');
  const loc = { lat: msg.lat, lng: msg.lng, acc: msg.acc, mid: msg.mid, live: !!msg.live, at: Date.now() };
  if (p.data.consent !== 'granted') {
    s.data = { ...(s.data || {}), pendingGeo: loc }; // held in memory for 10 minutes only, never stored without a yes
    return sendButtons(wa, GEO_NOTICE.replace('*Share your location?*', '*Before I save this location*'), [{ id: 'GEO_ALLOW', title: 'Yes, save it' }, { id: 'GEO_NO', title: 'No, discard' }]);
  }
  return saveLocationNow(wa, loc);
}

const TG_BROWSER_HINT = '\n\n_If Google shows an error or the page will not load, tap the three dots at the top and choose *Open in browser* (Chrome or Safari). Google blocks sign-in inside Telegram\'s built-in browser._';
async function handleGoogleLink(wa, id) {
  const s = getSession(wa);
  const both = [{ id: 'LINK_WEB', title: 'Sign in / Sign up' }, { id: 'LINK_EMAILCODE', title: 'Email me a code' }];
  if (id === 'LINK_EMAILCODE') { s.state = 'LINK_EMAIL'; s.data = {}; return sendText(wa, '*Link your account*\n\nWhat email address did you sign up with on Net365?\n\n_No account yet? Create one free at ' + NET365_PUBLIC_URL + '_'); }
  if (id === 'LINK_WEB') {
    const r = await bot('/api/whatsapp/web/start', { wa });
    if (r.status === 409) { reset(wa); return sendText(wa, 'This chat is already linked. Reply *unlink* first to use a different account.'); }
    if (r.status === 429) return sendText(wa, 'Too many attempts. Please try again in an hour, or reply *link* and choose the email code.');
    if (r.status !== 200 || !r.data.success || !r.data.url) { s.state = 'LINK_EMAIL'; s.data = {}; return sendText(wa, 'The sign-in page is not available right now. Use the email code instead.\n\nWhat email address did you sign up with on Net365?'); }
    s.state = 'IDLE'; s.data = {};
    const body = `*Sign in or create your account*\n\n1. Open the secure link. Sign in, or tap *Create account*.\n2. Come back here and tap *I have signed in*.\n\n_Your password stays on that page, never in this chat. The link works once and expires in ${r.data.minutes || 10} minutes._`;
    if (isTg(wa) && publicHttps(r.data.url)) return tgSend(wa, body + TG_BROWSER_HINT, [[{ text: 'Open secure page', url: r.data.url }], [{ text: 'I have signed in', callback_data: 'GOOGLE_CHECK' }], [{ text: 'Use an email code instead', callback_data: 'LINK_EMAILCODE' }]]);
    return sendButtons(wa, `${body}\n\n${r.data.url}`, [{ id: 'GOOGLE_CHECK', title: 'I have signed in' }, { id: 'LINK_EMAILCODE', title: 'Email me a code' }]);
  }
  if (id === 'LINK_GOOGLE') {
    const r = await bot('/api/whatsapp/google/start', { wa });
    if (r.status === 409) { reset(wa); return sendText(wa, 'This chat is already linked. Reply *unlink* first to use a different account.'); }
    if (r.status === 429) return sendText(wa, 'Too many attempts. Please try again in an hour, or reply *link* and choose the email code.');
    if (r.status !== 200 || !r.data.success || !r.data.url) { s.state = 'LINK_EMAIL'; s.data = {}; return sendText(wa, 'Google sign-in is not available right now. Use the email code instead.\n\nWhat email address did you sign up with on Net365?'); }
    s.state = 'IDLE'; s.data = {};
    const body = `*Sign in with Google*\n\n1. Open the secure link and choose your Google account.\n2. Come back here and tap *I have signed in*.\n\n_The link works once and expires in ${r.data.minutes || 10} minutes. Net365 never sees your Google password._`;
    if (isTg(wa) && publicHttps(r.data.url)) return tgSend(wa, body + TG_BROWSER_HINT, [[{ text: 'Open Google sign-in', url: r.data.url }], [{ text: 'I have signed in', callback_data: 'GOOGLE_CHECK' }], [{ text: 'Use an email code instead', callback_data: 'LINK_EMAILCODE' }]]);
    return sendButtons(wa, `${body}\n\n${r.data.url}`, [{ id: 'GOOGLE_CHECK', title: 'I have signed in' }, { id: 'LINK_EMAILCODE', title: 'Email me a code' }]);
  }
  // GOOGLE_CHECK / GOOGLE_CONT
  const r = await bot('/api/whatsapp/google/check', { wa });
  const d = r.data || {};
  if (d.status === 'verified') {
    s.state = 'LINK_GPIN'; s.data = {};
    return sendText(wa, `*Signed in as ${d.masked_email || 'your account'}.*\n\nNow choose a *4 to 6 digit PIN*. You will use it to see your history and confirm sensitive actions.\n\nAvoid birthdays and simple patterns like 1234.\n\n` + (isTg(wa) ? '_I will delete your PIN message from this chat automatically._' : '_After sending, long-press your PIN message and tap *Delete*._'));
  }
  if (d.status === 'pending') return sendButtons(wa, 'Not confirmed yet. Sign in on the secure page that this chat sent you (signing in on the Net365 website on its own does not link this chat), then tap the button again.', [{ id: 'GOOGLE_CHECK', title: 'I have signed in' }, { id: 'LINK_EMAILCODE', title: 'Email me a code' }]);
  return sendButtons(wa, 'That sign-in link has expired. Start again.', both);
}


// ---------------------------------------------------------------------------
// NET365 VOICE: report a problem, ideas and votes, rate Net365, NPS. Customer-controlled, never a marketing opt-in.
// ---------------------------------------------------------------------------
const V_CATS = [['failed', 'Failed or slow transaction'], ['missing', 'Payment taken, service not received'], ['wrong', 'Wrong amount or wrong service'],
  ['login', 'Login or account problem'], ['security', 'Security concern'], ['support', 'Poor customer service'], ['other', 'Something else']];
const V_APP = { 1: 'I love it', 2: "It's good", 3: 'It needs improvement', 4: "I'm having difficulties" };
const V_ST = { OPEN: STATUS.wait + ' Open', UNDER_REVIEW: STATUS.wait + ' Under review', IN_PROGRESS: STATUS.wait + ' In progress', WAITING_CUSTOMER: STATUS.wait + ' Waiting for your reply', RESOLVED: STATUS.ok + ' Resolved', CONFIRMED: STATUS.ok + ' Closed', REOPENED: STATUS.wait + ' Reopened' };
const V_WARN = '_Never send your PIN or a full card number here._';

// New chats have no record yet: create a guest identity once so anyone can report a failed order.
async function voiceCall(wa, path, body) {
  let r = await bot(path, { wa, ...body });
  if (r.status === 404 && r.data && r.data.error === 'not_linked') {
    await bot('/api/whatsapp/guest/start', { wa });
    r = await bot(path, { wa, ...body });
  }
  return r;
}
async function voiceMenu(wa) {
  const s = getSession(wa); s.state = 'IDLE'; s.data = {};
  const body = '*Tell Net365*\n\nYour feedback decides what we fix and build next.\n\nReply *my tickets* to follow a report.';
  if (isTg(wa)) return tgSend(wa, body, [[{ text: 'Report a problem', callback_data: 'VOICE_REPORT' }], [{ text: 'Ideas & votes', callback_data: 'VOICE_IDEAS' }, { text: 'Rate Net365', callback_data: 'VOICE_RATE' }], [{ text: 'My reports', callback_data: 'VOICE_TICKETS' }, { text: 'Talk to support', callback_data: 'SUPPORT' }]]);
  return sendButtons(wa, body, [{ id: 'VOICE_REPORT', title: 'Report a problem' }, { id: 'VOICE_IDEAS', title: 'Ideas & votes' }, { id: 'VOICE_RATE', title: 'Rate Net365' }]);
}
async function voiceTickets(wa) {
  const r = await voiceCall(wa, '/api/whatsapp/voice/tickets', {});
  reset(wa);
  const t = (r.data && r.data.tickets) || [];
  if (r.status !== 200) return sendText(wa, '⚠️ I could not load your reports right now. Please try again shortly.');
  if (!t.length) return sendButtons(wa, 'You have no reports yet. If something went wrong, tell us and we will follow it up.', [{ id: 'VOICE_REPORT', title: 'Report a problem' }, { id: 'MENU', title: 'Menu' }]);
  return sendText(wa, '*Your reports*\n\n' + t.map((x) => `${x.ticket_no} · ${V_ST[x.status] || x.status}\n${x.category_label}`).join('\n\n') + '\n\nWe message you here and by email when anything changes. To answer us, tap *Reply* on our message, or send *reply NV-XXXXXX*.');
}
async function voiceFeatures(wa) {
  const r = await voiceCall(wa, '/api/whatsapp/voice/features', {});
  const f = (r.data && r.data.features) || [];
  if (r.status !== 200 || !f.length) { reset(wa); return sendText(wa, 'There is nothing to vote on right now. Reply *feedback* to send us an idea instead.'); }
  const s = getSession(wa); s.state = 'VOICE_VOTE'; s.data = { features: f };
  const lines = f.map((x, i) => `${i + 1}. ${x.title}${x.voted ? '  ● your vote' : ''}${x.votes ? ` (${x.votes})` : ''}`).join('\n');
  return sendText(wa, `*What should Net365 build next?*\n\n${lines}\n\nReply a number to vote (again to take your vote back). You have up to ${(r.data && r.data.max_votes) || 5} votes.\nHave a different idea? Reply *idea*. Reply *done* to finish.`);
}
async function maybeNps(wa) {
  try {
    const r = await bot('/api/whatsapp/voice/nps/due', { wa });
    if (r.status === 200 && r.data.due) {
      const s = getSession(wa); s.state = 'NPS'; s.data = {};
      return sendText(wa, '*One quick question*\n\nHow likely are you to recommend Net365 to a friend? Reply a number from 0 (not likely) to 10 (very likely), or *skip*.');
    }
  } catch (_) { /* never block the chat */ }
}
async function handleVoiceReply(wa, id) {
  const s = getSession(wa);
  if (id === 'VOICE_REPORT') {
    s.state = 'VOICE_CAT'; s.data = {};
    return sendText(wa, `*What went wrong?*\n\n${V_CATS.map((c, i) => `${i + 1}. ${c[1]}`).join('\n')}\n\nReply with a number, or *cancel*.`);
  }
  if (id === 'VOICE_IDEAS') return voiceFeatures(wa);
  if (id === 'VOICE_RATE') {
    s.state = 'VOICE_APP'; s.data = {};
    return sendText(wa, `*How is your Net365 experience?*\n\n${Object.entries(V_APP).map(([k, v]) => `${k}. ${v}`).join('\n')}\n\nReply with a number, or *cancel*.`);
  }
  if (id === 'VOICE_TICKETS') return voiceTickets(wa);
  const sr = /^SUPPORT_REPLY_(NV-[A-Z0-9]{6})$/.exec(id);
  if (sr) {
    s.state = 'VOICE_REPLY'; s.data = { ticket: sr[1] };
    return sendText(wa, `*Reply on ${sr[1]}*\n\nType your message and we will add it to the report. Reply *cancel* to stop.\n\n${V_WARN}`);
  }
  const m = /^TKT_(FIXED|NOT)_(NV-[A-Z0-9]{6})$/.exec(id);
  if (m) {
    const r = await voiceCall(wa, '/api/whatsapp/voice/ticket/confirm', { ticket_no: m[2], fixed: m[1] === 'FIXED' });
    reset(wa);
    if (r.status === 200 && r.data.status === 'CONFIRMED') return sendText(wa, `${STATUS.ok} *Thank you.* Report ${m[2]} is closed.`);
    if (r.status === 200 && r.data.status === 'REOPENED') return sendText(wa, `*Sorry about that.* Report ${m[2]} is open again and our team will look at it. We will update you here.`);
    return sendText(wa, 'That report is already closed or was not found. Reply *my tickets* to see your reports.');
  }
}
async function handleVoiceState(wa, raw, lower) {
  const s = getSession(wa);
  const n = /^\d{1,2}$/.test(raw) ? Number(raw) : null;
  if (s.state === 'VOICE_CAT') {
    if (!n || n < 1 || n > V_CATS.length) return sendText(wa, `Reply a number from 1 to ${V_CATS.length}, or *cancel*.`);
    s.state = 'VOICE_TEXT'; s.data = { cat: V_CATS[n - 1][0] };
    return sendText(wa, `*${V_CATS[n - 1][1]}*\n\nTell us what happened in a sentence or two. If it was an order, we attach your latest one automatically.\n\n${V_WARN}`);
  }
  if (s.state === 'VOICE_REPLY') {
    const no = s.data && s.data.ticket;
    const r = await voiceCall(wa, '/api/whatsapp/voice/reply', { ticket_no: no, text: raw });
    if (r.status === 400) return sendText(wa, 'Please type a little more, or reply *cancel*.');
    reset(wa);
    if (r.status === 409) return sendText(wa, 'That report is closed. Reply *report* to open a new one.');
    if (r.status === 429) return sendText(wa, 'You are sending messages very quickly. Please wait a few minutes.');
    if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not add that right now. Please try again, or contact ' + SUPPORT_EMAIL + '.');
    return sendText(wa, `${STATUS.ok} *Added to ${no}.* Our team will reply here and by email.`);
  }
  if (s.state === 'VOICE_TEXT') {
    const r = await voiceCall(wa, '/api/whatsapp/voice/ticket', { category: s.data.cat, text: raw });
    if (r.status === 400) return sendText(wa, 'Please give us a little more detail (at least a short sentence), or reply *cancel*.');
    reset(wa);
    if (r.status === 429) return sendText(wa, 'You have sent several reports today. Our team is working on them. Reply *my tickets* to follow them, or contact ' + SUPPORT_EMAIL + '.');
    if (r.status !== 200 || !r.data.success) return sendText(wa, '⚠️ I could not save that right now. Please try again, or contact ' + SUPPORT_EMAIL + '.');
    return sendText(wa, `*We have it.*\n\n${card('Report', [['Number', r.data.ticket_no], ['Status', V_ST.OPEN], ['Type', r.data.category_label], ['Order', r.data.reference]])}\nWe update you here${'' } and by email. Want a person now? Contact ${SUPPORT_EMAIL}.`);
  }
  if (s.state === 'VOICE_APP') {
    if (!n || !V_APP[n]) return sendText(wa, 'Reply a number from 1 to 4, or *cancel*.');
    // server scale: 4 = best
    const score = 5 - n;
    await voiceCall(wa, '/api/whatsapp/voice/rate', { score });
    if (n >= 3) { s.state = 'VOICE_APP_NOTE'; s.data = {}; return sendText(wa, `Thank you. What could be better? Tell us in a sentence, or reply *skip*.\n\n${V_WARN}`); }
    reset(wa);
    await sendText(wa, 'Thank you. That helps us improve.');
    return maybeNps(wa);
  }
  if (s.state === 'VOICE_APP_NOTE') {
    if (!/^(skip|no|none)$/i.test(raw)) await voiceCall(wa, '/api/whatsapp/voice/suggest', { text: raw });
    reset(wa);
    return sendText(wa, 'Noted. Thank you for telling us.');
  }
  if (s.state === 'VOICE_VOTE') {
    if (/^(done|ok|finish|stop)$/i.test(raw)) { reset(wa); return sendText(wa, 'Thanks for voting. Your choices shape the roadmap. We will tell you here when something you voted for launches.'); }
    if (/^idea$/i.test(raw)) { s.state = 'VOICE_IDEA'; s.data = {}; return sendText(wa, `What would you like Net365 to add? Tell us in a sentence.\n\n${V_WARN}`); }
    const f = (s.data.features || [])[Number(raw) - 1];
    if (!n || !f) return sendText(wa, 'Reply a number from the list, *idea*, or *done*.');
    const r = await voiceCall(wa, '/api/whatsapp/voice/vote', { feature_id: f.id });
    if (r.status === 409) return sendText(wa, 'You have used all your votes. Reply a number you voted for to take that vote back.');
    if (r.status !== 200) return sendText(wa, 'I could not record that vote. Please try again.');
    f.voted = r.data.voted; f.votes = r.data.votes;
    return sendText(wa, `${r.data.voted ? '● Vote added' : 'Vote removed'}: ${f.title} (${r.data.votes}).\n\nReply another number, *idea*, or *done*.`);
  }
  if (s.state === 'VOICE_IDEA') {
    const r = await voiceCall(wa, '/api/whatsapp/voice/suggest', { text: raw });
    if (r.status === 400) return sendText(wa, 'Please say a little more, or reply *cancel*.');
    reset(wa);
    return sendText(wa, 'Thank you. Your idea went to the team. The most requested ideas move up the list.');
  }
  if (s.state === 'NPS') {
    if (/^skip$/i.test(raw)) { reset(wa); return sendText(wa, 'No problem. Thank you.'); }
    if (n === null || n > 10) return sendText(wa, 'Reply a number from 0 to 10, or *skip*.');
    const r = await bot('/api/whatsapp/voice/nps', { wa, score: n });
    reset(wa);
    if (n <= 6) { const s2 = getSession(wa); s2.state = 'VOICE_IDEA'; s2.data = {}; return sendText(wa, `Thank you for being honest. What is the one thing we should fix first?\n\n${V_WARN}`); }
    return sendText(wa, r.status === 200 ? 'Thank you. That means a lot.' : 'Thank you.');
  }
}

async function sendCompletion(n) {
  const wa = String(n.wa || '');
  if (!/^\d{8,15}$/.test(wa)) return false;
  if (n.kind === 'google_ok') {
    await sendButtons(wa, `*Sign-in confirmed*\n\nSigned in as ${n.masked_email || 'your account'}. Tap Continue to choose your PIN.`, [{ id: 'GOOGLE_CONT', title: 'Continue' }]);
    return true;
  }
  if (n.kind === 'voice') {
    const btns = (n.buttons || []).slice(0, 3).map((b) => ({ id: String(b.id).slice(0, 64), title: String(b.title).slice(0, 20) }));
    if (btns.length) await sendButtons(wa, String(n.text || '').slice(0, 900), btns); else await sendText(wa, String(n.text || '').slice(0, 900));
    return true;
  }
  if (n.kind === 'delay') {
    const what = n.for_kind === 'giftcard' ? 'gift card' : n.for_kind === 'utility' ? 'bill payment' : 'top-up';
    const t = `*Payment received, delivery delayed*\n\n${card('Delayed', [['Status', STATUS.wait], ['For', what], ['Ref', n.reference]], ['PAID', naira(n.amount)])}\nThe provider is slow. *You do not need to pay again.* We are retrying automatically and will message you here the moment it completes.\n\nQuestions? ${SUPPORT_EMAIL}`;
    await sendText(wa, t); return true;
  }
  if (n.kind === 'merchant_paid') {
    const t = `*Payment received*\n\n${card('Sale', [['Status', STATUS.ok], ['Business', n.business || 'your business'], ['Note', n.note], ['Ref', n.reference]], ['RECEIVED', naira(n.amount)])}\nPaystack settles this to your bank account on its normal schedule. Reply *my business* to see today's sales.`;
    await sendText(wa, t); return true;
  }
  if (n.kind === 'engage') {
    const body = `${n.title || 'From Net365'}\n\n${String(n.body || '').slice(0, 300)}${n.sponsored ? `\n\n📣 Sponsored${n.advertiser ? ` · ${n.advertiser}` : ''}` : ''}\n\n_Reply *stop updates* to turn these off._`;
    const btns = (n.buttons || []).slice(0, 3).map((b) => ({ id: String(b.id), title: String(b.title).slice(0, 20) }));
    if (isTg(wa)) {
      const rows = btns.map((b) => [{ text: b.title, callback_data: b.id }]);
      if (n.ad_url && publicHttps(n.ad_url)) rows.unshift([{ text: `${n.cta || 'Learn more'}`, url: n.ad_url }]);
      await tgSend(wa, body, rows.length ? rows : undefined);
    } else {
      await sendButtons(wa, n.ad_url ? `${body}\n\n👉 ${n.ad_url}` : body, btns.length ? btns : [{ id: 'MENU', title: 'Menu' }]);
    }
    return true;
  }
  if (n.kind === 'report') {
    const title = n.period === 'weekly' ? 'Your weekly report' : n.period === 'monthly' ? 'Your monthly report' : 'Your daily report';
    const body = `📬 ${renderSpending(n, title).replace(/^📊 /, '')}\n\n_Reply *reports* to change how often you get this._`;
    const btns = [{ id: 'SPENDING', title: 'Spending now' }, { id: 'SPEND_BUDGET', title: n.budget ? '🎯 Budget' : '🎯 Set a budget' }, { id: 'MENU', title: 'Menu' }];
    await sendButtons(wa, body, btns);
    return true;
  }
  if (n.kind === 'price_alert') {
    const up = Number(n.new) > Number(n.old);
    const t = up
      ? `📈 *Price went up*\n\n*${String(n.name || 'Your schedule').slice(0, 60)}*\n${naira(n.old)} → *${naira(n.new)}*\n\nI will send your pay link at the usual time with the new price. Nothing is charged unless you pay. Reply *schedules* to pause or remove it.`
      : `📉 *Good news: the price went down*\n\n*${String(n.name || 'Your schedule').slice(0, 60)}*\n${naira(n.old)} → *${naira(n.new)}*\n\nI will send your pay link at the usual time with the lower price.`;
    await sendButtons(wa, t, [{ id: 'SCHEDULE', title: '⏰ My schedules' }, { id: 'MENU', title: 'Menu' }]);
    return true;
  }
  if (n.kind === 'reminder') {
    const what = n.service === 'bill' ? `${n.biller_name || 'bill'} payment` : 'airtime top-up';
    const t = `⏰ *Reminder: ${String(n.name || 'Scheduled payment').slice(0, 60)}*\n\nYour ${what} is due.\n\n${card('Due', [['For', n.target || 'your number'], ...(n.old_amount ? [['Was', naira(n.old_amount)]] : []), ['Amount', naira(n.amount)], ['Fee', naira(n.fee)]], ['TOTAL', naira(n.total)])}${n.old_amount ? (Number(n.amount) > Number(n.old_amount) ? '\n📈 The price went up since you set this schedule.\n' : '\n📉 The price went down since you set this schedule.\n') : ''}\nTap *Pay now* to complete it. Nothing is charged unless you pay. Ignore this to skip.`;
    if (isTg(wa) && n.url && publicHttps(n.url)) await tgSend(wa, t, [[{ text: 'Pay now', url: n.url }]]);
    else await sendText(wa, `${t}\n\n${n.url || ''}`);
    return true;
  }
  const { text, adUrl, ctaText } = buildCompletion(n, isTg(wa), getLang(wa));
  const play = { id: 'PLAY', title: 'Play a 20-sec quiz' };
  const again = n.kind === 'merchant' ? { id: 'PAYBIZ', title: 'Pay a business' } : n.kind === 'giftcard' ? { id: 'GIFTCARD', title: 'Another gift card' } : n.kind === 'utility' ? { id: 'BILLS', title: 'Pay another bill' } : { id: 'AIRTIME', title: 'Top up again' };
  if (isTg(wa)) {
    const rows = [];
    if (n.save_ref) rows.push([{ text: 'Save this for next time', callback_data: `SAVE_${n.save_ref}` }]);
    if (adUrl && publicHttps(adUrl)) rows.push([{ text: `${ctaText}`, url: adUrl }]);
    rows.push([{ text: play.title, callback_data: play.id }], [{ text: again.title, callback_data: again.id }]);
    await tgSend(wa, text, rows);
  } else {
    const btns = n.save_ref ? [{ id: `SAVE_${n.save_ref}`, title: 'Save this' }, again, play] : [play, again];
    await sendButtons(wa, adUrl ? `${text}\n\n👉 ${adUrl}` : text, btns.slice(0, 3));
  }
  if (n.rate_ref && ['topup', 'utility', 'giftcard'].includes(n.kind || 'topup')) {
    setTimeout(() => { askRating(wa, String(n.rate_ref).slice(0, 80)).catch((e) => log('rating prompt failed', e.message)); }, RATING_DELAY_MS);
  }
  return true;
}

// ---------------------------------------------------------------------------
// WEBHOOK
// ---------------------------------------------------------------------------
const app = express();
app.disable('x-powered-by');
app.use(express.json({ limit: '1mb', verify: (req, res, buf) => { req.rawBody = buf; } }));

app.post('/internal/notify', (req, res) => {
  const given = Buffer.from(String(req.headers['x-bot-secret'] || ''));
  const want = Buffer.from(String(BOT_SECRET || ''));
  if (!want.length || given.length !== want.length || !crypto.timingSafeEqual(given, want)) return res.status(403).json({ ok: false });
  sendCompletion(req.body || {}).then((ok) => { try { const b = req.body || {}; const sv = navServiceFor(b); if (ok && b.wa && sv) navLog(String(b.wa), sv, 'complete'); } catch (_) { /* learning never blocks a receipt */ } res.json({ ok }); }).catch((e) => { log('❌ notify failed', e.message); res.status(500).json({ ok: false }); });
});

function verifySignature(req, res, next) {
  if (!WHATSAPP_ENABLED) return res.status(503).send('WhatsApp channel is not configured');
  const header = req.headers['x-hub-signature-256'];
  if (!header) { log('Rejected: missing signature'); return res.status(401).send('Missing Signature'); }
  const [algo, sig] = String(header).split('=');
  if (algo !== 'sha256' || !sig) return res.status(401).send('Invalid Algorithm');
  const expected = crypto.createHmac('sha256', APP_SECRET).update(req.rawBody || Buffer.alloc(0)).digest();
  let got; try { got = Buffer.from(sig, 'hex'); } catch (_) { got = Buffer.alloc(0); }
  if (got.length !== expected.length || !crypto.timingSafeEqual(got, expected)) {
    log('Rejected: signature mismatch'); return res.status(403).send('Invalid Signature');
  }
  next();
}

// ---------------------------------------------------------------------------
// TELEGRAM MINI APP
// The page is static. Everything personal comes from POST /app/api/me, which only answers when the
// Telegram-signed initData is genuine (HMAC with the bot token) and fresh. We never trust initDataUnsafe.
// ---------------------------------------------------------------------------
function verifyInitData(initData) {
  if (!TELEGRAM_BOT_TOKEN || typeof initData !== 'string' || initData.length < 20 || initData.length > 4096) return null;
  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash || !/^[0-9a-f]{64}$/.test(hash)) return null;
  params.delete('hash');
  const check = [...params.entries()].sort((a, b) => (a[0] < b[0] ? -1 : 1)).map(([k, v]) => `${k}=${v}`).join('\n');
  const secret = crypto.createHmac('sha256', 'WebAppData').update(TELEGRAM_BOT_TOKEN).digest();
  const calc = crypto.createHmac('sha256', secret).update(check).digest('hex');
  if (!crypto.timingSafeEqual(Buffer.from(calc), Buffer.from(hash))) return null;
  const age = Date.now() / 1000 - Number(params.get('auth_date') || 0);
  if (!(age > -60 && age <= MINI_APP_MAX_AGE_S)) return null;
  try { const u = JSON.parse(params.get('user') || '{}'); return /^\d{1,12}$/.test(String(u.id)) ? u : null; } catch (e) { return null; }
}
app.get('/app', (req, res) => {
  if (!MINI_APP_URL) return res.status(404).send('Not enabled');
  res.set('Cache-Control', 'no-store');
  res.sendFile(nodePath.join(__dirname, 'public', 'app.html'));
});
app.post('/app/api/me', async (req, res) => {
  const u = verifyInitData(req.body && req.body.initData);
  if (!MINI_APP_URL || !u) return res.status(401).json({ ok: false, error: 'unauthorised' });
  const chatId = String(u.id);
  if (TELEGRAM_ALLOWED_IDS.size && !TELEGRAM_ALLOWED_IDS.has(chatId)) return res.status(403).json({ ok: false, error: 'not_allowed' });
  const wa = waFromTg(chatId);
  if (tooFast('app' + wa)) return res.status(429).json({ ok: false, error: 'slow_down' });
  const [st, rc] = await Promise.all([bot('/api/whatsapp/status', { wa }), bot('/api/whatsapp/recent', { wa })]);
  const d = st.status === 200 ? st.data : {};
  let spend = null;
  if (d.linked) {
    const sp = await bot('/api/whatsapp/spending', { wa });
    if (sp.status === 200 && sp.data.success && !sp.data.guest) {
      const x = sp.data;
      spend = { month: x.month, total: x.total, count: x.count, change_pct: x.change_pct, budget: x.budget, budget_pct: x.budget_pct, days_left: x.days_left,
        cats: (x.by_category || []).slice(0, 3).map((c) => ({ name: c.name, amount: c.amount })), tip: (x.tips || [])[0] || '' };
    }
  }
  const items = rc.status === 200 && Array.isArray(rc.data.items) ? rc.data.items : [];
  res.set('Cache-Control', 'no-store');
  res.json({
    ok: true,
    first_name: String(u.first_name || d.first_name || '').slice(0, 40),
    linked: !!d.linked, guest: !!d.guest && !d.linked,
    bot: BOT_USERNAME, intl: INTL_ENABLED, spend,
    // Only what is really switched on for this customer (the Mini App welcome shows these and nothing else)
    features: [['airtime', 'Airtime']]
      .concat(d.linked && INTL_VISIBLE ? [['abroad', 'Airtime abroad']] : [])
      .concat(d.linked && BOT_UTILITY_ENABLED ? [['bills', 'Bills']] : [])
      .concat(d.linked ? [['giftcards', 'Gift cards'], ['schedules', 'Schedules'], ['spending', 'Spending']] : [])
      .map((x) => ({ key: x[0], label: x[1] })),
    web: siteUrl() || '',
    recent: items.slice(0, 3).map((it) => ({ label: `0${String(it.national).slice(0, 3)}••••${String(it.national).slice(-3)}`, network: it.operator_name || 'Network', amount: Number(it.amount || 0) })),
  });
});

app.get('/health', (req, res) => res.json({ ok: true, service: 'net365-whatsapp', uptime: process.uptime(), channels: { whatsapp: WHATSAPP_ENABLED, telegram: TELEGRAM_ENABLED } }));

app.get('/webhook/whatsapp', (req, res) => {
  if (!WHATSAPP_ENABLED) return res.sendStatus(503);
  const ok = req.query['hub.mode'] === 'subscribe' && req.query['hub.verify_token'] === VERIFY_TOKEN;
  log(ok ? '✅ Webhook verified by Meta' : '❌ Webhook verification failed (token mismatch)');
  return ok ? res.status(200).send(req.query['hub.challenge']) : res.sendStatus(403);
});

function normalise(m) {
  if (m.type === 'text') return { kind: 'text', text: m.text?.body || '' };
  if (m.type === 'interactive') {
    const r = m.interactive?.button_reply || m.interactive?.list_reply;
    if (r) return { kind: 'reply', id: r.id, text: r.title || '' };
  }
  if (m.type === 'button') return { kind: 'text', text: m.button?.text || '' };
  if (m.type === 'location' && m.location) return { kind: 'location', lat: m.location.latitude, lng: m.location.longitude, acc: m.location.accuracy, mid: m.id, text: '' };
  return { kind: 'other', text: '' };
}

function enqueue(wa, fn) {
  const prev = queues.get(wa) || Promise.resolve();
  // Watchdog: if one step hangs (a slow backend call, a stuck network request) the chat must not freeze for everything after it.
  const guarded = () => new Promise((resolve) => {
    const t = setTimeout(() => { log('⏱️ handler timed out after 45s, moving on', mask(wa)); resolve(); }, 45000);
    Promise.resolve().then(fn).then(resolve, (e) => { log('❌ handler error', mask(wa), e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e); resolve(); }).finally(() => clearTimeout(t));
  });
  const next = prev.then(guarded).finally(() => { if (queues.get(wa) === next) queues.delete(wa); });
  queues.set(wa, next);
  return next;
}

app.post('/webhook/whatsapp', verifySignature, (req, res) => {
  res.sendStatus(200); // acknowledge fast so Meta does not retry
  try {
    for (const entry of req.body.entry || []) {
      for (const change of entry.changes || []) {
        for (const m of change.value?.messages || []) {
          if (m.id && seen.has(m.id)) continue;
          if (m.id) seen.set(m.id, Date.now());
          const wa = String(m.from || '').replace(/\D/g, '');
          if (!wa) continue;
          log(`📩 ${mask(wa)} type=${m.type} state=${getSession(wa).state}`);
          if (tooFast(wa)) { enqueue(wa, () => sendText(wa, '⏳ You are sending messages very quickly. Please slow down.')); continue; }
          enqueue(wa, () => handleMessage(wa, normalise(m)));
        }
      }
    }
  } catch (e) { log('❌ webhook error', e.message); }
});


// ---------------------------------------------------------------------------
// TELEGRAM (long polling)
// ---------------------------------------------------------------------------
function tgNormaliseText(t) {
  // "/start", "/menu@Net365Bot", "/help" -> "start", "menu", "help"
  return String(t || '').replace(/^\/(\w+)(@\w+)?/, '$1').trim();
}

function tgHandleUpdate(u) {
  let chat, msg, messageId = null;
  if (u.callback_query) {
    const cq = u.callback_query;
    chat = cq.message && cq.message.chat;
    tgCall('answerCallbackQuery', { callback_query_id: cq.id }).catch(() => {});
    msg = { kind: 'reply', id: String(cq.data || ''), text: '' };
  } else if (u.message) {
    chat = u.message.chat;
    messageId = u.message.message_id;
    msg = u.message.text ? { kind: 'text', text: tgNormaliseText(u.message.text) }
      : u.message.contact ? { kind: 'contact', name: [u.message.contact.first_name, u.message.contact.last_name].filter(Boolean).join(' '), phone: String(u.message.contact.phone_number || '').replace(/^(\d)/, '+$1'), own: !!(u.message.contact.user_id && u.message.from && String(u.message.contact.user_id) === String(u.message.from.id)) }
      : u.message.location ? { kind: 'location', lat: u.message.location.latitude, lng: u.message.location.longitude, acc: u.message.location.horizontal_accuracy, live: !!u.message.location.live_period, mid: String(messageId), text: '' }
      : { kind: 'other', text: '' };
  } else return;

  if (!chat || chat.type !== 'private') return; // never answer in groups or channels
  const chatId = String(chat.id);
  if (!/^\d{1,12}$/.test(chatId)) return;
  if (TELEGRAM_ALLOWED_IDS.size && !TELEGRAM_ALLOWED_IDS.has(chatId)) {
    log(`⛔ telegram ${mask(chatId)} not on the allow-list`);
    return;
  }
  const wa = waFromTg(chatId);
  const fromUser = (u.callback_query ? u.callback_query.from : u.message.from) || {};
  if (!langs.has(wa)) { const guess = i18n.fromTelegram(fromUser.language_code); if (guess) setLang(wa, guess); }
  log(`📩 tg ${mask(chatId)} ${u.callback_query ? 'button' : 'text'} state=${getSession(wa).state}`);
  if (tooFast(wa)) { enqueue(wa, () => sendText(wa, '⏳ You are sending messages very quickly. Please slow down.')); return; }
  enqueue(wa, async () => {
    tgCall('sendChatAction', { chat_id: chatId, action: 'typing' }).catch(() => {}); // "Net365 is typing…"
    if (msg.kind === 'text' && ALL_QUICK_KEYS[msg.text]) { reset(wa); msg = { kind: 'text', text: ALL_QUICK_KEYS[msg.text] }; }
    // Invite deep link: t.me/<bot>?start=ref_CODE
    { const rf = msg.kind === 'text' ? /^start ref_([A-Za-z0-9-]{4,24})$/i.exec(msg.text) : null; if (rf) { reset(wa); return refClaim(wa, rf[1]); } }
    // Phone confirmation started on the website: t.me/<bot>?start=vf_N365-XXXXXX
    { const vf = msg.kind === 'text' ? /^start vf_(N365-[A-Za-z0-9]{6})$/i.exec(msg.text) : null; if (vf) { reset(wa); return vfAskContact(wa, vf[1].toUpperCase()); } }
    // Website attribution: t.me/<bot>?start=src_home counts the start once, then shows the normal welcome
    { const sr = msg.kind === 'text' ? /^start src_([a-z0-9_]{1,20})$/i.exec(msg.text) : null; if (sr) { bot('/api/chat/attribution', { wa, src: sr[1].toLowerCase() }).catch(() => {}); msg = { kind: 'text', text: 'start' }; } }
    // Mini App tiles open the chat with t.me/<bot>?start=<service>
    const dl = msg.kind === 'text' ? /^start (airtime|bills|giftcards|abroad|saved|schedules|history|spending|reports|more|status|again|offers|business|invite|link)$/i.exec(msg.text) : null;
    if (dl) { reset(wa); msg = { kind: 'text', text: DEEP_LINKS[dl[1].toLowerCase()] }; }
    // Remove PIN messages from the chat history as soon as we have them.
    const st = getSession(wa).state;
    if (messageId && (st === 'PIN' || st === 'LINK_PIN' || st === 'LINK_GPIN' || st === 'STEPUP_PIN') && /^\d{4,6}$/.test(msg.text)) {
      tgCall('deleteMessage', { chat_id: chatId, message_id: messageId }).catch(() => {});
    }
    await handleMessage(wa, msg);
    if (msg.kind === 'text' && msg.text === 'start' && !quickKeysShown.has(chatId)) {
      quickKeysShown.add(chatId);
      tgCall('sendMessage', { chat_id: chatId, text: T(wa, 'qk.hint'), reply_markup: tgMainKeyboard(getLang(wa)) }).catch(() => {});
    }
  });
}

/** Persistent bottom keyboard: one tap to the main actions. Labels are mapped to the normal text commands. */
const QUICK_KEYS = { '📱 Airtime': 'airtime', '⚡ Bills': 'bills', '🎁 Gift cards': 'gift cards', '📦 Status': 'status', '⭐ Saved': 'saved', '⏰ Schedules': 'schedules', '📊 Spending': 'spending', '⋯ More': 'more', ...(INTL_VISIBLE ? { '🌍 Abroad': 'abroad' } : {}) };
const DEEP_LINKS = { airtime: 'airtime', bills: 'bills', data: 'data', exams: 'exams', giftcards: 'gift cards', abroad: INTL_ENABLED ? 'abroad' : 'airtime', saved: 'saved', schedules: 'schedules', history: 'history', spending: 'spending', reports: 'reports', more: 'more', status: 'status', again: 'again', offers: 'offers', business: 'business', invite: 'invite', link: 'link' };
const ALL_QUICK_KEYS = { ...QUICK_KEYS, ...i18n.allQuickKeys() }; // every language's keyboard labels
const quickKeysShown = new Set();
const tgMainKeyboard = (lang = 'en') => ({
  keyboard: [[{ text: i18n.tr(lang, 'qk.airtime') }, { text: i18n.tr(lang, 'qk.bills') }], [{ text: i18n.tr(lang, 'qk.gift') }, { text: i18n.tr(lang, 'qk.spend') }], [{ text: i18n.tr(lang, 'qk.sched') }, { text: i18n.tr(lang, 'qk.more') }]],
  resize_keyboard: true, is_persistent: true,
});
let tgRunning = false;
// ---------------------------------------------------------------------------
// Keep-alive. Render's free tier spins a service down after 15 minutes without inbound HTTP traffic, so while this
// process is awake it requests its own public /health (and the Net365 API's /api/health) every 9 minutes.
// Render sets RENDER_EXTERNAL_URL itself; KEEPALIVE_SELF_URL overrides it; KEEPALIVE=false switches it off.
// This cannot WAKE a sleeping service: for that use an outside pinger (see LAUNCH_CHECKLIST Round 32).
// ---------------------------------------------------------------------------
function keepAliveTargets() {
  const SELF = String(env('KEEPALIVE_SELF_URL', env('RENDER_EXTERNAL_URL', ''))).replace(/\/+$/, '');
  const apiPath = '/' + String(env('KEEPALIVE_API_PATH', '/api/health')).replace(/^\/+/, '');
  const extra = String(env('KEEPALIVE_EXTRA_URLS', '')).split(',').map((x) => x.trim()).filter(Boolean);
  return [SELF ? `${SELF}/health` : '', `${NET365_API_URL}${apiPath}`, ...extra].filter((u) => /^https:\/\//.test(u));
}
let keepAliveTimer = null;
function startKeepAlive() {
  if (/^(0|false|no|off)$/i.test(env('KEEPALIVE', 'true'))) return null;
  const urls = keepAliveTargets();
  if (!urls.length) { log('   Keep-alive: nothing to ping (no public https address; fine when running on your own computer)'); return null; }
  const state = new Map();
  const ping = () => urls.forEach((u) => axios.get(u, { timeout: 20000, validateStatus: () => true })
    .then((r) => { const ok = r.status < 500; if (ok && u.startsWith(NET365_API_URL)) noteApiOk(); if (state.get(u) === false && ok) log(`   Keep-alive: ${u} is answering again`); state.set(u, ok); if (!ok && state.get(u + '#warned') !== true) { state.set(u + '#warned', true); log(`⚠️ Keep-alive: ${u} answered ${r.status}`); } })
    .catch((e) => { if (state.get(u) !== false) log(`⚠️ Keep-alive: could not reach ${u} (${e.code || e.message})`); state.set(u, false); }));
  keepAliveTimer = setInterval(ping, 9 * 60 * 1000); keepAliveTimer.unref();
  setTimeout(ping, 30 * 1000).unref();
  log(`   Keep-alive on: pinging ${urls.length} address(es) every 9 min`);
  return urls;
}

async function startTelegram() {
  if (!TELEGRAM_ENABLED || tgRunning) return;
  tgRunning = true;
  try {
    const me = await tgCall('getMe');
    BOT_USERNAME = me.username || '';
    log(`✈️  Telegram bot @${me.username} connected (long polling${TELEGRAM_ALLOWED_IDS.size ? `, allow-list of ${TELEGRAM_ALLOWED_IDS.size}` : ', open to everyone'})`);
    await tgCall('deleteWebhook', { drop_pending_updates: false }).catch(() => {});
    if (MINI_APP_URL) await tgCall('setChatMenuButton', { menu_button: { type: 'web_app', text: 'Open app', web_app: { url: MINI_APP_URL } } }).catch((e) => log('⚠️ could not set the Mini App menu button:', e.message));
    await tgCall('setMyDescription', { description: 'Net365: airtime at home and abroad, electricity and TV bills, gift cards and everyday payments. Fast, secure card payment. No wallet needed. Tap Start.' }).catch(() => {});
    await tgCall('setMyShortDescription', { short_description: 'Airtime, bills and gift cards. At home and abroad.' }).catch(() => {});
    await tgCall('setMyCommands', { commands: [
      { command: 'menu', description: 'Show the menu' },
      { command: 'airtime', description: 'Buy airtime' },
      ...(INTL_VISIBLE ? [{ command: 'abroad', description: 'Send airtime to another country' }] : []),
      { command: 'bills', description: 'Electricity, TV and other bills' },
      { command: 'data', description: 'Data bundles' },
      { command: 'exams', description: 'WAEC, NECO and JAMB' },
      { command: 'giftcards', description: 'Buy gift cards' },
      { command: 'offers', description: 'Offers and deals' },
      { command: 'saved', description: 'Your saved numbers' },
      { command: 'schedules', description: 'Recurring top-ups with a pay link' },
      { command: 'business', description: 'Pay or accept payments by business code' },
      { command: 'card', description: 'Your saved card' },
      { command: 'again', description: 'Top up again' },
      { command: 'status', description: 'Where is my airtime? (add a reference to track)' },
      { command: 'invite', description: 'Invite friends and earn rewards' },
      { command: 'play', description: 'Play a quick quiz' },
      { command: 'history', description: 'Last transactions' },
      { command: 'link', description: 'Link my Net365 account' },
      { command: 'help', description: 'Help and support' },
      { command: 'cancel', description: 'Cancel what I am doing' },
    ] }).catch(() => {});
  } catch (e) {
    log('❌ Telegram could not start:', e.message, '(check TELEGRAM_BOT_TOKEN)');
    tgRunning = false;
    return;
  }
  let offset = 0, failures = 0;
  while (tgRunning) {
    try {
      const updates = await tgCall('getUpdates', { offset, timeout: 25, allowed_updates: ['message', 'callback_query'] }, 40000);
      failures = 0;
      for (const u of updates) { offset = u.update_id + 1; try { tgHandleUpdate(u); } catch (e) { log('❌ telegram update error', e.message); } }
    } catch (e) {
      failures++;
      if (e.status === 401) { log('❌ Telegram rejected the token (401). Stopping Telegram.'); tgRunning = false; return; }
      if (e.status === 409) log('⚠️ Telegram 409: another copy of this bot is polling or a webhook is set. Only run one copy.');
      else log('⚠️ telegram poll error', e.message);
      await new Promise((r) => setTimeout(r, Math.min(30000, 1000 * failures)));
    }
  }
}
const stopTelegram = () => { tgRunning = false; };

if (require.main === module) {
  // One bad message must never take the whole bot down.
  process.on('unhandledRejection', (e) => log('❌ unhandled rejection', e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e));
  process.on('uncaughtException', (e) => log('❌ uncaught exception', e && e.stack ? e.stack.split('\n').slice(0, 3).join(' | ') : e));
  app.listen(PORT, () => {
    loadCountries().catch(() => {}); setInterval(() => loadCountries().catch(() => {}), 6 * 3600 * 1000).unref();
    log(`   Languages ${i18n.enabled().join(',')}  saved in ${LANG_STORE}  (node ${process.version}, pid ${process.pid})`);
    log(`🚀 Net365 chat bot on :${PORT}  (Net365 API ${NET365_API_URL})  WhatsApp=${WHATSAPP_ENABLED ? 'on' : 'off'} Telegram=${TELEGRAM_ENABLED ? 'on' : 'off'}`);
    if (WHATSAPP_ENABLED) log(`   WhatsApp webhook  http://localhost:${PORT}/webhook/whatsapp  (Graph ${GRAPH_VERSION})`);
    log(`   Health   http://localhost:${PORT}/health`);
    log(`   Services  TV=${svcState('TV')} DATA=${svcState('DATA')} EXAMS=${svcState('EDU')} INSURANCE=${svcState('INSURANCE')}  (raw env: SVC_TV=${process.env.SVC_TV || '-'} SVC_DATA=${process.env.SVC_DATA || '-'} SVC_EDU=${process.env.SVC_EDU || '-'})`);
    const rawMini = String(env('MINI_APP_URL', ''));
    if (MINI_APP_URL) log(`   Mini App ON  ${MINI_APP_URL}   (page served by this bot at http://localhost:${PORT}/app)`);
    else if (rawMini) log(`   ⚠️ Mini App OFF: MINI_APP_URL="${rawMini}" must start with https:// (Telegram refuses http and localhost). Use your public address, e.g. https://net365co.com/app`);
    else log('   Mini App off (set MINI_APP_URL=https://<your-domain>/app to turn it on)');
    startTelegram();
    startKeepAlive();
  });
}

module.exports = { app, keepAliveTargets, handleMessage, welcomeText, nlAirtime, classifyNumber, parseAirtimeCommand, getLang, setLang, langs, T, nigerianNational, parseAmount, sessions, WALLET_ENABLED, tgHtml, isTg, startTelegram, stopTelegram, tgSend, buildCompletion, sendCompletion, handleQuiz };
