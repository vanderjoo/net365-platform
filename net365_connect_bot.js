'use strict';
/**
 * Net365 Connect for Telegram and WhatsApp.
 * This file only carries messages: the conversation itself runs in the Python app (net365_connect_chat.py).
 * If Connect is switched off there, nothing here shows and the bot behaves exactly as before.
 */
const TAG = '🤝 Net365 Connect';
const START = /^(start\s+connect|(net365\s+)?connect|my matches|pause connect)$/i;
// Typing one of these while inside Connect leaves it; the bot then handles the word as it always has.
const LEAVE = /^(airtime|buy airtime|recharge|data|bills?|profile|my profile|account|dealer|balance|wallet|fund|history|again|help|link|unlink|freeze|unfreeze|status|invite|offers|more|start|hi|hello|stop|stop updates|unsubscribe|language|lang)$/i;
const HOME = /^(menu|cancel|exit)$/i;

module.exports = ({ bot, sendText, sendButtons, sendMenu, getSession, isTg, graph, log }) => {
  const lastSeen = new Map();          // WhatsApp only allows free-form messages for 24 hours after the person writes
  let flag = { on: false, at: 0 };

  async function enabled() {
    if (Date.now() - flag.at > 5 * 60 * 1000) {
      const r = await bot('/api/connect/bot', { probe: true });
      flag = { on: r.status === 200 && !!r.data.enabled, at: r.status === 503 ? 0 : Date.now() };
    }
    return flag.on;
  }

  async function show(wa, d) {
    const buttons = d.buttons || [];
    // Telegram takes any number of buttons; WhatsApp takes three, so longer lists are answered by number.
    if (!buttons.length || (!isTg(wa) && buttons.length > 3)) return sendText(wa, d.reply);
    if (!isTg(wa) && d.reply.length > 1000) { await sendText(wa, d.reply); return sendButtons(wa, 'Choose:', buttons); }
    return sendButtons(wa, d.reply, buttons);
  }

  /** True when the message belonged to Connect and has been answered. */
  async function handle(wa, msg) {
    lastSeen.set(wa, Date.now());
    if (lastSeen.size > 50000) lastSeen.delete(lastSeen.keys().next().value);
    const s = getSession(wa);
    // Change this session object in place: the bot is already holding it while it handles the message.
    const leave = () => { s.state = 'IDLE'; s.data = {}; };
    const inside = s.state === 'CONNECT';
    const id = msg.kind === 'reply' ? String(msg.id || '') : '';
    const text = msg.kind === 'text' ? String(msg.text || '').trim() : '';
    const ours = id === 'CONNECT' || id.startsWith('NC:');
    const asked = START.test(text) && (inside || s.state === 'IDLE');
    const contact = inside && msg.kind === 'contact' && msg.own ? String(msg.phone || '') : '';
    if (!ours && !asked && !inside) return false;
    if (!ours && !asked && !contact) {
      if (msg.kind !== 'text') { leave(); return false; }           // a tap on another menu: not ours
      if (HOME.test(text)) { leave(); await sendMenu(wa, 'What would you like to do?'); return true; }
      if (LEAVE.test(text)) { leave(); return false; }
    }
    const payload = { wa, text, id, ...(contact ? { contact } : {}) };
    let r = await bot('/api/connect/bot', payload);
    if (r.status === 200 && r.data.need_guest) {
      const g = await bot('/api/whatsapp/guest/start', { wa });
      if (g.status === 200 && g.data.success) r = await bot('/api/connect/bot', payload);
    }
    if (r.status === 404 || r.status === 405) { leave(); flag = { on: false, at: Date.now() }; return false; }   // Connect is switched off
    if (r.status !== 200 || !r.data.success || !r.data.reply) {
      log('⚠️ connect failed', r.status);
      await sendText(wa, '⚠️ Net365 Connect is not available right now. Please try again shortly.');
      return true;
    }
    leave();
    if (!r.data.done) s.state = 'CONNECT';
    await show(wa, r.data);
    return true;
  }

  /**
   * A Connect alert for a WhatsApp chat that has been quiet for over 24 hours (or that we have not heard from since
   * the bot started) needs a Meta-approved template. Returns true if the template was sent in place of the message.
   */
  async function notify(n) {
    const wa = String(n.wa || '');
    const name = String(process.env.WHATSAPP_CONNECT_TEMPLATE || '').trim();
    if (n.tag !== TAG || isTg(wa) || !name) return false;
    if (Date.now() - (lastSeen.get(wa) || 0) < 23.5 * 3600 * 1000) return false;
    try {
      await graph({ to: wa, type: 'template', template: { name, language: { code: String(process.env.WHATSAPP_CONNECT_TEMPLATE_LANG || 'en_US').trim() } } });
      return true;
    } catch (e) {
      log('⚠️ connect template failed', e.response?.data?.error?.message || e.message);
      return false;
    }
  }

  return { enabled, handle, notify };
};
