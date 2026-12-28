"""Net365 bot commands for Cards + Pages (WhatsApp and Telegram).

The bots stay dumb: they POST what the customer typed to ONE endpoint and send back the reply text.

    POST /api/bot/cmd      header X-Bot-Secret (same guard as the other bot endpoints)
    body {"text": "my card", "user_id": 12}      (or "phone": "+2348012345678" when the bot only knows the number)
         optional "channel": "whatsapp" | "telegram"
    -> {"ok": true, "reply": "text to send", "image": "https://.../qr.png" | null, "handled": true}
    handled=false means "not one of my commands": let the normal bot menu answer.

Commands (case-insensitive, extra words ignored):
  bizcard                   your business card link + QR          contacts          your 5 latest contacts
  events | pages            live pages near you          join <slug> [qty] RSVP (tickets)
  my ticket                 your latest ticket + QR      pledge <slug> <amount>   fundraiser pledge
  shop <slug> <item#> [qty] flash sale order             promo <slug>      your promoter link
  rank <slug>               your promoter rank
Organizers:
  my pages                  sign-ups and totals          checkin <code>    admit a ticket
  paid <code>               mark a payment received      stock <slug>      items left
"""
import re
from datetime import datetime, timezone

from flask import jsonify, request


def init_botcmds(app, db, bot_required, base_url_fn):
    def conn():
        return db.get_db_connection()

    def norm_phone(p):
        d = re.sub(r"\D", "", p or "")
        if d.startswith("234") and len(d) == 13:
            return "+" + d
        if d.startswith("0") and len(d) == 11:
            return "+234" + d[1:]
        if len(d) == 10:
            return "+234" + d
        return ""

    def resolve_user(c, b):
        wa = re.sub(r"\D", "", str(b.get("wa") or ""))
        if wa:
            try:
                l = c.execute("SELECT user_id FROM whatsapp_links WHERE wa_number=? AND active=1 AND COALESCE(is_guest,0)=0", (wa,)).fetchone()
                if l:
                    r = c.execute("SELECT id, full_name, phone, referral_code FROM users WHERE id=?", (l[0],)).fetchone()
                    if r:
                        return r
            except Exception:
                pass
        uid = b.get("user_id")
        if uid:
            r = c.execute("SELECT id, full_name, phone, referral_code FROM users WHERE id=?", (int(uid),)).fetchone()
            if r:
                return r
        ph = norm_phone(b.get("phone"))
        if ph:
            for cand in (ph, ph[1:], "0" + ph[4:]):
                r = c.execute("SELECT id, full_name, phone, referral_code FROM users WHERE phone=?", (cand,)).fetchone()
                if r:
                    return r
        return None

    def money(x):
        return "₦{:,.0f}".format(float(x or 0))

    def page_of(c, slug):
        return c.execute("SELECT * FROM pg_pages WHERE slug=? AND status='live' AND admin_hold=0", (slug.lower(),)).fetchone()

    def internal_join(slug, payload):
        r = app.test_client().post(f"/api/pages/public/{slug}/join", json=payload, headers={"X-Forwarded-For": "10.0.0.1"})
        return r.status_code, (r.get_json(silent=True) or {})

    @app.route("/api/bot/cmd", methods=["POST"], endpoint="bot_cmd_pages_cards")
    @bot_required
    def bot_cmd():
        b = request.get_json(silent=True) or {}
        text = re.sub(r"\s+", " ", str(b.get("text") or "").strip())[:200]
        low = text.lower()
        words = low.split(" ")
        cmd = words[0] if words else ""
        base = base_url_fn().rstrip("/")
        out = lambda reply, image=None: jsonify({"ok": True, "handled": True, "reply": reply, "image": image})
        nohandle = lambda: jsonify({"ok": True, "handled": False, "reply": "", "image": None})
        c = conn()
        try:
            if low in ("bizcard", "biz card", "my biz card", "business card", "my business card"):
                u = resolve_user(c, b)
                if not u:
                    return out("Link your Net365 account first, then say *my card*.")
                card = c.execute("SELECT slug, display_name FROM biz_cards WHERE user_id=? AND status='active'", (u["id"],)).fetchone()
                if not card:
                    return out(f"You have no card yet. Make one in a minute: {base}/cards")
                return out(f"Your card, {card['display_name']}:\n{base}/c/{card['slug']}\nShow the QR to swap details.", f"{base}/c/{card['slug']}/qr.png")
            if low in ("contacts", "my contacts", "bizcontacts"):
                u = resolve_user(c, b)
                if not u:
                    return out("Link your Net365 account first.")
                rows = c.execute("SELECT c.name, c.phone FROM card_contacts c JOIN biz_cards k ON k.id=c.card_id WHERE k.user_id=? ORDER BY c.id DESC LIMIT 5", (u["id"],)).fetchall()
                if not rows:
                    return out(f"No contacts yet. Share your card to collect some: {base}/cards")
                return out("Your latest contacts:\n" + "\n".join(f"• {r['name']} {r['phone'] or ''}".strip() for r in rows) + f"\nAll of them: {base}/cards#contacts")

            if cmd in ("events", "pages") and len(words) == 1:
                rows = c.execute("SELECT slug, title, kind, city, starts_at FROM pg_pages WHERE status='live' AND admin_hold=0 ORDER BY id DESC LIMIT 6").fetchall()
                if not rows:
                    return out("Nothing live right now.")
                ic = {"event": "🎟", "fundraiser": "💚", "sale": "⚡"}
                return out("Live now:\n" + "\n".join(f"{ic.get(r['kind'], '•')} {r['title']}" + (f" ({r['city']})" if r["city"] else "") + f"\n   {base}/p/{r['slug']}" for r in rows) + "\n\nTo join an event say: *join <name-of-link>*")

            if cmd == "join" and len(words) >= 2:
                u = resolve_user(c, b)
                p = page_of(c, words[1])
                if not p or p["kind"] != "event":
                    return nohandle()
                if not u:
                    return out("Link your Net365 account first so I can put your name and number on the ticket.")
                qty = int(words[2]) if len(words) > 2 and words[2].isdigit() else 1
                st, j = internal_join(p["slug"], {"name": u["full_name"] or "Guest", "phone": u["phone"], "qty": qty, "consent": True})
                if j.get("success"):
                    code = j.get("code")
                    return out(f"You are in for *{p['title']}* 🎉\nTicket code: *{code}*\n{base}{j.get('ticket') or '/p/' + p['slug'] + '/t/' + code}", f"{base}/p/{p['slug']}/t/{code}/qr.png")
                return out(j.get("error") or "Could not register you right now.")

            if low in ("eticket", "my eticket", "event ticket", "my event ticket"):
                u = resolve_user(c, b)
                if not u:
                    return out("Link your Net365 account first.")
                ph = norm_phone(u["phone"])
                r = c.execute("SELECT e.code, p.slug, p.title FROM pg_entries e JOIN pg_pages p ON p.id=e.page_id WHERE e.phone IN (?,?) AND e.kind IN ('rsvp','waitlist') AND e.status IN ('pending','confirmed','checked_in') ORDER BY e.id DESC LIMIT 1", (ph, (u["phone"] or ""))).fetchone()
                if not r:
                    return out("You have no ticket yet. Say *events* to see what is on.")
                return out(f"Your ticket for *{r['title']}*: *{r['code']}*\n{base}/p/{r['slug']}/t/{r['code']}", f"{base}/p/{r['slug']}/t/{r['code']}/qr.png")

            if cmd == "pledge" and len(words) >= 3:
                u = resolve_user(c, b)
                p = page_of(c, words[1])
                amt = re.sub(r"[^\d.]", "", words[2])
                if not p or p["kind"] != "fundraiser":
                    return nohandle()
                if not amt:
                    return out("Say it like this: *pledge <name-of-link> 5000*")
                if not u:
                    return out("Link your Net365 account first.")
                st, j = internal_join(p["slug"], {"name": u["full_name"] or "Friend", "phone": u["phone"], "amount": float(amt), "consent": True})
                if j.get("success"):
                    return out(f"Thank you! Pledge of {money(amt)} to *{p['title']}* recorded.\nPay to: {p['bank_name']} {p['bank_account']} ({p['bank_holder']})\nUse reference: *{j.get('code')}*\nThe organizer confirms when it arrives.")
                return out(j.get("error") or "Could not record that.")

            if cmd == "shop" and len(words) >= 2:
                u = resolve_user(c, b)
                p = page_of(c, words[1])
                if not p or p["kind"] != "sale":
                    return nohandle()
                if False:
                    return out("Say it like this: *shop <name-of-link> 1 2* (item number, quantity)")
                items = c.execute("SELECT id, name, price, stock, sold FROM pg_items WHERE page_id=? ORDER BY position, id", (p["id"],)).fetchall()
                if len(words) == 2 or not words[2].isdigit() or not (1 <= int(words[2]) <= len(items)):
                    return out("Pick an item number:\n" + "\n".join(f"{i + 1}. {it['name']} {money(it['price'])}" for i, it in enumerate(items)))
                if not u:
                    return out("Link your Net365 account first.")
                it = items[int(words[2]) - 1]
                qty = int(words[3]) if len(words) > 3 and words[3].isdigit() else 1
                st, j = internal_join(p["slug"], {"name": u["full_name"] or "Customer", "phone": u["phone"], "items": [{"id": it["id"], "qty": qty}], "consent": True})
                if j.get("success"):
                    return out(f"Order placed: {qty} × {it['name']} = {money(it['price'] * qty)}\nPay to: {p['bank_name']} {p['bank_account']} ({p['bank_holder']})\nReference: *{j.get('code')}*")
                return out(j.get("error") or "Could not place that order.")

            if cmd in ("promo", "rank") and len(words) >= 2:
                u = resolve_user(c, b)
                p = page_of(c, words[1])
                if not p:
                    return nohandle()
                if not u:
                    return out("Link your Net365 account first.")
                ph = norm_phone(u["phone"])
                mine = c.execute("SELECT code FROM pg_entries WHERE page_id=? AND phone IN (?,?) AND status<>'cancelled' ORDER BY id LIMIT 1", (p["id"], ph, u["phone"] or "")).fetchone()
                if not mine:
                    return out("Register for it first, then you get your own promoter link.")
                n = c.execute("SELECT COUNT(*) FROM pg_entries WHERE page_id=? AND ref=? AND status<>'cancelled'", (p["id"], mine["code"])).fetchone()[0]
                if cmd == "promo":
                    return out(f"Your link:\n{base}/p/{p['slug']}?r={mine['code']}\nPeople who join through it: {n}")
                better = c.execute("SELECT COUNT(*) FROM (SELECT ref, COUNT(*) n FROM pg_entries WHERE page_id=? AND ref IS NOT NULL AND ref<>'' AND status<>'cancelled' GROUP BY ref) WHERE n>?", (p["id"], n)).fetchone()[0]
                return out(f"You brought in {n}. Your rank: #{better + 1}.")

            # ---- organizer commands ----
            if low in ("my pages", "mypages") or cmd in ("checkin", "paid", "stock"):
                u = resolve_user(c, b)
                if not u:
                    return out("Link your Net365 account first.")
                if low in ("my pages", "mypages"):
                    rows = c.execute("""SELECT p.slug, p.title, p.kind, p.status,
                        (SELECT COUNT(*) FROM pg_entries e WHERE e.page_id=p.id AND e.status IN ('confirmed','checked_in')) ok,
                        (SELECT COUNT(*) FROM pg_entries e WHERE e.page_id=p.id AND e.status='pending') wait,
                        (SELECT COALESCE(SUM(amount),0) FROM pg_entries e WHERE e.page_id=p.id AND e.status IN ('confirmed','checked_in')) amt
                        FROM pg_pages p WHERE p.user_id=? ORDER BY p.id DESC LIMIT 5""", (u["id"],)).fetchall()
                    if not rows:
                        return out(f"You have no pages yet. Create one: {base}/pages")
                    return out("Your pages:\n" + "\n".join(f"• {r['title']} [{r['status']}] confirmed {r['ok']}, waiting {r['wait']}" + (f", {money(r['amt'])}" if r["amt"] else "") for r in rows) + f"\nManage: {base}/pages")
                if len(words) < 2:
                    return out("Say it like this: *checkin ABCD1234*, *paid ABCD1234* or *stock <name-of-link>*")
                if cmd == "stock":
                    p = c.execute("SELECT * FROM pg_pages WHERE slug=? AND user_id=?", (words[1], u["id"])).fetchone()
                    if not p:
                        return nohandle()
                    its = c.execute("SELECT name, stock, sold FROM pg_items WHERE page_id=? ORDER BY position, id", (p["id"],)).fetchall()
                    return out("Stock left:\n" + "\n".join(f"• {i['name']}: {max(0, (i['stock'] or 0) - (i['sold'] or 0)) if i['stock'] else 'unlimited'}" for i in its))
                code = words[1].upper()
                e = c.execute("SELECT e.*, p.title FROM pg_entries e JOIN pg_pages p ON p.id=e.page_id WHERE e.code=? AND p.user_id=?", (code, u["id"])).fetchone()
                if not e:
                    return out("No entry with that code on your pages.") if cmd == "checkin" else nohandle()
                now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
                if cmd == "paid":
                    if e["status"] in ("confirmed", "checked_in"):
                        return out(f"{e['name']} is already confirmed.")
                    c.execute("UPDATE pg_entries SET status='confirmed' WHERE id=?", (e["id"],))
                    return out(f"Confirmed: {e['name']} ({money(e['amount'])}) for {e['title']}.")
                if e["status"] == "checked_in":
                    return out(f"⚠️ Already used: {e['name']} checked in at {e['checked_in_at']}.")
                if e["status"] == "cancelled":
                    return out("This ticket was cancelled.")
                c.execute("UPDATE pg_entries SET status='checked_in', checked_in_at=? WHERE id=?", (now, e["id"]))
                return out(f"✅ Welcome {e['name']} ({e['qty']} guest{'s' if (e['qty'] or 1) > 1 else ''}) to {e['title']}.")

            return jsonify({"ok": True, "handled": False, "reply": "", "image": None})
        finally:
            c.close()
