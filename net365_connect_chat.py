"""Net365 Connect inside Telegram and WhatsApp.

The chat bot forwards what the person types to POST /api/connect/bot and shows the reply.
The rules (consent, matching, two-sided yes) are the same functions the website uses, in net365_connect.py.

No account or password is needed: the chat is the person's identity, the same "guest" identity the bot already
uses for airtime. If they link a Net365 account later, their Connect profile moves to it.
"""
import json
import logging
import re

from flask import jsonify, request

log = logging.getLogger("net365.connect.chat")
NC = None   # the net365_connect module
W = None    # the net365_whatsapp module

HOME_WORDS = re.compile(r"^(start\s+connect|(net365\s+)?connect|my matches|back|0)$", re.I)
SKIP = re.compile(r"^(skip|none|no|-)$", re.I)
KIND_NAMES = {"individual": "Individual", "sme": "Small business", "corporate": "Company"}


def out(reply, buttons=None, done=False, **extra):
    return dict(reply=reply, buttons=buttons or [], done=done, **extra)


def numbered(labels):
    return "\n".join(f"{i}. {t}" for i, t in enumerate(labels, 1))


def choice_buttons(labels):
    return [{"id": f"NC:n:{i}", "title": t[:20]} for i, t in enumerate(labels, 1)]


def pick(text, n):
    return int(text) - 1 if re.fullmatch(r"\d{1,2}", text) and 1 <= int(text) <= n else None


def find_state(text):
    t = re.sub(r"\s+state$", "", text.strip().lower())
    if len(t) < 2:
        return None
    for s, v in NC.STATES.items():
        if t == s.lower() or (v[2] and t in v[2].split("|")):
            return s
    starts = [s for s in NC.STATES if s.lower().startswith(t)]
    return starts[0] if len(t) >= 3 and len(starts) == 1 else None


def own_phone(wa):
    """A WhatsApp chat number is a phone number; a Telegram chat id is not."""
    return "0" + wa[3:] if not wa.startswith("999") and wa.startswith("234") and len(wa) == 13 else ""


class Chat:
    def __init__(self, wa, link):
        self.wa = wa
        self.channel = "telegram" if wa.startswith("999") else "whatsapp"
        self.uid = link["user_id"] if link else None
        row = NC.one("SELECT * FROM nc_chat WHERE wa=?", (wa,))
        if not row:
            NC.write("INSERT OR IGNORE INTO nc_chat (wa,user_id,updated) VALUES (?,?,?)", (wa, self.uid, NC.now()))
            row = {"step": "", "data": "{}", "user_id": self.uid}
        self.first_visit = row["user_id"] != self.uid or row["step"] == ""
        self.step, self.data = row["step"], json.loads(row["data"] or "{}")
        if row["user_id"] != self.uid:     # a different account on this chat: forget the half-finished answers
            self.step, self.data = "", {}

    def save(self):
        NC.write("UPDATE nc_chat SET user_id=?, step=?, data=?, updated=? WHERE wa=?",
                 (self.uid, self.step, json.dumps(self.data), NC.now(), self.wa))

    def go(self, step, **data):
        self.step = step
        self.data.update(data)

    def me(self):
        return NC.one("SELECT * FROM nc_member WHERE user_id=?", (self.uid,)) if self.uid else None

    # ------------------------------------------------ screens

    def home(self, note=""):
        self.step, self.data = "", {}
        m = self.me()
        top = note + "\n\n" if note else ""
        if not m:
            return out(top + "🤝 *Net365 Connect*\nWe introduce people who sell something to people who need it. Free.\n\n"
                       "If you join:\n• others see your trade, town, state and description\n"
                       "• your name and phone are shown *only when you both say yes*\n• you can pause at any time\n\n"
                       "Reply *1* to join, or *menu* to leave.", [{"id": "NC:n:1", "title": "Join"}])
        if m["suspended"]:
            return out(top + "Your Connect profile is suspended. Contact Net365 support.", done=True)
        if not m["active"]:
            self.step = "paused"
            return out(top + "Your matches are paused.\nReply *1* to switch them back on, or *menu* to leave.",
                       [{"id": "NC:n:1", "title": "Switch on"}])
        waiting = len(self.pending())
        labels = ["I sell something", "I need something", f"My matches ({waiting})", "My list", "Pause matches"]
        self.step = "home"
        return out(top + f"🤝 *Net365 Connect* — {m['name']}\n\n{numbered(labels)}\n\nReply with a number, or *menu* to leave.",
                   choice_buttons(labels))

    def pending(self):
        return NC.query("SELECT * FROM nc_intro WHERE status='proposed' AND ((seller=? AND seller_answer IS NULL) OR (buyer=? AND buyer_answer IS NULL)) "
                        "ORDER BY score DESC, id", (self.uid, self.uid))

    def matches(self, note="", skip=0):
        top = note + "\n\n" if note else ""
        todo = [n for n in self.pending() if n["id"] != skip]
        if todo:
            v = NC.intro_view(todo[0], self.uid)
            t = v["them"]
            lines = [f"*Match* ({len(todo)} to answer)",
                     f"{KIND_NAMES[t['kind']]} in {t['town'] + ', ' if t['town'] else ''}{t['state']}" + (" · ✅ verified by Net365" if t["verified"] else ""),
                     f"{'Needs' if v['you_are'] == 'seller' else 'Sells'}: *{v['trade']}*" + (f" — {v['they_say']}" if v["they_say"] else "")]
            if v["qty"]:
                lines.append(f"Quantity: {v['qty']}")
            if v["price"]:
                lines.append(f"{'Budget' if v['you_are'] == 'seller' else 'Price'}: ₦{v['price']:,.0f}")
            lines.append("Why: " + "; ".join(v["reasons"]))
            lines.append("\nInterested? Reply *yes* or *no*. (*report* to report it, *back* for the Connect menu.)")
            self.go("match", intro=v["id"])
            return out(top + "\n".join(lines), [{"id": f"NC:yes:{v['id']}", "title": "Yes"}, {"id": f"NC:no:{v['id']}", "title": "No"},
                                                {"id": f"NC:report:{v['id']}", "title": "Report"}])
        done = NC.query("SELECT * FROM nc_intro WHERE status='connected' AND (seller=? OR buyer=?) ORDER BY connected_at DESC LIMIT 5", (self.uid, self.uid))
        lines = []
        for n in done:
            v = NC.intro_view(n, self.uid)
            t = v["them"]
            if t.get("name"):
                lines.append(f"• *{t['name']}* — {v['trade']}\n  📞 {t['phone']}" + (" (number checked)" if t.get("phone_checked") else "")
                             + (f"\n  ✉️ {t['email']}" if t.get("email") else ""))
        waiting = NC.one("SELECT COUNT(*) n FROM nc_intro WHERE status='proposed' AND ((seller=? AND seller_answer='yes') OR (buyer=? AND buyer_answer='yes'))",
                         (self.uid, self.uid))["n"]
        parts = [note] if note else []
        parts.append("*Connected*\n" + "\n".join(lines) + "\n\nAgree price and delivery directly. Do not pay a stranger before you see the goods."
                     if lines else "No contacts yet.")
        if waiting:
            parts.append(f"{waiting} waiting for the other side to answer.")
        return self.home("\n\n".join(parts))

    def sectors(self, side):
        names = [r["sector"] for r in NC.query("SELECT DISTINCT sector FROM nc_trade WHERE active=1 ORDER BY sector")]
        self.go("sector", side=side, sectors=names)
        word = "sell" if side == "sell" else "need"
        return out(f"What do you *{word}*?\n\n{numbered(names)}\n\nReply with a number, or type it (for example *fabric*).", choice_buttons(names))

    def trades(self, rows, title):
        rows = rows[:12]
        self.go("trade", trades=[r["id"] for r in rows])
        return out(f"{title}\n\n{numbered([r['name'] for r in rows])}\n\nReply with a number.", choice_buttons([r["name"] for r in rows]))

    def my_list(self, note=""):
        items = NC.items_of(self.uid)
        if not items:
            return self.home(note or "Your list is empty.")
        self.go("list", items=[i["id"] for i in items])
        lines = numbered([f"{'Selling' if i['side'] == 'sell' else 'Need'}: {i['trade']}" for i in items])
        return out((note + "\n\n" if note else "") + f"*My list*\n{lines}\n\nType *remove 1* to delete an item, or *back*.")

    def save_item(self):
        d = self.data
        got = NC.store_item(self.uid, d["item"])
        if got["new_matches"]:
            return self.matches(f"✅ Saved. {got['new_matches']} new match(es).")
        return self.home("✅ Saved. No match yet. I will message you here when there is one.")

    # ------------------------------------------------ one message in, one reply out

    def handle(self, text, button):
        m_btn = re.fullmatch(r"NC:(yes|no|report):(\d{1,12})", button)
        if button.startswith("NC:n:"):
            text = button[5:]
        low = text.lower()

        if self.uid and self.me() and self.first_visit:
            self.add_channel()
        if button == "NC:open":
            return self.matches() if self.me() else self.home()
        if button in ("CONNECT", "NC:menu") or HOME_WORDS.match(low):
            return self.home()
        if low == "pause connect" and self.me():
            NC.store_profile(self.uid, {"active": False})
            return self.home()
        if m_btn:
            act, nid = m_btn.group(1), int(m_btn.group(2))
            if act == "report":
                NC.my_intro(self.uid, nid)
                self.go("report", intro=nid)
                return out("What was wrong? Describe it in a sentence, or type *back*.")
            return self.answer(nid, act)

        step = self.step
        if not self.me() and step not in ("kind", "name", "state", "town", "phone"):
            if low not in ("1", "join"):
                return self.home()
            if not self.uid:
                return out("", need_guest=True)   # the bot creates the chat identity, then sends this again
            self.go("kind")
            labels = list(KIND_NAMES.values())
            return out(f"Who are you?\n\n{numbered(labels)}", choice_buttons(labels))
        if step == "kind":
            i = pick(text, 3)
            if i is None:
                return out(f"Reply 1, 2 or 3.\n\n{numbered(list(KIND_NAMES.values()))}", choice_buttons(list(KIND_NAMES.values())))
            self.go("name", kind=NC.KINDS[i])
            return out("Your name or business name?")
        if step == "name":
            name = NC.clean(text, 80)
            if len(name) < 2:
                return out("Please type your name or business name.")
            self.go("state", name=name)
            return out("Which *state* are you in? (for example *Lagos*, *Abia*, *Abuja*)")
        if step == "state":
            state = find_state(text)
            if not state:
                return out("I did not recognise that state. Type it again, for example *Anambra* or *Rivers*.")
            self.go("town", state=state)
            return out(f"{state}. Which *town or area*? (or *skip*)")
        if step == "town":
            self.go("phone", town="" if SKIP.match(low) else NC.clean(text, 60))
            mine = own_phone(self.wa)
            if mine:
                return out(f"Which number should matches call?\nReply *1* to use {mine}, or type another.", [{"id": "NC:n:1", "title": "Use this number"}])
            return out("Which *phone number* should your matches call? (for example 08012345678)")
        if step == "phone":
            phone = own_phone(self.wa) if text == "1" and own_phone(self.wa) else re.sub(r"[^\d+]", "", text)
            d = self.data
            NC.store_profile(self.uid, {"consent": True, "kind": d["kind"], "name": d["name"], "state": d["state"], "town": d["town"],
                                        "phone": phone, "channels": [self.channel]})
            return self.home("✅ You have joined. Now add what you sell or what you need.")
        if step == "paused":
            if text != "1":
                return self.home()
            NC.write("UPDATE nc_member SET active=1 WHERE user_id=?", (self.uid,))
            return self.home("✅ Matches are on again.")

        NC.member_of(self.uid)   # stops a suspended profile here
        if step == "home":
            i = pick(text, 5)
            if i == 0:
                return self.sectors("sell")
            if i == 1:
                return self.sectors("need")
            if i == 2:
                return self.matches()
            if i == 3:
                return self.my_list()
            if i == 4:
                NC.store_profile(self.uid, {"active": False})
            return self.home()
        if step == "sector":
            names = self.data["sectors"]
            i = pick(text, len(names))
            if i is not None:
                return self.trades(NC.query("SELECT id,name FROM nc_trade WHERE active=1 AND sector=? ORDER BY name", (names[i],)), names[i])
            words = [w for w in re.findall(r"[a-z]{3,}", low)]
            every = NC.query("SELECT id,name FROM nc_trade WHERE active=1 ORDER BY name")
            found = [r for r in every if any(w.rstrip("s") in r["name"].lower() for w in words)]
            if found:
                return self.trades(found, "Which one?")
            return out("I did not find that. Reply with a number from the list, or try another word. Type *back* for the Connect menu.")
        if step == "trade":
            ids = self.data["trades"]
            i = pick(text, len(ids))
            if i is None:
                return out("Reply with a number from the list, or *back*.")
            self.go("note", item={"side": self.data["side"], "trade_id": ids[i]})
            return out("Describe it in one sentence, or *skip*.\n_Other members see this, so leave out phone numbers._")
        if step == "note":
            self.data["item"]["note"] = "" if SKIP.match(low) else text
            if self.data["side"] == "need":
                self.go("qty")
                return out("How many do you need? Type a number, or *skip*.")
            self.go("nation")
            return out("Can you supply *other states* too?\n1. Yes\n2. No", [{"id": "NC:n:1", "title": "Yes"}, {"id": "NC:n:2", "title": "No"}])
        if step == "nation":
            if low not in ("1", "2", "yes", "no"):
                return out("Reply *1* for yes or *2* for no.")
            self.data["item"]["nationwide"] = low in ("1", "yes")
            self.go("price")
            return out("Your usual price in naira? Type a number, or *skip*.")
        if step in ("qty", "price"):
            if not SKIP.match(low):
                value = re.sub(r"[₦,\s]|naira", "", low)
                if not re.fullmatch(r"\d{1,9}", value) or not int(value):
                    return out("Type a number only, or *skip*.")
                self.data["item"][step] = int(value)
            if step == "qty":
                self.go("price")
                return out("Your budget in naira (per unit)? Type a number, or *skip*.")
            return self.save_item()
        if step == "match":
            nid = self.data.get("intro")
            if low in ("yes", "no"):
                return self.answer(nid, low)
            if low == "report":
                self.go("report")
                return out("What was wrong? Describe it in a sentence, or type *back*.")
            return self.matches()
        if step == "report":
            NC.report_intro(self.uid, self.data["intro"], text)
            return self.matches("Thank you. Net365 will look at your report.", skip=self.data["intro"])
        if step == "list":
            found = re.fullmatch(r"(?:remove|delete)\s+(\d{1,2})", low)
            if found and pick(found.group(1), len(self.data["items"])) is not None:
                NC.remove_item(self.uid, self.data["items"][int(found.group(1)) - 1])
                return self.my_list("Removed.")
            return self.my_list()
        return self.home()

    def answer(self, nid, act):
        got = NC.answer_intro(self.uid, nid, {"answer": act})["intro"]
        if got["status"] == "connected":
            return self.matches("🎉 You both said yes.")
        return self.matches("✅ Noted. If they also say yes, you will both get the contacts." if act == "yes" else "Skipped.")

    def add_channel(self):
        """Someone who joined on the website and now opens Connect here also gets alerts here."""
        m = self.me()
        chans = json.loads(m["channels"])
        if self.channel not in chans:
            NC.write("UPDATE nc_member SET channels=? WHERE user_id=?", (json.dumps(chans + [self.channel]), self.uid))


def init_chat(app, core):
    global NC, W
    NC = core
    import net365_whatsapp as whatsapp
    W = whatsapp

    def connect_bot():
        d = request.get_json(silent=True) or {}
        if d.get("probe"):
            return jsonify({"success": True, "enabled": True})
        wa = re.sub(r"\D", "", str(d.get("wa") or ""))
        if not 8 <= len(wa) <= 15:
            return jsonify({"success": False, "error": "bad_number"}), 400
        link = W._get_link(wa)
        if link:
            if link.get("frozen"):
                return jsonify({"success": True, **out("🧊 This chat is frozen. Unfreeze it before using Connect.", done=True)})
            u = NC.one("SELECT account_status FROM users WHERE id=?", (link["user_id"],))
            if not u or (u["account_status"] or "active") in ("blocked", "deleted", "suspended"):
                return jsonify({"success": True, **out("Connect is not available for this account.", done=True)})
        NC.adopt_chats()
        chat = Chat(wa, link)
        button = str(d.get("id") or "")[:40]
        text = str(d.get("contact") or d.get("text") or "").strip()[:500]
        try:
            reply = chat.handle(text, button)
        except ValueError as e:
            reply = out(f"⚠️ {e}\nType *back* for the Connect menu.")
        except Exception:
            log.exception("Connect chat")
            reply = out("⚠️ Something went wrong. Type *connect* to start again.", done=True)
        chat.save()
        return jsonify({"success": True, **reply})

    app.add_url_rule("/api/connect/bot", "connect_bot_chat", W.bot_required(connect_bot), methods=["POST"])
