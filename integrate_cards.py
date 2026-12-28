#!/usr/bin/env python3
"""Adds Digital Business Cards to Net365. Safe to run twice. Makes .bak copies first.
Usage: python3 integrate_cards.py [app.py] [admin.html]   (defaults: ./app.py ./admin.html)
Put net365_cards.py, net365_cards_page.html and admin_cards.js next to app.py first, and run: pip install segno"""
import os, re, shutil, sys, py_compile

app = sys.argv[1] if len(sys.argv) > 1 else "app.py"
html = sys.argv[2] if len(sys.argv) > 2 else "admin.html"
TAG = '<script src="/admin_cards.js"></script>'


def backup(p):
    if not os.path.exists(p + ".bak"):
        shutil.copy2(p, p + ".bak")


src = open(app, encoding="utf-8").read()
if "init_cards" in src:
    print("app.py: already patched")
else:
    lines = src.split("\n")
    idx = None
    for key in ("init_simulator(", "init_profit("):
        for i, ln in enumerate(lines):
            if re.match(r"\s*" + re.escape(key), ln):
                idx = i
        if idx is not None:
            break
    if idx is None:
        sys.exit("app.py: could not find init_profit(...) or init_simulator(...). Add the block by hand.")
    t = idx
    while t >= 0 and not re.match(r"\s*try:\s*$", lines[t]):
        t -= 1
    ind = re.match(r"\s*", lines[t]).group(0)
    j = idx + 1
    while j < len(lines) and not lines[j].startswith(ind + "except"):
        j += 1
    j += 1
    while j < len(lines) and (lines[j].strip() == "" or len(re.match(r"\s*", lines[j]).group(0)) > len(ind)):
        j += 1
    app_expr = "self.app" if "self.app" in lines[idx] else "app"
    block = ["", ind + "# --- Net365 Digital Business Cards (card page, QR, swap, mini-CRM) ---", ind + "try:",
             ind + "    from net365_cards import init_cards", "",
             ind + "    def _card_sms(phone, msg):",
             ind + "        r = send_sms_via_provider([phone.lstrip('+')], msg, os.getenv('SMS_SENDER_ID', 'Net365'))",
             ind + "        return bool(r and r.get('sent'))", "",
             ind + f"    init_cards({app_expr}, db, login_required, admin_required, sms_sender=_card_sms)",
             ind + "except Exception as _cards_err:", ind + "    print(f\"Business cards not loaded (everything else is unaffected): {_cards_err}\")"]
    backup(app)
    open(app, "w", encoding="utf-8").write("\n".join(lines[:j] + block + lines[j:]))
    py_compile.compile(app, doraise=True)
    print("app.py: patched and compiles")

h = open(html, encoding="utf-8").read()
if "admin_cards.js" in h:
    print("admin.html: already patched")
else:
    m = re.search(r'<script src="/admin_simulator\.js[^"]*"></script>', h) or re.search(r'<script src="/admin_profit\.js[^"]*"></script>', h)
    if not m:
        sys.exit("admin.html: could not find the admin_simulator.js or admin_profit.js script tag. Add the tag by hand.")
    backup(html)
    open(html, "w", encoding="utf-8").write(h[:m.end()] + "\n    " + TAG + h[m.end():])
    print("admin.html: patched")
print("Done. Restart the app.")
