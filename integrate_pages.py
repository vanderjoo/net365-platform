#!/usr/bin/env python3
"""Adds Net365 Pages (events, fundraisers, flash sales). Safe to run twice. Makes .bak copies first.
Usage: python3 integrate_pages.py [app.py] [admin.html]
Run integrate_cards.py first (Pages reuses its SMS helper). Put net365_pages*.py/.html and admin_pages.js next to app.py. pip install segno"""
import os, re, shutil, sys, py_compile

app = sys.argv[1] if len(sys.argv) > 1 else "app.py"
html = sys.argv[2] if len(sys.argv) > 2 else "admin.html"
TAG = '<script src="/admin_pages.js"></script>'

def backup(p):
    if not os.path.exists(p + ".bak"):
        shutil.copy2(p, p + ".bak")

src = open(app, encoding="utf-8").read()
if "init_pages" in src and "init_botcmds" not in src:
    # add only the bot-commands block after the Pages block
    lines = src.split("\n")
    idx = max(i for i, l in enumerate(lines) if "Pages not loaded" in l)
    ind = re.match(r"\s*", lines[idx]).group(0)[:-4]
    blk = ["", ind + "# --- Net365 bot commands for Cards + Pages (WhatsApp / Telegram call POST /api/bot/cmd) ---", ind + "try:",
           ind + "    from net365_botcmds import init_botcmds",
           ind + "    from net365_whatsapp import bot_required as _bc_bot_required",
           ind + "    from net365_pages import _base as _pg_base",
           ind + "    init_botcmds(self.app, db, _bc_bot_required, _pg_base)",
           ind + "except Exception as _bc_err:", ind + "    print(f\"Bot commands not loaded (everything else is unaffected): {_bc_err}\")"]
    backup(app)
    open(app, "w", encoding="utf-8").write("\n".join(lines[:idx + 1] + blk + lines[idx + 1:]))
    py_compile.compile(app, doraise=True)
    print("app.py: bot commands added and compiles")
elif "init_pages" in src:
    print("app.py: already patched")
else:
    if "init_cards(" not in src:
        sys.exit("app.py: run integrate_cards.py first.")
    lines = src.split("\n")
    idx = max(i for i, l in enumerate(lines) if re.match(r"\s*init_cards\(", l))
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
    ae = "self.app" if "self.app" in lines[idx] else "app"
    block = ["", ind + "# --- Net365 Pages (events, fundraisers, flash sales) ---", ind + "try:",
             ind + "    from net365_pages import init_pages",
             ind + f"    init_pages({ae}, db, login_required, admin_required, sms_sender=_card_sms, viewer=lambda: (get_authenticated_user() or {{}}).get('id'))",
             ind + "except Exception as _pg_err:", ind + "    print(f\"Pages not loaded (everything else is unaffected): {_pg_err}\")",
             "", ind + "# --- Net365 bot commands for Cards + Pages (WhatsApp / Telegram call POST /api/bot/cmd) ---", ind + "try:",
             ind + "    from net365_botcmds import init_botcmds",
             ind + "    from net365_whatsapp import bot_required as _bc_bot_required",
             ind + "    from net365_pages import _base as _pg_base",
             ind + "    init_botcmds(" + ae + ", db, _bc_bot_required, _pg_base)",
             ind + "except Exception as _bc_err:", ind + "    print(f\"Bot commands not loaded (everything else is unaffected): {_bc_err}\")"]
    backup(app)
    open(app, "w", encoding="utf-8").write("\n".join(lines[:j] + block + lines[j:]))
    py_compile.compile(app, doraise=True)
    print("app.py: patched and compiles")

h = open(html, encoding="utf-8").read()
if "admin_pages.js" in h:
    print("admin.html: already patched")
else:
    m = re.search(r'<script src="/admin_cards\.js[^"]*"></script>', h)
    if not m:
        sys.exit("admin.html: admin_cards.js tag not found; run integrate_cards.py first.")
    backup(html)
    open(html, "w", encoding="utf-8").write(h[:m.end()] + "\n    " + TAG + h[m.end():])
    print("admin.html: patched")
print("Done. Restart the app.")
