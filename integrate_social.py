#!/usr/bin/env python3
"""Adds Net365 Social Autopilot. Safe to run twice. Makes .bak copies first.
Usage: python3 integrate_social.py [app.py] [admin.html]
Run integrate_pages.py first. Put net365_social.py, net365_social_app.html and admin_social.js next to app.py.
requirements.txt: Pillow, cryptography, requests"""
import os, re, shutil, sys, py_compile

app = sys.argv[1] if len(sys.argv) > 1 else "app.py"
html = sys.argv[2] if len(sys.argv) > 2 else "admin.html"
TAG = '<script src="/admin_social.js"></script>'

def backup(p):
    if not os.path.exists(p + ".bak"):
        shutil.copy2(p, p + ".bak")

src = open(app, encoding="utf-8").read()
if "init_social" in src:
    print("app.py: already patched")
else:
    lines = src.split("\n")
    marks = [i for i, l in enumerate(lines) if "Bot commands not loaded" in l or "Pages not loaded" in l or "Business cards not loaded" in l]
    if not marks:
        sys.exit("app.py: run integrate_cards.py and integrate_pages.py first.")
    idx = max(marks)
    ind = re.match(r"\s*", lines[idx]).group(0)[:-4]
    ae = "self.app" if any("self.app" in l for l in lines[max(0, idx - 8):idx]) else "app"
    blk = ["", ind + "# --- Net365 Social Autopilot (AI posts, graphics, scheduling, Facebook / Instagram / Telegram) ---", ind + "try:",
           ind + "    from net365_social import init_social",
           ind + f"    init_social({ae}, db, login_required, admin_required)",
           ind + "except Exception as _soc_err:", ind + "    print(f\"Social Autopilot not loaded (everything else is unaffected): {_soc_err}\")"]
    backup(app)
    open(app, "w", encoding="utf-8").write("\n".join(lines[:idx + 1] + blk + lines[idx + 1:]))
    py_compile.compile(app, doraise=True)
    print("app.py: patched and compiles")

h = open(html, encoding="utf-8").read()
if "admin_social.js" in h:
    print("admin.html: already patched")
else:
    m = re.search(r'<script src="/admin_pages\.js[^"]*"></script>', h) or re.search(r'<script src="/admin_cards\.js[^"]*"></script>', h)
    if not m:
        sys.exit("admin.html: admin_pages.js tag not found; run integrate_pages.py first.")
    backup(html)
    open(html, "w", encoding="utf-8").write(h[:m.end()] + "\n    " + TAG + h[m.end():])
    print("admin.html: patched")
print("Done. Restart the app.")
