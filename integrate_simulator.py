#!/usr/bin/env python3
"""Adds the Simulator to Net365. Safe to run twice. Makes .bak copies first.
Usage:  python3 integrate_simulator.py  [path/to/app.py]  [path/to/admin.html]
Defaults to app.py and admin.html in the current folder.
Copy net365_simulator.py and admin_simulator.js next to app.py first."""
import os, re, shutil, sys, py_compile

app = sys.argv[1] if len(sys.argv) > 1 else "app.py"
html = sys.argv[2] if len(sys.argv) > 2 else "admin.html"
_unused = '''
# --- Net365 Simulator (forecast, live pulse, plan vs actual) ---
try:
    from net365_simulator import init_simulator
    init_simulator(app, db, admin_required)
except Exception as _sim_err:
    print(f"Simulator not loaded: {_sim_err}")
'''
TAG = '<script src="/admin_simulator.js"></script>'

def backup(p):
    b = p + ".bak"
    if not os.path.exists(b):
        shutil.copy2(p, b)

src = open(app, encoding="utf-8").read()
if "init_simulator" in src:
    print("app.py: already patched")
else:
    lines = src.split("\n")
    idx = None
    for i, ln in enumerate(lines):
        if re.match(r"\s*init_profit\(", ln):
            idx = i
    if idx is None:
        sys.exit("app.py: could not find the init_profit(...) call. Add the block by hand (see README).")
    call = lines[idx].strip()                       # e.g. init_profit(self.app, db, admin_required)
    args = call[len("init_profit("):].rstrip(")")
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
    block = ["", ind + "# --- Net365 Simulator (forecast, live pulse, plan vs actual) ---", ind + "try:",
             ind + "    from net365_simulator import init_simulator", ind + "    init_simulator(" + args + ")",
             ind + "except Exception as _sim_err:", ind + "    print(f\"Simulator not loaded (everything else is unaffected): {_sim_err}\")"]
    backup(app)
    open(app, "w", encoding="utf-8").write("\n".join(lines[:j] + block + lines[j:]))
    py_compile.compile(app, doraise=True)
    print("app.py: patched and compiles")

h = open(html, encoding="utf-8").read()
if "admin_simulator.js" in h:
    print("admin.html: already patched")
else:
    m = re.search(r'<script src="/admin_profit\.js[^"]*"></script>', h)
    if not m:
        sys.exit("admin.html: could not find the admin_profit.js script tag. Add the tag by hand.")
    backup(html)
    open(html, "w", encoding="utf-8").write(h[:m.end()] + "\n    " + TAG + h[m.end():])
    print("admin.html: patched")
print("Done. Restart the app.")
