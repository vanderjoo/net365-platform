"""READ ONLY: is the sweeper change in place, and which orders would it pick up?
Run from the Net365co folder:   python check_sweeper.py
"""
import os
import re
import sqlite3

code = open("app.py", encoding="utf-8", errors="replace").read()
start = code.find("def _start_pending_sweeper")
body = code[start:start + 7000] if start >= 0 else ""
print("sweeper change in app.py:", "gateway = conn.execute(" in body)
print("new orders added to the work list:", bool(re.search(r"rows = list\(rows\) \+ \[r for r in gateway", body)))
print("sweeper is started:", "self._start_pending_sweeper()" in code)

setting = "(not set, so ON)"
if os.path.exists(".env"):
    for line in open(".env", encoding="utf-8-sig"):
        if line.strip().startswith("PENDING_SWEEPER_ENABLED"):
            setting = line.strip().partition("=")[2]
print("PENDING_SWEEPER_ENABLED:", setting)

db = sqlite3.connect("file:reloadly.db?mode=ro", uri=True)
print("database time now (UTC):", db.execute("SELECT datetime('now')").fetchone()[0])
print("\nLast 5 Monnify orders:")
for row in db.execute("SELECT reference, tx_type, status, created_at FROM transactions "
                      "WHERE provider = 'monnify' ORDER BY id DESC LIMIT 5"):
    print(" ", row)
count = db.execute("SELECT COUNT(*) FROM transactions WHERE status = 'pending' AND provider = 'monnify' "
                   "AND created_at >= datetime('now','-24 hours') "
                   "AND created_at <= datetime('now','-40 seconds')").fetchone()[0]
print("\nPending orders the sweeper should check right now:", count)
