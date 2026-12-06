"""READ ONLY: show which supplier handled an order. Run from the Net365co folder:
    python check_order.py MNF_20261203034210_7E01BB18
"""
import sqlite3
import sys

if len(sys.argv) != 2:
    sys.exit("Usage: python check_order.py YOUR_REFERENCE")

db = sqlite3.connect("file:reloadly.db?mode=ro", uri=True)
db.row_factory = sqlite3.Row
rows = db.execute("SELECT provider, service, status, code, message, token, request_id, provider_ref, created_at "
                  "FROM provider_attempts WHERE reference = ? ORDER BY id", (sys.argv[1],)).fetchall()
if not rows:
    print("No supplier-router record: Monnify, VTpass and the other router suppliers did not handle this order.")
for row in rows:
    print(dict(row))
