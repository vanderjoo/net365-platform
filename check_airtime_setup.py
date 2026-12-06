"""Why does airtime skip Monnify? Buys nothing; works on a temporary COPY of reloadly.db. Prints no keys.
Run from the Net365co folder:   python check_airtime_setup.py YOUR_REFERENCE
"""
import os
import shutil
import sqlite3
import sys
import tempfile

if os.path.exists(".env"):
    for line in open(".env", encoding="utf-8-sig"):
        key, sep, value = line.strip().partition("=")
        if sep and not key.startswith("#"):
            os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))

copy = os.path.join(tempfile.mkdtemp(), "copy.db")
shutil.copy("reloadly.db", copy)


class DB:
    def get_db_connection(self):
        conn = sqlite3.connect(copy)
        conn.row_factory = sqlite3.Row
        return conn


import net365_providers as np
import net365_routing as rt
np._d["db"] = DB()
rt._db = DB()


def show(label, fn):
    try:
        print(f"{label}: {fn()}")
    except Exception as e:
        print(f"{label}: ERROR {type(e).__name__}: {e}")


for name in ("PROVIDER_ROUTER_ENABLED", "MONNIFY_BILLS_ENABLED", "MONNIFY_ENV", "MONNIFY_TEST_PHONE"):
    print(f"{name}={os.getenv(name, '(not set)')}")
show("local_number accepts 080123456789", lambda: repr(np.local_number("080123456789")))
show("local_number accepts 23480123456789", lambda: repr(np.local_number("23480123456789")))
show("admin supplier for airtime", lambda: np.supplier_for("airtime"))
show("supplier used", lambda: np.active_supplier("airtime"))
show("order (reloadly or vtpass-slot first)", lambda: rt.order("airtime"))
show("router candidates", lambda: np.router_candidates("airtime"))
show("ranked", lambda: [(r["provider"], r["eligible"], r.get("reason") or r.get("why") or "") for r in np.rank("airtime", "airtel", "")])
if len(sys.argv) > 1:
    show("attempts for this order", lambda: [dict(r) for r in DB().get_db_connection().execute(
        "SELECT provider, status, code, message FROM provider_attempts WHERE reference=?", (sys.argv[1],))])
