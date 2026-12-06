"""READ ONLY, sandbox: show what Monnify returns for one biller. Nothing is bought.
Run from the folder with net365_monnify.py:   python monnify_products_check.py
"""
import json
import os
import sys

os.environ["MONNIFY_ENV"] = "sandbox"
os.environ.pop("MONNIFY_BASE_URL", None)
# SANDBOX TEST keys only. Do not commit or share this file. Environment variables override these.
for name, value in [("MONNIFY_API_KEY", "MK_TEST_N3DDTT8L5W"),
                    ("MONNIFY_SECRET_KEY", "642LLTE9WUUCA4KX85RRB2KMH6AXCMGP"),
                    ("MONNIFY_CONTRACT_CODE", "4413502589")]:
    os.environ[name] = (os.getenv(name) or value).strip()
if not os.environ["MONNIFY_API_KEY"].startswith("MK_TEST_"):
    sys.exit("Stopped: test keys only.")

import net365_monnify as m

code = input("Biller code (e.g. AIRTEL): ").strip()
status, data = m._call("GET", m.BILLS + "/biller-products", params={"biller_code": code, "size": 100})
rows = ((data or {}).get("responseBody") or {}).get("content") or []
print(f"\n--- COPY FROM HERE ---\nbiller={code} http={status} message={(data or {}).get('responseMessage')} products={len(rows)}")
for p in rows[:15]:
    print(json.dumps(p))          # raw, exactly as Monnify sent it
