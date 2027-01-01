"""Run in the same folder as app.py:  python check_reloadly.py
Shows why Reloadly refuses the login. Never prints your ID or secret, so the output is safe to share."""
import os
import requests
from dotenv import dotenv_values

file = dotenv_values(".env")
for name in ("RELOADLY_CLIENT_ID", "RELOADLY_CLIENT_SECRET", "RELOADLY_ENVIRONMENT"):
    windows, in_file = os.environ.get(name), file.get(name)
    if windows is not None and windows != in_file:
        print(f"! {name} is also set in Windows with a DIFFERENT value. The app uses the Windows one, not .env")
    value = windows if windows is not None else in_file or ""
    print(f"{name}: {len(value)} characters" + ("" if "SECRET" in name or "ID" in name else f" = {value}")
          + ("  <- has spaces or quotes around it" if value != value.strip().strip("\"'") else ""))

cid = (os.environ.get("RELOADLY_CLIENT_ID") or file.get("RELOADLY_CLIENT_ID") or "").strip()
secret = (os.environ.get("RELOADLY_CLIENT_SECRET") or file.get("RELOADLY_CLIENT_SECRET") or "").strip()
for mode, audience in (("sandbox", "https://topups-sandbox.reloadly.com"), ("live", "https://topups.reloadly.com")):
    r = requests.post("https://auth.reloadly.com/oauth/token", timeout=30, json={
        "client_id": cid, "client_secret": secret, "grant_type": "client_credentials", "audience": audience})
    if r.status_code == 200:
        print(f"{mode}: LOGIN OK. Set RELOADLY_ENVIRONMENT={mode}")
    else:
        try:
            why = r.json().get("message") or r.json().get("errorCode") or r.json().get("error_description")
        except ValueError:
            why = r.text[:150]
        print(f"{mode}: refused ({r.status_code}) {why}")
