#!/usr/bin/env python3
"""Net365 Reloadly check + autopatch.   Run from the folder that holds app.py (Railway shell or locally).

  python3 autopatch_autodetect.py                       report only, changes nothing
  python3 autopatch_autodetect.py +15104144713 US       also test live auto-detect for that number
  python3 autopatch_autodetect.py --fix                 also patch app.py (writes app.py.bak, safe to re-run)

It answers: is Reloadly configured, switched ON in Provider Routing, able to log in, is app.py using the
right auto-detect URL, and does auto-detect work for a real number. Never prints secrets."""
import os, sys, re, shutil, sqlite3

APP = "app.py"
NEW_FN = '    def auto_detect_operator(self, phone: str, country_code: str = "NG") -> Dict:\n        """Reloadly operator auto-detect. N365_AUTODETECT_V2\n        Documented endpoint: GET /operators/auto-detect/phone/{phone}/countries/{ISO}.\n        Tries the national number first, then the full international number."""\n        import re\n        digits = re.sub(r"[^0-9]", "", phone or "")\n        cc = (country_code or "NG").upper()\n        dial = {"US": "1", "CA": "1", "GB": "44", "NG": "234", "GH": "233", "KE": "254", "ZA": "27",\n                "IN": "91", "AU": "61", "DE": "49", "FR": "33", "AE": "971", "PH": "63", "MX": "52"}.get(cc)\n        try:\n            import phonenumbers\n            pn = phonenumbers.parse("+" + digits, None)\n            dial = str(pn.country_code)\n        except Exception:\n            pass\n        cands = []\n        if dial and digits.startswith(dial) and len(digits) > len(dial) + 6:\n            cands.append(digits[len(dial):])\n        cands.append(digits)\n        last_err = "no candidates"\n        for cand in dict.fromkeys(cands):\n            try:\n                result = self.api._make_request(\n                    "GET", f"/operators/auto-detect/phone/{cand}/countries/{cc}",\n                    params={"suggestedAmountsMap": "true", "suggestedAmounts": "true"})\n                if result:\n                    return {"success": True, "operator": result}\n            except Exception as e:\n                last_err = str(e)\n                logger.warning(f"Auto-detect {cc} {cand}: {e}")\n        logger.error(f"Auto-detect failed for {phone} ({cc}): {last_err}")\n        return {"success": False, "error": last_err}\n\n'
args = [a for a in sys.argv[1:] if not a.startswith("--")]
FIX = "--fix" in sys.argv
phone = args[0] if args else None
cc = (args[1] if len(args) > 1 else "US").upper()
ok = lambda m: print("  [OK]   " + m)
bad = lambda m: print("  [FAIL] " + m)
warn = lambda m: print("  [WARN] " + m)

print("1. Environment")
cid, sec = os.getenv("RELOADLY_CLIENT_ID", "").strip(), os.getenv("RELOADLY_CLIENT_SECRET", "").strip()
env = os.getenv("RELOADLY_ENVIRONMENT", "sandbox").lower()
(ok if cid else bad)("RELOADLY_CLIENT_ID " + ("set" if cid else "NOT SET"))
(ok if sec else bad)("RELOADLY_CLIENT_SECRET " + ("set" if sec else "NOT SET"))
print("  [INFO] RELOADLY_ENVIRONMENT = %s  (%s)" % (env, "real top-ups, real detection" if env == "live" else "SANDBOX: only Reloadly test numbers are recognised"))
print("  [INFO] NET365_DB_PATH = %s" % os.getenv("NET365_DB_PATH", "(not set)"))

print("2. Provider Routing switch (admin)")
try:
    sys.path.insert(0, os.getcwd())
    import net365_routing as rt
    on = bool(rt.switched_on("reloadly"))
    (ok if on else bad)("Reloadly is switched %s in Provider Routing" % ("ON" if on else "OFF - it is never called"))
    try:
        print("  [INFO] airtime order: %s" % (rt.order("airtime"),))
    except Exception as e:
        warn("could not read airtime order: %s" % e)
except Exception as e:
    warn("net365_routing not importable here (%s); check the admin Provider Routing tab by hand" % e)

print("3. app.py")
if os.path.exists(APP):
    s = open(APP, encoding="utf-8").read()
    patched = "N365_AUTODETECT_V2" in s
    old = '"/operators/auto-detect", params=params' in s
    if patched:
        ok("auto-detect already uses the documented URL (/operators/auto-detect/phone/{phone}/countries/{ISO})")
    elif old:
        bad("auto-detect still uses the OLD URL (/operators/auto-detect?phone=...). Run with --fix")
    else:
        warn("auto_detect_operator not found in the expected form; send me the function")
    if FIX and not patched and old:
        a = s.index('    def auto_detect_operator(self, phone: str, country_code: str = "NG") -> Dict:')
        b = s.index("    # In-memory cache for _sandbox_operator_fallback", a)
        shutil.copy(APP, APP + ".bak")
        open(APP, "w", encoding="utf-8").write(s[:a] + NEW_FN + s[b:])
        ok("PATCHED app.py (backup: app.py.bak). Redeploy.")
else:
    warn("app.py not in this folder; run the script beside it")

print("4. Reloadly login and operator detection")
if not (cid and sec):
    bad("skipped: no credentials")
else:
    try:
        import requests
        base = "https://topups-sandbox.reloadly.com" if env != "live" else "https://topups.reloadly.com"
        r = requests.post("https://auth.reloadly.com/oauth/token", json={
            "client_id": cid, "client_secret": sec, "grant_type": "client_credentials", "audience": base}, timeout=20)
        if r.status_code != 200:
            bad("login refused (HTTP %s). Keys wrong, or keys do not match the %s environment" % (r.status_code, env))
        else:
            ok("login works against " + base)
            H = {"Authorization": "Bearer " + r.json()["access_token"], "Accept": "application/com.reloadly.topups-v1+json"}
            ops = requests.get(base + "/operators/countries/" + cc, headers=H, timeout=20)
            print("  [%s] operators for %s: HTTP %s" % ("OK" if ops.status_code == 200 else "FAIL", cc, ops.status_code))
            if phone:
                digits = re.sub(r"[^0-9]", "", phone)
                for cand in dict.fromkeys([digits[1:] if cc in ("US", "CA") and digits.startswith("1") else digits, digits]):
                    d = requests.get("%s/operators/auto-detect/phone/%s/countries/%s" % (base, cand, cc), headers=H, timeout=20)
                    if d.status_code == 200:
                        ok("auto-detect %s -> %s" % (cand, d.json().get("name")))
                        break
                    bad("auto-detect %s -> HTTP %s %s" % (cand, d.status_code, d.text[:160]))
                else:
                    if env != "live":
                        warn("in SANDBOX this is expected for real numbers; the app falls back to a test operator")
    except Exception as e:
        bad("could not reach Reloadly from here: %s" % e)

print("Done." if not FIX else "Done. Redeploy to apply the patch.")

