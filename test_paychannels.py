import os, sqlite3, tempfile, json, time, sys
from unittest import mock
from flask import Flask, request
import net365_paychannels as pc

tmp = tempfile.mkdtemp(); DB = os.path.join(tmp, "t.db")
class FakeDB:
    def get_db_connection(self):
        c = sqlite3.connect(DB, timeout=10); return c
    def get_transaction(self, ref):
        c = self.get_db_connection(); c.row_factory = sqlite3.Row
        r = c.execute("SELECT * FROM transactions WHERE reference=?", (ref,)).fetchone(); c.close()
        return dict(r) if r else None
db = FakeDB()
c = db.get_db_connection(); c.execute("CREATE TABLE transactions(reference TEXT, status TEXT)"); c.commit(); c.close()
app = Flask(__name__)
adm = lambda f: f
pc.init_paychannels(app, db, adm, adm)
cl = app.test_client()
ok = lambda cond, msg: (print(("PASS " if cond else "FAIL ") + msg), cond)[1]
res = []

class R:
    def __init__(s, code, j): s.status_code = code; s._j = j; s.content = b"x"
    def json(s): return s._j

# 1. everything off by default
d = cl.get("/api/pay/options").get_json()
res.append(ok(d["success"] and d["enabled"] is False and d["methods"] == [], "options empty while master switch off"))
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank_transfer"}):
    res.append(ok(pc.requested_channel() is None, "requested_channel ignored while off"))
    p = {"email": "a@b.c"}
    res.append(ok(pc.apply(p, None, "sk", "a@b.c", 10000, "REF1", "/cb", "https://x") is None and "channels" not in p, "apply is a no-op while off"))

# 2. enable master + transfer + ussd (no 'card')
r = cl.post("/api/admin/paychannels", json={"settings": {"enabled": "1", "m_bank_transfer": "1", "m_ussd": "1", "m_google_pay": "1"}})
res.append(ok(r.get_json()["success"], "admin save"))
d = cl.get("/api/pay/options").get_json()
keys = [m["key"] for m in d["methods"]]
res.append(ok(d["enabled"] and keys == ["bank_transfer", "ussd", "google_pay", "card"], "options list enabled methods in order: %s" % keys))
r = cl.post("/api/admin/paychannels", json={"settings": {"pay_base_url": "http://evil"}})
res.append(ok(r.status_code == 400, "pay_base_url must be https"))
r = cl.post("/api/admin/paychannels", json={"settings": {"transfer_minutes": "5"}}); 
res.append(ok(pc.settings(True)["transfer_minutes"] == "15", "transfer minutes clamped to 15"))

# 3. unknown / disabled channels ignored
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank"}):
    res.append(ok(pc.requested_channel() is None, "disabled method ignored"))
with app.test_request_context("/x", method="POST", json={"pay_channel": "drop table"}):
    res.append(ok(pc.requested_channel() is None, "garbage ignored"))
with app.test_request_context("/x", method="POST", headers={"X-Pay-Channel": "ussd"}, json={}):
    res.append(ok(pc.requested_channel() == "ussd", "header accepted"))
    p = {"email": "a@b.c"}
    out = pc.apply(p, None, "sk", "a@b.c", 10000, "REF2", "/cb", "https://x")
    res.append(ok(out is None and p["channels"] == ["ussd"], "ussd restricts hosted channels"))
with app.test_request_context("/x", method="POST", json={"pay_channel": "google_pay"}):
    p = {}
    pc.apply(p, None, "sk", "a@b.c", 10000, "REF3", "/cb", "https://x")
    res.append(ok(p["channels"] == ["card"], "google_pay opens the card page"))
with app.test_request_context("/x", method="POST", json={"pay_channel": "all"}):
    p = {}; pc.apply(p, None, "sk", "a@b.c", 10000, "REF4", "/cb", "https://x")
    res.append(ok("channels" not in p, "'all' leaves Paystack unrestricted"))

# 4. inline bank transfer (mock Paystack)
good = R(200, {"status": True, "message": "Charge attempted", "data": {"reference": "REF5", "status": "pending_bank_transfer", "display_text": "Make a transfer",
        "account_name": "NET365 PAY", "account_number": "0123456789", "bank": {"name": "Wema Bank"}, "account_expires_at": "2099-01-01T00:00:00.000Z"}})
captured = {}
def fake_post(url, headers=None, json=None, timeout=0):
    captured["url"] = url; captured["body"] = json; return good
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank_transfer"}):
    with mock.patch.object(pc.requests, "post", fake_post):
        p = {"email": "a@b.c"}
        url = pc.apply(p, None, "sk", "a@b.c", 102000, "REF5", "/payment/callback?x=1", "https://app.example")
res.append(ok(url == "https://app.example/pay/transfer/REF5", "inline transfer returns a Net365 page URL: %s" % url))
res.append(ok(captured["url"].endswith("/charge") and captured["body"]["amount"] == "102000" and captured["body"]["reference"] == "REF5" and "account_expires_at" in captured["body"]["bank_transfer"], "charge request is correct"))
res.append(ok("channels" not in p, "no hosted restriction when inline worked"))
pg = cl.get("/pay/transfer/REF5")
res.append(ok(pg.status_code == 200 and b"0123456789" in pg.data and b"Wema Bank" in pg.data and "1,020.00".encode() in pg.data, "transfer page shows bank, account, amount"))
res.append(ok(b"</script><script>" not in pg.data, "page data escaped"))

# 5. status: pending -> paid via Paystack verify
def fake_get(url, headers=None, timeout=0):
    return R(200, {"status": True, "data": {"status": state["s"]}})
state = {"s": "pending"}
os.environ["PAYSTACK_SECRET_KEY"] = "sk_test"
with mock.patch.object(pc.requests, "get", fake_get):
    j = cl.get("/api/pay/transfer/REF5").get_json()
    res.append(ok(j["success"] and not j["paid"] and not j["expired"] and j["seconds_left"] > 100000, "status pending"))
    state["s"] = "success"; pc._verify_cache.clear()
    j = cl.get("/api/pay/transfer/REF5").get_json()
    res.append(ok(j["paid"] is True, "status paid when Paystack verify says success"))
res.append(ok(cl.get("/api/pay/transfer/NOPE").status_code == 404, "unknown reference 404"))
res.append(ok(cl.get("/pay/transfer/NOPE").status_code == 404, "unknown page 404"))

# 6. paid locally (webhook already finalised it)
c = db.get_db_connection(); c.execute("INSERT INTO transactions VALUES('REF6','fulfilled')"); c.commit(); c.close()
good2 = R(200, {"status": True, "data": {"account_number": "999", "account_name": "N", "bank": {"name": "B"}}})
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank_transfer"}):
    with mock.patch.object(pc.requests, "post", lambda *a, **k: good2):
        pc.apply({}, None, "sk", "e@x.y", 5000, "REF6", "/cb", "https://app.example")
j = cl.get("/api/pay/transfer/REF6").get_json()
res.append(ok(j["paid"] is True, "paid detected from local fulfilled status"))

# 7. fail-soft: Paystack refuses the transfer -> hosted page restricted to bank_transfer
bad = R(400, {"status": False, "message": "Transfer channel not enabled"})
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank_transfer"}):
    with mock.patch.object(pc.requests, "post", lambda *a, **k: bad):
        p = {}; url = pc.apply(p, None, "sk", "a@b.c", 5000, "REF7", "/cb", "https://app.example")
res.append(ok(url is None and p["channels"] == ["bank_transfer"], "falls back to Paystack's own page when the inline call fails"))
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank_transfer"}):
    with mock.patch.object(pc.requests, "post", side_effect=Exception("boom")):
        p = {}; url = pc.apply(p, None, "sk", "a@b.c", 5000, "REF8", "/cb", "https://app.example")
res.append(ok(url is None and p["channels"] == ["bank_transfer"], "network error also falls back"))
# split payments must never bypass the subaccount
with app.test_request_context("/x", method="POST", json={"pay_channel": "bank_transfer"}):
    with mock.patch.object(pc.requests, "post", side_effect=AssertionError("must not charge inline for split payments")):
        p = {"subaccount": "ACCT_x", "transaction_charge": 100}; url = pc.apply(p, None, "sk", "a@b.c", 5000, "REF9", "/cb", "https://app.example")
res.append(ok(url is None and p["channels"] == ["bank_transfer"], "business payments with a subaccount stay on Paystack's page"))
with app.test_request_context("/x", method="POST", json={"pay_channel": "ussd"}):
    p = {"channels": ["card"]}; pc.apply(p, None, "sk", "a@b.c", 5000, "REF10", "/cb", "https://app.example")
res.append(ok(p["channels"] == ["card"], "an existing channels restriction is never overridden"))

# 8. admin overview, test endpoint, scripts
a = cl.get("/api/admin/paychannels").get_json()
res.append(ok(a["success"] and a["errors"] and a["transfers"]["created"] >= 2, "admin overview shows usage and recent problems"))
with mock.patch.object(pc.requests, "post", lambda *x, **k: bad):
    t = cl.post("/api/admin/paychannels/test", json={"channel": "bank_transfer"}).get_json()
res.append(ok(t["success"] is False and "not enabled" in t["error"], "admin test surfaces Paystack's message"))
init_ok = R(200, {"status": True, "data": {"authorization_url": "https://checkout.paystack.com/abc"}})
with mock.patch.object(pc.requests, "post", lambda *x, **k: init_ok):
    t = cl.post("/api/admin/paychannels/test", json={"channel": "ussd"}).get_json()
res.append(ok(t["success"] and t["url"].startswith("https://checkout.paystack.com"), "admin test for a hosted method"))
res.append(ok(cl.get("/net365-paychannel.js").status_code == 200 and cl.get("/admin_paychannels.js").status_code == 200, "scripts served"))

# 9. master switch off again -> back to old behaviour even if method boxes ticked
cl.post("/api/admin/paychannels", json={"settings": {"enabled": "0"}})
with app.test_request_context("/x", method="POST", json={"pay_channel": "ussd"}):
    p = {}; out = pc.apply(p, None, "sk", "a@b.c", 5000, "REF11", "/cb", "https://app.example")
res.append(ok(out is None and "channels" not in p, "switching the master switch off restores normal checkout"))
print("\n%d/%d passed" % (sum(res), len(res))); sys.exit(0 if all(res) else 1)
