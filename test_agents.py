import os, sqlite3, tempfile, json, hashlib
from unittest import mock
from flask import Flask, g, request
import net365_agents as ag

tmp = tempfile.mkdtemp(); DBF = os.path.join(tmp, "t.db")
notes, credits = [], []
class FakeDB:
    fail_credit = False
    def get_db_connection(self): return sqlite3.connect(DBF, timeout=10)
    def ensure_wallet(self, uid, cur): pass
    def credit_wallet(self, **kw):
        if self.fail_credit: return {"success": False}
        credits.append(kw); return {"success": True}
db = FakeDB()
c0 = sqlite3.connect(DBF)
c0.executescript("""CREATE TABLE users(id INTEGER PRIMARY KEY, email TEXT, full_name TEXT, phone TEXT);
CREATE TABLE transactions(reference TEXT PRIMARY KEY, user_id TEXT, tx_type TEXT, amount REAL, currency TEXT, status TEXT, payload TEXT, created_at TEXT);""")
for i, n in [(7, "Chinedu Okeke"), (20, "Ada Obi"), (21, "Bayo Lawal"), (22, "Emeka Nwosu"), (25, "Tolu Ade"), (30, "Zainab Musa")]:
    c0.execute("INSERT INTO users VALUES(?,?,?,?)", (i, f"u{i}@x.com", n, "0803000%04d" % i))
c0.execute("UPDATE users SET phone='+234 803 123 4567' WHERE id=22")
c0.commit()
def tx(ref, uid, typ, amt, status="fulfilled", payload=None, when=None, cur="NGN"):
    c = sqlite3.connect(DBF)
    c.execute("INSERT INTO transactions VALUES(?,?,?,?,?,?,?,?)", (ref, str(uid), typ, amt, cur, status, json.dumps(payload or {"service_amount": amt}), when or ag._now()))
    c.commit(); c.close()
def q(sql, *a):
    c = sqlite3.connect(DBF); r = c.execute(sql, a).fetchall(); c.close(); return r

app = Flask(__name__)
def login_required(f):
    def w(*a, **k):
        uid = request.headers.get("X-Test-User")
        if not uid: return {"success": False, "error": "Authentication required"}, 401
        g.current_user_id = int(uid); return f(*a, **k)
    w.__name__ = f.__name__; return w
admin_required = lambda f: f
os.environ["WHATSAPP_BOT_SECRET"] = "s3cret"
api = ag.init_agents(app, db, admin_required, login_required, encrypt=lambda s: "ENC:" + s[::-1], decrypt=lambda s: s[4:][::-1],
                     notify=lambda u, t, m: notes.append((u, t)))
cl = app.test_client(); H = lambda u: {"X-Test-User": str(u)}
res = []
ok = lambda c, m: (print(("PASS " if c else "FAIL ") + m), res.append(bool(c)))[0]

# 1 off by default
ok(cl.get("/api/agents/config").get_json()["enabled"] is False, "off by default")
ok(cl.post("/api/agents/apply", headers=H(7), json={"display_name": "Chinedu Digital"}).status_code == 403, "apply closed while off")
ok(cl.post("/api/agents/attach", headers=H(20), json={"code": "AGXXXXXX"}).get_json()["result"] == "closed", "attach is a no-op while off")
ok(cl.get("/agents/chinedu-digital").status_code == 404 and cl.get("/api/agents/leaderboard").get_json()["items"] == [], "pages empty while off")
ok(cl.get("/api/agents/bot/registry", headers={"X-Bot-Secret": "s3cret"}).get_json()["bots"] == [], "bot registry empty while off")
ok(cl.get("/api/agents/bot/registry").status_code == 403 and cl.get("/api/agents/bot/registry", headers={"X-Bot-Secret": "no"}).status_code == 403, "bot registry needs the bot secret")
cl.post("/api/admin/agents/settings", json={"settings": {"enabled": "1", "hold_hours": "24", "own_bots": "1", "wa_number": "+234 800 000 1111"}})
ok(cl.get("/api/agents/config").get_json()["enabled"] is True, "admin can switch on")

# 2 apply / approve
ok(cl.post("/api/agents/apply", json={}).status_code == 401, "apply needs login")
good = {"display_name": "Chinedu Digital", "phone": "08031234567", "city": "Aba", "accept_terms": True}
ok(not cl.post("/api/agents/apply", headers=H(7), json={**good, "accept_terms": False}).get_json()["success"], "terms required")
ok(not cl.post("/api/agents/apply", headers=H(7), json={**good, "phone": "123"}).get_json()["success"], "phone required")
r = cl.post("/api/agents/apply", headers=H(7), json=good).get_json()
ok(r["success"] and r["agent"]["status"] == "pending" and r["agent"]["agent_id"] == "AG-000001", "application saved: %s" % r["agent"]["agent_id"])
code = r["agent"]["code"]; slug = r["agent"]["slug"]
ok(code.startswith("AG") and len(code) == 8 and slug == "chinedu-digital", "code and slug issued: %s %s" % (code, slug))
ok(cl.post("/api/agents/attach", headers=H(20), json={"code": code}).get_json()["result"] == "invalid", "pending agent's code does not work")
ok(cl.get("/agents/" + slug).status_code == 404, "pending page not public")
cl.post("/api/admin/agents/7/action", json={"action": "approve"})
ok(notes and notes[-1][0] == "7", "agent notified")
me = cl.get("/api/agents/me", headers=H(7)).get_json()
ok(me["is_agent"] and me["agent"]["status"] == "approved" and me["agent"]["share_pct"] == 30 and me["agent"]["links"]["telegram"].endswith("start=agent_" + code), "approved, 30%% share, telegram link: %s" % me["agent"]["links"]["telegram"])
ok(me["agent"]["links"]["whatsapp"] == "https://wa.me/2348000001111?text=agent%20" + code, "whatsapp link")

# 3 attribution
tx("OLD1", 21, "airtime", 500, when="2020-01-01 00:00:00")
A = lambda u, c=code: cl.post("/api/agents/attach", headers=H(u), json={"code": c, "source": "web"}).get_json()["result"]
ok(cl.post("/api/agents/attach", json={"code": code}).status_code == 401, "attach needs login")
ok(A(20) == "ok", "new customer attached")
ok(A(20) == "already" and A(20, "AGOTHER1") in ("already", "invalid"), "first attachment wins")
ok(A(7) == "own", "agent cannot be own customer")
ok(A(21) == "not_new", "existing customer cannot be claimed")
ok(A(22) == "own", "same phone as the agent is treated as self")
ok(A(30, "AGNOPE99") == "invalid", "unknown code")
ok(A(30, "x") == "invalid", "junk code")
ok(q("SELECT agent_id FROM ag_customers WHERE customer_id='20'") == [("7",)], "attribution stored")

# 4 commission maths
split = api["split"]
a7 = sqlite3.connect(DBF); a7.row_factory = sqlite3.Row; row7 = a7.execute("SELECT * FROM agents WHERE user_id='7'").fetchone()
s = split(row7, "data", 5000, 5000)
ok(s["margin"] == 150 and s["distributable"] == 45 and s["amount"] == 13.5, "data 5000: margin 150, after fee/reserve 45, agent 30%% = 13.5 (%s)" % s)
s = split(row7, "airtime", 1000, 1000)
ok(s["distributable"] == 0 and s["amount"] == 0, "thin airtime margin: nothing distributable, nothing paid")
cl.post("/api/admin/agents/settings", json={"settings": {"pay_fee_pct": "1.0", "pay_fee_flat": "10", "msg_cost": "3"}})
s = split(row7, "data", 5000, 5000)
ok(s["distributable"] == 150 - 50 - 10 - 25 - 3 and s["amount"] == round(62 * .3, 2), "fee/flat/message cost are all deducted: %s" % s)
cl.post("/api/admin/agents/settings", json={"settings": {"pay_fee_pct": "1.6", "pay_fee_flat": "0", "msg_cost": "0"}})

# 5 sweep
tx("D1", 20, "data", 5000, payload={"service_amount": 5000, "network": "mtn", "plan": "data 5gb"})
tx("E1", 20, "electricity", 10000, payload={"service_amount": 10000, "biller_name": "Ikeja Electric"})
tx("W1", 20, "wallet_funding", 20000); tx("CF1", 20, "crowdfund", 3000); tx("P1", 20, "data", 2000, status="pending")
tx("F1", 20, "data", 2000, status="failed"); tx("B4", 20, "data", 2000, when="2020-01-01 00:00:00")
tx("OWN1", 7, "data", 5000); tx("USD1", 20, "data", 50, cur="USD")
tx("UNATT", 21, "data", 5000)
r1 = api["accrue"]()
led = q("SELECT reference, category, base_amount, margin, distributable, share_pct, amount, status FROM ag_ledger WHERE kind='commission' ORDER BY reference")
refs = [x[0] for x in led]
ok(refs == ["D1", "E1"], "only delivered NGN orders of attached customers earn: %s" % refs)
d1 = [x for x in led if x[0] == "D1"][0]; e1 = [x for x in led if x[0] == "E1"][0]
ok(d1[1] == "data" and d1[6] == 13.5, "D1 data commission 13.5")
ok(e1[1] == "electricity" and e1[3] == 70 and e1[4] == max(0, 70 - 160 - 50) and e1[6] == 0, "electricity margin too thin after fees -> 0 (kept as an order row)")
r2 = api["accrue"]()
ok(r2["created"] == 0 and len(q("SELECT * FROM ag_ledger WHERE kind='commission'")) == 2, "sweep is idempotent")
b = api["balances"]("7")
ok(b["pending"] == 13.5 and b["available"] == 0 and b["lifetime_earned"] == 13.5, "inside hold window: pending, not available: %s" % b)
st = cl.post("/api/agents/use-commission", headers=H(7), json={"all": True}).get_json()
ok(not st["success"], "cannot spend pending commission: %s" % st.get("error"))
# customer becomes an agent later: no more commission on their purchases
ok(A(25) == "ok", "customer 25 attached")
cl.post("/api/agents/apply", headers=H(25), json={**good, "display_name": "Tolu Shop", "phone": "08039990000"})
tx("LATE2", 25, "data", 9000)
api["accrue"]()
ok(q("SELECT COUNT(*) FROM ag_ledger WHERE customer_id='25'")[0][0] == 0, "an attributed customer who becomes an agent stops earning anyone commission")
# refund
c = sqlite3.connect(DBF); c.execute("UPDATE transactions SET status='refunded' WHERE reference='D1'"); c.commit(); c.close()
r3 = api["accrue"]()
ok(r3["reversed"] == 1 and api["balances"]("7")["lifetime_earned"] == 0, "refunded order reverses commission")
# make D1 good again and release hold for spend tests
c = sqlite3.connect(DBF); c.execute("UPDATE ag_ledger SET status='ok', available_at='2020-01-01 00:00:00' WHERE reference='D1' AND kind='commission'"); c.execute("UPDATE transactions SET status='fulfilled' WHERE reference='D1'"); c.commit(); c.close()
# 6 spend only
cl.post("/api/admin/agents/7/adjust", json={"amount": 500, "note": "launch bonus"})
ok(api["balances"]("7")["available"] == 513.5, "admin adjustment recorded with a reason: %s" % api["balances"]("7"))
ok(not cl.post("/api/admin/agents/7/adjust", json={"amount": 5}).get_json()["success"], "adjustment needs a reason")
ok(not cl.post("/api/agents/use-commission", headers=H(7), json={"amount": 50}).get_json()["success"], "below the minimum is refused")
db.fail_credit = True
r = cl.post("/api/agents/use-commission", headers=H(7), json={"all": True}).get_json()
ok(not r["success"] and api["balances"]("7")["available"] == 513.5, "wallet credit failure rolls the ledger back")
db.fail_credit = False
r = cl.post("/api/agents/use-commission", headers=H(7), json={"amount": 300}).get_json()
ok(r["success"] and credits[-1]["amount"] == 300 and credits[-1]["metadata"]["source"] == "agent_commission" and api["balances"]("7")["available"] == 213.5, "spend moves it to the wallet only")
ok(not cl.post("/api/agents/use-commission", headers=H(7), json={"amount": 9999}).get_json()["success"], "cannot overspend")
ok(cl.post("/api/agents/use-commission", headers=H(20), json={"all": True}).status_code == 403, "non-agents cannot use commission")
# 7 tiers
tx("BIG1", 20, "data", 400000, payload={"service_amount": 400000})
api["accrue"]()
me = cl.get("/api/agents/me", headers=H(7)).get_json()
ok(me["agent"]["tier"] == "Silver" and me["agent"]["share_pct"] == 33, "auto tier: 400k of sales -> Silver 33%%")
cl.post("/api/admin/agents/7/action", json={"action": "tier", "tier": "Starter"})
tx("BIG2", 20, "data", 3000000, payload={"service_amount": 3000000}); api["accrue"]()
ok(cl.get("/api/agents/me", headers=H(7)).get_json()["agent"]["tier"] == "Starter", "admin-locked tier is not moved")
cl.post("/api/admin/agents/7/action", json={"action": "unlock_tier"}); api["accrue"]()
ok(cl.get("/api/agents/me", headers=H(7)).get_json()["agent"]["tier"] == "Gold", "unlocked: 3.4M -> Gold")
cl.post("/api/admin/agents/7/action", json={"action": "share", "share_pct": 45})
ok(cl.get("/api/agents/me", headers=H(7)).get_json()["agent"]["share_pct"] == 45, "custom share override")
ok(not cl.post("/api/admin/agents/7/action", json={"action": "share", "share_pct": 95}).get_json()["success"], "share above 90 refused")
# 8 dashboard data
cu = cl.get("/api/agents/customers", headers=H(7)).get_json()["items"]
ok(cu and cu[0]["name"] == "Ada" and "phone" not in cu[0] and "customer_id" not in cu[0], "customer list shows first name only, no contact details")
lg = cl.get("/api/agents/ledger", headers=H(7)).get_json()
ok(lg["success"] and any(x["kind"] == "use" for x in lg["items"]), "statement lists commission and spending")
stt = cl.get("/api/agents/me", headers=H(7)).get_json()["stats"]
ok(stt["customers"] == 2 and stt["orders_30d"] >= 3 and stt["rank"] == 1, "stats: %s" % {k: stt[k] for k in ("customers", "orders_30d", "rank")})
ok(cl.get("/api/agents/customers", headers=H(20)).status_code == 403, "customers list is for agents only")
# 9 public pages
cl.post("/api/agents/profile", headers=H(7), json={"display_name": "Chinedu <script>alert(1)</script> Digital", "tagline": "Fast & fair", "city": "Aba", "about": "x", "page_on": True})
pg = cl.get("/agents/" + slug).get_data(as_text=True)
ok("<script>alert(1)</script>" not in pg and "&lt;script&gt;" in pg and "start=agent_" + code in pg and "Powered by Net365" in pg, "public page escapes the name and has the bot link")
ok(cl.get("/a/" + code).status_code == 200 and ("var c=\"%s\"" % code) in cl.get("/a/" + code).get_data(as_text=True), "short link stores the code")
ok('var c=""' in cl.get("/a/AGBAD123").get_data(as_text=True), "short link with a bad code stores nothing")
lb = cl.get("/api/agents/leaderboard").get_json()["items"]
ok(lb and lb[0]["rank"] == 1 and "balance" not in json.dumps(lb) and "amount" not in json.dumps(lb), "leaderboard shows no money")
ok(cl.get("/api/agents/directory").get_json()["items"][0]["slug"] == slug and cl.get("/agent").status_code == 200 and cl.get("/agents").status_code == 200, "directory and dashboard pages")
cl.post("/api/agents/profile", headers=H(7), json={"display_name": "Chinedu Digital", "page_on": False})
ok(cl.get("/agents/" + slug).status_code == 404 and cl.get("/api/agents/directory").get_json()["items"] == [], "agent can hide their page")
# 10 suspension
cl.post("/api/admin/agents/7/action", json={"action": "suspend", "note": "test"})
before = len(q("SELECT * FROM ag_ledger WHERE kind='commission'")); tx("AFTER1", 20, "data", 5000); api["accrue"]()
ok(len(q("SELECT * FROM ag_ledger WHERE kind='commission'")) == before and A(30) == "invalid", "suspended agent: no new commission, link stops attaching")
cl.post("/api/admin/agents/7/action", json={"action": "reinstate"}); api["accrue"]()
ok(len(q("SELECT * FROM ag_ledger WHERE kind='commission'")) == before + 1, "reinstated agent earns again on orders that were waiting")
# 11 reassign
ok(cl.post("/api/admin/agents/reassign", json={"customer_id": "20", "agent_user_id": "25"}).get_json()["success"], "admin can reassign")
ok(q("SELECT agent_id FROM ag_customers WHERE customer_id='20'") == [("25",)], "reassigned")
# 12 bots
class Resp:
    def __init__(s, b): s.b = b
    def read(s): return s.b
    def __enter__(s): return s
    def __exit__(s, *a): pass
tok = "123456789:" + "A" * 35
with mock.patch("urllib.request.urlopen", lambda req, timeout=0: Resp(json.dumps({"ok": True, "result": {"username": "ChineduDigital_bot"}}).encode())):
    ok(not cl.post("/api/agents/bot", headers=H(7), json={"token": tok}).get_json()["success"] is False, "agent can submit a bot token")
    ok(q("SELECT status FROM ag_bots")[0][0] == "pending" and q("SELECT token_enc FROM ag_bots")[0][0].startswith("ENC:") and tok not in q("SELECT token_enc FROM ag_bots")[0][0], "token stored encrypted, pending approval")
    ok(not cl.post("/api/agents/bot", headers=H(7), json={"token": "x"}).get_json()["success"], "bad token format refused")
    ok(not cl.post("/api/admin/agents/bots", json={"agent_code": code, "token": tok}).get_json()["success"], "duplicate token refused")
    reg = cl.get("/api/agents/bot/registry", headers={"X-Bot-Secret": "s3cret"}).get_json()["bots"]
    ok(reg == [], "pending bot is NOT served to the bot service")
    bid = q("SELECT id FROM ag_bots")[0][0]
    cl.post("/api/admin/agents/bots/%d/action" % bid, json={"action": "activate"})
    reg = cl.get("/api/agents/bot/registry", headers={"X-Bot-Secret": "s3cret"}).get_json()["bots"]
    ok(len(reg) == 1 and reg[0]["token"] == tok and reg[0]["agent_code"] == code and reg[0]["username"] == "ChineduDigital_bot", "active bot served with decrypted token to the bot service only")
    ok(cl.get("/api/agents/me", headers=H(7)).get_json()["bots"][0].get("token_enc") is None and "token" not in json.dumps(cl.get("/api/agents/me", headers=H(7)).get_json()["bots"]), "agent never gets the token back")
    ok("123456789:" not in json.dumps(cl.get("/api/admin/agents").get_json()), "admin list never shows tokens")
    os.environ["TELEGRAM_BOT_TOKEN"] = "999999999:" + "Z" * 35
    ok(not cl.post("/api/admin/agents/bots", json={"agent_code": code, "token": "999999999:" + "Z" * 35}).get_json()["success"], "Net365's own bot token refused")
    cl.post("/api/admin/agents/bots/%d/action" % bid, json={"action": "disable"})
    ok(cl.get("/api/agents/bot/registry", headers={"X-Bot-Secret": "s3cret"}).get_json()["bots"] == [], "disabled bot is withdrawn")
with mock.patch("urllib.request.urlopen", side_effect=OSError("offline")):
    ok(not cl.post("/api/admin/agents/bots", json={"agent_code": code, "token": "111111111:" + "B" * 35}).get_json()["success"], "unreachable Telegram fails soft")
# 13 admin list
ad = cl.get("/api/admin/agents").get_json()
ok(ad["success"] and ad["counts"].get("approved") and ad["customers_attached"] >= 2, "admin overview")
ok("<script" not in cl.get("/admin_agents.js").get_data(as_text=True)[:5], "admin js served")
print("\n%d/%d passed" % (sum(res), len(res)))
raise SystemExit(0 if all(res) else 1)
