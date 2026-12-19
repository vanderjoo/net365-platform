import os, sqlite3, tempfile, sys, json
from unittest import mock
from flask import Flask, g, request
import net365_crowdfund as cf

tmp = tempfile.mkdtemp(); DBF = os.path.join(tmp, "t.db")
pend, notes = [], []
class FakeDB:
    def get_db_connection(self): return sqlite3.connect(DBF, timeout=10)
    def create_pending(self, **kw): pend.append(kw)
    def create_notification(self, uid, title, body, kind="info"): notes.append((uid, title))
db = FakeDB()
app = Flask(__name__)
def login_required(f):
    def w(*a, **k):
        uid = request.headers.get("X-Test-User")
        if not uid: return {"success": False, "error": "Authentication required"}, 401
        g.current_user_id = int(uid); return f(*a, **k)
    w.__name__ = f.__name__; return w
admin_required = lambda f: f
inits = []
def init_paystack(email, amt, ref, ret, extra):
    inits.append((email, amt, ref, ret, extra)); r = "CF_REF_%d" % len(inits); return "https://checkout.paystack.com/%s" % r, r, None
cf.init_crowdfund(app, db, login_required, admin_required, init_paystack, lambda c: c)
cl = app.test_client(); U = {"X-Test-User": "7"}
res = []
ok = lambda c, m: (print(("PASS " if c else "FAIL ") + m), res.append(bool(c)))[0]
class R:
    def __init__(s, code, j): s.status_code = code; s._j = j; s.content = b"x"
    def json(s): return s._j
def ps(method, url, headers=None, timeout=0, json=None, **kw):
    ps.calls.append((method, url, json))
    if "/bank/resolve" in url: return R(200, {"status": True, "data": {"account_name": "ADA OKAFOR"}})
    if "/bank?" in url: return R(200, {"status": True, "data": [{"name": "Zenith Bank", "code": "057"}, {"name": "GTBank", "code": "058"}]})
    if url.endswith("/subaccount"): return ps.sub
    return R(404, {"status": False, "message": "nope"})
ps.calls = []; ps.sub = R(200, {"status": True, "data": {"subaccount_code": "ACCT_abc123"}})
os.environ["PAYSTACK_SECRET_KEY"] = "sk_live_x"

# 1. off by default
ok(cl.get("/api/crowdfund/config").get_json()["enabled"] is False, "off by default")
ok(cl.get("/api/crowdfund/list").status_code == 404 and cl.get("/funds").status_code == 404 and cl.get("/fund/me").status_code == 404, "list and pages 404 while off")
ok(cl.post("/api/crowdfund/x/donate", json={"amount": 1000}).status_code == 404, "donate 404 while off")
cl.post("/api/admin/crowdfund", json={"settings": {"enabled": "1"}})
ok(cl.get("/api/crowdfund/config").get_json()["enabled"] is True, "admin can switch on")

good = {"title": "Help Ada pay her final year school fees", "category": "education", "beneficiary_type": "self", "beneficiary_name": "Ada Okafor",
        "story": "Ada is a final-year student in Aba who lost her scholarship this term. She needs fees and books to graduate. Every naira goes to the school bursary and we will post receipts here.",
        "target": 500000, "days": 30, "city": "Aba", "phone": "08031234567", "bank_code": "057", "account_number": "0123456789", "acknowledge": True}
with mock.patch.object(cf.requests, "request", ps):
    # 2. compliance + validation
    r = cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "story": good["story"] + " Backers get guaranteed returns on their investment."}).get_json()
    ok(not r["success"] and "donations only" in r["error"], "investment wording blocked: %s" % r.get("error", "")[:60])
    for bad in ["Earn interest rates of 10% when you give", "Equity in my shop for supporters", "Join my forex pool", "Bitcoin giveaway"]:
        ok(cf.compliance_error(bad) is not None, "blocked: " + bad)
    ok(cf.compliance_error("Help rebuild the community borehole and school roof in our village") is None, "normal text passes")
    ok(cl.post("/api/crowdfund/campaigns", json=good).status_code == 401, "creating needs login")
    ok(not cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "acknowledge": False}).get_json()["success"], "acknowledgement required")
    ok(not cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "target": 500}).get_json()["success"], "target minimum")
    ok(not cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "story": "too short"}).get_json()["success"], "story length")
    # 3. create
    r = cl.post("/api/crowdfund/campaigns", headers=U, json=good).get_json()
    ok(r["success"] and r["slug"], "campaign submitted")
    slug, cid = r["slug"], r["id"]
    ok(cl.get("/api/crowdfund/" + slug).status_code == 404, "pending campaign not public")
    ok(cl.get("/fund/" + slug).status_code == 404, "pending page not public")
    ok(cl.get("/api/crowdfund/list").get_json()["items"] == [], "pending not in list")
    mine = cl.get("/api/crowdfund/mine", headers=U).get_json()
    ok(mine["items"][0]["status"] == "pending" and mine["items"][0]["account_hint"] == "••••6789", "owner sees it pending, account masked")
    ok(cl.get("/api/crowdfund/mine", headers={"X-Test-User": "8"}).get_json()["items"] == [], "other users cannot see it")
    # donate before approval
    ok(cl.post("/api/crowdfund/%s/donate" % slug, json={"amount": 5000}).status_code == 400, "cannot donate before approval")
    # 4. approval: paystack refuses first
    ps.sub = R(400, {"status": False, "message": "Invalid account number"})
    r = cl.post("/api/admin/crowdfund/%d/action" % cid, json={"action": "approve"}); 
    ok(r.status_code == 400 and "Invalid account" in r.get_json()["error"], "approval blocked if Paystack refuses the payout account")
    ok(cl.get("/api/crowdfund/" + slug).status_code == 404, "still not public after failed approval")
    ps.sub = R(200, {"status": True, "data": {"subaccount_code": "ACCT_abc123"}})
    r = cl.post("/api/admin/crowdfund/%d/action" % cid, json={"action": "approve"}).get_json()
    ok(r["success"], "approved")
    sub_call = [c for c in ps.calls if c[1].endswith("/subaccount")][-1][2]
    ok(sub_call["settlement_bank"] == "057" and sub_call["account_number"] == "0123456789" and sub_call["percentage_charge"] == 3.0, "subaccount created for the beneficiary account with fee")
    ok(any("live" in n[1] for n in notes), "owner notified")
    d = cl.get("/api/crowdfund/" + slug).get_json()
    ok(d["success"] and d["campaign"]["status"] == "active" and d["campaign"]["pct"] == 0, "now public")
    ok("account_number" not in d["campaign"] and "owner_id" not in d["campaign"], "no private fields in the public view")

    # 5. donate
    ok(cl.post("/api/crowdfund/%s/donate" % slug, json={"amount": 100}).status_code == 400, "below minimum rejected")
    ok(cl.post("/api/crowdfund/%s/donate" % slug, json={"amount": "abc"}).status_code == 400, "bad amount rejected")
    r = cl.post("/api/crowdfund/%s/donate" % slug, json={"amount": 5000, "name": "Chidi", "email": "chidi@example.com", "message": "Go Ada!", "anonymous": False, "pay_channel": "ussd"}).get_json()
    ok(r["success"] and r["authorization_url"].startswith("https://checkout.paystack.com/"), "donation starts a Paystack payment")
    em, amt, ref, ret, extra = inits[-1]
    ok(extra["subaccount"] == "ACCT_abc123" and extra["bearer"] == "subaccount" and extra["transaction_charge"] == 15000, "split: subaccount, beneficiary bears Paystack fee, Net365 fee = 3%% (%s kobo)" % extra.get("transaction_charge"))
    ok(pend[-1]["tx_type"] == "crowdfund" and pend[-1]["amount"] == 5000 and pend[-1]["payload"]["campaign_id"] == cid, "pending transaction recorded as crowdfund")
    ok(cl.get("/api/crowdfund/" + slug).get_json()["campaign"]["raised"] == 0, "not counted until Paystack confirms")
    # 6. fulfil (called by finalize after verification)
    out = cf.fulfil_crowdfund(r["reference"], pend[-1]["payload"], {})
    ok(out["success"] and out["amount"] == 5000, "fulfil marks it paid")
    cf.fulfil_crowdfund(r["reference"], {}, {})
    d = cl.get("/api/crowdfund/" + slug).get_json()
    ok(d["campaign"]["raised"] == 5000 and d["campaign"]["donors"] == 1 and d["campaign"]["pct"] == 1, "totals updated once (idempotent)")
    ok(d["donors"][0]["name"] == "Chidi" and "chidi@example.com" not in json.dumps(d), "donor name shown, email never public")
    r2 = cl.post("/api/crowdfund/%s/donate" % slug, json={"amount": 2000, "name": "Secret", "anonymous": True}).get_json()
    cf.fulfil_crowdfund(r2["reference"], {}, {})
    d = cl.get("/api/crowdfund/" + slug).get_json()
    ok("Secret" not in json.dumps(d) and d["campaign"]["raised"] == 7000, "anonymous gift hides the name")
    st = cl.get("/api/crowdfund/donation/" + r["reference"]).get_json()
    ok(st["status"] == "paid" and "email" not in json.dumps(st), "donation status endpoint has no personal data")
    cf.notify_crowdfund_paid(r["reference"]); ok(any("New gift" in n[1] for n in notes), "owner notified of the gift")
    # 7. owner updates, csv
    ok(cl.post("/api/crowdfund/mine/%d/update" % cid, headers=U, json={"body": "Paid the bursary today", "kind": "expense", "amount": 3000}).get_json()["success"], "owner posts spending report")
    ok(not cl.post("/api/crowdfund/mine/%d/update" % cid, headers={"X-Test-User": "9"}, json={"body": "hello there friends"}).get_json()["success"], "others cannot post updates")
    ok(not cl.post("/api/crowdfund/mine/%d/update" % cid, headers=U, json={"body": "Invest with us for profit sharing"}).get_json()["success"], "updates are also checked")
    csvt = cl.get("/api/crowdfund/mine/%d/donors.csv" % cid, headers=U).data.decode()
    ok("Chidi" in csvt and "chidi@example.com" not in csvt and "Secret" not in csvt, "owner CSV: names yes, emails no, anonymous hidden")
    # 8. reports auto-pause
    for ip in ("1.1.1.1", "2.2.2.2", "3.3.3.3"):
        cl.post("/api/crowdfund/%s/report" % slug, json={"reason": "This looks like a scam to me"}, headers={"X-Forwarded-For": ip})
    ok(cl.get("/api/crowdfund/" + slug).get_json()["campaign"]["status"] == "paused", "3 different reporters auto-pause it")
    ok(cl.post("/api/crowdfund/%s/donate" % slug, json={"amount": 1000}).status_code == 400, "no gifts while paused")
    cl.post("/api/admin/crowdfund/%d/action" % cid, json={"action": "resume"})
    ok(cl.get("/api/crowdfund/" + slug).get_json()["campaign"]["status"] == "active", "admin resumes")
    # 9. refund record
    a = cl.get("/api/admin/crowdfund").get_json()
    did = [x for x in a["recent"] if x["status"] == "paid"][0]["id"]
    cl.post("/api/admin/crowdfund/donation/%d/refunded" % did, json={})
    ok(cl.get("/api/crowdfund/" + slug).get_json()["campaign"]["donors"] == 1, "recorded refund lowers the totals")
    ok(a["totals"]["gifts"] == 2 and len(a["log"]) > 0 and a["has_key"], "admin overview")
    # 10. pages
    xs = cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "title": "Help <b>Emeka</b> & family \"now\"", "account_number": "0123456780"}).get_json()
    cl.post("/api/admin/crowdfund/%d/action" % xs["id"], json={"action": "approve"})
    pg = cl.get("/fund/" + xs["slug"]).data.decode()
    ok("<b>Emeka</b>" not in pg and "&lt;b&gt;Emeka&lt;/b&gt;" in pg, "title is HTML-escaped in the page head")
    ok(cl.get("/funds").status_code == 200 and cl.get("/fund/me").status_code == 200 and cl.get("/net365-crowdfund.js").status_code == 200 and cl.get("/admin_crowdfund.js").status_code == 200, "pages and scripts served")
    lst = cl.get("/api/crowdfund/list").get_json()["items"]; ok(len(lst) == 2, "list shows live campaigns")
    ok(len(cl.get("/api/crowdfund/list?category=medical").get_json()["items"]) == 0, "category filter")
    # 11. owner limit
    for i in range(2):
        cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "title": "Another worthy cause number %d" % i})
    ok(not cl.post("/api/crowdfund/campaigns", headers=U, json={**good, "title": "One more worthy cause here"}).get_json()["success"], "limit on open fundraisers per person")
    # 12. reject
    rj = cl.get("/api/admin/crowdfund").get_json()["pending"][0]
    cl.post("/api/admin/crowdfund/%d/action" % rj["id"], json={"action": "reject", "note": "Could not verify"})
    ok(any("not approved" in n[1] for n in notes), "reject notifies the owner")
    # 13. dev mode only with a test key
    cl.post("/api/admin/crowdfund", json={"settings": {"dev_mode": "1"}})
    nodev = cl.post("/api/crowdfund/campaigns", headers={"X-Test-User": "11"}, json={**good, "title": "A fresh fundraiser for the clinic", "account_number": "0123456711"}).get_json()
    ps.sub = R(400, {"status": False, "message": "boom"})
    ok(cl.post("/api/admin/crowdfund/%d/action" % nodev["id"], json={"action": "approve"}).status_code == 400, "dev mode ignored with a LIVE key")
    os.environ["PAYSTACK_SECRET_KEY"] = "sk_test_x"
    ok(cl.post("/api/admin/crowdfund/%d/action" % nodev["id"], json={"action": "approve"}).get_json()["success"], "dev mode approves with a TEST key (no payout split)")
    r = cl.post("/api/crowdfund/%s/donate" % nodev["slug"], json={"amount": 1000}).get_json()
    ok(r["success"] and "subaccount" not in inits[-1][4], "dev-mode gift has no split (staging only)")
print("\n%d/%d passed" % (sum(res), len(res))); sys.exit(0 if all(res) else 1)
