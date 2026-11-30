"""Explain why a payment did or did not earn ad credits, and try to award it.
Usage (in the project folder, same DATABASE_URL as the app):
    python debug_credits.py            -> checks your NEWEST fulfilled payment
    python debug_credits.py REFERENCE  -> checks that payment
A payment can only be credited once, so running this is safe to repeat."""
import sys
from flask import Flask
import database as db
import net365_adcredits as ac

app = Flask(__name__)
ac.init_adcredits(app, db, lambda f: f, lambda f: f)
print("Database file:", getattr(db, "DATABASE", "?"))
print("Credits module ready:", getattr(ac, "_ready", None), "| enabled:", ac.enabled())
c = db.get_db_connection()
ref = sys.argv[1] if len(sys.argv) > 1 else None
if ref:
    tx = c.execute("SELECT * FROM transactions WHERE reference=?", (ref,)).fetchone()
else:
    tx = c.execute("SELECT * FROM transactions WHERE status='fulfilled' ORDER BY id DESC LIMIT 1").fetchone()
if not tx:
    print("NO TRANSACTION FOUND. This is the wrong database file, or the payment was never saved."); sys.exit(1)
tx = dict(tx); ref = tx["reference"]
print("\nPayment:", {k: tx.get(k) for k in ("id", "user_id", "reference", "tx_type", "amount", "currency", "status", "created_at")})
s = ac.settings(force=True)
def chk(name, ok, detail=""):
    print(("  OK    " if ok else "  FAIL  ") + name + (f"  ({detail})" if detail else "")); return ok
print("\nChecks:")
r = [chk("credits switched on", ac.enabled()),
     chk("payment is fulfilled", tx.get("status") == "fulfilled", f"status = {tx.get('status')}"),
     chk("payment has a logged-in user", bool(tx.get("user_id")), f"user_id = {tx.get('user_id')}"),
     chk("type earns credit", str(tx.get("tx_type") or "").lower() in ac.EARN_SERVICES, f"tx_type = {tx.get('tx_type')}; earning types: {sorted(ac.EARN_SERVICES)}"),
     chk("currency is NGN", str(tx.get("currency") or "NGN").upper() == "NGN", str(tx.get("currency"))),
     chk("amount >= minimum", float(tx.get("amount") or 0) >= float(s.get("min_amount_ngn") or 0), f"{tx.get('amount')} vs min {s.get('min_amount_ngn')}")]
if tx.get("user_id"):
    r.append(chk("user not excluded by rollout/holdout", ac.eligible_user(int(tx["user_id"])), f"rollout {s.get('rollout_pct')}%, holdout {s.get('holdout_pct')}%"))
try:
    import net365_adrates as ar
    print("  info  earning mode:", ar.settings(force=True).get("earn_mode"))
except Exception as e:
    print("  info  earning-rules module not loaded:", e)
res = ac.award_for_reference(ref)
print("\nResult of awarding:", res)
rows = [tuple(x) for x in c.execute("SELECT id, user_id, kind, views, available_at, expires_at FROM ad_credit_ledger WHERE reference=?", (ref,)).fetchall()]
print("Ledger rows for this payment:", rows or "none")
if res.get("reason") == "already_awarded":
    print("-> It was already credited earlier. If the customer sees 0, the credit is on hold until available_at above.")
elif not rows:
    print("-> Not credited. Fix the FAIL line above, or send me this whole output.")
else:
    print("-> Credited now. If this works here but not for live payments, the RUNNING app is not using the same code or settings.")
