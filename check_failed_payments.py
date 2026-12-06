"""For every failed, unrefunded order: did the gateway really take the money? READ ONLY.

Run from the Net365co folder:   python check_failed_payments.py
Reads reloadly.db (read-only) and asks Paystack / Stripe with the keys in .env (GET requests only).
Writes failed_payments.csv. Changes nothing in Net365 or at the gateway.
"""
import csv
import os
import sqlite3
from collections import Counter

import requests

try:
    from dotenv import load_dotenv
    load_dotenv(".env")
except ImportError:
    pass

PAYSTACK = os.getenv("PAYSTACK_SECRET_KEY", "")
STRIPE = os.getenv("STRIPE_SECRET_KEY", "")


def paystack_state(ref):
    if not PAYSTACK:
        return "COULD NOT CHECK (no Paystack key)"
    try:
        r = requests.get(f"https://api.paystack.co/transaction/verify/{requests.utils.quote(ref, safe='')}",
                         headers={"Authorization": f"Bearer {PAYSTACK}"}, timeout=30)
        body = r.json()
        if r.status_code == 200 and body.get("status"):
            return "PAID" if body["data"].get("status") == "success" else f"NOT PAID ({body['data'].get('status')})"
        if "not found" in str(body.get("message", "")).lower():
            return "NOT FOUND at gateway"
        return f"COULD NOT CHECK (HTTP {r.status_code}: {str(body.get('message'))[:60]})"
    except Exception as e:
        return f"COULD NOT CHECK ({type(e).__name__})"


def stripe_sessions(wanted, max_pages=30):
    """Map our reference -> payment state, from Stripe's list of checkout sessions."""
    found, after = {}, None
    if not STRIPE or not wanted:
        return found, "no Stripe key"
    try:
        for _ in range(max_pages):
            params = {"limit": 100}
            if after:
                params["starting_after"] = after
            r = requests.get("https://api.stripe.com/v1/checkout/sessions", params=params, auth=(STRIPE, ""), timeout=30)
            if r.status_code != 200:
                return found, f"HTTP {r.status_code}"
            body = r.json()
            for s in body.get("data", []):
                ref = (s.get("metadata") or {}).get("reference") or s.get("client_reference_id")
                if ref in wanted and found.get(ref) != "PAID":
                    found[ref] = "PAID" if s.get("payment_status") == "paid" else f"NOT PAID ({s.get('status')})"
            if wanted <= set(found) or not body.get("has_more"):
                return found, ""
            after = body["data"][-1]["id"]
        return found, "search limit reached"
    except Exception as e:
        return found, type(e).__name__


def wallet_credit(conn, ref):
    try:
        row = conn.execute("SELECT COUNT(*) FROM wallet_transactions WHERE reference = ? AND type = 'credit'", (ref,)).fetchone()
        return "yes" if row[0] else "no"
    except sqlite3.Error:
        return "unknown"


def main():
    conn = sqlite3.connect("file:reloadly.db?mode=ro", uri=True)
    rows = conn.execute(
        "SELECT reference, tx_type, amount, provider, fulfillment_error, created_at FROM transactions t "
        "WHERE (status = 'fulfillment_failed' AND NOT EXISTS (SELECT 1 FROM refund_queue q "
        "WHERE q.reference = t.reference AND q.status = 'processed')) "
        "OR reference IN (SELECT reference FROM refund_queue WHERE status = 'processed' "
        "AND lower(reason) LIKE '%payment not confirmed%') ORDER BY created_at").fetchall()
    print(f"Paystack key: {PAYSTACK[:7] or 'none'}   Stripe key: {STRIPE[:7] or 'none'}   Orders to check: {len(rows)}")

    stripe_refs = {r[0] for r in rows if r[3] == "stripe"}
    stripe_found, stripe_problem = stripe_sessions(stripe_refs)

    results = []
    for i, (ref, kind, amount, provider, error, created) in enumerate(rows, 1):
        if provider == "paystack":
            state = paystack_state(ref)
        elif provider == "stripe":
            state = stripe_found.get(ref) or (f"COULD NOT CHECK ({stripe_problem})" if stripe_problem else "NOT FOUND at gateway")
        else:
            state = f"NOT CHECKED ({provider})"
        results.append([ref, kind, amount, provider, created, state, wallet_credit(conn, ref), str(error or "")[:200]])
        if i % 10 == 0:
            print(f"  checked {i}/{len(rows)}")

    with open("failed_payments.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["reference", "type", "amount", "gateway", "created", "gateway_says", "wallet_credit", "error"])
        w.writerows(results)

    print("\nSummary (gateway says / wallet credit found / type):")
    for (state, credit, kind), n in sorted(Counter((r[5], r[6], r[1]) for r in results).items(), key=lambda x: -x[1]):
        print(f"  {n:>3} x {state:<35} credit={credit:<8} {kind}")

    owed = [r for r in results if r[5] == "PAID" and r[6] == "no"]
    print(f"\nPAID with no wallet credit (check these were not delivered): {len(owed)}")
    for r in owed:
        print(f"   {r[0]}  {r[1]}  {r[2]}  {r[4]}")
    print("\nFull list saved to failed_payments.csv")


if __name__ == "__main__":
    main()
