"""Plain-English descriptions for the transaction list: what was bought, from whom, prepaid or postpaid,
which payment platform was used, and how the money moved (card, bank transfer, wallet...). Display only; never changes a transaction."""
import json

GATEWAY = {"paystack": "Paystack", "flutterwave": "Flutterwave", "stripe": "Stripe", "opay": "OPay", "monnify": "Monnify",
           "wallet": "Net365 Wallet", "mock": "Test mode"}
KIND = {"topup": "Airtime", "airtime": "Airtime", "data": "Data bundle", "tv": "Cable TV", "education": "Exam / education",
        "electricity": "Electricity", "insurance": "Insurance", "giftcard": "Gift card", "utility": "Bill payment",
        "wallet_funding": "Wallet funding", "merchant": "Business payment", "intl": "Airtime abroad"}
PAY_TYPE = {"card": "Card", "bank": "Bank", "bank_transfer": "Bank transfer", "transfer": "Bank transfer", "ussd": "USSD",
            "qr": "QR", "mobile_money": "Mobile money", "opay": "OPay wallet", "wallet": "Wallet", "account_transfer": "Bank transfer",
            "card_payment": "Card", "dynamic_transfer": "Bank transfer", "direct_debit": "Direct debit"}


def _payload(tx, decrypt):
    p = tx.get("payload")
    if isinstance(p, str):
        try:
            p = json.loads(p)
        except Exception:
            p = {}
    p = dict(p or {})
    if decrypt:
        try:
            p = decrypt(p) or p
        except Exception:
            pass
    return p


def _mask(v):
    v = "".join(ch for ch in str(v or "") if ch.isalnum())
    return ("•••• " + v[-4:]) if len(v) >= 6 else ""


def _gateway(tx, p):
    ref = str(tx.get("reference") or "")
    g = str(p.get("payment_method") or tx.get("provider") or tx.get("payment_method") or "").lower()
    if ref.startswith("OPY_"):
        g = "opay"
    elif ref.startswith("MNF_"):
        g = "monnify"
    if g.startswith("wallet") or str(tx.get("tx_type")) == "wallet_funding" and not g:
        g = "wallet" if g.startswith("wallet") else g
    return g if g in GATEWAY else ""


def _pay_type(tx, p, gw):
    for src in (p, tx):
        for k in ("payment_channel", "channel", "paymentMethod", "payment_type"):
            v = str(src.get(k) or "").lower().replace(" ", "_").replace("-", "_")
            if v in PAY_TYPE:
                return PAY_TYPE[v]
    if gw == "wallet":
        return "Wallet"
    return ""


def enrich(tx, decrypt=None):
    """Adds description, vend_kind, plan_type, gateway_label, pay_type, pay_line and recipient_masked to a copy of tx."""
    out = dict(tx)
    try:
        p = _payload(tx, decrypt)
        t = str(tx.get("tx_type") or tx.get("type") or "").lower()
        kind = KIND.get(t, (t.replace("_", " ").title() if t else "Payment"))
        name = (p.get("biller_name") or p.get("operator_name") or p.get("network") or p.get("product_name")
                or p.get("plan_name") or p.get("product") or "")
        if isinstance(name, dict):
            name = name.get("name") or ""
        name = str(name).strip()
        plan = ""
        if t == "electricity" or "electric" in str(p.get("biller_name") or "").lower():
            mt = str(p.get("meter_type") or "").lower()
            plan = "Postpaid" if mt.startswith("post") else "Prepaid" if mt else ""
            kind = "Electricity"
        bundle = str(p.get("plan_label") or p.get("plan_name") or p.get("variation_name") or "").strip()
        parts = [name] if name else []
        if bundle and bundle != name:
            parts.append(bundle[:50])
        head = " · ".join(parts)
        desc = f"{head} — {kind}" if head else kind
        if plan:
            desc += f" ({plan})"
        gw = _gateway(tx, p)
        pt = _pay_type(tx, p, gw)
        glabel = GATEWAY.get(gw, "")
        pay_line = ""
        if glabel and pt and pt != glabel:
            pay_line = f"Paid with {glabel} · {pt}"
        elif glabel:
            pay_line = f"Paid with {glabel}"
        if t == "transfer":
            who = str(p.get("counterparty") or "a Net365 user")
            incoming = str(p.get("direction") or "") == "in"
            desc = f"Received from {who} — Wallet transfer" if incoming else f"Sent to {who} — Wallet transfer"
            kind, pay_line = "Wallet transfer", "Wallet to wallet"
            out["direction"] = "in" if incoming else "out"
        recip = p.get("subscriber_account") or p.get("phone") or p.get("recipient") or ""
        out.update({"description": desc, "vend_kind": kind, "vend_name": name, "plan_type": plan or out.get("plan_type") or "",
                    "gateway_label": glabel, "pay_type": pt, "pay_line": pay_line,
                    "recipient_masked": out.get("recipient_masked") or _mask(recip)})
    except Exception:
        pass
    return out
