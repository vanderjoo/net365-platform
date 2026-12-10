"""
Net365 provider router: one front door for Nigerian airtime, data and electricity, many suppliers behind it.

How a purchase is routed
  1. Idempotency: a reference that already has a successful / pending attempt is NEVER bought again.
  2. Candidates: providers that are configured, switched on, support the service + network, and whose circuit breaker is closed.
  3. Order: best score first. Score = recent success rate for that network (24h) + the discount you earn from the provider
     - a small penalty for slowness + an admin priority bonus.
  4. FAILOVER ONLY ON A DEFINITE FAILURE. If the provider answers "failed / rejected / not processed" (or we could not even
     connect), the next provider is tried. If the answer is unknown (timeout, pending, 5xx after sending) we ask the SAME
     provider again (requery) and never send the order elsewhere: that is how double deliveries and double charges happen.
  5. Still unknown after the polling window: the order is returned as PENDING and a background reconciler keeps requerying.
     If it later turns out failed, the attempt is flagged "needs_action" for you (refund / redeliver), never auto-retried.
  6. All providers failed definitively: the caller may use Reloadly (fallback_ok=True).

Switches (all off by default): PROVIDER_ROUTER_ENABLED=true turns routing on.
Each provider also needs its own keys (see the adapters). Nothing here changes an order unless a provider is configured.
"""
import json
import logging
import os
import re
import threading
import time
from datetime import datetime, timedelta, timezone

import requests
from flask import Blueprint, jsonify, request

log = logging.getLogger(__name__)
pv_bp = Blueprint("providers", __name__)
_d = {}
_schema_done = False
_lock = threading.Lock()
_breaker = {}          # provider -> {"fails": n, "open_until": ts}
_hooks = {"on_resolved": None, "on_breaker": None, "probe_ok": None}

SUCCESS, PENDING, FAILED = "success", "pending", "failed"


def _on(name, default="false"):
    return os.getenv(name, default).strip().lower() in ("1", "true", "yes", "on")


def enabled():
    return _on("PROVIDER_ROUTER_ENABLED", "false")


def _conn():
    return _d["db"].get_db_connection()


def _now():
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _s(dt):
    return dt.strftime("%Y-%m-%d %H:%M:%S")


def _lagos_stamp():
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo("Africa/Lagos")).strftime("%Y%m%d%H%M")
    except Exception:
        return (datetime.now(timezone.utc) + timedelta(hours=1)).strftime("%Y%m%d%H%M")


# ------------------------------------------------------------------------------------------- numbers / networks
_PREFIX = {
    "mtn": ("0803", "0806", "0703", "0706", "0813", "0816", "0810", "0814", "0903", "0906", "0913", "0916", "07025", "07026", "0704"),
    "airtel": ("0802", "0808", "0708", "0812", "0701", "0902", "0901", "0904", "0907", "0912"),
    "glo": ("0805", "0807", "0705", "0815", "0811", "0905", "0915"),
    "9mobile": ("0809", "0818", "0817", "0909", "0908"),
}


def local_number(phone):
    """08012345678 from +234 801 234 5678 / 2348012345678 / 8012345678. '' when it is not a Nigerian mobile number."""
    d = re.sub(r"\D", "", str(phone or ""))
    test = os.getenv("MONNIFY_TEST_PHONE", "").strip()
    if test and os.getenv("MONNIFY_ENV", "sandbox").strip().lower() != "live" and d in (test, "234" + test[1:]):
        return test      # sandbox only: Monnify's 12-digit test number
    if d.startswith("234") and len(d) == 13:
        d = "0" + d[3:]
    elif len(d) == 10 and d[0] in "789":
        d = "0" + d
    return d if re.fullmatch(r"0[789][01]\d{8}", d) else ""


def network_from_name(name):
    n = str(name or "").lower()
    if "mtn" in n:
        return "mtn"
    if "airtel" in n:
        return "airtel"
    if "glo" in n:
        return "glo"
    if "9mobile" in n or "etisalat" in n or "t2" in n:
        return "9mobile"
    return ""


def network_for(operator_name, phone):
    """The operator the customer CHOSE wins (numbers can be ported); the number's prefix is only the fallback."""
    n = network_from_name(operator_name)
    if n:
        return n
    p = local_number(phone)
    if p and p == os.getenv("MONNIFY_TEST_PHONE", "").strip():   # add
        return "airtel"      # add: sandbox only, since live mode never accepts this number
    for net, prefixes in _PREFIX.items():
        if p and p.startswith(prefixes):
            return net
    return ""


_DISCOS = [  # keyword in the biller name -> short key
    ("ikeja", "ikeja"), ("eko", "eko"), ("abuja", "abuja"), ("ibadan", "ibadan"), ("enugu", "enugu"), ("benin", "benin"),
    ("aba", "aba"), ("jos", "jos"), ("kaduna", "kaduna"), ("kano", "kano"), ("port", "portharcourt"), ("yola", "yola"),
]


def disco_for(name):
    n = str(name or "").lower()
    for kw, key in _DISCOS:
        if re.search(r"\b" + kw, n):
            return key
    return ""


# ------------------------------------------------------------------------------------------- outcome
def outcome(status, code="", message="", provider_ref="", token="", fault=False, raw=None):
    """status: success | pending | failed.  fault=True when a FAILED answer is the provider's problem (counts against its health);
    a failure caused by the customer's data (bad number, amount out of range) must not trip the breaker."""
    return {"status": status, "code": str(code or ""), "message": str(message or "")[:300], "provider_ref": str(provider_ref or ""),
            "token": str(token or ""), "fault": bool(fault), "raw": raw}


def _http_error_outcome(e):
    """Map a requests exception to an outcome. Only errors that prove the request never reached the provider are 'failed'."""
    if isinstance(e, requests.exceptions.ConnectTimeout):
        return outcome(FAILED, "connect_timeout", "could not connect", fault=True)
    if isinstance(e, requests.exceptions.ConnectionError):
        msg = str(e).lower()
        if any(t in msg for t in ("name or service", "failed to resolve", "connection refused", "nodename nor servname", "max retries")) \
                and "remotedisconnected" not in msg and "reset by peer" not in msg:
            return outcome(FAILED, "connect_error", "could not connect", fault=True)
    return outcome(PENDING, "no_response", f"no clear answer: {type(e).__name__}", fault=True)


# ------------------------------------------------------------------------------------------- adapters
class Adapter:
    name = "base"
    services = ()

    def configured(self):
        return False

    def supports(self, service, network):
        return service in self.services

    def buy(self, service, request_id, **kw):          # -> outcome
        raise NotImplementedError

    def requery(self, request_id):                     # -> outcome
        raise NotImplementedError

    def make_request_id(self, reference):
        return reference

    def balance(self):
        return None

    def new_http(self):
        s = requests.Session()
        s.headers["User-Agent"] = "Net365-Router/1.0"
        return s


class VTpassAdapter(Adapter):
    """VTpass REST API. Verified against their public docs: auth headers (GET: api-key + public-key, POST: api-key + secret-key),
    /requery, request_id rule (first 12 chars = Lagos YYYYMMDDHHMM) and the response-code table. Service IDs for airtime/data
    and the electricity IDs come from their Service ID list: confirm them in your sandbox (override with VTPASS_DISCO_MAP)."""
    name = "vtpass"
    services = ("airtime", "data", "electricity", "tv", "education", "insurance")
    # TV and education products (VTpass serviceIDs from their docs). Label is what the customer sees.
    TV = {"dstv": "DStv", "gotv": "GOtv", "startimes": "StarTimes", "showmax": "Showmax"}
    EDU = {"waec": "WAEC result checker PIN", "waec-registration": "WAEC registration PIN", "jamb": "JAMB PIN (UTME / Direct Entry)"}
    # Insurance products (VTpass serviceID -> label). Motor third-party first; confirm the exact IDs and the field list in your sandbox.
    INSURANCE = {"ui-insure": "Third-party motor insurance"}
    # Fields VTpass needs to issue a motor policy. Only these are ever sent; each is validated by the caller.
    INSURANCE_FIELDS = ("Insured_Name", "Plate_Number", "Chasis_Number", "vehicle_Make", "vehicle_Model", "vehicle_Color",
                        "YearofMake", "engine_capacity", "state", "lga", "email")
    AIRTIME = {"mtn": "mtn", "airtel": "airtel", "glo": "glo", "9mobile": "etisalat"}
    DISCO_LABEL = {"ikeja": "Ikeja Electric (IKEDC)", "eko": "Eko Electric (EKEDC)", "abuja": "Abuja Electric (AEDC)",
                   "ibadan": "Ibadan Electric (IBEDC)", "enugu": "Enugu Electric (EEDC)", "benin": "Benin Electric (BEDC)",
                   "aba": "Aba Power", "jos": "Jos Electric (JED)", "kaduna": "Kaduna Electric (KAEDCO)",
                   "kano": "Kano Electric (KEDCO)", "portharcourt": "Port Harcourt Electric (PHED)", "yola": "Yola Electric (YEDC)"}
    DISCO = {"ikeja": "ikeja-electric", "eko": "eko-electric", "abuja": "abuja-electric", "ibadan": "ibadan-electric",
             "enugu": "enugu-electric", "benin": "benin-electric", "aba": "aba-electric", "jos": "jos-electric",
             "kaduna": "kaduna-electric", "kano": "kano-electric", "portharcourt": "portharcourt-electric", "yola": "yola-electric"}
    DEFINITE_FAIL = {"016", "091", "040", "010", "011", "012", "013", "017", "018", "019", "021", "022", "023", "024",
                     "025", "026", "027", "028", "030", "031", "032", "034", "035", "085", "087"}
    # codes that are the CUSTOMER's data, not the provider's health
    USER_FAULT = {"010", "011", "012", "013", "017", "019", "026", "031", "032"}
    PENDING_CODES = {"099", "089", "001", "044", "083", "014"}

    def __init__(self):
        self.http = self.new_http()

    @property
    def base(self):
        env = os.getenv("VTPASS_ENV", "sandbox").strip().strip("\"'").strip().lower()
        live = env in ("live", "production", "prod")
        return "https://vtpass.com/api" if live else "https://sandbox.vtpass.com/api"

    def configured(self):
        return bool(os.getenv("VTPASS_API_KEY") and os.getenv("VTPASS_SECRET_KEY") and os.getenv("VTPASS_PUBLIC_KEY"))

    def supports(self, service, network):
        if service == "airtime" or service == "data":
            return network in self.AIRTIME
        if service == "tv":
            return network in self.TV
        if service == "education":
            return network in self.EDU
        if service == "insurance":
            return network in self.INSURANCE
        return service == "electricity"

    def _post_headers(self):
        return {"api-key": os.getenv("VTPASS_API_KEY", ""), "secret-key": os.getenv("VTPASS_SECRET_KEY", "")}

    def _get_headers(self):
        return {"api-key": os.getenv("VTPASS_API_KEY", ""), "public-key": os.getenv("VTPASS_PUBLIC_KEY", "")}

    def make_request_id(self, reference):
        suffix = re.sub(r"[^A-Za-z0-9]", "", str(reference))[-24:]
        return _lagos_stamp() + suffix

    def _disco_map(self):
        m = dict(self.DISCO)
        try:
            m.update(json.loads(os.getenv("VTPASS_DISCO_MAP", "") or "{}"))
        except Exception:
            pass
        return m

    def balance(self):
        try:
            r = self.http.get(self.base + "/balance", headers=self._get_headers(), timeout=(5, 15))
            return r.json().get("contents", {}).get("balance")
        except Exception:
            return None

    def plans(self, network):
        """Data plans for one network: [{code, name, price}]. Prices come from VTpass, never from the customer."""
        sid = self.AIRTIME.get(network)
        if not sid:
            return []
        r = self.http.get(self.base + "/service-variations", params={"serviceID": sid + "-data"},
                          headers=self._get_headers(), timeout=(5, 20))
        content = (r.json() or {}).get("content") or {}
        rows = content.get("variations") or content.get("varations") or []     # VTpass spells it both ways
        out = []
        for v in rows:
            try:
                out.append({"code": str(v["variation_code"]), "name": str(v.get("name", "")),
                            "price": float(v.get("variation_amount") or 0)})
            except (KeyError, TypeError, ValueError):
                continue
        return [p for p in out if p["price"] > 0]

    def catalog(self, product):
        """Fixed-price catalogue for a TV/education product: [{code, name, price}]. Prices come from VTpass, never the customer."""
        if product not in self.TV and product not in self.EDU and product not in self.INSURANCE:
            return []
        r = self.http.get(self.base + "/service-variations", params={"serviceID": product},
                          headers=self._get_headers(), timeout=(5, 20))
        content = (r.json() or {}).get("content") or {}
        rows = content.get("variations") or content.get("varations") or []
        out = []
        for v in rows:
            try:
                out.append({"code": str(v["variation_code"]), "name": str(v.get("name", "")),
                            "price": float(v.get("variation_amount") or 0)})
            except (KeyError, TypeError, ValueError):
                continue
        return [p for p in out if p["price"] > 0]

    def verify(self, product, billers_code, variation_code=""):
        """Smartcard / JAMB profile check via /merchant-verify. Returns {ok, name, status, due_date, bouquet, renewal_amount, message}."""
        if product not in ("dstv", "gotv", "startimes", "jamb"):
            return {"ok": True, "name": "", "message": "no verification for this product"}
        body = {"serviceID": product, "billersCode": str(billers_code)}
        if product == "jamb":
            body["type"] = variation_code or "utme-no-mock"
        try:
            r = self.http.post(self.base + "/merchant-verify", json=body, headers=self._post_headers(), timeout=(5, 20))
            j = r.json()
        except Exception as e:
            return {"ok": False, "unavailable": True, "message": "Could not reach the verification service. Please try again."}
        return self._parse_verify(j)

    def verify_meter(self, disco, meter, meter_type="prepaid"):
        """Check a meter number with the distribution company before the customer pays. {ok, name, address, min_amount, message}."""
        sid = self._disco_map().get(disco)
        if not sid:
            return {"ok": False, "message": "This electricity company is not available through VTpass."}
        body = {"serviceID": sid, "billersCode": str(meter), "type": "postpaid" if str(meter_type).lower().startswith("post") else "prepaid"}
        try:
            r = self.http.post(self.base + "/merchant-verify", json=body, headers=self._post_headers(), timeout=(5, 20))
            j = r.json()
        except Exception:
            return {"ok": False, "unavailable": True, "message": "Could not reach the verification service. Please try again."}
        content = j.get("content") if isinstance(j, dict) else None
        if not isinstance(content, dict) or str(j.get("code")) != "000" or content.get("error") or content.get("WrongBillersCode") is True:
            return {"ok": False, "message": str((content or {}).get("error") or j.get("response_description") or "Meter number not recognised.")[:160]}
        def num(k):
            try:
                return float(content.get(k))
            except (TypeError, ValueError):
                return None
        return {"ok": True, "name": str(content.get("Customer_Name") or "").strip(), "address": str(content.get("Address") or "").strip()[:120],
                "min_amount": num("Min_Purchase_Amount"), "message": ""}

    @staticmethod
    def _parse_verify(j):
        content = j.get("content") if isinstance(j, dict) else None
        if not isinstance(content, dict) or str(j.get("code")) != "000" or content.get("error") or content.get("WrongBillersCode") is True:
            return {"ok": False, "message": str((content or {}).get("error") or j.get("response_description") or "Could not verify this number.")[:160]}
        name = str(content.get("Customer_Name") or "").strip()
        if not name:
            return {"ok": False, "message": "Could not verify this number."}
        def num(k):
            try:
                return float(content.get(k))
            except (TypeError, ValueError):
                return None
        return {"ok": True, "name": name, "status": str(content.get("Status") or ""), "due_date": str(content.get("Due_Date") or "")[:10],
                "bouquet": str(content.get("Current_Bouquet") or ""), "renewal_amount": num("Renewal_Amount"),
                "balance": num("Balance"), "message": ""}

    def buy(self, service, request_id, **kw):
        phone = kw.get("phone", "")
        amount = kw.get("amount")
        body = {"request_id": request_id, "amount": int(round(float(amount))), "phone": phone}
        if service == "airtime":
            body["serviceID"] = self.AIRTIME[kw["network"]]
        elif service == "data":
            body["serviceID"] = self.AIRTIME[kw["network"]] + "-data"
            body["billersCode"] = phone
            body["variation_code"] = kw.get("variation_code", "")
            if not body["variation_code"]:
                return outcome(FAILED, "no_plan", "data plan code missing")
        elif service in ("tv", "education"):
            prod = kw.get("network", "")
            if prod not in self.TV and prod not in self.EDU:
                return outcome(FAILED, "no_product", "unknown product")
            if not kw.get("variation_code"):
                return outcome(FAILED, "no_plan", "plan code missing")
            body.update({"serviceID": prod, "variation_code": kw["variation_code"], "billersCode": kw.get("account") or phone})
            if prod in ("dstv", "gotv"):
                body["subscription_type"] = "renew" if kw.get("subscription_type") == "renew" else "change"
            if service == "education" and prod != "jamb":
                body["quantity"] = int(kw.get("quantity") or 1)
                body.pop("billersCode", None)
        elif service == "insurance":
            prod = kw.get("network", "")
            extra = kw.get("extra") or {}
            if prod not in self.INSURANCE or not kw.get("variation_code"):
                return outcome(FAILED, "no_plan", "insurance product or cover type missing")
            missing = [f for f in self.INSURANCE_FIELDS if not str(extra.get(f) or "").strip()]
            if missing:
                return outcome(FAILED, "no_details", "missing: " + ", ".join(missing))
            body.update({"serviceID": prod, "variation_code": kw["variation_code"], "billersCode": str(extra["Plate_Number"])})
            body.update({f: str(extra[f]).strip()[:80] for f in self.INSURANCE_FIELDS})
        else:
            sid = self._disco_map().get(kw.get("disco", ""))
            if not sid:
                return outcome(FAILED, "no_disco", "unknown electricity company")
            body.update({"serviceID": sid, "billersCode": kw.get("account", ""),
                         "variation_code": "postpaid" if str(kw.get("meter_type", "prepaid")).lower().startswith("post") else "prepaid"})
        try:
            r = self.http.post(self.base + "/pay", json=body, headers=self._post_headers(), timeout=(5, 25))
        except requests.RequestException as e:
            return _http_error_outcome(e)
        if r.status_code in (401, 403):
            return outcome(FAILED, f"http_{r.status_code}", "provider rejected our credentials", fault=True)
        try:
            j = r.json()
        except Exception:
            return outcome(PENDING, f"http_{r.status_code}", "unreadable answer", fault=True)
        return self._parse(j, r.status_code)

    def requery(self, request_id):
        try:
            r = self.http.post(self.base + "/requery", json={"request_id": request_id}, headers=self._post_headers(), timeout=(5, 20))
            j = r.json()
        except requests.RequestException as e:
            return outcome(PENDING, "no_response", f"requery failed: {type(e).__name__}")
        except Exception:
            return outcome(PENDING, "unreadable", "requery unreadable")
        return self._parse(j, r.status_code, requery=True)

    @staticmethod
    def _delivery(j, content):
        """What the customer must receive: electricity token, WAEC serial+PIN, JAMB PIN, insurance certificate link, voucher."""
        def get(k):
            return j.get(k) or content.get(k)
        cards = get("cards")
        if isinstance(cards, list) and cards:
            parts = []
            for c in cards:
                if isinstance(c, dict):
                    parts.append("Serial: %s  PIN: %s" % (c.get("Serial") or c.get("serial") or "-", c.get("Pin") or c.get("pin") or "-"))
            if parts:
                return " | ".join(parts)[:280]
        for k in ("purchased_code", "token", "Token", "Pin", "certUrl"):
            v = get(k)
            if v:
                return re.sub(r"^\s*(token|pin)\s*:?\s*", "", str(v), flags=re.I).strip()[:280]
        toks = get("tokens")
        if isinstance(toks, list) and toks:
            return " | ".join(str(t) for t in toks)[:280]
        return ""

    def _parse(self, j, http_status, requery=False):
        code = str(j.get("code") or j.get("response_description") or "")
        content = j.get("content") or {}
        tx = content.get("transactions") if isinstance(content, dict) else None
        tx = tx if isinstance(tx, dict) else {}
        status = str(tx.get("status") or "").lower()
        ref = tx.get("transactionId") or j.get("requestId") or ""
        token = self._delivery(j, content if isinstance(content, dict) else {})
        if code == "000":
            if status == "delivered":
                return outcome(SUCCESS, code, "delivered", ref, token, raw=j)
            if status in ("failed", "reversed", "rejected"):
                return outcome(FAILED, code, f"provider says {status}", ref, fault=True, raw=j)
            return outcome(PENDING, code, status or "processing", ref, token, raw=j)      # initiated / pending / unknown
        if requery and code == "015":                                                    # they have no such request id
            return outcome(PENDING, "015", "provider has no record yet", raw=j)
        if code in self.PENDING_CODES:
            return outcome(PENDING, code, j.get("response_description", "processing"), ref, raw=j)
        if code in self.DEFINITE_FAIL:
            return outcome(FAILED, code, j.get("response_description", "failed"), ref, fault=code not in self.USER_FAULT, raw=j)
        return outcome(PENDING, code or f"http_{http_status}", "unrecognised answer: treated as pending", ref, fault=True, raw=j)


class FlutterwaveAdapter(Adapter):
    """Flutterwave Bill Payments (v3). The public page confirms the request body (country, customer_id, amount, optional
    reference) and that the first answer is 'pending' with the final result by webhook / status check. It does NOT show the
    URL paths, and the biller/item codes are account-specific, so they are configuration, not guesses:
        FLW_SECRET_KEY            (falls back to FLUTTERWAVE_SECRET_KEY, which the app already uses for payments)
        FLW_BILL_PAY_URL          e.g. https://api.flutterwave.com/v3/billers/{biller_code}/items/{item_code}/payment
        FLW_BILL_STATUS_URL       e.g. https://api.flutterwave.com/v3/bills/{reference}
        FLW_PRODUCTS              {"airtime:mtn":{"biller_code":"...","item_code":"..."}, "electricity:ikeja":{...}, ...}
    Copy the exact URLs and codes from your Flutterwave dashboard / API reference. The adapter stays OFF until all are set,
    and supports only the products listed in FLW_PRODUCTS."""
    name = "flutterwave"
    services = ("airtime", "data", "electricity")

    def __init__(self):
        self.http = self.new_http()

    def _key(self):
        return os.getenv("FLW_SECRET_KEY") or os.getenv("FLUTTERWAVE_SECRET_KEY") or ""

    def _products(self):
        try:
            return json.loads(os.getenv("FLW_PRODUCTS", "") or "{}")
        except Exception:
            return {}

    def configured(self):
        return bool(self._key() and os.getenv("FLW_BILL_PAY_URL") and os.getenv("FLW_BILL_STATUS_URL") and self._products())

    def _product(self, service, network="", disco=""):
        return self._products().get(f"{service}:{network or disco}")

    def supports(self, service, network):
        return service in self.services and bool(self._products())

    def _h(self):
        return {"Authorization": "Bearer " + self._key(), "Content-Type": "application/json"}

    def make_request_id(self, reference):
        return re.sub(r"[^A-Za-z0-9_-]", "", str(reference))[:60]

    def buy(self, service, request_id, **kw):
        prod = self._product(service, kw.get("network", ""), kw.get("disco", ""))
        if not prod:
            return outcome(FAILED, "no_product", "product not configured")
        customer = kw.get("account") if service == "electricity" else kw.get("phone")
        url = os.getenv("FLW_BILL_PAY_URL").format(biller_code=prod.get("biller_code", ""), item_code=prod.get("item_code", ""))
        body = {"country": "NG", "customer_id": customer, "amount": float(kw["amount"]), "reference": request_id}
        try:
            r = self.http.post(url, json=body, headers=self._h(), timeout=(5, 25))
        except requests.RequestException as e:
            return _http_error_outcome(e)
        if r.status_code in (401, 403):
            return outcome(FAILED, f"http_{r.status_code}", "provider rejected our credentials", fault=True)
        try:
            j = r.json()
        except Exception:
            return outcome(PENDING, f"http_{r.status_code}", "unreadable answer", fault=True)
        return self._parse(j, r.status_code)

    def requery(self, request_id):
        try:
            r = self.http.get(os.getenv("FLW_BILL_STATUS_URL").format(reference=request_id), headers=self._h(), timeout=(5, 20))
            return self._parse(r.json(), r.status_code)
        except requests.RequestException as e:
            return outcome(PENDING, "no_response", f"requery failed: {type(e).__name__}")
        except Exception:
            return outcome(PENDING, "unreadable", "requery unreadable")

    def _parse(self, j, http_status):
        data = j.get("data") if isinstance(j.get("data"), dict) else {}
        top = str(j.get("status") or "").lower()
        inner = str(data.get("status") or data.get("transaction_status") or "").lower()
        ref = data.get("flw_ref") or data.get("tx_ref") or data.get("reference") or ""
        token = data.get("recharge_token") or ""
        extra = data.get("extra")
        if not token and extra and re.search(r"\d{8,}", str(extra)):
            token = str(extra)
        if inner in ("successful", "success", "completed", "delivered") or (top == "success" and inner in ("successful", "success")):
            return outcome(SUCCESS, "success", "delivered", ref, token, raw=j)
        if inner in ("failed", "reversed", "cancelled", "error") or top == "error":
            return outcome(FAILED, inner or top, str(j.get("message", "failed")), ref, fault=http_status >= 500 or "balance" in str(j.get("message", "")).lower(), raw=j)
        if top == "success":
            return outcome(PENDING, "pending", "accepted, awaiting final status", ref, token, raw=j)   # create answers 'pending' first
        return outcome(PENDING, f"http_{http_status}", "unrecognised answer: treated as pending", ref, fault=True, raw=j)


class MonnifyBillsAdapter(Adapter):
    """Monnify Bills Payment as a full supplier, like VTpass: airtime, data bundles, cable TV, education pins and electricity.
    Flow from their docs: validate-customer (smartcards, meters, JAMB profiles) -> vend (our reference) -> requery by reference.
    vendStatus SUCCESS / FAILED / IN_PROGRESS. IN_PROGRESS and anything unclear is PENDING, so the router never fails over
    and never refunds while the answer is unknown.

    Switches:
        MONNIFY_BILLS_ENABLED=true   makes the supplier available (also needs the Monnify keys). Off by default.
        Admin > Provider Routing > "Service suppliers" chooses, per service, VTpass or Monnify (airtime can also be Auto).
        MONNIFY_PRODUCTS             optional JSON overrides {"airtime:mtn":"11","electricity:ikeja:prepaid":"123"}
        MONNIFY_WALLET_ACCOUNT       wallet account number, to show the balance in Admin
    Billers and products are found from Monnify's lists by name and cached for an hour. Plan codes shown to customers are
    Monnify's own product codes, so a service uses ONE supplier at a time (the router never mixes catalogues)."""
    name = "monnify"
    services = ("airtime", "data", "tv", "education", "electricity")
    NETS = {"mtn": r"mtn", "airtel": r"airtel", "glo": r"\bglo", "9mobile": r"9mobile|etisalat"}
    TV = {"dstv": r"dstv", "gotv": r"gotv", "startimes": r"startime", "showmax": r"showmax"}
    EDU = {"waec": r"waec", "waec-registration": r"waec", "jamb": r"jamb"}
    USER_HINTS = ("invalid", "not found", "incorrect", "does not exist", "minimum", "maximum", "not valid", "wrong")

    def __init__(self):
        self._cache = {}

    @staticmethod
    def _m():
        import net365_monnify as m
        return m

    def configured(self):
        try:
            return self._m().bills_enabled()
        except Exception:
            return False

    def supports(self, service, network):
        if service in ("airtime", "data"):
            return network in self.NETS
        if service == "tv":
            return network in self.TV
        if service == "education":
            return network in self.EDU
        return service == "electricity"

    def make_request_id(self, reference):
        return "BP-" + re.sub(r"[^A-Za-z0-9_-]", "", str(reference))[:58]

    def balance(self):
        try:
            return self._m().bills_balance()
        except Exception:
            return None

    # ---- catalogue (cached)
    def _cached(self, key, fn, ttl=3600):
        """Cache for an hour. If Monnify errors (their sandbox sometimes answers 504), keep serving the last good list and do not
        ask again for 45 seconds, so a flaky catalogue never slows every page or empties the screens."""
        now = time.time()
        hit = self._cache.get(key)
        if hit and now - hit[0] < ttl:
            return hit[1]
        bad = self._cache.get("!" + key)
        if bad and now - bad < 45:
            if hit:
                return hit[1]
            raise RuntimeError("monnify catalogue temporarily unavailable")
        try:
            val = fn()
        except Exception:
            self._cache["!" + key] = now
            if hit:
                return hit[1]
            raise
        self._cache.pop("!" + key, None)
        self._cache[key] = (now, val)
        return val

    def _all_billers(self):
        return self._cached("billers", lambda: self._m().bills_billers(None))

    def _products(self, biller_code):
        return self._cached("p:" + str(biller_code), lambda: self._m().bills_products(biller_code))

    def _products_for(self, pattern):
        """Every product of every biller whose code or name matches the pattern."""
        rx = re.compile(pattern, re.I)
        rows, seen = [], set()
        for b in self._all_billers():
            code = re.sub(r"^biller-", "", str(b.get("code") or ""), flags=re.I)
            if rx.search(code) or rx.search(str(b.get("name") or "")):
                for p in self._products(b["code"]):
                    if str(p.get("code")) not in seen:
                        seen.add(str(p.get("code")))
                        rows.append(p)
        return rows

    @staticmethod
    def _cats(p):
        # Monnify returns "category" (one object); the docs sample shows "categories" (a list). Accept both.
        items = list(p.get("categories") or []) + [p.get("category")]
        return {str(c.get("code", "")).upper() for c in items if isinstance(c, dict)}

    @staticmethod
    def _override(key):
        try:
            return (json.loads(os.getenv("MONNIFY_PRODUCTS", "") or "{}") or {}).get(key)
        except Exception:
            return None

    @staticmethod
    def _priced(rows):
        out = []
        for p in rows:
            try:
                price = float(p.get("price"))
            except (TypeError, ValueError):
                continue
            if price > 0:
                out.append({"code": str(p["code"]), "name": str(p.get("name", "")), "price": price})
        return sorted(out, key=lambda x: (x["price"], x["name"]))

    # ---- what customers are offered (same shapes as VTpass: [{code, name, price}])
    def plans(self, network):
        rx = self.NETS.get(network)
        if not rx:
            return []
        return self._priced([p for p in self._products_for(rx) if any("DATA" in c for c in self._cats(p))])

    def catalog(self, product):
        if product in self.TV:
            return self._priced([p for p in self._products_for(self.TV[product])])
        if product in self.EDU:
            rows = self._products_for(self.EDU[product])
            reg = product == "waec-registration"
            if product != "jamb":
                rows = [p for p in rows if ("regist" in str(p.get("name", "")).lower()) == reg]
            return self._priced(rows)
        return []

    # Monnify's electricity product codes look like product-<disco>-pre / -post (their sandbox examples: product-ikedc-pre,
    # product-aedc-post). Used only when the biller list cannot be loaded; a wrong guess is caught by the meter validation.
    DISCO_STEM = {"ikeja": "ikedc", "eko": "ekedc", "abuja": "aedc", "ibadan": "ibedc", "enugu": "eedc", "benin": "bedc",
                  "aba": "apl", "jos": "jedc", "kaduna": "kaedco", "kano": "kedco", "portharcourt": "phedc", "yola": "yedc"}

    def _static_discos(self):
        return [{"key": k, "label": VTpassAdapter.DISCO_LABEL.get(k, k.title())} for k in self.DISCO_STEM]

    def list_discos(self):
        try:
            billers = self._all_billers()
        except Exception as e:
            log.warning("monnify biller list unavailable (%s): offering the standard electricity companies", str(e)[:100])
            return self._static_discos()
        out = {}
        for b in billers:
            nm = str(b.get("name") or b.get("code") or "")
            key = disco_for(nm)
            cats = {str(c.get("code", "")).upper() for c in (b.get("categories") or [])}
            if key and (any(w in c for c in cats for w in ("ELECTRIC", "POWER")) or re.search(r"electric|edc|power|disco", nm, re.I)):
                out.setdefault(key, {"key": key, "label": re.sub(r"\s*(pre|post)paid\s*$", "", nm, flags=re.I)}) 
        return list(out.values()) or self._static_discos()

    def _meter_product(self, disco, meter_type):
        post = str(meter_type).lower().startswith("post")
        mt, suffix = ("postpaid", "post") if post else ("prepaid", "pre")
        ov = self._override(f"electricity:{disco}:{mt}")
        if ov:
            return {"code": str(ov), "priceType": "OPEN", "_override": True}
        try:
            billers = self._all_billers()
        except Exception:
            billers = []
        for b in billers:
            if disco_for(b.get("name") or b.get("code")) == disco:
                # Monnify lists prepaid and postpaid as separate billers: never use the other kind.
                other = r"prepaid|-pre$" if post else r"postpaid|-post$"
                if any(re.search(other, str(b.get(k) or "").lower()) for k in ("name", "code")):
                    continue
                prods = self._products(b["code"])
                hit = [p for p in prods if mt in str(p.get("name", "")).lower()
                       or re.search(r"[-_]%s$" % suffix, str(p.get("code", "")).lower())]
                if hit:
                    return hit[0]
                if len(prods) == 1:
                    return prods[0]
        stem = self.DISCO_STEM.get(disco)
        if stem:                                      # catalogue unavailable or silent: fall back to the documented code pattern
            return {"code": f"product-{stem}-{suffix}", "priceType": "OPEN", "_override": True}
        return None

    def _find_product(self, service, kw):
        """The Monnify product (dict with at least 'code') for an open-price order (airtime / electricity), or None."""
        if service == "airtime":
            net = kw.get("network", "")
            ov = self._override(f"airtime:{net}")
            if ov:
                return {"code": str(ov), "priceType": "OPEN", "_override": True}
            for p in self._products_for(self.NETS.get(net, r"$^")):
                if "AIRTIME" in self._cats(p) and str(p.get("priceType", "")).upper() == "OPEN":
                    return p
            return None
        return self._meter_product(kw.get("disco", ""), kw.get("meter_type", "prepaid"))

    @staticmethod
    def _amount_problem(p, amount):
        if p.get("_override"):
            return ""
        try:
            if str(p.get("priceType", "")).upper() == "FIXED" and p.get("price") is not None and abs(float(p["price"]) - amount) > 0.01:
                return f"this product costs exactly {p['price']}"
            if p.get("minAmount") is not None and amount < float(p["minAmount"]):
                return f"minimum is {p['minAmount']}"
            if p.get("maxAmount") is not None and amount > float(p["maxAmount"]):
                return f"maximum is {p['maxAmount']}"
        except (TypeError, ValueError):
            pass
        return ""

    # ---- verifying customers before they pay
    def _validate(self, code, customer):
        """-> (ok, body, message, unavailable). No money moves here."""
        try:
            st, j = self._m().bills_validate(code, customer)
        except Exception:
            return False, {}, "Could not reach the verification service. Please try again.", True
        rb = (j or {}).get("responseBody") if isinstance((j or {}).get("responseBody"), dict) else {}
        if not ((j or {}).get("requestSuccessful") and rb):
            return False, {}, str((j or {}).get("responseMessage") or "Could not verify this number.")[:160], st in (401, 403) or st >= 500
        return True, rb, "", False

    def verify(self, product, billers_code, variation_code=""):
        code = str(variation_code or "")
        if not code:
            rows = self.catalog(product)
            code = rows[0]["code"] if rows else ""
        if not code:
            return {"ok": False, "unavailable": True, "message": "Could not verify this number right now."}
        ok, rb, msg, unavailable = self._validate(code, str(billers_code))
        if not ok:
            return {"ok": False, "unavailable": unavailable, "message": msg}
        name = str(rb.get("customerName") or "").strip()
        if not name:
            return {"ok": False, "message": "Could not verify this number."}
        return {"ok": True, "name": name, "status": "", "due_date": "", "bouquet": "", "renewal_amount": None, "balance": None, "message": ""}

    def verify_meter(self, disco, meter, meter_type="prepaid"):
        try:
            prod = self._meter_product(disco, meter_type)
        except Exception:
            return {"ok": False, "unavailable": True, "message": "Could not reach the verification service. Please try again."}
        if not prod:
            return {"ok": False, "message": "This electricity company is not available right now."}
        ok, rb, msg, unavailable = self._validate(prod["code"], str(meter))
        if not ok:
            return {"ok": False, "unavailable": unavailable, "message": msg}
        return {"ok": True, "name": str(rb.get("customerName") or "").strip(), "address": "", "min_amount": None, "message": ""}

    # ---- buying
    def buy(self, service, request_id, **kw):
        m = self._m()
        try:
            amount = round(float(kw.get("amount")), 2)
        except (TypeError, ValueError):
            return outcome(FAILED, "bad_amount", "invalid amount")
        net = kw.get("network", "")
        if service in ("airtime", "data"):
            customer = str(kw.get("phone") or "").strip()
        elif service == "electricity":
            customer = str(kw.get("account") or "").strip()
        else:
            customer = str(kw.get("account") or kw.get("phone") or "").strip()
        if amount <= 0 or not customer:
            return outcome(FAILED, "bad_order", "amount or customer number missing")
        try:
            if service in ("data", "tv", "education"):
                if service == "education" and int(kw.get("quantity") or 1) > 1:
                    return outcome(FAILED, "quantity", "Monnify sells one PIN per order")
                code = str(kw.get("variation_code") or "")
                plans = self.plans(net) if service == "data" else self.catalog(net)
                plan = next((p for p in plans if p["code"] == code), None)
                if not plan:
                    return outcome(FAILED, "no_plan", "plan not found at Monnify")
                prod = {"code": code, "priceType": "FIXED", "price": plan["price"]}
            else:
                prod = self._find_product(service, kw)
        except Exception as e:                       # nothing has been sent to Monnify's vend: a definite failure
            log.warning("monnify catalogue lookup failed: %s", str(e)[:160])
            return outcome(FAILED, "catalog_error", "could not load Monnify products", fault=True)
        if not prod or not prod.get("code"):
            return outcome(FAILED, "no_product", "no matching Monnify product")
        bad = self._amount_problem(prod, amount)
        if bad:
            return outcome(FAILED, "amount_rejected", bad)
        code = str(prod["code"])

        vref = None
        if service in ("tv", "electricity") or (service == "education" and net == "jamb"):
            ok, rb, msg, unavailable = self._validate(code, customer)       # validation only: no money has moved
            if not ok:
                return outcome(FAILED, "validate_failed", msg, fault=unavailable)
            instr = rb.get("vendInstruction") if isinstance(rb.get("vendInstruction"), dict) else {}
            if instr.get("requireValidationRef"):
                vref = rb.get("validationReference") or instr.get("validationReference")
                if not vref:
                    return outcome(FAILED, "no_validation_ref", "Monnify asked for a validation reference but sent none", fault=True)

        body = {"amount": amount, "customerId": customer, "productCode": code, "reference": request_id}
        if vref:
            body["validationReference"] = vref
        if service not in ("airtime", "data") and kw.get("phone"):
            body["phoneNumber"] = kw["phone"]
        try:
            st, j = m.bills_vend(body)
        except requests.RequestException as e:
            return _http_error_outcome(e)
        except RuntimeError:                         # could not even log in: the order was never sent
            return outcome(FAILED, "auth", "could not sign in to Monnify", fault=True)
        return self._parse(j if isinstance(j, dict) else {}, st, service)

    def requery(self, request_id):
        try:
            st, j = self._m().bills_requery(request_id)
        except requests.RequestException as e:
            return outcome(PENDING, "no_response", f"requery failed: {type(e).__name__}")
        except Exception:
            return outcome(PENDING, "unreadable", "requery unreadable")
        return self._parse(j if isinstance(j, dict) else {}, st, "", requery=True)

    @staticmethod
    def _delivery(rb):
        """Electricity token / exam PIN if Monnify returns one. The docs sample shows none, so look for any token-like field."""
        low = {str(k).lower(): v for k, v in rb.items() if isinstance(v, (str, int)) and v}
        if low.get("serial") and low.get("pin"):
            return ("Serial: %s  PIN: %s" % (low["serial"], low["pin"]))[:280]

        def walk(o, depth=0):
            if depth > 3:
                return ""
            if isinstance(o, dict):
                for k, v in o.items():
                    lk = str(k).lower()
                    if v and isinstance(v, (str, int)) and ("token" in lk or lk in ("pin", "purchasedcode", "rechargepin", "voucher")):
                        return str(v)
                for v in o.values():
                    r = walk(v, depth + 1)
                    if r:
                        return r
            elif isinstance(o, list):
                for v in o:
                    r = walk(v, depth + 1)
                    if r:
                        return r
            return ""
        return re.sub(r"^\s*(token|pin)\s*:?\s*", "", walk(rb), flags=re.I).strip()[:280]

    def _parse(self, j, http_status, service="", requery=False):
        rb = j.get("responseBody") if isinstance(j.get("responseBody"), dict) else {}
        vs = str(rb.get("vendStatus") or "").upper()
        ref = rb.get("transactionReference") or ""
        msg = str(rb.get("description") or j.get("responseMessage") or "")
        if vs == "SUCCESS":
            token = self._delivery(rb)
            if service in ("electricity", "education") and not token:
                log.warning("monnify %s vend succeeded but no token/PIN field found; response keys: %s", service, sorted(rb.keys()))
            return outcome(SUCCESS, "SUCCESS", msg or "delivered", ref, token, raw=j)
        if vs in ("FAILED", "FAILURE", "REVERSED", "REJECTED"):
            user_side = any(h in msg.lower() for h in self.USER_HINTS)
            return outcome(FAILED, vs, msg or "failed", ref, fault=not user_side, raw=j)
        if vs:                                       # IN_PROGRESS, PENDING, anything not final
            return outcome(PENDING, vs, msg or "processing", ref, raw=j)
        # no vendStatus: judge by the HTTP answer
        if http_status in (401, 403):
            return outcome(FAILED, f"http_{http_status}", "Monnify rejected our credentials or access", fault=True, raw=j)
        if requery:
            return outcome(PENDING, f"http_{http_status}", "Monnify has no final answer yet", raw=j)
        if j.get("requestSuccessful") is False and 400 <= http_status < 500:
            low = msg.lower()
            if "duplicate" in low or "already" in low or ("exist" in low and "reference" in low):
                return outcome(PENDING, f"http_{http_status}", "reference already used at Monnify: checking", raw=j)
            return outcome(FAILED, f"http_{http_status}", msg or "Monnify refused the order",
                           fault=("balance" in low or "insufficient" in low), raw=j)
        return outcome(PENDING, f"http_{http_status}", "unrecognised answer: treated as pending", fault=True, raw=j)


class StubAdapter(Adapter):
    """A slot for a provider whose API details we do not have yet (Interswitch, Onafriq...). Never configured, never routed."""
    def __init__(self, name):
        self.name = name


def _registry():
    if "adapters" not in _d:
        _d["adapters"] = {a.name: a for a in (VTpassAdapter(), FlutterwaveAdapter(), MonnifyBillsAdapter(), StubAdapter("interswitch"), StubAdapter("onafriq"))}
    return _d["adapters"]


# ------------------------------------------------------------------------------------------- which processor serves which service
# One place decides this for every channel (website, mobile, Telegram, WhatsApp). Per service the admin picks a MODE:
#     default        the built-in order (VTpass first; airtime tries Reloadly first)
#     auto           best effort: the healthiest working processor, falling back automatically
#     <processor>    vtpass / monnify / reloadly / any processor added later: that one first
# A processor switched OFF, not set up, paused by its breaker or with an empty catalogue is skipped, so a service never goes dark
# just because the chosen processor is unavailable. Plan codes belong to one processor (VTpass "mtn-100mb-1000" is not Monnify
# "19523"), so data / TV / education / electricity show and buy through ONE processor at a time; airtime has no codes, so the
# router may rank several and fail over after a definite failure.
TV_PRODUCTS = ("dstv", "gotv", "startimes", "showmax")
EDU_PRODUCTS = ("waec", "waec-registration", "jamb")
INSURANCE_PRODUCTS = ("ui-insure",)
SUPPLIER_SERVICES = ("airtime", "data", "tv", "education", "electricity")
CODE_BOUND = ("data", "tv", "education", "electricity")
SUPPLIERS = ("vtpass", "monnify")                       # kept for older callers; new processors need no change here
PREFERRED = ("vtpass", "monnify")                       # default preference among the Nigerian processors; others follow in registry order
SERVICE_LABEL = {"airtime": "Airtime", "data": "Data bundles", "tv": "Cable TV", "education": "Exam pins (WAEC / JAMB)", "electricity": "Electricity"}
PROCESSOR_LABEL = {"vtpass": "VTpass", "monnify": "Monnify", "reloadly": "Reloadly", "flutterwave": "Flutterwave bills",
                   "interswitch": "Interswitch", "onafriq": "Onafriq"}


def _routing():
    try:
        import net365_routing as r
        return r
    except Exception:
        return None


def service_of(product):
    p = str(product or "").lower()
    if p in TV_PRODUCTS:
        return "tv"
    if p in EDU_PRODUCTS:
        return "education"
    if p in INSURANCE_PRODUCTS:
        return "insurance"
    return ""


def adapter_serves(a, service):
    """Can this adapter sell this service, including showing its own catalogue where the service needs one?"""
    if not a or isinstance(a, StubAdapter):
        return False
    if service == "airtime":
        return "airtime" in a.services
    if service == "data":
        return hasattr(a, "plans")
    if service in ("tv", "education"):
        return hasattr(a, "catalog")
    if service == "electricity":
        return hasattr(a, "verify_meter")
    if service == "insurance":
        return a.name == "vtpass"
    return False


def _processor_names():
    reg = _registry()
    return [n for n in PREFERRED if n in reg] + [n for n in reg if n not in PREFERRED]


def mode_options(service):
    """Modes the admin may pick for this service: default, auto, and every processor able to serve it."""
    out = ["default", "auto"]
    out += [n for n in _processor_names() if adapter_serves(_registry().get(n), service)]
    rt = _routing()
    if rt and service in getattr(rt, "CAPABLE", {}).get("reloadly", ()):
        out.append("reloadly")
    return out


def _manual_block(provider, service):
    """Manual lock / maintenance from net365_orchestration (False when that module is not loaded)."""
    try:
        import net365_orchestration as orch
        return orch.blocked(provider, service)
    except Exception:
        return False


def supplier_for(service):
    """The mode the admin saved for this service ('default' when nothing is saved or the saved mode no longer exists)."""
    if service not in SUPPLIER_SERVICES:
        return "default"
    try:
        _ensure_schema()
        c = _conn()
        try:
            r = c.execute("SELECT supplier FROM service_supplier WHERE service = ?", (service,)).fetchone()
        finally:
            c.close()
    except Exception:
        return "default"
    mode = r["supplier"] if r else "default"
    try:
        import net365_orchestration as orch
        mode = orch.locked_to(service) or mode
    except Exception:
        pass
    return mode if mode in mode_options(service) else "default"


# Which processors recently came back empty-handed for a service (e.g. a catalogue that errored). They go to the back of the line
# for a minute and a half, so one flaky processor does not take a whole service down while another one works.
_degraded = {}


def _is_degraded(name, service):
    t = _degraded.get((name, service))
    return bool(t and time.time() - t < 90)


def _mark_degraded(name, service, bad):
    if bad:
        _degraded[(name, service)] = time.time()
    else:
        _degraded.pop((name, service), None)


def router_candidates(service):
    """Processors that can serve this service right now: switched on, set up, breaker closed. Healthy first, in default order."""
    good, slow = [], []
    for n in _processor_names():
        a = _registry().get(n)
        if adapter_serves(a, service) and provider_ready(n) and not _manual_block(n, service):
            (slow if _is_degraded(n, service) else good).append(n)
    return good + slow


def active_supplier(service):
    """The processor whose catalogue customers see, and who sells, for a code-bound service (best effort: never a dead one if
    another works). For airtime it is only the preferred one."""
    if service == "insurance" or service not in SUPPLIER_SERVICES:
        return "vtpass"
    mode = supplier_for(service)
    cands = router_candidates(service)
    good = [c for c in cands if not _is_degraded(c, service)]
    if mode in good:
        return mode
    if good:
        return good[0]
    if mode in cands:
        return mode
    if cands:
        return cands[0]
    return mode if mode in _registry() else "vtpass"          # nothing works: report the choice so the gate says off / soon


def effective_order(service):
    """Processors in the order they will be tried, for the admin screen."""
    rt = _routing()
    cands = router_candidates(service)
    mode = supplier_for(service)
    if service in CODE_BOUND:
        first = active_supplier(service)
        slot = [first] if first in cands else []
    else:
        slot = ([mode] if mode in cands else []) + [c for c in cands if c != mode]
    if not rt:
        return slot
    out = []
    for p in rt.order(service):
        out.extend(slot if p == "vtpass" else [p])
    return out


def set_supplier(service, mode, who="admin"):
    """-> (ok, message). Saves the mode and keeps the old Reloadly-vs-router routing in step with it."""
    if service not in SUPPLIER_SERVICES or mode not in mode_options(service):
        return False, "unknown service or mode"
    a = _registry().get(mode)
    if a is not None and not a.configured():
        return False, (f"{PROCESSOR_LABEL.get(mode, mode)} is not set up on the server yet "
                       + ("(MONNIFY_BILLS_ENABLED=true and the Monnify keys)." if mode == "monnify" else "(its keys)."))
    _ensure_schema()
    c = _conn()
    try:
        c.execute("INSERT INTO service_supplier (service, supplier, updated_at) VALUES (?,?,?) "
                  "ON CONFLICT(service) DO UPDATE SET supplier = excluded.supplier, updated_at = excluded.updated_at",
                  (service, mode, _s(_now())))
        c.commit()
    finally:
        c.close()
    rt = _routing()
    if rt:                                    # the Reloadly-first / router-first decision lives in net365_routing
        try:
            rt.set_mode(service, {"default": "default", "auto": "auto", "reloadly": "reloadly"}.get(mode, "vtpass"), who)
        except Exception as e:
            log.warning("could not sync routing mode: %s", e)
    _plan_cache.clear()
    _cat_cache.clear()
    log.warning("PROCESSORS: %s mode set to %s by %s", service, mode, who)
    return True, "ok"


def provider_switch(name):
    """Is this provider switched ON in admin (ignores keys and the breaker)? Fails open."""
    try:
        _ensure_schema()
        return bool(_setting(name)[0])
    except Exception:
        return True


def svc_switch_on(service):
    """Is the processor that currently serves this service switched ON in admin? (keys, breaker and the router flag ignored.)"""
    return provider_switch(active_supplier(service))


def svc_ready(service):
    """Can customers be offered this service right now through some working processor?"""
    if not enabled():
        return False
    return bool(router_candidates(service)) if service in SUPPLIER_SERVICES else provider_ready("vtpass")


def _adapter_for(service):
    a = _registry().get("vtpass" if service == "insurance" else active_supplier(service))
    return a if a and a.configured() else None


def _reloadly_state():
    rt = _routing()
    if not rt:
        return None
    return {"id": "reloadly", "label": "Reloadly", "kind": "live",
            "configured": bool(os.getenv("RELOADLY_CLIENT_ID") and os.getenv("RELOADLY_CLIENT_SECRET")),
            "switched_on": rt.switched_on("reloadly"), "paused": _breaker_open("reloadly"), "balance": None,
            "services": sorted(rt.CAPABLE.get("reloadly", ())), "stats": rt.stats("reloadly")}


def processors_overview():
    """Every processor with its switch, and per service the mode, what is actually serving and the options."""
    procs = []
    rl = _reloadly_state()
    if rl:
        procs.append(rl)
    for n in _processor_names():
        a = _registry()[n]
        planned = isinstance(a, StubAdapter)
        row = {"id": n, "label": PROCESSOR_LABEL.get(n, n.title()), "kind": "planned" if planned else "live",
               "configured": False if planned else bool(a.configured()),
               "switched_on": False if planned else provider_switch(n),
               "paused": False if planned else _breaker_open(n),
               "services": [] if planned else [s for s in SUPPLIER_SERVICES + ("insurance",) if adapter_serves(a, s)],
               "balance": None}
        if not planned and row["configured"]:
            try:
                row["balance"] = a.balance()
            except Exception:
                pass
        procs.append(row)
    services = []
    for svc in SUPPLIER_SERVICES:
        services.append({"service": svc, "label": SERVICE_LABEL[svc], "mode": supplier_for(svc), "effective": effective_order(svc),
                         "options": [{"value": m, "label": {"default": "Default", "auto": "Auto (best effort)"}.get(m, PROCESSOR_LABEL.get(m, m.title())),
                                      "available": m in ("default", "auto") or m == "reloadly" or bool((_registry().get(m) and _registry()[m].configured()))}
                                     for m in mode_options(svc)]})
    return procs, services


def set_processor_switch(pid, enabled_, who="admin", force=False):
    """-> (ok, message, needs_force). Refuses to leave a service with no processor unless force is set."""
    procs, _ = processors_overview()
    row = next((p for p in procs if p["id"] == pid), None)
    if not row or row["kind"] != "live":
        return False, "unknown or not-yet-integrated processor", False
    if not enabled_ and not force:
        stranded = []
        for svc in row["services"]:
            if svc == "insurance":
                continue
            others = [p for p in procs if p["id"] != pid and p["kind"] == "live" and p["configured"] and p["switched_on"] and svc in p["services"]]
            if not others and row["switched_on"]:
                stranded.append(SERVICE_LABEL.get(svc, svc))
        if stranded:
            return False, f"Switching {row['label']} off would leave no processor for: {', '.join(stranded)}.", True
    if pid == "reloadly":
        rt = _routing()
        if not rt or not rt.set_switch("reloadly", enabled_, who):
            return False, "Reloadly switch is unavailable (is net365_routing.py on the server?)", False
    else:
        _save_setting(pid, enabled_)
    _plan_cache.clear()
    _cat_cache.clear()
    log.warning("PROCESSORS: %s switched %s by %s", pid, "ON" if enabled_ else "OFF", who)
    return True, "ok", False


# ------------------------------------------------------------------------------------------- data plan catalogue
_plan_cache = {}
_cat_cache = {}


def data_plans(network, max_age=3600):
    """Cached plan list for a network from the data supplier chosen in admin (1 hour). [] when unavailable."""
    a = _adapter_for("data")
    if not a or not hasattr(a, "plans") or not a.supports("data", network):
        return []
    key = (a.name, network)
    hit = _plan_cache.get(key)
    if hit and time.time() - hit[0] < max_age:
        return hit[1]
    try:
        plans = a.plans(network)
    except Exception as e:
        log.warning("plan list from %s failed: %s", a.name, e)
        plans = []
    if plans:
        _plan_cache[key] = (time.time(), plans)
        _mark_degraded(a.name, "data", False)
        return plans
    if not hit:
        _mark_degraded(a.name, "data", True)     # nothing to show: let another processor take over for a while
    return hit[1] if hit else []          # a stale list beats no list


def find_plan(network, code):
    for p in data_plans(network):
        if p["code"] == str(code):
            return p
    return None


def service_catalog(product, max_age=1800):
    """Cached TV/education/insurance plan list for one product from its chosen supplier ([] when unavailable; stale beats none)."""
    a = _adapter_for(service_of(product))
    if not a or not hasattr(a, "catalog"):
        return []
    key = (a.name, product)
    hit = _cat_cache.get(key)
    if hit and time.time() - hit[0] < max_age:
        return hit[1]
    try:
        rows = a.catalog(product)
    except Exception as e:
        log.warning("catalogue %s from %s failed: %s", product, a.name, e)
        rows = []
    svc = service_of(product)
    if rows:
        _cat_cache[key] = (time.time(), rows)
        _mark_degraded(a.name, svc, False)
        return rows
    if not hit:
        _mark_degraded(a.name, svc, True)
    return hit[1] if hit else []


def find_service_plan(product, code):
    for p in service_catalog(product):
        if p["code"] == str(code):
            return p
    return None


def verify_account(product, billers_code, variation_code=""):
    a = _adapter_for(service_of(product))
    if not a or not hasattr(a, "verify"):
        return {"ok": False, "unavailable": True, "message": "Service not available right now."}
    return a.verify(product, billers_code, variation_code)


def list_discos():
    """Electricity companies the chosen supplier can pay: [{key, label}]. Empty when it is not configured."""
    a = _adapter_for("electricity")
    if not a:
        return []
    if a.name == "vtpass":
        m = a._disco_map()
        return [{"key": k, "label": a.DISCO_LABEL.get(k, k.replace("-", " ").title())} for k in m]
    try:
        return a.list_discos()
    except Exception as e:
        log.warning("electricity list from %s failed: %s", a.name, e)
        return []


def verify_meter(disco, meter, meter_type="prepaid"):
    a = _adapter_for("electricity")
    if not a:
        return {"ok": False, "unavailable": True, "message": "Service not available right now."}
    return a.verify_meter(disco, meter, meter_type)


def vtpass_switch_on():
    """Admin master switch for everything sold through VTpass (Admin > Provider Routing). Default ON; fails open."""
    try:
        _ensure_schema()
        return bool(_setting("vtpass")[0])
    except Exception:
        return True


def provider_ready(name):
    """Is this provider configured, switched on in admin and not paused by its circuit breaker?"""
    a = _registry().get(name)
    if not a or not a.configured():
        return False
    try:
        _ensure_schema()
        on, _ = _setting(name)
        return bool(on) and not _breaker_open(name)
    except Exception:
        return False


# ------------------------------------------------------------------------------------------- storage
def _ensure_schema():
    global _schema_done
    if _schema_done:
        return
    with _lock:
        if _schema_done:
            return
        c = _conn()
        try:
            c.execute("""CREATE TABLE IF NOT EXISTS provider_attempts (
                id INTEGER PRIMARY KEY AUTOINCREMENT, reference TEXT NOT NULL, provider TEXT NOT NULL, service TEXT NOT NULL,
                network TEXT, amount REAL, phone_tail TEXT, request_id TEXT, provider_ref TEXT, status TEXT NOT NULL,
                code TEXT, message TEXT, token TEXT, latency_ms INTEGER, fault INTEGER DEFAULT 0, needs_action INTEGER DEFAULT 0,
                handled INTEGER DEFAULT 0, polls INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT)""")
            c.execute("CREATE TABLE IF NOT EXISTS service_supplier (service TEXT PRIMARY KEY, supplier TEXT NOT NULL, updated_at TEXT)")
            c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_pa_ref_provider ON provider_attempts(reference, provider)")
            c.execute("CREATE INDEX IF NOT EXISTS ix_pa_status ON provider_attempts(status, updated_at)")
            c.execute("""CREATE TABLE IF NOT EXISTS breaker_state (provider TEXT PRIMARY KEY, state TEXT NOT NULL DEFAULT 'closed',
                fails INTEGER DEFAULT 0, level INTEGER DEFAULT 0, open_until REAL DEFAULT 0, trial_until REAL DEFAULT 0,
                reason TEXT, opened_at TEXT, updated_at TEXT)""")
            c.execute("""CREATE TABLE IF NOT EXISTS provider_settings (
                provider TEXT PRIMARY KEY, enabled INTEGER DEFAULT 1, priority REAL DEFAULT 0, updated_at TEXT)""")
            c.commit()
            _schema_done = True
        finally:
            c.close()


def _save_setting(name, on):
    _ensure_schema()
    _, prio = _setting(name)
    c = _conn()
    try:
        c.execute("INSERT INTO provider_settings (provider, enabled, priority, updated_at) VALUES (?,?,?,?) "
                  "ON CONFLICT(provider) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at",
                  (name, 1 if on else 0, prio, _s(_now())))
        c.commit()
    finally:
        c.close()


def _setting(name):
    c = _conn()
    try:
        r = c.execute("SELECT enabled, priority FROM provider_settings WHERE provider = ?", (name,)).fetchone()
        return (bool(r["enabled"]), float(r["priority"] or 0)) if r else (True, 0.0)
    finally:
        c.close()


def _stats(provider, network, hours=24, limit=40):
    """(success_rate, avg_latency_s, sample) over the last finished attempts. Smoothed so a new provider starts neutral."""
    c = _conn()
    try:
        rows = c.execute(
            "SELECT status, fault, latency_ms FROM provider_attempts WHERE provider = ? AND (? = '' OR network = ?) "
            "AND status IN ('success','failed') AND updated_at >= ? AND reference NOT LIKE 'TEST-%' ORDER BY id DESC LIMIT ?",
            (provider, network or "", network or "", _s(_now() - timedelta(hours=hours)), limit)).fetchall()
    finally:
        c.close()
    # a failure that was the customer's data is not the provider's fault
    rows = [r for r in rows if r["status"] == "success" or r["fault"]]
    n = len(rows)
    ok = sum(1 for r in rows if r["status"] == "success")
    lat = [r["latency_ms"] for r in rows if r["latency_ms"]]
    return (ok + 2) / (n + 3), (sum(lat) / len(lat) / 1000.0 if lat else 3.0), n


def _discount_pct(name):
    try:
        return float(os.getenv(f"PROVIDER_DISCOUNT_PCT_{name.upper()}", "0") or 0)
    except ValueError:
        return 0.0


def _is_testing(name):
    """True while an admin test order is being sent to this processor."""
    try:
        import net365_orchestration as orch
        return orch.testing(name)
    except Exception:
        return False


# ------------------------------------------------------------------------------------------- circuit breaker
# One shared state in the database (every server worker sees the same), with three states:
#   closed     normal. A run of definite failures opens it.
#   open       no customer order goes to it. The wait grows each time a trial fails: 3 min, 9 min, 30 min.
#   half_open  the wait is over: exactly ONE order is let through as a trial. Delivered -> closed. Failed -> open again, longer.
# Only definite provider failures count. Timeouts and unknown outcomes never open it and never close it.
# Admin test orders (TEST- references) never touch it.
def _ladder():
    base = int(os.getenv("PROVIDER_BREAKER_SECONDS", "180"))
    return [base, base * 3, base * 10]        # 3 min, 9 min, 30 min


TRIAL_SECONDS = int(os.getenv("PROVIDER_BREAKER_TRIAL_SECONDS", "120"))
_bk_cache = {}


def _bk(name, fresh=False):
    hit = _bk_cache.get(name)
    if hit and not fresh and time.time() - hit[0] < 2:
        return hit[1]
    row = {"state": "closed", "fails": 0, "level": 0, "open_until": 0.0, "trial_until": 0.0, "reason": ""}
    try:
        _ensure_schema()
        c = _conn()
        try:
            r = c.execute("SELECT state, fails, level, open_until, trial_until, reason FROM breaker_state WHERE provider = ?", (name,)).fetchone()
        finally:
            c.close()
        if r:
            row = dict(zip(("state", "fails", "level", "open_until", "trial_until", "reason"), tuple(r)))
    except Exception:
        b = _breaker.get(name)
        if b:
            row.update(state="open" if b["open_until"] > time.time() else "closed", open_until=b["open_until"])
    _bk_cache[name] = (time.time(), row)
    return row


def _bk_write(name, **f):
    _ensure_schema()
    cols = ("state", "fails", "level", "open_until", "trial_until", "reason", "opened_at")
    cur = dict(_bk(name, fresh=True))
    cur.update(f)
    c = _conn()
    try:
        c.execute("INSERT INTO breaker_state (provider, state, fails, level, open_until, trial_until, reason, opened_at, updated_at) "
                  "VALUES (?,?,?,?,?,?,?,?,?) ON CONFLICT(provider) DO UPDATE SET state=excluded.state, fails=excluded.fails, "
                  "level=excluded.level, open_until=excluded.open_until, trial_until=excluded.trial_until, reason=excluded.reason, "
                  "opened_at=excluded.opened_at, updated_at=excluded.updated_at",
                  (name, cur["state"], cur["fails"], cur["level"], cur["open_until"], cur["trial_until"], cur.get("reason") or "",
                   cur.get("opened_at") or "", _s(_now())))
        c.commit()
    finally:
        c.close()
    _bk_cache.pop(name, None)


def _bk_event(name, kind, text):
    log.warning("PROVIDER BREAKER %s: %s", name, text)
    try:
        if _hooks.get("on_breaker"):
            _hooks["on_breaker"](name, kind, text)
    except Exception:
        log.exception("breaker alert hook failed")


def _breaker_open(name):
    """True while customer orders must not go to this provider. No side effects: safe to call for display."""
    b, now = _bk(name), time.time()
    return (b["state"] == "open" and b["open_until"] > now) or (b["state"] == "half_open" and b["trial_until"] > now)


def _trial_due(name):
    b, now = _bk(name), time.time()
    return (b["state"] == "open" and b["open_until"] <= now) or (b["state"] == "half_open" and b["trial_until"] <= now)


def _breaker_trial(name):
    """Called right before a customer order is sent. True = go ahead. After a wait, only one order wins the trial."""
    b, now = _bk(name), time.time()
    if b["state"] == "closed":
        return True
    if b["state"] == "open" and b["open_until"] > now:
        return False
    if b["state"] == "half_open" and b["trial_until"] > now:
        return False
    check = _hooks.get("probe_ok")
    try:
        if check and not check(name):       # its free health checks are still failing: wait another cycle instead of risking an order
            _bk_write(name, state="open", open_until=now + 60)
            return False
    except Exception:
        pass
    _ensure_schema()
    c = _conn()
    try:
        won = c.execute("UPDATE breaker_state SET state = 'half_open', trial_until = ?, updated_at = ? WHERE provider = ? AND "
                        "((state = 'open' AND open_until <= ?) OR (state = 'half_open' AND trial_until <= ?))",
                        (now + TRIAL_SECONDS, _s(_now()), name, now, now)).rowcount == 1
        c.commit()
    finally:
        c.close()
    _bk_cache.pop(name, None)
    if won:
        _bk_event(name, "trial", f"{name}: sending one trial order to see if it has recovered")
    return won


def _breaker_record(name, ok, fault, reason=""):
    b = _bk(name, fresh=True)
    now = time.time()
    if ok:
        if b["state"] != "closed" or b["fails"]:
            _bk_write(name, state="closed", fails=0, level=0, open_until=0, trial_until=0, reason="")
            if b["state"] != "closed":
                _bk_event(name, "closed", f"{name} is delivering again: back in service")
        return
    if not fault:
        return
    if b["state"] == "open" and b["open_until"] > now:
        return                                           # an order that was already in flight: do not stretch the wait
    ladder = _ladder()
    if b["state"] in ("open", "half_open"):              # the trial failed
        level = min(b["level"] + 1, len(ladder) - 1)
        wait = ladder[level]
        _bk_write(name, state="open", fails=0, level=level, open_until=now + wait, trial_until=0, reason=str(reason)[:200], opened_at=_s(_now()))
        _bk_event(name, "reopened", f"{name} failed its trial: paused another {wait // 60} min" + (f" ({reason})" if reason else ""))
        return
    fails = b["fails"] + 1
    if fails >= int(os.getenv("PROVIDER_BREAKER_FAILS", "4")):
        wait = ladder[0]
        _bk_write(name, state="open", fails=0, level=0, open_until=now + wait, trial_until=0, reason=str(reason)[:200], opened_at=_s(_now()))
        _bk_event(name, "opened", f"{name} paused for {wait // 60} min after {fails} failed orders in a row" + (f" ({reason})" if reason else ""))
    else:
        _bk_write(name, fails=fails)


def breaker_status(name):
    b, now = _bk(name, fresh=True), time.time()
    state = b["state"]
    if state == "open" and b["open_until"] <= now:
        state = "ready for trial"
    return {"state": state, "retry_in": max(0, int(b["open_until"] - now)) if b["state"] == "open" else 0,
            "level": b["level"], "reason": b.get("reason") or ""}


def breaker_reset(name):
    _bk_write(name, state="closed", fails=0, level=0, open_until=0, trial_until=0, reason="")


def rank(service, network, disco=""):
    """[(score, adapter)] best first, with the reasoning, for routing and for the admin preview."""
    out = []
    for name, a in _registry().items():
        row = {"provider": name, "eligible": False, "why": ""}
        if not a.configured():
            row["why"] = "not configured"
        elif not a.supports(service, network or disco):
            row["why"] = "does not support this service/network"
        else:
            on, prio = _setting(name)
            if _manual_block(name, service):
                row["why"] = "held back by manual lock or maintenance"
            elif not on:
                row["why"] = "switched off in admin"
            elif _breaker_open(name) and not _is_testing(name):
                row["why"] = "paused (recent failures)"
            else:
                rate, lat, n = _stats(name, network)
                score = 100.0 * rate + 10.0 * _discount_pct(name) - 1.0 * lat + prio
                row.update(eligible=True, score=round(score, 2), success_rate=round(rate, 3), avg_seconds=round(lat, 2),
                           sample=n, discount_pct=_discount_pct(name), priority=prio)
        row["_a"] = a
        out.append(row)
    out.sort(key=lambda r: (not r["eligible"], -r.get("score", 0)))
    return out


# ------------------------------------------------------------------------------------------- routing
def _claim(reference, adapter, service, network, amount, phone):
    """Insert the attempt BEFORE calling the provider. The unique (reference, provider) index makes a double click or a second
    worker lose the race instead of buying twice. Returns (row_id, request_id) or (None, None)."""
    rid = adapter.make_request_id(reference)
    c = _conn()
    try:
        c.execute("INSERT INTO provider_attempts (reference, provider, service, network, amount, phone_tail, request_id, status, created_at, updated_at) "
                  "VALUES (?,?,?,?,?,?,?,?,?,?)",
                  (reference, adapter.name, service, network, float(amount), str(phone or "")[-4:], rid, "initiated", _s(_now()), _s(_now())))
        c.commit()
        return c.execute("SELECT id FROM provider_attempts WHERE reference = ? AND provider = ?", (reference, adapter.name)).fetchone()["id"], rid
    except Exception as e:
        if "unique" in str(e).lower():
            return None, None
        raise
    finally:
        c.close()


def _update(att_id, o, latency_ms=None, status=None):
    c = _conn()
    try:
        c.execute("UPDATE provider_attempts SET status = ?, code = ?, message = ?, provider_ref = COALESCE(NULLIF(?, ''), provider_ref), "
                  "token = COALESCE(NULLIF(?, ''), token), latency_ms = COALESCE(?, latency_ms), fault = ?, updated_at = ? WHERE id = ?",
                  (status or o["status"], o["code"], o["message"], o["provider_ref"], o["token"], latency_ms, 1 if o["fault"] else 0,
                   _s(_now()), att_id))
        c.commit()
    finally:
        c.close()


def _poll(adapter, att_id, request_id, first):
    """Ask the SAME provider for the final state, for a few seconds. Returns the last outcome."""
    deadline = time.time() + float(os.getenv("PROVIDER_POLL_SECONDS", "12"))
    last = first
    while time.time() < deadline:
        time.sleep(float(os.getenv("PROVIDER_POLL_INTERVAL", "3")))
        o = adapter.requery(request_id)
        if o["status"] != PENDING:
            return o
        last = {**last, "provider_ref": o["provider_ref"] or last["provider_ref"], "token": o["token"] or last["token"]}
    return last


def _result(att, o, tried):
    return {"status": o["status"], "provider": att, "provider_ref": o["provider_ref"], "token": o["token"], "code": o["code"],
            "message": o["message"], "tried": tried, "fallback_ok": o["status"] == FAILED}


def route_purchase(reference, service, network="", phone="", amount=0, account="", disco="", variation_code="", meter_type="prepaid", quantity=1, subscription_type="", only="", extra=None):
    """Never raises. Returns {status: success|pending|failed|error, provider, provider_ref, token, tried: [...], fallback_ok}.
    fallback_ok is True ONLY when it is certain no provider accepted the order, so the caller may use Reloadly.
    only="vtpass" restricts the order to that provider (the customer chose it); extra carries service-specific fields (insurance)."""
    tried = []
    last_fail = {}
    try:
        _ensure_schema()
        reference = str(reference)
        # 1) idempotency: never buy the same reference twice
        c = _conn()
        try:
            prior = [dict(r) for r in c.execute("SELECT * FROM provider_attempts WHERE reference = ? ORDER BY id", (reference,)).fetchall()]
        finally:
            c.close()
        for p in prior:
            if p["status"] in ("success", "pending", "initiated"):
                ad = _registry().get(p["provider"])
                o = outcome(SUCCESS if p["status"] == "success" else PENDING, p["code"], p["message"], p["provider_ref"], p["token"])
                if p["status"] != "success" and ad:
                    q = ad.requery(p["request_id"])
                    if q["status"] != PENDING:
                        _update(p["id"], q, status=q["status"])
                        o = q
                return _result(p["provider"], o, [p["provider"]])
        done = {p["provider"] for p in prior}

        kw = dict(phone=local_number(phone), amount=amount, network=network, account=account, disco=disco,
                  variation_code=variation_code, meter_type=meter_type, quantity=quantity, subscription_type=subscription_type, extra=extra or {})
        if service in ("airtime", "data") and not kw["phone"]:
            return {"status": "failed", "provider": "", "tried": [], "fallback_ok": True, "message": "not a Nigerian mobile number"}

        sup = active_supplier(service) if service in CODE_BOUND else supplier_for(service)
        rows = rank(service, network, disco)
        if service == "airtime" and sup in _registry():     # airtime has no plan codes: prefer the admin's pick, keep the others as failover
            rows.sort(key=lambda r: r["provider"] != sup)
        if not only and not str(reference).startswith("TEST-"):
            rows.sort(key=lambda r: not (r["eligible"] and _trial_due(r["provider"])))   # a recovering provider gets its one trial order first
        for row in rows:
            if not row["eligible"] or row["provider"] in done or (only and row["provider"] != only):
                continue
            if service in CODE_BOUND and adapter_serves(_registry().get(row["provider"]), service) and row["provider"] != sup:
                continue            # plan / product codes belong to one processor: never send one processor's codes to another
            ad = row["_a"]
            if not str(reference).startswith("TEST-") and not _breaker_trial(ad.name):
                continue            # recovering: another order already holds the single trial
            att_id, rid = _claim(reference, ad, service, network or disco, amount, kw["phone"] or account)
            if att_id is None:           # another worker is already buying this reference: do not touch it
                return {"status": "pending", "provider": ad.name, "tried": tried, "fallback_ok": False, "message": "already in progress"}
            t0 = time.time()
            try:
                o = ad.buy(service, rid, **kw)
            except Exception as e:       # a bug inside an adapter: we do not know whether anything was sent
                log.exception("adapter %s crashed", ad.name)
                o = outcome(PENDING, "adapter_error", f"{type(e).__name__}", fault=True)
            ms = int((time.time() - t0) * 1000)
            tried.append(ad.name)
            if o["status"] == PENDING:
                _update(att_id, o, ms)
                o = _poll(ad, att_id, rid, o)
            _update(att_id, o, ms)
            if not str(reference).startswith("TEST-"):
                _breaker_record(ad.name, o["status"] == SUCCESS, o["fault"] and o["status"] != SUCCESS, o.get("message") or o.get("code") or "")
            if o["status"] == SUCCESS:
                return _result(ad.name, o, tried)
            if o["status"] == PENDING:    # unknown: keep it with this provider, the reconciler finishes it
                log.warning("order %s still pending at %s (%s)", reference, ad.name, o["code"])
                return _result(ad.name, o, tried)
            log.info("provider %s failed order %s: %s %s", ad.name, reference, o["code"], o["message"])
            last_fail = o
        return {"status": "failed", "provider": "", "tried": tried, "fallback_ok": True, "code": last_fail.get("code", ""),
                "message": ("no provider could take this order" + (f" (last: {last_fail['code']} {last_fail['message']})" if last_fail else ""))}
    except Exception as e:
        log.exception("router error")
        # if a provider may already have been called, the caller must NOT fall back
        return {"status": "error", "provider": tried[-1] if tried else "", "tried": tried, "fallback_ok": not tried, "message": str(e)[:200]}


# ------------------------------------------------------------------------------------------- reconciliation
def reconcile(limit=30):
    """Requery attempts that are still unknown. A late FAILURE or a late success after the order was already shown as done is
    reported through the on_resolved hook and flagged needs_action when money or airtime may be missing."""
    _ensure_schema()
    n = 0
    c = _conn()
    try:
        rows = [dict(r) for r in c.execute(
            "SELECT * FROM provider_attempts WHERE status IN ('pending','initiated') AND updated_at <= ? ORDER BY id LIMIT ?",
            (_s(_now() - timedelta(seconds=30)), limit)).fetchall()]
    finally:
        c.close()
    for p in rows:
        ad = _registry().get(p["provider"])
        if not ad or not ad.configured():
            continue
        o = ad.requery(p["request_id"])
        age_min = (_now() - datetime.strptime(p["created_at"][:19], "%Y-%m-%d %H:%M:%S")).total_seconds() / 60
        if o["status"] == PENDING and o["code"] == "015" and age_min > 10:      # provider never saw it
            o = outcome(FAILED, "015", "provider has no record after 10 minutes", fault=True)
        cc = _conn()
        try:
            cc.execute("UPDATE provider_attempts SET polls = polls + 1 WHERE id = ?", (p["id"],))
            cc.commit()
        finally:
            cc.close()
        if o["status"] == PENDING:
            if age_min > 24 * 60:        # a day unresolved: a human must look
                _flag(p["id"])
            continue
        _apply_outcome(p, o)
        n += 1
    return n


def _apply_outcome(p, o, flip=False):
    """Record a final provider answer for an attempt row `p`. Shared by the reconciler and the VTpass webhook.
    flip=True means the attempt was already final (success/failed) and the provider has now said the opposite
    (e.g. delivered, then reversed): that always needs a human, so it is flagged."""
    _update(p["id"], o)
    if not str(p["reference"]).startswith("TEST-"):
        _breaker_record(p["provider"], o["status"] == SUCCESS, o["fault"] and o["status"] != SUCCESS, o.get("message") or o.get("code") or "")
    if o["status"] == FAILED:
        _flag(p["id"])
        log.critical("PROVIDER %s FAILED AFTER ACCEPT: order %s (%s) needs refund or redelivery", p["provider"], p["reference"], p["code"])
    elif flip:
        _flag(p["id"])
        log.critical("PROVIDER %s CHANGED A FINAL ANSWER: order %s was %s, now %s (%s): check it", p["provider"], p["reference"], p["status"], o["status"], o["code"])
    try:
        if _hooks["on_resolved"]:
            _hooks["on_resolved"](p["reference"], p["provider"], o)
    except Exception:
        log.exception("on_resolved hook failed")


def _flag(att_id):
    c = _conn()
    try:
        c.execute("UPDATE provider_attempts SET needs_action = 1 WHERE id = ?", (att_id,))
        c.commit()
    finally:
        c.close()


# ------------------------------------------------------------------------------------------- VTpass webhook
def handle_vtpass_transaction(data):
    """transaction-update (delivered / failed) and reversal (code 040). The webhook body is only a nudge: we find our attempt by
    requestId and ASK VTpass (requery) for the real state, so a forged or stale webhook cannot deliver or refund anything."""
    rid = str((data or {}).get("requestId") or "").strip()
    if not rid:
        return "no requestId"
    _ensure_schema()
    c = _conn()
    try:
        row = c.execute("SELECT * FROM provider_attempts WHERE provider = 'vtpass' AND request_id = ? ORDER BY id DESC LIMIT 1", (rid,)).fetchone()
    finally:
        c.close()
    if not row:
        log.warning("vtpass webhook for unknown requestId %s", rid)
        return "unknown request"
    p = dict(row)
    ad = _registry().get("vtpass")
    if not ad or not ad.configured():
        return "vtpass not configured"
    o = ad.requery(rid)
    if o["status"] == PENDING:
        return "still pending at provider"
    if p["status"] == o["status"]:
        return "already up to date"
    final_before = p["status"] in (SUCCESS, FAILED)
    _apply_outcome(p, o, flip=final_before)
    return f"{p['status']} -> {o['status']}"


def _variation_event_table():
    c = _conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS provider_variation_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT, service_id TEXT, added INTEGER, updated INTEGER, removed INTEGER,
            removed_codes TEXT, updated_codes TEXT, affected_schedules TEXT, handled INTEGER DEFAULT 0, created_at TEXT)""")
        c.commit()
    finally:
        c.close()


def _schedules_using(service_id, codes):
    """Active data/TV schedules that store one of these variation codes (read-only: we only report them)."""
    codes = {str(x) for x in codes if x}
    if not codes:
        return []
    c = _conn()
    try:
        rows = c.execute("SELECT id, metadata FROM scheduler_schedules WHERE status = 'active' AND metadata IS NOT NULL").fetchall()
    finally:
        c.close()
    base = service_id[:-5] if service_id.endswith("-data") else service_id
    hits = []
    for r in rows:
        try:
            m = json.loads(r["metadata"] or "{}")
        except Exception:
            continue
        prod = str(m.get("product") or "").lower()
        if str(m.get("variation_code") or "") in codes and prod in (base, VTpassAdapter.AIRTIME.get(prod, "\0"), service_id):
            hits.append(r["id"])
    return hits


def handle_vtpass_variations(j):
    """variations-update: drop the cached plan list for that service so the next request (and the warm-up below) fetches VTpass's
    current prices, and record which saved schedules point at a code VTpass removed. Prices are re-fetched from VTpass, never
    taken from the webhook body."""
    sid = str(j.get("serviceID") or "").strip().lower()
    if not sid:
        return "no serviceID"
    ar = j.get("actionRequired") if isinstance(j.get("actionRequired"), dict) else {}
    def codes(k):
        return [str(x) for x in ((ar.get(k) or {}).get("variation_codes") or [])]
    removed, updated = codes("removed"), codes("updated")
    summ = j.get("summary") if isinstance(j.get("summary"), dict) else {}

    ad = _registry().get("vtpass")
    refreshed = ""
    if sid.endswith("-data"):
        net = next((n for n, s in VTpassAdapter.AIRTIME.items() if s == sid[:-5]), "")
        if net:
            _plan_cache.pop(net, None)
            refreshed = f"data:{net}"
            if ad and ad.configured():
                data_plans(net)
    elif sid in VTpassAdapter.TV or sid in VTpassAdapter.EDU or sid in VTpassAdapter.INSURANCE:
        _cat_cache.pop(sid, None)
        refreshed = f"catalog:{sid}"
        if ad and ad.configured():
            service_catalog(sid)

    affected = _schedules_using(sid, removed + updated)
    _variation_event_table()
    c = _conn()
    try:
        c.execute("INSERT INTO provider_variation_events (service_id, added, updated, removed, removed_codes, updated_codes, affected_schedules, created_at) "
                  "VALUES (?,?,?,?,?,?,?,?)",
                  (sid, int(summ.get("added_variation_codes") or 0), int(summ.get("updated_variation_codes") or len(updated)),
                   int(summ.get("removed_variation_codes") or len(removed)), json.dumps(removed[:500]), json.dumps(updated[:500]),
                   json.dumps(affected[:200]), _s(_now())))
        c.commit()
    finally:
        c.close()
    if removed and affected:
        log.warning("VTpass removed plan codes for %s; %d saved schedules use a removed/changed code: %s", sid, len(affected), affected[:20])
    return f"refreshed={refreshed or 'none (service not cached)'} removed={len(removed)} updated={len(updated)} schedules_affected={len(affected)}"


def process_vtpass_event(payload):
    t = str((payload or {}).get("type") or "")
    if t == "transaction-update":
        return handle_vtpass_transaction(payload.get("data") or {})
    if t == "variations-update":
        return handle_vtpass_variations(payload)
    return "ignored"


def _loop():
    while True:
        time.sleep(int(os.getenv("PROVIDER_RECONCILE_SECONDS", "60")))
        try:
            if enabled():
                reconcile()
        except Exception:
            log.exception("reconcile loop")


# ------------------------------------------------------------------------------------------- admin
def init_providers(app, db_module, admin_required, on_resolved=None):
    _d["db"] = db_module
    _hooks["on_resolved"] = on_resolved
    try:
        _ensure_schema()
    except Exception as e:
        log.warning("provider tables not ready: %s", e)
    try:       # the "vtpass" slot in net365_routing means "the Nigerian processor router": alive while VTpass or Monnify is ON
        import net365_routing as _rt
        _rt.set_slot_hook(lambda p: (provider_switch("vtpass") or provider_switch("monnify")) if p == "vtpass" else True)
    except Exception as e:
        log.info("routing hook not installed: %s", e)

    @pv_bp.route("/api/data/plans", methods=["GET"])
    def data_plans_route():
        net = request.args.get("network", "").lower()
        if net not in ("mtn", "airtel", "glo", "9mobile"):
            return jsonify({"error": "network must be mtn, airtel, glo or 9mobile"}), 400
        plans = data_plans(net) if svc_ready("data") else []
        return jsonify({"network": net, "plans": plans, "available": bool(plans)})

    @pv_bp.route("/webhooks/vtpass", methods=["POST"])
    def vtpass_webhook():
        """VTpass -> Net365: transaction-update (delivered/failed), reversal (code 040) and variations-update.
        Set the URL in your VTpass profile as https://YOUR-DOMAIN/webhooks/vtpass?token=<VTPASS_WEBHOOK_SECRET>
        (or send the same value in an X-Webhook-Token header). Acknowledge first, work in the background."""
        from webhook_security import verify_vtpass_token, vtpass_ip_allowed
        if not os.getenv("VTPASS_WEBHOOK_SECRET", "").strip():
            log.error("VTpass webhook rejected: VTPASS_WEBHOOK_SECRET is not set")
            return jsonify({"error": "Webhook not configured"}), 503
        ip = (request.headers.get("X-Forwarded-For", "").split(",")[0].strip() or request.remote_addr or "")
        if not vtpass_ip_allowed(ip):
            return jsonify({"error": "forbidden"}), 403
        if not verify_vtpass_token(request.headers.get("X-Webhook-Token") or request.args.get("token") or ""):
            return jsonify({"error": "invalid token"}), 401
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return jsonify({"response": "success"}), 200          # nothing usable; do not make VTpass retry forever
        t = str(payload.get("type") or "")
        data = payload.get("data") if isinstance(payload.get("data"), dict) else {}
        if t == "transaction-update":
            tx = ((data.get("content") or {}).get("transactions") or {})
            wid = f"vtpass:{data.get('requestId')}:{tx.get('status')}:{data.get('code')}"
        elif t == "variations-update":
            wid = f"vtpass-var:{payload.get('serviceID')}:{payload.get('datetime')}"
        else:
            return jsonify({"response": "success"}), 200
        db = _d["db"]

        def work():
            try:
                if db.has_processed_webhook(wid):
                    return
                result = process_vtpass_event(payload)
                db.record_webhook(wid, str(data.get("requestId") or payload.get("serviceID") or ""))
                log.info("vtpass webhook %s: %s", wid, result)
            except Exception:
                log.exception("vtpass webhook processing failed for %s (the reconciler will still catch pending orders)", wid)
        threading.Thread(target=work, daemon=True, name="vtpass-webhook").start()
        return jsonify({"response": "success"}), 200

    @pv_bp.route("/api/admin/providers", methods=["GET"])
    @admin_required
    def providers_status():
        out = []
        for name, a in _registry().items():
            on, prio = _setting(name)
            item = {"provider": name, "configured": a.configured(), "switched_on": on, "priority": prio,
                    "paused": _breaker_open(name), "discount_pct": _discount_pct(name)}
            if a.configured():
                item["balance"] = a.balance()
            out.append(item)
        c = _conn()
        try:
            n = c.execute("SELECT COUNT(*) AS n FROM provider_attempts WHERE needs_action = 1 AND handled = 0").fetchone()["n"]
        finally:
            c.close()
        return jsonify({"router_enabled": enabled(), "needs_action": n, "providers": out})

    def _who():
        try:
            from flask import g
            u = getattr(g, "current_user", None) or {}
            return str(u.get("email") or getattr(g, "current_user_id", "") or "admin")[:80]
        except Exception:
            return "admin"

    @pv_bp.route("/api/admin/processors", methods=["GET"])
    @admin_required
    def processors_get():
        procs, services = processors_overview()
        return jsonify({"success": True, "processors": procs, "services": services})

    @pv_bp.route("/api/admin/processors/switch", methods=["POST"])
    @admin_required
    def processors_switch():
        j = request.get_json(silent=True) or {}
        ok, msg, needs_force = set_processor_switch(str(j.get("processor", "")).lower(), bool(j.get("enabled")), _who(), bool(j.get("force")))
        return jsonify({"success": ok, "error": None if ok else msg, "needs_force": needs_force}), (200 if ok else (409 if needs_force else 400))

    @pv_bp.route("/api/admin/processors/mode", methods=["POST"])
    @admin_required
    def processors_mode():
        j = request.get_json(silent=True) or {}
        ok, msg = set_supplier(str(j.get("service", "")).lower(), str(j.get("mode", "")).lower(), _who())
        return jsonify({"success": ok, "error": None if ok else msg}), (200 if ok else 400)

    @pv_bp.route("/api/admin/providers/preview", methods=["GET"])
    @admin_required
    def providers_preview():
        rows = rank(request.args.get("service", "airtime"), request.args.get("network", ""), request.args.get("disco", ""))
        return jsonify({"order": [{k: v for k, v in r.items() if k != "_a"} for r in rows]})

    @pv_bp.route("/api/admin/providers/setting", methods=["POST"])
    @admin_required
    def providers_setting():
        j = request.get_json(silent=True) or {}
        name = str(j.get("provider", ""))
        if name not in _registry():
            return jsonify({"error": "unknown provider"}), 400
        on, prio = _setting(name)
        if "enabled" in j:
            on = bool(j["enabled"])
        if "priority" in j:
            prio = max(-100.0, min(100.0, float(j["priority"])))
        c = _conn()
        try:
            c.execute("INSERT INTO provider_settings (provider, enabled, priority, updated_at) VALUES (?,?,?,?) "
                      "ON CONFLICT(provider) DO UPDATE SET enabled = excluded.enabled, priority = excluded.priority, updated_at = excluded.updated_at",
                      (name, 1 if on else 0, prio, _s(_now())))
            c.commit()
        finally:
            c.close()
        return jsonify({"ok": True, "provider": name, "enabled": on, "priority": prio})

    @pv_bp.route("/api/admin/providers/attempts", methods=["GET"])
    @admin_required
    def providers_attempts():
        ref = request.args.get("reference", "")
        only = request.args.get("needs_action") == "1"
        sql, args = "SELECT * FROM provider_attempts", []
        conds = []
        if ref:
            conds.append("reference = ?")
            args.append(ref)
        if only:
            conds.append("needs_action = 1 AND handled = 0")
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        sql += " ORDER BY id DESC LIMIT 100"
        c = _conn()
        try:
            rows = [dict(r) for r in c.execute(sql, args).fetchall()]
        finally:
            c.close()
        for r in rows:
            r.pop("token", None)           # tokens stay out of admin lists
        return jsonify({"attempts": rows})

    @pv_bp.route("/api/admin/providers/handled", methods=["POST"])
    @admin_required
    def providers_handled():
        i = int((request.get_json(silent=True) or {}).get("id", 0))
        c = _conn()
        try:
            c.execute("UPDATE provider_attempts SET handled = 1 WHERE id = ?", (i,))
            c.commit()
        finally:
            c.close()
        return jsonify({"ok": True})

    @pv_bp.route("/api/admin/providers/reconcile", methods=["POST"])
    @admin_required
    def providers_reconcile():
        return jsonify({"resolved": reconcile()})

    app.register_blueprint(pv_bp)
    threading.Thread(target=_loop, daemon=True, name="provider-reconcile").start()
    log.info("Provider router ready (%s). Set PROVIDER_ROUTER_ENABLED=true to route.", "ON" if enabled() else "OFF")
