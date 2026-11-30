import base64, json, random, requests

API  = "MK_TEST_N3DDTT8L5W"
SEC  = "642LLTE9WUUCA4KX85RRB2KMH6AXCMGP"
CC   = "4413502589"
BASE = "https://sandbox.monnify.com"

basic = base64.b64encode(f"{API}:{SEC}".encode()).decode()
r = requests.post(f"{BASE}/api/v1/auth/login", headers={"Authorization": f"Basic {basic}"}, timeout=30)
print("login:", r.status_code)
token = r.json()["responseBody"]["accessToken"]
print("token length:", len(token))

body = {
    "amount": 100, "customerName": "Test", "customerEmail": "test@example.com",
    "paymentReference": f"TEST{random.randint(100000, 999999)}",
    "paymentDescription": "test", "currencyCode": "NGN",
    "contractCode": CC, "redirectUrl": "https://www.net365co.com",
}
r = requests.post(f"{BASE}/api/v1/merchant/transactions/init-transaction",
                  headers={"Authorization": f"Bearer {token}"}, json=body, timeout=30)
print("init:", r.status_code, r.headers.get("content-type"))
print(r.text[:400])