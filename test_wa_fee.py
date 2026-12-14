"""Tests for the WhatsApp channel fee. Pulls the fee functions out of the patched app.py (importing the 20k-line file is not needed)."""
import os, re, sys, types, logging
src = open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "app.py"), encoding="utf-8").read()
a = src.index("def _env_float(")
b = src.index("_rate_table_ready = False")
ns = {"os": os, "logger": logging.getLogger("t"), "db": types.SimpleNamespace(get_referral_code_owner=lambda c: None)}
exec(src[a:b], ns)
fee, split, sur = ns["server_fee_for"], ns["split_topup_amounts"], ns["channel_surcharge"]

def env(**kw):
    for k in ("FEE_PERCENT","FEE_MIN_NGN","WA_FEE_FLAT_NGN","WA_FEE_WAIVE_ABOVE_NGN"): os.environ.pop(k, None)
    for k, v in kw.items(): os.environ[k] = str(v)

def test_default_changes_nothing():
    env()
    assert fee(5000) == 125.0 and fee(5000, "NGN", channel="whatsapp") == 125.0

def test_whatsapp_only_gets_surcharge():
    env(WA_FEE_FLAT_NGN=50)
    assert fee(5000, "NGN", channel="whatsapp") == 175.0
    assert fee(5000, "NGN", channel="telegram") == 125.0
    assert fee(5000, "NGN") == 125.0
    assert fee(5000, "USD", channel="whatsapp") == 125.0

def test_waive_above():
    env(WA_FEE_FLAT_NGN=50, WA_FEE_WAIVE_ABOVE_NGN=20000)
    assert sur(19999, "NGN", "whatsapp") == 50.0
    assert sur(20000, "NGN", "whatsapp") == 0.0

def test_topup_accepts_correct_fee_and_rejects_short():
    env(WA_FEE_FLAT_NGN=50)
    s, f = split({"service_amount": 2000, "source": "whatsapp"}, 2100.0)   # 2000 + 50 (2.5%) + 50
    assert (s, f) == (2000.0, 100.0)
    try:
        split({"service_amount": 2000, "source": "whatsapp"}, 2050.0); assert False
    except ValueError:
        pass
    # the same payment from telegram only needs the normal fee
    assert split({"service_amount": 2000, "source": "telegram"}, 2050.0) == (2000.0, 50.0)

def test_topup_without_service_amount_inverts():
    env(WA_FEE_FLAT_NGN=50)
    s, f = split({"source": "whatsapp"}, 2100.0)
    assert abs(s - 2000.0) < 0.02 and abs(f - 100.0) < 0.02
