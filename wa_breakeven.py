"""Net margin per purchase on the web versus WhatsApp, and the smallest flat WhatsApp fee that breaks even.
Usage: python wa_breakeven.py            (edit the numbers below, or pass: ticket commission_pct msgs)
Placeholders to replace with your real contract: gateway 1.5% + N100 from N2,500 capped N2,000; Meta N14 per message."""
import sys
FEE_PCT, MSG_COST, GW_PCT, GW_FLAT, GW_CAP = 2.5, 14.0, 1.5, 100.0, 2000.0

def gateway(total):
    return min(total * GW_PCT / 100 + (GW_FLAT if total >= 2500 else 0), GW_CAP)

def margin(ticket, comm_pct, msgs, wa_flat=0.0, wa=False):
    fee = ticket * FEE_PCT / 100 + (wa_flat if wa else 0)
    total = ticket + fee
    return ticket * comm_pct / 100 + fee - gateway(total) - (msgs * MSG_COST if wa else 0)

def table(rows, msgs_list=(4, 6, 8)):
    print(f"{'ticket':>8} {'comm%':>5} {'web':>8} " + " ".join(f"{'WA '+str(m)+'msg':>10}" for m in msgs_list) + f" {'flat fee to break even @6':>26}")
    for t, c in rows:
        web = margin(t, c, 0)
        was = [margin(t, c, m, wa=True) for m in msgs_list]
        need = max(0.0, -margin(t, c, 6, wa=True))
        print(f"{t:>8,.0f} {c:>5} {web:>8.0f} " + " ".join(f"{x:>10.0f}" for x in was) + f" {need:>26.0f}")

if __name__ == "__main__":
    if len(sys.argv) == 4:
        table([(float(sys.argv[1]), float(sys.argv[2]))], (int(sys.argv[3]),))
    else:
        table([(500, 3), (1000, 3), (2000, 3), (5000, 3), (10000, 3), (20000, 1), (5000, 5)])
