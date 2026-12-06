"""Net365 mismatch report: payment, order and supplier records that disagree. READ ONLY.

Command line (from the Net365co folder):   python net365_mismatch.py
In the app:   from net365_mismatch import init_mismatch ; init_mismatch(app, db, admin_required)
              -> GET /api/admin/mismatches

Limit: supplier checks use provider_attempts (router suppliers such as Monnify and VTpass). Reloadly deliveries are not in it.
"""
import sqlite3

NOT_PAID = ("(lower({c}) LIKE '%payment not confirmed%' OR lower({c}) LIKE '%verification error%' "
            "OR lower({c}) LIKE '%underpaid%')")
OLD = "datetime('now','-15 minutes')"

CHECKS = [
    ("CRITICAL", "Refunded although payment was never confirmed",
     "SELECT reference, service, amount, status, reason FROM refund_queue WHERE status IN ('processed','approved') AND "
     + NOT_PAID.format(c="reason")),
    ("CRITICAL", "Refunded AND delivered by the supplier",
     "SELECT DISTINCT q.reference, q.amount, a.provider FROM refund_queue q JOIN provider_attempts a ON a.reference = q.reference "
     "WHERE q.status = 'processed' AND a.status = 'success'"),
    ("CRITICAL", "Bought more than once",
     "SELECT reference, COUNT(*) AS successes FROM provider_attempts WHERE status = 'success' GROUP BY reference HAVING COUNT(*) > 1"),
    ("HIGH", "Supplier delivered, Net365 does not show it as fulfilled",
     "SELECT t.reference, t.status, t.amount, a.provider FROM transactions t JOIN provider_attempts a ON a.reference = t.reference "
     "WHERE a.status = 'success' AND t.status NOT IN ('fulfilled','refunded')"),
    ("HIGH", "Net365 shows fulfilled, supplier has not confirmed",
     "SELECT t.reference, t.amount, a.provider, a.status AS supplier_status FROM transactions t JOIN provider_attempts a "
     "ON a.reference = t.reference WHERE t.status = 'fulfilled' AND a.status IN ('pending','initiated') AND NOT EXISTS "
     "(SELECT 1 FROM provider_attempts s WHERE s.reference = t.reference AND s.status = 'success')"),
    ("HIGH", "Payment taken (as far as known), not delivered, not refunded",
     "SELECT reference, tx_type, amount, provider, fulfillment_error FROM transactions t WHERE status = 'fulfillment_failed' "
     "AND NOT " + NOT_PAID.format(c="COALESCE(fulfillment_error,'')") +
     " AND NOT EXISTS (SELECT 1 FROM refund_queue q WHERE q.reference = t.reference AND q.status = 'processed')"),
    ("MEDIUM", "Check the gateway: payment unclear",
     "SELECT reference, tx_type, amount, provider, fulfillment_error FROM transactions WHERE status = 'fulfillment_failed' "
     "AND (lower(fulfillment_error) LIKE '%verification error%' OR lower(fulfillment_error) LIKE '%underpaid%' "
     "OR (lower(fulfillment_error) LIKE '%payment not confirmed%' AND (lower(fulfillment_error) LIKE '%timed out%' "
     "OR lower(fulfillment_error) LIKE '%timeout%' OR lower(fulfillment_error) LIKE '%connection%' "
     "OR lower(fulfillment_error) LIKE '%unreachable%')))"),
    ("MEDIUM", "Supplier still pending after 15 minutes",
     "SELECT reference, provider, service, status, created_at FROM provider_attempts WHERE status IN ('pending','initiated') "
     "AND created_at <= " + OLD),
    ("MEDIUM", "Electricity delivered with no token (normal for some postpaid)",
     "SELECT reference, provider, created_at FROM provider_attempts WHERE service = 'electricity' AND status = 'success' "
     "AND COALESCE(token,'') = ''"),
]


def build(conn, limit=100):
    out = []
    for severity, title, sql in CHECKS:
        item = {"severity": severity, "title": title, "count": 0, "items": [], "error": ""}
        try:
            cur = conn.execute(sql)
            names = [d[0] for d in cur.description]
            rows = [dict(zip(names, tuple(r))) for r in cur.fetchall()]
            item.update(count=len(rows), items=rows[-limit:])
        except sqlite3.Error as e:          # e.g. a table that does not exist yet: say so, never report "all clear"
            item["error"] = str(e)
        out.append(item)
    return out


def init_mismatch(app, db, admin_required):
    from flask import jsonify

    @app.route("/api/admin/mismatches", methods=["GET"])
    @admin_required
    def admin_mismatches():
        conn = db.get_db_connection()
        try:
            return jsonify(success=True, checks=build(conn))
        finally:
            conn.close()


if __name__ == "__main__":
    connection = sqlite3.connect("file:reloadly.db?mode=ro", uri=True)
    for check in build(connection):
        state = f"COULD NOT CHECK ({check['error']})" if check["error"] else str(check["count"])
        print(f"\n[{check['severity']}] {check['title']}: {state}")
        if check["count"] > 5 and "fulfillment_error" in check["items"][0]:      # group so the causes are visible
            groups = {}
            for row in check["items"]:
                key = (row.get("provider"), row.get("tx_type"), str(row.get("fulfillment_error"))[:70])
                groups[key] = groups.get(key, 0) + 1
            print("    By cause (provider, service, error) among the latest", len(check["items"]))
            for key, n in sorted(groups.items(), key=lambda x: -x[1])[:12]:
                print(f"    {n:>3} x {key}")
        for row in check["items"][-5:]:
            print("   ", row)
