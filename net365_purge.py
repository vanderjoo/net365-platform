"""Net365 data purge: wipe test users and transactions before going live, and permanently purge single users.

How it decides what to delete
    The core schema lives in database.py and dozens of add-on modules create their own tables, so this module
    does NOT rely on a hard-coded list. It reads the live database (sqlite_master + PRAGMA table_info) and
    sorts every table into one of two groups:

      USER DATA  -> users, sessions, wallets, transactions, payments, refunds, chats, events, logs ...
                    (anything with a user_id-style column, a known user-data name, or customer emails)
      SYSTEM     -> geo/IP data, exchange rates, provider routing/settings, ads the admin made, config ...

    The admin sees that proposal table by table, can flip any table, and must preview before running.

Keeping users (e.g. the YC users)
    Ticked users are kept, together with every row that belongs to them: rows whose user_id-style column is
    theirs, rows with their email, and rows whose transaction reference belongs to one of their orders.
    Optionally the kept users' history can be cleared too, keeping only their account, wallet and profile.

Safety
    * Nothing runs without a preview and the typed confirmation PURGE.
    * A full copy of the database is written next to it before anything is deleted (sqlite backup API).
      If the copy cannot be made the purge is refused, unless the admin explicitly skips it.
    * The whole purge runs in one transaction: it either all happens or none of it does.
    * Every purge is written to purge_log (counts only, no personal data).

Admin routes (all behind admin_required)
    GET  /api/admin/purge/inventory          tables + proposal + users list + saved keep list
    POST /api/admin/purge/preview            rows that would be deleted / kept per table
    POST /api/admin/purge/run                backup, then purge
    POST /api/admin/purge/user/<id>/preview  what a single-user purge would remove
    POST /api/admin/purge/user/<id>          permanently purge one user
    GET  /api/admin/purge/backups            list backups (with size)
    DELETE /api/admin/purge/backups/<name>   delete a backup (they contain personal data)
    GET  /api/admin/purge/log                purge history
    GET  /admin_purge.js                     the admin panel script (no data in it)
"""
from __future__ import annotations

import json
import logging
import os
import re
import shutil
import sqlite3
import time
from datetime import datetime, timezone

from flask import Response, jsonify, request

logger = logging.getLogger(__name__)

_db = None
_decrypt = None

CONFIRM_WORD = "PURGE"
USERS_TABLE = "users"
CHUNK = 400

# ---------------------------------------------------------------- classification rules
# Always system, whatever columns they have.
SYSTEM_ALWAYS = re.compile(
    r"^(sqlite_|purge_log$|purge_settings$|system_ad)"
    r"|geo|ip_?intel|ip2|asn|exchange_?rate|^fx_|currenc|countr"
    r"|^provider_(routing|flags|switch|settings|outcomes|health|probe)|breaker|service_supplier"
    r"|operator|product|catalog|variation|tariff|biller"
    r"|migration|schema_version|alembic|feature_flag",
    re.I,
)
# Ad / promotion tables. Without a user column they are the admin's own ads (keep). With one they are
# ads a customer built on /ads (shown, default keep) or ad events (activity, default delete).
ADS_NAME = re.compile(r"(^|_)ads?($|_)|advert|campaign|promo|sponsor|brand_colou?rs|banner|creative", re.I)
AD_EVENTS = re.compile(r"event|impression|click|view|interaction|seen|engagement", re.I)

USER_NAMES = re.compile(
    r"^users?$|session|wallet|transaction|payment|refund|topup|order|invoice|ledger|payout|withdraw|deposit"
    r"|bulk_|cart|schedule|autopilot|giftcard|referral|commission|bonus|reward|otp|verification|kyc|identity"
    r"|password|device|beneficiar|saved|contact|chat|message|support|ticket|feedback|rating|ask"
    r"|notification|welcome_email|visitor|rate_limit|user_|_user|login|audit|deletion|recovery|provider_attempt"
    r"|membership|investor|merchant|subscriber|newsletter|waitlist",
    re.I,
)
CATEGORY_RULES = [
    ("Accounts & logins", re.compile(r"^users?$|session|profile|kyc|identity|verification|otp|password|device|login"
                                     r"|beneficiar|saved|contact|paypref|membership|deletion", re.I)),
    ("Wallets & money", re.compile(r"wallet|transaction|payment|refund|topup|order|invoice|ledger|payout|withdraw"
                                   r"|deposit|bulk_|cart|schedule|autopilot|giftcard|referral|commission|bonus"
                                   r"|reward|provider_attempt|recovery|credit", re.I)),
    ("Chats & messages", re.compile(r"chat|message|support|ticket|feedback|rating|ask|notification|email|sms", re.I)),
    ("Activity & logs", re.compile(r"event|log|visitor|rate_limit|audit|analytics|traffic|view|click|impression", re.I)),
]
ACCOUNT_CORE = re.compile(r"^users?$|session|profile|wallets?$|kyc|identity|beneficiar|paypref|membership", re.I)

LINK_EXACT = {"user_id", "customer_id", "owner_id", "member_id", "account_user_id", "referrer_id", "referred_id",
              "referee_id", "inviter_id", "invitee_id", "buyer_id", "payer_id", "uid"}
LINK_EXCLUDE = {"created_by", "updated_by", "admin_id", "reviewed_by", "approved_by", "sender_id"}
REF_COLS = {"reference", "tx_reference", "transaction_reference", "payment_reference", "order_reference",
            "tx_ref", "txn_ref", "ref"}


def _now():
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _conn():
    c = _db.get_db_connection()
    c.row_factory = sqlite3.Row
    return c


def _q(name):
    return '"' + str(name).replace('"', '""') + '"'


def _is_link(col):
    c = col.lower()
    if c in LINK_EXCLUDE:
        return False
    return c in LINK_EXACT or c.endswith("_user_id") or c.endswith("user_id")


def _is_email(col):
    c = col.lower()
    return c == "email" or c.endswith("_email")


def _dec(v):
    """Text, decrypting values that look like Fernet tokens (encrypted PII)."""
    if v is None:
        return ""
    s = str(v)
    if _decrypt and s.startswith("gAAAAA"):
        try:
            s = str(_decrypt(s) or "")
        except Exception:
            pass
    return s.strip()


def _plain(v):
    return _dec(v).lower()


# ---------------------------------------------------------------- schema
def _ensure_schema():
    c = _conn()
    try:
        c.execute("""CREATE TABLE IF NOT EXISTS purge_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            created_at TEXT NOT NULL,
            admin TEXT,
            kind TEXT NOT NULL,
            summary TEXT NOT NULL,
            backup TEXT)""")
        c.execute("""CREATE TABLE IF NOT EXISTS purge_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT NOT NULL)""")
        c.commit()
    finally:
        c.close()


def _get_setting(key, default=None):
    try:
        c = _conn()
        try:
            r = c.execute("SELECT value FROM purge_settings WHERE key=?", (key,)).fetchone()
        finally:
            c.close()
        return json.loads(r["value"]) if r else default
    except Exception:
        return default


def _set_setting(key, value):
    c = _conn()
    try:
        c.execute("INSERT INTO purge_settings (key, value, updated_at) VALUES (?,?,?) "
                  "ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at",
                  (key, json.dumps(value), _now()))
        c.commit()
    finally:
        c.close()


def _tables(c):
    """Every real table with its columns and how rows link to a user."""
    out = []
    for r in c.execute("SELECT name, sql FROM sqlite_master WHERE type='table' ORDER BY name").fetchall():
        name = r["name"]
        if name.startswith("sqlite_"):
            continue
        sql = (r["sql"] or "").upper()
        if "CREATE VIRTUAL TABLE" in sql:
            continue
        cols = [x["name"] for x in c.execute(f"PRAGMA table_info({_q(name)})").fetchall()]
        try:
            n = c.execute(f"SELECT COUNT(*) AS n FROM {_q(name)}").fetchone()["n"]
        except Exception:
            n = None
        out.append({
            "name": name,
            "columns": cols,
            "rows": n,
            "rowid": "WITHOUT ROWID" not in sql,
            "link": [x for x in cols if _is_link(x)],
            "email": [x for x in cols if _is_email(x)],
            "ref": [x for x in cols if x.lower() in REF_COLS],
        })
    return out


def classify(t):
    """-> (action 'delete'|'keep', category, reason)."""
    name = t["name"]
    has_user_cols = bool(t["link"] or t["email"])
    if name.lower() == USERS_TABLE:
        return "delete", "Accounts & logins", "The user accounts themselves"
    if SYSTEM_ALWAYS.search(name):
        return "keep", "System", "System data (geo/IP, rates, provider set-up, config or Net365 tools). Never deleted by default"
    if ADS_NAME.search(name):
        if AD_EVENTS.search(name) and has_user_cols:
            return "delete", "Activity & logs", "Who saw/clicked ads (customer activity)"
        if t["link"]:
            return "keep", "Ads made by customers", "Has a customer column: probably ads built on /ads. Kept unless you tick it"
        return "keep", "System", "Ads and promotions made by the admin"
    if t["link"] or USER_NAMES.search(name) or t["email"]:
        cat = next((label for label, rx in CATEGORY_RULES if rx.search(name)), "Other customer data")
        why = ("Rows belong to a user (" + ", ".join(t["link"]) + ")") if t["link"] else \
              ("Contains customer emails" if t["email"] and not USER_NAMES.search(name) else "Customer data by its name")
        return "delete", cat, why
    if t["ref"] and re.search(r"pay|order|tx|topup|recharge", name, re.I):
        return "delete", "Wallets & money", "Order/payment records (reference column)"
    return "keep", "System", "No customer columns"


# ---------------------------------------------------------------- keep set
def _users(c):
    tabs = {r["name"] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
    if USERS_TABLE not in tabs:
        return [], []
    cols = [x["name"] for x in c.execute(f"PRAGMA table_info({USERS_TABLE})").fetchall()]
    want = [x for x in ("id", "email", "full_name", "name", "first_name", "last_name", "phone", "phone_number",
                        "account_status", "created_at", "last_login", "last_login_at") if x in cols]
    rows = c.execute(f"SELECT {', '.join(_q(x) for x in want)} FROM {USERS_TABLE} ORDER BY id").fetchall()
    users = []
    for r in rows:
        d = dict(r)
        name = d.get("full_name") or d.get("name") or " ".join(
            str(d.get(k) or "") for k in ("first_name", "last_name")).strip()
        users.append({
            "id": d.get("id"),
            "email": _plain(d.get("email")),
            "name": _dec(name),
            "phone": _plain(d.get("phone") or d.get("phone_number")),
            "status": d.get("account_status") or "active",
            "created_at": d.get("created_at"),
            "last_login": d.get("last_login") or d.get("last_login_at"),
        })
    return users, cols


def _row_kept(row, t, ids, emails, refs, parents):
    """Keep-side test. A row with user columns survives only if EVERY user it names is kept (so a referral between
    a kept and a deleted user goes). Rows without a user value fall back to email, order reference, then the
    parent row they hang off (chat_messages.conversation_id -> a kept chat_conversations row)."""
    vals = [str(row[c]).strip() for c in t["link"] if row[c] not in (None, "", 0)]
    if vals:
        return all(v in ids for v in vals)
    if _row_belongs(row, {"link": [], "email": t["email"], "ref": t["ref"]}, ids, emails, refs):
        return True
    for col, kept_parent_ids in parents:
        v = row[col]
        if v is not None and str(v) in kept_parent_ids:
            return True
    return False


def _parent_cols(t, names):
    """Columns like conversation_id / job_id that point at another table's id. -> [(col, parent table)]."""
    out = []
    for col in t["columns"]:
        cl = col.lower()
        if not cl.endswith("_id") or _is_link(col) or cl in LINK_EXCLUDE:
            continue
        stem = cl[:-3]
        for n in names:
            nl = n.lower()
            if n != t["name"] and (nl in (stem, stem + "s", stem + "es") or nl.endswith("_" + stem + "s")
                                   or nl.endswith("_" + stem)):
                out.append((col, n))
                break
    return out


def _row_belongs(row, t, ids, emails, refs):
    for col in t["link"]:
        v = row[col]
        if v is not None and str(v).strip() in ids:
            return True
    for col in t["email"]:
        if emails and _plain(row[col]) in emails:
            return True
    for col in t["ref"]:
        v = row[col]
        if refs and v is not None and str(v) in refs:
            return True
    return False


def _owned_refs(c, tables, ids, emails):
    """Transaction references owned by these users, so linked rows without a user column follow them."""
    refs = set()
    if not ids and not emails:
        return refs
    for t in tables:
        if not t["ref"] or not (t["link"] or t["email"]):
            continue
        cols = list(dict.fromkeys(t["ref"] + t["link"] + t["email"]))
        for row in c.execute(f"SELECT {', '.join(_q(x) for x in cols)} FROM {_q(t['name'])}"):
            if _row_belongs(row, {"link": t["link"], "email": t["email"], "ref": []}, ids, emails, set()):
                for col in t["ref"]:
                    if row[col]:
                        refs.add(str(row[col]))
    return refs


def _split(c, t, ids, emails, refs, parents=(), *, only_account_core=False):
    """-> (rowids_to_delete or None meaning 'all rows', kept_count, delete_count, kept 'id' values).
    ids/emails/refs describe the KEPT users; parents = [(column, kept ids of the parent table)]."""
    total = t["rows"] or 0
    keeping = bool(ids or emails)
    if only_account_core and not ACCOUNT_CORE.search(t["name"]):
        keeping = False
    if not keeping or total == 0:
        return None, 0, total, set()
    is_users = t["name"].lower() == USERS_TABLE
    if not is_users and not (t["link"] or t["email"] or t["ref"] or parents):
        return None, 0, total, set()   # nothing ties these rows to anyone: they all go
    if not t["rowid"]:
        return None, 0, total, set()
    has_id = "id" in t["columns"]
    want = t["link"] + t["email"] + t["ref"] + [col for col, _ in parents] + (["id"] if has_id else []) + \
        (["email"] if is_users and "email" in t["columns"] else [])
    cols = ["rowid AS __rid"] + [_q(x) for x in dict.fromkeys(want)]
    doomed, kept, kept_ids = [], 0, set()
    for row in c.execute(f"SELECT {', '.join(cols)} FROM {_q(t['name'])}"):
        if is_users:
            mine = str(row["id"]) in ids or bool(emails and "email" in row.keys() and _plain(row["email"]) in emails)
        else:
            mine = _row_kept(row, t, ids, emails, refs, parents)
        if mine:
            kept += 1
            if has_id and row["id"] is not None:
                kept_ids.add(str(row["id"]))
        else:
            doomed.append(row["__rid"])
    return doomed, kept, len(doomed), kept_ids


def _plan(c, body):
    """Shared by preview and run. -> (plan rows, tables by name, keep summary)."""
    tables = _tables(c)
    by_name = {t["name"]: t for t in tables}
    chosen = body.get("tables")
    if not isinstance(chosen, list):
        chosen = [t["name"] for t in tables if classify(t)[0] == "delete"]
    chosen = [n for n in dict.fromkeys(chosen)
              if n in by_name and not n.startswith("sqlite_") and n not in ("purge_log", "purge_settings")]

    keep_ids = {str(int(x)) for x in (body.get("keep_user_ids") or []) if str(x).strip().lstrip("-").isdigit()}
    keep_emails = {str(e).strip().lower() for e in (body.get("keep_emails") or []) if "@" in str(e)}
    # the kept users' own emails also protect their rows in tables that only store an email
    if keep_ids and USERS_TABLE in by_name:
        users, _ = _users(c)
        keep_emails |= {u["email"] for u in users if str(u["id"]) in keep_ids and u["email"]}
    only_core = bool(body.get("clear_kept_history"))
    refs = set() if only_core else _owned_refs(c, tables, keep_ids, keep_emails)

    # parents before children, so chat_messages can follow the kept chat_conversations
    deps = {n: [(col, p) for col, p in _parent_cols(by_name[n], chosen)] for n in chosen}
    done, kept_by_table, plan_by = set(), {}, {}
    for _ in range(len(chosen) + 1):
        for name in chosen:
            if name in done or any(p not in done for _, p in deps[name]):
                continue
            t = by_name[name]
            parents = [(col, kept_by_table.get(p, set())) for col, p in deps[name]]
            doomed, kept, gone, kept_ids = _split(c, t, keep_ids, keep_emails, refs, parents, only_account_core=only_core)
            kept_by_table[name] = kept_ids
            plan_by[name] = {"table": name, "category": classify(t)[1], "rows": t["rows"] or 0,
                             "delete": gone, "keep": kept, "_doomed": doomed}
            done.add(name)
        if len(done) == len(chosen):
            break
    for name in chosen:                     # circular references: decide without the parent rule
        if name not in done:
            t = by_name[name]
            doomed, kept, gone, _ = _split(c, t, keep_ids, keep_emails, refs, only_account_core=only_core)
            plan_by[name] = {"table": name, "category": classify(t)[1], "rows": t["rows"] or 0,
                             "delete": gone, "keep": kept, "_doomed": doomed}
    plan = [plan_by[n] for n in chosen]
    return plan, by_name, {"keep_ids": sorted(keep_ids, key=int), "keep_emails": sorted(keep_emails), "refs": len(refs)}


# ---------------------------------------------------------------- backup
def _db_path(c):
    for r in c.execute("PRAGMA database_list").fetchall():
        if r["name"] == "main":
            return r["file"] or ""
    return ""


def _backup_dir(path):
    d = os.getenv("PURGE_BACKUP_DIR") or os.path.join(os.path.dirname(os.path.abspath(path)), "purge_backups")
    os.makedirs(d, exist_ok=True)
    return d


def _backup(c, label):
    path = _db_path(c)
    if not path or not os.path.exists(path):
        raise RuntimeError("could not find the database file to copy")
    d = _backup_dir(path)
    size = os.path.getsize(path)
    free = shutil.disk_usage(d).free
    if free < size * 1.2 + 5_000_000:
        raise RuntimeError(f"not enough disk space for a backup (need about {size * 1.2 / 1e6:.0f} MB, "
                           f"{free / 1e6:.0f} MB free)")
    dest = os.path.join(d, f"pre-{label}-{datetime.now(timezone.utc).strftime('%Y%m%d-%H%M%S')}.db")
    target = sqlite3.connect(dest)
    try:
        c.backup(target)
    finally:
        target.close()
    return dest


# ---------------------------------------------------------------- delete
def _execute(c, plan, by_name):
    """Delete everything in the plan inside one transaction. -> {table: rows deleted}."""
    done = {}
    c.isolation_level = None
    c.execute("PRAGMA foreign_keys=OFF")
    c.execute("BEGIN IMMEDIATE")
    try:
        for p in plan:
            name, doomed = p["table"], p["_doomed"]
            if doomed is None:
                cur = c.execute(f"DELETE FROM {_q(name)}")
                done[name] = cur.rowcount if cur.rowcount is not None and cur.rowcount >= 0 else p["delete"]
            else:
                n = 0
                for i in range(0, len(doomed), CHUNK):
                    part = doomed[i:i + CHUNK]
                    cur = c.execute(f"DELETE FROM {_q(name)} WHERE rowid IN ({','.join('?' * len(part))})", part)
                    n += cur.rowcount or 0
                done[name] = n
        c.execute("COMMIT")
    except Exception:
        c.execute("ROLLBACK")
        raise
    finally:
        try:
            c.execute("PRAGMA foreign_keys=ON")
        except Exception:
            pass
    return done


def _reset_counters(c, names):
    """Restart AUTOINCREMENT ids for tables that are now empty."""
    try:
        if not c.execute("SELECT 1 FROM sqlite_master WHERE name='sqlite_sequence'").fetchone():
            return []
        reset = []
        for n in names:
            if c.execute(f"SELECT COUNT(*) AS n FROM {_q(n)}").fetchone()["n"] == 0:
                c.execute("DELETE FROM sqlite_sequence WHERE name=?", (n,))
                reset.append(n)
        return reset
    except Exception:
        logger.warning("purge: could not reset id counters", exc_info=True)
        return []


def _log(kind, admin, summary, backup=None):
    try:
        c = _conn()
        try:
            c.execute("INSERT INTO purge_log (created_at, admin, kind, summary, backup) VALUES (?,?,?,?,?)",
                      (_now(), str(admin)[:80], kind, json.dumps(summary), backup))
            c.commit()
        finally:
            c.close()
    except Exception:
        logger.warning("purge: could not write purge_log", exc_info=True)


def _public(plan):
    return [{k: v for k, v in p.items() if not k.startswith("_")} for p in plan]


# ---------------------------------------------------------------- single user
def _user_plan(c, uid):
    tables = _tables(c)
    users, _ = _users(c)
    u = next((x for x in users if str(x["id"]) == str(uid)), None)
    if not u:
        return None, None, None
    ids = {str(uid)}
    emails = {u["email"]} if u["email"] else set()
    refs = _owned_refs(c, tables, ids, emails)
    eligible = []
    for t in tables:
        action, cat, _ = classify(t)
        is_users = t["name"].lower() == USERS_TABLE
        # this user's own customer-made ads go too; other system tables never
        if (action == "delete" or cat == "Ads made by customers" or is_users) and t["rowid"]:
            eligible.append((t, cat, is_users))
    names = [t["name"] for t, _, _ in eligible]
    doomed_ids, plan_by = {}, {}

    def scan(t, cat, is_users, parents):
        has_id = "id" in t["columns"]
        want = t["link"] + t["email"] + t["ref"] + [col for col, _ in parents] + (["id"] if has_id or is_users else [])
        cols = ["rowid AS __rid"] + [_q(x) for x in dict.fromkeys(want)]
        doomed, gone_ids = [], set()
        for row in c.execute(f"SELECT {', '.join(cols)} FROM {_q(t['name'])}"):
            if is_users:
                mine = str(row["id"]) == str(uid)
            else:
                mine = _row_belongs(row, t, ids, emails, refs) or any(
                    row[col] is not None and str(row[col]) in pids for col, pids in parents)
            if mine:
                doomed.append(row["__rid"])
                if has_id and row["id"] is not None:
                    gone_ids.add(str(row["id"]))
        doomed_ids[t["name"]] = gone_ids
        if doomed:
            plan_by[t["name"]] = {"table": t["name"], "category": cat, "rows": t["rows"], "delete": len(doomed),
                                  "keep": (t["rows"] or 0) - len(doomed), "_doomed": doomed}

    deps = {t["name"]: _parent_cols(t, names) for t, _, _ in eligible}
    pending = list(eligible)
    for _ in range(len(eligible) + 1):
        rest = []
        for t, cat, is_users in pending:
            if any(p not in doomed_ids for _, p in deps[t["name"]]):
                rest.append((t, cat, is_users))
                continue
            parents = [(col, doomed_ids[p]) for col, p in deps[t["name"]]]
            if is_users or t["link"] or t["email"] or t["ref"] or parents:
                scan(t, cat, is_users, parents)
            else:
                doomed_ids[t["name"]] = set()        # not traceable to one person
        if not rest or len(rest) == len(pending):
            for t, cat, is_users in rest:            # circular: decide without parents
                scan(t, cat, is_users, [])
            break
        pending = rest
    plan = [plan_by[n] for n in names if n in plan_by]
    return u, plan, {t["name"]: t for t in tables}


# ---------------------------------------------------------------- routes
def init_purge(app, db, admin_required, decrypt=None):
    global _db, _decrypt
    _db, _decrypt = db, decrypt
    _ensure_schema()

    def _admin():
        try:
            from flask import g
            u = getattr(g, "current_user", None) or {}
            return str(u.get("email") or "admin")[:80]
        except Exception:
            return "admin"

    @app.get("/api/admin/purge/inventory")
    @admin_required
    def purge_inventory():
        c = _conn()
        try:
            tables = _tables(c)
            out = []
            for t in tables:
                action, cat, why = classify(t)
                out.append({"name": t["name"], "rows": t["rows"], "action": action, "category": cat, "reason": why,
                            "link": t["link"], "email": t["email"], "ref": t["ref"]})
            users, _ = _users(c)
            path = _db_path(c)
        finally:
            c.close()
        return jsonify(success=True, tables=out, users=users,
                       keep=_get_setting("keep", {"user_ids": [], "emails": []}),
                       db_file=os.path.basename(path or ""),
                       db_size_mb=round(os.path.getsize(path) / 1e6, 1) if path and os.path.exists(path) else None)

    @app.post("/api/admin/purge/preview")
    @admin_required
    def purge_preview():
        body = request.get_json(silent=True) or {}
        c = _conn()
        try:
            plan, _, keep = _plan(c, body)
        finally:
            c.close()
        _set_setting("keep", {"user_ids": keep["keep_ids"], "emails": sorted(
            {str(e).strip().lower() for e in (body.get("keep_emails") or []) if "@" in str(e)})})
        return jsonify(success=True, plan=_public(plan), keep=keep,
                       total_delete=sum(p["delete"] for p in plan), total_keep=sum(p["keep"] for p in plan))

    @app.post("/api/admin/purge/run")
    @admin_required
    def purge_run():
        body = request.get_json(silent=True) or {}
        if str(body.get("confirm") or "").strip() != CONFIRM_WORD:
            return jsonify(success=False, error=f"Type {CONFIRM_WORD} to confirm."), 400
        c = _conn()
        backup = None
        try:
            if not body.get("skip_backup"):
                try:
                    backup = _backup(c, "purge")
                except Exception as e:
                    return jsonify(success=False, error=f"Backup failed, so nothing was deleted: {e}. "
                                                        "Free some space, or tick 'skip backup' if you have a Railway backup."), 500
            plan, by_name, keep = _plan(c, body)
            t0 = time.time()
            done = _execute(c, plan, by_name)
            reset = _reset_counters(c, [p["table"] for p in plan]) if body.get("reset_ids") else []
            vacuumed = False
            if body.get("vacuum"):
                try:
                    c.execute("VACUUM")
                    vacuumed = True
                except Exception:
                    logger.warning("purge: VACUUM failed", exc_info=True)
        except Exception as e:
            logger.exception("purge failed")
            return jsonify(success=False, error=f"Purge failed and was rolled back, nothing changed: {e}",
                           backup=os.path.basename(backup) if backup else None), 500
        finally:
            c.close()
        summary = {"deleted": done, "total": sum(done.values()), "kept_users": len(keep["keep_ids"]),
                   "clear_kept_history": bool(body.get("clear_kept_history")), "ids_reset": reset,
                   "seconds": round(time.time() - t0, 2)}
        _log("purge", _admin(), summary, os.path.basename(backup) if backup else None)
        logger.warning(f"PURGE: {summary['total']} rows deleted from {len(done)} tables by {_admin()} "
                       f"(kept {summary['kept_users']} users, backup={backup})")
        return jsonify(success=True, summary=summary, vacuumed=vacuumed,
                       backup=os.path.basename(backup) if backup else None)

    @app.post("/api/admin/purge/user/<int:uid>/preview")
    @admin_required
    def purge_user_preview(uid):
        c = _conn()
        try:
            u, plan, _ = _user_plan(c, uid)
        finally:
            c.close()
        if not u:
            return jsonify(success=False, error="User not found"), 404
        return jsonify(success=True, user=u, plan=_public(plan), total=sum(p["delete"] for p in plan))

    @app.post("/api/admin/purge/user/<int:uid>")
    @admin_required
    def purge_user(uid):
        body = request.get_json(silent=True) or {}
        reason = str(body.get("reason") or "").strip()
        if len(reason) < 5:
            return jsonify(success=False, error="Give a reason (at least 5 characters)."), 400
        if str(body.get("confirm") or "").strip() != str(uid):
            return jsonify(success=False, error="Type the user's ID number to confirm."), 400
        c = _conn()
        backup = None
        try:
            u, plan, by_name = _user_plan(c, uid)
            if not u:
                return jsonify(success=False, error="User not found"), 404
            if body.get("backup"):
                try:
                    backup = _backup(c, f"user{uid}")
                except Exception as e:
                    return jsonify(success=False, error=f"Backup failed, so nothing was deleted: {e}"), 500
            done = _execute(c, plan, by_name)
        except Exception as e:
            logger.exception("single-user purge failed")
            return jsonify(success=False, error=f"Purge failed and was rolled back: {e}"), 500
        finally:
            c.close()
        # counts and the reason only: no name, email or phone is kept after a purge
        summary = {"user_id": uid, "deleted": done, "total": sum(done.values()), "reason": reason[:300]}
        _log("user", _admin(), summary, os.path.basename(backup) if backup else None)
        logger.warning(f"PURGE: user {uid} permanently purged ({summary['total']} rows) by {_admin()}")
        return jsonify(success=True, summary=summary)

    @app.get("/api/admin/purge/backups")
    @admin_required
    def purge_backups():
        c = _conn()
        try:
            path = _db_path(c)
        finally:
            c.close()
        d = _backup_dir(path) if path else None
        files = []
        if d and os.path.isdir(d):
            for f in sorted(os.listdir(d), reverse=True):
                if f.endswith(".db"):
                    p = os.path.join(d, f)
                    files.append({"name": f, "size_mb": round(os.path.getsize(p) / 1e6, 1),
                                  "created": datetime.fromtimestamp(os.path.getmtime(p), timezone.utc).isoformat(timespec="seconds")})
        free = round(shutil.disk_usage(d).free / 1e6) if d else None
        return jsonify(success=True, backups=files, folder=d, free_mb=free)

    @app.delete("/api/admin/purge/backups/<name>")
    @admin_required
    def purge_backup_delete(name):
        if not re.fullmatch(r"pre-[A-Za-z0-9_-]+\.db", name or ""):
            return jsonify(success=False, error="Bad name"), 400
        c = _conn()
        try:
            path = _db_path(c)
        finally:
            c.close()
        p = os.path.join(_backup_dir(path), name)
        if not os.path.exists(p):
            return jsonify(success=False, error="Not found"), 404
        os.remove(p)
        return jsonify(success=True)

    @app.get("/api/admin/purge/log")
    @admin_required
    def purge_history():
        c = _conn()
        try:
            rows = [dict(r) for r in c.execute("SELECT * FROM purge_log ORDER BY id DESC LIMIT 50").fetchall()]
        finally:
            c.close()
        for r in rows:
            try:
                r["summary"] = json.loads(r["summary"])
            except Exception:
                pass
        return jsonify(success=True, log=rows)

    @app.get("/admin_purge.js")
    def admin_purge_js():
        resp = Response(ADMIN_JS, mimetype="application/javascript")
        resp.headers["Cache-Control"] = "no-cache"
        return resp

    logger.info("Data purge tools loaded (/api/admin/purge/*)")


# ---------------------------------------------------------------- admin panel (rendered into #tab-purge)
ADMIN_JS = r"""
(function () {

  if (!document.getElementById('n365ToolsCss')) { const st = document.createElement('style'); st.id = 'n365ToolsCss';
    st.textContent = '#tab-purge input:not([type=checkbox]):not([type=color]):not([type=file]),#tab-purge textarea,#tab-system-ads input:not([type=checkbox]):not([type=color]):not([type=file]),#tab-system-ads textarea,#tab-system-ads select{padding:8px 10px;border:1px solid var(--border,#cbd5e1);border-radius:8px;font:inherit;font-size:13px;margin-top:4px;box-sizing:border-box;background:var(--bg-card,#fff);color:inherit}#tab-system-ads input[type=color]{width:100%;height:36px;margin-top:4px;border-radius:8px}@media(max-width:900px){#tab-system-ads .sa-grid{grid-template-columns:1fr!important}}';
    document.head.appendChild(st); }
  const S = { inv: null, keep: new Set(), tables: new Set(), preview: null };
  const $ = (id) => document.getElementById(id);
  const esc = (s) => (typeof escapeHtml === 'function' ? escapeHtml(String(s ?? '')) : String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c])));
  const toast = (m, t) => (typeof showToast === 'function' ? showToast(m, t || 'info') : alert(m));
  const post = (p, b) => adminFetch(p, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(b || {}) });
  const n = (x) => Number(x || 0).toLocaleString();

  function shell() {
    const el = $('tab-purge');
    el.innerHTML = `
    <div class="panel">
      <h3><i class="fas fa-broom"></i> Clean data before go-live</h3>
      <p style="color:var(--text-secondary);font-size:13px;margin:6px 0 4px">Removes test customers and their transactions. System data (geo/IP, exchange rates, provider set-up, your own ads, settings) is left alone.
      A full copy of the database is saved first, and the whole purge succeeds or nothing changes.</p>
      <div id="pgDbInfo" style="font-size:12px;color:var(--text-secondary)"></div>
    </div>
    <div class="panel">
      <h3>1. Users to keep <span class="badge badge-success" id="pgKeepCount">0</span></h3>
      <p style="color:var(--text-secondary);font-size:13px">Tick the accounts that must survive (for example the YC users). Everything that belongs to them is kept too.</p>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin:8px 0">
        <input id="pgSearch" placeholder="Search name, email, phone or ID" style="flex:1;min-width:220px">
        <button class="btn btn-sm" id="pgTickShown">Tick all shown</button>
        <button class="btn btn-sm" id="pgUntickShown">Untick all shown</button>
        <label style="font-size:13px;display:flex;align-items:center;gap:6px"><input type="checkbox" id="pgOnlyKept"> Show kept only</label>
      </div>
      <textarea id="pgKeepEmails" rows="2" placeholder="Optional: extra emails to keep, one per line (also keeps rows that only store the email)" style="width:100%;font-size:13px"></textarea>
      <div id="pgUsers" style="max-height:340px;overflow:auto;margin-top:8px;border:1px solid var(--border,#2a3446);border-radius:8px"></div>
    </div>
    <div class="panel">
      <h3>2. What to delete</h3>
      <div style="display:flex;gap:8px;flex-wrap:wrap;margin:6px 0 10px">
        <button class="btn btn-sm" data-preset="all">Everything customer-related (recommended)</button>
        <button class="btn btn-sm" data-preset="money">Transactions only</button>
        <button class="btn btn-sm" data-preset="none">Clear ticks</button>
      </div>
      <label style="font-size:13px;display:flex;gap:6px;align-items:flex-start;margin-bottom:8px"><input type="checkbox" id="pgClearKept">
        <span>Also clear the kept users' own transactions and activity (keep only their account, wallet and profile). Leave this off to keep their history.</span></label>
      <div id="pgTables"></div>
    </div>
    <div class="panel">
      <h3>3. Preview, then purge</h3>
      <button class="btn btn-primary" id="pgPreviewBtn"><i class="fas fa-eye"></i> Preview</button>
      <div id="pgPreview" style="margin-top:12px"></div>
    </div>
    <div class="panel">
      <h3>Backups and history</h3>
      <p style="color:var(--text-secondary);font-size:13px">Backups contain customers' personal data. Delete them once you're sure the purge was right.</p>
      <div id="pgBackups"></div><div id="pgLog" style="margin-top:12px"></div>
    </div>`;
    $('pgSearch').oninput = renderUsers;
    $('pgOnlyKept').onchange = renderUsers;
    $('pgTickShown').onclick = () => { shownUsers().forEach(u => S.keep.add(String(u.id))); renderUsers(); };
    $('pgUntickShown').onclick = () => { shownUsers().forEach(u => S.keep.delete(String(u.id))); renderUsers(); };
    $('pgPreviewBtn').onclick = preview;
    el.querySelectorAll('[data-preset]').forEach(b => b.onclick = () => preset(b.dataset.preset));
  }

  function shownUsers() {
    const q = ($('pgSearch').value || '').trim().toLowerCase();
    const only = $('pgOnlyKept').checked;
    return (S.inv.users || []).filter(u => (!only || S.keep.has(String(u.id))) &&
      (!q || [u.id, u.email, u.name, u.phone].join(' ').toLowerCase().includes(q)));
  }

  function renderUsers() {
    const list = shownUsers();
    $('pgKeepCount').textContent = S.keep.size + ' kept / ' + (S.inv.users || []).length + ' users';
    if (!list.length) { $('pgUsers').innerHTML = '<div class="empty-state">No users match.</div>'; return; }
    $('pgUsers').innerHTML = '<table class="data-table" style="width:100%;font-size:13px"><thead><tr><th>Keep</th><th>ID</th><th>Name</th><th>Email</th><th>Phone</th><th>Status</th><th>Joined</th></tr></thead><tbody>' +
      list.slice(0, 1000).map(u => `<tr style="${S.keep.has(String(u.id)) ? 'background:rgba(34,197,94,.12)' : ''}">
        <td><input type="checkbox" data-uid="${u.id}" ${S.keep.has(String(u.id)) ? 'checked' : ''}></td>
        <td>${u.id}</td><td>${esc(u.name)}</td><td>${esc(u.email)}</td><td>${esc(u.phone)}</td><td>${esc(u.status)}</td><td>${esc((u.created_at || '').slice(0, 10))}</td></tr>`).join('') +
      '</tbody></table>' + (list.length > 1000 ? '<div class="empty-state">Showing the first 1,000. Use search.</div>' : '');
    $('pgUsers').querySelectorAll('[data-uid]').forEach(cb => cb.onchange = () => {
      cb.checked ? S.keep.add(cb.dataset.uid) : S.keep.delete(cb.dataset.uid); renderUsers(); });
  }

  function preset(kind) {
    S.tables.clear();
    (S.inv.tables || []).forEach(t => {
      if (kind === 'all' && t.action === 'delete') S.tables.add(t.name);
      if (kind === 'money' && t.category === 'Wallets & money' && t.name.toLowerCase() !== 'wallets') S.tables.add(t.name);
    });
    S.preview = null; $('pgPreview').innerHTML = '';
    renderTables();
  }

  function renderTables() {
    const groups = {};
    (S.inv.tables || []).forEach(t => (groups[t.category] = groups[t.category] || []).push(t));
    const order = ['Accounts & logins', 'Wallets & money', 'Chats & messages', 'Activity & logs', 'Other customer data', 'Ads made by customers', 'System'];
    $('pgTables').innerHTML = order.filter(g => groups[g]).map(g => `
      <details ${g === 'System' ? '' : 'open'} style="margin-bottom:10px">
        <summary style="cursor:pointer;font-weight:600">${esc(g)} <span style="color:var(--text-secondary);font-weight:400">(${groups[g].length} tables, ${n(groups[g].reduce((a, t) => a + (t.rows || 0), 0))} rows)</span></summary>
        <table class="data-table" style="width:100%;font-size:13px;margin-top:6px"><thead><tr><th>Delete</th><th>Table</th><th>Rows</th><th>Why</th></tr></thead><tbody>
        ${groups[g].map(t => `<tr><td><input type="checkbox" data-table="${esc(t.name)}" ${S.tables.has(t.name) ? 'checked' : ''}></td>
          <td><code>${esc(t.name)}</code></td><td>${n(t.rows)}</td><td style="color:var(--text-secondary)">${esc(t.reason)}</td></tr>`).join('')}
        </tbody></table></details>`).join('');
    $('pgTables').querySelectorAll('[data-table]').forEach(cb => cb.onchange = () => {
      cb.checked ? S.tables.add(cb.dataset.table) : S.tables.delete(cb.dataset.table); S.preview = null; $('pgPreview').innerHTML = ''; });
  }

  function body() {
    return {
      tables: [...S.tables],
      keep_user_ids: [...S.keep].map(Number),
      keep_emails: ($('pgKeepEmails').value || '').split(/[\s,;]+/).filter(x => x.includes('@')),
      clear_kept_history: $('pgClearKept').checked,
    };
  }

  async function preview() {
    if (!S.tables.size) { toast('Tick at least one table to delete', 'error'); return; }
    $('pgPreview').innerHTML = '<div class="empty-state">Working out what would be deleted…</div>';
    const d = await post('/api/admin/purge/preview', body());
    if (!d.success) { $('pgPreview').innerHTML = `<div class="empty-state">${esc(d.error || 'Preview failed')}</div>`; return; }
    S.preview = d;
    const rows = d.plan.filter(p => p.rows).sort((a, b) => b.delete - a.delete);
    $('pgPreview').innerHTML = `
      <div class="metric-grid" style="grid-template-columns:repeat(3,1fr)">
        <div class="metric-card"><div class="value" style="color:#ef4444">${n(d.total_delete)}</div><div class="label">rows will be deleted</div></div>
        <div class="metric-card"><div class="value" style="color:#22c55e">${n(d.total_keep)}</div><div class="label">rows kept for ${d.keep.keep_ids.length} kept users</div></div>
        <div class="metric-card"><div class="value">${d.plan.length}</div><div class="label">tables touched</div></div>
      </div>
      <table class="data-table" style="width:100%;font-size:13px;margin:10px 0"><thead><tr><th>Table</th><th>Now</th><th>Delete</th><th>Keep</th></tr></thead><tbody>
      ${rows.map(p => `<tr><td><code>${esc(p.table)}</code></td><td>${n(p.rows)}</td><td style="color:#ef4444">${n(p.delete)}</td><td style="color:#22c55e">${n(p.keep)}</td></tr>`).join('') || '<tr><td colspan="4">The ticked tables are already empty.</td></tr>'}
      </tbody></table>
      <div style="border:1px solid #ef4444;border-radius:10px;padding:12px">
        <label style="display:block;font-size:13px;margin-bottom:6px"><input type="checkbox" id="pgResetIds"> Restart ID numbers in tables that end up empty</label>
        <label style="display:block;font-size:13px;margin-bottom:6px"><input type="checkbox" id="pgVacuum"> Shrink the database file afterwards (VACUUM; needs free space, briefly locks the app)</label>
        <label style="display:block;font-size:13px;margin-bottom:10px"><input type="checkbox" id="pgSkipBackup"> Skip the automatic backup (only if you made a Railway backup just now)</label>
        <div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap">
          <input id="pgConfirm" placeholder="Type PURGE" style="max-width:160px">
          <button class="btn btn-danger" id="pgRunBtn"><i class="fas fa-trash"></i> Delete ${n(d.total_delete)} rows</button>
        </div>
      </div>`;
    $('pgRunBtn').onclick = run;
  }

  async function run() {
    if (($('pgConfirm').value || '').trim() !== 'PURGE') { toast('Type PURGE to confirm', 'error'); return; }
    const b = Object.assign(body(), { confirm: 'PURGE', reset_ids: $('pgResetIds').checked, vacuum: $('pgVacuum').checked, skip_backup: $('pgSkipBackup').checked });
    $('pgRunBtn').disabled = true; $('pgRunBtn').textContent = 'Backing up and purging…';
    try {
      const d = await post('/api/admin/purge/run', b);
      if (!d.success) { toast(d.error || 'Purge failed', 'error'); $('pgRunBtn').disabled = false; $('pgRunBtn').textContent = 'Try again'; return; }
      toast(`Purged ${n(d.summary.total)} rows` + (d.backup ? ` — backup ${d.backup}` : ''), 'success');
      await load();
      $('pgPreview').innerHTML = `<div class="empty-state" style="color:#22c55e">Done: ${n(d.summary.total)} rows deleted in ${d.summary.seconds}s. ${d.backup ? 'Backup saved as ' + esc(d.backup) + '.' : 'No backup was made.'}</div>`;
    } catch (e) { toast(e.message, 'error'); $('pgRunBtn').disabled = false; }
  }

  async function loadSide() {
    try {
      const b = await adminFetch('/api/admin/purge/backups');
      $('pgBackups').innerHTML = (b.backups || []).length ? '<table class="data-table" style="width:100%;font-size:13px"><thead><tr><th>Backup</th><th>Size</th><th>Saved</th><th></th></tr></thead><tbody>' +
        b.backups.map(f => `<tr><td><code>${esc(f.name)}</code></td><td>${f.size_mb} MB</td><td>${esc(f.created)}</td><td><button class="btn btn-sm btn-danger" data-del="${esc(f.name)}">Delete</button></td></tr>`).join('') +
        `</tbody></table><div style="font-size:12px;color:var(--text-secondary);margin-top:4px">${b.free_mb} MB free on the volume</div>` : '<div class="empty-state">No backups yet.</div>';
      $('pgBackups').querySelectorAll('[data-del]').forEach(x => x.onclick = async () => {
        if (!confirm('Delete backup ' + x.dataset.del + '? This cannot be undone.')) return;
        await adminFetch('/api/admin/purge/backups/' + encodeURIComponent(x.dataset.del), { method: 'DELETE' }); loadSide(); });
      const l = await adminFetch('/api/admin/purge/log');
      $('pgLog').innerHTML = (l.log || []).length ? '<table class="data-table" style="width:100%;font-size:13px"><thead><tr><th>When</th><th>What</th><th>Rows</th><th>By</th></tr></thead><tbody>' +
        l.log.map(r => `<tr><td>${esc(r.created_at)}</td><td>${r.kind === 'user' ? 'User #' + esc(r.summary.user_id) + ' purged' : 'Bulk purge (kept ' + esc(r.summary.kept_users) + ' users)'}</td><td>${n(r.summary.total)}</td><td>${esc(r.admin)}</td></tr>`).join('') + '</tbody></table>' : '';
    } catch (e) { }
  }

  async function load() {
    if (!$('pgUsers')) shell();
    const d = await adminFetch('/api/admin/purge/inventory');
    if (!d.success) { $('pgUsers').innerHTML = esc(d.error || 'Could not load'); return; }
    S.inv = d;
    if (!S.keep.size) (d.keep.user_ids || []).forEach(id => S.keep.add(String(id)));
    if (!$('pgKeepEmails').value) $('pgKeepEmails').value = (d.keep.emails || []).join('\n');
    if (!S.tables.size) d.tables.forEach(t => t.action === 'delete' && S.tables.add(t.name));
    const total = d.tables.reduce((a, t) => a + (t.rows || 0), 0);
    $('pgDbInfo').textContent = `Database ${d.db_file || ''} · ${d.db_size_mb ?? '?'} MB · ${d.tables.length} tables · ${n(total)} rows · ${d.users.length} users`;
    renderUsers(); renderTables(); loadSide();
  }

  // Single-user permanent purge (used from the Users list)
  window.purgeUserForever = async function (uid) {
    let p;
    try { p = await post(`/api/admin/purge/user/${uid}/preview`, {}); } catch (e) { toast(e.message, 'error'); return; }
    if (!p.success) { toast(p.error || 'Could not load user', 'error'); return; }
    const lines = p.plan.map(x => `  ${x.table}: ${x.delete}`).join('\n');
    const reason = prompt(`PERMANENTLY purge user #${uid} (${p.user.email || p.user.name || ''})?\n\nThis removes ${p.total} rows and cannot be undone:\n${lines}\n\nReason (at least 5 characters):`);
    if (!reason) return;
    const typed = prompt(`Type the user ID (${uid}) to confirm the permanent purge:`);
    if (String(typed || '').trim() !== String(uid)) { toast('Not confirmed — nothing deleted', 'info'); return; }
    const d = await post(`/api/admin/purge/user/${uid}`, { reason, confirm: String(uid) });
    if (!d.success) { toast(d.error || 'Purge failed', 'error'); return; }
    toast(`User #${uid} purged (${d.summary.total} rows)`, 'success');
    try { if (typeof loadUsers === 'function') loadUsers(); } catch (e) { }
    try { if (typeof showUsersSub === 'function') showUsersSub('dir'); } catch (e) { }
  };

  window.loadPurge = function () { load().catch(e => toast(e.message, 'error')); };
})();
"""
