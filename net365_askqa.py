"""Ask Net365: log what customers ask, show the admin how each question was handled, and let the admin reply.

Customer side (public, rate limited):
  POST /api/ask/log        {question, outcome, shown, matched, visitor, email?}  -> {id}
  POST /api/ask/feedback   {id, visitor, helpful}     "Did this answer your question?" No re-opens the question for the admin
  POST /api/ask/contact    {id, visitor, email}       a guest leaves an email so the team can reply
  GET  /api/ask/replies?visitor=KEY                   replies from the team that this customer has not seen yet
  POST /api/ask/replies/seen {ids, visitor}

Admin (admin.html > Ask Net365):
  GET  /api/admin/ask?filter=open|wrong|all           questions with how they were handled, plus counts
  POST /api/admin/ask/<id>/answer {answer, in_app, email}   reply: shown live in the Ask box, in the notification bell, and/or by email
  POST /api/admin/ask/<id>/flag   {flag: correct | wrong | close}

outcome: action (opened a screen), answered (a scenario answer), unanswered (no reliable answer, the customer was told the team
will get back to them), other.  A question is "open" when it was unanswered or the customer said the answer did not help.
Long digit strings (phone, meter, card numbers), emails and stated PINs/passwords are masked before saving.

AI answers (net365_brain.py, OpenRouter)
  POST /api/ask/ai        {question, visitor, country}          -> {id, answer, handoff}
  POST /api/ask/rate      {id, visitor, stars 1-5, comment?}
Chat bots (header X-Bot-Secret)
  POST /api/whatsapp/askai       {wa, question, country, channel}          -> {id, answer, handoff}
  POST /api/whatsapp/askai/log   {wa, question, outcome, shown, channel}   -> {id}
  POST /api/whatsapp/askai/rate  {wa, id, helpful}
Admin
  GET  /api/admin/ask?filter=open|wrong|all&channel=web|whatsapp|telegram&search=
  POST /api/admin/ask/insights                     AI briefing from recent questions
  POST /api/admin/ask/knowledge/<id>/delete        remove a taught answer
"""
import hmac
import logging
import os
import re
import threading
import time

from flask import jsonify, request

import net365_brain as brain

logger = logging.getLogger("net365.askqa")

_state = {}
_lock = threading.Lock()
_hits = {}
OUTCOMES = ("action", "answered", "unanswered", "other")
EMAIL = re.compile(r"^[^@\s]{1,64}@[^@\s]{1,200}\.[^@\s]{2,}$")
VK = re.compile(r"^[A-Za-z0-9_-]{8,64}$")


def _conn():
    return _state["conn"]()


def _close(c):
    try:
        c.close()
    except Exception:
        pass


def _schema():
    c = _conn()
    try:
        c.execute("CREATE TABLE IF NOT EXISTS ask_questions (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, visitor TEXT, email TEXT, country TEXT, "
                  "question TEXT NOT NULL, outcome TEXT, shown TEXT, matched TEXT, status TEXT DEFAULT 'auto', feedback TEXT, admin_flag TEXT, "
                  "admin_answer TEXT, answered_by TEXT, answered_at TEXT, delivered TEXT, seen INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_ask_status ON ask_questions(status, id)")
        c.execute("CREATE INDEX IF NOT EXISTS idx_ask_visitor ON ask_questions(visitor, seen)")
        have = {r["name"] for r in c.execute("PRAGMA table_info(ask_questions)").fetchall()}
        for col, kind in (("channel", "TEXT DEFAULT 'web'"), ("chat", "TEXT"), ("stars", "INTEGER"), ("comment", "TEXT"),
                          ("ai_answer", "TEXT"), ("topic", "TEXT"), ("model", "TEXT")):
            if col not in have:
                c.execute("ALTER TABLE ask_questions ADD COLUMN %s %s" % (col, kind))
        c.execute("CREATE TABLE IF NOT EXISTS ask_knowledge (id INTEGER PRIMARY KEY AUTOINCREMENT, question TEXT NOT NULL, answer TEXT NOT NULL, "
                  "created_at TEXT DEFAULT CURRENT_TIMESTAMP)")
        c.commit()
    finally:
        _close(c)


def _mask(t, n=300):
    t = re.sub(r"\s+", " ", str(t or "")).strip()[:n]
    t = brain.redact(t)
    return re.sub(r"[<>\u0000-\u001f]", " ", t)


def _plain(t, n):
    return re.sub(r"[<>\u0000-\u001f]", " ", re.sub(r"\s+", " ", str(t or ""))).strip()[:n]


def _limited(key, n, per):
    now = time.time()
    with _lock:
        arr = [t for t in _hits.get(key, []) if now - t < per]
        if len(arr) >= n:
            _hits[key] = arr
            return True
        arr.append(now)
        _hits[key] = arr
        if len(_hits) > 20000:
            _hits.clear()
    return False


def init_askqa(app, get_conn, admin_required, get_user=None, get_client_ip=None, notify=None, send_email=None):
    """get_user() -> the signed-in user dict or None (get_authenticated_user). notify(user_id, title, message) adds a bell notification.
    send_email(to, subject, message) sends an email. Either may be None."""
    _state["conn"] = get_conn
    try:
        _schema()
    except Exception as e:
        logger.warning("ask log tables not ready: %s", e)

    def ip():
        try:
            return (get_client_ip() if get_client_ip else request.remote_addr) or "?"
        except Exception:
            return request.remote_addr or "?"

    def me():
        try:
            u = get_user() if get_user else None
            return u if u and u.get("id") else None
        except Exception:
            return None

    def vk_of(b):
        v = str(b.get("visitor") or request.args.get("visitor") or "")
        return v if VK.match(v) else ""

    def owns(row, user, vk):
        return bool(row) and bool((user and row["user_id"] == user.get("id")) or (vk and row["visitor"] == vk))

    def rows_of(sql, args=()):
        c = _conn()
        try:
            return c.execute(sql, args).fetchall()
        finally:
            _close(c)

    def insert(**cols):
        c = _conn()
        try:
            cur = c.execute("INSERT INTO ask_questions (%s) VALUES (%s)" % (", ".join(cols), ", ".join("?" * len(cols))), tuple(cols.values()))
            c.commit()
            return cur.lastrowid
        finally:
            _close(c)

    def think(question, country, who_col, who):
        """Ask the AI, with this person's last few turns and the team's approved answers. None when unavailable."""
        used = rows_of("SELECT COUNT(*) AS n FROM ask_questions WHERE model IS NOT NULL AND created_at >= date('now')")[0]["n"]
        if used >= brain.daily_limit():
            return None
        history = []
        if who:  # who_col is one of two fixed column names chosen by the caller, never user input
            history = [(r["question"], r["ai_answer"]) for r in reversed(rows_of(
                "SELECT question, ai_answer FROM ask_questions WHERE " + who_col + " = ? AND ai_answer IS NOT NULL "
                "AND created_at >= datetime('now','-30 minutes') ORDER BY id DESC LIMIT 3", (who,)))]
        words = set(re.findall(r"[a-z0-9]{3,}", question.lower()))
        known = rows_of("SELECT question, answer FROM ask_knowledge ORDER BY id DESC LIMIT 300")
        scored = sorted(((len(words & set(re.findall(r"[a-z0-9]{3,}", k["question"].lower()))), i, k) for i, k in enumerate(known)),
                        key=lambda x: (-x[0], x[1]))
        return brain.answer(question, country, history, [(k["question"], k["answer"]) for score, _, k in scored[:6] if score])

    def ai_columns(a):
        return {"outcome": "unanswered" if a["handoff"] else "answered", "status": "open" if a["handoff"] else "auto",
                "shown": _plain(a["answer"], 200), "matched": "ai", "ai_answer": a["answer"], "topic": a["topic"], "model": a["model"]}

    def country_of(b):
        return re.sub(r"[^A-Z]", "", str(b.get("country") or "").upper())[:2]

    # ------------------------------------------------------------------ AI answers and ratings (website)
    @app.route("/api/ask/ai", methods=["POST"])
    def ask_ai():
        if _limited("ai:" + ip(), 8, 60) or _limited("aiday:" + ip(), 80, 86400):
            return jsonify({"success": False, "error": "slow_down"}), 429
        b = request.get_json(silent=True) or {}
        q = _mask(b.get("question"), 500)
        if len(q) < 2:
            return jsonify({"success": False}), 400
        _schema()
        user, vk, country = me(), vk_of(b), country_of(b)
        a = think(q, country, "visitor", vk)
        if not a:
            return jsonify({"success": False, "error": "unavailable"})
        qid = insert(user_id=user.get("id") if user else None, visitor=vk, country=country, question=q, channel="web", **ai_columns(a))
        return jsonify({"success": True, "id": qid, "answer": a["answer"], "handoff": a["handoff"], "signed_in": bool(user)})

    def save_rating(row_id, stars, comment):
        good = None if stars == 3 else stars > 3
        c = _conn()
        try:
            c.execute("UPDATE ask_questions SET stars = ?, comment = COALESCE(?, comment), feedback = ?, "
                      "status = CASE WHEN ? THEN 'open' ELSE status END WHERE id = ?",
                      (stars, comment or None, None if good is None else ("up" if good else "down"), 1 if good is False else 0, row_id))
            c.commit()
        finally:
            _close(c)

    def as_int(v):
        try:
            n = int(v)
            return n if 0 < n < 2 ** 62 else 0
        except (TypeError, ValueError, OverflowError):
            return 0

    @app.route("/api/ask/rate", methods=["POST"])
    def ask_rate():
        if _limited("rate:" + ip(), 30, 60):
            return jsonify({"success": False}), 429
        b = request.get_json(silent=True) or {}
        stars = as_int(b.get("stars"))
        if not 1 <= stars <= 5:
            return jsonify({"success": False}), 400
        found = rows_of("SELECT * FROM ask_questions WHERE id = ?", (as_int(b.get("id")),))
        if not found or not owns(found[0], me(), vk_of(b)):
            return jsonify({"success": False}), 404
        save_rating(found[0]["id"], stars, _mask(b.get("comment")))
        return jsonify({"success": True})

    # ------------------------------------------------------------------ chat bots
    def bot_request():
        """Returns (body, chat id, channel) for a genuine bot call, else None."""
        want = os.getenv("WHATSAPP_BOT_SECRET", "").strip()
        if not want or not hmac.compare_digest(request.headers.get("X-Bot-Secret", "").encode(), want.encode()):
            return None
        b = request.get_json(silent=True) or {}
        wa = re.sub(r"\D", "", str(b.get("wa") or ""))
        if not 5 <= len(wa) <= 20:
            return None
        _schema()
        return b, wa, "telegram" if b.get("channel") == "telegram" else "whatsapp"

    @app.route("/api/whatsapp/askai", methods=["POST"])
    def ask_bot_ai():
        got = bot_request()
        if not got:
            return jsonify({"success": False, "error": "forbidden"}), 403
        b, wa, channel = got
        if _limited("botai:" + wa, 8, 60) or _limited("botaiday:" + wa, 60, 86400):
            return jsonify({"success": False, "error": "slow_down"}), 429
        q = _mask(b.get("question"), 500)
        if len(q) < 2:
            return jsonify({"success": False}), 400
        country = country_of(b)
        a = think(q, country, "chat", wa)
        if not a:
            return jsonify({"success": False, "error": "unavailable"})
        qid = insert(chat=wa, channel=channel, country=country, question=q, **ai_columns(a))
        return jsonify({"success": True, "id": qid, "answer": a["answer"], "handoff": a["handoff"]})

    @app.route("/api/whatsapp/askai/log", methods=["POST"])
    def ask_bot_log():
        got = bot_request()
        if not got:
            return jsonify({"success": False, "error": "forbidden"}), 403
        b, wa, channel = got
        if _limited("botlog:" + wa, 30, 60):
            return jsonify({"success": False}), 429
        q = _mask(b.get("question"), 500)
        if len(q) < 2:
            return jsonify({"success": False}), 400
        outcome = b.get("outcome") if b.get("outcome") in OUTCOMES else "other"
        qid = insert(chat=wa, channel=channel, country=country_of(b), question=q, outcome=outcome, shown=_plain(b.get("shown"), 200),
                     status="open" if outcome == "unanswered" else "auto")
        return jsonify({"success": True, "id": qid})

    @app.route("/api/whatsapp/askai/rate", methods=["POST"])
    def ask_bot_rate():
        got = bot_request()
        if not got:
            return jsonify({"success": False, "error": "forbidden"}), 403
        b, wa, _channel = got
        found = rows_of("SELECT id FROM ask_questions WHERE id = ? AND chat = ?", (as_int(b.get("id")), wa))
        if not found:
            return jsonify({"success": False}), 404
        good = bool(b.get("helpful"))
        c = _conn()
        try:
            c.execute("UPDATE ask_questions SET feedback = ?, status = CASE WHEN ? THEN status ELSE 'open' END WHERE id = ?",
                      ("up" if good else "down", 1 if good else 0, found[0]["id"]))
            c.commit()
        finally:
            _close(c)
        return jsonify({"success": True})

    @app.route("/api/ask/log", methods=["POST"])
    def ask_log():
        if _limited("log:" + ip(), 30, 60):
            return jsonify({"success": False}), 429
        b = request.get_json(silent=True) or {}
        q = _mask(b.get("question"))
        if len(q) < 2:
            return jsonify({"success": False}), 400
        outcome = b.get("outcome") if b.get("outcome") in OUTCOMES else "other"
        user, vk = me(), vk_of(b)
        email = str(b.get("email") or "").strip()[:254]
        email = email if EMAIL.match(email) else ""
        status = "open" if outcome == "unanswered" else "auto"
        _schema()
        c = _conn()
        try:
            cur = c.execute("INSERT INTO ask_questions (user_id, visitor, email, country, question, outcome, shown, matched, status) VALUES (?,?,?,?,?,?,?,?,?)",
                            (user.get("id") if user else None, vk, email, str(b.get("country") or "")[:2].upper(), q, outcome, _plain(b.get("shown"), 200),
                             _plain(b.get("matched"), 40), status))
            c.commit()
            qid = cur.lastrowid
        finally:
            _close(c)
        return jsonify({"success": True, "id": qid, "signed_in": bool(user)})

    def load(c, qid):
        return c.execute("SELECT * FROM ask_questions WHERE id = ?", (qid,)).fetchone()

    @app.route("/api/ask/feedback", methods=["POST"])
    def ask_feedback():
        if _limited("fb:" + ip(), 30, 60):
            return jsonify({"success": False}), 429
        b = request.get_json(silent=True) or {}
        user, vk = me(), vk_of(b)
        c = _conn()
        try:
            row = load(c, int(b.get("id") or 0))
            if not owns(row, user, vk):
                return jsonify({"success": False}), 404
            good = bool(b.get("helpful"))
            c.execute("UPDATE ask_questions SET feedback = ?, status = CASE WHEN ? THEN status ELSE 'open' END WHERE id = ?", ("up" if good else "down", 1 if good else 0, row["id"]))
            c.commit()
        finally:
            _close(c)
        return jsonify({"success": True})

    @app.route("/api/ask/contact", methods=["POST"])
    def ask_contact():
        if _limited("ct:" + ip(), 10, 60):
            return jsonify({"success": False}), 429
        b = request.get_json(silent=True) or {}
        email = str(b.get("email") or "").strip()[:254]
        if not EMAIL.match(email):
            return jsonify({"success": False, "error": "Enter a valid email address."}), 400
        user, vk = me(), vk_of(b)
        c = _conn()
        try:
            row = load(c, int(b.get("id") or 0))
            if not owns(row, user, vk):
                return jsonify({"success": False}), 404
            c.execute("UPDATE ask_questions SET email = ? WHERE id = ?", (email, row["id"]))
            c.commit()
        finally:
            _close(c)
        return jsonify({"success": True})

    @app.route("/api/ask/replies", methods=["GET"])
    def ask_replies():
        user, vk = me(), vk_of({})
        if not user and not vk:
            return jsonify({"success": True, "replies": []})
        c = _conn()
        try:
            rows = c.execute("SELECT id, question, admin_answer, answered_at FROM ask_questions WHERE seen = 0 AND admin_answer IS NOT NULL AND admin_answer != '' "
                             "AND ((? IS NOT NULL AND user_id = ?) OR (? != '' AND visitor = ?)) ORDER BY id LIMIT 5",
                             (user.get("id") if user else None, user.get("id") if user else None, vk, vk)).fetchall()
        finally:
            _close(c)
        resp = jsonify({"success": True, "replies": [dict(r) for r in rows]})
        resp.headers["Cache-Control"] = "no-store"
        return resp

    @app.route("/api/ask/replies/seen", methods=["POST"])
    def ask_replies_seen():
        b = request.get_json(silent=True) or {}
        user, vk = me(), vk_of(b)
        ids = [int(i) for i in (b.get("ids") or []) if str(i).isdigit()][:20]
        c = _conn()
        try:
            for i in ids:
                row = load(c, i)
                if owns(row, user, vk):
                    c.execute("UPDATE ask_questions SET seen = 1 WHERE id = ?", (i,))
            c.commit()
        finally:
            _close(c)
        return jsonify({"success": True})

    def send_chat(chat, text):
        """Send a team reply into WhatsApp/Telegram through the bot, in the background (the bot may need time to wake)."""
        try:
            from net365_whatsapp import _deliver_to_bot
        except Exception as e:
            logger.warning("chat replies unavailable: %s", e)
            return False
        body = {"kind": "voice", "wa": chat, "text": text, "buttons": [{"id": "ASK_QUESTION", "title": "Ask another"}, {"id": "MENU", "title": "Menu"}]}
        threading.Thread(target=_deliver_to_bot, args=(body,), daemon=True).start()
        return True

    # ------------------------------------------------------------------ admin
    @app.route("/api/admin/ask", methods=["GET"])
    @admin_required
    def ask_admin_list():
        flt = request.args.get("filter", "open")
        where = [{"open": "q.status = 'open'", "wrong": "(q.admin_flag = 'wrong' OR q.feedback = 'down')", "all": "1=1"}.get(flt, "q.status = 'open'")]
        args = []
        channel = request.args.get("channel", "")
        if channel in ("web", "whatsapp", "telegram"):
            where.append("COALESCE(q.channel,'web') = ?")
            args.append(channel)
        search = str(request.args.get("search") or "").strip()[:80]
        if search:
            where.append("instr(lower(q.question), lower(?)) > 0")
            args.append(search)
        _schema()
        c = _conn()
        try:
            rows = c.execute("SELECT q.*, u.email AS user_email, u.full_name AS user_name FROM ask_questions q LEFT JOIN users u ON u.id = q.user_id "
                             "WHERE " + " AND ".join(where) + " ORDER BY q.id DESC LIMIT 200", args).fetchall()
            one = lambda sql: c.execute(sql).fetchone()["n"]
            n = lambda w: one("SELECT COUNT(*) AS n FROM ask_questions WHERE " + w)
            counts = {"total": n("1=1"), "open": n("status = 'open'"), "unanswered": n("outcome = 'unanswered'"), "answered": n("outcome = 'answered'"),
                      "thumbs_down": n("feedback = 'down'"), "thumbs_up": n("feedback = 'up'"), "flagged_wrong": n("admin_flag = 'wrong'"),
                      "ai_today": n("model IS NOT NULL AND created_at >= date('now')"), "stars_count": n("stars IS NOT NULL"),
                      "stars_avg": one("SELECT ROUND(AVG(stars), 1) AS n FROM ask_questions")}

            def optional(sql):  # tables owned by other modules: absent or different on some installs
                try:
                    return [dict(r) for r in c.execute(sql).fetchall()]
                except Exception as e:
                    logger.info("ask stats skipped: %s", e)
                    return None

            channels = optional("SELECT COALESCE(channel,'web') AS channel, COUNT(*) AS asked, SUM(feedback = 'up') AS up, SUM(feedback = 'down') AS down, "
                                "ROUND(AVG(stars), 1) AS stars FROM ask_questions GROUP BY 1 ORDER BY 2 DESC")
            topics = optional("SELECT topic, COUNT(*) AS n FROM ask_questions WHERE topic IS NOT NULL GROUP BY topic ORDER BY n DESC LIMIT 8")
            demand = optional("SELECT service, COUNT(*) AS n FROM service_interest WHERE service != 'other' GROUP BY service ORDER BY n DESC LIMIT 8")
            orders = optional("SELECT * FROM service_ratings WHERE rating IS NOT NULL ORDER BY rowid DESC LIMIT 30")
            knowledge = optional("SELECT id, question, answer FROM ask_knowledge ORDER BY id DESC LIMIT 100")
        finally:
            _close(c)
        out = []
        for r in rows:
            d = dict(r)
            d["contact"] = d.get("user_email") or d.get("email") or ""
            d["channel"] = d.get("channel") or "web"
            d["who"] = d.get("user_name") or ("Customer %s" % d["user_id"] if d.get("user_id") else
                                              "Guest" if d["channel"] == "web" else "%s user" % d["channel"].title())
            d["chat_possible"] = bool(d.get("chat"))
            d["online_possible"] = bool(d.get("user_id") or d.get("visitor"))
            for k in ("visitor", "user_email", "chat"):
                d.pop(k, None)
            out.append(d)
        order_ratings = None if orders is None else [{k: o.get(k) for k in ("reference", "rating", "scale", "comment", "channel", "created_at") if k in o} for o in orders]
        return jsonify({"success": True, "counts": counts, "questions": out, "channels": channels or [], "topics": topics or [],
                        "demand": demand or [], "order_ratings": order_ratings, "knowledge": knowledge or [],
                        "ai": {"on": brain.configured(), "limit": brain.daily_limit()}})

    @app.route("/api/admin/ask/insights", methods=["POST"])
    @admin_required
    def ask_admin_insights():
        if _limited("insights", 5, 300):
            return jsonify({"success": False, "error": "Please wait a few minutes before asking again."}), 429
        _schema()
        qs = [r["question"] for r in rows_of("SELECT question FROM ask_questions ORDER BY id DESC LIMIT 150")]
        if not qs:
            return jsonify({"success": False, "error": "There are no questions yet."})
        text = brain.insights(qs)
        if not text:
            return jsonify({"success": False, "error": "AI is not available. Check OPENROUTER_API_KEY and your OpenRouter credit."})
        return jsonify({"success": True, "summary": text, "based_on": len(qs)})

    @app.route("/api/admin/ask/knowledge/<int:kid>/delete", methods=["POST"])
    @admin_required
    def ask_admin_forget(kid):
        c = _conn()
        try:
            c.execute("DELETE FROM ask_knowledge WHERE id = ?", (kid,))
            c.commit()
        finally:
            _close(c)
        return jsonify({"success": True})

    @app.route("/api/admin/ask/<int:qid>/answer", methods=["POST"])
    @admin_required
    def ask_admin_answer(qid):
        b = request.get_json(silent=True) or {}
        ans = re.sub(r"[<>]", " ", str(b.get("answer") or "")).strip()[:1500]
        if len(ans) < 2:
            return jsonify({"success": False, "error": "Write the answer first."}), 400
        want_app, want_mail = bool(b.get("in_app", True)), bool(b.get("email", True))
        _schema()
        c = _conn()
        try:
            row = c.execute("SELECT q.*, u.email AS user_email FROM ask_questions q LEFT JOIN users u ON u.id = q.user_id WHERE q.id = ?", (qid,)).fetchone()
            if not row:
                return jsonify({"success": False, "error": "Question not found."}), 404
            delivered = []
            if want_app and (row["user_id"] or row["visitor"]):
                delivered.append("on the page")     # shown in the Ask box the next time (or while) they are online
            if want_app and row["user_id"] and notify:
                try:
                    notify(row["user_id"], "Reply from Net365", ans)
                    delivered.append("bell")
                except Exception as e:
                    logger.warning("ask reply notification failed: %s", e)
            if want_app and row["chat"] and send_chat(row["chat"], "Reply from the Net365 team\n\nYou asked: %s\n\n%s" % (row["question"][:200], ans[:600])):
                delivered.append("%s (sending)" % row["channel"])
            to = row["user_email"] or row["email"]
            if want_mail and to and send_email:
                try:
                    send_email(to, "Your question to Net365", "You asked: %s\n\n%s\n\nNet365" % (row["question"], ans))
                    delivered.append("email")
                except Exception as e:
                    logger.warning("ask reply email failed: %s", e)
            c.execute("UPDATE ask_questions SET admin_answer = ?, answered_by = 'admin', answered_at = CURRENT_TIMESTAMP, status = 'answered', delivered = ?, seen = 0 WHERE id = ?",
                      (ans, ", ".join(delivered), qid))
            if b.get("teach"):
                c.execute("INSERT INTO ask_knowledge (question, answer) VALUES (?,?)", (row["question"], ans))
            c.commit()
        finally:
            _close(c)
        if not delivered:
            return jsonify({"success": True, "delivered": [], "warning": "Saved, but there was no way to reach this customer (a guest who left no email and has no page open)."})
        return jsonify({"success": True, "delivered": delivered})

    @app.route("/api/admin/ask/<int:qid>/flag", methods=["POST"])
    @admin_required
    def ask_admin_flag(qid):
        flag = (request.get_json(silent=True) or {}).get("flag")
        if flag not in ("correct", "wrong", "close"):
            return jsonify({"success": False}), 400
        c = _conn()
        try:
            if flag == "close":
                c.execute("UPDATE ask_questions SET status = 'closed' WHERE id = ?", (qid,))
            elif flag == "wrong":
                c.execute("UPDATE ask_questions SET admin_flag = 'wrong', status = CASE WHEN status IN ('answered','closed') THEN status ELSE 'open' END WHERE id = ?", (qid,))
            else:
                c.execute("UPDATE ask_questions SET admin_flag = 'correct', status = CASE WHEN status = 'open' AND outcome != 'unanswered' THEN 'closed' ELSE status END WHERE id = ?", (qid,))
            c.commit()
        finally:
            _close(c)
        return jsonify({"success": True})
