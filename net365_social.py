"""Net365 Social Autopilot (Phase 1 + 2): AI content, graphics, drafts, approval, scheduling and publishing to
Facebook Pages, Instagram professional accounts and Telegram channels, through official APIs and OAuth only.

Never stores social passwords. Tokens are encrypted (Fernet, env SOCIAL_TOKEN_KEY). Nothing is published without the
merchant's own action: Approval mode is the default, Autopilot is not available in this version.

Env (all optional until you use that part):
  OPENROUTER_API_KEY      AI text (and the model is chosen in admin settings)
  SOCIAL_TOKEN_KEY        Fernet key:  python -c "from cryptography.fernet import Fernet;print(Fernet.generate_key().decode())"
  META_APP_ID / META_APP_SECRET / META_GRAPH_VERSION (default v21.0)     Facebook + Instagram
  SOCIAL_TG_BOT_TOKEN     a Telegram bot token used to post into merchants' channels (merchant adds the bot as admin)
  PUBLIC_BASE_URL         public https address (images must be reachable by Meta and Telegram)
  SOCIAL_MEDIA_DIR        where uploads and graphics are kept (default: next to the database file, so it survives deploys)
  SOCIAL_SCHEDULER=0      turn the background publisher off on extra workers

Routes
  GET  /social                         merchant app
  GET  /api/social/me                  brand, credits, accounts, readiness flags, notices
  PUT  /api/social/brand               business profile used by the AI
  POST /api/social/generate            AI post (caption, hashtags, CTA)       costs text credit
  POST /api/social/plan                7-day plan as drafts awaiting approval costs text credits
  POST /api/social/graphic             branded image                           costs graphic credit
  POST /api/social/upload              logo / product photo (multipart)
  GET/POST /api/social/posts, PUT /api/social/posts/<id>, POST /api/social/posts/<id>/<action>, DELETE
  POST /api/social/preview             per-platform preview with warnings
  GET  /api/social/connect/meta (+ /callback), POST /api/social/connect/telegram
  POST /api/social/accounts/<id>/enable|disable ; DELETE /api/social/accounts/<id>
  GET  /api/social/stats ; POST /api/social/delete-my-data
  POST /api/social/meta/data-deletion  (Meta app review requirement)
  GET  /sm/<file>                      public media
  /api/admin/social/summary|merchants|failed|settings|grant|posts/<id>/hold ; /admin_social.js
"""
import base64
import hashlib
import hmac
import io
import json
import os
import re
import secrets
import threading
import time
from datetime import datetime, timedelta, timezone

from flask import Response, g, jsonify, redirect, request, send_from_directory

_db = None
_d = {}

DEFAULTS = {"enabled": "1", "model": "openai/gpt-4o-mini", "free_text": "15", "free_gfx": "5", "text_cost": "1",
            "gfx_cost": "2", "plan_cost": "4", "max_accounts": "6", "daily_posts": "30", "base_url": "", "autopilot": "0"}
LANGS = {"en": "English", "pcm": "Nigerian Pidgin", "ig": "Igbo", "yo": "Yoruba", "ha": "Hausa", "fr": "French"}
TYPES = {"promo": "a promotional advertisement", "product": "a product announcement", "intro": "a business introduction",
         "sale": "a sales campaign post", "discount": "a discount announcement", "thanks": "a customer appreciation post",
         "edu": "an educational post that teaches customers something useful", "story": "a short business story",
         "video": "a 30-second short video script with scene directions and spoken lines"}
TONES = {"friendly", "professional", "playful", "bold", "luxury", "urgent"}
PLATFORMS = {"facebook": {"limit": 6000, "tags": 10}, "instagram": {"limit": 2200, "tags": 30, "image": True},
             "telegram": {"limit": 4000, "tags": 10}}
# Platform notes shown to merchants (official restrictions)
PLATFORM_NOTES = {
    "facebook": "Posts to a Facebook Page you manage. Needs Meta app permissions (pages_manage_posts).",
    "instagram": "Professional (business/creator) account linked to a Facebook Page. Every post needs an image. No clickable links in captions.",
    "telegram": "Posts to a channel where you added the Net365 bot as an admin.",
}
BANNED = [r"guaranteed? (profit|return|income)", r"double your money", r"get rich quick", r"ponzi|pyramid scheme",
          r"100% (cure|safe guaranteed)", r"cures? (cancer|hiv|diabetes|covid)", r"no risk", r"send (me )?your (pin|password|bvn|otp)",
          r"investment (doubling|doubler)", r"(sell|buy) (fake|counterfeit)", r"loan without (bvn|collateral) instantly approved"]
RETRY_MIN = [5, 20]
MAX_ATTEMPTS = 3


# ---------------------------------------------------------------- basics
def _conn():
    return _db.get_db_connection()


def _now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S")


def _plus(minutes):
    return (datetime.now(timezone.utc) + timedelta(minutes=minutes)).strftime("%Y-%m-%d %H:%M:%S")


def _clean(v, n=500):
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", str(v or "")).strip()[:n]


def _setting(k):
    c = _conn()
    try:
        r = c.execute("SELECT v FROM soc_settings WHERE k=?", (k,)).fetchone()
        return r[0] if r else DEFAULTS[k]
    finally:
        c.close()


def _set(k, v):
    c = _conn()
    c.execute("INSERT INTO soc_settings(k,v) VALUES(?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v", (k, str(v)))
    c.close()


def _int(k):
    try:
        return int(float(_setting(k)))
    except Exception:
        return int(float(DEFAULTS[k]))


def _base():
    b = (_setting("base_url") or os.getenv("PUBLIC_BASE_URL") or "").strip().rstrip("/")
    try:
        return b or request.host_url.rstrip("/")
    except RuntimeError:
        return b


def _jl(s, default):
    try:
        v = json.loads(s) if isinstance(s, str) else s
        return v if v is not None else default
    except Exception:
        return default


def _media_dir():
    d = os.getenv("SOCIAL_MEDIA_DIR")
    if not d:
        dbp = os.getenv("NET365_DB_PATH")
        d = os.path.join(os.path.dirname(dbp), "social_media") if dbp else os.path.join(os.path.dirname(os.path.abspath(__file__)), "social_media")
    os.makedirs(d, exist_ok=True)
    return d


def _init_db():
    c = _conn()
    c.executescript("""
    CREATE TABLE IF NOT EXISTS soc_settings (k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE IF NOT EXISTS soc_brand (user_id INTEGER PRIMARY KEY, name TEXT, industry TEXT, about TEXT, products TEXT, city TEXT,
        tone TEXT DEFAULT 'friendly', lang TEXT DEFAULT 'en', phone TEXT, website TEXT, logo_url TEXT, colour TEXT DEFAULT 'indigo',
        avoid TEXT, updated_at TEXT);
    CREATE TABLE IF NOT EXISTS soc_credits (user_id INTEGER PRIMARY KEY, month TEXT, free_text_used INTEGER DEFAULT 0, free_gfx_used INTEGER DEFAULT 0,
        paid_text INTEGER DEFAULT 0, paid_gfx INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS soc_credit_log (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, kind TEXT, delta INTEGER, why TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS soc_accounts (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, platform TEXT NOT NULL,
        ext_id TEXT NOT NULL, name TEXT, token_enc TEXT, parent_ext TEXT, meta_user TEXT, status TEXT DEFAULT 'available', error TEXT, created_at TEXT,
        UNIQUE(user_id, platform, ext_id));
    CREATE TABLE IF NOT EXISTS soc_oauth (state TEXT PRIMARY KEY, user_id INTEGER, expires_at TEXT);
    CREATE TABLE IF NOT EXISTS soc_posts (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER NOT NULL, text TEXT, hashtags TEXT DEFAULT '[]',
        image_url TEXT, account_ids TEXT DEFAULT '[]', status TEXT DEFAULT 'draft', mode TEXT DEFAULT 'approval', source TEXT DEFAULT 'me',
        scheduled_at TEXT, published_at TEXT, lang TEXT, flags TEXT, admin_hold INTEGER DEFAULT 0, created_at TEXT, updated_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_soc_posts ON soc_posts(user_id, status);
    CREATE INDEX IF NOT EXISTS idx_soc_posts_due ON soc_posts(status, scheduled_at);
    CREATE TABLE IF NOT EXISTS soc_targets (id INTEGER PRIMARY KEY AUTOINCREMENT, post_id INTEGER NOT NULL, account_id INTEGER NOT NULL, platform TEXT,
        status TEXT DEFAULT 'pending', attempts INTEGER DEFAULT 0, next_try_at TEXT, ext_post_id TEXT, error TEXT, done_at TEXT);
    CREATE INDEX IF NOT EXISTS idx_soc_targets ON soc_targets(post_id, status);
    CREATE TABLE IF NOT EXISTS soc_notices (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, text TEXT, created_at TEXT, seen INTEGER DEFAULT 0);
    CREATE TABLE IF NOT EXISTS soc_audit (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, action TEXT, detail TEXT, created_at TEXT);
    CREATE TABLE IF NOT EXISTS soc_usage (id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, kind TEXT, model TEXT, ok INTEGER, created_at TEXT);
    """)
    c.close()


def _audit(uid, action, detail=""):
    try:
        c = _conn()
        c.execute("INSERT INTO soc_audit(user_id,action,detail,created_at) VALUES (?,?,?,?)", (uid, action, _clean(detail, 300), _now()))
        c.close()
    except Exception:
        pass


def _notice(uid, text):
    c = _conn()
    c.execute("INSERT INTO soc_notices(user_id,text,created_at) VALUES (?,?,?)", (uid, _clean(text, 300), _now()))
    c.close()
    fn = _d.get("notify")
    if fn:
        try:
            fn(uid, text)
        except Exception:
            pass


# ---------------------------------------------------------------- http + crypto (replaceable in tests)
def _http(method, url, **kw):
    import requests
    kw.setdefault("timeout", 25)
    return requests.request(method, url, **kw)


def _fernet():
    key = os.getenv("SOCIAL_TOKEN_KEY", "").strip()
    if not key:
        return None
    try:
        from cryptography.fernet import Fernet
        return Fernet(key.encode())
    except Exception:
        return None


def _enc(s):
    f = _fernet()
    if not f:
        raise RuntimeError("SOCIAL_TOKEN_KEY is not set")
    return f.encrypt(str(s).encode()).decode()


def _dec(s):
    f = _fernet()
    if not f or not s:
        return None
    try:
        return f.decrypt(str(s).encode()).decode()
    except Exception:
        return None


# ---------------------------------------------------------------- credits
def _credit_row(c, uid):
    month = datetime.now(timezone.utc).strftime("%Y-%m")
    r = c.execute("SELECT * FROM soc_credits WHERE user_id=?", (uid,)).fetchone()
    if not r:
        c.execute("INSERT OR IGNORE INTO soc_credits(user_id,month) VALUES (?,?)", (uid, month))
        r = c.execute("SELECT * FROM soc_credits WHERE user_id=?", (uid,)).fetchone()
    if r["month"] != month:
        c.execute("UPDATE soc_credits SET month=?, free_text_used=0, free_gfx_used=0 WHERE user_id=?", (month, uid))
        r = c.execute("SELECT * FROM soc_credits WHERE user_id=?", (uid,)).fetchone()
    return r


def _balance(c, uid):
    r = _credit_row(c, uid)
    return {"text": max(0, _int("free_text") - r["free_text_used"]) + r["paid_text"],
            "gfx": max(0, _int("free_gfx") - r["free_gfx_used"]) + r["paid_gfx"],
            "free_text_left": max(0, _int("free_text") - r["free_text_used"]), "free_gfx_left": max(0, _int("free_gfx") - r["free_gfx_used"]),
            "paid_text": r["paid_text"], "paid_gfx": r["paid_gfx"]}


def _can_spend(c, uid, kind, n):
    return _balance(c, uid)["text" if kind == "text" else "gfx"] >= n


def _spend(c, uid, kind, n, why):
    """Free monthly allowance first, then paid credits. Call only after the work succeeded."""
    r = _credit_row(c, uid)
    fcol, pcol, free = ("free_text_used", "paid_text", _int("free_text")) if kind == "text" else ("free_gfx_used", "paid_gfx", _int("free_gfx"))
    free_left = max(0, free - r[fcol])
    use_free = min(n, free_left)
    use_paid = n - use_free
    c.execute(f"UPDATE soc_credits SET {fcol}={fcol}+?, {pcol}=MAX(0,{pcol}-?) WHERE user_id=?", (use_free, use_paid, uid))
    c.execute("INSERT INTO soc_credit_log(user_id,kind,delta,why,created_at) VALUES (?,?,?,?,?)", (uid, kind, -n, why, _now()))


# ---------------------------------------------------------------- moderation + formatting
def moderate(text):
    t = (text or "").lower()
    hits = [p for p in BANNED if re.search(p, t)]
    return (not hits), ["Looks like a misleading or risky claim. Please reword it." for _ in hits[:1]]


def _tags(hashtags):
    out = []
    for h in hashtags or []:
        h = re.sub(r"[^\w]", "", str(h), flags=re.U)[:40]
        if h and ("#" + h) not in out:
            out.append("#" + h)
    return out


def format_for(platform, text, hashtags, image_url):
    spec = PLATFORMS[platform]
    tags = _tags(hashtags)[:spec["tags"]]
    body = _clean(text, 8000)
    full = body + (("\n\n" + " ".join(tags)) if tags else "")
    warnings = []
    if spec.get("image") and not image_url:
        warnings.append("Instagram needs an image. Add or generate one.")
    if platform == "instagram" and re.search(r"https?://", body):
        warnings.append("Links are not clickable in Instagram captions. Put the link in your bio.")
    if len(full) > spec["limit"]:
        warnings.append(f"Too long for {platform.title()} ({len(full)}/{spec['limit']}). It will be cut.")
        full = full[:spec["limit"] - 1] + "…"
    if platform == "telegram" and image_url and len(full) > 1000:
        warnings.append("Telegram shows the text after the picture when it is over 1000 characters.")
    return {"platform": platform, "text": full, "warnings": warnings, "chars": len(full), "limit": spec["limit"]}


# ---------------------------------------------------------------- AI (OpenRouter, provider-neutral)
def _ai_ready():
    return bool(os.getenv("OPENROUTER_API_KEY", "").strip())


def _ai(system, user, max_tokens=900, temperature=0.8):
    key = os.getenv("OPENROUTER_API_KEY", "").strip()
    if not key:
        raise RuntimeError("AI is not set up yet (OPENROUTER_API_KEY).")
    model = _setting("model")
    r = _http("POST", "https://openrouter.ai/api/v1/chat/completions",
              headers={"Authorization": f"Bearer {key}", "Content-Type": "application/json",
                       "HTTP-Referer": os.getenv("PUBLIC_BASE_URL", "https://net365co.com"), "X-Title": "Net365 Social Autopilot"},
              json={"model": model, "max_tokens": max_tokens, "temperature": temperature,
                    "messages": [{"role": "system", "content": system}, {"role": "user", "content": user}]}, timeout=60)
    if r.status_code != 200:
        raise RuntimeError(f"AI service answered {r.status_code}")
    j = r.json()
    return (j["choices"][0]["message"]["content"] or "").strip()


def _json_from(text):
    m = re.search(r"\{.*\}|\[.*\]", text or "", re.S)
    if not m:
        raise ValueError("no json")
    return json.loads(m.group(0))


def _brand_brief(b):
    if not b:
        return "A small Nigerian business."
    parts = [f"Business: {b['name']}" if b["name"] else "", f"Industry: {b['industry']}" if b["industry"] else "",
             f"About: {b['about']}" if b["about"] else "", f"Products/services: {b['products']}" if b["products"] else "",
             f"Location: {b['city']}" if b["city"] else "", f"Phone: {b['phone']}" if b["phone"] else "",
             f"Never mention or do: {b['avoid']}" if b["avoid"] else ""]
    return "\n".join(p for p in parts if p)


SYS = ("You write social media content for small Nigerian businesses. Be specific, warm and honest. Never invent prices, discounts, "
       "phone numbers, addresses or claims that the merchant did not give you. No guaranteed profit, health-cure or get-rich claims. "
       "Return ONLY valid JSON.")


def ai_post(brand, ptype, topic, lang, tone):
    lname = LANGS.get(lang, "English")
    prompt = (f"{_brand_brief(brand)}\n\nWrite {TYPES.get(ptype, TYPES['promo'])}.\nTopic or details from the merchant: {topic or 'general'}\n"
              f"Language: {lname}" + (" (write natural everyday Nigerian Pidgin)" if lang == "pcm" else "") + f"\nTone: {tone}\n"
              'Return JSON: {"headline": "max 8 words", "caption": "the post text with line breaks and a few emojis", '
              '"hashtags": ["5 to 8 words without #"], "cta": "one short call to action", "graphic_text": "max 12 words for an image"}')
    out = _json_from(_ai(SYS, prompt))
    return {"headline": _clean(out.get("headline"), 120), "caption": _clean(out.get("caption"), 3000),
            "hashtags": [re.sub(r"[^\w]", "", str(h), flags=re.U) for h in (out.get("hashtags") or [])][:10],
            "cta": _clean(out.get("cta"), 120), "graphic_text": _clean(out.get("graphic_text"), 160)}


def ai_plan(brand, lang, tone, focus, days):
    lname = LANGS.get(lang, "English")
    prompt = (f"{_brand_brief(brand)}\n\nCreate a {days}-day posting plan, one post per day, varied (promo, product, educational, "
              f"customer appreciation, story). Focus: {focus or 'steady customer growth'}.\nLanguage: {lname}. Tone: {tone}.\n"
              'Return JSON: {"posts":[{"day":1,"type":"promo","headline":"..","caption":"..","hashtags":["a","b"],"graphic_text":".."}]}')
    out = _json_from(_ai(SYS, prompt, max_tokens=2500))
    posts = out.get("posts") if isinstance(out, dict) else out
    return [p for p in (posts or []) if isinstance(p, dict)][:days]


# ---------------------------------------------------------------- graphics (Pillow, no AI image dependency)
THEMES = {"indigo": ((49, 46, 129), (124, 58, 237)), "sunset": ((190, 60, 40), (250, 160, 30)), "forest": ((6, 78, 59), (16, 185, 129)),
          "ocean": ((7, 89, 133), (14, 165, 233)), "rose": ((136, 19, 55), (244, 63, 94)), "night": ((15, 23, 42), (51, 65, 85)),
          "gold": ((120, 72, 8), (234, 179, 8))}


def _font(size, bold=True):
    from PIL import ImageFont
    for p in ("/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf" if bold else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf",
              "/usr/share/fonts/dejavu/DejaVuSans-Bold.ttf", "C:/Windows/Fonts/arialbd.ttf"):
        if os.path.exists(p):
            try:
                return ImageFont.truetype(p, size)
            except Exception:
                pass
    try:
        return ImageFont.load_default(size=size)
    except Exception:
        return ImageFont.load_default()


def _wrap(draw, text, font, width):
    words, lines, cur = str(text).split(), [], ""
    for w in words:
        t = (cur + " " + w).strip()
        if draw.textlength(t, font=font) <= width:
            cur = t
        else:
            if cur:
                lines.append(cur)
            cur = w
    if cur:
        lines.append(cur)
    return lines


def _local_media(url):
    m = re.search(r"/sm/([A-Za-z0-9_.-]+)$", str(url or ""))
    if m:
        p = os.path.join(_media_dir(), m.group(1))
        return p if os.path.isfile(p) else None
    return None


def render_graphic(brand_name, headline, subline, cta, theme, logo_url=None, photo_url=None, size=1080):
    from PIL import Image, ImageDraw
    a, b = THEMES.get(theme, THEMES["indigo"])
    img = Image.new("RGB", (size, size), a)
    px = img.load()
    for y in range(size):
        for x in range(0, size, 1):
            t = (x * 0.35 + y * 0.65) / size
            px[x, y] = (int(a[0] + (b[0] - a[0]) * t), int(a[1] + (b[1] - a[1]) * t), int(a[2] + (b[2] - a[2]) * t))
    ov = Image.new("RGBA", (size, size), (0, 0, 0, 0))
    od = ImageDraw.Draw(ov)
    od.ellipse((size * 0.55, -size * 0.2, size * 1.2, size * 0.45), fill=(255, 255, 255, 28))
    od.ellipse((-size * 0.25, size * 0.6, size * 0.35, size * 1.2), fill=(255, 255, 255, 22))
    img = Image.alpha_composite(img.convert("RGBA"), ov)
    d = ImageDraw.Draw(img)
    pad = int(size * 0.075)
    top = pad
    lp = _local_media(logo_url)
    if lp:
        try:
            lg = Image.open(lp).convert("RGBA")
            lg.thumbnail((int(size * 0.2), int(size * 0.12)))
            img.alpha_composite(lg, (pad, top))
            top += lg.height + int(size * 0.03)
        except Exception:
            pass
    elif brand_name:
        d.text((pad, top), brand_name[:30].upper(), font=_font(int(size * 0.035)), fill=(255, 255, 255, 230))
        top += int(size * 0.07)
    pp = _local_media(photo_url)
    bottom_limit = size - pad - int(size * 0.16)
    if pp:
        try:
            ph = Image.open(pp).convert("RGBA")
            ph_h = int(size * 0.36)
            ph_w = size - 2 * pad
            r = max(ph_w / ph.width, ph_h / ph.height)
            ph = ph.resize((int(ph.width * r) + 1, int(ph.height * r) + 1))
            l, t2 = (ph.width - ph_w) // 2, (ph.height - ph_h) // 2
            ph = ph.crop((l, t2, l + ph_w, t2 + ph_h))
            mask = Image.new("L", (ph_w, ph_h), 0)
            ImageDraw.Draw(mask).rounded_rectangle((0, 0, ph_w, ph_h), radius=int(size * 0.03), fill=255)
            img.paste(ph, (pad, bottom_limit - ph_h - int(size * 0.02)), mask)
            bottom_limit -= ph_h + int(size * 0.04)
        except Exception:
            pass
    fs = int(size * 0.095)
    hf = _font(fs)
    lines = _wrap(d, headline or "", hf, size - 2 * pad)
    while (len(lines) > 4 or len(lines) * fs * 1.12 > (bottom_limit - top) * 0.7) and fs > 36:
        fs -= 6
        hf = _font(fs)
        lines = _wrap(d, headline or "", hf, size - 2 * pad)
    y = top + int(size * 0.02)
    for ln in lines[:5]:
        d.text((pad, y), ln, font=hf, fill=(255, 255, 255, 255))
        y += int(fs * 1.12)
    if subline:
        sf = _font(int(size * 0.04), bold=False)
        y += int(size * 0.015)
        for ln in _wrap(d, subline, sf, size - 2 * pad)[:3]:
            d.text((pad, y), ln, font=sf, fill=(255, 255, 255, 215))
            y += int(size * 0.052)
    if cta:
        cf = _font(int(size * 0.042))
        w = int(d.textlength(cta[:36], font=cf)) + int(size * 0.07)
        h = int(size * 0.085)
        cy = size - pad - h
        d.rounded_rectangle((pad, cy, pad + w, cy + h), radius=h // 2, fill=(255, 255, 255, 255))
        d.text((pad + int(size * 0.035), cy + int(h * 0.2)), cta[:36], font=cf, fill=(a[0], a[1], a[2], 255))
    out = io.BytesIO()
    img.convert("RGB").save(out, "JPEG", quality=88)
    return out.getvalue()


def _save_media(data, ext="jpg"):
    name = secrets.token_hex(10) + "." + ext
    with open(os.path.join(_media_dir(), name), "wb") as f:
        f.write(data)
    return f"{_base()}/sm/{name}"


def _safe_image(data):
    """Re-encode an upload so only a real image (no scripts, no odd formats) is ever stored."""
    from PIL import Image
    im = Image.open(io.BytesIO(data))
    im.verify()
    im = Image.open(io.BytesIO(data))
    im.thumbnail((1600, 1600))
    out = io.BytesIO()
    if im.mode in ("RGBA", "LA", "P"):
        im.convert("RGBA").save(out, "PNG")
        return out.getvalue(), "png"
    im.convert("RGB").save(out, "JPEG", quality=88)
    return out.getvalue(), "jpg"


# ---------------------------------------------------------------- publishers
def _graph_v():
    return os.getenv("META_GRAPH_VERSION", "v21.0")


def _gerr(r):
    try:
        e = r.json().get("error", {})
        return _clean(e.get("message") or f"HTTP {r.status_code}", 200), (e.get("code") in (190, 102, 10, 200) or r.status_code in (401, 403))
    except Exception:
        return f"HTTP {r.status_code}", r.status_code in (401, 403)


def publish_facebook(acct, text, image_url):
    tok = _dec(acct["token_enc"])
    if not tok:
        raise PermissionError("Reconnect this account (token unavailable).")
    base = f"https://graph.facebook.com/{_graph_v()}/{acct['ext_id']}"
    if image_url:
        r = _http("POST", base + "/photos", data={"url": image_url, "caption": text, "access_token": tok})
    else:
        r = _http("POST", base + "/feed", data={"message": text, "access_token": tok})
    if r.status_code != 200:
        msg, auth = _gerr(r)
        raise (PermissionError if auth else RuntimeError)(msg)
    j = r.json()
    return str(j.get("post_id") or j.get("id") or "")


def publish_instagram(acct, text, image_url):
    tok = _dec(acct["token_enc"])
    if not tok:
        raise PermissionError("Reconnect this account (token unavailable).")
    if not image_url:
        raise ValueError("Instagram needs an image.")
    base = f"https://graph.facebook.com/{_graph_v()}/{acct['ext_id']}"
    r = _http("POST", base + "/media", data={"image_url": image_url, "caption": text, "access_token": tok})
    if r.status_code != 200:
        msg, auth = _gerr(r)
        raise (PermissionError if auth else RuntimeError)(msg)
    cid = r.json().get("id")
    for _ in range(5):  # container may need a moment to finish
        st = _http("GET", f"https://graph.facebook.com/{_graph_v()}/{cid}", params={"fields": "status_code", "access_token": tok})
        code = (st.json() or {}).get("status_code") if st.status_code == 200 else None
        if code in (None, "FINISHED"):
            break
        if code == "ERROR":
            raise RuntimeError("Instagram could not process the image.")
        time.sleep(1.5)
    r2 = _http("POST", base + "/media_publish", data={"creation_id": cid, "access_token": tok})
    if r2.status_code != 200:
        msg, auth = _gerr(r2)
        raise (PermissionError if auth else RuntimeError)(msg)
    return str(r2.json().get("id") or "")


def publish_telegram(acct, text, image_url):
    tok = os.getenv("SOCIAL_TG_BOT_TOKEN", "").strip()
    if not tok:
        raise RuntimeError("Telegram publishing is not set up yet.")
    api = f"https://api.telegram.org/bot{tok}"
    mid = ""
    if image_url:
        cap = text if len(text) <= 1000 else ""
        r = _http("POST", api + "/sendPhoto", json={"chat_id": acct["ext_id"], "photo": image_url, "caption": cap})
        j = r.json() if r.status_code == 200 else {}
        if not j.get("ok"):
            raise RuntimeError(_clean((r.json() or {}).get("description") if r.headers.get("content-type", "").startswith("application/json") else f"HTTP {r.status_code}", 160))
        mid = str(j["result"]["message_id"])
        if cap:
            return mid
    r = _http("POST", api + "/sendMessage", json={"chat_id": acct["ext_id"], "text": text[:4096], "disable_web_page_preview": False})
    j = r.json() if r.status_code == 200 else {}
    if not j.get("ok"):
        try:
            d = (r.json() or {}).get("description")
        except Exception:
            d = None
        raise RuntimeError(_clean(d or f"HTTP {r.status_code}", 160))
    return mid or str(j["result"]["message_id"])


PUBLISHERS = {"facebook": publish_facebook, "instagram": publish_instagram, "telegram": publish_telegram}


# ---------------------------------------------------------------- posting engine
def _post_final(c, p, platform):
    return format_for(platform, p["text"], _jl(p["hashtags"], []), p["image_url"])["text"]


def _refresh_post(c, pid):
    p = c.execute("SELECT * FROM soc_posts WHERE id=?", (pid,)).fetchone()
    ts = c.execute("SELECT status FROM soc_targets WHERE post_id=?", (pid,)).fetchall()
    if not p or not ts:
        return
    st = [t["status"] for t in ts]
    if any(s in ("pending", "retry") for s in st):
        return
    sent, failed = st.count("sent"), st.count("failed")
    new = "published" if failed == 0 else ("failed" if sent == 0 else "partial")
    c.execute("UPDATE soc_posts SET status=?, published_at=?, updated_at=? WHERE id=?", (new, _now() if sent else None, _now(), pid))
    if failed:
        errs = c.execute("SELECT platform,error FROM soc_targets WHERE post_id=? AND status='failed'", (pid,)).fetchall()
        _notice(p["user_id"], "Post #%d could not be published to %s. %s Open Social to fix and retry." % (
            pid, ", ".join(sorted({e["platform"].title() for e in errs})), (errs[0]["error"] or "")[:120]))


def run_targets(pid):
    """Try every due target of one post. Safe to call from several workers: each target is claimed atomically."""
    c = _conn()
    try:
        p = c.execute("SELECT * FROM soc_posts WHERE id=?", (pid,)).fetchone()
        if not p or p["admin_hold"] or p["status"] not in ("publishing", "scheduled"):
            return
        ok, why = moderate(p["text"])
        if not ok:
            c.execute("UPDATE soc_posts SET status='draft', flags=?, updated_at=? WHERE id=?", (json.dumps(why), _now(), pid))
            c.execute("UPDATE soc_targets SET status='failed', error='Blocked by content check' WHERE post_id=? AND status IN ('pending','retry')", (pid,))
            _notice(p["user_id"], f"Post #{pid} was held back by the content check. Please reword it.")
            return
        rows = c.execute("SELECT * FROM soc_targets WHERE post_id=? AND status IN ('pending','retry') AND (next_try_at IS NULL OR next_try_at<=?)", (pid, _now())).fetchall()
        for t in rows:
            cur = c.execute("UPDATE soc_targets SET status='sending' WHERE id=? AND status IN ('pending','retry')", (t["id"],))
            if cur.rowcount != 1:
                continue
            acct = c.execute("SELECT * FROM soc_accounts WHERE id=? AND user_id=? AND status='active'", (t["account_id"], p["user_id"])).fetchone()
            if not acct:
                c.execute("UPDATE soc_targets SET status='failed', error='Account is no longer connected', done_at=? WHERE id=?", (_now(), t["id"]))
                continue
            try:
                ext = PUBLISHERS[t["platform"]](acct, _post_final(c, p, t["platform"]), p["image_url"])
                c.execute("UPDATE soc_targets SET status='sent', ext_post_id=?, attempts=attempts+1, error=NULL, done_at=? WHERE id=?", (ext, _now(), t["id"]))
                _audit(p["user_id"], "published", f"post {pid} -> {t['platform']}")
            except Exception as e:  # noqa
                att = t["attempts"] + 1
                msg = _clean(str(e), 180)
                fatal = isinstance(e, (PermissionError, ValueError))
                if isinstance(e, PermissionError):
                    c.execute("UPDATE soc_accounts SET status='needs_reconnect', error=? WHERE id=?", (msg, acct["id"]))
                if fatal or att >= MAX_ATTEMPTS:
                    c.execute("UPDATE soc_targets SET status='failed', attempts=?, error=?, done_at=? WHERE id=?", (att, msg, _now(), t["id"]))
                else:
                    c.execute("UPDATE soc_targets SET status='retry', attempts=?, error=?, next_try_at=? WHERE id=?", (att, msg, _plus(RETRY_MIN[min(att - 1, len(RETRY_MIN) - 1)]), t["id"]))
        _refresh_post(c, pid)
    finally:
        c.close()


def tick():
    """One scheduler pass: start due posts, retry due targets."""
    c = _conn()
    try:
        now = _now()
        due = c.execute("SELECT id FROM soc_posts WHERE status='scheduled' AND scheduled_at<=? AND admin_hold=0 ORDER BY scheduled_at LIMIT 20", (now,)).fetchall()
        for r in due:
            cur = c.execute("UPDATE soc_posts SET status='publishing', updated_at=? WHERE id=? AND status='scheduled'", (now, r["id"]))
            if cur.rowcount == 1:
                run_targets(r["id"])
        retry = c.execute("SELECT DISTINCT post_id FROM soc_targets WHERE status='retry' AND next_try_at<=? LIMIT 20", (now,)).fetchall()
        for r in retry:
            run_targets(r["post_id"])
        # recover targets stuck in 'sending' (worker died mid-call)
        stale = (datetime.now(timezone.utc) - timedelta(minutes=10)).strftime("%Y-%m-%d %H:%M:%S")
        c.execute("UPDATE soc_targets SET status='retry', next_try_at=? WHERE status='sending' AND id IN (SELECT t.id FROM soc_targets t JOIN soc_posts p ON p.id=t.post_id WHERE p.updated_at<?)", (now, stale))
    finally:
        c.close()


def _start_scheduler():
    if os.getenv("SOCIAL_SCHEDULER", "1") == "0" or _d.get("sched"):
        return
    _d["sched"] = True

    def loop():
        time.sleep(20)
        while True:
            try:
                if _setting("enabled") == "1":
                    tick()
            except Exception as e:  # noqa
                print("social scheduler error:", str(e)[:120])
            time.sleep(30)
    threading.Thread(target=loop, name="social-scheduler", daemon=True).start()


# ---------------------------------------------------------------- app routes
def init_social(app, db, login_required, admin_required, notify=None):
    global _db
    _db = db
    _d["notify"] = notify
    _init_db()
    here = os.path.dirname(os.path.abspath(__file__))

    def uid():
        return int(g.current_user_id)

    def off():
        return jsonify({"success": False, "error": "Social Autopilot is switched off right now."}), 503

    def enabled():
        return _setting("enabled") == "1"

    def read(name):
        try:
            with open(os.path.join(here, name), encoding="utf-8") as f:
                return f.read()
        except Exception:
            return None

    def ready():
        return {"ai": _ai_ready(), "crypto": bool(_fernet()), "meta": bool(os.getenv("META_APP_ID") and os.getenv("META_APP_SECRET")),
                "telegram": bool(os.getenv("SOCIAL_TG_BOT_TOKEN")), "public_url": (_base() or "").startswith("https://")}

    def brand_row(c, u):
        return c.execute("SELECT * FROM soc_brand WHERE user_id=?", (u,)).fetchone()

    def acct_public(r):
        return {"id": r["id"], "platform": r["platform"], "name": r["name"], "status": r["status"], "error": r["error"], "ext_id": r["ext_id"]}

    def post_public(c, p):
        ts = c.execute("SELECT t.id, t.platform, t.status, t.attempts, t.error, t.ext_post_id, a.name FROM soc_targets t LEFT JOIN soc_accounts a ON a.id=t.account_id WHERE t.post_id=?", (p["id"],)).fetchall()
        return {"id": p["id"], "text": p["text"], "hashtags": _jl(p["hashtags"], []), "image_url": p["image_url"], "account_ids": _jl(p["account_ids"], []),
                "status": p["status"], "mode": p["mode"], "source": p["source"], "scheduled_at": p["scheduled_at"], "published_at": p["published_at"],
                "lang": p["lang"], "flags": _jl(p["flags"], []), "held": bool(p["admin_hold"]), "created_at": p["created_at"],
                "targets": [{"platform": t["platform"], "account": t["name"], "status": t["status"], "attempts": t["attempts"], "error": t["error"]} for t in ts]}

    # ---- pages + media
    @app.route("/social", methods=["GET"], endpoint="soc_page")
    @login_required
    def soc_page():
        html = read("net365_social_app.html")
        if not html:
            return Response("Social Autopilot page file is missing.", 500)
        r = Response(html, mimetype="text/html")
        r.headers["Cache-Control"] = "no-store"
        return r

    @app.route("/sm/<path:fn>", methods=["GET"], endpoint="soc_media")
    def soc_media(fn):
        if not re.fullmatch(r"[A-Za-z0-9_.-]{6,60}", fn):
            return Response("Not found", 404)
        r = send_from_directory(_media_dir(), fn, max_age=86400)
        r.headers["X-Content-Type-Options"] = "nosniff"
        return r

    # ---- me / brand
    @app.route("/api/social/me", methods=["GET"], endpoint="soc_me")
    @login_required
    def soc_me():
        if not enabled():
            return off()
        c = _conn()
        try:
            u = uid()
            b = brand_row(c, u)
            accts = c.execute("SELECT * FROM soc_accounts WHERE user_id=? ORDER BY id", (u,)).fetchall()
            notes = c.execute("SELECT id,text,created_at FROM soc_notices WHERE user_id=? AND seen=0 ORDER BY id DESC LIMIT 5", (u,)).fetchall()
            return jsonify({"success": True, "brand": dict(b) if b else None, "credits": _balance(c, u),
                            "costs": {"text": _int("text_cost"), "gfx": _int("gfx_cost"), "plan": _int("plan_cost")},
                            "accounts": [acct_public(a) for a in accts], "ready": ready(), "langs": LANGS, "types": {k: v for k, v in TYPES.items()},
                            "platform_notes": PLATFORM_NOTES, "notices": [dict(n) for n in notes], "themes": list(THEMES), "mode_default": "approval",
                            "autopilot_available": False})
        finally:
            c.close()

    @app.route("/api/social/notices/seen", methods=["POST"], endpoint="soc_notices_seen")
    @login_required
    def soc_notices_seen():
        c = _conn()
        c.execute("UPDATE soc_notices SET seen=1 WHERE user_id=?", (uid(),))
        c.close()
        return jsonify({"success": True})

    @app.route("/api/social/brand", methods=["PUT"], endpoint="soc_brand_put")
    @login_required
    def soc_brand_put():
        if not enabled():
            return off()
        b = request.get_json(silent=True) or {}
        lang = b.get("lang") if b.get("lang") in LANGS else "en"
        tone = b.get("tone") if b.get("tone") in TONES else "friendly"
        colour = b.get("colour") if b.get("colour") in THEMES else "indigo"
        site = _clean(b.get("website"), 200)
        if site and not re.match(r"^https?://", site):
            site = ""
        logo = _clean(b.get("logo_url"), 300)
        if logo and "/sm/" not in logo:
            logo = ""
        c = _conn()
        c.execute("""INSERT INTO soc_brand(user_id,name,industry,about,products,city,tone,lang,phone,website,logo_url,colour,avoid,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(user_id) DO UPDATE SET name=excluded.name, industry=excluded.industry, about=excluded.about, products=excluded.products, city=excluded.city,
            tone=excluded.tone, lang=excluded.lang, phone=excluded.phone, website=excluded.website, logo_url=excluded.logo_url, colour=excluded.colour, avoid=excluded.avoid, updated_at=excluded.updated_at""",
                  (uid(), _clean(b.get("name"), 80), _clean(b.get("industry"), 80), _clean(b.get("about"), 600), _clean(b.get("products"), 600), _clean(b.get("city"), 60),
                   tone, lang, _clean(b.get("phone"), 30), site, logo, colour, _clean(b.get("avoid"), 300), _now()))
        c.close()
        return jsonify({"success": True})

    @app.route("/api/social/upload", methods=["POST"], endpoint="soc_upload")
    @login_required
    def soc_upload():
        if not enabled():
            return off()
        f = request.files.get("file")
        if not f:
            return jsonify({"success": False, "error": "Choose a picture."}), 400
        data = f.read(5 * 1024 * 1024 + 1)
        if len(data) > 5 * 1024 * 1024:
            return jsonify({"success": False, "error": "Picture is over 5 MB."}), 413
        try:
            data, ext = _safe_image(data)
        except Exception:
            return jsonify({"success": False, "error": "That file is not a usable picture (use JPG or PNG)."}), 400
        c = _conn()
        try:
            n = c.execute("SELECT COUNT(*) FROM soc_usage WHERE user_id=? AND kind='upload' AND created_at>=datetime('now','-1 day')", (uid(),)).fetchone()[0]
            if n >= 40:
                return jsonify({"success": False, "error": "Too many uploads today."}), 429
            c.execute("INSERT INTO soc_usage(user_id,kind,ok,created_at) VALUES (?,?,1,?)", (uid(), "upload", _now()))
        finally:
            c.close()
        return jsonify({"success": True, "url": _save_media(data, ext)})

    # ---- AI
    @app.route("/api/social/generate", methods=["POST"], endpoint="soc_generate")
    @login_required
    def soc_generate():
        if not enabled():
            return off()
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            u = uid()
            cost = _int("text_cost")
            if not _can_spend(c, u, "text", cost):
                return jsonify({"success": False, "error": "You are out of writing credits for this month.", "code": "NO_CREDITS"}), 402
            br = brand_row(c, u)
            ptype = b.get("type") if b.get("type") in TYPES else "promo"
            lang = b.get("lang") if b.get("lang") in LANGS else (br["lang"] if br else "en")
            tone = b.get("tone") if b.get("tone") in TONES else (br["tone"] if br else "friendly")
            try:
                out = ai_post(br, ptype, _clean(b.get("topic"), 600), lang, tone)
            except Exception as e:  # noqa
                c.execute("INSERT INTO soc_usage(user_id,kind,model,ok,created_at) VALUES (?,?,?,0,?)", (u, "text", _setting("model"), _now()))
                return jsonify({"success": False, "error": _clean(str(e), 140) if isinstance(e, RuntimeError) else "The writer could not finish. Please try again."}), 502
            _spend(c, u, "text", cost, "generate")
            c.execute("INSERT INTO soc_usage(user_id,kind,model,ok,created_at) VALUES (?,?,?,1,?)", (u, "text", _setting("model"), _now()))
            out.update({"lang": lang, "credits": _balance(c, u)})
            return jsonify({"success": True, **out})
        finally:
            c.close()

    @app.route("/api/social/plan", methods=["POST"], endpoint="soc_plan")
    @login_required
    def soc_plan():
        """Marketing agent: a week of drafts. They land in 'pending_approval'. Nothing is published."""
        if not enabled():
            return off()
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            u = uid()
            cost = _int("plan_cost")
            if not _can_spend(c, u, "text", cost):
                return jsonify({"success": False, "error": "You are out of writing credits for this month.", "code": "NO_CREDITS"}), 402
            br = brand_row(c, u)
            lang = b.get("lang") if b.get("lang") in LANGS else (br["lang"] if br else "en")
            tone = b.get("tone") if b.get("tone") in TONES else (br["tone"] if br else "friendly")
            days = max(3, min(7, int(b.get("days") or 7)))
            try:
                posts = ai_plan(br, lang, tone, _clean(b.get("focus"), 300), days)
            except Exception as e:  # noqa
                return jsonify({"success": False, "error": _clean(str(e), 140) if isinstance(e, RuntimeError) else "The planner could not finish. Please try again."}), 502
            if not posts:
                return jsonify({"success": False, "error": "The planner returned nothing. Please try again."}), 502
            _spend(c, u, "text", cost, "plan")
            ids = []
            start = datetime.now(timezone.utc).replace(hour=9, minute=0, second=0, microsecond=0) + timedelta(days=1)
            for i, p in enumerate(posts):
                when = (start + timedelta(days=i)).strftime("%Y-%m-%d %H:%M:%S")
                cur = c.execute("INSERT INTO soc_posts(user_id,text,hashtags,status,mode,source,scheduled_at,lang,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                (u, _clean(p.get("caption"), 3000), json.dumps([re.sub(r"[^\w]", "", str(h), flags=re.U) for h in (p.get("hashtags") or [])][:10]),
                                 "pending_approval", "approval", "agent", when, lang, _now(), _now()))
                ids.append(cur.lastrowid)
            _audit(u, "plan", f"{len(ids)} drafts")
            return jsonify({"success": True, "ids": ids, "credits": _balance(c, u)})
        finally:
            c.close()

    @app.route("/api/social/graphic", methods=["POST"], endpoint="soc_graphic")
    @login_required
    def soc_graphic():
        if not enabled():
            return off()
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            u = uid()
            cost = _int("gfx_cost")
            if not _can_spend(c, u, "gfx", cost):
                return jsonify({"success": False, "error": "You are out of graphic credits for this month.", "code": "NO_CREDITS"}), 402
            br = brand_row(c, u)
            theme = b.get("theme") if b.get("theme") in THEMES else (br["colour"] if br else "indigo")
            photo = _clean(b.get("photo_url"), 300)
            try:
                data = render_graphic(br["name"] if br else "", _clean(b.get("headline"), 120), _clean(b.get("subline"), 200), _clean(b.get("cta"), 40), theme,
                                      (br["logo_url"] if br and b.get("use_logo", True) else None), photo or None)
            except Exception as e:  # noqa
                return jsonify({"success": False, "error": "Could not draw the graphic: " + _clean(str(e), 80)}), 500
            url = _save_media(data, "jpg")
            _spend(c, u, "gfx", cost, "graphic")
            return jsonify({"success": True, "url": url, "credits": _balance(c, u)})
        finally:
            c.close()

    # ---- posts
    def normalise_accounts(c, u, ids):
        ok = []
        for i in (ids or [])[:12]:
            try:
                r = c.execute("SELECT id FROM soc_accounts WHERE id=? AND user_id=? AND status='active'", (int(i), u)).fetchone()
            except (TypeError, ValueError):
                continue
            if r:
                ok.append(r["id"])
        return ok

    def clean_image(url):
        url = _clean(url, 400)
        return url if re.match(r"^https://", url) and ("/sm/" in url or True) else ""

    @app.route("/api/social/posts", methods=["GET"], endpoint="soc_posts_list")
    @login_required
    def soc_posts_list():
        if not enabled():
            return off()
        st = request.args.get("status", "")
        c = _conn()
        try:
            q, a = "SELECT * FROM soc_posts WHERE user_id=?", [uid()]
            if st:
                groups = {"queue": ("pending_approval", "scheduled", "publishing"), "history": ("published", "partial", "failed", "cancelled"), "drafts": ("draft",)}
                sts = groups.get(st) or (st,)
                q += " AND status IN (%s)" % ",".join("?" * len(sts))
                a += list(sts)
            rows = c.execute(q + " ORDER BY COALESCE(scheduled_at, created_at) DESC, id DESC LIMIT 100", a).fetchall()
            return jsonify({"success": True, "posts": [post_public(c, r) for r in rows]})
        finally:
            c.close()

    def save_post(pid=None):
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            u = uid()
            text = _clean(b.get("text"), 3000)
            if not text:
                return jsonify({"success": False, "error": "Write something first."}), 400
            tags = [re.sub(r"[^\w]", "", str(h), flags=re.U) for h in (b.get("hashtags") or [])][:20]
            tags = [t for t in tags if t]
            img = clean_image(b.get("image_url"))
            accts = normalise_accounts(c, u, b.get("account_ids"))
            ok, flags = moderate(text)
            lang = b.get("lang") if b.get("lang") in LANGS else None
            if pid:
                p = c.execute("SELECT * FROM soc_posts WHERE id=? AND user_id=?", (pid, u)).fetchone()
                if not p:
                    return jsonify({"success": False, "error": "Post not found"}), 404
                if p["status"] not in ("draft", "pending_approval", "scheduled", "failed", "partial"):
                    return jsonify({"success": False, "error": "This post can no longer be edited."}), 409
                c.execute("UPDATE soc_posts SET text=?, hashtags=?, image_url=?, account_ids=?, flags=?, lang=COALESCE(?,lang), status=CASE WHEN status IN ('failed','partial','scheduled') THEN 'draft' ELSE status END, updated_at=? WHERE id=?",
                          (text, json.dumps(tags), img, json.dumps(accts), json.dumps(flags), lang, _now(), pid))
            else:
                cur = c.execute("INSERT INTO soc_posts(user_id,text,hashtags,image_url,account_ids,status,mode,source,lang,flags,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                                (u, text, json.dumps(tags), img, json.dumps(accts), "draft", "approval", "me", lang, json.dumps(flags), _now(), _now()))
                pid = cur.lastrowid
            p = c.execute("SELECT * FROM soc_posts WHERE id=?", (pid,)).fetchone()
            return jsonify({"success": True, "post": post_public(c, p)})
        finally:
            c.close()

    @app.route("/api/social/posts", methods=["POST"], endpoint="soc_post_create")
    @login_required
    def soc_post_create():
        if not enabled():
            return off()
        return save_post()

    @app.route("/api/social/posts/<int:pid>", methods=["PUT"], endpoint="soc_post_update")
    @login_required
    def soc_post_update(pid):
        if not enabled():
            return off()
        return save_post(pid)

    @app.route("/api/social/posts/<int:pid>", methods=["DELETE"], endpoint="soc_post_delete")
    @login_required
    def soc_post_delete(pid):
        c = _conn()
        try:
            cur = c.execute("DELETE FROM soc_posts WHERE id=? AND user_id=? AND status IN ('draft','pending_approval','cancelled','failed')", (pid, uid()))
            if cur.rowcount:
                c.execute("DELETE FROM soc_targets WHERE post_id=?", (pid,))
            return jsonify({"success": bool(cur.rowcount)})
        finally:
            c.close()

    def parse_when(v):
        v = _clean(v, 30).replace("T", " ")
        try:
            dt = datetime.strptime(v[:19] if len(v) >= 19 else v[:16] + ":00", "%Y-%m-%d %H:%M:%S")
        except Exception:
            return None
        return dt.strftime("%Y-%m-%d %H:%M:%S")

    @app.route("/api/social/posts/<int:pid>/<action>", methods=["POST"], endpoint="soc_post_action")
    @login_required
    def soc_post_action(pid, action):
        """approve (queue at its time), schedule (set time), publish (now), cancel, duplicate, unschedule."""
        if not enabled():
            return off()
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            u = uid()
            p = c.execute("SELECT * FROM soc_posts WHERE id=? AND user_id=?", (pid, u)).fetchone()
            if not p:
                return jsonify({"success": False, "error": "Post not found"}), 404
            if action == "duplicate":
                cur = c.execute("INSERT INTO soc_posts(user_id,text,hashtags,image_url,account_ids,status,mode,source,lang,created_at,updated_at) VALUES (?,?,?,?,?,'draft','approval','me',?,?,?)",
                                (u, p["text"], p["hashtags"], p["image_url"], p["account_ids"], p["lang"], _now(), _now()))
                return jsonify({"success": True, "id": cur.lastrowid})
            if action in ("cancel", "unschedule"):
                if p["status"] not in ("scheduled", "pending_approval", "draft", "failed", "partial"):
                    return jsonify({"success": False, "error": "This post is already being published."}), 409
                c.execute("UPDATE soc_posts SET status=?, updated_at=? WHERE id=?", ("cancelled" if action == "cancel" else "draft", _now(), pid))
                c.execute("DELETE FROM soc_targets WHERE post_id=? AND status IN ('pending','retry')", (pid,))
                return jsonify({"success": True})
            if action not in ("approve", "schedule", "publish", "retry"):
                return jsonify({"success": False, "error": "Unknown action"}), 400
            if p["admin_hold"]:
                return jsonify({"success": False, "error": "This post is on hold. Contact support."}), 423
            if p["status"] in ("publishing", "published"):
                return jsonify({"success": False, "error": "This post was already published."}), 409
            ok, why = moderate(p["text"])
            if not ok:
                return jsonify({"success": False, "error": why[0]}), 422
            accts = [a for a in normalise_accounts(c, u, _jl(p["account_ids"], []))]
            if not accts:
                return jsonify({"success": False, "error": "Choose at least one connected account first."}), 400
            n = c.execute("SELECT COUNT(*) FROM soc_posts WHERE user_id=? AND status IN ('scheduled','publishing','published','partial') AND updated_at>=datetime('now','-1 day')", (u,)).fetchone()[0]
            if n >= _int("daily_posts"):
                return jsonify({"success": False, "error": "Daily posting limit reached. Try again tomorrow."}), 429
            targets = []
            for aid in accts:
                a = c.execute("SELECT * FROM soc_accounts WHERE id=?", (aid,)).fetchone()
                if a["platform"] == "instagram" and not p["image_url"]:
                    return jsonify({"success": False, "error": "Instagram needs an image. Add or generate one."}), 400
                targets.append(a)
            when = None
            if action == "schedule" or (action == "approve" and b.get("scheduled_at")):
                when = parse_when(b.get("scheduled_at"))
                if not when or when < _now():
                    return jsonify({"success": False, "error": "Pick a time in the future."}), 400
            elif action == "approve":
                when = p["scheduled_at"] if p["scheduled_at"] and p["scheduled_at"] > _now() else _plus(5)
            c.execute("DELETE FROM soc_targets WHERE post_id=?", (pid,))
            for a in targets:
                c.execute("INSERT INTO soc_targets(post_id,account_id,platform,status) VALUES (?,?,?, 'pending')", (pid, a["id"], a["platform"]))
            if action in ("publish", "retry"):
                c.execute("UPDATE soc_posts SET status='publishing', scheduled_at=?, updated_at=?, mode='manual' WHERE id=?", (_now(), _now(), pid))
                _audit(u, "publish_now", f"post {pid}")
            else:
                c.execute("UPDATE soc_posts SET status='scheduled', scheduled_at=?, updated_at=? WHERE id=?", (when, _now(), pid))
                _audit(u, action, f"post {pid} at {when}")
        finally:
            c.close()
        if action in ("publish", "retry"):
            threading.Thread(target=run_targets, args=(pid,), daemon=True).start()
        return jsonify({"success": True, "status": "publishing" if action in ("publish", "retry") else "scheduled"})

    @app.route("/api/social/preview", methods=["POST"], endpoint="soc_preview")
    @login_required
    def soc_preview():
        b = request.get_json(silent=True) or {}
        c = _conn()
        try:
            plats = []
            for i in (b.get("account_ids") or [])[:12]:
                try:
                    r = c.execute("SELECT platform FROM soc_accounts WHERE id=? AND user_id=?", (int(i), uid())).fetchone()
                except (TypeError, ValueError):
                    r = None
                if r and r["platform"] not in plats:
                    plats.append(r["platform"])
            plats = plats or list(PLATFORMS)
            ok, why = moderate(b.get("text"))
            return jsonify({"success": True, "previews": [format_for(p, b.get("text"), b.get("hashtags"), b.get("image_url")) for p in plats], "flags": why if not ok else []})
        finally:
            c.close()

    # ---- accounts
    @app.route("/api/social/connect/meta", methods=["GET"], endpoint="soc_meta_start")
    @login_required
    def soc_meta_start():
        if not enabled():
            return off()
        rd = ready()
        if not (rd["meta"] and rd["crypto"] and rd["public_url"]):
            return jsonify({"success": False, "error": "Facebook and Instagram connection is not set up yet. The Net365 team needs to add the Meta app keys."}), 503
        state = secrets.token_urlsafe(24)
        c = _conn()
        c.execute("DELETE FROM soc_oauth WHERE expires_at<?", (_now(),))
        c.execute("INSERT INTO soc_oauth(state,user_id,expires_at) VALUES (?,?,?)", (state, uid(), _plus(10)))
        c.close()
        scopes = "pages_show_list,pages_manage_posts,pages_read_engagement,instagram_basic,instagram_content_publish,business_management"
        url = (f"https://www.facebook.com/{_graph_v()}/dialog/oauth?client_id={os.getenv('META_APP_ID')}&redirect_uri="
               f"{_base()}/api/social/connect/meta/callback&state={state}&scope={scopes}&response_type=code")
        return jsonify({"success": True, "url": url})

    @app.route("/api/social/connect/meta/callback", methods=["GET"], endpoint="soc_meta_cb")
    @login_required
    def soc_meta_cb():
        code, state = request.args.get("code"), request.args.get("state")
        c = _conn()
        try:
            r = c.execute("SELECT * FROM soc_oauth WHERE state=? AND user_id=? AND expires_at>=?", (state or "", uid(), _now())).fetchone()
            if not r or not code:
                return redirect("/social?connect=failed#accounts")
            c.execute("DELETE FROM soc_oauth WHERE state=?", (state,))
            redir = f"{_base()}/api/social/connect/meta/callback"
            app_id, secret = os.getenv("META_APP_ID"), os.getenv("META_APP_SECRET")
            t = _http("GET", f"https://graph.facebook.com/{_graph_v()}/oauth/access_token", params={"client_id": app_id, "client_secret": secret, "redirect_uri": redir, "code": code})
            if t.status_code != 200:
                return redirect("/social?connect=failed#accounts")
            lt = _http("GET", f"https://graph.facebook.com/{_graph_v()}/oauth/access_token", params={"grant_type": "fb_exchange_token", "client_id": app_id, "client_secret": secret, "fb_exchange_token": t.json()["access_token"]})
            utoken = (lt.json() if lt.status_code == 200 else t.json())["access_token"]
            me = _http("GET", f"https://graph.facebook.com/{_graph_v()}/me", params={"fields": "id", "access_token": utoken})
            meta_user = str((me.json() or {}).get("id", "")) if me.status_code == 200 else ""
            pg = _http("GET", f"https://graph.facebook.com/{_graph_v()}/me/accounts", params={"fields": "id,name,access_token,instagram_business_account{id,username}", "limit": 50, "access_token": utoken})
            if pg.status_code != 200:
                return redirect("/social?connect=failed#accounts")
            added = 0
            for page in (pg.json().get("data") or [])[:50]:
                tok = _enc(page["access_token"])
                for plat, ext, name in [("facebook", page["id"], page.get("name"))] + (
                        [("instagram", page["instagram_business_account"]["id"], "@" + page["instagram_business_account"].get("username", ""))] if page.get("instagram_business_account") else []):
                    c.execute("""INSERT INTO soc_accounts(user_id,platform,ext_id,name,token_enc,parent_ext,meta_user,status,created_at) VALUES (?,?,?,?,?,?,?, 'available', ?)
                        ON CONFLICT(user_id,platform,ext_id) DO UPDATE SET token_enc=excluded.token_enc, name=excluded.name, meta_user=excluded.meta_user,
                        status=CASE WHEN status='needs_reconnect' THEN 'active' ELSE status END, error=NULL""", (uid(), plat, str(ext), _clean(name, 100), tok, page["id"], meta_user, _now()))
                    added += 1
            _audit(uid(), "connect_meta", f"{added} accounts offered")
            return redirect("/social?connect=ok#accounts")
        except Exception as e:  # noqa
            print("meta callback error:", str(e)[:120])
            return redirect("/social?connect=failed#accounts")
        finally:
            c.close()

    @app.route("/api/social/connect/telegram", methods=["POST"], endpoint="soc_tg_connect")
    @login_required
    def soc_tg_connect():
        if not enabled():
            return off()
        tok = os.getenv("SOCIAL_TG_BOT_TOKEN", "").strip()
        if not tok:
            return jsonify({"success": False, "error": "Telegram publishing is not set up yet."}), 503
        chat = _clean((request.get_json(silent=True) or {}).get("chat"), 80)
        chat = re.sub(r"^https?://t\.me/", "@", chat)
        if not re.fullmatch(r"@[A-Za-z][A-Za-z0-9_]{4,31}|-100\d{5,15}", chat):
            return jsonify({"success": False, "error": "Enter your channel like @mychannel."}), 400
        api = f"https://api.telegram.org/bot{tok}"
        gc = _http("POST", api + "/getChat", json={"chat_id": chat})
        info = gc.json() if gc.status_code == 200 else {}
        if not info.get("ok") or info["result"].get("type") != "channel":
            return jsonify({"success": False, "error": "I could not find that channel. Check the name and add the Net365 bot as an admin."}), 400
        me = _http("POST", api + "/getMe", json={}).json()
        mem = _http("POST", api + "/getChatMember", json={"chat_id": chat, "user_id": me["result"]["id"]}).json()
        m = (mem.get("result") or {})
        if m.get("status") not in ("administrator", "creator") or m.get("can_post_messages") is False:
            return jsonify({"success": False, "error": "Add the Net365 bot as an admin who can post messages, then try again."}), 400
        c = _conn()
        try:
            cnt = c.execute("SELECT COUNT(*) FROM soc_accounts WHERE user_id=? AND status='active'", (uid(),)).fetchone()[0]
            if cnt >= _int("max_accounts"):
                return jsonify({"success": False, "error": "You have reached the connected account limit."}), 409
            c.execute("INSERT INTO soc_accounts(user_id,platform,ext_id,name,status,created_at) VALUES (?, 'telegram', ?, ?, 'active', ?) ON CONFLICT(user_id,platform,ext_id) DO UPDATE SET status='active', error=NULL",
                      (uid(), str(info["result"]["id"]), _clean(info["result"].get("title") or chat, 100), _now()))
        finally:
            c.close()
        _audit(uid(), "connect_telegram", chat)
        return jsonify({"success": True})

    @app.route("/api/social/accounts/<int:aid>/<action>", methods=["POST"], endpoint="soc_acct_action")
    @login_required
    def soc_acct_action(aid, action):
        if action not in ("enable", "disable"):
            return jsonify({"success": False}), 400
        c = _conn()
        try:
            a = c.execute("SELECT * FROM soc_accounts WHERE id=? AND user_id=?", (aid, uid())).fetchone()
            if not a:
                return jsonify({"success": False, "error": "Not found"}), 404
            if action == "enable":
                if a["status"] == "needs_reconnect":
                    return jsonify({"success": False, "error": "Reconnect this account first."}), 409
                cnt = c.execute("SELECT COUNT(*) FROM soc_accounts WHERE user_id=? AND status='active'", (uid(),)).fetchone()[0]
                if cnt >= _int("max_accounts"):
                    return jsonify({"success": False, "error": "You have reached the connected account limit."}), 409
                c.execute("UPDATE soc_accounts SET status='active' WHERE id=?", (aid,))
            else:
                c.execute("UPDATE soc_accounts SET status='available' WHERE id=?", (aid,))
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/social/accounts/<int:aid>", methods=["DELETE"], endpoint="soc_acct_delete")
    @login_required
    def soc_acct_delete(aid):
        """Revoke: our copy of the token is deleted and scheduled posts to this account are cancelled."""
        c = _conn()
        try:
            a = c.execute("SELECT id FROM soc_accounts WHERE id=? AND user_id=?", (aid, uid())).fetchone()
            if not a:
                return jsonify({"success": False}), 404
            c.execute("UPDATE soc_targets SET status='failed', error='Account disconnected' WHERE account_id=? AND status IN ('pending','retry')", (aid,))
            c.execute("DELETE FROM soc_accounts WHERE id=?", (aid,))
            _audit(uid(), "disconnect", f"account {aid}")
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/social/stats", methods=["GET"], endpoint="soc_stats")
    @login_required
    def soc_stats():
        c = _conn()
        try:
            u = uid()
            by = {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM soc_posts WHERE user_id=? GROUP BY status", (u,)).fetchall()}
            plat = {r[0]: r[1] for r in c.execute("SELECT t.platform, COUNT(*) FROM soc_targets t JOIN soc_posts p ON p.id=t.post_id WHERE p.user_id=? AND t.status='sent' GROUP BY t.platform", (u,)).fetchall()}
            fails = c.execute("SELECT COUNT(*) FROM soc_targets t JOIN soc_posts p ON p.id=t.post_id WHERE p.user_id=? AND t.status='failed'", (u,)).fetchone()[0]
            return jsonify({"success": True, "by_status": by, "published_by_platform": plat, "failures": fails,
                            "note": "Likes, reach and clicks are not shown yet. We only show numbers the platforms give us."})
        finally:
            c.close()

    @app.route("/api/social/delete-my-data", methods=["POST"], endpoint="soc_delete_me")
    @login_required
    def soc_delete_me():
        if (request.get_json(silent=True) or {}).get("confirm") != "DELETE":
            return jsonify({"success": False, "error": "Type DELETE to confirm."}), 400
        c = _conn()
        try:
            u = uid()
            for t in ("soc_targets",):
                c.execute("DELETE FROM soc_targets WHERE post_id IN (SELECT id FROM soc_posts WHERE user_id=?)", (u,))
            for t in ("soc_posts", "soc_accounts", "soc_brand", "soc_notices", "soc_oauth"):
                c.execute(f"DELETE FROM {t} WHERE user_id=?", (u,))
            _audit(u, "delete_my_data")
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/social/meta/data-deletion", methods=["POST"], endpoint="soc_meta_deletion")
    def soc_meta_deletion():
        """Meta calls this when someone removes the Net365 app from Facebook. Verified with the app secret."""
        sr = request.form.get("signed_request", "")
        try:
            sig, payload = sr.split(".", 1)
            pad = lambda s: s + "=" * (-len(s) % 4)
            expected = hmac.new(os.getenv("META_APP_SECRET", "").encode(), payload.encode(), hashlib.sha256).digest()
            if not hmac.compare_digest(base64.urlsafe_b64decode(pad(sig)), expected):
                return jsonify({"error": "bad signature"}), 400
            data = json.loads(base64.urlsafe_b64decode(pad(payload)))
            c = _conn()
            c.execute("DELETE FROM soc_accounts WHERE meta_user=? AND platform IN ('facebook','instagram')", (str(data.get("user_id")),))
            c.close()
            code = secrets.token_hex(6)
            return jsonify({"url": f"{_base()}/social?deleted={code}", "confirmation_code": code})
        except Exception:
            return jsonify({"error": "bad request"}), 400

    # ---- admin
    @app.route("/api/admin/social/summary", methods=["GET"], endpoint="soc_admin_summary")
    @admin_required
    def soc_admin_summary():
        c = _conn()
        try:
            q = lambda s, a=(): c.execute(s, a).fetchone()[0]
            return jsonify({"success": True, "enabled": enabled(), "ready": ready(),
                            "merchants": q("SELECT COUNT(DISTINCT user_id) FROM soc_brand"), "accounts_active": q("SELECT COUNT(*) FROM soc_accounts WHERE status='active'"),
                            "by_platform": {r[0]: r[1] for r in c.execute("SELECT platform, COUNT(*) FROM soc_accounts WHERE status='active' GROUP BY platform").fetchall()},
                            "needs_reconnect": q("SELECT COUNT(*) FROM soc_accounts WHERE status='needs_reconnect'"),
                            "posts": {r[0]: r[1] for r in c.execute("SELECT status, COUNT(*) FROM soc_posts GROUP BY status").fetchall()},
                            "published_7d": q("SELECT COUNT(*) FROM soc_posts WHERE status IN ('published','partial') AND published_at>=datetime('now','-7 days')"),
                            "ai_calls_7d": q("SELECT COUNT(*) FROM soc_usage WHERE kind='text' AND created_at>=datetime('now','-7 days')"),
                            "ai_failed_7d": q("SELECT COUNT(*) FROM soc_usage WHERE kind='text' AND ok=0 AND created_at>=datetime('now','-7 days')"),
                            "failed_targets_7d": q("SELECT COUNT(*) FROM soc_targets WHERE status='failed' AND done_at>=datetime('now','-7 days')"),
                            "credits_paid_out": q("SELECT COALESCE(SUM(paid_text),0) FROM soc_credits"), "settings": {k: _setting(k) for k in DEFAULTS}})
        finally:
            c.close()

    @app.route("/api/admin/social/merchants", methods=["GET"], endpoint="soc_admin_merchants")
    @admin_required
    def soc_admin_merchants():
        c = _conn()
        try:
            rows = c.execute("""SELECT b.user_id, b.name, b.industry, b.city,
                (SELECT COUNT(*) FROM soc_accounts a WHERE a.user_id=b.user_id AND a.status='active') accts,
                (SELECT COUNT(*) FROM soc_posts p WHERE p.user_id=b.user_id AND p.status IN ('published','partial')) published,
                (SELECT COUNT(*) FROM soc_posts p WHERE p.user_id=b.user_id AND p.status='failed') failed,
                (SELECT COALESCE(paid_text,0) FROM soc_credits k WHERE k.user_id=b.user_id) paid_text
                FROM soc_brand b ORDER BY b.updated_at DESC LIMIT 200""").fetchall()
            return jsonify({"success": True, "merchants": [dict(r) for r in rows]})
        finally:
            c.close()

    @app.route("/api/admin/social/failed", methods=["GET"], endpoint="soc_admin_failed")
    @admin_required
    def soc_admin_failed():
        c = _conn()
        try:
            rows = c.execute("""SELECT t.id, t.post_id, t.platform, t.error, t.attempts, t.done_at, p.user_id FROM soc_targets t JOIN soc_posts p ON p.id=t.post_id
                WHERE t.status='failed' ORDER BY t.id DESC LIMIT 100""").fetchall()
            return jsonify({"success": True, "failed": [dict(r) for r in rows]})
        finally:
            c.close()

    @app.route("/api/admin/social/settings", methods=["PUT"], endpoint="soc_admin_settings")
    @admin_required
    def soc_admin_settings():
        b = request.get_json(silent=True) or {}
        for k in DEFAULTS:
            if k in b and k != "autopilot":
                v = _clean(b[k], 120)
                if k in ("free_text", "free_gfx", "text_cost", "gfx_cost", "plan_cost", "max_accounts", "daily_posts"):
                    try:
                        v = str(max(0, min(100000, int(float(v)))))
                    except ValueError:
                        continue
                if k == "enabled":
                    v = "1" if v in ("1", "true", "True") else "0"
                if k == "base_url" and v and not v.startswith("https://"):
                    continue
                _set(k, v)
        return jsonify({"success": True})

    @app.route("/api/admin/social/grant", methods=["POST"], endpoint="soc_admin_grant")
    @admin_required
    def soc_admin_grant():
        b = request.get_json(silent=True) or {}
        try:
            u, t, gx = int(b.get("user_id")), int(b.get("text") or 0), int(b.get("gfx") or 0)
        except (TypeError, ValueError):
            return jsonify({"success": False, "error": "Bad input"}), 400
        if abs(t) > 10000 or abs(gx) > 10000:
            return jsonify({"success": False, "error": "Too large"}), 400
        c = _conn()
        try:
            _credit_row(c, u)
            c.execute("UPDATE soc_credits SET paid_text=MAX(0,paid_text+?), paid_gfx=MAX(0,paid_gfx+?) WHERE user_id=?", (t, gx, u))
            c.execute("INSERT INTO soc_credit_log(user_id,kind,delta,why,created_at) VALUES (?,?,?,?,?)", (u, "grant", t + gx, "admin grant", _now()))
            _audit(u, "admin_grant", f"text {t} gfx {gx}")
            return jsonify({"success": True})
        finally:
            c.close()

    @app.route("/api/admin/social/posts/<int:pid>/hold", methods=["POST"], endpoint="soc_admin_hold")
    @admin_required
    def soc_admin_hold(pid):
        hold = 1 if (request.get_json(silent=True) or {}).get("hold", True) else 0
        c = _conn()
        c.execute("UPDATE soc_posts SET admin_hold=? WHERE id=?", (hold, pid))
        c.close()
        return jsonify({"success": True})

    @app.route("/admin_social.js", methods=["GET"], endpoint="soc_admin_js")
    def soc_admin_js():
        js = read("admin_social.js")
        return Response(js or "", mimetype="application/javascript") if js else Response("", 404)

    _start_scheduler()
