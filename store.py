"""Контентыг өгөгдлийн сангаас унших, анхны контентоор дүүргэх (seed)."""
import os
import time

import content as seed
import db

DEFAULT_SETTINGS = {
    "expense_classes": seed.EXPENSE_CLASSES,
    "expense_template": seed.EXPENSE_TEMPLATE,
    "zl_examples": seed.ZL_EXAMPLES,
    "zl_tips": seed.ZL_TIPS,
    "limits": seed.LIMITS,
    "consent": seed.CONSENT,
    "hotlines": seed.HOTLINES,
    "notes": seed.NOTES,
    "show_notes": True,
    "chat_questions": seed.CHAT_QUESTIONS,
    "weight_levels": seed.WEIGHT_LEVELS,
    "app_lenders": seed.APP_LENDERS,
    "ndsh_salary_codes": seed.NDSH_SALARY_CODES,
    "demo": seed.DEMO,
}


# ---------------------------------------------------------------------------
# Seed
# ---------------------------------------------------------------------------

def save_loan_type(key, t, sort=0):
    db.upsert("loan_types", "key", key=key, title=t["title"], short=t.get("short", ""),
              r48=t.get("r48", "no"), default_rate=float(t.get("default_rate") or 0),
              bureau=int(t.get("bureau", 1)), sort=sort)


def save_sample(key, s, sort=0):
    db.upsert("samples", "key", key=key, name=s["name"], description=s.get("description", ""),
              income=float(s.get("income") or 0), payday=int(s.get("payday") or 25),
              savings=float(s.get("savings") or 0), income_drop=int(s.get("income_drop") or 0),
              loans=db.dumps(s.get("loans", [])), expenses=db.dumps(s.get("expenses", [])),
              sort=sort, active=int(s.get("active", 1)))


def save_segment(key, s, sort=0):
    db.upsert("segments", "key", key=key, name=s["name"], description=s.get("description", ""), sort=sort)


def save_rec_rule(key, r):
    db.upsert("rec_rules", "key", key=key, cat=r.get("cat", ""), pri=int(r.get("pri") or 0),
              cond=r.get("cond", ""), active=int(r.get("active", 1)),
              steps="\n".join(r.get("steps") or []), go=r.get("go") or "")


def save_advice_cat(key, c, sort=0):
    db.upsert("advice_cats", "key", key=key, name=c["name"], subtitle=c.get("subtitle", ""),
              tile_bg=c.get("tile_bg") or "#E3F5EB", tile_fg=c.get("tile_fg") or "#0E6A40", sort=sort)


def save_advice_guide(key, g, sort=0):
    db.upsert("advice_guides", "key", key=key, cat=g.get("category") or g.get("cat") or "", title=g["title"],
              subtitle=g.get("subtitle", ""), read_minutes=int(g.get("read_minutes") or 3),
              blocks=db.dumps(g.get("blocks") or []), links=db.dumps(g.get("links") or []),
              sort=sort, active=int(g.get("active", 1)))


def seed_advice():
    """«Зөвлөгөө» цэсний анхны контент (хүснэгт бүр хоосон үед)."""
    A = seed.ADVICE
    if not db.count("advice_tips"):
        for i, t in enumerate(A["daily_tips"]):
            db.insert("advice_tips", text=t, sort=i, active=1)
    if not db.count("advice_cats"):
        for i, c in enumerate(A["categories"]):
            save_advice_cat(c["id"], c, i)
    if not db.count("advice_guides"):
        for i, g in enumerate(A["guides"]):
            save_advice_guide(g["id"], g, i)
    if not db.count("advice_news"):
        for i, n in enumerate(A["news"]):
            db.insert("advice_news", label=n.get("date_or_label", ""), title=n["title"], summary=n.get("summary", ""),
                      url=n.get("url", ""), source=n.get("source", ""), sort=i, active=1)


def seed_scam_rules():
    """Залилангийн дүрэм: хоосон бол «Залилан шалгах» модулийн дүрмээр дүүргэнэ.
    Хуучин (/shield) seed-ийн дүрмийг админ огт засаагүй бол шинэ, өргөн дүрмээр солино."""
    rows = db.query("SELECT pattern FROM scam_rules")
    if rows and {r["pattern"] for r in rows} <= seed.OLD_SCAM_PATTERNS and len(rows) == len(seed.OLD_SCAM_PATTERNS):
        db.query("DELETE FROM scam_rules")
        rows = []
    if not rows:
        for i, (pattern, weight, msg, typ) in enumerate(seed.SCAM_RULES):
            db.insert("scam_rules", pattern=pattern, weight=weight, message=msg, typ=typ, sort=i, active=1)


def save_setting(key, value):
    db.upsert("settings", "key", key=key, value=db.dumps(value))
    invalidate()


def seed_if_empty():
    """Хүснэгт бүр хоосон бол анхны контентыг хуулна (давхардуулахгүй)."""
    # Зээлийн төрөл: шинэ төрөл (жишээ нь ЗМС-д бүртгэлгүй зээл) нэмэгдвэл хуучин DB-д ч нэмнэ
    have_types = {r["key"] for r in db.query("SELECT key FROM loan_types")}
    for i, (k, t) in enumerate(seed.LOAN_TYPES.items()):
        if k not in have_types:
            save_loan_type(k, t, i)
    if not db.count("samples"):
        for i, (k, s) in enumerate(seed.SAMPLES.items()):
            save_sample(k, s, i)
    if not db.count("segments"):
        for i, (k, s) in enumerate(seed.SEGMENTS.items()):
            save_segment(k, s, i)
    if not db.count("rec_rules"):
        for k, r in seed.REC_RULES.items():
            save_rec_rule(k, r)
    else:  # хуучин DB: «Юу хийх вэ» алхамгүй дүрэмд seed-ийнхийг нөхнө (админы засварыг дарахгүй)
        have = {r["key"]: r for r in db.query("SELECT * FROM rec_rules")}
        for k, r in seed.REC_RULES.items():
            row = have.get(k)
            if row and not (row.get("steps") or "").strip():
                save_rec_rule(k, {"cat": row["cat"], "pri": row["pri"], "cond": row["cond"], "active": row["active"],
                                  "steps": r.get("steps"), "go": r.get("go")})
    seed_scam_rules()
    seed_advice()
    have = {r["key"] for r in db.query("SELECT key FROM settings")}
    for k, v in DEFAULT_SETTINGS.items():
        if k not in have:
            save_setting(k, v)


# ---------------------------------------------------------------------------
# Унших (процессын санах ойд кэшлэнэ)
# ---------------------------------------------------------------------------

# Контент ховор өөрчлөгддөг тул кэшлэнэ. Админаас хадгалахад invalidate() дуудагдаж шууд
# шинэчлэгдэнэ. Олон worker-тэй үед бусад worker хамгийн ихдээ CACHE_TTL секундын дараа шинэчлэгдэнэ.
CACHE_TTL = int(os.environ.get("CONTENT_CACHE_TTL", 60))
_cache: dict = {}


def _cached(name, loader):
    hit = _cache.get(name)
    if hit and time.monotonic() - hit[0] < CACHE_TTL:
        return hit[1]
    value = loader()
    _cache[name] = (time.monotonic(), value)
    return value


def invalidate():
    _cache.clear()


def loan_types():
    return _cached("loan_types", lambda: {
        r["key"]: {"title": r["title"], "short": r["short"] or "", "r48": r["r48"] or "no",
                   "default_rate": r["default_rate"] or 0, "sort": r["sort"] or 0,
                   "bureau": r["bureau"] is None or bool(r["bureau"])}
        for r in db.query("SELECT * FROM loan_types ORDER BY sort, key")})


def samples():
    return _cached("samples", lambda: {
        r["key"]: {"name": r["name"], "description": r["description"] or "", "income": r["income"] or 0,
                   "payday": r["payday"] or 25, "savings": r["savings"] or 0,
                   "income_drop": bool(r["income_drop"]), "loans": db.loads(r["loans"], []),
                   "expenses": db.loads(r["expenses"], []), "sort": r["sort"] or 0,
                   "active": bool(r["active"])}
        for r in db.query("SELECT * FROM samples ORDER BY sort, key")})


def segments():
    return _cached("segments", lambda: {
        r["key"]: {"name": r["name"], "description": r["description"] or "", "sort": r["sort"] or 0}
        for r in db.query("SELECT * FROM segments ORDER BY sort, key")})


def rec_rules():
    return _cached("rec_rules", lambda: {
        r["key"]: {"cat": r["cat"] or "", "pri": r["pri"] or 0, "cond": r["cond"] or "",
                   "active": bool(r["active"]), "go": r.get("go") or "",
                   "steps": [x for x in (r.get("steps") or "").splitlines() if x.strip()]}
        for r in db.query("SELECT * FROM rec_rules ORDER BY pri DESC, key")})


def scam_rules():
    return _cached("scam_rules", lambda: db.query("SELECT * FROM scam_rules ORDER BY sort, id"))


def advice_tips():
    return _cached("advice_tips", lambda: [r["text"] for r in db.query(
        "SELECT text FROM advice_tips WHERE active = 1 ORDER BY sort, id")])


def advice_cats():
    return _cached("advice_cats", lambda: {
        r["key"]: {"name": r["name"] or r["key"], "subtitle": r["subtitle"] or "", "bg": r["tile_bg"] or "#E3F5EB",
                   "fg": r["tile_fg"] or "#0E6A40", "sort": r["sort"] or 0}
        for r in db.query("SELECT * FROM advice_cats ORDER BY sort, key")})


def advice_guides(active_only=True):
    rows = _cached("advice_guides", lambda: {
        r["key"]: {"key": r["key"], "cat": r["cat"] or "", "title": r["title"] or "", "subtitle": r["subtitle"] or "",
                   "minutes": r["read_minutes"] or 3, "blocks": db.loads(r["blocks"], []),
                   "links": db.loads(r["links"], []), "sort": r["sort"] or 0, "active": bool(r["active"])}
        for r in db.query("SELECT * FROM advice_guides ORDER BY sort, key")})
    return {k: g for k, g in rows.items() if g["active"]} if active_only else rows


def advice_news():
    return _cached("advice_news", lambda: db.query("SELECT * FROM advice_news WHERE active = 1 ORDER BY sort, id"))


def settings():
    def load():
        s = {k: v for k, v in DEFAULT_SETTINGS.items()}
        for r in db.query("SELECT key, value FROM settings"):
            s[r["key"]] = db.loads(r["value"], s.get(r["key"]))
        return s
    return _cached("settings", load)


def setting(key):
    return settings().get(key, DEFAULT_SETTINGS.get(key))


class _Content:
    """Загварт ашиглах товчлол: C.LOAN_TYPES, C.SAMPLES, C.SEGMENTS, C.LIMITS ..."""

    @property
    def LOAN_TYPES(self): return loan_types()
    @property
    def SAMPLES(self): return {k: v for k, v in samples().items() if v["active"]}
    @property
    def SEGMENTS(self): return segments()
    @property
    def REC_RULES(self): return rec_rules()
    @property
    def CLS(self): return setting("expense_classes")
    @property
    def LIMITS(self): return {**seed.LIMITS, **(setting("limits") or {})}
    @property
    def CONSENT(self): return setting("consent")
    @property
    def HOTLINES(self): return setting("hotlines")
    @property
    def NOTES(self): return {**seed.NOTES, **(setting("notes") or {})}
    @property
    def CHAT_QUESTIONS(self): return setting("chat_questions")
    @property
    def WEIGHT_LEVELS(self): return setting("weight_levels")


C = _Content()
