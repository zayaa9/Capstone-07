"""Админ панел: контент удирдах (/admin). CSRF хамгаалалт app.py-д (бүх POST)."""
import functools
import hmac
import os
import re
import secrets

from flask import Blueprint, abort, flash, redirect, render_template, request, session, url_for

import advice
import content
import db
import store

bp = Blueprint("admin", __name__, url_prefix="/admin", template_folder="templates")

KEY_RE = re.compile(r"^[a-z0-9_]{2,40}$")
USER_TABLES = {
    "profiles": "Хэрэглэгчийн профайл", "loans": "Зээлүүд", "expenses": "Зарлага", "chats": "AI чат",
    "advisor_requests": "Зөвлөхийн хүсэлт", "ai_reports": "AI тайлбар",
    "scam_reports": "Залилангийн мэдээлэл", "scam_checks": "Залилан шалгалтын түүх",
}


# ---------------------------------------------------------------------------
# Нэвтрэлт
# ---------------------------------------------------------------------------

def _password():
    return os.environ.get("ADMIN_PASSWORD", "")


def login_required(fn):
    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not session.get("is_admin"):
            return redirect(url_for("admin.login", next=request.path))
        return fn(*a, **kw)
    return wrapper


@bp.route("/login", methods=["GET", "POST"])
def login():
    if not _password():
        return render_template("admin/login.html", disabled=True)
    if request.method == "POST":
        if hmac.compare_digest(request.form.get("password", ""), _password()):
            session["is_admin"] = True
            nxt = request.args.get("next", "")
            return redirect(nxt if nxt.startswith("/admin") else url_for("admin.dashboard"))
        flash("Нууц үг буруу байна.")
    return render_template("admin/login.html", disabled=False)


@bp.post("/logout")
def logout():
    session.pop("is_admin", None)
    return redirect(url_for("admin.login"))


# ---------------------------------------------------------------------------
# Маягтын туслахууд
# ---------------------------------------------------------------------------

def lines(name):
    return [l.strip() for l in request.form.get(name, "").splitlines() if l.strip()]


def to_int(name, default=0):
    try:
        return int(request.form.get(name, default))
    except (TypeError, ValueError):
        return default


def to_float(name, default=0.0):
    try:
        return float(request.form.get(name, default))
    except (TypeError, ValueError):
        return default


def parse_pairs(name, n, label):
    """'a | b | c' мөрүүдийг задлах."""
    out = []
    for i, l in enumerate(lines(name), 1):
        parts = [p.strip() for p in l.split("|")]
        if len(parts) < n:
            raise ValueError(f"{label}: {i}-р мөрөнд '|' тэмдгээр тусгаарласан {n} хэсэг байх ёстой.")
        out.append(parts[:n - 1] + [" | ".join(parts[n - 1:])])
    return out


def done(msg, endpoint, **kw):
    store.invalidate()
    flash(msg)
    return redirect(url_for(endpoint, **kw))


# ---------------------------------------------------------------------------
# Хяналтын самбар
# ---------------------------------------------------------------------------

@bp.route("/")
@login_required
def dashboard():
    counts = {t: db.count(t) for t in USER_TABLES}
    n_users = db.count("users")
    content = {"Зээлийн төрөл": db.count("loan_types"), "Жишээ хэрэглэгч": db.count("samples"),
               "Залилангийн дүрэм": db.count("scam_rules"), "Зөвлөмжийн дүрэм": db.count("rec_rules"),
               "Өдрийн зөвлөгөө": db.count("advice_tips"), "Гарын авлага": db.count("advice_guides"),
               "Мэдээ": db.count("advice_news")}
    types = db.query("SELECT type, COUNT(*) AS n, SUM(bal) AS bal FROM loans GROUP BY type ORDER BY n DESC")
    sources = db.query("SELECT source, COUNT(*) AS n FROM profiles GROUP BY source ORDER BY n DESC")
    requests_ = db.recent("advisor_requests", 8)
    return render_template("admin/dashboard.html", counts=counts, content=content, types=types, sources=sources,
                           requests=requests_, n_users=n_users, tables=USER_TABLES,
                           backend="Supabase (Postgres)" if db.IS_PG else "SQLite (локал)")


# ---------------------------------------------------------------------------
# Зээлийн төрөл
# ---------------------------------------------------------------------------

@bp.route("/loan-types", methods=["GET", "POST"])
@login_required
def loan_types():
    items = store.loan_types()
    if request.method == "POST":
        for i, key in enumerate(items):
            r48 = request.form.get(f"{key}_r48")
            if r48 not in ("yes", "no", "ask"):
                abort(400)
            store.save_loan_type(key, {"title": request.form.get(f"{key}_title", "").strip() or items[key]["title"],
                                       "short": request.form.get(f"{key}_short", "").strip(), "r48": r48,
                                       "default_rate": to_float(f"{key}_rate", items[key]["default_rate"]),
                                       "bureau": 1 if request.form.get(f"{key}_bureau") else 0}, i)
        return done("Зээлийн төрлүүд хадгалагдлаа.", "admin.loan_types")
    used = {r["type"]: r["n"] for r in db.query("SELECT type, COUNT(*) AS n FROM loans GROUP BY type")}
    return render_template("admin/loan_types.html", items=items, used=used)


# ---------------------------------------------------------------------------
# Жишээ хэрэглэгч
# ---------------------------------------------------------------------------

@bp.route("/samples")
@login_required
def samples():
    return render_template("admin/samples.html", items=store.samples())


@bp.route("/samples/new", methods=["GET", "POST"])
@bp.route("/samples/<key>", methods=["GET", "POST"])
@login_required
def sample_edit(key=None):
    items = store.samples()
    s = items.get(key) if key else None
    if key and not s:
        abort(404)
    if request.method == "POST":
        new_key = key or request.form.get("key", "").strip()
        try:
            if not KEY_RE.match(new_key):
                raise ValueError("ID зөвхөн жижиг латин үсэг, тоо, _ (2-40 тэмдэгт) байна.")
            if not key and new_key in items:
                raise ValueError("Ийм ID-тай жишээ аль хэдийн байна.")
            name = request.form.get("name", "").strip()
            if not name:
                raise ValueError("Нэр заавал байна.")
            types = store.loan_types()
            loans = []
            for i, parts in enumerate(parse_pairs("loans", 11, "Зээл"), 1):
                if parts[1] not in types:
                    raise ValueError(f"Зээл {i}: төрөл '{parts[1]}' буруу ({', '.join(types)}).")
                try:
                    loans.append([parts[0], parts[1], float(parts[2]), float(parts[3])] + [int(float(x)) for x in parts[4:10]] + [float(parts[10])])
                except ValueError:
                    raise ValueError(f"Зээл {i}: тоон утга буруу.")
            try:
                expenses = [float(x) for x in request.form.get("expenses", "").replace(",", " ").split()]
            except ValueError:
                raise ValueError("Зарлага: зөвхөн тоонуудыг зайгаар тусгаарлаж бичнэ.")
        except ValueError as e:
            flash(str(e))
            return render_template("admin/sample_form.html", s=dict(request.form, loans_raw=request.form.get("loans"),
                                   expenses_raw=request.form.get("expenses")), key=key,
                                   template=store.setting("expense_template"))
        store.save_sample(new_key, {"name": name, "description": request.form.get("description", "").strip(),
                                    "income": to_float("income"), "payday": to_int("payday", 25),
                                    "savings": to_float("savings"), "income_drop": 1 if request.form.get("income_drop") else 0,
                                    "loans": loans, "expenses": expenses,
                                    "active": 1 if request.form.get("active") else 0}, sort=to_int("sort"))
        return done("Жишээ хэрэглэгч хадгалагдлаа.", "admin.samples")
    return render_template("admin/sample_form.html", s=s, key=key, template=store.setting("expense_template"))


@bp.post("/samples/<key>/delete")
@login_required
def sample_delete(key):
    db.delete("samples", key, "key")
    return done("Жишээ устгагдлаа.", "admin.samples")


# ---------------------------------------------------------------------------
# Залилангийн дүрэм
# ---------------------------------------------------------------------------

ZL_KINDS = ("phone", "account", "link", "qr", "message")
ZL_ILLUS = ("shield", "magnifier", "bank", "otp", "link", "lock")


def zl_examples_text(rows):
    return "\n".join(f"{n} | {k} | {v} | {'' if d is None else d}" for n, k, v, d in rows)


def zl_examples_parse(text):
    """'нэр | төрөл | утга | зохиомол гомдлын тоо (хоосон бол бодит)' мөрүүд."""
    out = []
    for i, l in enumerate([x for x in text.splitlines() if x.strip()], 1):
        p = [x.strip() for x in l.split("|")]
        if len(p) < 4 or p[1] not in ZL_KINDS or not p[2] or (p[-1] and not p[-1].isdigit()):
            raise ValueError(f"Жишээ: {i}-р мөр «нэр | {'/'.join(ZL_KINDS)} | утга | тоо эсвэл хоосон» хэлбэртэй байх ёстой.")
        out.append([p[0], p[1], " | ".join(p[2:-1]), int(p[-1]) if p[-1] else None])
    return out


def zl_tips_text(tips):
    out = []
    for t in tips:
        body = "\n".join(f"- {x}" for x in t["items"]) if t.get("items") else t.get("text", "")
        out.append(f"{t['title']} | {t.get('illus', 'shield')}\n{body}")
    return "\n\n".join(out)


def zl_tips_parse(text):
    """Карт бүр хоосон мөрөөр тусгаарлагдана: 1-р мөр 'гарчиг | дүрс', дараа нь текст эсвэл '- ' жагсаалт."""
    out = []
    for i, chunk in enumerate(re.split(r"\n\s*\n", text.replace("\r\n", "\n").strip()), 1):
        ls = [x.strip() for x in chunk.splitlines() if x.strip()]
        if len(ls) < 2:
            raise ValueError(f"Зөвлөгөөний {i}-р карт: гарчиг ба текст хэрэгтэй.")
        title, _, illus = ls[0].partition("|")
        t = {"title": title.strip(), "illus": illus.strip() if illus.strip() in ZL_ILLUS else "shield"}
        if all(x.startswith("- ") for x in ls[1:]):
            t["items"] = [x[2:].strip() for x in ls[1:]]
        else:
            t["text"] = " ".join(ls[1:])
        out.append(t)
    return out


@bp.route("/scam", methods=["GET", "POST"])
@login_required
def scam():
    if request.method == "POST":
        pattern = request.form.get("pattern", "").strip()
        try:
            re.compile(pattern)
            if not pattern:
                raise re.error("хоосон")
        except re.error as e:
            flash(f"Regex буруу байна: {e}")
            return redirect(url_for("admin.scam"))
        typ = request.form.get("typ", "")
        fields = {"pattern": pattern, "weight": to_int("weight", 1), "message": request.form.get("message", "").strip(),
                  "sort": to_int("sort"), "active": 1 if request.form.get("active") else 0,
                  "typ": typ if typ in content.SCAM_TYPES else None}
        rid = to_int("id")
        if rid:
            db.update("scam_rules", rid, **fields)
        else:
            db.insert("scam_rules", **fields)
        return done("Дүрэм хадгалагдлаа.", "admin.scam")
    return render_template("admin/scam.html", rows=db.query("SELECT * FROM scam_rules ORDER BY sort, id"),
                           types=content.SCAM_TYPES, illus=ZL_ILLUS,
                           examples=zl_examples_text(store.setting("zl_examples") or []),
                           tips=zl_tips_text(store.setting("zl_tips") or []))


@bp.post("/scam/<int:rid>/delete")
@login_required
def scam_delete(rid):
    db.delete("scam_rules", rid)
    return done("Дүрэм устгагдлаа.", "admin.scam")


@bp.post("/scam/texts")
@login_required
def scam_texts():
    try:
        ex, tips = zl_examples_parse(request.form.get("examples", "")), zl_tips_parse(request.form.get("tips", ""))
    except ValueError as e:
        flash(str(e))
        return redirect(url_for("admin.scam"))
    store.save_setting("zl_examples", ex)
    store.save_setting("zl_tips", tips)
    return done("Хадгалагдлаа.", "admin.scam")


# ---------------------------------------------------------------------------
# Зөвлөгөө: өдрийн зөвлөгөө, ангилал, мэдээ, гарын авлага
# ---------------------------------------------------------------------------

COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")


@bp.route("/advice", methods=["GET", "POST"])
@login_required
def advice_admin():
    if request.method == "POST":
        what = request.form.get("what")
        if what == "tips":
            db.query("DELETE FROM advice_tips")
            for i, t in enumerate(lines("tips")):
                db.insert("advice_tips", text=t, sort=i, active=1)
            return done("Өдрийн зөвлөгөө хадгалагдлаа.", "admin.advice_admin")
        if what == "cat":
            key = request.form.get("key", "").strip()
            if not KEY_RE.match(key) or not request.form.get("name", "").strip():
                flash("Ангиллын түлхүүр (a-z, 0-9, _) ба нэр хэрэгтэй.")
                return redirect(url_for("admin.advice_admin"))
            bg, fg = request.form.get("tile_bg", ""), request.form.get("tile_fg", "")
            store.save_advice_cat(key, {"name": request.form["name"].strip(), "subtitle": request.form.get("subtitle", "").strip(),
                                        "tile_bg": bg if COLOR_RE.match(bg) else None,
                                        "tile_fg": fg if COLOR_RE.match(fg) else None}, to_int("sort"))
            return done("Ангилал хадгалагдлаа.", "admin.advice_admin")
        if what == "news":
            fields = {"label": request.form.get("label", "").strip(), "title": request.form.get("title", "").strip(),
                      "summary": request.form.get("summary", "").strip(), "url": advice.safe_url(request.form.get("url", "")),
                      "source": request.form.get("source", "").strip(), "sort": to_int("sort"),
                      "active": 1 if request.form.get("active") else 0}
            if not fields["title"]:
                flash("Мэдээний гарчиг хэрэгтэй.")
                return redirect(url_for("admin.advice_admin"))
            nid = to_int("id")
            if nid:
                db.update("advice_news", nid, **fields)
            else:
                db.insert("advice_news", **fields)
            return done("Мэдээ хадгалагдлаа.", "admin.advice_admin")
        abort(400)
    tips = [r["text"] for r in db.query("SELECT text FROM advice_tips ORDER BY sort, id")]
    return render_template("admin/advice.html", tips=tips, cats=store.advice_cats(),
                           guides=store.advice_guides(active_only=False),
                           news=db.query("SELECT * FROM advice_news ORDER BY sort, id"))


@bp.post("/advice/cat/<key>/delete")
@login_required
def advice_cat_delete(key):
    if db.count("advice_guides", "WHERE cat = ?", (key,)):
        flash("Энэ ангилалд гарын авлага байна. Эхлээд тэдгээрийг өөр ангилал руу шилжүүлнэ үү.")
        return redirect(url_for("admin.advice_admin"))
    db.delete("advice_cats", key, "key")
    return done("Ангилал устгагдлаа.", "admin.advice_admin")


@bp.post("/advice/news/<int:nid>/delete")
@login_required
def advice_news_delete(nid):
    db.delete("advice_news", nid)
    return done("Мэдээ устгагдлаа.", "admin.advice_admin")


@bp.route("/advice/guide/new", methods=["GET", "POST"], defaults={"key": None})
@bp.route("/advice/guide/<key>", methods=["GET", "POST"])
@login_required
def advice_guide_edit(key):
    guides = store.advice_guides(active_only=False)
    g = guides.get(key) if key else None
    if key and not g:
        abort(404)
    cats = store.advice_cats()
    if request.method == "POST":
        new_key = key or request.form.get("key", "").strip()
        err = None
        if not KEY_RE.match(new_key or ""):
            err = "Түлхүүр 2–40 тэмдэгт (a-z, 0-9, _) байна."
        elif not key and new_key in guides:
            err = "Ийм түлхүүртэй гарын авлага бий."
        elif request.form.get("cat") not in cats:
            err = "Ангиллаа сонгоно уу."
        elif not request.form.get("title", "").strip():
            err = "Гарчиг хэрэгтэй."
        blocks = advice.from_text(request.form.get("body", ""))
        if not err and not blocks:
            err = "Агуулга хоосон байна."
        if err:
            flash(err)
            return render_template("admin/advice_guide.html", g=None if not key else g, key=key, cats=cats,
                                   form=request.form)
        store.save_advice_guide(new_key, {
            "cat": request.form["cat"], "title": request.form["title"].strip(),
            "subtitle": request.form.get("subtitle", "").strip(), "read_minutes": max(1, to_int("read_minutes", 3)),
            "blocks": blocks, "links": advice.links_from_text(request.form.get("links", "")),
            "active": 1 if request.form.get("active") else 0},
            to_int("sort", len(guides)))
        return done("Гарын авлага хадгалагдлаа.", "admin.advice_guide_edit", key=new_key)
    form = {"key": key or "", "cat": g["cat"] if g else next(iter(cats), ""), "title": g["title"] if g else "",
            "subtitle": g["subtitle"] if g else "", "read_minutes": g["minutes"] if g else 3,
            "sort": g["sort"] if g else len(guides), "active": g["active"] if g else True,
            "body": advice.to_text(g["blocks"]) if g else "", "links": advice.links_to_text(g["links"]) if g else ""}
    return render_template("admin/advice_guide.html", g=g, key=key, cats=cats, form=form)


@bp.post("/advice/guide/<key>/delete")
@login_required
def advice_guide_delete(key):
    db.delete("advice_guides", key, "key")
    return done("Гарын авлага устгагдлаа.", "admin.advice_admin")


# ---------------------------------------------------------------------------
# Төрөл ба зөвлөмжийн дүрэм
# ---------------------------------------------------------------------------

@bp.route("/rules", methods=["GET", "POST"])
@login_required
def rules():
    segs, recs = store.segments(), store.rec_rules()
    if request.method == "POST":
        for i, k in enumerate(segs):
            store.save_segment(k, {"name": request.form.get(f"seg_{k}_name", "").strip() or segs[k]["name"],
                                   "description": request.form.get(f"seg_{k}_desc", "").strip()}, i)
        for k, r in recs.items():
            store.save_rec_rule(k, {"cat": request.form.get(f"rec_{k}_cat", "").strip() or r["cat"],
                                    "pri": to_int(f"rec_{k}_pri", r["pri"]), "cond": r["cond"],
                                    "steps": lines(f"rec_{k}_steps"), "go": request.form.get(f"rec_{k}_go", r["go"]),
                                    "active": 1 if request.form.get(f"rec_{k}_active") else 0})
        return done("Дүрэм хадгалагдлаа.", "admin.rules")
    return render_template("admin/rules.html", segs=segs, recs=recs)


# ---------------------------------------------------------------------------
# Тохиргоо
# ---------------------------------------------------------------------------

LIMIT_LABELS = {
    "dti_bank": "Банкны өр/орлогын хязгаар (0.45 = 45%)", "dti_nbfi": "ББСБ-ын өр/орлогын хязгаар",
    "restr_months": "Бүтцийн өөрчлөлтийн хугацаа (сар)", "restr_min_bal": "«Тодруулах» зээлд сунгалт санал болгох доод үлдэгдэл (₮)",
    "high_rate": "«Өндөр хүү» тэмдэг (сарын %)", "new_debt_rate": "Дутагдлыг нөхөх шинэ зээлийн сарын хүү (%)",
    "sim_months": "Симуляцийн хугацаа (сар)",
    "income_months": "НДШ-ийн лавлагаа: дундаж цалин тооцох сүүлийн сар", "ndsh_employee_rate": "Ажилтны НДШ (%)",
    "pit_rate": "ХХОАТ (%)",
}


@bp.route("/settings", methods=["GET", "POST"])
@login_required
def settings():
    s = store.settings()
    if request.method == "POST":
        try:
            hotlines = parse_pairs("hotlines", 2, "Утас")
            template = parse_pairs("expense_template", 2, "Зарлагын жагсаалт")
            classes = set(store.DEFAULT_SETTINGS["expense_classes"])
            bad = [c for _, c in template if c not in classes]
            if bad:
                raise ValueError(f"Зарлагын ангилал буруу: {bad} (зөвхөн {', '.join(classes)})")
            demo_facts = parse_pairs("demo_facts", 2, "Демогийн тоон баримт")
            levels = []
            for i, (k, t, c, m) in enumerate(parse_pairs("weight_levels", 4, "Зээлийн жингийн түвшин"), 1):
                if not re.match(r"^#[0-9a-fA-F]{6}$", c):
                    raise ValueError(f"Зээлийн жин {i}-р мөр: өнгө #RRGGBB хэлбэртэй байна.")
                levels.append({"k": k, "t": t, "c": c, "m": m})
            if len(levels) != 5:
                raise ValueError("Зээлийн жин яг 5 түвшинтэй байна (бага → өндөр).")
            notes = {}
            for k, label in store.seed.NOTES.items():
                ls = lines(f"note_{k}")
                notes[k] = ls if ls else [label[0]]
        except ValueError as e:
            flash(str(e))
            return redirect(url_for("admin.settings"))
        store.save_setting("limits", {k: to_float(f"lim_{k}", v) for k, v in store.seed.LIMITS.items()})
        store.save_setting("consent", {k: request.form.get(f"consent_{k}", "").strip() for k in store.seed.CONSENT})
        store.save_setting("hotlines", hotlines)
        store.save_setting("expense_template", template)
        store.save_setting("chat_questions", lines("chat_questions"))
        store.save_setting("weight_levels", levels)
        store.save_setting("app_lenders", lines("app_lenders"))
        store.save_setting("ndsh_salary_codes", lines("ndsh_salary_codes") or store.seed.NDSH_SALARY_CODES)
        store.save_setting("demo", {"tag": request.form.get("demo_tag", "").strip(),
                                    "title": request.form.get("demo_title", "").strip(),
                                    "lead": request.form.get("demo_lead", "").strip(),
                                    "facts": demo_facts, "steps": lines("demo_steps"),
                                    "footnote": request.form.get("demo_footnote", "").strip()})
        store.save_setting("notes", notes)
        store.save_setting("show_notes", bool(request.form.get("show_notes")))
        return done("Тохиргоо хадгалагдлаа.", "admin.settings")
    return render_template("admin/settings.html", s=s, limits={**store.seed.LIMITS, **(s.get("limits") or {})},
                           limit_labels=LIMIT_LABELS, note_keys=store.seed.NOTES,
                           weight_levels=store.C.WEIGHT_LEVELS, notes=store.C.NOTES)


# ---------------------------------------------------------------------------
# Хэрэглэгчийн бүртгэл (нэвтрэх нэр + нууц үгийн hash; хувийн мэдээлэлгүй)
# ---------------------------------------------------------------------------

@bp.route("/users")
@login_required
def users():
    q = request.args.get("q", "").strip()
    rows = db.query(
        "SELECT u.id, u.uid, u.username, u.created_at, u.last_login, u.active, u.failed, u.locked_until, "
        "p.income, p.consent, p.report_loaded, p.source, "
        "(SELECT COUNT(*) FROM loans l WHERE l.uid = u.uid) AS loans, "
        "(SELECT COUNT(*) FROM advisor_requests a WHERE a.uid = u.uid) AS advisor "
        "FROM users u LEFT JOIN profiles p ON p.uid = u.uid "
        + ("WHERE u.username_key LIKE ? " if q else "") + "ORDER BY u.id DESC LIMIT 500",
        (f"%{q.casefold()}%",) if q else ())
    for r in rows:
        r["consent"] = db.loads(r["consent"], {})
    return render_template("admin/users.html", rows=rows, q=q, total=db.count("users"))


@bp.post("/users/<int:user_id>/<action>")
@login_required
def user_action(user_id, action):
    u = db.get("users", user_id) or abort(404)
    if action == "reset_password":
        import auth
        temp = secrets.token_urlsafe(9)
        auth.set_password(user_id, temp)
        flash(f"«{u['username']}»-ийн түр нууц үг: {temp} — хэрэглэгчид өгөөд, нэвтэрсний дараа «Би» → «Нууц үг солих»-оор солиулна уу. "
              "Энэ нууц үг дахин харагдахгүй.")
    elif action == "toggle":
        db.update("users", user_id, active=0 if u["active"] else 1, failed=0, locked_until=None)
        flash(f"«{u['username']}» {'түр хаагдлаа' if u['active'] else 'идэвхжлээ'}.")
    elif action == "unlock":
        db.update("users", user_id, failed=0, locked_until=None)
        flash(f"«{u['username']}»-ийн түгжээ арилсан.")
    elif action == "delete":
        import auth
        auth.delete_user_data(u["uid"], account=True)
        flash(f"«{u['username']}» болон түүний бүх мэдээлэл устгагдлаа.")
    else:
        abort(404)
    return redirect(url_for("admin.users", q=request.args.get("q") or None))


# ---------------------------------------------------------------------------
# Хэрэглэгчийн өгөгдөл
# ---------------------------------------------------------------------------

@bp.route("/data/<table>")
@login_required
def data(table):
    if table not in USER_TABLES:
        abort(404)
    key = db.KEYS[table]
    rows = db.query(f"SELECT * FROM {table} ORDER BY {'updated_at' if table == 'profiles' else 'id'} DESC LIMIT 200")
    cols = list(rows[0].keys()) if rows else []
    return render_template("admin/data.html", table=table, title=USER_TABLES[table], rows=rows, key=key,
                           cols=cols, tables=USER_TABLES, total=db.count(table))


@bp.post("/data/<table>/<row_id>/delete")
@login_required
def data_delete(table, row_id):
    if table not in USER_TABLES:
        abort(404)
    key = db.KEYS[table]
    db.delete(table, int(row_id) if key == "id" else row_id, key)
    flash("Мөр устгагдлаа.")
    return redirect(url_for("admin.data", table=table))
