"""Тэнцвэр — өрийн дарамтаас гарах хувийн төлөвлөгөө (Flask)."""
import base64
import hmac
import os
import secrets
from datetime import datetime, timedelta

from dotenv import load_dotenv

load_dotenv(os.path.join(os.path.dirname(__file__), ".env"))

from flask import (Flask, abort, flash, jsonify, redirect, render_template, request, session,
                   url_for)

import advice
import ai
import cib_pdf
import ndsh_pdf
import db
import finance
import privacy
import store
import auth
from admin import bp as admin_bp
from finance import Fin, clamp
from store import C
from zalilan import bp as zalilan_bp

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY") or secrets.token_hex(32)
if not os.environ.get("SECRET_KEY"):
    app.logger.warning("SECRET_KEY тохируулаагүй: санамсаргүй түлхүүр ашиглаж байна, "
                       "дахин асаахад session (хэрэглэгчийн uid, админ нэвтрэлт) алга болно.")
app.permanent_session_lifetime = timedelta(days=180)
app.config.update(SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Lax",
                  SESSION_COOKIE_SECURE=bool(os.environ.get("RENDER")),  # Render дээр зөвхөн HTTPS
                  MAX_CONTENT_LENGTH=15 * 1024 * 1024)  # ЗМС-ийн PDF
app.teardown_appcontext(db.close)
app.register_blueprint(admin_bp)
app.register_blueprint(auth.bp)
app.register_blueprint(zalilan_bp)  # «Залилан шалгах» (/zalilan/): тохиргоо доор, «Залилангаас хамгаалах» хэсэгт

for _name, _fn in {"fmt": finance.fmt, "fmtk": finance.fmt_k, "fmts": finance.fmt_s,
                   "pct": finance.pct, "when": finance.when, "jround": finance.jround,
                   "rich": advice.rich, "safe_url": advice.safe_url}.items():
    app.add_template_filter(_fn, _name)

db.init()
store.seed_if_empty()

NOTE_KEY = {"index": "home", "consent_page": "consent", "source": "source",
            "profile": "profile", "loans": "loans", "loan_edit": "loans", "plan": "plan", "budget": "budget",
            "shield": "shield", "zalilan.shield": "shield", "chat": "chat", "model": "model", "rules": "rules",
            "weight": "weight", "weight_ml": "wml", "advice_home": "advice"}


# ---------------------------------------------------------------------------
# Session, CSRF
# ---------------------------------------------------------------------------

def uid() -> str:
    """Хэрэглэгчийн ID. Нэвтэрсэн бол бүртгэлийн uid (auth.login_session тавина),
    нэвтрээгүй бол эхлэлийн дэлгэцэд зориулсан түр ID (өгөгдөл хадгалахгүй)."""
    if "uid" not in session:
        session["uid"] = secrets.token_urlsafe(16)
        session.permanent = True
    return session["uid"]


@app.before_request
def csrf_protect():
    session.setdefault("csrf", secrets.token_hex(16))
    if request.method == "POST":
        token = request.form.get("csrf") or request.headers.get("X-CSRF", "")
        if not hmac.compare_digest(token, session["csrf"]):
            abort(400, "CSRF token буруу байна. Хуудсаа дахин ачаална уу.")


# Нэвтрэлтгүйгээр нээгдэх хуудсууд (админ өөрийн нэвтрэлттэй)
PUBLIC_ENDPOINTS = {"index", "static", "demo", "auth.login", "auth.register", "auth.logout"}


@app.before_request
def require_login():
    if request.blueprint == "admin" or request.endpoint in PUBLIC_ENDPOINTS or request.endpoint is None:
        return None
    if session.get("user"):
        u = auth.user_by_uid(session.get("uid", ""))
        if u and u["active"]:
            return None
        for k in ("uid", "user", "name"):
            session.pop(k, None)
        flash("Таны бүртгэл хаагдсан эсвэл устгагдсан байна.")
    if request.path.startswith("/api/"):
        return jsonify(ok=False, text="Нэвтэрнэ үү.", rule=True), 401
    return redirect(url_for("auth.login", next=request.full_path.rstrip("?")))


@app.context_processor
def inject_globals():
    ctx = {"C": C, "csrf_token": lambda: session.get("csrf", "")}
    if request.blueprint == "admin":
        return ctx
    u = uid()
    nk = NOTE_KEY.get(request.endpoint or "", "")
    if nk == "home" and not consent().get("data"):
        nk = "welcome"
    note = (C.NOTES or {}).get(nk)
    ctx.update({"NOTE": note,
                "SHOW_NOTES": store.setting("show_notes"), "F": fin(), "BANDS": finance.BANDS, "band_of": finance.band_of, "pd_of": finance.pd_of})
    return ctx


# ---------------------------------------------------------------------------
# Хэрэглэгчийн өгөгдөл ↔ finance.Fin
# ---------------------------------------------------------------------------

DEFAULT_PLAN = {"strategy": "snowball", "cut": 40, "restr": {}}


def profile_row(u=None):
    return db.get("profiles", u or uid(), "uid")


def ensure_profile(u):
    if not profile_row(u):
        db.upsert("profiles", "uid", uid=u, created_at=db.now(), updated_at=db.now(),
                  consent=db.dumps({}), plan=db.dumps(DEFAULT_PLAN))
    return profile_row(u)


def _loan(r):
    return {"id": r["id"], "lender": r["lender"], "type": r["type"], "bal": r["bal"] or 0, "rate": r["rate"] or 0,
            "months": r["months"] or 0, "pay": r["pay"] or 0, "due": r["due"] or 1, "od": r["od"] or 0,
            "opened": r["opened"], "worst12": r["worst12"] or 0, "limit": r["card_limit"] or 0,
            "restr": bool(r["restr"]), "cob": bool(r.get("cob"))}


def fin(u=None) -> Fin:
    u = u or uid()
    p = profile_row(u) or {}
    # Нэрийг өгөгдлийн санд ХАДГАЛАХГҮЙ — зөвхөн хэрэглэгчийн хөтчийн session cookie-д (мэндчилгээ, хүсэлтийн загварт).
    prof = {"name": session.get("name", ""), "income": (p.get("income") or 0) + (p.get("income_other") or 0),
            "salary": p.get("income") or 0, "closed5": p.get("closed5"), "other": p.get("income_other") or 0, "payday": p.get("payday") or 25,
            "savings": p.get("savings") or 0, "drop": bool(p.get("income_drop")),
            "plan": {**DEFAULT_PLAN, **db.loads(p.get("plan"), {})}, "consent": db.loads(p.get("consent"), {})}
    loans = [_loan(r) for r in db.mine("loans", u)]
    exp = [{"id": r["id"], "k": r["name"], "a": r["amount"] or 0, "c": r["cls"]} for r in db.mine("expenses", u, order="sort")]
    return Fin(prof, loans, exp)


def consent():
    return db.loads((profile_row() or {}).get("consent"), {})


def save_plan(u, plan):
    db.update("profiles", u, "uid", plan=db.dumps(plan), updated_at=db.now())


def blank_expenses(u, amounts=None):
    db.delete_mine("expenses", u)
    for i, (name, cls) in enumerate(store.setting("expense_template")):
        a = amounts[i] if amounts and i < len(amounts) else 0
        db.insert("expenses", uid=u, name=name, amount=a, cls=cls, sort=i)


def add_loan(u, lender, type_, bal, rate, months, due, od=0, pay=0, opened=24, worst12=0, limit=0, restr=0, cob=False):
    pay = pay or finance.default_pay(type_, bal, rate, months)
    return db.insert("loans", uid=u, lender=lender, type=type_, bal=bal, rate=rate, months=months, pay=pay,
                     due=due, od=od, opened=opened, worst12=worst12, card_limit=limit, restr=int(bool(restr)), cob=int(bool(cob)))


def default_restr(u):
    T = C.LOAN_TYPES
    return {str(l["id"]): True for l in db.mine("loans", u) if T.get(l["type"], {}).get("r48") == "yes"}


def num(name, default=0.0, lo=None, hi=None):
    try:
        v = float(request.form.get(name, "") or default)
    except ValueError:
        v = default
    if lo is not None:
        v = max(lo, v)
    if hi is not None:
        v = min(hi, v)
    return v


def greeting():
    h = datetime.now().hour
    return "Өглөөний мэнд" if h < 11 else "Өдрийн мэнд" if h < 18 else "Оройн мэнд"


def onboard_status(u=None):
    """«Мэдээлэл оруулах» алхмын шаардлага.

    - Орлого: үргэлж заавал (гараар).
    - ЗМС-ийн лавлагаа ашиглахыг зөвшөөрсөн бол: лавлагаа (PDF/зураг) заавал; гараар зээл нэмэх нь нэмэлт.
    - Зөвшөөрөөгүй бол: гараар дор хаяж 1 зээл заавал; лавлагааны хэсэг идэвхгүй.
    """
    u = u or uid()
    p, c = profile_row(u) or {}, consent()
    cib = bool(c.get("cib"))
    income_ok = (p.get("income") or 0) + (p.get("income_other") or 0) > 0
    report_ok = bool(p.get("report_loaded"))
    loans_ok = bool(db.mine("loans", u, 1))
    errors = []
    if cib and not report_ok:
        errors.append(("report", "ЗМС-ийн лавлагаагаа (PDF эсвэл зураг) оруулна уу. Та лавлагаа ашиглахыг зөвшөөрсөн тул энэ алхам заавал."))
    if not cib and not loans_ok:
        errors.append(("manual", "Зээлээ гараар оруулна уу (дор хаяж 1 зээл). Лавлагаа ашиглахыг зөвшөөрөөгүй тул энэ алхам заавал."))
    if not income_ok:
        errors.append(("income", "Сарын орлогоо оруулна уу (цалин эсвэл бусад орлого)."))
    return {"cib": cib, "ndsh": bool(c.get("ndsh")), "ai": bool(c.get("ai")), "income_ok": income_ok, "report_ok": report_ok,
            "loans_ok": loans_ok, "errors": errors, "done": not errors}


def need_ready(fn):
    """«Мэдээлэл оруулах» алхам дуусаагүй бол түүн рүү чиглүүлнэ."""
    import functools

    @functools.wraps(fn)
    def wrapper(*a, **kw):
        if not consent().get("data"):
            return redirect(url_for("index"))
        if not onboard_status()["done"] or not fin().ready:
            flash("Эхлээд мэдээллээ бүрэн оруулна уу.")
            return redirect(url_for("source"))
        return fn(*a, **kw)
    return wrapper


# ---------------------------------------------------------------------------
# Нэвтрэх: нүүр → зөвшөөрөл → эх сурвалж
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    if not session.get("user"):
        return render_template("welcome.html")
    if not consent().get("data"):
        return redirect(url_for("consent_page"))
    if not onboard_status()["done"]:
        return redirect(url_for("source"))
    F = fin()
    return render_template("home.html", greeting=greeting(), anim=F.ready and weight_anim())


@app.route("/consent", methods=["GET", "POST"])
def consent_page():
    u = uid()
    if request.method == "POST":
        # Санхүүгийн шинжилгээ = апп-ын үндсэн үйлчилгээ → тусдаа чагтгүй (хэрэглэгчийн шийдвэр 2026-12-12)
        c = {"data": True, **{k: bool(request.form.get(k)) for k in ("ai", "cib", "ndsh")}}
        ensure_profile(u)
        db.update("profiles", u, "uid", consent=db.dumps(c), updated_at=db.now())
        if not db.mine("expenses", u):
            blank_expenses(u)
        return redirect(url_for("source"))
    return render_template("consent.html", c=consent())


@app.route("/source")
def source():
    if not consent().get("data"):
        return redirect(url_for("consent_page"))
    u = uid()
    ensure_profile(u)
    st = onboard_status(u)
    show_err = request.args.get("check") == "1"
    return render_template("source.html", c=consent(), samples=C.SAMPLES, st=st,
                           err={k: m for k, m in st["errors"]} if show_err else {})


@app.post("/source/income")
def source_income():
    """Орлогыг гараар оруулах / засах (НДШ-ийн лавлагаанаас тооцсоныг ч засна)."""
    u = uid()
    ensure_profile(u)
    # НДШ-ийн зөвшөөрөлтэй бол цалинг зөвхөн лавлагаанаас авна (ЗМС-тэй адил); энд зөвхөн бусад орлого нэмнэ
    p = profile_row(u) or {}
    salary = (p.get("income") or 0) if consent().get("ndsh") else num("income", 0, 0)
    other = num("income_other", 0, 0)
    if salary + other <= 0:
        flash("Сарын орлогоо 0-ээс их дүнгээр оруулна уу.")
        return redirect(url_for("source") + "#income")
    db.update("profiles", u, "uid", income=salary, income_other=other, payday=int(num("payday", 25, 1, 31)), savings=num("savings", 0, 0),
              income_drop=1 if request.form.get("drop") else 0, updated_at=db.now())
    if not db.mine("expenses", u):
        blank_expenses(u)
    flash("Орлого хадгалагдлаа.")
    return redirect(url_for("source") + "#income")


@app.post("/source/income/upload")
def source_income_upload():
    """НДШ-ийн лавлагааны PDF-ээс сарын цалинг AI-гүйгээр тооцно. ЗӨВХӨН орлогын дүнг хадгална —
    овог, нэр, РД, ажил олгогчийн мэдээлэл, файл, текстийг хадгалахгүй."""
    u, c = uid(), consent()
    ensure_profile(u)
    back = redirect(url_for("source") + "#income")
    if not c.get("ndsh"):
        flash("Нийгмийн даатгалын лавлагаа ашиглах зөвшөөрөл өгөөгүй байна. Орлогоо гараар оруулна уу.")
        return back
    f = request.files.get("ndsh")
    if not f or not f.filename:
        flash("Нийгмийн даатгалын шимтгэл төлөлтийн лавлагааны PDF-ээ сонгоно уу.")
        return back
    if not (f.mimetype == "application/pdf" or f.filename.lower().endswith(".pdf")):
        flash("Зөвхөн e-Mongolia-аас татсан PDF оруулна уу. Зураг бол орлогоо гараар оруулна уу.")
        return back
    data = f.read()
    try:
        text = pdf_text(data)
        rows = ndsh_pdf.parse(text)
    finally:
        del data
        text = None  # хувийн мэдээлэлтэй текстийг санах ойд үлдээхгүй
    if rows is None:
        flash("Энэ файл Нийгмийн даатгалын «Шимтгэл төлөлтийн лавлагаа» биш байна. e-Mongolia-аас татсан PDF оруулна уу.")
        return back
    L = C.LIMITS
    inc = ndsh_pdf.monthly_income(rows, codes=tuple(store.setting("ndsh_salary_codes") or ["01"]),
                                  months=max(1, int(L.get("income_months", 3))),
                                  employee_rate=float(L.get("ndsh_employee_rate", 11.5)), pit_rate=float(L.get("pit_rate", 10)))
    if not inc or inc["net"] <= 0:
        flash("Лавлагаанаас хөдөлмөрийн гэрээт цалин олдсонгүй. Орлогоо гараар оруулна уу.")
        return back
    # Буурсан бол тэмдэглэнэ; буураагүй бол хэрэглэгчийн өөрөө тэмдэглэснийг (ажлаа алдсан, том зардал) арилгахгүй
    db.update("profiles", u, "uid", income=inc["net"], updated_at=db.now(), **({"income_drop": 1} if inc["drop"] else {}))
    if not db.mine("expenses", u):
        blank_expenses(u)
    flash(f"НДШ-ийн лавлагаанаас сүүлийн {inc['months']} сарын (≤ {inc['latest']}) дундаж цалин {finance.fmt_k(inc['gross'])}, "
          f"гарт ойролцоогоор {finance.fmt_k(inc['net'])} гэж орууллаа. Цалингаас өөр орлого байвал доор нэмнэ үү.")
    if inc["drop"]:
        flash("Сүүлийн сарууд өмнөхөөсөө 20%-иас их буурсан тул «орлого буурсан» тэмдэглэлээ.")
    return back


@app.post("/source/done")
def source_done():
    st = onboard_status()
    if not st["done"]:
        for _, m in st["errors"]:
            flash("⚠️ " + m)
        return redirect(url_for("source", check=1))
    return redirect(url_for("index"))


def load_sample(u, key):
    s = C.SAMPLES.get(key) or next(iter(C.SAMPLES.values()))
    db.delete_mine("loans", u)
    for row in s["loans"]:
        lender, type_, bal, rate, months, due, od, pay, opened, worst12, limit = row
        add_loan(u, lender, type_, bal, rate, months, due, od, pay, opened, worst12, limit)
    blank_expenses(u, s["expenses"])
    session["name"] = s["name"]  # зохиомол жишээ нэр, session-д л
    db.update("profiles", u, "uid", income=s["income"], income_other=0, closed5=None, payday=s["payday"], savings=s["savings"],
              income_drop=int(bool(s["income_drop"])), source=f"sample:{key}", report_loaded=1, updated_at=db.now(),
              plan=db.dumps({"strategy": "snowball", "cut": 40, "restr": default_restr(u)}))


@app.post("/source/sample/<key>")
def source_sample(key):
    if key not in C.SAMPLES:
        abort(404)
    u = uid()
    ensure_profile(u)
    load_sample(u, key)
    return redirect(url_for("index"))


def pdf_text(data: bytes) -> str:
    """PDF-ээс текст гаргах (сервер дээр, файлыг хадгалахгүй)."""
    import io

    from pypdf import PdfReader
    try:
        return "\n".join((pg.extract_text() or "") for pg in PdfReader(io.BytesIO(data)).pages[:20])
    except Exception:  # эвдэрсэн/нууцлагдсан PDF → скан гэж үзээд AI руу файлаар нь
        return ""


@app.post("/source/upload")
def source_upload():
    """ЗМС-ийн лавлагааг (PDF эсвэл зураг) уншиж ЗӨВХӨН зээлийн мэдээллийг хадгална. Файлыг хадгалахгүй."""
    u, c = uid(), consent()
    ensure_profile(u)
    f = request.files.get("report")
    if not c.get("cib"):
        flash("Лавлагаа ашиглах зөвшөөрөл өгөөгүй байна.")
        return redirect(url_for("source"))
    if not f or not f.filename:
        flash("ЗМС-ийн лавлагааны PDF эсвэл зургаа сонгоно уу.")
        return redirect(url_for("source", check=1) + "#report")
    data, fname = f.read(), (f.filename or "").lower()
    back = redirect(url_for("source") + "#report")
    need_ai = ("Энэ файлыг дүрмээр уншиж чадсангүй — AI-аар уншихад AI зөвшөөрөл хэрэгтэй. "
               "e-Mongolia-аас татсан ЗМС-ийн лавлагааны PDF-ийг (зураг, скан биш) оруулбал AI-гүйгээр уншина.")
    try:
        if f.mimetype == "application/pdf" or fname.endswith(".pdf"):
            text = pdf_text(data)
            # Тексттэй PDF: СЕРВЕР ДЭЭР, AI-гүй, тодорхой дүрмээр уншина (cib_pdf). Зээлдэгчийн блокийг огт уншихгүй,
            # мөр бүрээс зөвхөн зээлийн талбар авна. Текстийг хадгалахгүй, гадагш илгээхгүй.
            arr = cib_pdf.parse(text) if len(text.strip()) > 80 else None
            if arr is None and len(text.strip()) > 80 and not cib_pdf.TITLE_RE.search(text):
                flash("Энэ файл ЗМС-ийн «Зээлийн мэдээллийн лавлагаа» биш байна. e-Mongolia-аас татсан ЗМС-ийн лавлагааг оруулна уу.")
                return back
            if arr is None:  # скан PDF эсвэл загвар өөрчлөгдсөн → зөвхөн AI зөвшөөрөлтэй бол AI
                if not c.get("ai"):
                    flash(need_ai)
                    return back
                if len(text.strip()) > 80:
                    arr = ai.read_report(text=privacy.strip_report(text))
                else:
                    arr = ai.read_report(pdf_b64=base64.standard_b64encode(data).decode())
        elif f.mimetype in ("image/jpeg", "image/png", "image/webp", "image/gif"):
            if not c.get("ai"):
                flash(need_ai)
                return back
            arr = ai.read_report(image_b64=base64.standard_b64encode(data).decode(), media_type=f.mimetype)
        else:
            flash("Зөвхөн PDF эсвэл JPG, PNG, WEBP зураг оруулна уу.")
            return back
    except ai.AIUnavailable as e:
        flash(f"Лавлагааг уншиж чадсангүй ({e}). Дахин оролдоно уу эсвэл e-Mongolia-гийн PDF оруулна уу.")
        return back
    finally:
        del data  # файлыг хадгалахгүй
        text = None  # лавлагааны текстийг (хувийн мэдээлэлтэй) санах ойд үлдээхгүй
    T, payday = C.LOAN_TYPES, (profile_row(u) or {}).get("payday") or 25
    loans, sk = finance.report_to_loans(arr)
    # Зөвхөн ЗМС-ийн зээлүүдийг шинэчилнэ — гараар оруулсан ЗМС-д бүртгэлгүй зээл (хувь хүн г.м.) хэвээр үлдэнэ
    for l in db.mine("loans", u):
        if T.get(l["type"], {}).get("bureau", True):
            db.delete("loans", l["id"])
    for x in loans:
        add_loan(u, x["lender"], x["type"], x["bal"], x["rate"], x["months"], payday, x["od"], 0,
                 x["opened"], x["worst12"], x["limit"], cob=x["cob"])
    if not db.mine("expenses", u):
        blank_expenses(u)
    db.update("profiles", u, "uid", source="upload", report_loaded=1, closed5=sk["closed_own"], plan=db.dumps({**DEFAULT_PLAN, "restr": default_restr(u)}))
    msg = f"Лавлагаанаас {len(loans)} идэвхтэй зээл орууллаа"
    if sk["closed"]:
        msg += f", {sk['closed']} хаагдсан зээлийг алгаслаа"
    msg += ". Хүү, төлөх өдөр, сарын төлбөрийг шалгаж засна уу (лавлагаанд ихэвчлэн байдаггүй)."
    flash(msg)
    if sk["co_borrower_active"]:
        tot = sum(x["balance"] for x in sk["co_borrower_active"])
        names = ", ".join(x["lender"] for x in sk["co_borrower_active"])
        flash(f"⚠️ Та {len(sk['co_borrower_active'])} нээлттэй зээлд хамтран зээлдэгчээр орсон байна ({names}; нийт үлдэгдэл "
              f"{finance.fmt_k(tot)}). Эдгээрийг «(хамтран)» тэмдэгтэйгээр жагсаалтад орууллаа. "
              "Хэрэв та энэ зээлийг өөрөө төлдөггүй (үндсэн зээлдэгч төлдөг) бол зээлийн жагсаалтаас ХАСНА уу — "
              "эс бөгөөс таны өр, сарын төлбөр бодитоос их тооцогдоно.")
    if sk["currency"]:
        flash(f"Төгрөгөөс өөр валюттай {sk['currency']} зээлийг оруулаагүй. Хүсвэл гараар нэмнэ үү.")
    return redirect(url_for("source") + "#report")


# ---------------------------------------------------------------------------
# Орлого («Би»)
# ---------------------------------------------------------------------------

@app.route("/profile", methods=["GET", "POST"])
def profile():
    u = uid()
    if not consent().get("data"):
        return redirect(url_for("consent_page"))
    ensure_profile(u)
    if request.method == "POST":
        session["name"] = privacy.scrub(request.form.get("name", "").strip())[:40]  # DB-д биш
        # Ерөнхий мэдээлэл. Орлогыг «Мэдээлэл оруулах» (/source) алхамд PDF/гараар удирдана.
        db.update("profiles", u, "uid",
                  payday=int(num("payday", 25, 1, 31)), savings=num("savings", 0, 0),
                  income_drop=1 if request.form.get("drop") else 0, updated_at=db.now())
        if not db.mine("expenses", u):
            blank_expenses(u)
        flash("Хадгалагдлаа.")
        return redirect(url_for("profile"))
    return render_template("profile.html", c=consent(), account=auth.user_by_uid(u))


@app.post("/reset")
def reset():
    """Хэрэглэгчийн бүх өгөгдлийг устгах (зөвшөөрлөө цуцлах). Бүртгэл (нэвтрэх нэр) үлдэнэ."""
    auth.delete_user_data(uid())
    session.pop("name", None)
    session.pop("w_seen", None)
    if request.form.get("next") == "demo":
        return redirect(url_for("demo"))  # демог дахин эхлүүлэх
    flash("Таны бүх мэдээлэл устгагдлаа. Бүртгэл тань хэвээр.")
    return redirect(url_for("consent_page"))


# ---------------------------------------------------------------------------
# Утасны харагдац: утасны хүрээн дотор апп + танилцуулагчийн тэмдэглэл (хуучин демо шиг)
# ---------------------------------------------------------------------------

@app.route("/demo")
def demo():
    start = request.args.get("path", "/")
    if not start.startswith("/") or start.startswith("//") or start.startswith("/demo"):
        start = "/"
    return render_template("demo.html", D=store.setting("demo"), start=start)


# ---------------------------------------------------------------------------
# Зээл
# ---------------------------------------------------------------------------

@app.route("/loans")
def loans():
    if not consent().get("data"):
        return redirect(url_for("index"))
    return render_template("loans.html")


@app.route("/loans/new", methods=["GET", "POST"])
@app.route("/loans/<int:loan_id>", methods=["GET", "POST"])
def loan_edit(loan_id=None):
    u = uid()
    row = db.get("loans", loan_id) if loan_id else None
    if loan_id and (not row or row["uid"] != u):
        abort(404)
    if request.method == "POST":
        T = C.LOAN_TYPES
        type_ = request.form.get("type") if request.form.get("type") in T else "app"
        bal, rate, months = num("bal", 0, 0), num("rate", 0, 0, 10), int(num("months", 0, 0, 120))
        pay = num("pay", 0, 0) or finance.default_pay(type_, bal, rate, months)
        opened = request.form.get("opened", "").strip()
        fields = {"lender": privacy.scrub(request.form.get("lender", "").strip() or "Зээлдүүлэгч")[:40], "type": type_, "bal": bal,
                  "rate": rate, "months": months, "pay": pay, "due": int(num("due", 1, 1, 31)), "od": int(num("od", 0, 0)),
                  "opened": int(float(opened)) if opened.replace(".", "", 1).isdigit() else 24,
                  "worst12": int(num("worst12", 0, 0)), "card_limit": num("limit", 0, 0),
                  "restr": 1 if request.form.get("restr") else 0}
        if row:
            db.update("loans", loan_id, **fields)
        else:
            new_id = db.insert("loans", uid=u, **fields)
            if T[type_]["r48"] == "yes":
                F = fin(u)
                F.plan["restr"][str(new_id)] = True
                save_plan(u, F.plan)
        return redirect(url_for("source") + "#manual" if request.form.get("next") == "source" else url_for("loans"))
    t0 = request.args.get("type") if request.args.get("type") in C.LOAN_TYPES else "app"
    loan = _loan(row) if row else {"id": 0, "lender": "", "type": t0, "bal": 0, "rate": C.LOAN_TYPES[t0]["default_rate"],
                                   "months": 3 if t0 == "app" else 12, "pay": "", "due": fin().p["payday"], "od": 0,
                                   "opened": None, "worst12": 0, "limit": 0, "restr": False}
    return render_template("loan_form.html", loan=loan, is_new=row is None)


@app.post("/loans/<int:loan_id>/delete")
def loan_delete(loan_id):
    u = uid()
    row = db.get("loans", loan_id)
    if not row or row["uid"] != u:
        abort(404)
    db.delete("loans", loan_id)
    F = fin(u)
    F.plan["restr"].pop(str(loan_id), None)
    save_plan(u, F.plan)
    return redirect(url_for("source") + "#manual" if request.form.get("next") == "source" else url_for("loans"))


# ---------------------------------------------------------------------------
# Төлөвлөгөө, төсөв
# ---------------------------------------------------------------------------

@app.route("/plan", methods=["GET", "POST"])
@need_ready
def plan():
    u, F = uid(), fin()
    if request.method == "POST":
        P = F.plan
        if request.form.get("strategy") in ("snowball", "avalanche"):
            P["strategy"] = request.form["strategy"]
        if "cut" in request.form:
            P["cut"] = num("cut", P["cut"], 0, 70)
        if request.form.get("restr_form"):
            P["restr"] = {str(l["id"]): True for l in F.loans if request.form.get(f"r{l['id']}")}
        save_plan(u, P)
        return redirect(url_for("plan", letter=request.form.get("letter") or None) + "#" + request.form.get("anchor", ""))
    return render_template("plan.html", show_letter=bool(request.args.get("letter")))


@app.route("/budget", methods=["GET", "POST"])
@need_ready
def budget():
    u, F = uid(), fin()
    if request.method == "POST":
        for e in F.exp:
            if f"x{e['id']}" in request.form:
                db.update("expenses", e["id"], amount=num(f"x{e['id']}", 0, 0))
        if "cut" in request.form:
            F.plan["cut"] = num("cut", F.plan["cut"], 0, 70)
            save_plan(u, F.plan)
        return redirect(url_for("budget"))
    return render_template("budget.html")


# ---------------------------------------------------------------------------
# Залилангаас хамгаалах
# ---------------------------------------------------------------------------

@app.route("/shield")
def shield():
    """Хуучин хаяг (зөвлөмжийн «go» холбоос г.м.) → «Залилан шалгах» модуль."""
    return redirect(url_for("zalilan.shield"))


def _scam_explain(kind: str, text: str) -> str:
    """«Залилан шалгах»-ын AI тайлбар: зөвшөөрөлтэй үед л дуудагдана. РД, утас, и-мэйлийг эхлээд нууна."""
    out = ai.scam_explain(privacy.scrub(text))
    db.insert("ai_reports", uid=uid(), kind="scam", content=out)
    return out


app.config.update(
    ZALILAN_USER=lambda: session.get("uid") if session.get("user") else None,
    ZALILAN_LOGIN_URL="/login",
    ZALILAN_RULES=finance.scam_rule_tuples,
    ZALILAN_EXAMPLES=lambda: store.setting("zl_examples"),
    ZALILAN_TIPS=lambda: store.setting("zl_tips"),
    ZALILAN_AI_OK=lambda: consent().get("ai"),
    ZALILAN_EXPLAIN=_scam_explain,
)


# ---------------------------------------------------------------------------
# Зөвлөгөө: өдрийн зөвлөгөө, гарын авлага, мэдээ (контентыг админ удирдана)
# ---------------------------------------------------------------------------

def _advice_counts(guides):
    counts = {}
    for g in guides.values():
        counts[g["cat"]] = counts.get(g["cat"], 0) + 1
    return counts


@app.route("/advice")
def advice_home():
    tips, guides = store.advice_tips(), store.advice_guides()
    now = datetime.now(advice.UB)
    return render_template("advice.html", tip=tips[advice.daily_index(len(tips), now)] if tips else "",
                           today=now, cats=store.advice_cats(), counts=_advice_counts(guides),
                           news=store.advice_news())


@app.route("/advice/c/<key>")
def advice_cat(key):
    cats = store.advice_cats()
    if key not in cats:
        abort(404)
    guides = [g for g in store.advice_guides().values() if g["cat"] == key]
    return render_template("advice_cat.html", key=key, cat=cats[key], guides=guides)


@app.route("/advice/g/<key>")
def advice_guide(key):
    g = store.advice_guides().get(key)
    if not g:
        abort(404)
    cats = store.advice_cats()
    same = [x for x in store.advice_guides().values() if x["cat"] == g["cat"]]
    i = next((n for n, x in enumerate(same) if x["key"] == key), 0)
    return render_template("advice_guide.html", g=g, cat=cats.get(g["cat"], {"name": "", "bg": "#E3F5EB", "fg": "#0E6A40"}),
                           box_titles=advice.BOX_TITLES, nxt=same[i + 1] if i + 1 < len(same) else None)


# ---------------------------------------------------------------------------
# AI туслах
# ---------------------------------------------------------------------------

@app.route("/chat")
@need_ready
def chat():
    return render_template("chat.html", msgs=db.mine("chats", uid(), 200), ai_ok=consent().get("ai"))


@app.post("/api/chat")
def api_chat():
    u = uid()
    q = ((request.get_json(force=True) or {}).get("q") or "").strip()[:1000]
    F = fin(u)
    if not q or not F.ready:
        return jsonify(ok=False, text="Эхлээд орлого, зээлээ оруулна уу.", rule=True)
    history = [{"role": r["role"], "content": r["content"]} for r in db.mine("chats", u, 200)[-6:]]
    q = privacy.scrub(q)  # РД, утас, и-мэйлийг хадгалах, AI руу илгээхээс өмнө нууна
    db.insert("chats", uid=u, role="user", content=q)
    rule, note = False, ""
    if consent().get("ai"):
        try:
            text = ai.chat(F, history, q)
        except ai.AIUnavailable as e:
            text, rule, note = F.rule_answer(q), True, str(e)
    else:
        text, rule = F.rule_answer(q), True
    db.insert("chats", uid=u, role="assistant", content=text, rule=int(rule))
    return jsonify(ok=True, text=text, rule=rule, note=note)


@app.post("/chat/clear")
def chat_clear():
    db.delete_mine("chats", uid())
    return redirect(url_for("chat"))


@app.post("/consent/ai")
def consent_ai_on():
    u = uid()
    c = consent()
    c["ai"] = True
    db.update("profiles", u, "uid", consent=db.dumps(c), updated_at=db.now())
    nxt = request.form.get("next") or ""
    return redirect(nxt if nxt.startswith("/") and not nxt.startswith("//") else url_for("chat"))


@app.post("/advisor")
def advisor():
    u, F = uid(), fin()
    db.insert("advisor_requests", uid=u, segment=F.segment()["n"] if F.ready else "",
              note=privacy.scrub(request.form.get("note", "").strip())[:500])
    flash("Хүсэлтийг хүлээж авлаа. Зөвлөх 24 цагийн дотор холбогдоно.")
    return redirect(request.referrer or url_for("index"))


# ---------------------------------------------------------------------------
# Загвар ба дүрмийн тайлбар
# ---------------------------------------------------------------------------

@app.route("/model")
@need_ready
def model():
    return render_template("model.html", WM=finance.WM)


def weight_anim():
    """Жингийн хөдөлгөөнт дүрсийг session-д нэг л удаа тоглуулна."""
    first = not session.get("w_seen")
    session["w_seen"] = True
    return first


@app.route("/weight")
@need_ready
def weight():
    return render_template("weight.html", anim=True)


@app.route("/weight/ml")
@need_ready
def weight_ml():
    return redirect(url_for("model"))  # v3: ЗМС-ийн оноо, зээлийн жин нэг загвар


@app.route("/rules")
@need_ready
def rules():
    return render_template("rules.html", SEG={}, seg_order=[s[0] for s in finance.SEG_TESTS])


if __name__ == "__main__":
    # Debug горимыг зөвхөн локалд FLASK_DEBUG=1 үед асаана. Сервер дээр хэзээ ч тавихгүй.
    # HOST=0.0.0.0 бол нэг Wi-Fi дээрх утаснаас http://<компьютерийн IP>:5050 хаягаар нээгдэнэ.
    # Ингэхэд debug-ийг АЛБАДАН унтраана: debugger-ээр сүлжээнээс код ажиллуулах боломжтой болдог.
    host = os.environ.get("HOST", "127.0.0.1")
    debug = os.environ.get("FLASK_DEBUG") == "1" and host in ("127.0.0.1", "localhost")
    if os.environ.get("FLASK_DEBUG") == "1" and not debug:
        print("Анхаар: HOST сүлжээнд нээлттэй тул FLASK_DEBUG-ийг унтраалаа.")
    app.run(debug=debug, host=host, port=int(os.environ.get("PORT", 5050)))
