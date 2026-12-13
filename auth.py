"""Хэрэглэгчийн бүртгэл ба нэвтрэлт: нэвтрэх нэр + нууц үг.

Хувийн мэдээллийн дүрэм: и-мэйл, утас, жинхэнэ нэр, РД хадгалахгүй. Нэвтрэх нэр нь эдгээртэй
төстэй бол татгалзана. Нууц үгийг зөвхөн hash-аар (werkzeug scrypt) хадгална.
Буруу нууц үгээр MAX_FAILED удаа оролдвол LOCK_MINUTES минут түгжинэ.
"""
import re
import secrets
from datetime import datetime, timedelta

from flask import Blueprint, current_app, flash, redirect, render_template, request, session, url_for
from werkzeug.security import check_password_hash, generate_password_hash

import db
import privacy

bp = Blueprint("auth", __name__)

USERNAME_RE = re.compile(r"^[A-Za-zА-ЯЁӨҮа-яёөү0-9_.\-]{3,30}$")
MIN_PASSWORD = 8
MAX_FAILED = 5
LOCK_MINUTES = 5
USER_DATA_TABLES = ("loans", "expenses", "chats", "ai_reports", "advisor_requests", "scam_checks", "scam_reports")
_DUMMY_HASH = generate_password_hash(secrets.token_hex(8))


# ---------------------------------------------------------------------------
# Туслах функцууд (admin.py ч ашиглана)
# ---------------------------------------------------------------------------

def norm_username(name: str) -> str:
    """Зай → «_» (бүртгэл, нэвтрэлтэд ижил хөрвүүлнэ: «Мөнх заяа» = «Мөнх_заяа»)."""
    return re.sub(r"\s+", "_", (name or "").strip())


def username_key(name: str) -> str:
    """Том/жижиг үсэг ялгахгүй харьцуулах түлхүүр (кирилл ч зөв: «Мөнх» = «мөнх»)."""
    return norm_username(name).casefold()


def check_username(name: str):
    """Алдааны текст эсвэл None."""
    if (privacy.scrub(name) != name or re.fullmatch(r"\+?\d{6,}", name or "") or "@" in (name or "")
            or re.search(r"[A-Za-z]{2}[\s\-_]?\d{8}", name or "")):  # латин үсгээр бичсэн РД
        return "Утасны дугаар, и-мэйл, регистрийн дугаараа нэвтрэх нэр болгож болохгүй (бид хадгалдаггүй). Жишээ нь «zaya88» гэх мэт нэр сонгоно уу."
    if len(name or "") < 3 or len(name) > 30:
        return "Нэвтрэх нэр 3–30 тэмдэгттэй байна."
    if not USERNAME_RE.match(name):
        bad = "".join(sorted({ch for ch in name if not USERNAME_RE.match(ch * 3)}))
        return f"Нэвтрэх нэрэнд зөвхөн үсэг, тоо, _ . - ашиглана. Болохгүй тэмдэгт: «{bad}»."
    return None


def check_password(pw: str, pw2: str = None):
    if len(pw or "") < MIN_PASSWORD:
        return f"Нууц үг дор хаяж {MIN_PASSWORD} тэмдэгт байна (одоо {len(pw or '')})."
    if pw2 is not None and pw != pw2:
        return "Нууц үг ба давталт таарахгүй байна. Хоёуланг нь дахин ижил бичнэ үү."
    return None


def find_user(username: str):
    return db.one("SELECT * FROM users WHERE username_key = ?", (username_key(username),))


def user_by_uid(uid: str):
    return db.one("SELECT * FROM users WHERE uid = ?", (uid,))


def set_password(user_id, pw: str):
    db.update("users", user_id, password_hash=generate_password_hash(pw), failed=0, locked_until=None)


def delete_user_data(uid: str, account=False):
    """Хэрэглэгчийн бүх өгөгдлийг устгана; account=True бол бүртгэлийг ч устгана."""
    for t in USER_DATA_TABLES:
        db.delete_mine(t, uid)
    db.delete("profiles", uid, "uid")
    if account:
        db.query("DELETE FROM users WHERE uid = ?", (uid,))


def login_session(user):
    for k in ("uid", "user", "name", "w_seen"):
        session.pop(k, None)
    session["uid"], session["user"] = user["uid"], user["username"]
    session.permanent = True


def safe_next(nxt):
    return nxt if nxt and nxt.startswith("/") and not nxt.startswith("//") else url_for("index")


# ---------------------------------------------------------------------------
# Хуудсууд
# ---------------------------------------------------------------------------

@bp.route("/register", methods=["GET", "POST"])
def register():
    if session.get("user"):
        return redirect(url_for("index"))
    form, errors = {"username": ""}, {}
    if request.method == "POST":
        name = norm_username(request.form.get("username", ""))
        pw, pw2 = request.form.get("password", ""), request.form.get("password2", "")
        form["username"] = name
        e = check_username(name)
        if e:
            errors["username"] = e
        elif find_user(name):
            errors["username"] = "Ийм нэвтрэх нэр бүртгэлтэй байна. Өөр нэр сонгоно уу (эсвэл «Нэвтрэх» хэсгээр орно)."
        e = check_password(pw)
        if e:
            errors["password"] = e
        elif pw != pw2:
            errors["password2"] = check_password(pw, pw2)
        if not request.form.get("agree"):
            errors["agree"] = "Нууц үгээ сэргээх боломжгүй гэдгийг ойлгосноо тэмдэглэнэ үү."
        if errors:
            current_app.logger.info("register rejected: %s", ",".join(sorted(errors)))  # утгыг бичихгүй
            return render_template("auth.html", mode="register", form=form, errors=errors), 400
        uid = secrets.token_urlsafe(16)
        db.insert("users", uid=uid, username=name, username_key=username_key(name),
                  password_hash=generate_password_hash(pw), last_login=db.now())
        login_session(find_user(name))
        flash("Бүртгэл үүслээ. Тавтай морил!")
        return redirect(url_for("consent_page"))
    return render_template("auth.html", mode="register", form=form, errors=errors)


@bp.route("/login", methods=["GET", "POST"])
def login():
    if session.get("user"):
        return redirect(url_for("index"))
    form = {"username": ""}
    if request.method == "POST":
        name = norm_username(request.form.get("username", ""))
        form["username"] = name
        u = find_user(name)
        now = datetime.now()
        if u and u["locked_until"] and u["locked_until"] > now.strftime("%Y-%m-%d %H:%M:%S"):
            flash(f"Олон удаа буруу оролдсон тул түр түгжигдсэн. {LOCK_MINUTES} минутын дараа дахин оролдоно уу.")
        elif u and u["active"] and check_password_hash(u["password_hash"], request.form.get("password", "")):
            db.update("users", u["id"], last_login=db.now(), failed=0, locked_until=None)
            login_session(u)
            return redirect(safe_next(request.args.get("next")))
        else:
            if not u:  # хугацаагаар нэр байгаа эсэхийг таахаас сэргийлж hash шалгалтыг ижил хийнэ
                check_password_hash(_DUMMY_HASH, request.form.get("password", ""))
            if u:
                failed = (u["failed"] or 0) + 1
                lock = (now + timedelta(minutes=LOCK_MINUTES)).strftime("%Y-%m-%d %H:%M:%S") if failed >= MAX_FAILED else None
                db.update("users", u["id"], failed=0 if lock else failed, locked_until=lock)
            # Нэр байгаа эсэхийг задруулахгүйн тулд ижил мессеж
            current_app.logger.info("login rejected: %s", "inactive" if u and not u["active"] else "bad_credentials")
            flash("Нэвтрэх нэр эсвэл нууц үг буруу байна. Том/жижиг үсэг, гарын хэл (EN/MN)-ийг шалгана уу."
                  if not (u and not u["active"]) else "Энэ бүртгэлийг түр хаасан байна. Админтай холбогдоно уу.")
    return render_template("auth.html", mode="login", form=form, errors={})


@bp.post("/logout")
def logout():
    for k in ("uid", "user", "name", "w_seen"):
        session.pop(k, None)
    flash("Системээс гарлаа.")
    return redirect(url_for("index"))


@bp.post("/account/password")
def change_password():
    u = user_by_uid(session.get("uid", ""))
    if not u:
        return redirect(url_for("auth.login"))
    if not check_password_hash(u["password_hash"], request.form.get("old", "")):
        flash("Одоогийн нууц үг буруу байна.")
    else:
        err = check_password(request.form.get("new", ""), request.form.get("new2", ""))
        if err:
            flash(err)
        else:
            set_password(u["id"], request.form["new"])
            flash("Нууц үг солигдлоо.")
    return redirect(url_for("profile") + "#account")


@bp.post("/account/delete")
def delete_account():
    u = user_by_uid(session.get("uid", ""))
    if not u:
        return redirect(url_for("auth.login"))
    if not check_password_hash(u["password_hash"], request.form.get("password", "")):
        flash("Нууц үг буруу тул бүртгэлийг устгасангүй.")
        return redirect(url_for("profile") + "#account")
    delete_user_data(u["uid"], account=True)
    session.clear()
    flash("Таны бүртгэл болон бүх мэдээлэл устгагдлаа.")
    return redirect(url_for("index"))
