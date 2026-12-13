"""«Залилан шалгах» — Flask blueprint (Тэнцвэр аппын нэг хэсэг).

    from zalilan import bp
    app.register_blueprint(bp)          # → /zalilan/

Загварууд нь аппын `base.html`-ийг өргөтгөнө. CSRF-ийг апп глобалаар шалгана
(маягтын `csrf` талбар эсвэл `X-CSRF` header). Өгөгдөл `db` (Supabase/SQLite)-д хадгалагдана.

Тохиргоо (app.config, бүгд заавал биш):
    ZALILAN_USER       Нэвтэрсэн хэрэглэгчийн id буцаах функц (нэвтрээгүй бол None).
                       Тохируулбал мэдээлэхэд нэвтрэлт шаардана.
    ZALILAN_LOGIN_URL  «Нэвтрэх» холбоос (мэдээлэх хуудсанд харагдана)
    ZALILAN_RULES      Мессежийн дүрэм буцаах функц: [(regex, жин, тайлбар, төрөл)] (админы scam_rules)
    ZALILAN_EXAMPLES   Жишээ буцаах функц: [[нэр, төрөл, утга, зохиомол гомдлын тоо|None]]
    ZALILAN_TIPS       Зөвлөгөөний карт буцаах функц: [{"title", "illus", "text" | "items"}]
    ZALILAN_AI_OK      Хэрэглэгч AI-д зөвшөөрөл өгсөн эсэх (функц → bool)
    ZALILAN_EXPLAIN    AI тайлбар: функц(kind, text) → str (алдаа гарвал Exception)
"""
from __future__ import annotations

import re
import secrets
import time
from datetime import datetime, timedelta, timezone

from flask import Blueprint, current_app, jsonify, make_response, redirect, render_template, request, session, url_for

from . import engine as E
from . import scamcheck as SC
from . import storage as db

bp = Blueprint("zalilan", __name__, url_prefix="/zalilan", template_folder="templates",
               static_folder="static", static_url_path="/static")

try:
    from zoneinfo import ZoneInfo
    UB = ZoneInfo("Asia/Ulaanbaatar")
except Exception:  # tzdata байхгүй орчинд
    UB = timezone(timedelta(hours=8))


# ---------------------------------------------------------------- хэрэглэгч, тохиргоо
def _anon() -> str:
    if "zl_uid" not in session:
        session["zl_uid"] = "anon:" + secrets.token_urlsafe(12)
    return session["zl_uid"]


def _user() -> str | None:
    """Мэдээлэх эрхтэй хэрэглэгч. ZALILAN_USER тохируулаагүй бол нэрээ нууцалсан id."""
    fn = current_app.config.get("ZALILAN_USER")
    if fn is None:
        return _anon()
    u = fn()
    return str(u) if u else None


def _uid() -> str:
    """Түүх хадгалах түлхүүр: нэвтэрсэн бол хэрэглэгчийн id, үгүй бол session-ий id."""
    return _user() or _anon()


def _hook(name, default):
    fn = current_app.config.get(name)
    try:
        v = fn() if fn else None
    except Exception:  # админы контент эвдэрсэн ч модуль ажиллана
        current_app.logger.exception("%s алдаа", name)
        v = None
    return default if v is None else v


def _rules():
    return _hook("ZALILAN_RULES", None)


def _examples():
    return _hook("ZALILAN_EXAMPLES", SC.EXAMPLES)


def _ai_ok() -> bool:
    return bool(_hook("ZALILAN_AI_OK", False)) and bool(current_app.config.get("ZALILAN_EXPLAIN"))


@bp.context_processor
def _ctx():
    return dict(csrf=session.get("csrf", ""), zl_user=_user(), zl_login_url=current_app.config.get("ZALILAN_LOGIN_URL"))


def _scam_ctx(**kw) -> dict:
    return dict(kinds=SC.KINDS, levels=SC.LEVELS, legend_items=SC.LEGEND, examples=_examples(),
                tips=_hook("ZALILAN_TIPS", SC.TIPS), help=E.SCAM_HELP, contacts=E.SCAM_CONTACTS, **kw)


# ---------------------------------------------------------------- 1–3. нүүр, шалгах, үр дүн
@bp.route("/", methods=["GET", "POST"])
def shield():
    mode = request.args.get("k", "")
    if request.method == "GET":
        return render_template("zalilan/shield.html", res=None, mode=mode, q="", err="",
                               hist=db.scam_checks(_uid(), 4), **_scam_ctx())
    ex = request.form.get("ex")
    demo = None
    examples = _examples()
    if ex and ex.isdigit() and int(ex) < len(examples):
        _, kind, q, demo = examples[int(ex)]
    else:
        kind = request.form.get("kind") or "auto"
        q = (request.form.get("q") or "")[:4000]
    if not q.strip():
        return render_template("zalilan/shield.html", res=None, mode=kind, q="", err="Шалгах зүйлээ оруулна уу.",
                               hist=db.scam_checks(_uid(), 4), **_scam_ctx())
    res = SC.check(kind, q, report_count=db.scam_report_count, demo_reports=demo, rules=_rules())
    if res["error"]:
        return render_template("zalilan/shield.html", res=None, mode=res["kind"], q=q, err=res["error"],
                               hist=db.scam_checks(_uid(), 4), **_scam_ctx())
    if demo is None and ex is None:
        db.add_scam_check(_uid(), res["kind"], res["target"], res["display"], res["level"], res["score"])
    block = SC.BLOCK_HELP.get(res["kind"] if res["kind"] in SC.BLOCK_HELP else ("link" if res["links"] else "message"))
    ai_kind = res["kind"] in ("message", "link") or res.get("from_qr")
    resp = make_response(render_template("zalilan/shield.html", res=res, share=SC.share_text(res), block=block, q=q,
                                         can_ai=ai_kind and _ai_ok(), ai_hint=ai_kind and not _ai_ok(),
                                         **_scam_ctx()))
    resp.headers["Cache-Control"] = "no-store"
    return resp


# ---------------------------------------------------------------- 4. мэдээлэх
def _report_target(kind: str, raw: str) -> str | None:
    raw = (raw or "").strip()
    if kind == "phone":
        p = SC.norm_phone(raw)
        return p[0] if p else None
    if kind == "account":
        a = SC.norm_account(raw)
        return a[0] if a else None
    if kind == "link":
        r = E.check_url(raw)
        return r["links"][0]["base"] if r else None
    t = re.sub(r"\s+", " ", raw.lower())[:200]
    return t or None


@bp.route("/report", methods=["GET", "POST"])
def shield_report():
    kind = request.values.get("kind", "")
    target = (request.values.get("target") or "")[:300]
    note = (request.form.get("note") or "")[:1000]
    ctx = dict(kinds_r=SC.REPORT_KINDS, kind=kind if kind in SC.REPORT_KINDS else "", target=target,
               note=note, err="", done="")
    if request.method == "GET":
        return render_template("zalilan/report.html", **ctx)
    uid = _user()
    if not uid:
        ctx["err"] = "Мэдээлэхийн тулд нэвтрэх шаардлагатай."
        return render_template("zalilan/report.html", **ctx), 403
    if kind not in SC.REPORT_KINDS:
        ctx["err"] = "Төрлөө сонгоно уу."
        return render_template("zalilan/report.html", **ctx), 400
    norm = _report_target(kind, target)
    if not norm:
        ctx["err"] = {"phone": "Утасны дугаар буруу байна.", "account": "Дансны дугаар буруу байна.",
                      "link": "Холбоос буруу байна."}.get(kind, "Мэдээлэх зүйлээ бичнэ үү.")
        return render_template("zalilan/report.html", **ctx), 400
    if db.scam_reports_since(uid, time.time() - 86400) >= 10:
        ctx["err"] = "Өдөрт 10-аас олон мэдээлэл илгээх боломжгүй. Маргааш дахин оролдоно уу."
        return render_template("zalilan/report.html", **ctx), 429
    added = db.add_scam_report(uid, kind, norm, note.strip())
    ctx.update(done="new" if added else "dup")
    return render_template("zalilan/report.html", **ctx)


# ---------------------------------------------------------------- AI тайлбар
@bp.post("/explain")
def shield_explain():
    """Шалгасан мессеж/холбоосыг AI-аар энгийн үгээр тайлбарлуулна (AI зөвшөөрөлтэй үед л)."""
    if not _ai_ok():
        return jsonify(error="AI-д зөвшөөрөл өгөөгүй байна."), 403
    data = request.get_json(silent=True) or {}
    kind, q = str(data.get("kind") or "message"), str(data.get("q") or "").strip()[:3000]
    if not q:
        return jsonify(error="Шалгах зүйл хоосон байна."), 400
    try:
        return jsonify(text=current_app.config["ZALILAN_EXPLAIN"](kind, q))
    except Exception as e:  # AI алдаа гарсан ч дүрмийн дүгнэлт хүчинтэй
        current_app.logger.warning("AI тайлбар: %s", e)
        return jsonify(error="AI одоогоор хариулж чадсангүй. Дээрх дүгнэлт, алхмуудыг баримтлаарай."), 503


# ---------------------------------------------------------------- 5. түүх
@bp.get("/history")
def shield_history():
    return render_template("zalilan/history.html", hist=db.scam_checks(_uid(), 100), kinds=SC.KINDS, levels=SC.LEVELS,
                           legend_items=SC.LEGEND)


@bp.post("/history/clear")
def shield_history_clear():
    db.clear_scam_checks(_uid())
    return redirect(url_for("zalilan.shield_history"))


@bp.app_template_global("zl_ts")
def zl_ts(t) -> str:
    """Unix хугацаа → Улаанбаатарын цаг."""
    return datetime.fromtimestamp(t, UB).strftime("%Y-%m-%d %H:%M") if t else "—"
