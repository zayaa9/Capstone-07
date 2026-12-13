"""«Залилан шалгах» модуль Тэнцвэр апп дотор (гишүүний анхны тестээс хөрвүүлсэн + нэгтгэлийн тест)."""
import db
import finance
import store
from conftest import register, text
from zalilan import engine as E, scamcheck as SC


def test_requires_login(app):
    c = app.test_client()
    r = c.get("/zalilan/")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_home_has_all_entry_points_inside_app_layout(user):
    h = text(user.get("/zalilan/"))
    assert "Дугаар, данс эсвэл холбоос оруулна уу" in h and "Мессеж хуулж шалгах" in h
    assert all(f'data-kind="{k}"' in h for k in ("phone", "account", "link", "qr", "message"))
    assert "Банк хэзээ ч нууц үг асуудаггүй" in h and 'href="tel:102"' in h
    assert 'class="side"' in h and 'class="zl"' in h                    # аппын цэс + модулийн хүрээ
    assert 'class="x on"' in h.split('href="/zalilan/"', 1)[1][:40]     # «Залилан» цэс идэвхтэй
    assert 'class="moretab on"' in h and 'id="moresheet"' in h       # утсан дээр «Бусад» цэс
    assert user.get("/zalilan/static/zalilan.css").status_code == 200
    assert user.get("/zalilan/static/jsQR.js").status_code == 200


def test_old_shield_url_redirects(user):
    r = user.get("/shield")
    assert r.status_code == 302 and r.headers["Location"].endswith("/zalilan/")


def test_examples_cover_three_levels(user):
    seen = set()
    for i in range(len(store.setting("zl_examples"))):
        h = text(user.post("/zalilan/", data={"csrf": user.csrf, "ex": str(i)}))
        seen |= {lv for lv in ("safe", "warn", "danger") if f"sb-{lv} lg" in h}
    assert seen == {"safe", "warn", "danger"}


def test_check_saves_history_and_clear(user):
    h = text(user.post("/zalilan/", data={"csrf": user.csrf, "kind": "auto", "q": "https://statebank.mn.secure-login.icu/verify"}))
    assert "Өндөр эрсдэлтэй" in h and "Яагаад?" in h and "Одоо юу хийх вэ?" in h and 'data-open="block-sheet"' in h
    user.post("/zalilan/", data={"csrf": user.csrf, "kind": "link", "q": "https://www.khanbank.com"})
    user.post("/zalilan/", data={"csrf": user.csrf, "ex": "1"})            # жишээ түүхэнд орохгүй
    h = text(user.get("/zalilan/history"))
    assert h.count('class="sh"') == 2
    user.post("/zalilan/history/clear", data={"csrf": user.csrf})
    assert "Одоогоор шалгасан зүйл алга" in text(user.get("/zalilan/history"))


def test_history_is_per_user(app, user):
    user.post("/zalilan/", data={"csrf": user.csrf, "kind": "link", "q": "https://golomt-secure.xyz"})
    other = app.test_client()
    other.csrf = register(other)
    assert "golomt-secure.xyz" not in text(other.get("/zalilan/history"))


def test_errors_and_csrf(user):
    assert "sc-err" in text(user.post("/zalilan/", data={"csrf": user.csrf, "kind": "phone", "q": "12"}))
    assert "sc-err" in text(user.post("/zalilan/", data={"csrf": user.csrf, "kind": "auto", "q": " "}))
    assert user.post("/zalilan/", data={"csrf": "bad", "q": "x"}).status_code == 400


def test_report_counts_distinct_users_and_scrubs_note(app):
    a, b = app.test_client(), app.test_client()
    a.csrf, b.csrf = register(a), register(b)
    r = a.post("/zalilan/report", data={"csrf": a.csrf, "kind": "phone", "target": "8811-2233",
                                         "note": "банк гэж залгасан, миний РД УБ99112233 асуусан"})
    assert "Баярлалаа" in text(r)
    assert "өмнө нь мэдээлсэн" in text(a.post("/zalilan/report", data={"csrf": a.csrf, "kind": "phone", "target": "+976 88112233"}))
    b.post("/zalilan/report", data={"csrf": b.csrf, "kind": "phone", "target": "88112233"})
    h = text(b.post("/zalilan/", data={"csrf": b.csrf, "kind": "phone", "q": "8811 2233"}))
    assert "sb-warn" in h and "2 хэрэглэгч" in h
    note = db.one("SELECT note FROM scam_reports WHERE target = ? ORDER BY id LIMIT 1", ("88112233",))["note"]
    assert "УБ99112233" not in note                                      # privacy.scrub


def test_report_form_has_no_image_upload(user):
    h = text(user.get("/zalilan/report"))
    assert 'name="shot"' not in h and "img_data" not in h


def test_delete_my_data_removes_scam_rows(app):
    c = app.test_client()
    c.csrf = register(c)
    c.post("/zalilan/", data={"csrf": c.csrf, "kind": "link", "q": "https://evil-delete.xyz"})
    c.post("/zalilan/report", data={"csrf": c.csrf, "kind": "link", "target": "evil-delete.xyz"})
    with c.session_transaction() as s:
        uid = s["uid"]
    assert db.count("scam_checks", "WHERE uid = ?", (uid,)) and db.count("scam_reports", "WHERE uid = ?", (uid,))
    c.post("/reset", data={"csrf": c.csrf})
    assert not db.count("scam_checks", "WHERE uid = ?", (uid,)) and not db.count("scam_reports", "WHERE uid = ?", (uid,))


def test_ai_explain_needs_consent(user):
    r = user.post("/zalilan/explain", json={"kind": "message", "q": "OTP кодоо хэлээрэй"}, headers={"X-CSRF": user.csrf})
    assert r.status_code == 403
    h = text(user.post("/zalilan/", data={"csrf": user.csrf, "kind": "message", "q": "OTP кодоо хэлээрэй"}))
    assert "AI ашиглахыг зөвшөөрөх" in h and "data-explain" not in h


def test_ai_explain_with_consent(app, monkeypatch):
    c = app.test_client()
    c.csrf = register(c, ai=True)
    h = text(c.post("/zalilan/", data={"csrf": c.csrf, "kind": "message", "q": "OTP кодоо хэлээрэй"}))
    assert "data-explain" in h
    sent = {}
    import ai

    def fake(t):
        sent["t"] = t
        return "Энэ бол залилан."
    monkeypatch.setattr(ai, "scam_explain", fake)
    r = c.post("/zalilan/explain", json={"kind": "message", "q": "OTP кодоо 99112233 руу явуул"}, headers={"X-CSRF": c.csrf})
    assert r.get_json()["text"] == "Энэ бол залилан." and "99112233" not in sent["t"]
    assert c.post("/zalilan/explain", json={"kind": "message", "q": "x"}).status_code == 400      # X-CSRF-гүй


def test_admin_rules_drive_message_check(user, admin):
    msg = "Тусгай-тест-үг ирлээ"
    assert "sb-none" in text(user.post("/zalilan/", data={"csrf": user.csrf, "kind": "message", "q": msg}))
    admin.post("/admin/scam", data={"csrf": admin.csrf, "pattern": "тусгай-тест-үг", "weight": "3",
                                    "message": "Админы шинэ дүрэм", "typ": "bank", "active": "1", "sort": "99"})
    h = text(user.post("/zalilan/", data={"csrf": user.csrf, "kind": "message", "q": msg}))
    assert "Админы шинэ дүрэм" in h and "sb-danger" in h
    rid = db.one("SELECT id FROM scam_rules WHERE pattern = ?", ("тусгай-тест-үг",))["id"]
    admin.post(f"/admin/scam/{rid}/delete", data={"csrf": admin.csrf})


def test_admin_examples_and_tips_roundtrip(admin, user):
    import admin as A
    h = text(admin.get("/admin/scam"))
    assert "Төрөл" in h and "Зөвлөгөөний картууд" in h
    ex_text, tips_text = A.zl_examples_text(store.setting("zl_examples")), A.zl_tips_text(store.setting("zl_tips"))
    assert A.zl_examples_parse(ex_text) == [list(e) for e in SC.EXAMPLES]
    assert A.zl_tips_parse(tips_text) == SC.TIPS
    r = admin.post("/admin/scam/texts", data={"csrf": admin.csrf, "examples": ex_text, "tips": "Шинэ карт | lock\nЭнэ бол шинэ зөвлөгөө."})
    assert r.status_code == 302
    assert "Шинэ карт" in text(user.get("/zalilan/"))
    admin.post("/admin/scam/texts", data={"csrf": admin.csrf, "examples": ex_text, "tips": tips_text})
    h = text(admin.post("/admin/scam/texts", data={"csrf": admin.csrf, "examples": "муу мөр", "tips": "Гарчиг | lock\nшинэ"},
                        follow_redirects=True))
    assert "1-р мөр" in h                                                # буруу хэлбэр → хадгалахгүй
    assert store.setting("zl_tips") == SC.TIPS


def test_seed_matches_module_rules():
    rows = db.query("SELECT pattern, weight, message, typ FROM scam_rules ORDER BY sort, id")
    assert [(r["pattern"], r["weight"], r["message"], r["typ"]) for r in rows][:len(E.SCAM)] == [tuple(x) for x in E.SCAM]


def test_finance_check_scam_uses_new_engine():
    r = finance.check_scam("Голомт банк: карт хаагдлаа, http://golomt-secure.xyz/login дээр баталгаажуул")
    assert r["lv"] == "hi" and any("golomt-secure.xyz" in w for w in r["why"])


def test_checker_unit():
    zero = lambda k, t: 0  # noqa: E731
    assert SC.check("phone", "102", report_count=zero)["level"] == "safe"
    assert SC.check("phone", "9911 2233", report_count=lambda k, t: 5)["level"] == "danger"
    assert SC.check("phone", "9911 2233", report_count=zero)["label"] == "Эрсдэл илрээгүй"
    assert SC.check("link", "https://tdbm.mn@evil.top", report_count=zero)["level"] == "danger"
    assert SC.check("phone", "abc", report_count=zero)["error"]
    assert SC.iban_ok("GB82WEST12345698765432") and not SC.iban_ok("GB82WEST12345698765433")
    assert E.check_scam("otp", [("(", 3, "буруу regex", None)])["lv"] == "ok"     # буруу regex унагаахгүй


def test_paste_button(user):
    assert "data-paste" in text(user.get("/zalilan/"))
