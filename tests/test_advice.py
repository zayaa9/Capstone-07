"""«Зөвлөгөө» цэс: хуудсууд, аюулгүй харуулалт, админ удирдлага."""
from datetime import datetime

import advice
import content
import db
import store
from conftest import text


def test_requires_login(app):
    r = app.test_client().get("/advice")
    assert r.status_code == 302 and "/login" in r.headers["Location"]


def test_home_daily_tip_tiles_news(user):
    h = text(user.get("/advice"))
    tips = store.advice_tips()
    assert len(tips) == 60
    assert tips[advice.daily_index(len(tips), datetime.now(advice.UB))] in h
    for c in content.ADVICE["categories"]:
        assert c["name"] in h and f'/advice/c/{c["id"]}' in h
    assert "11 сэдэв" in h                                               # budget ангиллын тоо
    assert content.ADVICE["news"][0]["title"] in h and 'class="zv-d f"' in h   # «Ташаа» шошго
    assert 'class="x on"' in h.split('href="/advice"', 1)[1][:40]          # «Зөвлөгөө» цэс идэвхтэй
    assert 'class="moretab on"' in h                                     # утсан дээр «Бусад» таб идэвхтэй


def test_category_and_guide_pages(user):
    h = text(user.get("/advice/c/budget"))
    assert "50/30/20 дүрэм" in h and "/advice/g/g01" in h
    h = text(user.get("/advice/g/g01"))
    assert "50/30/20 дүрэм" in h and "<b>50% — Зайлшгүй зардал:</b>" in h
    assert 'class="zv-box zv-bx-ex"' in h and "Дэлгэрэнгүй унших" in h and "mongolbank.mn" in h
    assert "Дараагийн сэдэв" in h
    assert user.get("/advice/g/nope").status_code == 404 and user.get("/advice/c/nope").status_code == 404


def test_every_guide_renders(user):
    for key in [g["id"] for g in content.ADVICE["guides"]]:
        assert user.get(f"/advice/g/{key}").status_code == 200, key


def test_text_format_roundtrip_all_guides():
    for g in content.ADVICE["guides"]:
        assert advice.from_text(advice.to_text(g["blocks"])) == g["blocks"], g["id"]
        assert advice.links_from_text(advice.links_to_text(g["links"])) == g["links"]


def test_rich_allows_only_bold():
    assert str(advice.rich("<b>a</b><script>x</script><i>y</i>")) == "<b>a</b>&lt;script&gt;x&lt;/script&gt;&lt;i&gt;y&lt;/i&gt;"
    assert advice.safe_url("javascript:alert(1)") == "" and advice.safe_url("https://ikon.mn") == "https://ikon.mn"


def test_admin_edit_guide_and_xss(admin, user):
    h = text(admin.get("/admin/advice/guide/g01"))
    assert "## " in h or "- " in h
    body = "Шинэ догол мөр <b>тод</b> <script>alert(1)</script>\n\n## Гарчиг\n\n- нэг\n- хоёр\n\n> Анхаар: болгоомжтой"
    r = admin.post("/admin/advice/guide/new", data={"csrf": admin.csrf, "key": "t_new", "cat": "debt", "title": "Тест сэдэв",
                                                    "read_minutes": "2", "sort": "999", "body": body, "active": "1",
                                                    "links": "Муу | javascript:alert(1)\nСайн | https://example.mn"})
    assert r.status_code == 302
    h = text(user.get("/advice/g/t_new"))
    assert "<b>тод</b>" in h and "<script>alert(1)</script>" not in h and "&lt;script&gt;" in h
    assert "javascript:" not in h and "https://example.mn" in h and "zv-bx-warn" in h
    assert "Тест сэдэв" in text(user.get("/advice/c/debt"))
    admin.post("/admin/advice/guide/t_new", data={"csrf": admin.csrf, "cat": "debt", "title": "Тест сэдэв", "body": body})
    assert user.get("/advice/g/t_new").status_code == 404                # идэвхгүй болсон
    admin.post("/admin/advice/guide/t_new/delete", data={"csrf": admin.csrf})
    assert db.get("advice_guides", "t_new", "key") is None


def test_admin_validation(admin):
    h = text(admin.post("/admin/advice/guide/new", data={"csrf": admin.csrf, "key": "BAD KEY", "cat": "debt", "title": "x",
                                                         "body": "y"}))
    assert "Түлхүүр" in h and db.get("advice_guides", "BAD KEY", "key") is None
    h = text(admin.post("/admin/advice/cat/budget/delete", data={"csrf": admin.csrf}, follow_redirects=True))
    assert "гарын авлага байна" in h and db.get("advice_cats", "budget", "key")


def test_admin_tips_and_news(admin, user):
    old = [r["text"] for r in db.query("SELECT text FROM advice_tips ORDER BY sort, id")]
    admin.post("/admin/advice", data={"csrf": admin.csrf, "what": "tips", "tips": "Ганц тест зөвлөгөө"})
    assert "Ганц тест зөвлөгөө" in text(user.get("/advice"))
    admin.post("/admin/advice", data={"csrf": admin.csrf, "what": "tips", "tips": "\n".join(old)})
    assert store.advice_tips() == old
    admin.post("/admin/advice", data={"csrf": admin.csrf, "what": "news", "title": "Тест мэдээ", "label": "2026.12.12",
                                      "url": "javascript:x", "active": "1", "sort": "50"})
    row = db.one("SELECT * FROM advice_news WHERE title = ?", ("Тест мэдээ",))
    assert row["url"] == "" and "Тест мэдээ" in text(user.get("/advice"))
    admin.post(f"/admin/advice/news/{row['id']}/delete", data={"csrf": admin.csrf})


def test_seed_counts():
    d = content.ADVICE
    assert len(d["daily_tips"]) == 60 and len(d["guides"]) == 61 and len(d["news"]) == 9 and len(d["categories"]) == 6
    assert db.count("advice_guides") >= 61 and db.count("advice_cats") == 6
