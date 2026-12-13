"""Төлөвлөгөө · Алхам 2 (бүтцийн өөрчлөлт): карт, шууд тооцоолуурын өгөгдөл, хадгалалт."""
import re

from conftest import text


def _ready(client):
    from content import SAMPLES
    key = next(iter(SAMPLES))
    assert client.post(f"/source/sample/{key}", data={"csrf": client.csrf}).status_code == 302


def test_step2_cards_have_numbers_for_live_summary(user):
    _ready(user)
    h = text(user.get("/plan"))
    assert 'id="r2form"' in h and 'id="r2sum"' in h and 'id="r2need"' in h
    cards = re.findall(r'class="rl[^"]*" data-save="(-?\d+)" data-extra="(-?\d+)"', h)
    assert cards, "бүтцийн өөрчлөлтийн карт алга"
    saves = [int(s) for s, _ in cards]
    assert saves == sorted(saves, reverse=True)                      # хамгийн их хэмнэлттэй нь эхэнд
    assert re.search(r'id="r2cash" data-base="-?\d+"', h)
    assert 'id="plan-top"' in h and 'id="letterBox"' in h            # JS шинэчлэх хэсгүүд


def test_step2_toggle_saves_and_returns_page(user):
    _ready(user)
    h = text(user.get("/plan"))
    names = re.findall(r'<input type="checkbox" name="(r\d+)"(?![^>]*disabled)', h)
    assert names
    r = user.post("/plan", data={"csrf": user.csrf, "restr_form": "1", "anchor": "s2", names[0]: "on"}, follow_redirects=True)
    h2 = text(r)
    assert r.status_code == 200 and f'name="{names[0]}" checked' in h2
    for other in names[1:]:
        assert f'name="{other}" checked' not in h2
