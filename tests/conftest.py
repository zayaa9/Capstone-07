"""Тестийн орчин: түр SQLite өгөгдлийн сан, админы нууц үг, AI-гүй горим.

Ажиллуулах:  .venv/Scripts/python -m pytest -q
"""
import os
import re
import secrets
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
_tmp = tempfile.mkdtemp(prefix="tentsver-test-")
os.environ["TENTSVER_DB"] = os.path.join(_tmp, "test.db")
os.environ["ADMIN_PASSWORD"] = "testpw"
os.environ["SECRET_KEY"] = "test-secret"
os.environ.pop("DATABASE_URL", None)
os.environ.pop("ANTHROPIC_API_KEY", None)

import app as tentsver  # noqa: E402


@pytest.fixture(scope="session")
def app():
    tentsver.app.config.update(TESTING=True)
    return tentsver.app


def csrf_of(client):
    with client.session_transaction() as s:
        return s.get("csrf") or ""


def register(client, ai=False):
    """Шинэ хэрэглэгч бүртгэж, зөвшөөрөл өгнө. Буцаах: csrf токен."""
    client.get("/register")
    t = csrf_of(client)
    name = "test_" + "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz") for _ in range(8))  # цифргүй (утас/РД-тэй төстэй нэрийг апп татгалзана)
    r = client.post("/register", data={"csrf": t, "username": name, "password": "Hurd-Nuuts-9", "password2": "Hurd-Nuuts-9",
                                       "agree": "1"})
    assert r.status_code == 302, r.get_data(as_text=True)[:500]
    data = {"csrf": t}
    if ai:
        data["ai"] = "1"
    client.post("/consent", data=data)
    return t


@pytest.fixture
def user(app):
    c = app.test_client()
    c.csrf = register(c)
    return c


@pytest.fixture
def admin(app):
    c = app.test_client()
    c.get("/admin/login")
    t = csrf_of(c)
    assert c.post("/admin/login", data={"csrf": t, "password": "testpw"}).status_code == 302
    c.csrf = t
    return c


def text(resp):
    return resp.get_data(as_text=True)


def find(pattern, html):
    m = re.search(pattern, html)
    return m.group(1) if m else None
