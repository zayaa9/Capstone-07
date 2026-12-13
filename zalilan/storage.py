"""Мэдээлэл ба шалгалтын түүхийг Тэнцвэрийн өгөгдлийн санд (Supabase Postgres эсвэл SQLite) хадгална.

Хүснэгтүүд `db.TABLES`-д тодорхойлогдсон: `scam_checks`, `scam_reports`.
Хувийн мэдээллийн дүрэм: тэмдэглэлийг `privacy.scrub()`-аар цэвэрлэнэ, дэлгэцийн зураг хадгалахгүй.
"""
from __future__ import annotations

import time

import db
import privacy

HISTORY_KEEP = 100


def scam_report_count(kind: str, target: str) -> int:
    """Тухайн дугаар/данс/домэйныг мэдээлсэн ӨӨР ӨӨР хэрэглэгчийн тоо."""
    kinds = ("link", "social") if kind == "link" else (kind,)
    qs = ",".join("?" for _ in kinds)
    row = db.one(f"SELECT COUNT(DISTINCT uid) AS n FROM scam_reports WHERE target = ? AND kind IN ({qs})",
                 (target, *kinds))
    return int(row["n"] if row else 0)


def add_scam_report(uid: str, kind: str, target: str, note: str) -> bool:
    """Нэг хэрэглэгч нэг зүйлийг нэг л удаа мэдээлнэ. Шинээр нэмэгдсэн бол True."""
    row = db.one("INSERT INTO scam_reports (created_at, uid, kind, target, note, ts) VALUES (?, ?, ?, ?, ?, ?) "
                 "ON CONFLICT (uid, kind, target) DO NOTHING RETURNING id",
                 (db.now(), uid, kind, target, privacy.scrub(note or "")[:1000], time.time()))
    return row is not None


def scam_reports_since(uid: str, since: float) -> int:
    return db.count("scam_reports", "WHERE uid = ? AND ts > ?", (uid, since))


def add_scam_check(uid: str, kind: str, target: str, display: str, level: str, score: int):
    if kind == "message":  # мессежийн текстэд РД, утас, и-мэйл байж болно
        target, display = privacy.scrub(target), privacy.scrub(display)
    db.insert("scam_checks", uid=uid, kind=kind, target=target[:300], display=display[:140], level=level,
              score=int(score), ts=time.time())
    db.query("DELETE FROM scam_checks WHERE uid = ? AND id NOT IN "
             "(SELECT id FROM scam_checks WHERE uid = ? ORDER BY id DESC LIMIT ?)", (uid, uid, HISTORY_KEEP))


def scam_checks(uid: str, limit: int = 50) -> list[dict]:
    return db.query("SELECT id, kind, target, display, level, score, ts FROM scam_checks WHERE uid = ? "
                    "ORDER BY id DESC LIMIT ?", (uid, int(limit)))


def clear_scam_checks(uid: str):
    db.delete_mine("scam_checks", uid)
