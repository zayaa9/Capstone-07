"""Залилан шалгах: утасны дугаар, данс, холбоос, QR, мессежийг шалгаж 0–100 эрсдэлийн оноо гаргана.

Эх сурвалж:
  • холбоос, мессеж — engine.check_url / engine.check_scam (хаягийг нээхгүй, бүтцээр нь)
  • утас, данс — ЗӨВХӨН энэ аппын хэрэглэгчдийн мэдээлсэн гомдол (scam_reports хүснэгт).
    Гомдол байхгүй нь аюулгүй гэсэн үг биш гэдгийг хэрэглэгчид үргэлж хэлнэ.
Түвшин: 0–34 safe (ногоон ✓) · 35–69 warn (шар !) · 70–100 danger (улаан ⚠).
"""
from __future__ import annotations

import re

from . import engine as E

LEVELS = {
    "safe": {"label": "Аюулгүй", "icon": "check", "color": "#16A34A"},
    "warn": {"label": "Сэжигтэй", "icon": "alert", "color": "#F59E0B"},
    "danger": {"label": "Өндөр эрсдэлтэй", "icon": "warning", "color": "#DC2626"},
    # баталгаажаагүй «ногоон» — бүртгэлд олдоогүй, аюулгүй гэсэн үг биш
    "none": {"label": "Эрсдэл илрээгүй", "icon": "info", "color": "#64748B"},
}
# «Хариуг хэрхэн ойлгох вэ?» — аюултайгаас аюулгүй рүү
LEGEND = [
    ("danger", "Өндөр эрсдэлтэй", "залилангийн тод шинж илэрсэн эсвэл олон хүн мэдээлсэн. Бүү дар, мөнгө бүү шилжүүл."),
    ("warn", "Сэжигтэй", "залилантай төстэй шинж илэрсэн. Албан ёсны сувгаар нь өөрөө шалгаарай."),
    ("none", "Эрсдэл илрээгүй", "бүртгэлд олдсонгүй — аюулгүй гэсэн үг биш."),
    ("safe", "Аюулгүй", "албан ёсны дугаар эсвэл мэдэгдэж буй домэйн. Хуудас бүрийг шалгаагүй тул код, нууц үгээ бүү хэл."),
]
KINDS = {
    "phone": {"label": "Утасны дугаар", "icon": "phone", "ph": "Жишээ нь: 9911 2233", "im": "tel"},
    "account": {"label": "Дансны дугаар", "icon": "bank", "ph": "Данс эсвэл IBAN (MN…)", "im": "text"},
    "link": {"label": "Холбоос / линк", "icon": "link", "ph": "https://...", "im": "url"},
    "qr": {"label": "QR скан", "icon": "qr", "ph": "QR-ийн агуулга", "im": "text"},
    "message": {"label": "Мессеж", "icon": "message", "ph": "SMS, чатын текстээ буулгана уу", "im": "text"},
}
REPORT_KINDS = {"phone": "Утас", "account": "Данс", "link": "Линк", "social": "Нийгмийн сүлжээ", "other": "Бусад"}

# Албан ёсны дугаарууд (zalilan.113.mn, 2026.12.12): эдгээр нь залгах/мэдээлэх зориулалттай
EXTRA_PHONES: dict[str, str] = {}   # админаас нэмсэн албан ёсны дугаар
OFFICIAL_PHONES = {"102": "Цагдаагийн байгууллага", "51265666": "Кибер гэмт хэрэгтэй тэмцэх газар",
                   "70001113": "Кибер халдлага, зөрчилтэй тэмцэх нийтийн төв (PubCERT)", "113": "PubCERT"}

# Туршилтын жишээ: 3 түвшин тус бүрээр. demo=True бол гомдлын тоо зохиомол гэдгийг дэлгэцэнд тэмдэглэнэ.
EXAMPLES = [
    ("Аюулгүй", "link", "https://www.khanbank.com", None),
    ("Сэжигтэй", "link", "bit.ly/3xYz", None),
    ("Өндөр эрсдэлтэй", "message", "Голомт банк: Таны карт түр хаагдлаа. 24 цагийн дотор баталгаажуулна уу: http://golomt-secure.xyz/login", None),
    ("Утас (жишээ)", "phone", "8800 0000", 12),
]

URL_HINT = re.compile(r"(https?://|www\.|\b[a-z0-9-]+\.(mn|com|net|org|xyz|top|icu|site|ly|me|io|app|shop|online|live|pro)\b)", re.I)


def level_of(score: int) -> str:
    return "danger" if score >= 70 else "warn" if score >= 35 else "safe"


def detect_kind(text: str) -> str:
    t = (text or "").strip()
    if not t:
        return "message"
    digits = re.sub(r"[\s\-()+.]", "", t)
    if re.fullmatch(r"MN\d{18}", t.replace(" ", "").upper()):
        return "account"
    if digits.isdigit():
        d = digits[3:] if digits.startswith("976") and len(digits) == 11 else digits
        if len(d) in (3, 8) or t.startswith("+"):
            return "phone"
        if 9 <= len(d) <= 18:
            return "account"
    if len(t) < 200 and "\n" not in t and URL_HINT.search(t) and len(t.split()) <= 3:
        return "link"
    return "message"


def norm_phone(text: str) -> tuple[str, bool] | None:
    """(дугаар, гадаад эсэх) эсвэл буруу бол None."""
    t = (text or "").strip()
    d = re.sub(r"[\s\-().]", "", t)
    if d.startswith("+"):
        d = d[1:]
        if d.startswith("976"):
            d = d[3:]
        elif d.isdigit() and 7 <= len(d) <= 15:
            return "+" + d, True
    elif d.startswith("00") and d[2:].isdigit():
        return ("+" + d[2:], True) if not d.startswith("00976") else (d[5:], False)
    if d.startswith("976") and len(d) == 11:
        d = d[3:]
    if d.isdigit() and (len(d) == 8 or d in OFFICIAL_PHONES):
        return d, False
    return None


def norm_account(text: str) -> tuple[str, str] | None:
    """(дугаар, хэлбэр: iban|plain) эсвэл буруу бол None."""
    t = re.sub(r"[\s\-]", "", (text or "")).upper()
    if t.startswith("MN"):
        return (t, "iban") if re.fullmatch(r"MN\d{18}", t) else None
    return (t, "plain") if t.isdigit() and 6 <= len(t) <= 18 else None


def iban_ok(iban: str) -> bool:
    s = iban[4:] + iban[:4]
    n = "".join(str(int(ch, 36)) for ch in s)
    return int(n) % 97 == 1


def fmt_phone(d: str) -> str:
    return f"{d[:4]} {d[4:]}" if len(d) == 8 and d.isdigit() else d


def _reports_reason(n: int, what: str) -> dict:
    return {"t": f"Энэ {what} {n} хэрэглэгч залилан гэж мэдээлсэн", "k": "bad" if n >= 3 else "warn"}


def _steps(level: str, kind: str, types: list[dict] | None = None) -> list[str]:
    if level == "danger":
        base = {"phone": ["Хариу бүү залга, мессежинд нь бүү хариул.", "Код, нууц үг, картын мэдээллээ хэзээ ч бүү хэл."],
                "account": ["Энэ данс руу мөнгө бүү шилжүүл.", "Шилжүүлчихсэн бол банкандаа даруй залгаж гүйлгээг зогсоолго."],
                "link": ["Холбоос дээр бүү дар, нээсэн бол юу ч бүү оруул.", "Банкныхаа албан ёсны аппыг өөрөө нээж шалга."],
                "message": ["Мессежинд бүү хариул, холбоос дээр бүү дар.", "Мөнгө бүү шилжүүл, код бүү хэл."]}
        steps = base.get(kind, base["message"])[:]
        if types:
            steps = types[0]["advice"][:1] + steps[:1]
        return steps + ["Хохирол учирсан бол 102-т залгаж, банкандаа мэдэгд."]
    if level == "warn":
        return ["Яарах хэрэггүй — эхлээд албан ёсны эх сурвалжаас шалга.",
                "Мөнгө шилжүүлэх, код хэлэхээс өмнө тухайн байгууллага руу өөрөө залга.",
                "Эргэлзэж байвал бидэнд «Мэдээлэх»-ээр илгээгээрэй."]
    return ["Илэрхий эрсдэл илрээгүй ч мөнгөтэй холбоотой бол албан ёсны дугаараар баталгаажуул.",
            "Нэг удаагийн код, нууц үгээ хэнд ч бүү хэл."]


def _pending_reason(n: int, what: str) -> dict:
    return {"t": f"{n} хүн энэ {what} мэдээлсэн — админ хянаж байна (баталгаажаагүй тул оноонд тооцоогүй)", "k": "info"}


def check(kind: str, text: str, report_count=lambda kind, target: 0, demo_reports: int | None = None,
          pending_count=lambda kind, target: 0, rules=None) -> dict:
    """Буцаах: {kind, target, display, score, level, reasons[], steps[], links[], demo, error}."""
    text = (text or "").strip()
    if kind not in KINDS or kind == "qr":
        kind = "qr" if kind == "qr" else detect_kind(text)
    res = {"kind": kind, "target": text[:300], "display": text[:120], "reasons": [], "steps": [], "links": [],
           "demo": demo_reports is not None, "error": "", "reports": 0, "verified": False, "pending": 0}

    if kind == "qr":
        if re.match(r"^000201", text):                       # EMV төлбөрийн QR (QPay, банкны QR)
            res.update(score=20, display="Төлбөрийн QR код")
            res["reasons"] = [{"t": "Төлбөрийн (EMV) QR код — дотор нь хүлээн авагчийн мэдээлэл байна", "k": "info"},
                              {"t": "Төлөхийн өмнө банкны апп дээр гарч ирэх хүлээн авагчийн нэрийг заавал шалгаарай", "k": "warn"}]
            res["steps"] = ["Банкны апп дээрх хүлээн авагчийн нэр, дүнг шалга.", "Танихгүй хүний «QR-аар буцаан олголт авах» саналд бүү итгэ."]
            res["level"] = level_of(res["score"])
            return _finish(res, kind_override="qr")
        kind = "link" if URL_HINT.search(text) and len(text.split()) <= 3 else "message"
        res["kind"] = kind
        res["from_qr"] = True

    if kind == "phone":
        p = norm_phone(text)
        if not p:
            res["error"] = "Утасны дугаар буруу байна. 8 оронтой дугаар (жишээ нь 9911 2233) эсвэл +976… хэлбэрээр оруулна уу."
            return res
        num, foreign = p
        res["target"], res["display"] = num, fmt_phone(num)
        official = {**OFFICIAL_PHONES, **EXTRA_PHONES}
        if num in official:
            res.update(score=3, verified=True)
            res["reasons"] = [{"t": f"Албан ёсны дугаар: {official[num]}", "k": "ok"},
                              {"t": "Залилагчид албан дугаарыг дэлгэцэнд хуурамчаар харуулж болно — тэд руу та өөрөө залгах нь найдвартай", "k": "info"}]
        else:
            n = demo_reports if demo_reports is not None else report_count("phone", num)
            res["reports"] = n
            score = 15
            if n:
                res["reasons"].append(_reports_reason(n, "дугаарыг"))
                score = 50 if n < 3 else min(100, 70 + n * 2)
            if foreign:
                score = max(score, 45) + (10 if n else 0)
                res["reasons"].append({"t": "Гадаадын дугаар — банк, төрийн байгууллага гадаадын дугаараас залгадаггүй", "k": "warn"})
            pend = 0 if demo_reports is not None or n else pending_count("phone", num)
            if pend:
                res["reasons"].append(_pending_reason(pend, "дугаарыг"))
            res["pending"] = pend
            if not res["reasons"]:
                res["reasons"].append({"t": "Манай хэрэглэгчдийн бүртгэлд энэ дугаарын талаар гомдол алга", "k": "info"})
            res["reasons"].append({"t": "Гомдол бүртгэгдээгүй нь аюулгүй гэсэн баталгаа биш — мөнгө, код нэхвэл залилан", "k": "info"}
                                  if not n else {"t": "Хэрэглэгчдийн мэдээлэл — баталгаажаагүй, гэхдээ болгоомжил", "k": "info"})
            res["score"] = min(100, score)

    elif kind == "account":
        a = norm_account(text)
        if not a:
            res["error"] = "Дансны дугаар буруу байна. 6–18 оронтой данс эсвэл MN-ээр эхэлсэн 20 тэмдэгттэй IBAN оруулна уу."
            return res
        acc, form = a
        res["target"] = res["display"] = acc
        n = demo_reports if demo_reports is not None else report_count("account", acc)
        res["reports"] = n
        score = 15
        if form == "iban" and not iban_ok(acc):
            score = 40
            res["reasons"].append({"t": "IBAN-ы шалгах орон таарахгүй — дугаар буруу бичигдсэн эсвэл зохиомол байж болно", "k": "warn"})
        if n:
            res["reasons"].append(_reports_reason(n, "дансыг"))
            score = max(score, 50 if n < 3 else min(100, 70 + n * 2))
        pend = 0 if demo_reports is not None or n else pending_count("account", acc)
        if pend:
            res["reasons"].append(_pending_reason(pend, "дансыг"))
            res["pending"] = pend
        elif not n:
            res["reasons"].append({"t": "Манай хэрэглэгчдийн бүртгэлд энэ дансны талаар гомдол алга", "k": "info"})
            res["reasons"].append({"t": "Шилжүүлэхийн өмнө банкны апп дээр гарах данс эзэмшигчийн нэрийг заавал шалга", "k": "info"})
        res["score"] = score

    elif kind == "link":
        r = E.check_url(text)
        if r is None:
            res["error"] = "Холбоос олдсонгүй. Хаягийг бүтнээр нь (жишээ нь https://www.khanbank.com) оруулна уу."
            return res
        top = r["links"][0]
        res["links"] = r["links"]
        res["display"] = top["url"]
        res["target"] = top["base"]
        n = report_count("link", top["base"])
        res["reports"] = n
        sc = top["score"]
        score = {"hi": min(100, 70 + sc * 4), "md": min(69, 40 + sc * 6), "na": 22, "ok": 4}[top["lv"]]
        if n:
            score = max(score, 50 if n < 3 else min(100, 70 + n * 2))
        res["verified"] = top["lv"] == "ok"
        k = {"hi": "bad", "md": "warn", "na": "info", "ok": "ok"}[top["lv"]]
        res["reasons"] = [{"t": f"Жинхэнэ домэйн: {top['base']}" + (f" ({top['name']})" if top["name"] else ""), "k": "ok" if top["lv"] == "ok" else "info"}]
        res["reasons"] += [{"t": nt, "k": k} for nt in top["notes"]]
        if n:
            res["reasons"].insert(0, _reports_reason(n, "домэйныг"))
        elif pending_count("link", top["base"]):
            res["pending"] = pending_count("link", top["base"])
            res["reasons"].append(_pending_reason(res["pending"], "домэйныг"))
        res["score"] = score

    else:  # message
        r = E.check_scam(text, rules)
        res["display"] = text[:120] + ("…" if len(text) > 120 else "")
        res["target"] = text[:300]
        res["links"] = r["links"]
        score = {"hi": min(100, 62 + r["score"] * 4), "md": min(69, 35 + r["score"] * 8), "ok": 10}[r["lv"]]
        res["score"] = score
        res["types"] = r["types"]
        res["reasons"] = [{"t": w, "k": "bad" if r["lv"] == "hi" else "warn"} for w in r["why"]]
        if not res["reasons"]:
            res["reasons"] = [{"t": "Залилангийн түгээмэл шинж (код, урьдчилгаа, айлгах, хуурамч холбоос) илрээгүй", "k": "ok"},
                              {"t": "Мөнгө шилжүүлэх хүсэлт байвал тухайн хүн рүү мэддэг дугаараар нь залгаж шалга", "k": "info"}]

    res["level"] = level_of(res["score"])
    res["steps"] = _steps(res["level"], kind, res.get("types"))
    return _finish(res)


def _finish(res: dict, kind_override: str | None = None) -> dict:
    if not res.get("steps"):
        res["steps"] = _steps(res["level"], res["kind"])
    if res["level"] == "safe" and not res.get("verified"):
        res["level"] = "none"            # ногоон зөвхөн баталгаатай эх сурвалжид
    lv = LEVELS[res["level"]]
    res["label"] = lv["label"]
    res["icon"] = lv["icon"]
    res["kind_label"] = KINDS[kind_override or res["kind"]]["label"]
    return res


def share_text(res: dict) -> str:
    why = "; ".join(r["t"] for r in res["reasons"][:2])
    return (f"«{res['display']}» — {res['label']} ({res['score']}/100). {why}. "
            "«Залилан шалгах»-аар шалгав. Мөнгө шилжүүлэх, код хэлэхээс өмнө заавал шалгаарай.")


TIPS = [
    {"title": "Түгээмэл залилангийн 5 арга", "illus": "magnifier", "items": [
        "«Таны данс, карт хаагдлаа» гэх банк дууриасан мессеж, холбоос",
        "«Илгээмж саатсан, хураамжаа төлнө үү» гэх хүргэлтийн мессеж",
        "Танилын нэрээр, шинэ дугаараас яаралтай мөнгө гуйх",
        "«Зээлийн эрх нээж өгнө, урьдчилгаа шимтгэл төл» гэх санал",
        "«Та азтан боллоо, картын мэдээллээ оруул» гэх хонжвор"]},
    {"title": "Банк хэзээ ч нууц үг асуудаггүй", "illus": "bank",
     "text": "Банк утсаар, мессежээр нууц үг, PIN, CVV, нэвтрэх код асуудаггүй. Асуувал яриагаа таслаад картын ар талд буй дугаар руу өөрөө залгаарай."},
    {"title": "OTP кодоо хэнд ч бүү өг", "illus": "otp",
     "text": "Нэг удаагийн код бол таны гарын үсэгтэй адил. Банкны ажилтан, цагдаа, найз хэн ч бай — код асуувал залилан."},
    {"title": "Холбоосын төгсгөлийг хар", "illus": "link",
     "text": "Жинхэнэ домэйн нь «.com», «.mn»-ийн яг өмнөх үг: khanbank.com ✓ — khanbank.com.secure-login.icu ✗. Холбоосоор бус, банкны аппаа өөрөө нээ."},
    {"title": "Дансаа бүү түрээслүүл", "illus": "lock",
     "text": "«Дансаа хэдэн хоног ашиглуулаад мөнгө ав» гэвэл татгалз. Таны данс залилангийн мөнгө дамжуулахад ашиглагдаж, та өөрөө хариуцлага хүлээнэ."},
]
BLOCK_HELP = {
    "phone": [("iPhone", ["«Утас» апп → «Сүүлийн» жагсаалт", "Дугаарын хажуугийн ⓘ дээр дар", "Доош гүйлгээд «Энэ залгагчийг блоклох»"]),
              ("Android", ["«Утас» апп → сүүлийн дуудлагууд", "Дугаар дээр удаан дар", "«Блоклох / Спам гэж мэдээлэх»"])],
    "message": [("iPhone", ["Мессеж дээрх илгээгчийн нэр дээр дар", "ⓘ → «Энэ залгагчийг блоклох»", "«Танихгүй илгээгчийг шүүх»-ийг асаах (Тохиргоо → Мессеж)"]),
                ("Android", ["Мессежийн чатыг нээ", "⋮ цэс → «Блоклох / Спам»", "Мессежийг устга, холбоос дээр бүү дар"])],
    "account": [("Банкны апп", ["Энэ данс руу мөнгө бүү шилжүүл", "Хадгалсан хүлээн авагчаас нь устга", "Банкныхаа дугаар руу залгаж дансыг мэдээл"])],
    "link": [("Хөтөч ба мессеж", ["Холбоосыг бүү нээ — нээсэн бол хуудсыг хаа", "Холбоос ирсэн илгээгчийг мессежийн аппаас блоклох", "Нууц үг оруулсан бол даруй соль"])],
}

