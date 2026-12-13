"""Мессеж, холбоос, имэйлийн залилангийн дүрмүүд (Тэнцвэр апп-аас)."""
from __future__ import annotations

import re


# ---------------------------------------------------------------- залилан шалгах
# Эх сурвалж: zalilan.113.mn (PubCERT) «Сэжигтэй холбоос, зарыг таних» зөвлөмж + Монголд түгээмэл хэлбэрүүд.
# (хэв, оноо, шалтгаан, залилангийн төрөл)
SCAM = [
    (r"(otp|нэг удаагийн|баталгаажуулах код|кодыг .*(хэл|илгээ|явуул))", 3, "Нэг удаагийн код (OTP) асууж байна", "otp"),
    (r"(нууц үг|пин код|\bpin\b|cvv|картын (дугаар|мэдээлл))", 3, "Нууц үг, картын мэдээлэл асууж байна", "otp"),
    (r"(зээлийн эрх.{0,12}(нээ|нэм|өсгө)|хар жагсаалт.{0,15}(гарга|арилга|цэвэрл)|зээлийн оноо.{0,12}(засна|өсгөнө|харгалзахгүй)|оноо харгалзахгүй)",
     3, "Зээлийн эрх, оноо «засаж өгнө» гэж байна", "loan"),
    (r"(урьдчилгаа|шимтгэл|баталгааны мөнгө|даатгалын мөнгө|хураамж).{0,30}(шилжүүл|төл|хий)", 3, "Урьдчилж мөнгө шилжүүлэхийг шаардаж байна", None),
    (r"(данс(аа|ыг)?.{0,10}(түрээс|ашиглуул|зээлүүл)|мөнгө хүлээн авч.{0,20}(шилжүүл|дамжуул)|хүлээн аваад.{0,25}шилжүүл)",
     3, "Дансаа бусдад ашиглуулахыг санал болгож байна (хууль бус)", "mule"),
    (r"(данс|карт|эрх|бүртгэл).{0,25}(хаагд|түдгэлз|блоклогд|хязгаарлагд|идэвхгүй бол)", 2, "Данс, карт хаагдана гэж айлгаж байна", "bank"),
    (r"(илгээмж|ачаа|шуудан|хүргэлт|багц).{0,40}(саат|төлбөр|хураамж|хаяг.{0,12}(шинэчл|баталгаажуул|тодорхойгүй))",
     2, "Илгээмж саатсан гэж бага хэмжээний төлбөр нэхэж байна", "delivery"),
    (r"((яаралтай|маш хэрэгтэй).{0,20}мөнгө|мөнгө.{0,15}(зээлүүлээч|шилжүүлээд өгөөч)|энэ данс руу.{0,15}(шилжүүл|хий|явуул)|утас (минь|маань) (эвдэр|алдагд)|шинэ дугаар (минь|маань))",
     2, "Танилын нэрээр яаралтай мөнгө гуйж байна", "relative"),
    (r"((мөнг|хохирл)(ийг|өө|ыг|оо)?(\s+тань)?.{0,25}(буцаа(ж|н)|эргүүлж).{0,15}(өг|олго|ав)|(залилуулсан|алдсан|хохирсон).{0,40}(буцаа(ж|н)|эргүүлж))", 3,
     "«Алдсан мөнгийг тань буцааж өгье» гэж байна — дахин залилах түгээмэл арга", "recovery"),
    (r"(\.apk\b|апп(ыг|аа)?.{0,20}(татаж|суулга)|anydesk|teamviewer|rustdesk|дэлгэц(ээ)?.{0,10}хуваалц)", 3,
     "Апп суулгуулах эсвэл утсаа алсаас удирдуулахыг хүсэж байна", "app"),
    (r"(жилийн\s*(0[.,]\d+|[1-5]([.,]\d+)?)\s*%|барьцаагүй.{0,20}зээл.{0,20}(шууд|минут)|\b1 гэж бичээрэй|зээл.{0,20}гэрээ хийнэ)",
     3, "Бодит бус хөнгөлөлттэй зээл санал болгож байна", "loan"),
    (r"((нөат|ebarimt|и-баримт|e-barimt).{0,30}(буцаан олго|буцаалт|хонжвор|шагнал))", 2,
     "НӨАТ-ын буцаан олголт, И-баримтын хонжвор гэж уруу татаж байна", "prize"),
    (r"(нуугдсан тоо|эхний \d+ хүн|таасан (хүн|нь))", 1, "«Эхний 100 хүн шагнал авна» гэх уралдаан", "prize"),
    (r"((өдөрт|долоо хоногт|сард)\s*\d+([.,]\d+)?\s*%.{0,20}(ашиг|өгөөж)|баталгаат (ашиг|өгөөж)|крипто.{0,25}(ашиг|өсгө|хөрөнгө оруул))",
     3, "Өндөр, баталгаат ашиг амлаж байна", "invest"),
    (r"(яаралтай|өнөөдөртөө|\d+\s*(цаг|минут)ын дотор|сүүлийн боломж|яг одоо)", 1, "Яаруулж, айлган сүрдүүлж байна", None),
    (r"(линк|холбоос).{0,15}(дар|ор|нэвтр)", 1, "Холбоос дээр дарахыг шаардаж байна", None),
    (r"(хонжвор|азтан|шагнал|сугалаа|үнэгүй бэлэг)", 1, "Хонжвор, шагналаар уруу татаж байна", "prize"),
    (r"((банк|монголбанк|цагдаа|татвар).{0,20}(ажилтан|албан|шалгаж))", 1, "Албан байгууллагын нэрийг ашиглаж байна", "bank"),
]
SCAM_TYPES = {
    "bank": ("Банк, төрийн байгууллага дууриасан", [
        "Мессеж дэх холбоосоор бүү ор. Банкныхаа албан ёсны аппыг өөрөө нээж шалга.",
        "Картын ар талд буй дугаар руу өөрөө залгаж лавла."]),
    "otp": ("Нууц код, картын мэдээлэл хулгайлах", [
        "Банк, цагдаа, аль ч байгууллага нэг удаагийн код, нууц үг асуудаггүй — хэнд ч бүү хэл."]),
    "loan": ("Хуурамч зээл, «зээлийн эрх нээх»", [
        "Зээлийг зөвхөн банк, бүртгэлтэй ББСБ-ын албан ёсны апп, салбараар ав.",
        "Зээл авахын тулд урьдчилгаа, шимтгэл хэзээ ч төлдөггүй."]),
    "mule": ("Данс түрээслүүлэх", [
        "Татгалз. Таны данс залилангийн мөнгө дамжуулахад ашиглагдаж, та өөрөө хариуцлага хүлээнэ."]),
    "prize": ("Хонжвор, урамшуулал", [
        "Оролцоогүй сугалаанд хожих боломжгүй.",
        "Шагнал авахын тулд картын мэдээлэл, төлбөр шаарддаггүй."]),
    "delivery": ("Илгээмж, хүргэлт", [
        "Хүргэлтийн компанийн албан ёсны дугаар, аппаар өөрөө шалга."]),
    "relative": ("Танилын нэрээр мөнгө гуйх", [
        "Тухайн хүн рүү өмнө нь мэддэг дугаараар нь залгаж баталгаажуул.",
        "Танилын фэйсбүүк, мессенжер хакердагдсан байж болно."]),
    "recovery": ("«Мөнгийг тань буцааж өгье»", [
        "Хохирлыг зөвхөн цагдаа (102) шалгана. Буцааж өгөх нэрээр төлбөр нэхэх нь дахин залилан."]),
    "app": ("Апп суулгуулах, утас алсаас удирдах", [
        "Play Store, App Store-оос гадуур апп бүү суулга.",
        "Суулгачихсан бол интернэтээс салгаад аппыг устга, банкандаа мэдэгд."]),
    "invest": ("Хөрөнгө оруулалт, крипто", [
        "Баталгаат өндөр ашиг гэж байдаггүй. Санхүүгийн зохицуулах хороонд бүртгэлтэй эсэхийг шалга."]),
}
FREE_MAIL = {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com", "mail.ru", "yandex.ru", "icloud.com",
             "proton.me", "protonmail.com", "gmx.com", "aol.com"}
EMAIL_RE = re.compile(r"[\w.+-]+@([a-z0-9-]+(?:\.[a-z0-9-]+)+)", re.I)
ORG_WORDS = r"(банк|bank|монголбанк|цагдаа|police|татвар|e-mongolia|и-монголиа|хаан|голомт|хасбанк|төрийн)"

# Хохирол учирсан үед (zalilan.113.mn зөвлөмжид үндэслэв)
SCAM_HELP = [
    ("Холбоос дээр дарсан ч юу ч оруулаагүй", [
        "Хуудсыг хаа. Юу ч оруулаагүй бол ихэвчлэн хохиролгүй.",
        "Утсанд файл, апп татагдсан эсэхийг шалга."]),
    ("Нууц үгээ оруулсан", [
        "Албан ёсны апп, сайтаар нэвтэрч нууц үгээ даруй соль. Ижил нууц үгтэй бусад бүртгэлээ ч соль.",
        "Хоёр шатлалт баталгаажуулалт асааж, танихгүй төхөөрөмжийг бүртгэлээс гарга."]),
    ("Нэг удаагийн код (OTP) өгсөн", [
        "Банк руугаа даруй залгаж сүүлийн гүйлгээгээ шалгуул.",
        "Банкны аппаас «Бүх төхөөрөмжөөс гарах»-ыг ашигла."]),
    ("Картын мэдээллээ оруулсан", [
        "Банкаа залгаж картаа хаалга — ихэнх банкны аппаас түр хааж болно.",
        "Сүүлийн гүйлгээгээ шалга."]),
    ("Мөнгө шилжүүлсэн", [
        "Банкандаа ДАРУЙ залгаж гүйлгээг зогсоох, хүлээн авагчийн дансыг хязгаарлуулах хүсэлт гарга.",
        "Дараа нь цагдаагийн 102 дугаарт мэдэгд.",
        "Мессеж, илгээгчийн хаяг, холбоос, огноо, гүйлгээний баримтаа устгалгүй хадгал.",
        "«Мөнгийг тань буцааж өгье» гэх саналд бүү итгэ — энэ ч бас залилан."]),
    ("Апп эсвэл файл суулгасан", [
        "Утсаа интернэтээс салгаад тэр аппыг устга, вирусны эсрэг программаар шалга.",
        "Банкандаа мэдэгдэж, нууц үгээ өөр төхөөрөмжөөс соль."]),
]
SCAM_CONTACTS = [
    ("102", "102", "Цагдаагийн байгууллага — мөнгө, хөрөнгө алдсан бол"),
    ("5126-5666", "51265666", "Кибер гэмт хэрэгтэй тэмцэх газар"),
    ("7000-1113", "70001113", "Кибер халдлага, зөрчилтэй тэмцэх нийтийн төв (PubCERT)"),
]
SCAM_TREND = ("2026.11.13–12.12", [("Худалдаа хөгжлийн банк", 31), ("Төрийн банк", 27), ("Хаан банк", 21),
                                    ("Төрийн үйлчилгээ", 18)])


# ---------------------------------------------------------------- холбоос шинжлэх (хаягийг нээхгүй, бүтцээр нь)
OFFICIAL_DOMAINS = {
    "khanbank.com": "Хаан банк", "golomtbank.com": "Голомт банк", "tdbm.mn": "Худалдаа хөгжлийн банк",
    "xacbank.mn": "ХасБанк", "statebank.mn": "Төрийн банк", "bogdbank.com": "Богд банк",
    "capitronbank.mn": "Капитрон банк", "ckbank.mn": "Чингис хаан банк", "transbank.mn": "Тээвэр хөгжлийн банк",
    "arigbank.mn": "Ариг банк", "nibank.mn": "Үндэсний хөрөнгө оруулалтын банк", "mongolbank.mn": "Монголбанк",
    "e-mongolia.mn": "E-Mongolia", "police.gov.mn": "Цагдаагийн ерөнхий газар", "mta.gov.mn": "Татварын ерөнхий газар",
    "burenscore.mn": "BurenScore", "qpay.mn": "QPay", "unitel.mn": "Юнител", "mobicom.mn": "Мобиком",
    "ebarimt.mn": "И-баримт", "mongolpost.mn": "Монгол шуудан", "frc.mn": "Санхүүгийн зохицуулах хороо",
    "113.mn": "PubCERT (113)", "pubcert.mn": "PubCERT",
}
# Домэйн дотор эдгээр нэр байгаа ч албан ёсны домэйн биш бол — нэр дууриасан хаяг
BRAND_TOKENS = {"khanbank": "khanbank.com", "khaanbank": "khanbank.com", "golomt": "golomtbank.com",
                "tdbm": "tdbm.mn", "tdbank": "tdbm.mn", "xacbank": "xacbank.mn", "statebank": "statebank.mn",
                "turiinbank": "statebank.mn", "bogdbank": "bogdbank.com", "capitron": "capitronbank.mn",
                "mongolbank": "mongolbank.mn", "emongolia": "e-mongolia.mn", "burenscore": "burenscore.mn",
                "qpay": "qpay.mn", "socialpay": "golomtbank.com", "police": "police.gov.mn",
                "ebarimt": "ebarimt.mn", "mongolpost": "mongolpost.mn"}
SHORTENERS = {"bit.ly", "tinyurl.com", "cutt.ly", "t.ly", "is.gd", "goo.gl", "shorturl.at", "rb.gy", "ow.ly",
              "tiny.cc", "s.id", "rebrand.ly", "t.co"}
RISKY_TLDS = {"xyz", "top", "click", "icu", "shop", "online", "site", "live", "buzz", "monster", "rest", "sbs",
              "cfd", "zip", "mov", "work", "loan", "win", "bid", "vip", "cyou", "lat", "pro"}
URL_RE = re.compile(r"(?<![@\w.-])((?:https?://(?:[^\s/@<>\"']+@)?)?(?:[a-z0-9\u0400-\u04ff-]+\.)+(?:[a-z]{2,24}|xn--[a-z0-9-]+)"
                    r"(?::\d{2,5})?(?:[/?#][^\s<>\"'«»]*)?)", re.I)
IP_RE = re.compile(r"(?<![\w.])(?:https?://)?(\d{1,3}(?:\.\d{1,3}){3})(?::\d+)?(?:/[^\s]*)?")


SLD = {"com", "gov", "org", "edu", "net", "co", "ac"}


def reg_domain(host: str) -> str:
    """Бүртгэлтэй (жинхэнэ) домэйн: a.b.khanbank.com → khanbank.com, x.gov.mn → x.gov.mn."""
    parts = host.split(".")
    if len(parts) >= 3 and parts[-2] in SLD and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


# Админаас нэмсэн жагсаалт (апп ажиллаж байхад өгөгдлийн сангаас шинэчлэгдэнэ)
EXTRA_OFFICIAL: dict[str, str] = {}   # домэйн → байгууллагын нэр
BLOCKED: dict[str, str] = {}          # домэйн → тайлбар (залилангийн гэж баталгаажсан)


def _all_official() -> dict[str, str]:
    return {**OFFICIAL_DOMAINS, **EXTRA_OFFICIAL} if EXTRA_OFFICIAL else OFFICIAL_DOMAINS


def _offname(d: str | None) -> str:
    return _all_official().get(d, "") if d else ""


def _official(host: str) -> str | None:
    for d, name in _all_official().items():
        if host == d or host.endswith("." + d):
            return d
    return None


def check_links(text: str) -> list[dict]:
    """Мессеж дэх холбоос бүрийг бүтцээр нь үнэлнэ. Сүлжээ рүү хандахгүй (хортой хаягийг нээхгүй)."""
    from urllib.parse import urlsplit
    out, seen = [], set()
    found = [(m.group(1), False) for m in URL_RE.finditer(text or "")]
    found += [(m.group(0), True) for m in IP_RE.finditer(text or "")]
    for raw, is_ip in found:
        raw = raw.rstrip(".,;:!?)")
        u = urlsplit(raw if re.match(r"https?://", raw, re.I) else "http://" + raw)
        host = (u.hostname or "").lower().removeprefix("www.")
        if not host or host in seen or re.fullmatch(r"[\d.]+", host) and not is_ip:
            continue
        if not is_ip and not re.match(r"https?://", raw, re.I) and "/" not in raw and \
                host.rsplit(".", 1)[-1] not in {"mn", "com", "net", "org", "io", "info", "biz", "me", "app"} | RISKY_TLDS:
            continue  # «1.5сая», «Ж.Бат» гэх мэт холбоос биш зүйлийг алгасна
        seen.add(host)
        notes, sc = [], 0
        blocked = next((v for k, v in BLOCKED.items() if host == k or host.endswith("." + k)), None)
        off = None if is_ip or blocked is not None else _official(host)
        flat = re.sub(r"[-.]", "", host)
        tld = host.rsplit(".", 1)[-1]
        if is_ip:
            sc += 3; notes.append("Домэйн нэргүй, шууд IP хаяг — банк ингэж хэзээ ч холбоос явуулдаггүй")
        if "xn--" in host:
            sc += 3; notes.append("Punycode хаяг — үсгийг дууриасан хуурамч домэйн байж болзошгүй")
        if u.username or "@" in (u.netloc or ""):
            sc += 3; notes.append("Хаягт «@» тэмдэг — жинхэнэ хаягийг нууж байна")
        base = host if is_ip else reg_domain(host)
        if not off:
            inner = next((d for d in _all_official() if (d + ".") in host + "." and not host.endswith(d)), None)
            brand = next((d for t, d in BRAND_TOKENS.items() if t in flat), None)
            if inner and not is_ip:
                sc += 3; notes.append(f"Эхэнд нь «{inner}» гэж бичсэн ч жинхэнэ домэйн нь {base} — хуурах заль")
            elif brand:
                sc += 3; notes.append(f"«{OFFICIAL_DOMAINS[brand]}»-ны нэрийг ашигласан ч албан ёсны {brand} биш — дууриасан хаяг")
        if blocked is not None:
            sc += 3; notes.insert(0, "Залилангийн хаяг гэж баталгаажсан" + (f": {blocked}" if blocked else ""))
        if host in SHORTENERS:
            sc += 1; notes.append("Богиносгосон холбоос — жинхэнэ хаягийг нууж байна")
        if tld in RISKY_TLDS:
            sc += 1; notes.append(f"«.{tld}» домэйн нь залилангийн сайтад түгээмэл")
        if re.search(r"\.apk(\b|$)", u.path or "", re.I):
            sc += 3; notes.append("Утсанд апп (APK) суулгуулах гэж байна — хортой программ байж болзошгүй")
        if not off and re.search(r"(login|signin|verify|secure|update|confirm|account|bonus|gift|prize|баталгаа)",
                                 (host + (u.path or "")), re.I):
            sc += 1; notes.append("Нэвтрэх, баталгаажуулах, шагнал гэх үгтэй — мэдээлэл хулгайлах хуудас байж болно")
        if raw.lower().startswith("http://") and not is_ip:
            notes.append("Шифрлэлтгүй (http) холболт")
            sc += 0 if off else 1
        if off and sc == 0:
            notes.append(f"{_offname(off)}-ны албан ёсны домэйн. Гэсэн ч нууц код, нууц үгээ хэзээ ч бүү оруул.")
        elif not notes:
            notes.append("Танихгүй хаяг. Илэрхий аюулын шинж алга, гэхдээ аюулгүй гэж баталгаажаагүй — эх сурвалжаа шалгаарай.")
        out.append({"url": raw if len(raw) <= 70 else raw[:67] + "…", "host": host, "base": base, "official": off,
                    "name": _offname(off),
                    "lv": "hi" if sc >= 3 else "md" if sc >= 1 else ("ok" if off else "na"),
                    "score": sc, "notes": notes})
    return out


def check_url(text: str) -> dict | None:
    """Холбоос шалгах хуудас: текстээс холбоосуудыг олж, хамгийн аюултайгаар нь дүгнэнэ. Холбоосгүй бол None."""
    links = check_links((text or "").strip())
    if not links:
        return None
    order = {"hi": 3, "md": 2, "na": 1, "ok": 0}
    links.sort(key=lambda l: -order[l["lv"]])
    return {"lv": links[0]["lv"], "links": links[:10]}


def check_emails(text: str) -> list[dict]:
    """Имэйл хаяг: банк, төрийн байгууллага гэж байгаа ч үнэгүй (gmail…) эсвэл дууриасан домэйнээс бичсэн эсэх."""
    out, seen = [], set()
    org = re.search(ORG_WORDS, text or "", re.I)
    for m in EMAIL_RE.finditer(text or ""):
        addr, dom = m.group(0).lower(), m.group(1).lower()
        if addr in seen:
            continue
        seen.add(addr)
        notes, sc = [], 0
        off = _official(dom)
        flat = re.sub(r"[-.]", "", addr.split("@")[0] + dom)
        brand = next((d for t, d in BRAND_TOKENS.items() if t in flat), None)
        if dom in FREE_MAIL and (org or brand):
            sc += 3
            notes.append(f"Банк, төрийн байгууллага үнэгүй имэйлээс (@{dom}) бичдэггүй")
        elif not off and brand and brand.split(".")[0] in dom.replace("-", ""):
            sc += 3
            notes.append(f"«{OFFICIAL_DOMAINS[brand]}»-ны нэртэй ч албан ёсны @{brand} биш — дууриасан домэйн")
        if off:
            notes.append(f"{_offname(off)}-ны домэйн. Илгээгчийн хаягийг хуурамчаар харуулж болохыг санаарай.")
        out.append({"addr": addr, "lv": "hi" if sc >= 3 else ("ok" if off else "md" if sc else "na"), "notes": notes})
    return out


def check_scam(text: str, rules=None) -> dict:
    """Мессежийг дүрмээр шалгана. rules = [(regex, жин, тайлбар, төрөл)]; None бол кодын SCAM.
    Тэнцвэр апп админы «Залилангийн дүрэм» (scam_rules хүснэгт)-ийг энд дамжуулна."""
    sc, why, types = 0, [], []
    for pat, w, msg, typ in (SCAM if rules is None else rules):
        try:
            hit = re.search(pat, text or "", re.I | re.U)
        except re.error:  # админаас оруулсан буруу regex аппыг унагаахгүй
            continue
        if hit:
            sc += int(w or 0)
            why.append(msg)
            if typ and typ in SCAM_TYPES and typ not in types:
                types.append(typ)
    links = check_links(text)
    for l in links:
        if l["lv"] == "hi":
            sc += 3
            why.append(f"Аюултай холбоос: {l['host']}")
        elif l["lv"] == "md":
            sc += 1
            why.append(f"Сэжигтэй холбоос: {l['host']}")
    emails = check_emails(text)
    for e in emails:
        if e["lv"] == "hi":
            sc += 3
            why.append(f"Сэжигтэй илгээгч: {e['addr']}")
            if "bank" not in types:
                types.insert(0, "bank")
    lv = "hi" if sc >= 3 else "md" if sc >= 1 else "ok"
    types.sort(key=lambda t: t in ("otp", "bank"))          # тодорхой хувилбар (илгээмж, хонжвор…) эхэнд
    tinfo = [{"id": t, "name": SCAM_TYPES[t][0], "advice": SCAM_TYPES[t][1]} for t in types[:2]] if lv != "ok" else []
    return {"lv": lv, "score": sc, "why": why, "links": links, "emails": [e for e in emails if e["notes"]], "types": tinfo}
