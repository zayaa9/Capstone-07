"""Санхүүгийн тооцооллын хөдөлгүүр.

Эрүүл мэндийн оноо, эрсдэлийн дохио, өр хаах симуляц, ЗМС-ийн эрсдэлийн оноо (scorecard),
зан төлөвийн төрөл, зөвлөмжийн дүрэм, залилан шалгах, банкны хүсэлтийн загвар.

Анхны хувилбарын (legacy/app/index.html) JavaScript логикийг Python руу шилжүүлсэн —
тоо, босго, дараалал нь ижил. Загварын жин model/scorecard.json, model/segments.json-оос
ачаалагдана (`python model/scorecard_pipeline.py` дахин сургахад апп шууд шинэчлэгдэнэ).
"""
import json
import math
import re
from datetime import date
from pathlib import Path

import store
from store import C

ROOT = Path(__file__).resolve().parent


def _load(name):
    return json.loads((ROOT / "model" / name).read_text(encoding="utf-8"))


# Нэг загвар (v3): ЗМС-ийн эрсдэлийн оноо ба зээлийн жин хоёул эндээс (model/weight_model.py, model/fe.py)
WM = _load("weight_model_v3.json")
PDO = WM["pdo"]
FAC = PDO / math.log(2)
OFF = WM["score0"] - FAC * math.log(WM["odds0"])


# ---------------------------------------------------------------------------
# Формат (Jinja filter болгон бүртгэгдэнэ)
# ---------------------------------------------------------------------------

def jround(x):
    """JavaScript-ийн Math.round (0.5-ыг дээш)."""
    return math.floor(x + 0.5)


def _sgn(n):
    return "−" if n < 0 else ""


def fmt(n):
    n = jround(n or 0)
    return f"{_sgn(n)}{abs(n):,}₮"


def fmt_k(n):
    n = n or 0
    a = abs(n)
    if a >= 1e6:
        s = f"{a / 1e6:.{1 if a >= 1e7 else 2}f}"
        s = re.sub(r"\.?0+$", "", s)
        return f"{_sgn(n)}{s} сая ₮"
    return f"{_sgn(n)}{jround(a / 1000):,} мян.₮"


def fmt_s(n):
    return ("+" if n > 0 else "") + fmt_k(n)


def pct(v):
    x = jround((v or 0) * 1000) / 10
    return (str(int(x)) if x == int(x) else str(x)) + "%"


def clamp(v, a, b):
    return max(a, min(b, v))


def annuity(P, r, n):
    if n <= 0:
        return P
    if r == 0:
        return P / n
    return P * r / (1 - (1 + r) ** -n)


def when(m):
    """Энэ сараас m сарын дараах огноо."""
    t = date.today()
    y, mo = divmod(t.month - 1 + m, 12)
    return f"{t.year + y} оны {mo + 1}-р сар"


# ---------------------------------------------------------------------------
# Залилан шалгах
# ---------------------------------------------------------------------------

def scam_rule_tuples():
    """Админы «Залилангийн дүрэм» → zalilan.engine-ийн хэлбэр [(regex, жин, тайлбар, төрөл)]."""
    return [(r["pattern"], int(r["weight"] or 0), r["message"] or "", r.get("typ") or None)
            for r in store.scam_rules() if r["active"]]


def check_scam(text: str):
    """Мессежийг «Залилан шалгах» модулийн хөдөлгүүрээр (админы дүрэм + холбоос, и-мэйлийн шинжилгээ) шалгана.
    AI туслахын check_scam хэрэгсэл үүнийг ашиглана."""
    from zalilan import engine
    r = engine.check_scam(text, scam_rule_tuples())
    return {"lv": r["lv"], "score": r["score"], "why": r["why"],
            "types": [t["name"] for t in r["types"]],
            "links": [{"host": l["host"], "lv": l["lv"]} for l in r["links"]]}


# ---------------------------------------------------------------------------
# ЗМС-ийн эрсдэлийн оноо (v3 scorecard): хувьсагч бүрийн харуулах утга, шалтгааны текст
# ---------------------------------------------------------------------------

def _p(v):
    return f"{jround(v * 100)}%"


V3_TEXT = {
    "new6": (lambda v: str(v), lambda v: f"Сүүлийн 6 сард {v} шинэ зээл авсан"),
    "worst12_max": (lambda v: f"{v} хоног", lambda v: f"Сүүлийн 12 сард {v} хоног хүртэл хэтэрсэн"),
    "dti": (lambda v: _p(v), lambda v: f"Сарын төлбөр орлогын {_p(v)}"),
    "n_overdue_now": (lambda v: str(v), lambda v: f"Одоо {v} зээл хугацаа хэтэрсэн"),
    "line_util": (lambda v: "карт, шугам байхгүй" if v < 0 else _p(v), lambda v: f"Карт, шугамын лимитийн {_p(max(v, 0))}-ийг ашигласан"),
    "n_closed5": (lambda v: "мэдээлэлгүй" if v is None else str(v), lambda v: f"5 жилд {v} зээл л хаасан (зээлийн түүх богино)"),
    "bal_inc": (lambda v: f"{v:.1f} сар", lambda v: f"Нийт үлдэгдэл {v:.1f} сарын орлоготой тэнцүү"),
    "n_nbfi": (lambda v: str(v), lambda v: f"{v} ББСБ, апп зээлтэй"),
}

BANDS = {"A": ("ok", "Маш бага эрсдэл"), "B": ("ok", "Бага эрсдэл"), "C": ("md", "Дунд эрсдэл"),
         "D": ("hi", "Өндөр эрсдэл"), "E": ("hi", "Маш өндөр эрсдэл")}


def band_of(s):
    c = WM["score_cuts"]  # 5 бүлэг: Бага … Өндөр эрсдэл → A … E
    return "A" if s >= c[0] else "B" if s >= c[1] else "C" if s >= c[2] else "D" if s >= c[3] else "E"


def pd_of(s):
    return 1 / (1 + math.exp((s - OFF) / FAC))


# ---------------------------------------------------------------------------
# Зээлийн жин: 5 түвшин (оноо биш, орлоготой харьцуулсан ачаа).
# v3: ЗМС-ийн зээлээс 8 хувьсагч (model/fe.py-тэй ижил томъёо) → WoE бүлэг → z = b0 + Σ β·WoE →
# PD = σ(z) → түвшин (PD зааг) ба 300–850 оноо. «Чулуу» = хувьсагчийн ангилал (6), нөлөө = хамгийн сайн бүлгээс илүү log-odds.
# Түвшний нэр, зүйрлэл, өнгө, мессежийг админ (settings.weight_levels) удирдана.
# ---------------------------------------------------------------------------

def _sig(z):
    return 1 / (1 + math.exp(-z))


WV = {v["key"]: v for v in WM["variables"]}
W_FAC = WM["pdo"] / math.log(2)
W_OFF = WM["score0"] - W_FAC * math.log(WM["odds0"])
# Боломжит z-ийн хүрээ (жингийн тэнцвэрийн өнцөгт)
W_ZMIN = WM["intercept"] + sum(v["beta"] * min(v["woe"]) for v in WM["variables"])
W_ZMAX = WM["intercept"] + sum(v["beta"] * max(v["woe"]) for v in WM["variables"])


def woe_bin(key, x):
    """weight_model.apply_woe-тэй ижил: searchsorted(edges, x, side='left'), сүүлчийн зааг = ∞."""
    v = WV[key]
    return min(sum(1 for e in v["edges"] if e is not None and x > e), len(v["woe"]) - 1)


def weight_level(pd):
    return len([c for c in WM["pd_cuts"] if pd >= c])


def weight_score(z):
    return jround(clamp(W_OFF - W_FAC * z, 300, 850))


def _pw(x, pts):
    """Хэсэгчилсэн шугаман интерполяц."""
    for i in range(1, len(pts)):
        (x0, y0), (x1, y1) = pts[i - 1], pts[i]
        if x <= x1:
            return y0 + (y1 - y0) * clamp((x - x0) / (x1 - x0), 0, 1)
    return pts[-1][1]


STONE_COLORS = ["#ff9f5a", "#e3b341", "#c98b6a", "#f06a6a"]


# ---------------------------------------------------------------------------
# Зан төлөвийн төрлийн дүрэм — model/segmentation.py-тай ижил эрэмбэ, босго.
# Эхний таарсан нь үндсэн төрөл. Нэр, тайлбарыг админ (segments хүснэгт) удирдана.
# ---------------------------------------------------------------------------

SEG_TESTS = [
    ("C", lambda c: c["drop"], lambda c: ["Сүүлийн 3 сард орлого буурсан гэж тэмдэглэсэн"]),
    ("O", lambda c: c["b"]["maxOd"] >= 30 or c["b"]["c30"] >= 2,
     lambda c: [x for x in [f"Одоо {c['b']['maxOd']} хоног хэтэрсэн зээлтэй" if c["b"]["maxOd"] >= 30 else "",
                            f"12 сард {c['b']['c30']} зээл 30+ хоног хэтэрсэн" if c["b"]["c30"] >= 2 else ""] if x]),
    ("B", lambda c: c["b"]["lenders"] >= 4 or (c["b"]["nb"] >= 2 and c["b"]["new6"] >= 2) or c["m"]["dti"] > 0.7,
     lambda c: [x for x in [f"{c['b']['lenders']} зээлдүүлэгчтэй" if c["b"]["lenders"] >= 4 else "",
                            f"{c['b']['nb']} ББСБ/апп зээлтэй, 6 сард {c['b']['new6']} шинэ зээл" if c["b"]["nb"] >= 2 and c["b"]["new6"] >= 2 else "",
                            f"Өр, орлогын харьцаа {pct(c['m']['dti'])}" if c["m"]["dti"] > 0.7 else ""] if x]),
    ("A", lambda c: c["m"]["dti"] >= 0.45 and c["m"]["cash"] <= 0.03 * c["m"]["inc"],
     lambda c: [f"Өр, орлогын харьцаа {pct(c['m']['dti'])}", f"Сарын үлдэгдэл {fmt_k(c['m']['cash'])}"]),
    ("D", lambda c: c["m"]["inc"] > 0 and c["m"]["e"]["risk"] / c["m"]["inc"] > 0.03,
     lambda c: [f"Бооцоо, тоглоомд орлогын {pct(c['m']['e']['risk'] / c['m']['inc'])}"]),
    ("E", lambda c: (c["m"]["inc"] > 0 and c["m"]["e"]["want"] / c["m"]["inc"] > 0.25) or (c["b"]["util"] is not None and c["b"]["util"] > 0.8),
     lambda c: [x for x in [f"«Хүсэл» зарлага орлогын {pct(c['m']['e']['want'] / c['m']['inc'])}" if c["m"]["inc"] and c["m"]["e"]["want"] / c["m"]["inc"] > 0.25 else "",
                            f"Картын {jround(c['b']['util'] * 100)}%-ийг ашигласан" if c["b"]["util"] is not None and c["b"]["util"] > 0.8 else ""] if x]),
    ("F", lambda c: c["m"]["inc"] > 0 and c["m"]["e"]["family"] / c["m"]["inc"] > 0.1,
     lambda c: [f"Гэр бүлд орлогын {pct(c['m']['e']['family'] / c['m']['inc'])}"]),
    ("S", lambda c: True, lambda c: ["Эрсдэлийн дүрмүүдийн аль нь ч таарсангүй"]),
]


class Fin:
    """Нэг хэрэглэгчийн санхүүгийн байдал. app.py хүсэлт бүрт DB-ээс үүсгэнэ.

    profile: {name, income, payday, savings, drop, plan: {strategy, cut, restr: {loan_id: bool}}}
    loans:   [{id, lender, type, bal, rate, months, pay, due, od, opened, worst12, limit, restr}]
    expenses:[{id, k, a, c}]
    """

    def __init__(self, profile, loans, expenses):
        self.p = profile
        self.loans = loans
        self.exp = expenses
        self.plan = profile.get("plan") or {"strategy": "snowball", "cut": 40, "restr": {}}
        self.plan.setdefault("restr", {})
        self.T = C.LOAN_TYPES
        self.L = C.LIMITS
        self._cache = {}

    # --- туслах ---
    def t(self, l):
        return self.T.get(l["type"]) or {"title": l["type"], "short": l["type"], "r48": "no", "bureau": True}

    @property
    def bloans(self):
        """ЗМС-д бүртгэгддэг зээлүүд. Хувь хүнээс авсан г.м. бүртгэлгүй зээл ЗМС-ийн оноо, жинд орохгүй."""
        return [l for l in self.loans if self.t(l).get("bureau", True)]

    def r48ok(self, l):
        r = self.t(l)["r48"]
        return r == "yes" or (r == "ask" and l["months"] >= 6 and l["bal"] >= self.L["restr_min_bal"])

    def align_days(self, due):
        return (due - (self.p.get("payday") or 25)) % 30

    def misaligned(self, l):
        a = self.align_days(l["due"])
        return a < 1 or a > 10

    def restr_on(self, l):
        return bool(self.plan["restr"].get(str(l["id"])))

    @property
    def ready(self):
        return bool(self.loans) and (self.p.get("income") or 0) > 0

    def exp_t(self):
        t = {"need": 0, "want": 0, "risk": 0, "family": 0}
        for e in self.exp:
            t[e["c"]] = t.get(e["c"], 0) + (e["a"] or 0)
        t["all"] = t["need"] + t["want"] + t["risk"] + t["family"]
        return t

    # --- эрүүл мэндийн оноо ---
    def metrics_from(self, loans, inc, living, savings, ess):
        act = [l for l in loans if l["bal"] > 0]
        pay = sum(l["pay"] for l in act)
        dti = pay / inc if inc > 0 else 0
        cash = inc - pay - living
        lenders = len({l["lender"] for l in act})
        od = max([0] + [l.get("od") or 0 for l in act])
        buf = savings / ess if ess > 0 else 0
        lv = [20, 20, 15, 10, 5]
        parts = [
            {"k": "Өр, орлогын харьцаа", "v": 20 * clamp((0.9 - dti) / 0.6, 0, 1), "d": pct(dti)},
            {"k": "Сарын мөнгөн урсгал", "v": 20 * clamp((cash / inc if inc > 0 else -1) + 0.15, 0, 0.3) / 0.3, "d": fmt_k(cash)},
            {"k": "Зээлдүүлэгчийн тоо", "v": lv[lenders] if lenders < len(lv) else 0, "d": str(lenders)},
            {"k": "Хугацаа хэтрэлт", "v": 20 if od == 0 else 8 if od < 30 else 0, "d": f"{od} хоног"},
            {"k": "Нөөц мөнгө", "v": 20 * clamp(buf / 3, 0, 1), "d": f"{jround(buf * 10) / 10:g} сар"},
        ]
        return {"pay": pay, "dti": dti, "cash": cash, "lenders": lenders, "od": od, "buf": buf,
                "parts": parts, "score": jround(sum(p["v"] for p in parts))}

    def M(self):
        if "M" not in self._cache:
            e = self.exp_t()
            inc = self.p.get("income") or 0
            m = self.metrics_from(self.loans, inc, e["all"], self.p.get("savings") or 0, e["need"] + e["family"])
            m["e"], m["inc"] = e, inc
            self._cache["M"] = m
        return self._cache["M"]

    # --- эрсдэлийн дохио ---
    def alerts(self):
        m, L, a = self.M(), self.L, []
        if m["cash"] < 0:
            a.append({"lv": "hi", "t": f"Сар бүр {fmt_k(-m['cash'])} дутаж байна", "d": "Энэ зөрүүг шинэ апп зээлээр нөхвөл өр улам өсөх эргүүлэг үүснэ."})
        if m["dti"] > L["dti_nbfi"]:
            a.append({"lv": "hi", "t": f"Өр, орлогын харьцаа {pct(m['dti'])}", "d": f"Банкны хязгаар {pct(L['dti_bank'])}, ББСБ-ынх {pct(L['dti_nbfi'])}. Цалингийнхаа талаас илүүг зээлд төлж байна."})
        elif m["dti"] > L["dti_bank"]:
            a.append({"lv": "md", "t": f"Өр, орлогын харьцаа {pct(m['dti'])}", "d": f"Банкны {pct(L['dti_bank'])}-ийн хязгаараас давсан."})
        odl = next((l for l in self.loans if l["od"] > 0 and l["bal"] > 0), None)
        if odl:
            a.append({"lv": "hi", "t": f"{odl['lender']}: {odl['od']} хоног хэтэрсэн", "d": "30 хоногоос хэтэрвэл зээлийн түүх, оноонд тань сөргөөр бүртгэгдэнэ. Эхэлж үүнийг барагдуулна."})
        apps = [l for l in self.loans if l["type"] == "app" and l["bal"] > 0]
        if apps:
            r = max(l["rate"] for l in apps)
            a.append({"lv": "md", "t": f"{len(apps)} апп зээл, сарын {r:g}% хүүтэй", "d": f"Жилээр бодвол ~{pct((1 + r / 100) ** 12 - 1)} — таны хамгийн үнэтэй өр."})
        mis = [l for l in self.loans if l["bal"] > 0 and self.misaligned(l)]
        if mis:
            a.append({"lv": "md", "t": f"{len(mis)} зээлийн төлбөр цалингаас өмнө төлөгдөнө", "d": "Төлбөрийн өдрийг цалин орсны дараах 1–7 хоногт шилжүүлбэл хугацаа хэтрэлтээс сэргийлнэ."})
        if m["e"]["risk"] > 0:
            a.append({"lv": "md", "t": f"Бооцоо, онлайн тоглоомд сард {fmt_k(m['e']['risk'])}", "d": "Сайн дураараа хаах, хязгаар тавихыг санал болгож байна."})
        thin = [l for l in self.loans if l["bal"] > 0 and l["pay"] <= l["bal"] * l["rate"] / 100]
        if thin:
            a.append({"lv": "hi", "t": f"{thin[0]['lender']}: төлбөр хүүгээ ч хаахгүй", "d": "Үлдэгдэл буурахгүй, харин өснө."})
        if m["buf"] < 1:
            a.append({"lv": "lo", "t": "Яаралтай нөөц мөнгөгүй", "d": "Гэнэтийн зардал гарвал дахин зээл авахаас өөр аргагүй болно."})
        return a

    # --- өр хаах симуляц (сар сараар) ---
    def sim(self, base=False, restr=None, strategy="snowball", cut=40):
        key = ("sim", base, tuple(sorted((restr or {}).items())), strategy, cut)
        if key in self._cache:
            return self._cache[key]
        restr = restr or {}
        inc = self.p.get("income") or 0
        e = self.exp_t()
        living = e["all"] if base else e["need"] + e["family"] + e["want"] * (1 - cut / 100)
        n_months, restr_n, nd_rate = self.L["sim_months"], self.L["restr_months"], self.L["new_debt_rate"] / 100
        ls = []
        for l in self.loans:
            if l["bal"] <= 0:
                continue
            x = {"id": l["id"], "lender": l["lender"], "type": l["type"], "bal": float(l["bal"]),
                 "r": l["rate"] / 100, "pay": float(l["pay"]), "od": 0}
            if not base and restr.get(str(l["id"])) and self.r48ok(l):
                x["pay"] = annuity(x["bal"], x["r"], restr_n)
            ls.append(x)
        nd, sav, ti, short, free = 0.0, float(self.p.get("savings") or 0), 0.0, 0, None
        paid, ser, snap = {}, [], None

        def debt():
            return sum(x["bal"] for x in ls) + nd

        ser.append({"m": 0, "d": debt(), "s": sav})
        for m in range(1, n_months + 1):
            av = inc - living
            for x in ls:
                if x["bal"] > 0:
                    i = x["bal"] * x["r"]
                    ti += i
                    x["bal"] += i
            if nd > 0:
                i = nd * nd_rate
                ti += i
                nd += i
            for x in ls:
                if x["bal"] > 0:
                    p = min(x["pay"], x["bal"])
                    x["bal"] -= p
                    av -= p
                    if x["bal"] < 1:
                        x["bal"] = 0
                        paid.setdefault(x["id"], m)
            if av < 0:
                nd += -av
                if not base:
                    short += 1
                av = 0
            else:
                if nd > 0:
                    p = min(nd, av)
                    nd -= p
                    av -= p
                if not base:
                    keyf = (lambda x: x["bal"]) if strategy == "snowball" else (lambda x: (-x["r"], x["bal"]))
                    for x in sorted([x for x in ls if x["bal"] > 0], key=keyf):
                        if av <= 0:
                            break
                        p = min(x["bal"], av)
                        x["bal"] -= p
                        av -= p
                        if x["bal"] < 1:
                            x["bal"] = 0
                            paid.setdefault(x["id"], m)
                sav += av
            if nd < 1:
                nd = 0
            ser.append({"m": m, "d": debt(), "s": sav})
            if debt() < 1 and free is None:
                free = m
            if m == 12:
                snap = self.metrics_from([dict(x) for x in ls], inc, living, sav, e["need"] + e["family"])
        out = {"ser": ser, "free": free, "ti": ti, "short": short, "paid": paid, "snap": snap, "living": living}
        self._cache[key] = out
        return out

    def sim_plan(self, strategy=None):
        P = self.plan
        return self.sim(restr=P["restr"], strategy=strategy or P["strategy"], cut=P["cut"])

    def cmp48(self, l):
        r, n48 = l["rate"] / 100, self.L["restr_months"]
        p = annuity(l["bal"], r, n48)
        if l["months"] > 0:
            n = l["months"]
        else:
            try:
                n = math.ceil(math.log(l["pay"] / (l["pay"] - l["bal"] * r)) / math.log(1 + r))
            except (ValueError, ZeroDivisionError):
                n = 0
        now, nw = l["pay"] * n - l["bal"], p * n48 - l["bal"]
        return {"n": n, "p": p, "save": l["pay"] - p, "now": now, "nw": nw, "extra": nw - now}

    # --- ЗМС-ийн эрсдэлийн оноо ---
    def bureau(self):
        bl = self.bloans
        act = [l for l in bl if l["bal"] > 0]
        cards = [l for l in act if l["type"] == "card" and (l.get("limit") or 0) > 0]
        return {
            "lenders": len({l["lender"] for l in act}),
            "nb": len([l for l in act if l["type"] in ("app", "nbfi")]),
            "maxOd": max([0] + [l.get("od") or 0 for l in act]),
            "c30": len([l for l in bl if (l.get("worst12") or 0) >= 30]),
            "new6": len([l for l in bl if l.get("opened") is not None and l["opened"] <= 6]),
            "oldest": max([0] + [l.get("opened") or 0 for l in bl]),
            "util": (sum(l["bal"] for l in cards) / sum(l["limit"] for l in cards)) if cards else None,
            "restr": any(l.get("restr") for l in bl),
        }

    def risk(self):
        """ЗМС-ийн эрсдэлийн оноо = v3 scorecard (weigh()-тэй нэг z). parts[].p = хамгийн сайн бүлгээс алдсан оноо (≤ 0)."""
        if "risk" not in self._cache:
            W = self.weigh()
            parts = []
            for k, v in WV.items():
                val = W["x"].get(k)
                if val is None:
                    p, bn = 0, None
                else:
                    bn = woe_bin(k, val)
                    p = jround(-FAC * v["beta"] * (v["woe"][bn] - min(v["woe"])))
                d, why = V3_TEXT.get(k, (str, str))
                parts.append({"k": k, "bin": bn, "n": v["label"], "d": d(val), "p": p,
                              "why": why(val) if val is not None else ""})
            reasons = sorted([x for x in parts if x["p"] < 0], key=lambda x: x["p"])[:3]
            self._cache["risk"] = {"score": W["score"], "pd": W["pd"], "band": band_of(W["score"]),
                                   "parts": parts, "reasons": reasons, "b": self.bureau()}
        return self._cache["risk"]

    def gain(self, k, to):
        """Хувьсагч k-г `to` утгатай болговол оноо хэдээр өсөх (v3)."""
        v, cur = WV[k], self.weigh()["x"].get(k)
        if cur is None:
            return 0
        return jround(-FAC * v["beta"] * (v["woe"][woe_bin(k, to)] - v["woe"][woe_bin(k, cur)]))

    def part(self, k):
        return next(p for p in self.risk()["parts"] if p["k"] == k)

    # --- зээлийн жин ---
    def weigh(self):
        if "weigh" in self._cache:
            return self._cache["weigh"]
        # ЗМС-ийн үлдэгдэлтэй өөрийн зээл (хамтран зээлдэгчийнх орохгүй). Үлдэгдэл 0 шугамыг хаагдсан гэж үзнэ.
        L = [l for l in self.bloans if not l.get("cob") and l["bal"] > 0]
        inc = self.p.get("income") or 1
        bal = sum(l["bal"] for l in L)
        mo = bal / inc
        cards = [l for l in L if (l.get("limit") or 0) > 0]  # карт + зээлийн шугам (лимит = анх олгосон)
        lim = sum(l["limit"] for l in cards)
        closed5 = self.p.get("closed5")  # None = лавлагаа оруулаагүй → тооцохгүй (WoE 0)
        x = {  # model/fe.py-тэй ижил тодорхойлолт
            "new6": len([l for l in L if l.get("opened") is not None and l["opened"] <= 6]),
            "worst12_max": max([l.get("worst12") or 0 for l in L] or [0]),
            "dti": sum(l["pay"] for l in L) / inc,
            "n_overdue_now": len([l for l in L if (l.get("od") or 0) > 0]),
            "line_util": sum(l["bal"] for l in cards) / lim if lim else -1.0,
            "n_closed5": closed5,
            "bal_inc": mo,
            "n_nbfi": len([l for l in L if l["type"] in ("nbfi", "app")]),
        }
        z, eff = WM["intercept"], {}
        for k, v in WV.items():
            if x.get(k) is None:
                continue
            w = v["woe"][woe_bin(k, x[k])]
            z += v["beta"] * w
            eff[v["cat"]] = eff.get(v["cat"], 0) + v["beta"] * (w - min(v["woe"]))  # хамгийн сайн бүлгээс илүү
        span = {}
        for v in WV.values():
            span[v["cat"]] = span.get(v["cat"], 0) + v["beta"] * (max(v["woe"]) - min(v["woe"]))
        od_n, w12 = x["n_overdue_now"], x["worst12_max"]
        meta = {
            "late": ("Хоцорсон төлбөр", f"{od_n} зээл одоо хэтэрсэн, 12 сарын дээд хэтрэлт {w12} хоног" if od_n or w12 else "Хоцорсон төлбөр алга",
                     "Хоцорсон төлбөрийг бусдаас түрүүлж барагдуулах", "loans"),
            "fast": ("Шинэ зээл", f"Сүүлийн 6 сард {x['new6']} шинэ зээл", "Ирэх 6 сард шинэ зээл авахгүй байх", "plan"),
            "dti": ("Сарын дарамт", f"Сарын төлбөр орлогын {pct(x['dti'])}", "Бүтцийн өөрчлөлтөөр сарын төлбөрөө бууруулах", "plan"),
            "size": ("Өрийн хэмжээ", f"Нийт {fmt_k(bal)} = {mo:.1f} сарын орлого" + (f", карт, шугамын {pct(x['line_util'])}-ийг ашигласан" if lim else ""),
                     "Илүү гарсан мөнгийг өндөр хүүтэй өрөнд, картын ашиглалтыг 30%-иас доош", "plan"),
            "count": ("ББСБ, апп зээл", f"{x['n_nbfi']} ББСБ/апп зээл", "ББСБ, апп зээлээ түрүүлж хааж цөөлөх", "plan"),
            "hist": ("Зээлийн түүх", f"5 жилд {closed5} зээл хаасан" if closed5 is not None else "Лавлагаа оруулаагүй тул тооцоогүй",
                     "Одоогийн зээлүүдээ хугацаанд нь хааж түүхээ сайжруулах", "loans"),
        }
        st = [{"k": k, "n": n, "d": d, "fix": f, "go": g, "c": eff.get(k, 0),
               "v": clamp(4 * eff.get(k, 0) / span[k], 0, 4) if span.get(k) else 0}
              for k, (n, d, f, g) in meta.items() if k in span]
        pd = _sig(z)
        top = max(st, key=lambda s: s["c"])
        pd_if = _sig(z - top["c"])
        W = {"st": st, "w": clamp(4.4 * (z - W_ZMIN) / (W_ZMAX - W_ZMIN), 0, 4.4), "lv": weight_level(pd),
             "pd": pd, "score": weight_score(z), "x": x,
             "top": top, "pd_if": pd_if, "lv_if": weight_level(pd_if), "score_if": weight_score(z - top["c"]),
             "days": jround(clamp(self.M()["dti"], 0, 1) * 22), "mo": mo, "bal": bal}
        # Жингийн SVG геометр: тавган дээрх чулуунууд (нөлөөгөөр нь том)
        a = W["w"] / 4 * 16
        W["angle"], W["dy"] = a, 120 * math.sin(a * math.pi / 180)
        stones = [s for s in sorted(st, key=lambda s: -s["c"]) if s["c"] > 0.03]
        rr = [7 + s["c"] * 7 for s in stones]
        tw = sum(r * 2 - 3 for r in rr) + 3
        k = min(1, 74 / tw)
        x, rocks = -tw * k / 2, []
        for i, r0 in enumerate(rr):
            r = r0 * k
            rocks.append({"cx": x + r, "cy": -r * 0.72, "rx": r, "ry": r * 0.72, "fill": STONE_COLORS[i % 4]})
            x += r * 2 - 3 * k
        W["rocks"] = rocks
        self._cache["weigh"] = W
        return W

    def weight_json(self):
        W, lv = self.weigh(), C.WEIGHT_LEVELS
        return {"level": lv[W["lv"]]["k"], "metaphor": lv[W["lv"]]["t"], "credit_score_300_850": W["score"],
                "pd_90plus_12m": round(W["pd"], 3), "score_if_heaviest_removed": W["score_if"],
                "model": "v3 WoE scorecard",
                "stones": [{"name": s["n"], "weight_0_4": round(s["v"], 1), "ml_effect": round(s["c"], 2), "detail": s["d"]} for s in W["st"]],
                "heaviest": W["top"]["n"], "workdays_for_debt_of_22": W["days"]}

    # --- зан төлөвийн төрөл ---
    def ctx(self):
        return {"m": self.M(), "b": self.bureau(), "r": self.risk(), "drop": bool(self.p.get("drop"))}

    def segment(self):
        if "seg" not in self._cache:
            c, names = self.ctx(), C.SEGMENTS
            hits = [s for s in SEG_TESTS if s[0] != "S" and s[1](c)]
            main = hits[0] if hits else SEG_TESTS[-1]
            info = names.get(main[0], {"name": main[0], "description": ""})
            self._cache["seg"] = {"k": main[0], "n": info["name"], "d": info["description"], "why": main[2](c),
                                  "tags": [names.get(s[0], {"name": s[0]})["name"] for s in hits[1:]],
                                  "tagKeys": [s[0] for s in hits[1:]]}
        return self._cache["seg"]

    # --- зөвлөмж ---
    def recommend(self):
        if "rec" in self._cache:
            return self._cache["rec"]
        c, sg, meta = self.ctx(), self.segment(), C.REC_RULES
        out = []
        for rid, types, cond, text, why in REC_LOGIC:
            r = meta.get(rid)
            if not r or not r["active"]:
                continue
            try:
                if not cond(self, c):
                    continue
                t, w = text(self, c), why(self, c)
            except (StopIteration, ValueError, ZeroDivisionError, KeyError, IndexError, TypeError):
                continue
            score = r["pri"] + (15 if sg["k"] in types else 0) + (5 if any(x in types for x in sg["tagKeys"]) else 0)
            out.append({"id": rid, "cat": r["cat"], "pri": r["pri"], "cond": r["cond"], "types": types,
                        "score": score, "t": t, "w": w, "fit": sg["k"] in types,
                        "steps": r.get("steps") or [], "go": r.get("go") or ""})
        out.sort(key=lambda x: -x["score"])
        self._cache["rec"] = out
        return out

    # --- AI хэрэгслийн JSON ---
    def profile_json(self):
        m, sg, r = self.M(), self.segment(), self.risk()
        return {
            "income": m["inc"], "payday": self.p.get("payday"), "savings": self.p.get("savings") or 0,
            "monthly_debt_payment": jround(m["pay"]), "dti_pct": jround(m["dti"] * 1000) / 10,
            "monthly_cashflow": jround(m["cash"]), "debt_weight": self.weight_json(),
            "segment": sg["n"],
            "segment_evidence": sg["why"], "secondary_types": sg["tags"],
            "personal_recommendations": [{"id": x["id"], "text": x["t"], "why": x["w"]} for x in self.recommend()[:5]],
            "expenses": {k: jround(m["e"][k2]) for k, k2 in (("need", "need"), ("want", "want"), ("risky", "risk"), ("family", "family"))},
            "loans": [{"id": l["id"], "lender": l["lender"], "type": self.t(l)["title"], "balance": jround(l["bal"]),
                       "monthly_rate_pct": l["rate"], "monthly_payment": jround(l["pay"]), "months_left": l["months"],
                       "due_day": l["due"], "overdue_days": l["od"], "restructure_48": self.t(l)["r48"],
                       "in_credit_bureau": bool(self.t(l).get("bureau", True))} for l in self.loans],
            "alerts": [a["t"] for a in self.alerts()],
            "bureau_risk": {"score": r["score"], "band": r["band"], "pd_12m_90plus_pct": jround(r["pd"] * 1000) / 10,
                            "reasons": [x["why"] for x in r["reasons"]]},
        }

    def plan_json(self, strategy=None, restructure=None, cut=None):
        strategy = strategy if strategy in ("snowball", "avalanche") else self.plan["strategy"]
        cut = clamp(float(cut), 0, 70) if cut is not None else self.plan["cut"]
        if restructure is None:
            rs = self.plan["restr"]
        else:
            rs = {str(l["id"]): True for l in self.loans if restructure and self.t(l)["r48"] == "yes"}
        s = self.sim(restr=rs, strategy=strategy, cut=cut)
        order = sorted(self.loans, key=lambda l: s["paid"].get(l["id"], 99))
        return {"strategy": strategy, "restructure_bank_loans_48m": bool(restructure), "want_cut_pct": cut,
                "debt_free": when(s["free"]) if s["free"] else "60 сард багтахгүй",
                "total_interest": jround(s["ti"]), "shortfall_months": s["short"],
                "payoff_order": [{"lender": l["lender"], "paid_off": when(s["paid"][l["id"]]) if l["id"] in s["paid"] else "—"} for l in order],
                "score_after_12m": s["snap"]["score"] if s["snap"] else None}

    def compare_restructure(self):
        out = []
        for l in self.loans:
            if self.r48ok(l):
                c = self.cmp48(l)
                out.append({"lender": l["lender"], "eligible": self.t(l)["r48"], "pay_now": jround(l["pay"]),
                            "pay_48m": jround(c["p"]), "interest_now": jround(c["now"]), "interest_48m": jround(c["nw"])})
        return out

    # --- дүрмийн хариулт (AI-гүй горим) ---
    def rule_answer(self, q):
        m, P = self.M(), self.plan
        pj = self.plan_json(P["strategy"], None, P["cut"])
        if re.search(r"эхэлж|дараалал|аль зээл", q, re.I):
            o = "\n".join(f"{i + 1}. {x['lender']} — {x['paid_off']}" for i, x in enumerate(pj["payoff_order"][:3]))
            odl = next((l for l in self.loans if l["od"] > 0), None)
            pre = f"Эхлээд {odl['lender']}-ийн {odl['od']} хоногийн хэтрэлтийг барагдуулаарай — 30 хоногоос хэтэрвэл зээлийн түүхэнд муугаар бүртгэгдэнэ.\n\n" if odl else ""
            meth = "жижгээс нь" if P["strategy"] == "snowball" else "өндөр хүүтэйгээс"
            return f"{pre}Таны сонгосон «{meth}» аргаар хаагдах дараалал:\n{o}\n\nӨрөөс бүрэн гарах: {pj['debt_free']}. Дараагийн алхам: «Төлөвлөгөө» хэсэгт хоёр аргын нийт хүүг харьцуулаарай."
        if re.search(r"48|сунгалт|бүтц", q, re.I):
            c = "\n".join(f"• {l['lender']}: сард {fmt_k(l['pay'])} → {fmt_k(self.cmp48(l)['p'])}, нийт хүү +{fmt_k(self.cmp48(l)['extra'])}"
                          for l in self.loans if self.t(l)["r48"] == "yes")
            tail = (f"Одоо сар бүр {fmt_k(-m['cash'])} дутаж байгаа тул сунгалт энэ дутагдлыг арилгахад тусална. Гэхдээ нийт төлөх хүү нэмэгдэнэ."
                    if m["cash"] < 0 else "Та одоо төлбөрөө дийлж байгаа тул сунгалт шаардлагагүй байж магадгүй.")
            return f"Таны банкны зээлүүд:\n{c}\n\n{tail} Шийдвэрийг банк гаргана. Дараагийн алхам: «Төлөвлөгөө» → «Хүсэлтийн загвар»."
        if re.search(r"дута|энэ сар", q, re.I):
            head = fmt_k(-m["cash"]) + " дутах төлөвтэй." if m["cash"] < 0 else "дутагдал алга."
            return (f"Энэ сард {head}\n• Шинэ апп зээл бүү ав — сарын 4–4.5% хүүтэй.\n"
                    f"• «Хүсэл» зарлагаа {P['cut']:g}% танавал {fmt_k(m['e']['want'] * P['cut'] / 100)} хэмнэнэ.\n"
                    "• Цалингаас өмнө төлөгдөх зээлийнхээ төлөх өдрийг шилжүүлэх хүсэлт гарга.\n"
                    "• Дийлэхгүй бол зээлдүүлэгчтэйгээ төлбөрөө хоцрохоос өмнө ярь.\n"
                    "Дараагийн алхам: өнөөдөр «Төсөв» хэсэгт зарлагынхаа хязгаарыг тогтоо.")
        if re.search(r"апп зээл|шинэ зээл|зээл ав", q, re.I):
            return (f"Шинэ апп зээл авахыг зөвлөхгүй. Таны өр, орлогын харьцаа {pct(m['dti'])} байгаа бөгөөд апп зээлийн "
                    "сарын 4.5% хүү жилээр ~70% болно. Энэ нь дараа сарын дутагдлыг улам томруулна.\n"
                    "Оронд нь: зарлага танах, 48 сарын сунгалтын хүсэлт, хүн зөвлөхтэй ярих. Дараагийн алхам: «Төлөвлөгөө» хэсгийг нээ.")
        return "Энэ асуултад AI холболтгүйгээр хариулж чадахгүй байна. Доорх бэлэн асуултуудаас сонгоно уу эсвэл хүн зөвлөхтэй холбогдоорой."

    # --- банкинд өгөх хүсэлт ---
    def letter(self):
        ls = [l for l in self.loans if self.restr_on(l) and self.r48ok(l) and l["bal"] > 0]
        if not ls:
            return "Сунгалт хийх зээлээ сонгоно уу."
        by = {}
        for l in ls:
            by.setdefault(l["lender"], []).append(l)
        n48, out = self.L["restr_months"], []
        for lender, arr in by.items():
            loans_txt = ", ".join(f"{self.t(l)['title'].lower()} (гэрээ №______, үлдэгдэл {fmt(l['bal'])})" for l in arr)
            pays = "\n".join(f"Сарын төлбөр: {fmt(l['pay'])} → хүсэж буй {fmt(self.cmp48(l)['p'])}" for l in arr)
            out.append(f"{lender}-ийн зээлийн албанд\n\nХҮСЭЛТ\n\nБи {self.p.get('name') or '__________'} (РД: __________) нь "
                       f"танай байгууллагаас авсан {loans_txt}-ийн эргэн төлөлтөд санхүүгийн хүндрэл тулгарч байна. "
                       "Иймд Монголбанкны Мөнгөний бодлогын хорооны 2026 оны 11 дүгээр сарын 3-ны шийдвэрийн дагуу нэмэлт "
                       f"зээл авахгүйгээр зээлийн хугацааг {n48} сар хүртэл сунгаж, бүтцийн өөрчлөлт хийж өгнө үү.\n\n"
                       f"Хүндрэлийн шалтгаан: __________\n{pays}\nНийт хүүгийн зардал нэмэгдэхийг ойлгосон болно.\n\n"
                       "Хавсралт: цалингийн тодорхойлолт, зээлийн мэдээллийн лавлагаа\nОгноо: ________   Гарын үсэг: ________")
        return "\n\n— — —\n\n".join(out)

    # --- графикийн өгөгдөл ---
    def chart(self):
        base, full = self.sim(base=True)["ser"], self.sim_plan()
        n = clamp((full["free"] or 48) + 12, 24, len(base) - 1)
        return {"n": n, "base": [jround(p["d"]) for p in base[:n + 1]],
                "debt": [jround(p["d"]) for p in full["ser"][:n + 1]],
                "sav": [jround(p["s"]) for p in full["ser"][:n + 1]]}


# ---------------------------------------------------------------------------
# Зөвлөмжийн дүрмийн логик: (id, тохирох төрлүүд, нөхцөл, текст, тайлбар)
# Ангилал, ач холбогдол, идэвхийг админ (rec_rules хүснэгт) удирдана.
# ---------------------------------------------------------------------------

def _apps(F):
    return sorted([l for l in F.loans if l["type"] == "app" and l["bal"] > 0], key=lambda x: -x["rate"])


def _r48banks(F):
    return [l for l in F.loans if l["bal"] > 0 and F.t(l)["r48"] == "yes"]


def _cards(F):
    cs = [l for l in F.loans if l["type"] == "card" and l["bal"] > 0 and (l.get("limit") or 0) > 0]
    return sum(l["limit"] for l in cs), sum(l["bal"] for l in cs)


REC_LOGIC = [
    ("R01", ["O", "C"], lambda F, c: c["b"]["maxOd"] > 0,
     lambda F, c: (lambda l: f"{l['lender']}-ийн {l['od']} хоногийн хэтрэлтийг түрүүлж төл")(sorted([x for x in F.loans if x["bal"] > 0 and x["od"] > 0], key=lambda x: -x["od"])[0]),
     lambda F, c: f"30, 90 хоногийн босгыг давбал ЗМС-д муугаар бүртгэгдэнэ. Хэтрэлтгүй болбол оноо ~+{F.gain('n_overdue_now', 0)}"),
    ("R02", ["C"], lambda F, c: c["drop"],
     lambda F, c: "Орлого буурснаа зээлдүүлэгчиддээ эрт мэдэгд",
     lambda F, c: "Эрт мэдэгдвэл төлбөрийн хуваарь өөрчлөх, сунгах боломж их байдаг"),
    ("R03", ["A", "B"], lambda F, c: c["m"]["cash"] < 0,
     lambda F, c: f"Сарын {fmt_k(-c['m']['cash'])} дутагдлаа шинэ зээлээр бүү нөх",
     lambda F, c: "Дутагдлыг апп зээлээр нөхөх нь дараа сарын төлбөрийг өсгөж эргүүлэг үүсгэдэг"),
    ("R09", ["D"], lambda F, c: c["m"]["inc"] > 0 and c["m"]["e"]["risk"] / c["m"]["inc"] > 0.03,
     lambda F, c: f"Бооцоо, тоглоомын сарын {fmt_k(c['m']['e']['risk'])}-ийг зогсоо",
     lambda F, c: f"Энэ нь жилд {fmt_k(c['m']['e']['risk'] * 12)} — өрийн төлбөрт шилжүүлж болох мөнгө"),
    ("R04", ["B"], lambda F, c: c["b"]["nb"] >= 2 or c["b"]["new6"] >= 2,
     lambda F, c: "Ирэх 6 сард шинэ зээл бүү ав",
     lambda F, c: f"6 сард {c['b']['new6']} шинэ зээл ({F.part('new6')['p']} оноо), {c['b']['nb']} ББСБ/апп зээл ({F.part('n_nbfi')['p']} оноо)"),
    ("R05", ["B", "A"], lambda F, c: bool(_apps(F)),
     lambda F, c: f"{_apps(F)[0]['lender']}-г (сарын {_apps(F)[0]['rate']:g}%) түрүүлж хаа",
     lambda F, c: f"Жилээр бодвол ~{pct((1 + _apps(F)[0]['rate'] / 100) ** 12 - 1)} — хамгийн үнэтэй өр"),
    ("R06", ["A", "B", "C", "O"], lambda F, c: c["m"]["dti"] >= F.L["dti_bank"] and bool(_r48banks(F)),
     lambda F, c: f"Банкны {len(_r48banks(F))} зээлээ {F.L['restr_months']} сар болго: сард +{fmt_k(sum(F.cmp48(l)['save'] for l in _r48banks(F)))}",
     lambda F, c: f"Нийт хүү ~+{fmt_k(sum(F.cmp48(l)['extra'] for l in _r48banks(F)))} нэмэгдэнэ; хэвийн төлж чадвал шаардлагагүй"),
    ("R07", ["B"], lambda F, c: c["b"]["lenders"] >= 4,
     lambda F, c: f"Жижиг зээлүүдээ хааж, зээлдүүлэгчээ {c['b']['lenders']}-аас 3 болго",
     lambda F, c: f"ББСБ/апп зээл 1 болбол оноо ~+{F.gain('n_nbfi', 1)}"),
    ("R15", ["O"], lambda F, c: c["b"]["c30"] >= 1 and c["b"]["maxOd"] == 0,
     lambda F, c: "Цалингийн өдрөөр автомат төлбөр тохируул",
     lambda F, c: f"12 сард {c['b']['c30']} удаа 30+ хоног хэтэрсэн нь онооны хасалттай хэвээр"),
    ("R08", ["A"], lambda F, c: any(l["bal"] > 0 and F.misaligned(l) for l in F.loans),
     lambda F, c: f"{len([l for l in F.loans if l['bal'] > 0 and F.misaligned(l)])} зээлийн төлөх өдрийг цалингийн дараа болго",
     lambda F, c: "Цалингаас өмнө төлөгдөх нь жижиг хэтрэлт, апп зээлийн гол шалтгаан"),
    ("R10", ["E"], lambda F, c: c["b"]["util"] is not None and c["b"]["util"] > 0.8,
     lambda F, c: (lambda lim, bal: f"Картын үлдэгдлээ {fmt_k(bal - lim * 0.8)}-аар бууруулж лимитийн 80%-аас доош оруул")(*_cards(F)),
     lambda F, c: f"50% болбол оноо ~+{F.gain('line_util', 0.5)}; 20%-иас доош бол ~+{F.gain('line_util', 0.2)}"),
    ("R11", ["E"], lambda F, c: c["m"]["inc"] > 0 and c["m"]["e"]["want"] / c["m"]["inc"] > 0.25,
     lambda F, c: f"Гадуур хоол, худалдаанд 7 хоногт {fmt_k(c['m']['e']['want'] * 0.7 / 4.3)} хязгаар тавь",
     lambda F, c: f"Одоо орлогын {pct(c['m']['e']['want'] / c['m']['inc'])}; 30% танавал сард {fmt_k(c['m']['e']['want'] * 0.3)} чөлөөлөгдөнө"),
    ("R12", ["F"], lambda F, c: c["m"]["inc"] > 0 and c["m"]["e"]["family"] / c["m"]["inc"] > 0.1,
     lambda F, c: f"Гэр бүлд өгөх {fmt_k(c['m']['e']['family'])}-ээ төсөвтөө урьдчилж тусга",
     lambda F, c: "Төлөвлөгдөөгүй туслалцаа сарын дутагдлын гол шалтгаан болдог"),
    ("R13", ["S", "A", "E", "F"], lambda F, c: c["m"]["buf"] < 1 and c["m"]["cash"] > 0,
     lambda F, c: f"Цалин орохоор {fmt_k(min(c['m']['cash'], c['m']['inc'] * 0.1))}-ийг хадгаламж руу шилжүүл",
     lambda F, c: f"Нөөц {jround(c['m']['buf'] * 10) / 10:g} сар — гэнэтийн зардал гарвал дахин зээлд орно"),
    ("R16", ["O", "C"], lambda F, c: c["b"]["restr"],
     lambda F, c: "Дахин сунгуулахаас өмнө зөвлөхтэй ярилц",
     lambda F, c: f"Бүтцийн өөрчлөлт онооноос {-jround(_pt('restructured', 'yes'))} хасаж байна"),
    ("R14", ["S"], lambda F, c: c["m"]["cash"] > 0 and c["m"]["dti"] < F.L["dti_bank"],
     lambda F, c: (lambda h: f"Илүүдлийнхээ хагасаар {h['lender']}-ийн (сарын {h['rate']:g}%) зээлийг хугацаанаас өмнө төл" if h else "Нөөцөө 3 сарын зардалд хүргэ")(
         next(iter(sorted([l for l in F.loans if l["bal"] > 0], key=lambda x: -x["rate"])), None)),
     lambda F, c: "Өндөр хүүтэй зээлийг эрт хаавал нийт хүү хамгийн их хэмнэгдэнэ"),
]


# ---------------------------------------------------------------------------
# ЗМС-ийн лавлагааны мөр → Тэнцвэрийн зээл (AI зөвхөн хүснэгтийн утгыг уншина, тооцоог энд хийнэ)
# ---------------------------------------------------------------------------

def _date(v):
    try:
        return date.fromisoformat(str(v)[:10]) if v else None
    except ValueError:
        return None


def months_between(a, b):
    """a-аас b хүртэлх бүтэн сар (b < a бол сөрөг)."""
    return (b.year - a.year) * 12 + b.month - a.month - (1 if b.day < a.day else 0)


def _num(v, default=0.0):
    try:
        return float(str(v).replace(",", "").replace(" ", "")) if v not in (None, "", "-") else default
    except ValueError:
        return default


def report_to_loans(rows, today=None):
    """Лавлагааны түүхий мөрүүдийг идэвхтэй зээл болгоно.

    Дүрэм:
    - Үлдэгдэл 0 эсвэл «Төлөгдсөн огноо»-той → хаагдсан, оруулахгүй.
    - Хамтран зээлдэгчээр орсон нээлттэй зээл → «(хамтран)» тэмдэгтэйгээр оруулна; хэрэглэгч
      өөрөө төлдөггүй бол жагсаалтаас хасахыг сануулна (co_borrower_active).
    - MNT-ээс өөр валют → оруулахгүй (тоог буцаана).
    - Төрөл: [Банк] + карт → card, [Банк] + цалин → bank_salary, бусад банк → bank_consumer;
      [ББСБ] + апп зээлдүүлэгч (settings.app_lenders) → app, бусад ББСБ → nbfi.
    - Үлдсэн сар = төлөгдөх огноо − лавлагааны огноо (≥ 1). Олгосноос хойш сар = лавлагааны огноо − олгосон огноо.
    - Хүү: лавлагаанд ихэвчлэн 0.0 гардаг → 0 бол төрлийн анхны хүү; 6-аас их бол жилийнх гэж үзээд /12.
    - Хугацаа хэтэрсэн «Тийм» боловч хоног байхгүй бол 1 хоног (хэрэглэгч засна).
    """
    T = C.LOAN_TYPES
    apps = [a.lower() for a in (store.setting("app_lenders") or [])]
    loans, skipped = [], {"closed": 0, "closed_own": 0, "co_borrower": 0, "co_borrower_active": [], "currency": 0}
    for r in rows:
        bal = _num(r.get("balance"))
        ref = _date(r.get("report_date")) or today or date.today()
        lender = (r.get("lender") or "Зээлдүүлэгч").strip()
        # Үлдэгдэл 0 (шугам, карт ч) → хаагдсан гэж үзнэ (хэрэглэгчийн шийдвэр 2026-12-12). Шугам/картын лимит = анх олгосон.
        revolving = any(w in (r.get("product") or "").lower() for w in ("карт", "шугам"))
        if bal <= 0 or _date(r.get("closed")):
            skipped["closed"] += 1
            if r.get("section") != "co_borrower":
                skipped["closed_own"] += 1  # загварын n_closed5 (5 жилд хаасан өөрийн зээл)
            continue
        if (r.get("currency") or "MNT").upper() not in ("MNT", "ТӨГРӨГ", "₮"):
            skipped["currency"] += 1
            continue
        if r.get("section") == "co_borrower":
            skipped["co_borrower"] += 1
            skipped["co_borrower_active"].append({"lender": lender, "balance": bal})
            lender = lender[:29] + " (хамтран)"  # оруулна; хэрэглэгч өөрөө төлдөггүй бол жагсаалтаас хасна
        product, kind = (r.get("product") or "").lower(), r.get("lender_kind")
        if kind == "bank":
            type_ = "card" if "карт" in product else "bank_salary" if "цалин" in product else "bank_consumer"
        elif kind == "nbfi":
            type_ = "app" if any(a in lender.lower() for a in apps) else "nbfi"
        else:
            type_ = "nbfi"
        if type_ not in T:
            type_ = "bank_consumer"
        mat, opened = _date(r.get("maturity")), _date(r.get("opened"))
        months = 0 if type_ == "card" else max(1, months_between(ref, mat)) if mat else 12
        rate = _num(r.get("rate"))
        rate = rate / 12 if rate > 6 else rate
        rate = rate or T[type_]["default_rate"]
        od = int(_num(r.get("overdue_days"))) or (1 if r.get("overdue") in (True, "true", "Тийм", "тийм") else 0)
        loans.append({"lender": lender[:40], "type": type_, "bal": bal, "rate": round(rate, 2), "months": months,
                      "od": od, "opened": max(0, months_between(opened, ref)) if opened else 24, "worst12": od,
                      "limit": _num(r.get("original")) if revolving else 0,
                      "cob": r.get("section") == "co_borrower"})
    return loans, skipped


def default_pay(type_, bal, rate, months):
    """Сарын төлбөрийг оруулаагүй бол тооцох."""
    if type_ == "card" or not months:
        return jround(max(bal * 0.05, min(bal, 50000)))
    return jround(annuity(bal, rate / 100, months))
