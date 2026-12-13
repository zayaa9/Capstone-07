"""«Зөвлөгөө» цэс: гарын авлагын блокийг аюулгүй харуулах, админд энгийн текстээр засах.

Блок (advice_guides.blocks JSON): {"type": p|h|ul|ol|ex|tip|warn|tbl, "value": str | [str] | [[str]]}

Админы текст хэлбэр (блок бүрийг хоосон мөрөөр тусгаарлана):
    Энгийн догол мөр
    ## Дэд гарчиг
    - цэгтэй жагсаалтын мөр            (мөр бүр «- »-ээр)
    1. дугаартай жагсаалтын мөр        (мөр бүр «1. », «2. » …)
    > Жишээ: …   > Зөвлөгөө: …   > Анхаар: …
    | толгой | толгой |                 (хүснэгт: мөр бүр «|»-ээр, эхний мөр толгой)
Текстэд зөвхөн <b>…</b> тэмдэглэгээ ажиллана, бусад HTML энгийн текст болж харагдана.
"""
import re
from datetime import datetime, timedelta, timezone

from markupsafe import Markup, escape

BOXES = {"ex": "Жишээ", "tip": "Зөвлөгөө", "warn": "Анхаар"}
BOX_TITLES = {"ex": "Жишээ", "tip": "Бидний зөвлөгөө", "warn": "Анхаараарай"}
_BOX_RE = re.compile(r"^>\s*(Жишээ|Зөвлөгөө|Анхаар)\s*:\s*(.*)$", re.S)
_OL_RE = re.compile(r"^\d+\.\s+")
UB = timezone(timedelta(hours=8))


def rich(text) -> Markup:
    """Текстийг escape хийгээд зөвхөн <b>, </b>-г сэргээнэ (админы контент → HTML)."""
    s = str(escape(text or ""))
    return Markup(s.replace("&lt;b&gt;", "<b>").replace("&lt;/b&gt;", "</b>"))


def safe_url(url: str) -> str:
    """Зөвхөн http(s) холбоос (javascript: г.м.-ээс хамгаална)."""
    url = (url or "").strip()
    return url if re.match(r"^https?://", url, re.I) else ""


def daily_index(n: int, now: datetime | None = None) -> int:
    """Өдрийн зөвлөгөөний дугаар: Улаанбаатарын цагаар жилийн өдөр % n."""
    if not n:
        return 0
    now = now or datetime.now(UB)
    return now.timetuple().tm_yday % n


# ---------------------------------------------------------------------------
# Блок ↔ админы текст
# ---------------------------------------------------------------------------

def to_text(blocks: list) -> str:
    out = []
    for b in blocks or []:
        t, v = b.get("type"), b.get("value")
        if t == "h":
            out.append(f"## {v}")
        elif t == "ul":
            out.append("\n".join(f"- {x}" for x in v))
        elif t == "ol":
            out.append("\n".join(f"{i}. {x}" for i, x in enumerate(v, 1)))
        elif t in BOXES:
            out.append(f"> {BOXES[t]}: {v}")
        elif t == "tbl":
            out.append("\n".join("| " + " | ".join(row) + " |" for row in v))
        else:
            out.append(str(v))
    return "\n\n".join(out)


def from_text(text: str) -> list:
    blocks = []
    for chunk in re.split(r"\n\s*\n", (text or "").replace("\r\n", "\n").strip()):
        lines = [ln.strip() for ln in chunk.strip().split("\n") if ln.strip()]
        if not lines:
            continue
        joined = " ".join(lines)
        if len(lines) == 1 and lines[0].startswith("## "):
            blocks.append({"type": "h", "value": lines[0][3:].strip()})
        elif all(ln.startswith("- ") for ln in lines):
            blocks.append({"type": "ul", "value": [ln[2:].strip() for ln in lines]})
        elif all(_OL_RE.match(ln) for ln in lines):
            blocks.append({"type": "ol", "value": [_OL_RE.sub("", ln, count=1).strip() for ln in lines]})
        elif (m := _BOX_RE.match(joined)):
            kind = {v: k for k, v in BOXES.items()}[m.group(1)]
            blocks.append({"type": kind, "value": m.group(2).strip()})
        elif all(ln.startswith("|") for ln in lines):
            rows = [[c.strip() for c in ln.strip("|").split("|")] for ln in lines]
            blocks.append({"type": "tbl", "value": rows})
        else:
            blocks.append({"type": "p", "value": joined})
    return blocks


def links_to_text(links: list) -> str:
    return "\n".join(f"{l.get('title', '')} | {l.get('url', '')}" for l in links or [])


def links_from_text(text: str) -> list:
    out = []
    for ln in (text or "").splitlines():
        title, _, url = ln.rpartition("|")
        title, url = title.strip(), safe_url(url)
        if url:
            out.append({"title": title or url, "url": url})
    return out
