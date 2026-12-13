"""Өгөгдлийн сан: Supabase (Postgres) эсвэл локал SQLite.

DATABASE_URL тохируулсан бол Supabase Postgres руу холбогдоно,
үгүй бол локал `tentsver.db` SQLite файл ашиглана.
"""
import json
import os
import sqlite3
from datetime import datetime

from flask import g, has_app_context

DATABASE_URL = os.environ.get("DATABASE_URL", "").strip()
IS_PG = bool(DATABASE_URL)
DB_PATH = os.environ.get("TENTSVER_DB", os.path.join(os.path.dirname(__file__), "tentsver.db"))

if IS_PG:
    import psycopg
    from psycopg.rows import dict_row

# ХУВИЙН МЭДЭЭЛЛИЙН ДҮРЭМ: хэрэглэгчийн хүснэгтэд зөвхөн зээл, орлого, зарлагатай холбоотой багана байна.
# РД, нэр, ургийн овог, эцэг/эхийн нэр, яс үндэс, хүйс, хаяг, утас, и-мэйл зэрэг багана ХЭЗЭЭ Ч бүү нэм.
# FORBIDDEN_COLUMNS-ийг init() шалгаж, хуучин өгөгдөл байвал NULL болгоно (privacy.py-г үз).
FORBIDDEN_COLUMNS = {"name", "first_name", "last_name", "surname", "register", "register_no", "rd", "ethnicity",
                     "gender", "sex", "address", "phone", "email", "birth_date", "father_name", "mother_name"}

TABLES = [
    # --- Хэрэглэгчийн өгөгдөл (uid = хөтчийн нэргүй session ID) ---
    ("loans", """created_at TEXT NOT NULL, uid TEXT NOT NULL, lender TEXT, type TEXT, bal REAL,
        rate REAL, months INTEGER, pay REAL, due INTEGER, od INTEGER, opened INTEGER,
        worst12 INTEGER, card_limit REAL, restr INTEGER DEFAULT 0, cob INTEGER DEFAULT 0"""),
    ("expenses", "created_at TEXT NOT NULL, uid TEXT NOT NULL, name TEXT, amount REAL, cls TEXT, sort INTEGER DEFAULT 0"),
    ("chats", "created_at TEXT NOT NULL, uid TEXT NOT NULL, role TEXT, content TEXT, rule INTEGER DEFAULT 0"),
    ("ai_reports", "created_at TEXT NOT NULL, uid TEXT NOT NULL, kind TEXT, content TEXT"),
    ("advisor_requests", "created_at TEXT NOT NULL, uid TEXT NOT NULL, segment TEXT, note TEXT, status TEXT DEFAULT 'new'"),
    # Хэрэглэгчийн бүртгэл: зөвхөн нэвтрэх нэр + нууц үгийн hash. И-мэйл, утас, жинхэнэ нэр ХАДГАЛАХГҮЙ.
    # username_key = нэвтрэх нэрийн casefold() (Python): SQLite-ийн lower() кирилл үсгийг жижигрүүлдэггүй тул
    ("users", """created_at TEXT NOT NULL, uid TEXT NOT NULL, username TEXT NOT NULL, username_key TEXT,
        password_hash TEXT NOT NULL,
        last_login TEXT, failed INTEGER DEFAULT 0, locked_until TEXT, active INTEGER DEFAULT 1"""),
    # «Залилан шалгах» (zalilan/): хэрэглэгчийн шалгалтын түүх ба залилангийн мэдээлэл.
    # target = шалгасан/мэдээлсэн дугаар, данс, домэйн (залилагчийнх), хэрэглэгчийн хувийн мэдээлэл биш.
    # Мэдээллийн дэлгэцийн зургийг ХАДГАЛАХГҮЙ; note-ийг privacy.scrub()-аар цэвэрлэнэ.
    ("scam_checks", "created_at TEXT NOT NULL, uid TEXT NOT NULL, kind TEXT, target TEXT, display TEXT, level TEXT, score INTEGER, ts REAL"),
    ("scam_reports", "created_at TEXT NOT NULL, uid TEXT NOT NULL, kind TEXT, target TEXT, note TEXT, ts REAL"),
    # --- Контент (админ удирдана) ---
    ("scam_rules", "pattern TEXT NOT NULL, weight INTEGER DEFAULT 1, message TEXT, sort INTEGER DEFAULT 0, active INTEGER DEFAULT 1, typ TEXT"),
    # «Зөвлөгөө» цэс: өдрийн зөвлөгөө, мэдээ
    ("advice_tips", "text TEXT NOT NULL, sort INTEGER DEFAULT 0, active INTEGER DEFAULT 1"),
    ("advice_news", "label TEXT, title TEXT NOT NULL, summary TEXT, url TEXT, source TEXT, sort INTEGER DEFAULT 0, active INTEGER DEFAULT 1"),
]

KEYED_TABLES = [
    ("profiles", "uid", """created_at TEXT, updated_at TEXT, income REAL DEFAULT 0,
        payday INTEGER DEFAULT 25, savings REAL DEFAULT 0, income_drop INTEGER DEFAULT 0,
        consent TEXT, plan TEXT, source TEXT, report_loaded INTEGER DEFAULT 0, income_other REAL DEFAULT 0, closed5 INTEGER"""),
    ("loan_types", "key", "title TEXT, short TEXT, r48 TEXT, default_rate REAL, bureau INTEGER DEFAULT 1, sort INTEGER DEFAULT 0"),
    ("samples", "key", """name TEXT, description TEXT, income REAL, payday INTEGER, savings REAL,
        income_drop INTEGER DEFAULT 0, loans TEXT, expenses TEXT, sort INTEGER DEFAULT 0,
        active INTEGER DEFAULT 1"""),
    ("segments", "key", "name TEXT, description TEXT, sort INTEGER DEFAULT 0"),
    ("rec_rules", "key", "cat TEXT, pri INTEGER, cond TEXT, active INTEGER DEFAULT 1, steps TEXT, go TEXT"),
    ("settings", "key", "value TEXT"),
    # «Зөвлөгөө» цэс: гарын авлагын ангилал ба гарын авлага (blocks, links = JSON)
    ("advice_cats", "key", "name TEXT, subtitle TEXT, tile_bg TEXT, tile_fg TEXT, sort INTEGER DEFAULT 0"),
    ("advice_guides", "key", """cat TEXT, title TEXT, subtitle TEXT, read_minutes INTEGER DEFAULT 3,
        blocks TEXT, links TEXT, sort INTEGER DEFAULT 0, active INTEGER DEFAULT 1"""),
]


INDEXES = [
    "CREATE UNIQUE INDEX IF NOT EXISTS users_username_key ON users (username_key);",
    "CREATE UNIQUE INDEX IF NOT EXISTS users_uid ON users (uid);",
    "CREATE INDEX IF NOT EXISTS scam_checks_uid ON scam_checks (uid, id);",
    "CREATE INDEX IF NOT EXISTS scam_reports_target ON scam_reports (kind, target);",
    "CREATE UNIQUE INDEX IF NOT EXISTS scam_reports_once ON scam_reports (uid, kind, target);",
]


def schema_sql(pg: bool = IS_PG, indexes: bool = True) -> str:
    pk = "BIGSERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT"
    out = []
    for name, cols in TABLES:
        out.append(f"CREATE TABLE IF NOT EXISTS {name} (id {pk}, {cols});")
    for name, key, cols in KEYED_TABLES:
        out.append(f"CREATE TABLE IF NOT EXISTS {name} ({key} TEXT PRIMARY KEY, {cols});")
    if indexes:
        out.extend(INDEXES)
    if pg:
        # Supabase-ийн нийтийн REST API (anon key)-аар хүснэгтэд хандахыг хаана.
        # Апп өөрөө postgres эрхээр холбогддог тул RLS түүнд нөлөөлөхгүй.
        for name, *_ in TABLES + KEYED_TABLES:
            out.append(f"ALTER TABLE {name} ENABLE ROW LEVEL SECURITY;")
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Холболт
# ---------------------------------------------------------------------------

def pg_params(url: str = DATABASE_URL) -> dict:
    """Postgres холболтын URL-ийг (хэрэглэгч, нууц үг, хост, порт, db) задлах.

    Нууц үгэнд @ : / ( ) зэрэг тэмдэгт байсан ч (URL-encode хийгээгүй) зөв ажиллана:
    хэрэглэгч/нууц үгийг хамгийн сүүлийн '@'-ээр, хэрэглэгчийг эхний ':'-ээр салгана.
    """
    from urllib.parse import unquote
    rest = url.split("://", 1)[1]
    creds, _, hostpart = rest.rpartition("@")
    user, _, password = creds.partition(":")
    hostport, _, dbname = hostpart.partition("/")
    dbname = dbname.split("?", 1)[0] or "postgres"
    host, _, port = hostport.partition(":")
    if "%" in password:
        password = unquote(password)
    return {"host": host, "port": int(port or 5432), "user": unquote(user),
            "password": password, "dbname": dbname}


def _connect():
    if IS_PG:
        # prepare_threshold=None: Supabase-ийн transaction pooler (6543 порт)-тэй нийцүүлэх
        return psycopg.connect(**pg_params(), autocommit=True, prepare_threshold=None,
                               row_factory=dict_row, connect_timeout=10, sslmode="require")
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    return c


_pool = None


def _get_pool():
    """Postgres холболтыг дахин ашиглах pool (хүсэлт бүрт шинэ SSL холболт үүсгэхгүй)."""
    global _pool
    if _pool is None:
        from psycopg_pool import ConnectionPool
        _pool = ConnectionPool(
            kwargs={**pg_params(), "autocommit": True, "prepare_threshold": None,
                    "row_factory": dict_row, "connect_timeout": 10, "sslmode": "require"},
            min_size=1, max_size=int(os.environ.get("DB_POOL_MAX", 5)),
            max_idle=300, check=ConnectionPool.check_connection, open=True,
        )
        import atexit
        atexit.register(_pool.close)
    return _pool


def _conn():
    """Хүсэлт бүрт нэг холболт (Flask g), бусад үед шинэ холболт."""
    if has_app_context():
        if "db" not in g:
            g.db = _get_pool().getconn() if IS_PG else _connect()
        return g.db, False
    return _connect(), True


def close(_exc=None):
    c = g.pop("db", None) if has_app_context() else None
    if c is None:
        return
    if IS_PG:
        _get_pool().putconn(c)
    else:
        c.close()


def _sql(sql: str) -> str:
    return sql.replace("?", "%s") if IS_PG else sql


def query(sql: str, params=()) -> list[dict]:
    c, temp = _conn()
    try:
        cur = c.execute(_sql(sql), list(params))
        rows = cur.fetchall() if cur.description else []
        if not IS_PG:
            c.commit()
        return [dict(r) for r in rows]
    finally:
        if temp:
            c.close()


def one(sql: str, params=()):
    rows = query(sql, params)
    return rows[0] if rows else None


def _existing_columns(c, table):
    if IS_PG:
        rows = c.execute("SELECT column_name AS name FROM information_schema.columns "
                         "WHERE table_schema = current_schema() AND table_name = %s",  # Supabase: auth.users-ийг андуурахгүй
                         [table]).fetchall()
        return {r["name"] for r in rows}
    return {r[1] for r in c.execute(f"PRAGMA table_info({table})").fetchall()}


def migrate(c):
    """Хуучин өгөгдлийн санд шинэ баганыг нэмж, хориотой (хувийн) баганын утгыг арилгана."""
    # expenses.name = зарлагын ангиллын нэр («Хоол хүнс»), хүний нэр биш → шалгалтаас хасна
    user_tables = ({n for n, _ in TABLES} | {"profiles"}) - {"expenses", "scam_rules", "advice_tips", "advice_news"}
    for name, *rest in TABLES + KEYED_TABLES:
        spec = rest[-1]
        have = _existing_columns(c, name)
        for part in spec.replace("\n", " ").split(","):
            col = part.strip()
            if col and col.split()[0] not in have and "PRIMARY KEY" not in col and "NOT NULL" not in col:
                c.execute(f"ALTER TABLE {name} ADD COLUMN {col}")
        if name in user_tables:
            for bad in sorted(have & FORBIDDEN_COLUMNS):
                c.execute(f"UPDATE {name} SET {bad} = NULL WHERE {bad} IS NOT NULL")


def init():
    c = _connect()
    try:
        # Индексийг migrate-ийн дараа: хуучин DB-д шинэ багана (username_key) эхлээд нэмэгдэх ёстой
        if IS_PG:
            c.execute(schema_sql(True, indexes=False))
        else:
            c.executescript(schema_sql(False, indexes=False))
        migrate(c)
        for r in c.execute("SELECT id, username FROM users WHERE username_key IS NULL").fetchall():
            rid, name = (r["id"], r["username"]) if IS_PG else (r[0], r[1])
            c.execute(_sql("UPDATE users SET username_key = ? WHERE id = ?"), [name.casefold(), rid])
        for ix in INDEXES:
            c.execute(ix)
        if not IS_PG:
            c.commit()
    finally:
        c.close()


# ---------------------------------------------------------------------------
# Туслах функцууд
# ---------------------------------------------------------------------------

def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M")


# ---------------------------------------------------------------------------
# SQL injection-ээс хамгаалах: хүснэгт, баганын нэрийг schema-тай тулгана.
# Утгууд үргэлж "?" параметрээр дамжина; f-string-д зөвхөн шалгагдсан нэр орно.
# ---------------------------------------------------------------------------

def _cols(spec: str) -> set:
    return {part.strip().split()[0] for part in spec.replace("\n", " ").split(",") if part.strip()}


COLUMNS = {name: {"id"} | _cols(cols) for name, cols in TABLES}
COLUMNS.update({name: {key} | _cols(cols) for name, key, cols in KEYED_TABLES})
KEYS = {name: "id" for name, _ in TABLES} | {name: key for name, key, _ in KEYED_TABLES}


def _t(table: str) -> str:
    if table not in COLUMNS:
        raise ValueError(f"Үл мэдэгдэх хүснэгт: {table!r}")
    return table


def _c(table: str, *cols: str) -> None:
    bad = [c for c in cols if c not in COLUMNS[_t(table)]]
    if bad:
        raise ValueError(f"{table}: үл мэдэгдэх багана {bad}")


def _w(where: str) -> str:
    """WHERE хэсэг кодонд бичигдсэн байх ёстой; утга нь заавал ? параметрээр."""
    if any(x in where for x in ("'", '"', ";", "--", "/*")):
        raise ValueError("WHERE хэсэгт утгыг шууд бичихгүй, ? параметр ашиглана уу.")
    return where


def insert(table: str, **fields):
    if table in {t for t, cols in TABLES if cols.startswith("created_at")}:
        fields.setdefault("created_at", now())
    _c(table, *fields)
    cols = ", ".join(fields)
    qs = ", ".join("?" for _ in fields)
    ret = KEYS[table]
    row = one(f"INSERT INTO {table} ({cols}) VALUES ({qs}) RETURNING {ret}", list(fields.values()))
    return row[ret] if row else None


def upsert(table: str, key_col: str, **fields):
    _c(table, key_col, *fields)
    cols = ", ".join(fields)
    qs = ", ".join("?" for _ in fields)
    sets = ", ".join(f"{k} = excluded.{k}" for k in fields if k != key_col)
    query(f"INSERT INTO {table} ({cols}) VALUES ({qs}) ON CONFLICT ({key_col}) DO UPDATE SET {sets}",
          list(fields.values()))


def update(table: str, key, key_col: str = "id", **fields):
    _c(table, key_col, *fields)
    sets = ", ".join(f"{k} = ?" for k in fields)
    query(f"UPDATE {table} SET {sets} WHERE {key_col} = ?", [*fields.values(), key])


def recent(table: str, limit: int = 30, where: str = "", params=()):
    return query(f"SELECT * FROM {_t(table)} {_w(where)} ORDER BY id DESC LIMIT ?", [*params, int(limit)])


def get(table: str, key, key_col: str = "id"):
    _c(table, key_col)
    return one(f"SELECT * FROM {table} WHERE {key_col} = ?", (key,))


def delete(table: str, key, key_col: str = "id"):
    _c(table, key_col)
    query(f"DELETE FROM {table} WHERE {key_col} = ?", (key,))


def count(table: str, where: str = "", params=()) -> int:
    return one(f"SELECT COUNT(*) AS n FROM {_t(table)} {_w(where)}", params)["n"]


def mine(table: str, uid: str, limit: int = 500, order: str = "id"):
    """Тухайн хэрэглэгчийн (uid) мөрүүд, эрэмбээр."""
    _c(table, "uid", order)
    return query(f"SELECT * FROM {table} WHERE uid = ? ORDER BY {order}, id LIMIT ?", (uid, int(limit)))


def delete_mine(table: str, uid: str):
    _c(table, "uid")
    query(f"DELETE FROM {table} WHERE uid = ?", (uid,))


def dumps(v):
    return json.dumps(v, ensure_ascii=False)


def loads(v, default=None):
    if v is None or v == "":
        return default
    if isinstance(v, (list, dict)):
        return v
    try:
        return json.loads(v)
    except (TypeError, ValueError):
        return default
