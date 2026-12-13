"""SQLite schema and connection helpers."""

import json
from pathlib import Path
import sqlite3

from code_flow.paths import ToolError

SCHEMA = """
CREATE TABLE nodes(
  id TEXT PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, phase TEXT, module TEXT,
  file TEXT, line_start INT, line_end INT, attrs TEXT);
CREATE TABLE edges(
  src TEXT NOT NULL, dst TEXT NOT NULL, kind TEXT NOT NULL, confidence TEXT NOT NULL,
  file TEXT, line INT, snippet TEXT);
CREATE TABLE strings(node TEXT NOT NULL, file TEXT, line INT, text TEXT);
CREATE TABLE dispatch(seq INT, phase TEXT, fv TEXT, module TEXT, source TEXT);
CREATE TABLE copies(module TEXT PRIMARY KEY, inf_name TEXT, other_count INT);
CREATE TABLE unresolved(file TEXT, line INT, name TEXT, reason TEXT);
CREATE TABLE meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE defines(name TEXT, value TEXT, num INT, file TEXT, line INT);
CREATE TABLE sources(file TEXT, module TEXT, status TEXT);
"""
INDEXES = """
CREATE INDEX edges_src ON edges(src, kind);
CREATE INDEX edges_dst ON edges(dst, kind);
CREATE INDEX nodes_name ON nodes(name COLLATE NOCASE);
CREATE INDEX nodes_module ON nodes(module, kind);
CREATE INDEX strings_node ON strings(node);
CREATE INDEX defines_name ON defines(name);
CREATE INDEX defines_num ON defines(num);
CREATE INDEX sources_file ON sources(file);
"""


def sql_int(num):
    """SQLite integers are signed 64-bit. Masks such as 0xFFFFFFFFFFFFFFFFULL are stored as their
    two's-complement value (-1), the same way a lookup converts them; anything wider than 64 bits is NULL."""
    if num is None or num < 0 or num >= 1 << 64:
        return None
    return num - (1 << 64) if num >= 1 << 63 else num


def fts_available(conn):
    try:
        conn.execute("CREATE VIRTUAL TABLE temp._probe USING fts5(x)")
        conn.execute("DROP TABLE temp._probe")
        return True
    except sqlite3.OperationalError:
        return False


def create(path):
    conn = sqlite3.connect(path)
    conn.executescript(SCHEMA)
    return conn


def finalize(conn):
    conn.executescript(INDEXES)
    if fts_available(conn):
        conn.execute("CREATE VIRTUAL TABLE search USING fts5(id UNINDEXED, kind UNINDEXED, text, tokenize='unicode61')")
        conn.execute("INSERT INTO search SELECT id, kind, name FROM nodes")
        conn.execute("INSERT INTO search SELECT node, 'string', text FROM strings")
        conn.execute("INSERT OR REPLACE INTO meta VALUES('fts', '1')")
    else:
        conn.execute("INSERT OR REPLACE INTO meta VALUES('fts', '0')")
    conn.commit()


def open_ro(path):
    if not path.exists():
        raise ToolError("NOT_INDEXED", "這個平台還沒建立索引，請先執行 index。", 1)
    # as_uri() escapes `#`, `?` and `%` in folder names; an f-string URI opened the wrong file (0.6.0).
    conn = sqlite3.connect(Path(path).resolve().as_uri() + "?mode=ro", uri=True, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn


def row_dict(row):
    if row is None:
        return None
    value = dict(row)
    if value.get("attrs"):
        value["attrs"] = json.loads(value["attrs"])
    return value
