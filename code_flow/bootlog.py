"""Import the real dispatch order from a DEBUG boot (serial) log.

Recognised lines (EDK2 DebugLib output):
  Loading PEIM at 0x... EntryPoint=0x... Name.efi
  Loading driver at 0x... EntryPoint=0x... Name.efi
  Loading PEIM 9B3ADA4F-AE56-4C24-8DEA-F03B7558AE50
  Loading driver 9B3ADA4F-AE56-4C24-8DEA-F03B7558AE50
"""

import re
import sqlite3

from code_flow import platforms
from code_flow.paths import ToolError, read_text, write_json

NAME = re.compile(r"Loading (PEIM|driver|SMM driver|MM driver)\b.*?([\w.-]+)\.efi", re.I)
GUID = re.compile(r"Loading (PEIM|driver|SMM driver|MM driver)\s+([0-9A-Fa-f]{8}-[0-9A-Fa-f-]{27})")


def parse(text):
    order, seen = [], set()
    for line in text.splitlines():
        match = NAME.search(line) or GUID.search(line)
        if match:
            key = match[2].upper() if "-" in match[2] and len(match[2]) == 36 else match[2]
            if key not in seen:
                seen.add(key)
                order.append(key)
    return order


def apply_order(conn, order):
    """Rewrite dispatch rows: modules seen in the log first (log order), then the rest as before."""
    by_key = {}
    for row in conn.execute("SELECT d.module, n.name, n.attrs FROM dispatch d JOIN nodes n ON n.id = d.module"):
        by_key.setdefault(row[1].lower(), row[0])
        guid = re.search(r'"guid": "([0-9A-F-]{36})"', row[2] or "")
        if guid:
            by_key.setdefault(guid[1], row[0])
    rows = conn.execute("SELECT seq, phase, fv, module, source FROM dispatch ORDER BY seq").fetchall()
    info = {r[3]: r for r in rows}
    logged = []
    for key in order:
        mid = by_key.get(key.lower()) or by_key.get(key)
        if mid and mid not in logged:
            logged.append(mid)
    rest = [r[3] for r in rows if r[3] not in logged]
    conn.execute("DELETE FROM dispatch")
    for seq, mid in enumerate(logged + rest, 1):
        _, phase, fv, _, source = info[mid]
        conn.execute("INSERT INTO dispatch VALUES(?,?,?,?,?)",
                     (seq, phase, fv, mid, "bootlog" if mid in logged else source))
    return len(logged)


def import_log(data, name, log_path):
    order = parse(read_text(log_path))
    if not order:
        raise ToolError("NO_DISPATCH_LINES", "log 裡找不到 `Loading PEIM` / `Loading driver` 這類的行。")
    write_json(platforms.folder(data, name) / "bootlog.json", {"order": order})
    db = platforms.db_path(data, name)
    matched = None
    if db.exists():
        conn = sqlite3.connect(db)
        try:
            with conn:
                matched = apply_order(conn, order)
        finally:
            conn.close()
    return {"logModules": len(order), "matched": matched}
