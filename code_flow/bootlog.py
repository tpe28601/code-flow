"""Import the real dispatch order from a DEBUG boot (serial) log.

Recognised lines (EDK2 DebugLib output):
  Loading PEIM at 0x... EntryPoint=0x... Name.efi
  Loading driver at 0x... EntryPoint=0x... Name.efi
  Loading PEIM 9B3ADA4F-AE56-4C24-8DEA-F03B7558AE50
  Loading driver 9B3ADA4F-AE56-4C24-8DEA-F03B7558AE50
"""

from pathlib import Path
import re
import sqlite3

from code_flow import platforms
from code_flow.paths import IndexLock, ToolError, read_text, write_json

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
    """Rewrite dispatch rows: within each boot phase, the modules seen in the log come first (log order),
    then that phase's other modules as before. A module the log never loaded stays in its own phase
    (0.6.0: they all went after the last DXE driver, PEI ones included)."""
    from code_flow.sources import PHASES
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
    place = {mid: k for k, mid in enumerate(logged)}
    rank = {p: i for i, p in enumerate(PHASES)}
    before = {r[3]: k for k, r in enumerate(rows)}
    merged = sorted(info, key=lambda mid: (rank.get(info[mid][1], 9), 0 if mid in place else 1,
                                           place.get(mid, before[mid])))
    conn.execute("DELETE FROM dispatch")
    for seq, mid in enumerate(merged, 1):
        _, phase, fv, _, source = info[mid]
        conn.execute("INSERT INTO dispatch VALUES(?,?,?,?,?)",
                     (seq, phase, fv, mid, "bootlog" if mid in place else source))
    return len(logged)


def import_log(data, name, log_path=None, text=None, label=None):
    """Use a DEBUG boot log as the dispatch order. The order is saved (`bootlog.json`, applied again by
    every later index run) and applied to a copy of the current index that then replaces it, so readers
    keep a consistent file (0.6.0: the open index was rewritten in place)."""
    import shutil
    import time
    from code_flow.indexer import finish
    if text is None:
        text = read_text(log_path)
        label = label or Path(log_path).name
    order = parse(text)
    if not order:
        raise ToolError("NO_DISPATCH_LINES", "log 裡找不到 `Loading PEIM` / `Loading driver` 這類的行。")
    base = platforms.folder(data, name)
    record = platforms.get(data, name)
    with IndexLock(base, "bootlog"):
        write_json(base / "bootlog.json", {"order": order, "name": label or "",
                                           "importedAt": time.strftime("%Y-%m-%d %H:%M:%S")})
        db = platforms.db_path(data, name)
        matched = None
        if db.exists():
            tmp = base / f"flow-bootlog-{time.time_ns()}.db.tmp"
            shutil.copyfile(db, tmp)
            try:
                conn = sqlite3.connect(tmp)
                try:
                    with conn:
                        matched = apply_order(conn, order)
                finally:
                    conn.close()
                finish(db, keep=record.get("limits", {}).get("keep_dbs", 2), tmp=tmp)
            finally:
                tmp.unlink(missing_ok=True)
    return {"logModules": len(order), "matched": matched}


def clear_log(data, name):
    """Stop using a boot log as the order: takes effect at the next index run."""
    path = platforms.folder(data, name) / "bootlog.json"
    existed = path.exists()
    path.unlink(missing_ok=True)
    return {"cleared": existed}
