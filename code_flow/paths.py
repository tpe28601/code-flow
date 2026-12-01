"""Data directory selection, errors and atomic JSON writes."""

import json
import os
from pathlib import Path
import re
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TOOL_ID = "code-flow"


class ToolError(Exception):
    def __init__(self, code, message, exit_code=3, **detail):
        super().__init__(message)
        self.code = code
        self.exit_code = exit_code
        self.detail = detail


def data_dir(override=None):
    if override:
        return Path(override).expanduser().resolve()
    if os.environ.get("DEVTOOLBOX_DATA"):
        return (Path(os.environ["DEVTOOLBOX_DATA"]) / TOOL_ID).resolve()
    local = os.environ.get("LOCALAPPDATA")
    if not local:
        raise ToolError("MISSING_LOCALAPPDATA", "Set LOCALAPPDATA or use --data-dir.", 5)
    return (Path(local) / "DevToolbox" / TOOL_ID).resolve()


def valid_name(name):
    if (not isinstance(name, str) or not re.fullmatch(r"[\w][\w .-]{0,63}", name)
            or name.endswith((".", " "))):
        raise ToolError("INVALID_NAME", "名稱只能用英數、底線、點、空白與連字號（最多 64 字）。")
    return name


def read_json(path, default=None):
    try:
        return json.loads(Path(path).read_text(encoding="utf-8"))
    except FileNotFoundError:
        return default
    except (ValueError, UnicodeError) as exc:
        raise ToolError("INVALID_JSON", f"Invalid JSON in {Path(path).name}.") from exc


def replace_file(tmp, path, wait=2.0):
    """os.replace with retries: on Windows an open reader (SQLite, antivirus) blocks replacement."""
    deadline = time.monotonic() + wait
    delay = 0.05
    while True:
        try:
            os.replace(tmp, path)
            return
        except PermissionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 1.0)


def write_json(path, value):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, name = tempfile.mkstemp(dir=path.parent, suffix=".tmp")
    tmp = Path(name)
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as stream:
            json.dump(value, stream, ensure_ascii=False, allow_nan=False, indent=2)
            stream.write("\n")
        replace_file(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def read_text(path):
    """Read a source file as text; EDK2 trees mix UTF-8, UTF-16 (.uni) and cp1252."""
    raw = Path(path).read_bytes()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        return raw.decode("utf-16", errors="replace")
    if raw.startswith(b"\xef\xbb\xbf"):
        return raw[3:].decode("utf-8", errors="replace")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        return raw.decode("latin-1")
