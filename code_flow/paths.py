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


def pid_alive(pid):
    """True while process `pid` runs (used for stale lock files)."""
    try:
        pid = int(pid)
    except (TypeError, ValueError):
        return False
    if pid <= 0:
        return False
    if os.name == "nt":
        import ctypes
        handle = ctypes.windll.kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
        if not handle:
            return False
        code = ctypes.c_ulong()
        ctypes.windll.kernel32.GetExitCodeProcess(handle, ctypes.byref(code))
        ctypes.windll.kernel32.CloseHandle(handle)
        return code.value == 259  # STILL_ACTIVE
    try:
        os.kill(pid, 0)
        return True
    except PermissionError:
        return True
    except OSError:
        return False


class IndexLock:
    """One index run (or boot-log import) per platform across every process: the web server, the CLI and
    a second Code Flow window all take `index.lock` in the platform folder (0.6.0). A lock left by a
    process that is gone is taken over."""

    def __init__(self, folder, what="index"):
        self.path = Path(folder) / "index.lock"
        self.what = what
        self.held = False

    def __enter__(self):
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(self.path, os.O_CREAT | os.O_EXCL | os.O_WRONLY)
            except FileExistsError:
                try:
                    info = json.loads(self.path.read_text(encoding="utf-8") or "{}")
                except (OSError, ValueError):
                    info = {}
                if info.get("pid") and pid_alive(info["pid"]) and info["pid"] != os.getpid():
                    raise ToolError("JOB_BUSY", "這個平台正在建立索引（另一個 Code Flow 視窗或 CLI），請等它完成。", 1,
                                    pid=info["pid"], since=info.get("since"))
                if info.get("pid") == os.getpid():
                    raise ToolError("JOB_BUSY", "這個平台正在建立索引。", 1)
                try:
                    self.path.unlink()
                except OSError:
                    pass
                continue
            with os.fdopen(fd, "w", encoding="utf-8") as stream:
                json.dump({"pid": os.getpid(), "what": self.what, "since": time.strftime("%Y-%m-%d %H:%M:%S")}, stream)
            self.held = True
            return self
        raise ToolError("JOB_BUSY", "無法取得索引鎖（index.lock）。", 1)

    def __exit__(self, *exc):
        if self.held:
            try:
                self.path.unlink()
            except OSError:
                pass
            self.held = False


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
