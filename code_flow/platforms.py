"""Platform records: one repo + one build output = one flow database."""

import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import subprocess
import time

from code_flow.paths import IndexLock, ToolError, read_json, valid_name, write_json

DEFAULT_LIMITS = {"max_db_mb": 2048, "max_edges_per_name": 5, "keep_dbs": 2}


def folder(data, name):
    return data / "platforms" / valid_name(name)


POINTER = "current.txt"


def db_path(data, name):
    """The database readers should open. Each index run writes a new `flow-<stamp>.db` and points
    `current.txt` at it, so a reader that still holds the old file never blocks a rebuild (Windows)."""
    base = folder(data, name)
    try:
        current = (base / POINTER).read_text(encoding="utf-8").strip()
    except OSError:
        current = ""
    if current and "/" not in current and "\\" not in current and (base / current).is_file():
        return base / current
    return base / "flow.db"


def parse_defines(items):
    """`["A=1", "B=x/y"]` or `{"A": "1"}` -> dict; same meaning as `build -D NAME=VALUE`."""
    if isinstance(items, dict):
        return {str(k): str(v) for k, v in items.items()}
    out = {}
    for item in items or ():
        key, sep, value = str(item).partition("=")
        if not sep or not re.fullmatch(r"\w+", key.strip()):
            raise ToolError("INVALID_ARGUMENTS", f"--define 要寫成 NAME=VALUE：{item}")
        out[key.strip()] = value.strip()
    return out


def add(data, name, repo, build_dir=None, fdf=None, inf_list=None, overwrite=False, packages_path=None,
        dsc=None, defines=None, image_report=None):
    repo = Path(repo).expanduser().resolve()
    if not repo.is_dir():
        raise ToolError("REPO_NOT_FOUND", f"找不到 repo 資料夾：{repo}")
    if not build_dir and not inf_list:
        raise ToolError("NO_SOURCE", "需要 --build-dir（Build 輸出）或 --inf-list（INF 清單檔）其中一個。")
    record = {"name": valid_name(name), "repo": str(repo), "limits": dict(DEFAULT_LIMITS)}
    for key, value in (("buildDir", build_dir), ("fdf", fdf), ("infList", inf_list), ("dsc", dsc),
                       ("imageReport", image_report)):
        if value:
            path = Path(value).expanduser()
            path = path if path.is_absolute() else repo / path
            if not path.exists():
                raise ToolError("PATH_NOT_FOUND", f"找不到：{path}")
            record[key] = str(path.resolve())
    if packages_path:
        # Same meaning as EDK2 PACKAGES_PATH: folders (relative to repo or absolute), `;` separated.
        items = [p.strip() for p in re.split(r"[;\n]", packages_path) if p.strip()]
        missing = [p for p in items if not (Path(p) if Path(p).is_absolute() else repo / p).is_dir()]
        if missing:
            raise ToolError("PATH_NOT_FOUND", f"packagesPath 找不到：{', '.join(missing)}")
        record["packagesPath"] = items
    if defines:
        record["defines"] = parse_defines(defines)
    target = folder(data, name) / "platform.json"
    if target.exists() and not overwrite:
        raise ToolError("CONFIRM_REQUIRED", f"已經有名為「{name}」的平台，要用新的設定覆蓋它嗎？（CLI 加 --yes）", 4,
                        exists=True)
    old = read_json(target) if target.exists() else None
    if isinstance(old, dict) and isinstance(old.get("limits"), dict):
        record["limits"] = {**DEFAULT_LIMITS, **old["limits"]}
    # When the settings change after an index was built, the list says so (0.6.0).
    record["updatedAt"] = time.strftime("%Y-%m-%d %H:%M:%S")
    write_json(target, record)
    return record


def get(data, name):
    record = read_json(folder(data, name) / "platform.json")
    if not isinstance(record, dict):
        raise ToolError("PLATFORM_NOT_FOUND", f"沒有這個平台：{name}")
    record["limits"] = {**DEFAULT_LIMITS, **record.get("limits", {})}
    return record


def git_dir(repo):
    """The git directory of a repo or a worktree (`.git` is then a file: `gitdir: <path>`)."""
    dot = Path(repo) / ".git"
    if dot.is_dir():
        return dot
    try:
        text = dot.read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return None
    if text.startswith("gitdir:"):
        target = Path(text[7:].strip())
        target = target if target.is_absolute() else (Path(repo) / target)
        return target if target.is_dir() else None
    return None


def git_head(repo):
    """The commit HEAD points at (12 hex digits), reading files only: loose refs, packed-refs, and the
    shared refs of a worktree (`commondir`). "" when it cannot be told (0.6.0: used to return the branch
    name for a packed ref and nothing for a worktree)."""
    gdir = git_dir(repo)
    if gdir is None:
        return ""
    try:
        head = (gdir / "HEAD").read_text(encoding="utf-8", errors="replace").strip()
    except OSError:
        return ""
    if not head.startswith("ref:"):
        return head[:12] if re.fullmatch(r"[0-9a-fA-F]{7,64}", head) else ""
    ref = head[4:].strip()
    dirs = [gdir]
    try:
        common = (gdir / "commondir").read_text(encoding="utf-8").strip()
        dirs.append(gdir / common if not Path(common).is_absolute() else Path(common))
    except OSError:
        pass
    for base in dirs:
        loose = base / ref
        try:
            value = loose.read_text(encoding="utf-8", errors="replace").strip()
            if re.fullmatch(r"[0-9a-fA-F]{7,64}", value):
                return value[:12]
        except OSError:
            pass
        try:
            for line in (base / "packed-refs").read_text(encoding="utf-8", errors="replace").splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1] == ref and re.fullmatch(r"[0-9a-fA-F]{7,64}", parts[0]):
                    return parts[0][:12]
        except OSError:
            pass
    return ""


def git_behind(repo, old, new):
    """Commits from `old` to `new` (git rev-list --count), or None when git is missing or slow."""
    if not old or not new or old == new or not shutil.which("git"):
        return None
    try:
        out = subprocess.run(["git", "-C", str(repo), "rev-list", "--count", f"{old}..{new}"],
                             capture_output=True, text=True, timeout=3,
                             creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    except (OSError, subprocess.SubprocessError):
        return None
    return int(out.stdout.strip()) if out.returncode == 0 and out.stdout.strip().isdigit() else None


ORDER_SOURCES = ("bootlog", "image", "fdf", "name")


def index_info(db):
    """What an index records about itself: when, from which commit, its counts and where its boot order
    came from (bootlog / image / fdf / name)."""
    try:
        conn = sqlite3.connect(Path(db).resolve().as_uri() + "?mode=ro", uri=True)
    except sqlite3.Error:
        return {}
    try:
        meta = {k: v for k, v in conn.execute("SELECT key, value FROM meta")}
        out = {}
        for key in ("createdAt", "gitHead", "seconds", "stats", "warnings"):
            if key in meta:
                try:
                    out[key] = json.loads(meta[key])
                except ValueError:
                    pass
        try:
            sources = {r[0]: r[1] for r in conn.execute("SELECT source, COUNT(*) FROM dispatch GROUP BY source")}
        except sqlite3.Error:
            sources = {}
        out["orderSources"] = sources
        out["orderSource"] = next((s for s in ORDER_SOURCES if sources.get(s)), "")
        return out
    except sqlite3.Error:
        return {}
    finally:
        conn.close()


def describe(data, name, record):
    """A platform row for the lists: the record plus its index state and whether the index is stale."""
    db = db_path(data, name)
    record = dict(record)
    record["name"] = name
    record["indexed"] = db.exists()
    record["dbBytes"] = db.stat().st_size if db.exists() else 0
    record["indexing"] = (folder(data, name) / "index.lock").exists()
    if record["indexed"]:
        info = index_info(db)
        stats = info.get("stats") or {}
        record["index"] = {k: info.get(k) for k in ("createdAt", "gitHead", "seconds", "orderSource")}
        record["index"]["counts"] = {
            "modules": stats.get("node.module", 0), "functions": stats.get("node.function", 0),
            "edges": sum(v for k, v in stats.items() if k.startswith("edge.")),
            "unresolved": sum(v for k, v in stats.items() if k.startswith("unresolved."))}
        record["index"]["warnings"] = len(info.get("warnings") or [])
        repo = record.get("repo") or ""
        current = git_head(repo) if repo else ""
        record["currentHead"] = current
        built = (info.get("gitHead") or "")[:12]
        record["stale"] = bool(current and built and current != built)
        record["behind"] = git_behind(repo, built, current) if record["stale"] else 0
        updated, created = record.get("updatedAt") or "", info.get("createdAt") or ""
        record["settingsChanged"] = bool(updated and created and updated > created)
    bootlog = read_json(folder(data, name) / "bootlog.json", {}) or {}
    if isinstance(bootlog, dict) and bootlog.get("order"):
        record["bootlog"] = {"modules": len(bootlog["order"]), "name": bootlog.get("name") or "",
                             "importedAt": bootlog.get("importedAt") or ""}
    return record


def list_all(data):
    """Every platform. A platform.json that cannot be read becomes a row with `error` instead of breaking
    the whole list (0.6.0)."""
    rows = []
    for path in sorted((data / "platforms").glob("*/platform.json")):
        name = path.parent.name
        try:
            record = read_json(path, {})
            if not isinstance(record, dict):
                raise ToolError("INVALID_JSON", "platform.json 不是物件。")
            rows.append(describe(data, name, record))
        except ToolError as exc:
            rows.append({"name": name, "indexed": False, "dbBytes": 0,
                         "error": {"code": exc.code, "message": f"{path.name} 讀不出來：{exc}"}})
    return rows


def remove(data, name):
    path = folder(data, name)
    if not path.exists():
        raise ToolError("PLATFORM_NOT_FOUND", f"沒有這個平台：{name}")
    with IndexLock(path, "remove"):
        failed = []

        def note(func, target, exc):
            failed.append(target)
        shutil.rmtree(path, onerror=note)
    if failed and path.exists():
        raise ToolError("REMOVE_FAILED", "有檔案正在使用中，平台沒有刪乾淨；關掉正在讀它的視窗或 agent 後再試一次。", 1,
                        files=[os.path.basename(f) for f in failed[:5]])
