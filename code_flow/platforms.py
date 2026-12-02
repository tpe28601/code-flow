"""Platform records: one repo + one build output = one flow database."""

from pathlib import Path
import re
import shutil

from code_flow.paths import ToolError, read_json, valid_name, write_json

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
        raise ToolError("CONFIRM_REQUIRED", "平台已存在，要覆蓋請加 --yes。", 4)
    write_json(target, record)
    return record


def get(data, name):
    record = read_json(folder(data, name) / "platform.json")
    if not isinstance(record, dict):
        raise ToolError("PLATFORM_NOT_FOUND", f"沒有這個平台：{name}")
    record["limits"] = {**DEFAULT_LIMITS, **record.get("limits", {})}
    return record


def list_all(data):
    rows = []
    for path in sorted((data / "platforms").glob("*/platform.json")):
        record = read_json(path, {})
        db = db_path(data, path.parent.name)
        record["indexed"] = db.exists()
        record["dbBytes"] = db.stat().st_size if db.exists() else 0
        rows.append(record)
    return rows


def remove(data, name):
    path = folder(data, name)
    if not path.exists():
        raise ToolError("PLATFORM_NOT_FOUND", f"沒有這個平台：{name}")
    shutil.rmtree(path)
