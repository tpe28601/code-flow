"""Decide the build set: which INF modules (and which library instances) a platform really builds.

Providers, best first:
  1. Build output folder: every module build dir has a generated `Makefile` with
     MODULE_DIR / MODULE_FILE / ARCH / STATIC_LIBRARY_FILES.
  2. INF list: a text file with one INF path per line (`path/to/X.inf` or `path/to/X.inf|X64`),
     or an ai-index `modules.md` (rows marked Y / Y*).
"""

import json
import os
from pathlib import Path
import re

from code_flow.edkparse import parse_makefile
from code_flow.paths import ToolError, read_text

PRUNE = {"OUTPUT", "DEBUG", "FV", "FFS", ".git", "Ffs"}
PHASES = ["SEC", "PEI", "DXE", "SMM", "BDS"]
BOOT_PHASES = ("SEC", "PEI", "DXE", "BDS")
BOOT_PHASE_LINKS = tuple((f"phase:{a}", f"phase:{b}") for a, b in zip(BOOT_PHASES, BOOT_PHASES[1:]))
PHASE_OF_TYPE = {
    "SEC": "SEC", "PEI_CORE": "PEI", "PEIM": "PEI",
    "DXE_CORE": "DXE", "DXE_DRIVER": "DXE", "DXE_RUNTIME_DRIVER": "DXE", "DXE_SAL_DRIVER": "DXE",
    "UEFI_DRIVER": "DXE", "SMM_CORE": "SMM", "DXE_SMM_DRIVER": "SMM", "MM_CORE_STANDALONE": "SMM",
    "MM_STANDALONE": "SMM", "UEFI_APPLICATION": "BDS",
}


def norm(path):
    return os.path.normcase(os.path.normpath(str(path)))


class InfFinder:
    """Lazy index of every *.inf / *.dec under the repo, for suffix lookups."""

    EXTS = (".inf", ".dec", ".c", ".cpp", ".h", ".nasm", ".asm", ".s")

    def __init__(self, repo, packages_path=()):
        self.repo = Path(repo)
        self.packages_path = [Path(p) if Path(p).is_absolute() else self.repo / p for p in packages_path]
        self._by_name = None

    def _index(self):
        if self._by_name is None:
            self._by_name = {}
            for root, dirs, files in os.walk(self.repo):
                dirs[:] = [d for d in dirs if d not in (".git", "Build", "Conf")]
                for f in files:
                    if f.lower().endswith(self.EXTS):
                        self._by_name.setdefault(f.lower(), []).append(Path(root, f))
        return self._by_name

    def same_name(self, filename):
        return self._index().get(filename.lower(), [])

    def count(self, filename):
        return len(self._index().get(filename.lower(), []))

    def find(self, relative):
        relative = relative.replace("\\", "/").strip("/")
        for base in (*self.packages_path, self.repo):
            direct = base / relative
            if direct.is_file():
                return [direct.resolve()]
        name = relative.rsplit("/", 1)[-1].lower()
        suffix = "/" + relative.lower()
        return [p.resolve() for p in self._index().get(name, [])
                if ("/" + p.as_posix().lower()).endswith(suffix)]


def _expand(value, values, depth=0):
    if depth > 5:
        return value
    return re.sub(r"\$\((\w+)\)", lambda m: _expand(values.get(m[1], m[0]), values, depth + 1), value)


def arch_relative(path, arch):
    """`.../Build/Plat/RELEASE_X/X64/MdePkg/Library/Foo/Foo` -> `MdePkg/Library/Foo/Foo`."""
    parts = str(path).replace("\\", "/").split("/")
    if not arch:
        return ""
    for i in range(len(parts) - 1, -1, -1):
        if parts[i].upper() == arch:
            return "/".join(parts[i + 1:])
    return ""


def _inc_dir(text, workspace, finder):
    """An `-I` folder as it exists here: the path itself, or the same path under another package root."""
    text = text.strip().replace("\\", "/")
    if "$(" in text:
        return None
    d = Path(text)
    if d.is_dir():
        return d
    ws = str(workspace).replace("\\", "/").rstrip("/")
    if text.lower().startswith(ws.lower() + "/"):
        rel = text[len(ws) + 1:]
        for root in getattr(finder, "packages_path", ()):
            alt = Path(root) / rel
            if alt.is_dir():
                return alt
    return None


def from_build_dir(build_dir, finder, warnings):
    build_dir = Path(build_dir)
    modules, by_key, by_dir = [], {}, {}
    for root, dirs, files in os.walk(build_dir):
        dirs[:] = [d for d in dirs if d not in PRUNE]
        name = "Makefile" if "Makefile" in files else "GNUmakefile" if "GNUmakefile" in files else None
        if not name:
            continue
        values = parse_makefile(Path(root, name))
        if "MODULE_FILE" not in values:
            continue
        # WORKSPACE comes from the build environment, not the Makefile (and a copied tree has another root).
        ws = values.get("WORKSPACE", "")
        if not ws or not Path(ws.replace("\\", "/")).is_dir():
            values["WORKSPACE"] = str(finder.repo)
        module_dir = _expand(values.get("MODULE_DIR", ""), values).replace("\\", "/")
        inf = Path(module_dir, values["MODULE_FILE"]) if module_dir else None
        rel = values.get("MODULE_RELATIVE_DIR", "").replace("\\", "/").strip("/")
        if not inf or not inf.is_file():
            hits = finder.find(f"{rel}/{values['MODULE_FILE']}") if rel else []
            if len(hits) != 1:
                warnings.append(f"找不到或有多個 INF：{rel}/{values['MODULE_FILE']}（{len(hits)} 個）")
                continue
            inf = hits[0]
        arch = values.get("ARCH", "").upper()
        base = values.get("MODULE_NAME") or values.get("BASE_NAME") or Path(values["MODULE_FILE"]).stem
        # Libraries are referenced as $(BIN_DIR)/<relative dir>/<base name>/OUTPUT/<base name>.lib
        libs, prebuilt = [], []
        items = values.get("STATIC_LIBRARY_FILES", "").split()
        # The link list the build really used, one library per line (absolute paths).
        lst = Path(root, "OUTPUT", "static_library_files.lst")
        if lst.is_file():
            try:
                listed = [l.strip().strip('"') for l in read_text(lst).splitlines() if l.strip()]
            except OSError:
                listed = []
            if listed:
                items = listed
        for item in items:
            item = item.replace("\\", "/")
            if "/OUTPUT/" not in item:
                # A prebuilt .lib (binary-only package): linked into the image but there is no source to index.
                if item.lower().endswith(".lib"):
                    prebuilt.append(_expand(item, values))
                continue
            raw = item
            item = item.rsplit("/OUTPUT/", 1)[0]
            if "$(BIN_DIR)/" in item:
                item = item.split("$(BIN_DIR)/", 1)[1]
            else:
                item = arch_relative(_expand(item, values), arch) or item
            libs.append((item.strip("/").lower(), raw))
        # The compiler's own include search order (`INC = /I$(MODULE_DIR) /I$(WORKSPACE)/MdePkg/Include ...`).
        make_inc, inc_total = [], 0
        for tok in values.get("INC", "").replace('"', " ").split():
            m = re.match(r"^[/-]I(.+)$", tok)
            if m:
                inc_total += 1
                d = _inc_dir(_expand(m[1], values), values["WORKSPACE"], finder)
                if d and d not in make_inc:
                    make_inc.append(d)
        record = {"inf": Path(inf).resolve(), "arch": arch, "key": f"{rel}/{base}".strip("/").lower(),
                  "dirKey": (arch_relative(norm(root), arch) or "").lower(),
                  "buildDir": norm(root), "libKeys": libs, "makefile": str(Path(root, name)), "prebuilt": prebuilt,
                  "makeInc": make_inc, "makeIncTotal": inc_total}
        modules.append(record)
        by_key.setdefault((arch, record["key"]), record)
        if record["dirKey"]:
            by_dir[(arch, record["dirKey"])] = record
    for record in modules:
        found = []
        for key, raw in record.pop("libKeys"):
            # The build folder names the exact library instance (two INFs of one library can share a name).
            hit = by_dir.get((record["arch"], key)) or by_key.get((record["arch"], key))
            if hit is None:
                hit = next((r for (a, k), r in by_key.items()
                            if a == record["arch"] and (key.endswith("/" + k) or k.endswith("/" + key))), None)
            if hit is None and raw.lower().endswith(".lib"):
                # Under OUTPUT/ but no module built it: a checked-in .lib the build copied there.
                record["prebuilt"].append(raw.rsplit("/", 1)[-1])
            elif hit is not None and hit is not record:
                found.append(hit)
        record["libs"] = found
    if not modules:
        raise ToolError("NO_MODULES", f"在 Build 輸出找不到任何模組 Makefile：{build_dir}", 1)
    return modules


def from_inf_list(path, finder, warnings):
    path = Path(path)
    text = read_text(path)
    rows = []
    if path.name.lower() == "modules.md" or text.lstrip().startswith("#") and " | " in text:
        for line in text.splitlines():
            if not line.startswith("- "):
                continue
            parts = [p.strip() for p in line[2:].split(" | ")]
            if len(parts) >= 6 and parts[-1] in ("Y", "Y*"):
                rows.append((parts[3], ""))
    else:
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if line:
                inf, _, arch = line.partition("|")
                rows.append((inf.strip(), arch.strip().upper()))
    modules = []
    for inf, arch in rows:
        hits = finder.find(inf)
        if len(hits) != 1:
            warnings.append(f"找不到或有多個 INF：{inf}（{len(hits)} 個）")
            continue
        modules.append({"inf": hits[0], "arch": arch, "buildDir": "", "libs": None, "makefile": ""})
    if not modules:
        raise ToolError("NO_MODULES", f"INF 清單沒有可用的模組：{path}", 1)
    return modules


def phase_of(module_type, name=""):
    if module_type == "DXE_DRIVER" and re.search(r"bds", name, re.I):
        return "BDS"
    return PHASE_OF_TYPE.get(module_type, "")


# ---------- image content report ----------
# Some build systems write, next to the build output, a JSON report of what really went into the flash
# image: `{"fds": [{"name", "fvs": [{"name", "parent", "fileList": [{"guid", "name", ...}]}],
# "fvsOutside": [...]}]}`. Modules that are built but not in the image never run on this platform.

GUID_TEXT = re.compile(r"^[0-9A-Fa-f]{8}-(?:[0-9A-Fa-f]{4}-){3}[0-9A-Fa-f]{12}$")


def parse_image_report(path):
    """-> {"fvs": [(fv, parent)], "files": [(fv, GUID, name)] in image order,
    "outside": {GUID: (fv, name)} for the FVs listed outside the FD regions (`fvsOutside`)} or None."""
    try:
        data = json.loads(read_text(Path(path)).lstrip("﻿"))
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("fds"), list):
        return None
    fvs, files, outside = [], [], {}
    for fd in data["fds"]:
        if not isinstance(fd, dict):
            continue
        for key, inside in (("fvs", True), ("fvsOutside", False)):
            for fv in fd.get(key) or ():
                if not isinstance(fv, dict) or not isinstance(fv.get("fileList"), list):
                    continue
                name = str(fv.get("name") or "").upper()
                if inside:
                    fvs.append((name, str(fv.get("parent") or "").upper()))
                for f in fv["fileList"]:
                    guid = str((f or {}).get("guid") or "")
                    if not GUID_TEXT.match(guid):
                        continue
                    if inside:
                        files.append((name, guid.upper(), str(f.get("name") or "")))
                    else:
                        outside.setdefault(guid.upper(), (name, str(f.get("name") or "")))
    if not files:
        return None
    inside = {g for _, g, _ in files}
    return {"fvs": fvs, "files": files, "outside": {g: v for g, v in outside.items() if g not in inside}}


def find_image_report(build_dir, limit_mb=32):
    """The image report in the build output folder (found by its shape, not its file name)."""
    folder = Path(build_dir)
    if not folder.is_dir():
        return None
    for path in sorted(folder.glob("*.json")):
        try:
            if path.stat().st_size > limit_mb * 1024 * 1024:
                continue
        except OSError:
            continue
        if parse_image_report(path):
            return path
    return None
